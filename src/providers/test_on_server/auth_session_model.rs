//! `AuthenticationSessionProviderTest`'s `@TestOnServer` bodies (keycloak-tests-base 26.5.3,
//! `org/keycloak/tests/model/AuthenticationSessionProviderTest.java`), over realm `test` (`lifecycle = METHOD`).
//!
//! Keycloak keeps root authentication sessions in the node-local `authenticationSessions` Infinispan cache, never in
//! the database (`InfinispanAuthenticationSessionProvider`). keyclaw has no browser flow and so no such store; this
//! module is that cache for the bodies, process-local as the cache is node-local:
//! - an entry lives for `SessionExpiration.getAuthSessionLifespan(realm)` (the largest of the access code lifespans)
//!   from its timestamp, the lifespan taken from the realm when the entry is written
//!   (`SessionTimeouts.getAuthSessionLifespanMS`); Infinispan's testing time service follows `Time`'s offset
//!   (`InfinispanTimeUtil.enableTestingTimeService`), which `crate::clock` is, so `testExpiredAuthSessions` is ported;
//! - entries of a removed realm go (`onRealmRemovedEvent`); a removed client's authentication sessions stay and are no
//!   longer found by client (`onClientRemoved` does nothing, `getAuthenticationSession(null, tab)` is null);
//! - `getRootAuthenticationSession(realm, id)` does not check the realm, as upstream.
//!
//! Each `runJobInTransaction` writes its changes when it ends, as the cache transaction does.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use serde_json::json;

use super::super::run_on_server::{Thrown, hamcrest};
use super::{Stop, boxed, deref};
use crate::realm::Realm;
use crate::store::Write;

const TEST: &str = "test";

/// An `AuthenticationSessionProviderTest` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    LoginSessionsCrud,
    AuthenticationSessionRestart,
    ExpiredAuthSessions,
    OnRealmRemoved,
    OnClientRemoved,
}

pub async fn body(b: Body) -> Result<(), Stop> {
    match b {
        Body::LoginSessionsCrud => boxed(login_sessions_crud).await,
        Body::AuthenticationSessionRestart => boxed(authentication_session_restart).await,
        Body::ExpiredAuthSessions => boxed(expired_auth_sessions).await,
        Body::OnRealmRemoved => boxed(on_realm_removed).await,
        Body::OnClientRemoved => boxed(on_client_removed).await,
    }
}

/// An `AuthenticationSessionEntity` (one browser tab).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AuthSession {
    pub client_id: String,
    pub timestamp: i64,
    pub action: Option<String>,
    pub authenticated_user: Option<String>,
    pub auth_notes: BTreeMap<String, String>,
    pub client_notes: BTreeMap<String, String>,
    pub execution_status: BTreeMap<String, String>,
}

/// A `RootAuthenticationSessionEntity`.
#[derive(Debug, Clone, PartialEq)]
pub struct Root {
    pub id: String,
    pub realm_id: String,
    pub timestamp: i64,
    /// By tab id.
    pub tabs: BTreeMap<String, AuthSession>,
    /// When the cache entry expires (epoch seconds, `Time`).
    expires: i64,
}

impl Root {
    /// `getAuthenticationSession(client, tabId)`: null for a null client, or a tab of another client.
    pub fn tab(&self, client_id: Option<&str>, tab_id: &str) -> Option<&AuthSession> {
        let client_id = client_id?;
        self.tabs.get(tab_id).filter(|t| t.client_id == client_id)
    }
}

fn cache() -> &'static Mutex<HashMap<String, Root>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Root>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now() -> i64 {
    crate::clock::current_time()
}

/// `SessionExpiration.getAuthSessionLifespan(realm)`.
pub fn auth_session_lifespan(realm: &Realm) -> i64 {
    let mut lifespan = realm.column_i64("login_lifespan");
    lifespan = lifespan.max(realm.column_i64("user_action_lifespan"));
    lifespan.max(realm.column_i64("access_code_lifespan"))
}

/// Drops what the cache no longer holds: expired entries, entries of removed realms.
fn prune(cache: &mut HashMap<String, Root>, time: i64) {
    cache.retain(|_, r| r.expires > time && crate::realm::realm_by_id(&r.realm_id).is_some());
}

/// One job: the entries it read or created (`None`: removed), written to the cache when it ends.
#[derive(Default)]
struct Job {
    touched: HashMap<String, Option<Root>>,
}

impl Job {
    /// `createRootAuthenticationSession(realm)`.
    fn create_root(&mut self, realm_id: &str) -> String {
        let id = crate::crypto::secure_id_b64(18);
        self.touched.insert(
            id.clone(),
            Some(Root {
                id: id.clone(),
                realm_id: realm_id.to_owned(),
                timestamp: now(),
                tabs: BTreeMap::new(),
                expires: 0,
            }),
        );
        id
    }

    /// `getRootAuthenticationSession(realm, id)`.
    fn root(&mut self, id: &str) -> Option<Root> {
        if !self.touched.contains_key(id) {
            let mut cache = cache().lock().expect("authentication sessions");
            prune(&mut cache, now());
            let found = cache.get(id).cloned();
            self.touched.insert(id.to_owned(), found);
        }
        self.touched.get(id).cloned().flatten()
    }

    fn update(&mut self, id: &str, f: impl FnOnce(&mut Root)) -> Result<(), Stop> {
        self.root(id);
        match self.touched.get_mut(id) {
            Some(Some(r)) => {
                f(r);
                Ok(())
            }
            _ => Err(Stop::Thrown(Thrown::NullPointer)),
        }
    }

    /// `rootAuthSession.createAuthenticationSession(client)`: a new tab id, the tab and the root stamped now.
    fn create_tab(&mut self, root: &str, client_id: &str) -> Result<String, Stop> {
        let tab = crate::crypto::b64url(&crate::crypto::random_bytes(8));
        let time = now();
        let t = tab.clone();
        self.update(root, |r| {
            r.tabs.insert(
                t,
                AuthSession {
                    client_id: client_id.to_owned(),
                    timestamp: time,
                    ..AuthSession::default()
                },
            );
            r.timestamp = time;
        })?;
        Ok(tab)
    }

    fn update_tab(
        &mut self,
        root: &str,
        tab: &str,
        f: impl FnOnce(&mut AuthSession),
    ) -> Result<(), Stop> {
        let mut f = Some(f);
        self.update(root, |r| {
            if let (Some(t), Some(f)) = (r.tabs.get_mut(tab), f.take()) {
                f(t);
            }
        })
    }

    fn remove(&mut self, id: &str) {
        self.touched.insert(id.to_owned(), None);
    }

    /// The cache transaction's commit: each written entry gets its lifespan from its realm at this time.
    fn commit(self) {
        let time = now();
        let mut cache = cache().lock().expect("authentication sessions");
        for (id, root) in self.touched {
            match root {
                None => {
                    cache.remove(&id);
                }
                Some(mut r) => {
                    if cache.get(&id) == Some(&r) {
                        continue;
                    }
                    let lifespan = crate::realm::realm_by_id(&r.realm_id)
                        .map(|realm| auth_session_lifespan(&realm))
                        .unwrap_or(0);
                    r.expires = r.timestamp + lifespan;
                    if r.expires > time {
                        cache.insert(id, r);
                    } else {
                        cache.remove(&id);
                    }
                }
            }
        }
    }
}

/// `removeExpired(realm)`: the cache's own expiry, applied now.
fn remove_expired() {
    let mut cache = cache().lock().expect("authentication sessions");
    prune(&mut cache, now());
}

fn realm_named(name: &str) -> Result<std::sync::Arc<Realm>, Stop> {
    deref(crate::realm::realm(name))
}

fn client_of(realm: &Realm, client_id: &str) -> Option<String> {
    realm.client_by_client_id(client_id).map(|c| c.id.clone())
}

/// `assertThat(x, nullValue())` / `notNullValue()` over a model whose `toString()` is `what`.
fn assert_null(actual: Option<&str>) -> Result<(), Stop> {
    match actual {
        None => Ok(()),
        Some(a) => Err(Thrown::Assertion(format!("\nExpected: null\n     but: was <{a}>")).into()),
    }
}

fn assert_not_null(present: bool) -> Result<(), Stop> {
    Ok(hamcrest::not_null_value("", present)?)
}

/// `assertThat(actual, is(expected))` over `Integer`s.
fn assert_is_int(actual: i64, expected: i64) -> Result<(), Stop> {
    if actual == expected {
        return Ok(());
    }
    Err(Thrown::Assertion(format!(
        "\nExpected: is <{expected}>\n     but: was <{actual}>"
    ))
    .into())
}

/// `testAuthenticationSession(authSession, clientUUID, userId, action)`.
fn assert_auth_session(
    t: Option<&AuthSession>,
    client: &str,
    user: Option<&str>,
    action: Option<&str>,
) -> Result<(), Stop> {
    let t = deref(t)?;
    hamcrest::is_str("", Some(&t.client_id), client)?;
    match user {
        None => assert_null(t.authenticated_user.as_deref())?,
        Some(u) => hamcrest::is_str("", Some(deref(t.authenticated_user.as_deref())?), u)?,
    }
    match action {
        None => assert_null(t.action.as_deref())?,
        Some(a) => hamcrest::is_str("", t.action.as_deref(), a)?,
    }
    Ok(())
}

async fn user_id(realm: &Realm, username: &str) -> Result<Option<String>, Stop> {
    Ok(crate::users::by_username(&realm.id, username)
        .await?
        .map(|u| u.id))
}

async fn login_sessions_crud() -> Result<(), Stop> {
    let timestamp = now();

    let realm = realm_named(TEST)?;
    let client1 = deref(client_of(&realm, "test-app"))?;
    let mut job = Job::default();
    let root = job.create_root(&realm.id);
    let tab = job.create_tab(&root, &client1)?;
    job.update_tab(&root, &tab, |t| t.action = Some("foo".into()))?;
    job.update(&root, |r| r.timestamp = timestamp)?;
    job.commit();

    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    assert_auth_session(r.tab(Some(&client1), &tab), &client1, None, Some("foo"))?;
    assert_is_int(r.timestamp, timestamp)?;
    let user1 = user_id(&realm, "user1").await?;
    job.update_tab(&root, &tab, |t| t.action = Some("foo-updated".into()))?;
    job.update(&root, |r| r.timestamp = timestamp + 1000)?;
    // `setAuthenticatedUser(user)`: a null user is an NPE (`user.getId()`).
    let user1 = deref(user1)?;
    job.update_tab(&root, &tab, |t| t.authenticated_user = Some(user1.clone()))?;
    job.commit();

    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    assert_auth_session(
        r.tab(Some(&client1), &tab),
        &client1,
        Some(&user1),
        Some("foo-updated"),
    )?;
    assert_is_int(r.timestamp, timestamp + 1000)?;
    job.remove(&root);
    job.commit();

    let mut job = Job::default();
    assert_null(job.root(&root).as_ref().map(|r| r.id.as_str()))?;
    job.commit();
    Ok(())
}

async fn authentication_session_restart() -> Result<(), Stop> {
    let timestamp = now();
    let realm = realm_named(TEST)?;
    let client1 = deref(client_of(&realm, "test-app"))?;
    let user1 = deref(user_id(&realm, "user1").await?)?;
    let mut job = Job::default();
    let root = job.create_root(&realm.id);
    let tab = job.create_tab(&root, &client1)?;
    job.update_tab(&root, &tab, |t| t.action = Some("foo".into()))?;
    job.update(&root, |r| r.timestamp = timestamp)?;
    job.update_tab(&root, &tab, |t| {
        t.authenticated_user = Some(user1.clone());
        t.auth_notes.insert("foo".into(), "bar".into());
        t.client_notes.insert("foo2".into(), "bar2".into());
        t.execution_status.insert("123".into(), "SUCCESS".into());
    })?;
    job.commit();

    // `getParentSession().restartSession(realm)`: tabs cleared, stamped now.
    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    deref(r.tab(Some(&client1), &tab))?;
    let time = now();
    job.update(&root, |r| {
        r.tabs.clear();
        r.timestamp = time;
    })?;
    job.commit();

    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    assert_null(r.tab(Some(&client1), &tab).map(|t| t.client_id.as_str()))?;
    hamcrest::is_bool("", r.timestamp > 0, true)?;
    job.commit();
    Ok(())
}

/// `setAccessCodeLifespan(session, lifespan, userAction, login)`: -1 leaves a value as it is.
async fn set_access_code_lifespan(lifespan: i64, user_action: i64, login: i64) -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let mut set = Vec::new();
    for (column, value) in [
        ("access_code_lifespan", lifespan),
        ("user_action_lifespan", user_action),
        ("login_lifespan", login),
    ] {
        if value != -1 {
            set.push((column, json!(value)));
        }
    }
    super::commit(&[Write::Update {
        table: "realm",
        key: vec![("id", json!(realm.id))],
        set,
    }])
    .await
}

/// `createAuthSession(session, ref)`: at offset 0, a new root authentication session of realm `test`.
fn create_auth_session() -> Result<String, Stop> {
    let realm = realm_named(TEST)?;
    crate::clock::set_offset(0);
    let mut job = Job::default();
    let id = job.create_root(&realm.id);
    job.commit();
    Ok(id)
}

/// `testExpiredOffset(session, offset, isSessionNull, id)`.
fn test_expired_offset(offset: i32, gone: bool, id: &str) -> Result<(), Stop> {
    crate::clock::set_offset(offset);
    remove_expired();
    let mut job = Job::default();
    let r = job.root(id);
    if gone {
        assert_null(r.as_ref().map(|r| r.id.as_str()))?;
    } else {
        assert_not_null(r.is_some())?;
    }
    job.commit();
    Ok(())
}

async fn expired_auth_sessions() -> Result<(), Stop> {
    let r = async {
        set_access_code_lifespan(10, 10, 30).await?;
        let id = create_auth_session()?;
        test_expired_offset(25, false, &id)?;
        test_expired_offset(35, true, &id)?;

        set_access_code_lifespan(-1, 40, -1).await?;
        let id = create_auth_session()?;
        test_expired_offset(35, false, &id)?;
        test_expired_offset(45, true, &id)?;

        set_access_code_lifespan(50, -1, -1).await?;
        let id = create_auth_session()?;
        test_expired_offset(45, false, &id)?;
        test_expired_offset(55, true, &id)?;
        Ok::<(), Stop>(())
    }
    .await;
    crate::clock::set_offset(0);
    set_access_code_lifespan(60, 300, 1800).await?;
    r
}

async fn on_realm_removed() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    // `createRealm("foo-realm")`, its default role, `setAccessCodeLifespanLogin(1800)`, `addClient("foo-client")`.
    let foo = super::create_realm(&crate::crypto::uuid_v4(), "foo-realm").await?;
    let mut st = super::job(&foo).await?;
    super::add_client(&mut st, &foo.id, None, "foo-client")?;
    let (_, mut writes) = st.finish();
    writes.push(Write::Update {
        table: "realm",
        key: vec![("id", json!(foo.id))],
        set: vec![("login_lifespan", json!(1800))],
    });
    super::commit(&writes).await?;
    let mut job = Job::default();
    let id1 = job.create_root(&realm.id);
    let id2 = job.create_root(&foo.id);
    job.commit();

    let foo = realm_named("foo-realm")?;
    super::remove_realm(&foo).await?;

    let mut job = Job::default();
    assert_not_null(job.root(&id1).is_some())?;
    assert_null(job.root(&id2).as_ref().map(|r| r.id.as_str()))?;
    job.commit();
    Ok(())
}

async fn on_client_removed() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let test_app = deref(client_of(&realm, "test-app"))?;
    let third_party = deref(client_of(&realm, "third-party"))?;
    let mut job = Job::default();
    let root = job.create_root(&realm.id);
    let tab1 = job.create_tab(&root, &test_app)?;
    let tab2 = job.create_tab(&root, &third_party)?;
    job.update_tab(&root, &tab1, |t| {
        t.auth_notes.insert("foo".into(), "bar".into());
    })?;
    job.update_tab(&root, &tab2, |t| {
        t.auth_notes.insert("foo".into(), "baz".into());
    })?;
    job.commit();

    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    assert_is_int(r.tabs.len() as i64, 2)?;
    let note = |t: Option<&AuthSession>| -> Result<Option<String>, Stop> {
        Ok(deref(t)?.auth_notes.get("foo").cloned())
    };
    hamcrest::is_str("", note(r.tab(Some(&test_app), &tab1))?.as_deref(), "bar")?;
    hamcrest::is_str(
        "",
        note(r.tab(Some(&third_party), &tab2))?.as_deref(),
        "baz",
    )?;
    // `new ClientManager(new RealmManager(session)).removeClient(realm, thirdParty)`.
    super::remove_client(TEST, &third_party).await?;
    job.commit();

    let realm = realm_named(TEST)?;
    let mut job = Job::default();
    let r = deref(job.root(&root))?;
    let test_app = client_of(&realm, "test-app");
    hamcrest::is_str(
        "",
        note(r.tab(test_app.as_deref(), &tab1))?.as_deref(),
        "bar",
    )?;
    let third_party = client_of(&realm, "third-party");
    assert_null(
        r.tab(third_party.as_deref(), &tab2)
            .map(|t| t.client_id.as_str()),
    )?;
    job.commit();
    // Revert client: `realm.addClient("third-party")`.
    let mut st = super::job(&realm).await?;
    super::add_client(&mut st, &realm.id, None, "third-party")?;
    super::commit_job(st).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tab_is_found_only_by_its_own_client() {
        let mut tabs = BTreeMap::new();
        tabs.insert(
            "t1".to_owned(),
            AuthSession {
                client_id: "c1".into(),
                ..AuthSession::default()
            },
        );
        let root = Root {
            id: "r".into(),
            realm_id: "realm".into(),
            timestamp: 1,
            tabs,
            expires: 10,
        };
        assert!(root.tab(Some("c1"), "t1").is_some());
        assert!(root.tab(Some("c2"), "t1").is_none());
        assert!(root.tab(None, "t1").is_none());
    }
}
