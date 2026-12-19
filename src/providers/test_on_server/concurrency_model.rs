//! `SingleUseProviderTest`'s and `ConcurrentTransactionsTest`'s `@TestOnServer` bodies (keycloak-tests-base 26.5.3,
//! `org/keycloak/tests/model/`), both on the master realm.
//!
//! - `SingleUseObjectProvider` is a node-local Infinispan cache upstream; keyclaw keeps its single-use objects in
//!   process-local maps (`oidc::client_auth`'s token ids, `oidc::verify`'s revoked tokens). The body's own keys
//!   (`my-key-<n>`) meet nothing else, so its `put`/`remove` run on a map of the same kind here, removed from by 20
//!   concurrent tasks: each key is removed once, as the cache's atomic `remove` guarantees.
//! - `ConcurrentTransactionsTest` lets two transactions interleave on one client (`persistClient`) and on two users'
//!   attributes (`removeUserAttribute`) and asserts only the committed outcome (and that neither transaction threw).
//!   keyclaw writes each job as one store transaction, so the interleaving's outcome is the serial one: the
//!   secret the writer commits, the attribute removed, the single value set. The bodies run the jobs in that order.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;

use super::super::run_on_server::junit;
use super::{Stop, boxed, deref};
use crate::store::{self, Write};

/// A `ConcurrentTransactionsTest` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Concurrent {
    PersistClient,
    RemoveUserAttribute,
}

const ITEMS_COUNT: usize = 100;
const THREADS_COUNT: usize = 20;

type SingleUse = Mutex<HashMap<String, (i64, Vec<(String, String)>)>>;

fn single_use() -> &'static SingleUse {
    static STORE: OnceLock<SingleUse> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `SingleUseObjectProvider.put(key, lifespanSeconds, notes)`.
fn put(key: &str, lifespan: i64, notes: Vec<(String, String)>) {
    let until = crate::clock::current_time() + lifespan;
    single_use()
        .lock()
        .expect("single-use store")
        .insert(key.to_owned(), (until, notes));
}

/// `SingleUseObjectProvider.remove(key)`: the notes, once; null when gone or expired.
fn remove(key: &str) -> Option<Vec<(String, String)>> {
    let now = crate::clock::current_time();
    let (until, notes) = single_use().lock().expect("single-use store").remove(key)?;
    (until > now).then_some(notes)
}

/// `testConcurrentRemoveFromSingleUseCacheShouldFail`.
pub async fn concurrent_remove_from_single_use_cache() -> Result<(), Stop> {
    let mut tracker: Vec<(usize, usize)> = vec![(0, 0); ITEMS_COUNT];
    for i in 0..ITEMS_COUNT {
        put(
            &format!("my-key-{i}"),
            1000,
            vec![(format!("my-key-{i}"), format!("my-value-{i}"))],
        );
    }
    let results = Arc::new(Mutex::new(Vec::new()));
    let mut workers = Vec::new();
    for _ in 0..THREADS_COUNT {
        let results = results.clone();
        workers.push(tokio::spawn(async move {
            let removed: Vec<bool> = (0..ITEMS_COUNT)
                .map(|i| remove(&format!("my-key-{i}")).is_some())
                .collect();
            results.lock().expect("results").push(removed);
        }));
    }
    for w in workers {
        w.await
            .map_err(|e| Stop::Server(format!("worker failed: {e}")))?;
    }
    for removed in results.lock().expect("results").iter() {
        for (i, ok) in removed.iter().enumerate() {
            if *ok {
                tracker[i].0 += 1;
            } else {
                tracker[i].1 += 1;
            }
        }
    }
    for (success, failures) in tracker {
        junit::assert_equals(1, success, None)?;
        junit::assert_equals(THREADS_COUNT - 1, failures, None)?;
    }
    Ok(())
}

pub async fn body(c: Concurrent) -> Result<(), Stop> {
    let r = match c {
        Concurrent::PersistClient => boxed(persist_client).await,
        Concurrent::RemoveUserAttribute => boxed(remove_user_attribute).await,
    };
    // finally: `tearDownRealm(session, "original")`.
    if let Some(realm) = crate::realm::realm("original") {
        super::remove_realm(&realm).await?;
    }
    r
}

/// `client.setSecret(secret)`.
fn set_secret(client: &str, secret: &str) -> Write {
    Write::Update {
        table: "client",
        key: vec![("id", json!(client))],
        set: vec![("secret", json!(secret))],
    }
}

async fn persist_client() -> Result<(), Stop> {
    // Setup: realm `original` with its default role, client `client` with secret `old`.
    let realm = super::create_realm(&crate::crypto::uuid_v4(), "original").await?;
    let mut st = super::job(&realm).await?;
    let client = super::add_client(&mut st, &realm.id, None, "client")?;
    let (_, mut writes) = st.finish();
    writes.push(set_secret(&client, "old"));
    super::commit(&writes).await?;

    // Transaction 1 reads the client; transaction 2 sets the secret `new` and commits; transaction 1 ends.
    let realm = deref(crate::realm::realm("original"))?;
    deref(realm.client_by_client_id("client"))?;
    let realm = deref(crate::realm::realm("original"))?;
    let id = deref(realm.client_by_client_id("client"))?.id.clone();
    super::commit(&[set_secret(&id, "new")]).await?;

    // The client from the cache and from the store.
    let realm = deref(crate::realm::realm("original"))?;
    let rows = store::backend()
        .select("client", &[("id", json!(id))])
        .await?;
    let from_db = deref(
        rows.first()
            .and_then(|r| r.opt("secret").map(str::to_owned)),
    )?;
    let from_cache = deref(deref(realm.client_by_id(&id))?.secret.clone())?;
    junit::assert_equals_str(Some("new"), Some(&from_db), None)?;
    junit::assert_equals_str(Some("new"), Some(&from_cache), None)?;
    // `session2.sessions().removeUserSessions(realm)`: the realm has none.
    Ok(())
}

async fn remove_user_attribute() -> Result<(), Stop> {
    let realm = super::create_realm(&crate::crypto::uuid_v4(), "original").await?;
    let by_realm = || vec![("realm_id", json!(realm.id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm.id))]),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
        ("user_entity", by_realm()),
    ])
    .await?;
    let mut st = crate::realm::rows::Staging::stored(tables);
    let john = super::add_user(&mut st, &realm.id, "john")?;
    super::set_user_attribute(&mut st, &john, "foo", &["val1"]);
    let john2 = super::add_user(&mut st, &realm.id, "john2")?;
    super::set_user_attribute(&mut st, &john2, "foo", &["val1", "val2"]);
    super::commit_job(st).await?;

    // Both transactions read the attributes, then each removes john's `foo` and sets john2's to `bar`.
    for _ in 0..2 {
        let realm = deref(crate::realm::realm("original"))?;
        let john = deref(crate::users::by_username(&realm.id, "john").await?)?;
        let john2 = deref(crate::users::by_username(&realm.id, "john2").await?)?;
        let attr = |name: &str| Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(name)), ("name", json!("foo"))],
        };
        let writes = vec![
            attr(&john.id),
            attr(&john2.id),
            Write::Insert {
                table: "user_attribute",
                values: crate::admin::users::attribute_row(&john2.id, "foo", "bar"),
            },
        ];
        super::commit(&writes).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn each_single_use_key_is_removed_once() {
        concurrent_remove_from_single_use_cache()
            .await
            .expect("every key removed exactly once");
        assert!(remove("my-key-0").is_none());
    }
}
