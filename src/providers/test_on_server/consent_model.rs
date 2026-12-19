//! `UserConsentModelTest` and `UserConsentWithUserStorageModelTest` (keycloak-tests-base 26.5.3,
//! `org/keycloak/tests/model/`): their `@BeforeEach` / `@AfterEach` run-on-server lambdas (recognised in
//! `java_setup::TABLE`) and their `@TestOnServer` bodies, over realm `original`.
//!
//! Both classes deploy `keycloak-tests-custom-providers` (`CustomProvidersServerConfig`), whose factories these bodies
//! use, here behaving as they do for what the bodies read:
//! - `HardcodedClientStorageProviderFactory` (`hardcoded-client`): a client storage component serves one read-only
//!   client, its `client_id` config, under the id `f:<component id>:<client id>` (`StorageId.keycloakId`).
//! - `UserMapStorageFactory` (`user-password-map-arq`), import disabled: the factory keeps one username map for the
//!   whole server (`userPasswords`, never cleared by a realm's removal); `addUser` puts the lower-cased username in it,
//!   and a lookup by username answers the federated user `f:<component id>:<username>` while the map holds it.
//!
//! Consents are stored as the JPA stores do (`JpaUserProvider` for local users, `JpaUserFederatedStorageProvider` for
//! federated ones): `user_consent` / `user_consent_client_scope`, or `federated_user` / `fed_user_consent` /
//! `fed_user_consent_cl_scope`; a consent to a storage client keeps the component id and external client id instead
//! of a client id.
//!
//! The classes' static fields, which the server-side class keeps between the lambdas and the test bodies (one class
//! loader per test class on the oracle), are kept here: `UserConsentModelTest.realmId` and each class's
//! `clientStorageComponent`.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::super::run_on_server::{Answer, Thrown, junit};
use super::{Stop, boxed, commit, deref};
use crate::realm::Realm;
use crate::realm::rows::Staging;
use crate::store::{self, Write};

/// Which class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// `UserConsentModelTest`: local users, the realm found by its id (`realmId`).
    Local,
    /// `UserConsentWithUserStorageModelTest`: users in a `UserMapStorage`, the realm found by name.
    Federated,
}

/// A `@TestOnServer` method of both classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    Basic,
    GetAll,
    UpdateWithClientScopeRemoval,
    Revoke,
    DeleteUser,
    DeleteClientScope,
    DeleteClient,
    DeleteClientStorage,
}

/// A run-on-server lambda of both classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    /// `before`: `setupEnv(session)` (`UserConsentModelTest.lambda$before$417d1c58$1`,
    /// `UserConsentWithUserStorageModelTest::setupEnv`).
    SetupEnv(Variant),
    /// `after`: the users `user`, `user1` to `user3` and the realm removed (`lambda$after$417d1c58$1`).
    After(Variant),
}

const ORIGINAL: &str = "original";
const OIDC: &str = "openid-connect";
const HARDCODED: &str = "hardcoded-client";
const USER_MAP: &str = "user-password-map-arq";
const CLIENT_STORAGE: &str = "org.keycloak.storage.client.ClientStorageProvider";
const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";

/// The test classes' static fields, as the server-side classes hold them.
struct Statics {
    /// `UserConsentModelTest.realmId`.
    realm_id: Option<String>,
    /// `clientStorageComponent` of `UserConsentModelTest` and of `UserConsentWithUserStorageModelTest`.
    client_storage: [Option<String>; 2],
}

static STATICS: Mutex<Statics> = Mutex::new(Statics {
    realm_id: None,
    client_storage: [None, None],
});

fn slot(v: Variant) -> usize {
    match v {
        Variant::Local => 0,
        Variant::Federated => 1,
    }
}

/// `StorageId(id)`: `(provider id, external id)` of an `f:<provider>:<external>` id, `None` for a local one.
fn storage_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("f:")?;
    let i = rest.find(':')?;
    Some((&rest[..i], &rest[i + 1..]))
}

fn keycloak_id(component: &str, external: &str) -> String {
    format!("f:{component}:{external}")
}

// ---------------------------------------------------------------------------------------------------------------
// One job: the realm's rows the bodies read and write, staged.

/// The rows of a realm a job reads: clients, client scopes, components with their configuration, users, and every
/// consent row (the consent tables carry no realm column for local users).
async fn load(realm: &Realm) -> Result<Staging, Stop> {
    let by_realm = || vec![("realm_id", json!(realm.id))];
    let mut tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm.id))]),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
        ("client", by_realm()),
        ("client_scope", by_realm()),
        ("component", by_realm()),
        ("user_entity", by_realm()),
        ("user_consent", vec![]),
        ("user_consent_client_scope", vec![]),
        ("federated_user", by_realm()),
        ("fed_user_consent", by_realm()),
        ("fed_user_consent_cl_scope", vec![]),
    ])
    .await?;
    let components: Vec<String> = tables
        .rows("component")
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let mut config = crate::realm::Table {
        name: "component_config".into(),
        columns: Vec::new(),
        rows: Vec::new(),
    };
    for c in components {
        let rows = store::backend()
            .select("component_config", &[("component_id", json!(c))])
            .await?;
        if config.columns.is_empty() {
            config.columns = rows.0.columns.clone();
        }
        for row in rows.0.rows {
            let values = config
                .columns
                .iter()
                .map(|col| {
                    rows.0
                        .columns
                        .iter()
                        .position(|x| x == col)
                        .map_or(Value::Null, |i| row[i].clone())
                })
                .collect();
            config.rows.push(values);
        }
    }
    tables.0.push(config);
    Ok(Staging::stored(tables))
}

async fn commit_job(st: Staging) -> Result<(), Stop> {
    let (_, writes) = st.finish();
    commit(&writes).await
}

/// `realm.addComponentModel(model)` (`RealmAdapter.importComponentModel`): the component and its configuration.
fn add_component(
    st: &mut Staging,
    realm_id: &str,
    name: Option<&str>,
    provider_id: &str,
    provider_type: &str,
    config: &[(&str, &str)],
) -> String {
    let id = crate::crypto::uuid_v4();
    st.insert(
        "component",
        vec![
            ("id", json!(id)),
            ("name", name.map_or(Value::Null, |n| json!(n))),
            ("parent_id", json!(realm_id)),
            ("provider_id", json!(provider_id)),
            ("provider_type", json!(provider_type)),
            ("realm_id", json!(realm_id)),
            ("sub_type", Value::Null),
        ],
    );
    for (n, v) in config {
        st.insert(
            "component_config",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("component_id", json!(id)),
                ("name", json!(n)),
                ("value", json!(v)),
            ],
        );
    }
    id
}

fn component_config(st: &Staging, component: &str, name: &str) -> Option<String> {
    st.find(
        "component_config",
        &[("component_id", component), ("name", name)],
    )
    .and_then(|r| r.opt("value").map(str::to_owned))
}

/// The realm's enabled components of one provider (`getEnabledStorageProviders`), by priority.
fn enabled_components(
    st: &Staging,
    realm_id: &str,
    provider_type: &str,
    provider_id: &str,
) -> Vec<String> {
    let mut found: Vec<(i64, String)> = st
        .rows("component")
        .iter()
        .filter(|r| {
            r.str("realm_id") == realm_id
                && r.str("provider_type") == provider_type
                && r.str("provider_id") == provider_id
        })
        .map(|r| r.str("id").to_owned())
        .filter(|id| component_config(st, id, "enabled").as_deref() != Some("false"))
        .map(|id| {
            let priority = component_config(st, &id, "priority")
                .and_then(|p| p.parse().ok())
                .unwrap_or(0);
            (priority, id)
        })
        .collect();
    found.sort_by_key(|(p, _)| *p);
    found.into_iter().map(|(_, id)| id).collect()
}

/// `session.clients().getClientByClientId(realm, clientId)`: a local client, else the first enabled hardcoded client
/// storage component serving that client id. Answers the client's id.
fn client_by_client_id(st: &Staging, realm_id: &str, client_id: &str) -> Option<String> {
    if let Some(c) = st.find(
        "client",
        &[("realm_id", realm_id), ("client_id", client_id)],
    ) {
        return Some(c.str("id").to_owned());
    }
    enabled_components(st, realm_id, CLIENT_STORAGE, HARDCODED)
        .into_iter()
        .find(|c| component_config(st, c, "client_id").as_deref() == Some(client_id))
        .map(|c| keycloak_id(&c, client_id))
}

/// `realm.getClientById(id)`.
fn client_by_id(st: &Staging, realm_id: &str, id: &str) -> Option<String> {
    match storage_id(id) {
        None => st
            .find("client", &[("realm_id", realm_id), ("id", id)])
            .map(|_| id.to_owned()),
        Some((component, external)) => enabled_components(st, realm_id, CLIENT_STORAGE, HARDCODED)
            .iter()
            .any(|c| {
                c == component && component_config(st, c, "client_id").as_deref() == Some(external)
            })
            .then(|| id.to_owned()),
    }
}

/// `KeycloakModelUtils.getClientScopeByName(realm, name)`.
fn client_scope_by_name(st: &Staging, realm_id: &str, name: &str) -> Option<String> {
    st.find("client_scope", &[("realm_id", realm_id), ("name", name)])
        .map(|r| r.str("id").to_owned())
}

/// `realm.addClientScope(name)`, then `setProtocol(protocol)` when given.
fn add_client_scope(
    st: &mut Staging,
    realm_id: &str,
    name: &str,
    protocol: Option<&str>,
) -> String {
    let id = crate::crypto::uuid_v4();
    st.insert(
        "client_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("realm_id", json!(realm_id)),
            ("description", Value::Null),
            ("protocol", protocol.map_or(Value::Null, |p| json!(p))),
        ],
    );
    id
}

/// `session.users().addUser(realm, username)` (`UserStorageManager.addUser`): the first enabled user storage provider
/// that registers users (a `UserMapStorage`), else the local store.
fn add_user(st: &mut Staging, realm_id: &str, username: &str) -> Result<String, Stop> {
    if let Some(component) = enabled_components(st, realm_id, USER_STORAGE, USER_MAP)
        .into_iter()
        .next()
    {
        crate::providers::custom_storage::map_add(username);
        return Ok(keycloak_id(&component, &username.to_lowercase()));
    }
    super::add_user(st, realm_id, username)
}

/// `session.users().getUserByUsername(realm, username)`: the local user, else a `UserMapStorage` holding the name.
fn user_by_username(st: &Staging, realm_id: &str, username: &str) -> Option<String> {
    let lower = username.to_lowercase();
    if let Some(u) = st.find(
        "user_entity",
        &[("realm_id", realm_id), ("username", &lower)],
    ) {
        return Some(u.str("id").to_owned());
    }
    let component = enabled_components(st, realm_id, USER_STORAGE, USER_MAP)
        .into_iter()
        .next()?;
    crate::providers::custom_storage::map_contains(&lower).then(|| keycloak_id(&component, &lower))
}

// ---------------------------------------------------------------------------------------------------------------
// Consents.

/// The consent tables of a user: the local ones, or the federated storage's.
struct Tables {
    consent: &'static str,
    scope: &'static str,
}

fn tables(user: &str) -> Tables {
    match storage_id(user) {
        None => Tables {
            consent: "user_consent",
            scope: "user_consent_client_scope",
        },
        Some(_) => Tables {
            consent: "fed_user_consent",
            scope: "fed_user_consent_cl_scope",
        },
    }
}

/// A `UserConsentModel` as the store reads it back.
#[derive(Debug, Clone)]
struct Consent {
    /// The client (`getClient().getId()`); `None` when the federated store's client is gone.
    client: Option<String>,
    created: Option<i64>,
    last_updated: Option<i64>,
    /// The granted client scopes still found in the realm, by id.
    scopes: Vec<String>,
}

/// The stored client id columns of a consent to `client`: `(client_id, client_storage_provider, external_client_id)`.
fn client_columns(client: &str) -> [(&'static str, Value); 3] {
    match storage_id(client) {
        None => [
            ("client_id", json!(client)),
            ("client_storage_provider", Value::Null),
            ("external_client_id", Value::Null),
        ],
        Some((provider, external)) => [
            ("client_id", Value::Null),
            ("client_storage_provider", json!(provider)),
            ("external_client_id", json!(external)),
        ],
    }
}

/// `getGrantedConsentEntity(userId, clientId)`: the consent row's index.
fn consent_row(st: &Staging, user: &str, client: &str) -> Result<Option<usize>, Stop> {
    let t = tables(user);
    let matches = |r: &crate::realm::Row| {
        r.str("user_id") == user
            && match storage_id(client) {
                None => r.opt("client_id") == Some(client),
                Some((provider, external)) => {
                    r.opt("client_storage_provider") == Some(provider)
                        && r.opt("external_client_id") == Some(external)
                }
            }
    };
    let found: Vec<usize> = st
        .rows(t.consent)
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r))
        .map(|(i, _)| i)
        .collect();
    match found.as_slice() {
        [] => Ok(None),
        [i] => Ok(Some(*i)),
        _ => Err(Stop::Server(format!(
            "ModelException: More results found for user [{user}] and client [{client}]"
        ))),
    }
}

fn scope_ids(st: &Staging, user: &str, consent_id: &str) -> Vec<String> {
    st.rows(tables(user).scope)
        .iter()
        .filter(|r| r.str("user_consent_id") == consent_id)
        .map(|r| r.str("scope_id").to_owned())
        .collect()
}

/// `toConsentModel(realm, entity)`: the local store fails on a client that is gone (`ModelException`), the federated
/// one keeps a null client.
fn to_model(st: &Staging, realm_id: &str, user: &str, index: usize) -> Result<Consent, Stop> {
    let t = tables(user);
    let row = &st.rows(t.consent)[index];
    let client_id = match row.opt("client_id") {
        Some(c) => c.to_owned(),
        None => keycloak_id(
            row.str("client_storage_provider"),
            row.str("external_client_id"),
        ),
    };
    let client = client_by_id(st, realm_id, &client_id);
    if client.is_none() && storage_id(user).is_none() {
        return Err(Stop::Server(format!(
            "ModelException: Client with id {client_id} is not available"
        )));
    }
    let id = row.str("id").to_owned();
    let created = row.value("created_date").as_i64();
    let last_updated = row.value("last_updated_date").as_i64();
    let scopes = scope_ids(st, user, &id)
        .into_iter()
        .filter(|s| {
            st.find("client_scope", &[("realm_id", realm_id), ("id", s)])
                .is_some()
                || client_by_id(st, realm_id, s).is_some()
        })
        .collect();
    Ok(Consent {
        client,
        created,
        last_updated,
        scopes,
    })
}

/// `UserConsentManager.getConsentByClient(session, realm, user, clientInternalId)`.
fn consent_by_client(
    st: &Staging,
    realm_id: &str,
    user: &str,
    client: &str,
) -> Result<Option<Consent>, Stop> {
    match consent_row(st, user, client)? {
        None => Ok(None),
        Some(i) => Ok(Some(to_model(st, realm_id, user, i)?)),
    }
}

/// `UserConsentManager.getConsentsStream(session, realm, user)`, in stored order.
fn consents(st: &Staging, realm_id: &str, user: &str) -> Result<Vec<Consent>, Stop> {
    let indexes: Vec<usize> = st
        .rows(tables(user).consent)
        .iter()
        .enumerate()
        .filter(|(_, r)| r.str("user_id") == user)
        .map(|(i, _)| i)
        .collect();
    indexes
        .into_iter()
        .map(|i| to_model(st, realm_id, user, i))
        .collect()
}

/// `updateGrantedConsentEntity`: the granted scopes made `scopes`, the last update now.
fn update_granted(st: &mut Staging, user: &str, index: usize, scopes: &[String]) {
    let t = tables(user);
    let consent_id = st.rows(t.consent)[index].str("id").to_owned();
    let granted = scope_ids(st, user, &consent_id);
    for s in scopes {
        if !granted.contains(s) {
            st.insert(
                t.scope,
                vec![
                    ("user_consent_id", json!(consent_id)),
                    ("scope_id", json!(s)),
                ],
            );
        }
    }
    for s in granted.iter().filter(|g| !scopes.contains(g)) {
        if let Some(i) = st.position(t.scope, |r| {
            r.str("user_consent_id") == consent_id && r.str("scope_id") == s
        }) {
            st.remove(t.scope, i);
        }
    }
    st.set(
        t.consent,
        index,
        "last_updated_date",
        json!(crate::clock::current_time_millis()),
    );
}

/// `UserConsentManager.addConsent(session, realm, user, consent)`.
fn add_consent(
    st: &mut Staging,
    realm_id: &str,
    user: &str,
    client: &str,
    scopes: &[String],
) -> Result<(), Stop> {
    let now = crate::clock::current_time_millis();
    let id = crate::crypto::uuid_v4();
    let [c, p, e] = client_columns(client);
    let index = match storage_id(user) {
        None => {
            if consent_row(st, user, client)?.is_some() {
                // The unique constraint `uk_local_consent` / `uk_external_consent` at the flush.
                return Err(Stop::Server(format!(
                    "ModelDuplicateException: consent of {user} to {client}"
                )));
            }
            st.insert(
                "user_consent",
                vec![
                    ("id", json!(id)),
                    c,
                    ("user_id", json!(user)),
                    ("created_date", json!(now)),
                    ("last_updated_date", json!(now)),
                    p,
                    e,
                ],
            )
        }
        Some((provider, _)) => {
            create_index(st, realm_id, user);
            if consent_row(st, user, client)?.is_some() {
                return Err(Stop::Server(format!(
                    "ModelDuplicateException: Consent already exists for client [{client}] and user [{user}]"
                )));
            }
            st.insert(
                "fed_user_consent",
                vec![
                    ("id", json!(id)),
                    c,
                    ("user_id", json!(user)),
                    ("realm_id", json!(realm_id)),
                    ("storage_provider_id", json!(provider)),
                    ("created_date", json!(now)),
                    ("last_updated_date", json!(now)),
                    p,
                    e,
                ],
            )
        }
    };
    update_granted(st, user, index, scopes);
    Ok(())
}

/// `JpaUserFederatedStorageProvider.createIndex(realm, userId)`.
fn create_index(st: &mut Staging, realm_id: &str, user: &str) {
    if st.find("federated_user", &[("id", user)]).is_none() {
        let provider = storage_id(user).map(|(p, _)| p.to_owned());
        st.insert(
            "federated_user",
            vec![
                ("id", json!(user)),
                ("storage_provider_id", json!(provider)),
                ("realm_id", json!(realm_id)),
            ],
        );
    }
}

/// `UserConsentManager.updateConsent`: false where the store throws `ModelException` ("Consent not found ...").
fn update_consent(
    st: &mut Staging,
    realm_id: &str,
    user: &str,
    client: &str,
    scopes: &[String],
) -> Result<bool, Stop> {
    if storage_id(user).is_some() {
        create_index(st, realm_id, user);
    }
    match consent_row(st, user, client)? {
        None => Ok(false),
        Some(i) => {
            update_granted(st, user, i, scopes);
            Ok(true)
        }
    }
}

/// `UserConsentManager.revokeConsentForClient`: the consent and its scopes.
fn revoke(st: &mut Staging, user: &str, client: &str) -> Result<bool, Stop> {
    let Some(i) = consent_row(st, user, client)? else {
        return Ok(false);
    };
    let t = tables(user);
    let id = st.rows(t.consent)[i].str("id").to_owned();
    while let Some(j) = st.position(t.scope, |r| r.str("user_consent_id") == id) {
        st.remove(t.scope, j);
    }
    st.remove(t.consent, i);
    Ok(true)
}

// ---------------------------------------------------------------------------------------------------------------
// The lifecycle lambdas.

/// Runs a recognised `before` / `after` lambda, as `java_setup::run` answers.
pub async fn lifecycle(l: Lifecycle) -> Result<Answer, String> {
    let r = match l {
        Lifecycle::SetupEnv(v) => setup_env(v).await,
        Lifecycle::After(v) => after(v).await,
    };
    match r {
        Ok(()) => Ok(Answer::Nothing),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Duplicate) => Err("ModelDuplicateException".into()),
        Err(Stop::Server(e)) => Err(e),
    }
}

/// `setupEnv(session)`: one job creating realm `original` and its clients, scopes, users, consents and the hardcoded
/// client storage (and, with storage, the user map storage first).
async fn setup_env(v: Variant) -> Result<(), Stop> {
    // `new RealmManager(currentSession).createRealm("original")`.
    if crate::realm::realm(ORIGINAL).is_some() {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: realm {ORIGINAL}"
        )));
    }
    let realm_id = crate::crypto::uuid_v4();
    let tables = crate::realm::template::new_realm(ORIGINAL, &realm_id, &super::resolve)?;
    let mut st = Staging::new(tables);
    let r = realm_id.as_str();

    if v == Variant::Federated {
        add_component(
            &mut st,
            r,
            Some("memory"),
            USER_MAP,
            USER_STORAGE,
            &[("priority", "0"), ("importEnabled", "false")],
        );
    }
    let foo_client = super::add_client(&mut st, r, None, "foo-client")?;
    let bar_client = super::add_client(&mut st, r, None, "bar-client")?;
    let foo_scope = add_client_scope(&mut st, r, "foo", Some(OIDC));
    // `barScope` is created, and `fooScope.setProtocol(...)` called a second time.
    let bar_scope = add_client_scope(&mut st, r, "bar", None);
    let john = add_user(&mut st, r, "john")?;
    let mary = add_user(&mut st, r, "mary")?;

    add_consent(
        &mut st,
        r,
        &john,
        &foo_client,
        std::slice::from_ref(&foo_scope),
    )?;
    // Update should fail as grant doesn't yet exists
    if update_consent(
        &mut st,
        r,
        &john,
        &bar_client,
        std::slice::from_ref(&bar_scope),
    )? {
        return Err(Thrown::AssertionFailed("Not expected to end here".into()).into());
    }
    add_consent(
        &mut st,
        r,
        &john,
        &bar_client,
        std::slice::from_ref(&bar_scope),
    )?;
    add_consent(
        &mut st,
        r,
        &mary,
        &foo_client,
        std::slice::from_ref(&foo_scope),
    )?;

    let storage = add_component(
        &mut st,
        r,
        None,
        HARDCODED,
        CLIENT_STORAGE,
        &[
            ("client_id", "hardcoded-client"),
            ("redirect_uri", "http://localhost:8081/*"),
            ("consent", "true"),
        ],
    );
    STATICS.lock().unwrap().client_storage[slot(v)] = Some(storage);
    let hardcoded = client_by_client_id(&st, r, "hardcoded-client");
    junit::assert_not_null(hardcoded.is_some(), None)?;
    add_consent(&mut st, r, &mary, &deref(hardcoded)?, &[])?;
    if v == Variant::Local {
        STATICS.lock().unwrap().realm_id = Some(realm_id.clone());
    }

    let (tables, inserts) = st.finish();
    store::backend().insert_tables(&tables, &inserts).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// The realm the bodies and the `after` lambda look up: `getRealm(realmId)` or `getRealmByName("original")`.
fn realm(v: Variant) -> Option<Arc<Realm>> {
    match v {
        Variant::Local => {
            let id = STATICS.lock().unwrap().realm_id.clone();
            id.and_then(|id| crate::realm::realm_by_id(&id))
        }
        Variant::Federated => crate::realm::realm(ORIGINAL),
    }
}

/// `UserStorageManager.removeUser(realm, user)`: a local user through the local store; a federated one through the
/// federated storage's `preRemove(realm, user)` and the provider (`UserMapStorage.removeUser`, edit mode `UNSYNCED`).
async fn remove_user(realm: &Realm, user: &str, username: &str) -> Result<(), Stop> {
    if storage_id(user).is_none() {
        return super::remove_user(realm, user).await;
    }
    let consents: Vec<String> = store::backend()
        .select(
            "fed_user_consent",
            &[("user_id", json!(user)), ("realm_id", json!(realm.id))],
        )
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let by_user = |table: &'static str| Write::Delete {
        table,
        key: vec![("user_id", json!(user)), ("realm_id", json!(realm.id))],
    };
    commit(&[
        by_user("broker_link"),
        by_user("fed_user_attribute"),
        Write::DeleteIn {
            table: "fed_user_consent_cl_scope",
            column: "user_consent_id",
            values: consents,
        },
        by_user("fed_user_consent"),
        by_user("fed_user_credential"),
        by_user("fed_user_group_membership"),
        by_user("fed_user_required_action"),
        by_user("fed_user_role_mapping"),
        Write::Delete {
            table: "federated_user",
            key: vec![("id", json!(user)), ("realm_id", json!(realm.id))],
        },
    ])
    .await?;
    let message = format!(
        "User '{username}' can't be deleted in LDAP as editMode is 'UNSYNCED'. Deleting user just from Keycloak DB, \
         but he will be re-imported from LDAP again once searched in Keycloak"
    );
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.testsuite.federation.UserMapStorage",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &message,
    });
    crate::providers::custom_storage::map_remove(username);
    Ok(())
}

/// `after()`'s lambda.
async fn after(v: Variant) -> Result<(), Stop> {
    let Some(realm) = realm(v) else {
        return Ok(());
    };
    let st = load(&realm).await?;
    let found: Vec<(String, &str)> = ["user", "user1", "user2", "user3"]
        .into_iter()
        .filter_map(|name| user_by_username(&st, &realm.id, name).map(|id| (id, name)))
        .collect();
    for (id, name) in found {
        remove_user(&realm, &id, name).await?;
    }
    let realm = deref(crate::realm::realm_by_id(&realm.id))?;
    super::remove_realm(&realm).await
}

// ---------------------------------------------------------------------------------------------------------------
// The bodies.

/// One job's realm (the realm dereferenced as the body's first model call does) and its rows.
async fn open(v: Variant) -> Result<(Arc<Realm>, Staging), Stop> {
    let realm = deref(realm(v))?;
    let st = load(&realm).await?;
    Ok((realm, st))
}

/// `isClientScopeGranted(realm, scopeName, consent)`.
fn granted(st: &Staging, realm_id: &str, name: &str, consent: &Consent) -> Result<bool, Stop> {
    let scope = deref(client_scope_by_name(st, realm_id, name))?;
    Ok(consent.scopes.contains(&scope))
}

/// `assertNull(consent)`: the consent's `toString()` is `Object`'s, which carries an identity hash.
fn assert_no_consent(consent: Option<Consent>) -> Result<(), Stop> {
    let shown = consent.map(|_| "org.keycloak.models.UserConsentModel".to_owned());
    Ok(junit::assert_null(shown.as_deref(), None)?)
}

fn assert_dates_set(c: &Consent) -> Result<(), Stop> {
    junit::assert_not_null(c.created.is_some(), Some("Created Date should be set"))?;
    Ok(junit::assert_not_null(
        c.last_updated.is_some(),
        Some("Last Updated Date should be set"),
    )?)
}

pub(super) async fn body(v: Variant, b: Body) -> Result<(), Stop> {
    match b {
        Body::Basic => boxed(|| basic(v)).await,
        Body::GetAll => boxed(|| get_all(v)).await,
        Body::UpdateWithClientScopeRemoval => boxed(|| update_with_client_scope_removal(v)).await,
        Body::Revoke => boxed(|| revoke_test(v)).await,
        Body::DeleteUser => boxed(|| delete_user(v)).await,
        Body::DeleteClientScope => boxed(|| delete_client_scope(v)).await,
        Body::DeleteClient => boxed(|| delete_client(v)).await,
        Body::DeleteClientStorage => boxed(|| delete_client_storage(v)).await,
    }
}

async fn basic(v: Variant) -> Result<(), Stop> {
    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    let bar = deref(client_by_client_id(&st, r, "bar-client"))?;
    let john = deref(user_by_username(&st, r, "john"))?;
    let mary = deref(user_by_username(&st, r, "mary"))?;

    for (user, client, scope) in [
        (&john, &foo, "foo"),
        (&john, &bar, "bar"),
        (&mary, &foo, "foo"),
    ] {
        let c = deref(consent_by_client(&st, r, user, client)?)?;
        junit::assert_equals(1, c.scopes.len(), None)?;
        junit::assert_true(granted(&st, r, scope, &c)?, None)?;
        assert_dates_set(&c)?;
    }

    let hardcoded = client_by_client_id(&st, r, "hardcoded-client");
    let hardcoded = deref(hardcoded)?;
    let c = deref(consent_by_client(&st, r, &mary, &hardcoded)?)?;
    junit::assert_equals(0, c.scopes.len(), None)?;
    assert_dates_set(&c)?;

    assert_no_consent(consent_by_client(&st, r, &mary, &bar)?)?;
    assert_no_consent(consent_by_client(&st, r, &john, &hardcoded)?)
}

async fn get_all(v: Variant) -> Result<(), Stop> {
    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    let john = deref(user_by_username(&st, r, "john"))?;
    let mary = deref(user_by_username(&st, r, "mary"))?;
    junit::assert_equals(2, consents(&st, r, &john)?.len(), None)?;

    let hardcoded = client_by_client_id(&st, r, "hardcoded-client");
    let mary_consents = consents(&st, r, &mary)?;
    junit::assert_equals(2, mary_consents.len(), None)?;
    let (mut mary_consent, mut mary_hardcoded) = (&mary_consents[0], &mary_consents[1]);
    if deref(mary_consents[0].client.as_ref())? == &deref(hardcoded.clone())? {
        mary_consent = &mary_consents[1];
        mary_hardcoded = &mary_consents[0];
    }
    junit::assert_equals_str(
        Some(deref(mary_consent.client.as_deref())?),
        Some(&foo),
        None,
    )?;
    junit::assert_equals(1, mary_consent.scopes.len(), None)?;
    junit::assert_true(granted(&st, r, "foo", mary_consent)?, None)?;

    junit::assert_equals_str(
        Some(deref(mary_hardcoded.client.as_deref())?),
        Some(&deref(hardcoded)?),
        None,
    )?;
    Ok(junit::assert_equals(0, mary_hardcoded.scopes.len(), None)?)
}

async fn update_with_client_scope_removal(v: Variant) -> Result<(), Stop> {
    let (realm, mut st) = open(v).await?;
    let r = realm.id.clone();
    let foo = deref(client_by_client_id(&st, &r, "foo-client"))?;
    let john = deref(user_by_username(&st, &r, "john"))?;
    let consent = deref(consent_by_client(&st, &r, &john, &foo)?)?;
    junit::assert_equals(1, consent.scopes.len(), None)?;
    // Remove foo protocol mapper from johnConsent
    let foo_scope = client_scope_by_name(&st, &r, "foo");
    let remaining: Vec<String> = consent
        .scopes
        .iter()
        .filter(|s| Some(*s) != foo_scope.as_ref())
        .cloned()
        .collect();
    if !update_consent(&mut st, &r, &john, &foo, &remaining)? {
        return Err(Stop::Server(format!(
            "ModelException: Consent not found for client [{foo}] and user [{john}]"
        )));
    }
    commit_job(st).await?;

    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    let john = deref(user_by_username(&st, r, "john"))?;
    let consent = deref(consent_by_client(&st, r, &john, &foo)?)?;
    junit::assert_equals(0, consent.scopes.len(), None)?;
    let (created, updated) = (deref(consent.created)?, deref(consent.last_updated)?);
    Ok(junit::assert_true(
        created < updated,
        Some("Created date should be less than last updated date"),
    )?)
}

async fn revoke_test(v: Variant) -> Result<(), Stop> {
    let (realm, mut st) = open(v).await?;
    let r = realm.id.clone();
    let foo = deref(client_by_client_id(&st, &r, "foo-client"))?;
    let john = deref(user_by_username(&st, &r, "john"))?;
    let mary = deref(user_by_username(&st, &r, "mary"))?;
    revoke(&mut st, &john, &foo)?;
    let hardcoded = deref(client_by_client_id(&st, &r, "hardcoded-client"))?;
    revoke(&mut st, &mary, &hardcoded)?;
    commit_job(st).await?;

    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    let hardcoded = client_by_client_id(&st, r, "hardcoded-client");
    let john = deref(user_by_username(&st, r, "john"))?;
    assert_no_consent(consent_by_client(&st, r, &john, &foo)?)?;
    let mary = deref(user_by_username(&st, r, "mary"))?;
    assert_no_consent(consent_by_client(&st, r, &mary, &deref(hardcoded)?)?)
}

async fn delete_user(v: Variant) -> Result<(), Stop> {
    // Validate user deleted without any referential constraint errors
    let (realm, st) = open(v).await?;
    for name in ["john", "mary"] {
        // `removeUser(realm, null)` dereferences the user.
        let user = deref(user_by_username(&st, &realm.id, name))?;
        remove_user(&realm, &user, name).await?;
    }
    Ok(())
}

async fn delete_client_scope(v: Variant) -> Result<(), Stop> {
    let (realm, st) = open(v).await?;
    let foo_scope = deref(client_scope_by_name(&st, &realm.id, "foo"))?;
    super::remove_client_scope(&realm.name, &foo_scope).await?;

    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    let john = deref(user_by_username(&st, r, "john"))?;
    let consent = deref(consent_by_client(&st, r, &john, &foo)?)?;
    Ok(junit::assert_equals(0, consent.scopes.len(), None)?)
}

async fn delete_client(v: Variant) -> Result<(), Stop> {
    let (realm, st) = open(v).await?;
    let bar = deref(client_by_client_id(&st, &realm.id, "bar-client"))?;
    super::remove_client(&realm.name, &bar).await?;

    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    let foo = deref(client_by_client_id(&st, r, "foo-client"))?;
    junit::assert_null(client_by_client_id(&st, r, "bar-client").as_deref(), None)?;
    let john = deref(user_by_username(&st, r, "john"))?;
    let consent = deref(consent_by_client(&st, r, &john, &foo)?)?;
    junit::assert_equals(1, consent.scopes.len(), None)?;
    junit::assert_true(granted(&st, r, "foo", &consent)?, None)?;
    assert_no_consent(consent_by_client(&st, r, &john, &bar)?)
}

async fn delete_client_storage(v: Variant) -> Result<(), Stop> {
    let (realm, mut st) = open(v).await?;
    // `realm.removeComponent(clientStorageComponent)`: `null` (no `setupEnv` ran) is dereferenced.
    let component = deref(STATICS.lock().unwrap().client_storage[slot(v)].clone())?;
    remove_client_storage(&mut st, &realm.id, &component);
    commit_job(st).await?;

    let (realm, st) = open(v).await?;
    let r = realm.id.as_str();
    junit::assert_null(
        client_by_client_id(&st, r, "hardcoded-client").as_deref(),
        None,
    )?;
    let mary = deref(user_by_username(&st, r, "mary"))?;
    Ok(junit::assert_equals(
        1,
        consents(&st, r, &mary)?.len(),
        None,
    )?)
}

/// `RealmAdapter.removeComponent(component)` of a client storage component: `UserStorageManager.preRemove(realm,
/// component)` (the local and federated consents to its clients), then the component, its children and their
/// configuration.
fn remove_client_storage(st: &mut Staging, realm_id: &str, component: &str) {
    if st.find("component", &[("id", component)]).is_none() {
        return;
    }
    for t in [
        tables("local"),
        Tables {
            consent: "fed_user_consent",
            scope: "fed_user_consent_cl_scope",
        },
    ] {
        let ids: Vec<String> = st
            .rows(t.consent)
            .iter()
            .filter(|r| r.opt("client_storage_provider") == Some(component))
            .map(|r| r.str("id").to_owned())
            .collect();
        for id in &ids {
            while let Some(j) = st.position(t.scope, |r| r.str("user_consent_id") == id) {
                st.remove(t.scope, j);
            }
            if let Some(j) = st.position(t.consent, |r| r.str("id") == id) {
                st.remove(t.consent, j);
            }
        }
    }
    let mut doomed = vec![component.to_owned()];
    doomed.extend(
        st.rows("component")
            .iter()
            .filter(|r| r.str("realm_id") == realm_id && r.opt("parent_id") == Some(component))
            .map(|r| r.str("id").to_owned()),
    );
    for c in &doomed {
        while let Some(j) = st.position("component_config", |r| r.str("component_id") == c) {
            st.remove("component_config", j);
        }
        if let Some(j) = st.position("component", |r| r.str("id") == c) {
            st.remove("component", j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::Table;

    fn staging() -> Staging {
        let t = |name: &str| Table {
            name: name.into(),
            columns: Vec::new(),
            rows: Vec::new(),
        };
        Staging::new(crate::realm::Tables(vec![
            t("client"),
            t("client_scope"),
            t("component"),
            t("component_config"),
            t("user_entity"),
        ]))
    }

    #[test]
    fn storage_ids_split_as_storage_id_does() {
        assert_eq!(
            storage_id("f:abc:hardcoded-client"),
            Some(("abc", "hardcoded-client"))
        );
        assert_eq!(storage_id("f:abc:x:y"), Some(("abc", "x:y")));
        assert_eq!(storage_id("8d1f-local"), None);
    }

    #[test]
    fn the_hardcoded_client_storage_serves_its_client_until_removed() {
        let mut st = staging();
        let comp = add_component(
            &mut st,
            "r",
            None,
            HARDCODED,
            CLIENT_STORAGE,
            &[("client_id", "hardcoded-client"), ("consent", "true")],
        );
        let id = client_by_client_id(&st, "r", "hardcoded-client").unwrap();
        assert_eq!(id, format!("f:{comp}:hardcoded-client"));
        assert_eq!(client_by_id(&st, "r", &id), Some(id.clone()));
        assert_eq!(client_by_client_id(&st, "r", "other"), None);
        assert_eq!(client_by_id(&st, "r", &format!("f:{comp}:other")), None);
        assert_eq!(
            client_by_client_id(&st, "elsewhere", "hardcoded-client"),
            None
        );

        // A consent of a local user to it keeps the component and external id; removing the component drops it.
        add_consent(&mut st, "r", "u1", &id, &[]).unwrap();
        let row = &st.rows("user_consent")[0];
        assert_eq!(row.opt("client_id"), None);
        assert_eq!(row.opt("client_storage_provider"), Some(comp.as_str()));
        assert_eq!(row.opt("external_client_id"), Some("hardcoded-client"));
        remove_client_storage(&mut st, "r", &comp);
        assert_eq!(client_by_client_id(&st, "r", "hardcoded-client"), None);
        assert!(st.rows("user_consent").is_empty());
        assert!(st.rows("component_config").is_empty());
    }

    #[test]
    fn user_map_storage_users_are_federated_and_their_consents_go_to_federated_storage() {
        let mut st = staging();
        let comp = add_component(
            &mut st,
            "r",
            Some("memory"),
            USER_MAP,
            USER_STORAGE,
            &[("priority", "0"), ("importEnabled", "false")],
        );
        let client = super::super::add_client(&mut st, "r", None, "foo-client").unwrap();
        let scope = add_client_scope(&mut st, "r", "foo", Some(OIDC));
        let user = add_user(&mut st, "r", "Consent-Unit-User").unwrap();
        assert_eq!(user, format!("f:{comp}:consent-unit-user"));
        assert_eq!(
            user_by_username(&st, "r", "CONSENT-unit-user"),
            Some(user.clone())
        );
        assert!(st.rows("user_entity").is_empty());

        assert!(!update_consent(&mut st, "r", &user, &client, &[]).unwrap());
        add_consent(&mut st, "r", &user, &client, std::slice::from_ref(&scope)).unwrap();
        assert!(add_consent(&mut st, "r", &user, &client, &[]).is_err());
        assert_eq!(st.rows("federated_user").len(), 1);
        let row = &st.rows("fed_user_consent")[0];
        assert_eq!(row.opt("storage_provider_id"), Some(comp.as_str()));
        assert_eq!(row.opt("realm_id"), Some("r"));
        let consent = consent_by_client(&st, "r", &user, &client)
            .unwrap()
            .unwrap();
        assert_eq!(consent.scopes, vec![scope.clone()]);
        assert!(granted(&st, "r", "foo", &consent).unwrap());

        assert!(update_consent(&mut st, "r", &user, &client, &[]).unwrap());
        assert!(st.rows("fed_user_consent_cl_scope").is_empty());
        assert!(revoke(&mut st, &user, &client).unwrap());
        assert!(
            consent_by_client(&st, "r", &user, &client)
                .unwrap()
                .is_none()
        );
        crate::providers::custom_storage::map_remove("consent-unit-user");
    }

    #[test]
    fn a_local_consent_to_a_vanished_client_fails_a_federated_one_keeps_a_null_client() {
        let mut st = staging();
        add_consent(&mut st, "r", "local-user", "gone-client", &[]).unwrap();
        assert!(matches!(
            consent_by_client(&st, "r", "local-user", "gone-client"),
            Err(Stop::Server(m)) if m.contains("Client with id gone-client is not available")
        ));
        add_consent(&mut st, "r", "f:c:fed-user", "gone-client", &[]).unwrap();
        let c = consent_by_client(&st, "r", "f:c:fed-user", "gone-client")
            .unwrap()
            .unwrap();
        assert_eq!(c.client, None);
        assert_eq!(consents(&st, "r", "f:c:fed-user").unwrap().len(), 1);
    }
}
