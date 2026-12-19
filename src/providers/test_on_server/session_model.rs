//! `UserSessionProviderTest`'s and `UserSessionProviderOfflineTest`'s `@TestOnServer` bodies (keycloak-tests-base
//! 26.5.3, `org/keycloak/tests/model/`), over a user session model kept as Keycloak 26.5.3 keeps it with persistent user
//! sessions on (the default): the `OFFLINE_USER_SESSION` / `OFFLINE_CLIENT_SESSION` rows (`src/oidc/session.rs`).
//!
//! A [`Job`] is one `KeycloakSession`: the sessions it reads are loaded from the rows, its changes stay in the job (later
//! reads of the same job see them, as `sessionTx.get` does) and are written at its commit, as `JpaChangesPerformer`
//! writes them: inserted rows for created sessions (`DATA` as `PersistentUserSessionAdapter` /
//! `PersistentAuthenticatedClientSessionAdapter` serialize it, Jackson `NON_NULL`, notes in key order),
//! updated rows (next `VERSION`) for changed ones, deleted rows for removed ones. `TRANSIENT` sessions never reach the
//! rows. Queries over many sessions (`getUserSessionsStream`, counts) read the rows, as the persister's queries do, and
//! see each listed session as the job holds it.
//!
//! What only the Infinispan cache holds is taken from the user: `getLoginUsername()` of an online session is the cache
//! entry's (the rows do not keep it); every body logs its users in by their own username, so the model answers the
//! user's username. Client session ids (`getId()`) are the cache entry's; the model derives one from the user session
//! and client ids, stable across jobs as the cache entry is.
//!
//! `InfinispanTimeUtil.enableTestingTimeService` (`testRemoveUserSessionsByExpired*`) makes Infinispan's own expiry
//! follow `Time`'s offset; the bodies' outcome rests on `UserSessionPersisterProvider.removeExpired` over the rows, which
//! reads `Time` (`crate::clock`), so the time service has no other observable effect here and both bodies are ported.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};

use super::super::run_on_server::{Thrown, hamcrest, junit};
use super::{Stop, boxed, deref};
use crate::realm::Realm;
use crate::store::{self, Write};

const TEST: &str = "test";
const FORM: &str = "form";

/// A `UserSessionProviderTest` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    CreateSessions,
    UpdateSession,
    UpdateSessionInSameTransaction,
    RestartSession,
    CreateClientSession,
    UpdateClientSession,
    UpdateClientSessionWithGetByClientId,
    UpdateClientSessionInSameTransaction,
    GetUserSessions,
    RemoveUserSessionsByUser,
    RemoveUserSession,
    RemoveUserSessionsByRealm,
    OnClientRemoved,
    RemoveUserSessionsByExpired,
    TransientUserSession,
    RemoveUserSessionsByExpiredRememberMe,
    RemovingExpiredSession,
    GetByClient,
    GetByClientPaginated,
    CreateAndGetInSameTransaction,
    AuthenticatedClientSessions,
}

/// A `UserSessionProviderOfflineTest` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offline {
    OfflineSessionsCrud,
    OnRealmRemoved,
    OnClientRemoved,
    OnUserRemoved,
}

pub(super) async fn body(b: Body) -> Result<(), Stop> {
    match b {
        Body::CreateSessions => boxed(test_create_sessions).await,
        Body::UpdateSession | Body::UpdateSessionInSameTransaction => {
            boxed(test_update_session).await
        }
        Body::RestartSession => boxed(test_restart_session).await,
        Body::CreateClientSession => boxed(test_create_client_session).await,
        Body::UpdateClientSession => boxed(|| test_update_client_session(false)).await,
        Body::UpdateClientSessionWithGetByClientId => {
            boxed(|| test_update_client_session(true)).await
        }
        Body::UpdateClientSessionInSameTransaction => {
            boxed(test_update_client_session_in_same_transaction).await
        }
        Body::GetUserSessions => boxed(test_get_user_sessions).await,
        Body::RemoveUserSessionsByUser => boxed(test_remove_user_sessions_by_user).await,
        Body::RemoveUserSession => boxed(test_remove_user_session).await,
        Body::RemoveUserSessionsByRealm => boxed(test_remove_user_sessions_by_realm).await,
        Body::OnClientRemoved => boxed(test_on_client_removed).await,
        Body::RemoveUserSessionsByExpired => {
            boxed(|| with_offset_reset(test_remove_by_expired())).await
        }
        Body::TransientUserSession => boxed(test_transient_user_session).await,
        Body::RemoveUserSessionsByExpiredRememberMe => {
            boxed(test_remove_by_expired_remember_me).await
        }
        Body::RemovingExpiredSession => {
            boxed(|| with_offset_reset(test_removing_expired_session())).await
        }
        Body::GetByClient => boxed(test_get_by_client).await,
        Body::GetByClientPaginated => {
            boxed(|| with_offset_reset(test_get_by_client_paginated())).await
        }
        Body::CreateAndGetInSameTransaction => boxed(test_create_and_get_in_same_transaction).await,
        Body::AuthenticatedClientSessions => boxed(test_authenticated_client_sessions).await,
    }
}

pub(super) async fn offline_body(b: Offline) -> Result<(), Stop> {
    match b {
        Offline::OfflineSessionsCrud => boxed(offline_sessions_crud).await,
        Offline::OnRealmRemoved => boxed(offline_on_realm_removed).await,
        Offline::OnClientRemoved => boxed(offline_on_client_removed).await,
        Offline::OnUserRemoved => boxed(offline_on_user_removed).await,
    }
}

/// `try { ... } finally { Time.setOffset(0); }`.
async fn with_offset_reset(
    f: impl std::future::Future<Output = Result<(), Stop>>,
) -> Result<(), Stop> {
    let r = f.await;
    crate::clock::set_offset(0);
    r
}

fn now() -> i64 {
    crate::clock::current_time()
}

// ---------------------------------------------------------------------------------------------------------------
// The model.

pub type Notes = BTreeMap<String, String>;

/// `AuthenticatedClientSessionModel.STARTED_AT_NOTE` and friends.
const STARTED_AT: &str = "startedAt";
const USER_SESSION_STARTED_AT: &str = "userSessionStartedAt";
const USER_SESSION_REMEMBER_ME: &str = "userSessionRememberMe";
const CLIENT_ID_NOTE: &str = "clientId";

/// An authenticated client session.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientSession {
    /// The client's internal id.
    pub client_id: String,
    pub timestamp: i64,
    pub redirect_uri: Option<String>,
    pub action: Option<String>,
    /// `getProtocol()`: `PersistentClientSessionData.authMethod`.
    pub protocol: Option<String>,
    pub notes: Notes,
}

/// A user session.
#[derive(Debug, Clone, PartialEq)]
pub struct UserSession {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub ip_address: Option<String>,
    pub auth_method: Option<String>,
    pub remember_me: bool,
    pub started: i64,
    pub last_session_refresh: i64,
    /// `PersistentUserSessionData.started`: 0 unless the session was restarted (`setStarted`).
    pub data_started: i64,
    pub notes: Notes,
    pub state: Option<String>,
    pub broker_session_id: Option<String>,
    pub broker_user_id: Option<String>,
    pub offline: bool,
    /// The client sessions in creation order (a map by client upstream).
    pub clients: Vec<ClientSession>,
}

impl UserSession {
    pub fn client(&self, client_id: &str) -> Option<&ClientSession> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }

    fn client_mut(&mut self, client_id: &str) -> Option<&mut ClientSession> {
        self.clients.iter_mut().find(|c| c.client_id == client_id)
    }

    /// `setLastSessionRefresh`: only forward.
    pub fn set_last_session_refresh(&mut self, seconds: i64) {
        if seconds > self.last_session_refresh {
            self.last_session_refresh = seconds;
        }
    }

    /// `PersistentUserSessionData` as Jackson writes it (`NON_NULL`, field order).
    pub fn data(&self) -> String {
        let mut w = Json::default();
        w.opt_str("brokerSessionId", self.broker_session_id.as_deref());
        w.opt_str("brokerUserId", self.broker_user_id.as_deref());
        w.opt_str("ipAddress", self.ip_address.as_deref());
        w.opt_str("authMethod", self.auth_method.as_deref());
        w.raw(
            "rememberMe",
            if self.remember_me { "true" } else { "false" },
        );
        w.raw("started", &self.data_started.to_string());
        w.notes("notes", &self.notes);
        w.opt_str("state", self.state.as_deref());
        w.finish()
    }

    fn flag(&self) -> &'static str {
        if self.offline { "1" } else { "0" }
    }
}

impl ClientSession {
    /// A new client session at `time` (`PersistentUserSessionProvider.createClientSession`; `setClientId` also puts
    /// the `clientId` note, `AuthenticatedClientSessionEntity.java:114-117`).
    fn new(client_id: &str, user_session: &UserSession, time: i64) -> ClientSession {
        let mut notes = Notes::new();
        notes.insert(CLIENT_ID_NOTE.into(), client_id.to_owned());
        notes.insert(STARTED_AT.into(), time.to_string());
        notes.insert(
            USER_SESSION_STARTED_AT.into(),
            user_session.started.to_string(),
        );
        if user_session.remember_me {
            notes.insert(USER_SESSION_REMEMBER_ME.into(), "true".into());
        }
        ClientSession {
            client_id: client_id.to_owned(),
            timestamp: time,
            redirect_uri: None,
            action: None,
            protocol: None,
            notes,
        }
    }

    /// `getId()`: the cache entry's id, here derived from its key.
    pub fn id(&self, user_session_id: &str) -> String {
        format!("{user_session_id}.{}", self.client_id)
    }

    /// `setTimestamp`: only forward.
    pub fn set_timestamp(&mut self, timestamp: i64) {
        if timestamp > self.timestamp {
            self.timestamp = timestamp;
        }
    }

    /// `PersistentClientSessionData` as Jackson writes it (`NON_NULL`, field order).
    pub fn data(&self) -> String {
        let mut w = Json::default();
        w.opt_str("authMethod", self.protocol.as_deref());
        w.opt_str("redirectUri", self.redirect_uri.as_deref());
        w.notes("notes", &self.notes);
        w.opt_str("action", self.action.as_deref());
        w.finish()
    }
}

/// A JSON object written field by field.
#[derive(Default)]
struct Json(Vec<String>);

impl Json {
    fn raw(&mut self, name: &str, value: &str) {
        self.0
            .push(format!("{}:{value}", Value::String(name.into())));
    }

    fn opt_str(&mut self, name: &str, value: Option<&str>) {
        if let Some(v) = value {
            self.raw(name, &Value::String(v.into()).to_string());
        }
    }

    fn notes(&mut self, name: &str, notes: &Notes) {
        let entries: Vec<String> = notes
            .iter()
            .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), Value::String(v.clone())))
            .collect();
        self.raw(name, &format!("{{{}}}", entries.join(",")));
    }

    fn finish(self) -> String {
        format!("{{{}}}", self.0.join(","))
    }
}

fn int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

fn parsed(data: &Value) -> Value {
    data.as_str()
        .and_then(|d| serde_json::from_str(d).ok())
        .unwrap_or(Value::Null)
}

fn notes_of(data: &Value) -> Notes {
    data["notes"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

fn opt(data: &Value, name: &str) -> Option<String> {
    data[name].as_str().map(str::to_owned)
}

/// A session as its rows hold it, with the rows' versions.
#[derive(Debug, Clone)]
struct Loaded {
    session: UserSession,
    version: i64,
    client_versions: HashMap<String, i64>,
}

/// The user session `id` of the given flag as its rows hold it.
async fn load(id: &str, offline: bool) -> Result<Option<Loaded>, Stop> {
    let flag = if offline { "1" } else { "0" };
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let data = parsed(row.value("data"));
    let client_rows = store::backend()
        .select(
            "offline_client_session",
            &[
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?;
    let mut clients = Vec::new();
    let mut client_versions = HashMap::new();
    for c in client_rows.iter() {
        let cdata = parsed(c.value("data"));
        client_versions.insert(c.str("client_id").to_owned(), int(c.value("version")));
        clients.push(ClientSession {
            client_id: c.str("client_id").to_owned(),
            timestamp: int(c.value("timestamp")),
            redirect_uri: opt(&cdata, "redirectUri"),
            action: opt(&cdata, "action"),
            protocol: opt(&cdata, "authMethod"),
            notes: notes_of(&cdata),
        });
    }
    let remember_me = row.value("remember_me").as_bool().unwrap_or(false)
        || data["rememberMe"].as_bool().unwrap_or(false);
    Ok(Some(Loaded {
        session: UserSession {
            id: id.to_owned(),
            realm_id: row.str("realm_id").to_owned(),
            user_id: row.str("user_id").to_owned(),
            ip_address: opt(&data, "ipAddress"),
            auth_method: opt(&data, "authMethod"),
            remember_me,
            started: int(row.value("created_on")),
            last_session_refresh: int(row.value("last_session_refresh")),
            data_started: int(&data["started"]),
            notes: notes_of(&data),
            state: opt(&data, "state"),
            broker_session_id: opt(&data, "brokerSessionId"),
            broker_user_id: opt(&data, "brokerUserId"),
            offline,
            clients,
        },
        version: int(row.value("version")),
        client_versions,
    }))
}

type Key = (String, bool);

/// One `KeycloakSession`'s user sessions: what it loaded, what it holds now (`None`: removed), in first-touch order.
#[derive(Default)]
pub struct Job {
    loaded: HashMap<Key, Option<Loaded>>,
    current: HashMap<Key, Option<UserSession>>,
    transient: HashSet<String>,
    order: Vec<Key>,
}

impl Job {
    pub fn new() -> Job {
        Job::default()
    }

    async fn touch(&mut self, id: &str, offline: bool) -> Result<(), Stop> {
        let key = (id.to_owned(), offline);
        if !self.current.contains_key(&key) {
            let loaded = load(id, offline).await?;
            self.current
                .insert(key.clone(), loaded.as_ref().map(|l| l.session.clone()));
            self.loaded.insert(key.clone(), loaded);
            self.order.push(key);
        }
        Ok(())
    }

    /// `getUserSession(realm, id)` / `getOfflineUserSession(realm, id)`: the session as the job holds it, `None` when
    /// absent or of another realm. Client sessions of clients the realm no longer has are left out
    /// (`getAuthenticatedClientSessions`).
    pub(super) async fn get(
        &mut self,
        realm_id: &str,
        id: &str,
        offline: bool,
    ) -> Result<Option<UserSession>, Stop> {
        self.touch(id, offline).await?;
        let Some(Some(s)) = self.current.get(&(id.to_owned(), offline)) else {
            return Ok(None);
        };
        if s.realm_id != realm_id {
            return Ok(None);
        }
        let mut s = s.clone();
        if let Some(realm) = crate::realm::realm_by_id(realm_id) {
            s.clients
                .retain(|c| realm.client_by_id(&c.client_id).is_some());
        }
        Ok(Some(s))
    }

    /// Applies `f` to the session the job holds (loading it first); `false` when there is none.
    pub(super) async fn update(
        &mut self,
        id: &str,
        offline: bool,
        f: impl FnOnce(&mut UserSession),
    ) -> Result<bool, Stop> {
        self.touch(id, offline).await?;
        match self.current.get_mut(&(id.to_owned(), offline)) {
            Some(Some(s)) => {
                f(s);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// `createUserSession(id, realm, user, loginUsername, ipAddress, authMethod, rememberMe, brokerSessionId,
    /// brokerUserId, persistenceState)` at the current `Time`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_user_session(
        &mut self,
        id: Option<String>,
        realm_id: &str,
        user_id: &str,
        ip_address: &str,
        auth_method: &str,
        remember_me: bool,
        transient: bool,
    ) -> UserSession {
        let id = id.unwrap_or_else(|| crate::crypto::secure_id_b64(18));
        let time = now();
        let s = UserSession {
            id: id.clone(),
            realm_id: realm_id.to_owned(),
            user_id: user_id.to_owned(),
            ip_address: Some(ip_address.to_owned()),
            auth_method: Some(auth_method.to_owned()),
            remember_me,
            started: time,
            last_session_refresh: time,
            data_started: 0,
            notes: Notes::new(),
            state: None,
            broker_session_id: None,
            broker_user_id: None,
            offline: false,
            clients: Vec::new(),
        };
        let key = (id.clone(), false);
        if !self.current.contains_key(&key) {
            self.loaded.insert(key.clone(), None);
            self.order.push(key.clone());
        }
        self.current.insert(key, Some(s.clone()));
        if transient {
            self.transient.insert(id);
        }
        s
    }

    /// `createClientSession(realm, client, userSession)`: a new client session (replacing one of the same client).
    pub(super) async fn create_client_session(
        &mut self,
        user_session: &str,
        offline: bool,
        client_id: &str,
    ) -> Result<(), Stop> {
        let time = now();
        let found = self
            .update(user_session, offline, |s| {
                let c = ClientSession::new(client_id, s, time);
                s.clients.retain(|x| x.client_id != client_id);
                s.clients.push(c);
            })
            .await?;
        if found {
            Ok(())
        } else {
            Err(Stop::Thrown(Thrown::NullPointer))
        }
    }

    /// Applies `f` to a client session; `false` when the user session or the client session is missing.
    pub(super) async fn update_client(
        &mut self,
        user_session: &str,
        offline: bool,
        client_id: &str,
        f: impl FnOnce(&mut ClientSession),
    ) -> Result<bool, Stop> {
        let mut done = false;
        self.update(user_session, offline, |s| {
            if let Some(c) = s.client_mut(client_id) {
                f(c);
                done = true;
            }
        })
        .await?;
        Ok(done)
    }

    /// `removeUserSession(realm, session)` / `removeOfflineUserSession`.
    pub(super) async fn remove(&mut self, id: &str, offline: bool) -> Result<(), Stop> {
        self.touch(id, offline).await?;
        self.current.insert((id.to_owned(), offline), None);
        Ok(())
    }

    /// The listed sessions as the job holds them, in the listing's order, removed ones left out.
    async fn overlay(
        &mut self,
        realm_id: &str,
        ids: Vec<String>,
        offline: bool,
    ) -> Result<Vec<UserSession>, Stop> {
        let mut out = Vec::new();
        for id in ids {
            if let Some(s) = self.get(realm_id, &id, offline).await? {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// `getUserSessionsStream(realm, user)` / `getOfflineUserSessionsStream(realm, user)`.
    pub(super) async fn by_user(
        &mut self,
        realm_id: &str,
        user_id: &str,
        offline: bool,
    ) -> Result<Vec<UserSession>, Stop> {
        let ids = crate::oidc::session::user_sessions(realm_id, user_id, offline)
            .await?
            .into_iter()
            .map(|l| l.session.id)
            .collect();
        self.overlay(realm_id, ids, offline).await
    }

    /// `getUserSessionsStream(realm, client, first, max)` / `getOfflineUserSessionsStream(realm, client, first, max)`.
    pub(super) async fn by_client(
        &mut self,
        realm_id: &str,
        client_id: &str,
        offline: bool,
        first: usize,
        max: Option<usize>,
    ) -> Result<Vec<UserSession>, Stop> {
        let ids: Vec<String> =
            crate::oidc::session::client_user_sessions(realm_id, client_id, offline)
                .await?
                .into_iter()
                .map(|l| l.session.id)
                .skip(first)
                .take(max.unwrap_or(usize::MAX))
                .collect();
        self.overlay(realm_id, ids, offline).await
    }

    /// The job's writes, in first-touch order.
    pub fn writes(&self) -> Vec<Write> {
        let mut writes = Vec::new();
        for key in &self.order {
            if self.transient.contains(&key.0) {
                continue;
            }
            let loaded = self.loaded.get(key).and_then(Option::as_ref);
            let current = self.current.get(key).and_then(Option::as_ref);
            match (loaded, current) {
                (None, Some(s)) => writes.extend(insert_writes(s)),
                (Some(l), None) => writes.extend(crate::oidc::session::remove_user_session_writes(
                    &l.session.id,
                    l.session.offline,
                )),
                (Some(l), Some(s)) => writes.extend(update_writes(l, s)),
                (None, None) => {}
            }
        }
        writes
    }

    /// `runJobInTransaction`'s commit.
    pub(super) async fn commit(self) -> Result<(), Stop> {
        let writes = self.writes();
        if !writes.is_empty() {
            store::backend().execute(&writes).await?;
        }
        Ok(())
    }
}

fn user_key(s: &UserSession) -> Vec<(&'static str, Value)> {
    vec![
        ("user_session_id", json!(s.id)),
        ("offline_flag", json!(s.flag())),
    ]
}

fn client_insert(s: &UserSession, c: &ClientSession) -> Write {
    Write::Insert {
        table: "offline_client_session",
        values: vec![
            ("user_session_id", json!(s.id)),
            ("client_id", json!(c.client_id)),
            ("offline_flag", json!(s.flag())),
            ("timestamp", json!(c.timestamp)),
            ("data", json!(c.data())),
            ("client_storage_provider", json!("local")),
            ("external_client_id", json!("local")),
            ("version", json!(0)),
        ],
    }
}

fn client_key(s: &UserSession, client_id: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("user_session_id", json!(s.id)),
        ("client_id", json!(client_id)),
        ("offline_flag", json!(s.flag())),
    ]
}

/// `JpaUserSessionPersisterProvider.createUserSession` + `createClientSession` per client session.
fn insert_writes(s: &UserSession) -> Vec<Write> {
    let mut writes = vec![Write::Insert {
        table: "offline_user_session",
        values: vec![
            ("user_session_id", json!(s.id)),
            ("user_id", json!(s.user_id)),
            ("realm_id", json!(s.realm_id)),
            ("created_on", json!(s.started)),
            ("offline_flag", json!(s.flag())),
            ("data", json!(s.data())),
            ("last_session_refresh", json!(s.last_session_refresh)),
            ("broker_session_id", json!(s.broker_session_id)),
            ("version", json!(0)),
            ("remember_me", json!(s.remember_me)),
        ],
    }];
    writes.extend(s.clients.iter().map(|c| client_insert(s, c)));
    writes
}

/// What a changed session writes: its row (next version) when its own fields changed, then per client session a
/// delete, an insert or an update (next version).
fn update_writes(l: &Loaded, s: &UserSession) -> Vec<Write> {
    let mut writes = Vec::new();
    let old = &l.session;
    let mut own = s.clone();
    own.clients = old.clients.clone();
    if own != *old {
        writes.push(Write::Update {
            table: "offline_user_session",
            key: user_key(s),
            set: vec![
                ("user_id", json!(s.user_id)),
                ("created_on", json!(s.started)),
                ("last_session_refresh", json!(s.last_session_refresh)),
                ("data", json!(s.data())),
                ("broker_session_id", json!(s.broker_session_id)),
                ("remember_me", json!(s.remember_me)),
                ("version", json!(l.version + 1)),
            ],
        });
    }
    for c in &old.clients {
        if s.client(&c.client_id).is_none() {
            writes.push(Write::Delete {
                table: "offline_client_session",
                key: client_key(s, &c.client_id),
            });
        }
    }
    for c in &s.clients {
        match old.client(&c.client_id) {
            None => writes.push(client_insert(s, c)),
            Some(o) if o != c => writes.push(Write::Update {
                table: "offline_client_session",
                key: client_key(s, &c.client_id),
                set: vec![
                    ("timestamp", json!(c.timestamp)),
                    ("data", json!(c.data())),
                    (
                        "version",
                        json!(l.client_versions.get(&c.client_id).copied().unwrap_or(0) + 1),
                    ),
                ],
            }),
            Some(_) => {}
        }
    }
    writes
}

/// `getActiveUserSessions(realm, client)` / `getOfflineSessionsCount(realm, client)`.
async fn session_count(client_id: &str, offline: bool) -> Result<i64, Stop> {
    Ok(crate::oidc::session::client_session_count_of_client(client_id, offline).await? as i64)
}

/// `UserSessionProvider.removeUserSessions(realm)`: the realm's online sessions with their client sessions.
async fn remove_realm_sessions(realm_id: &str) -> Result<(), Stop> {
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[("realm_id", json!(realm_id)), ("offline_flag", json!("0"))],
        )
        .await?;
    let mut writes: Vec<Write> = rows
        .iter()
        .map(|r| Write::Delete {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(r.str("user_session_id"))),
                ("offline_flag", json!("0")),
            ],
        })
        .collect();
    writes.push(Write::Delete {
        table: "offline_user_session",
        key: vec![("realm_id", json!(realm_id)), ("offline_flag", json!("0"))],
    });
    store::backend().execute(&writes).await?;
    Ok(())
}

/// `UserSessionManager.createOrUpdateOfflineSession(clientSession, userSession)`: the offline copy of the user session
/// (started and last refresh now) unless there is one (then only its last refresh), then the offline copy of the
/// client session unless the offline session has one (timestamp and `startedAt` now, `userSessionStartedAt` the
/// offline session's start).
async fn create_or_update_offline_session(
    job: &mut Job,
    client: &ClientSession,
    user_session: &UserSession,
) -> Result<(), Stop> {
    let time = now();
    let existing = job
        .get(&user_session.realm_id, &user_session.id, true)
        .await?;
    let key = (user_session.id.clone(), true);
    if existing.is_none() {
        let mut offline = user_session.clone();
        offline.offline = true;
        offline.started = time;
        offline.last_session_refresh = time;
        offline.clients = Vec::new();
        job.current.insert(key, Some(offline));
    } else {
        job.update(&user_session.id, true, |s| s.set_last_session_refresh(time))
            .await?;
    }
    job.update(&user_session.id, true, |s| {
        if s.client(&client.client_id).is_none() {
            let mut c = client.clone();
            c.timestamp = s.last_session_refresh;
            c.set_timestamp(time);
            c.notes.insert(STARTED_AT.into(), c.timestamp.to_string());
            c.notes
                .insert(USER_SESSION_STARTED_AT.into(), s.started.to_string());
            // `AuthenticationProcessor.FIRST_OFFLINE_ACCESS`.
            c.notes.remove("first_offline_access");
            s.clients.push(c);
        }
    })
    .await?;
    Ok(())
}

/// `createOfflineSessionIncludeClientSessions(session, userSession)`: the client ids it made offline.
async fn create_offline_session_include_client_sessions(
    job: &mut Job,
    user_session: &UserSession,
) -> Result<Vec<String>, Stop> {
    let mut ids = Vec::new();
    for c in &user_session.clients {
        create_or_update_offline_session(job, c, user_session).await?;
        ids.push(c.client_id.clone());
    }
    Ok(ids)
}

/// `UserSessionManager.revokeOfflineToken(user, client)`: the client's offline client session detached from each of
/// the user's offline sessions, and each offline session left without client sessions removed.
async fn revoke_offline_token(
    job: &mut Job,
    realm_id: &str,
    user_id: &str,
    client_id: &str,
) -> Result<(), Stop> {
    for s in job.by_user(realm_id, user_id, true).await? {
        if s.client(client_id).is_some() {
            let mut empty = false;
            job.update(&s.id, true, |s| {
                s.clients.retain(|c| c.client_id != client_id);
                empty = s.clients.is_empty();
            })
            .await?;
            if empty {
                job.remove(&s.id, true).await?;
            }
        }
    }
    Ok(())
}

/// `UserSessionManager.findClientsWithOfflineToken(realm, user)`: the client ids, deduplicated.
async fn clients_with_offline_token(
    job: &mut Job,
    realm: &Realm,
    user_id: &str,
) -> Result<Vec<String>, Stop> {
    let mut ids: Vec<String> = Vec::new();
    for s in job.by_user(&realm.id, user_id, true).await? {
        for c in s.clients {
            if let Some(client) = realm.client_by_id(&c.client_id)
                && !ids.contains(&client.client_id)
            {
                ids.push(client.client_id.clone());
            }
        }
    }
    Ok(ids)
}

// ---------------------------------------------------------------------------------------------------------------
// Lookups.

fn realm_named(name: &str) -> Result<Arc<Realm>, Stop> {
    deref(crate::realm::realm(name))
}

fn client_id_of(realm: &Realm, client_id: &str) -> Result<String, Stop> {
    Ok(deref(realm.client_by_client_id(client_id))?.id.clone())
}

async fn user_named(realm: &Realm, username: &str) -> Result<crate::users::User, Stop> {
    deref(crate::users::by_username(&realm.id, username).await?)
}

/// `session.getUser()`: the user by id, `None` once removed.
async fn user_of(s: &UserSession) -> Result<Option<crate::users::User>, Stop> {
    Ok(crate::users::by_id(&s.user_id).await?)
}

/// `ClientModel.getClientId()` of a client session's client.
fn client_client_id(realm: &Realm, c: &ClientSession) -> Result<String, Stop> {
    Ok(deref(realm.client_by_id(&c.client_id))?.client_id.clone())
}

// ---------------------------------------------------------------------------------------------------------------
// Assertions.

/// `assertArrayEquals(expected, actual)` over strings.
fn assert_array_equals(expected: &[String], actual: &[String]) -> Result<(), Stop> {
    if expected.len() != actual.len() {
        return Err(Thrown::AssertionFailed(format!(
            "array lengths differ, expected: <{}> but was: <{}>",
            expected.len(),
            actual.len()
        ))
        .into());
    }
    for (i, (e, a)) in expected.iter().zip(actual).enumerate() {
        if e != a {
            return Err(Thrown::AssertionFailed(format!(
                "array contents differ at index [{i}], expected: <{e}> but was: <{a}>"
            ))
            .into());
        }
    }
    Ok(())
}

/// `UserSessionProviderTest.assertSession(session, user, ipAddress, started, lastRefresh, clients...)`; with `None`
/// for `clients`, `UserSessionProviderOfflineTest.assertSession` (no client list).
async fn assert_session(
    realm: &Realm,
    s: Option<&UserSession>,
    user: &crate::users::User,
    ip_address: &str,
    started: i64,
    last_refresh: i64,
    clients: Option<&[&str]>,
) -> Result<(), Stop> {
    let s = deref(s)?;
    let session_user = deref(user_of(s).await?)?;
    junit::assert_equals_str(Some(&user.id), Some(&session_user.id), None)?;
    junit::assert_equals_str(Some(ip_address), s.ip_address.as_deref(), None)?;
    // `getLoginUsername()`: the cache entry's (online) or the user's (offline); see the module documentation.
    junit::assert_equals_str(Some(&user.username), Some(&session_user.username), None)?;
    junit::assert_equals_str(Some(FORM), s.auth_method.as_deref(), None)?;
    junit::assert_true(s.remember_me, None)?;
    junit::assert_true(s.started >= started - 1 && s.started <= started + 1, None)?;
    junit::assert_true(
        s.last_session_refresh >= last_refresh - 1 && s.last_session_refresh <= last_refresh + 1,
        None,
    )?;
    let mut actual = Vec::new();
    for c in &s.clients {
        actual.push(client_client_id(realm, c)?);
    }
    if let Some(clients) = clients {
        let mut expected: Vec<String> = clients.iter().map(|c| (*c).to_owned()).collect();
        expected.sort();
        actual.sort();
        assert_array_equals(&expected, &actual)?;
    }
    Ok(())
}

/// `assertSessions(actual, expected...)`: the ids, sorted, equal.
fn assert_sessions(actual: &[UserSession], expected: &[&str]) -> Result<(), Stop> {
    let mut e: Vec<String> = expected.iter().map(|s| (*s).to_owned()).collect();
    let mut a: Vec<String> = actual.iter().map(|s| s.id.clone()).collect();
    e.sort();
    a.sort();
    assert_array_equals(&e, &a)
}

/// `assertEquals(Set<String> expected, Set<String> actual)`.
fn assert_set_equals(expected: &[String], actual: &[String]) -> Result<(), Stop> {
    let e: HashSet<&String> = expected.iter().collect();
    let a: HashSet<&String> = actual.iter().collect();
    if e != a {
        return Err(Thrown::AssertionFailed(format!(
            "expected: <{}> but was: <{}>",
            hamcrest::list(expected),
            hamcrest::list(actual)
        ))
        .into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// UserSessionProviderTest

/// `createClientSession(session, client, userSession, redirect, state)`.
async fn create_client_session(
    job: &mut Job,
    user_session: &str,
    client_id: &str,
    redirect: &str,
    state: Option<&str>,
) -> Result<(), Stop> {
    job.create_client_session(user_session, false, client_id)
        .await?;
    job.update_client(user_session, false, client_id, |c| {
        c.redirect_uri = Some(redirect.to_owned());
        if let Some(state) = state {
            c.notes.insert("state".into(), state.to_owned());
        }
    })
    .await?;
    Ok(())
}

/// `createSessions(session)` in `job` (`UserSessionProviderOfflineTest`'s runs in the caller's job): `user1` from
/// 127.0.0.1 (`test-app`, `third-party`) and 127.0.0.2 (`test-app`), `user2` from 127.0.0.3 (`test-app`), each
/// persistent, `form`, remember me, each client session with redirect `http://redirect` and the `state` note.
async fn create_sessions_in(job: &mut Job, realm: &Realm) -> Result<[String; 3], Stop> {
    let user1 = user_named(realm, "user1").await?;
    let user2 = user_named(realm, "user2").await?;
    let test_app = client_id_of(realm, "test-app")?;
    let third_party = client_id_of(realm, "third-party")?;
    let s0 = job
        .create_user_session(None, &realm.id, &user1.id, "127.0.0.1", FORM, true, false)
        .id;
    create_client_session(job, &s0, &test_app, "http://redirect", Some("state")).await?;
    create_client_session(job, &s0, &third_party, "http://redirect", Some("state")).await?;
    let s1 = job
        .create_user_session(None, &realm.id, &user1.id, "127.0.0.2", FORM, true, false)
        .id;
    create_client_session(job, &s1, &test_app, "http://redirect", Some("state")).await?;
    let s2 = job
        .create_user_session(None, &realm.id, &user2.id, "127.0.0.3", FORM, true, false)
        .id;
    create_client_session(job, &s2, &test_app, "http://redirect", Some("state")).await?;
    Ok([s0, s1, s2])
}

/// `UserSessionProviderTest.createSessions(session)`: its own job over realm `test`.
async fn create_sessions() -> Result<[String; 3], Stop> {
    let realm = realm_named(TEST)?;
    let mut job = Job::new();
    let ids = create_sessions_in(&mut job, &realm).await?;
    job.commit().await?;
    Ok(ids)
}

/// `UserSessionProviderTest.createSessions` for the run-on-server method references (`java_setup`): `None` when realm
/// `test` lacks a user or client the method dereferences (a `NullPointerException` there).
pub async fn create_sessions_for(realm: &Realm) -> Result<Option<[String; 3]>, String> {
    let mut job = Job::new();
    match create_sessions_in(&mut job, realm).await {
        Ok(ids) => {
            job.commit().await.map_err(server)?;
            Ok(Some(ids))
        }
        Err(Stop::Thrown(_)) => Ok(None),
        Err(e) => Err(server(e)),
    }
}

fn server(e: Stop) -> String {
    match e {
        Stop::Server(s) => s,
        other => format!("{other:?}"),
    }
}

async fn test_create_sessions() -> Result<(), Stop> {
    let started = now();
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    for (i, user, ip, clients) in [
        (0, &user1, "127.0.0.1", &["test-app", "third-party"][..]),
        (1, &user1, "127.0.0.2", &["test-app"][..]),
        (2, &user2, "127.0.0.3", &["test-app"][..]),
    ] {
        let s = job.get(&realm.id, &sessions[i], false).await?;
        assert_session(
            &realm,
            s.as_ref(),
            user,
            ip,
            started,
            started,
            Some(clients),
        )
        .await?;
    }
    job.commit().await
}

/// `testUpdateSession` and `testUpdateSessionInSameTransaction` (the same body).
async fn test_update_session() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let last_refresh = now();
    let mut job = Job::new();
    let found = job
        .update(&sessions[0], false, |s| {
            s.set_last_session_refresh(last_refresh)
        })
        .await?;
    deref(found.then_some(()))?;
    let s = deref(job.get(&realm.id, &sessions[0], false).await?)?;
    junit::assert_equals(last_refresh, s.last_session_refresh, None)?;
    job.commit().await
}

async fn test_restart_session() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let started = now();
    let sessions = create_sessions().await?;
    crate::clock::set_offset(100);
    let r = restart_session_jobs(&realm, &sessions, started).await;
    crate::clock::set_offset(0);
    r
}

async fn restart_session_jobs(
    realm: &Realm,
    sessions: &[String; 3],
    started: i64,
) -> Result<(), Stop> {
    let test_app = client_id_of(realm, "test-app")?;
    let user1 = user_named(realm, "user1").await?;
    let user2 = user_named(realm, "user2").await?;

    let mut job = Job::new();
    let s = job.get(&realm.id, &sessions[1], false).await?;
    assert_session(
        realm,
        s.as_ref(),
        &user1,
        "127.0.0.2",
        started,
        started,
        Some(&["test-app"]),
    )
    .await?;
    let s = deref(s)?;
    deref(s.client(&test_app))?;
    // `setNote` x3, then `restartSession(realm, user2, "user2", "127.0.0.6", "form", true, null, null)`: the client
    // sessions removed, the entity reset (`updateSessionEntity`), state and notes cleared.
    let time = now();
    job.update(&s.id, false, |s| {
        for (k, v) in [("k1", "v1"), ("k2", "v2"), ("k3", "v3")] {
            s.notes.insert(k.into(), v.into());
        }
        s.clients.clear();
        s.user_id = user2.id.clone();
        s.ip_address = Some("127.0.0.6".into());
        s.auth_method = Some(FORM.into());
        s.remember_me = true;
        s.broker_session_id = None;
        s.broker_user_id = None;
        s.started = time;
        s.data_started = time;
        s.last_session_refresh = time;
        s.state = None;
        s.notes.clear();
    })
    .await?;
    // `clientSession.restartClientSession()`: the `test-app` client session back, reset.
    job.update(&s.id, false, |s| {
        s.clients.push(ClientSession::new(&test_app, s, time));
    })
    .await?;
    let third_party = client_id_of(realm, "third-party")?;
    create_client_session(
        &mut job,
        &s.id,
        &third_party,
        "http://redirect",
        Some("state"),
    )
    .await?;
    job.commit().await?;

    let mut job = Job::new();
    let s = deref(job.get(&realm.id, &sessions[1], false).await?)?;
    if !s.notes.is_empty() {
        return Err(Thrown::Assertion(format!(
            "\nExpected: an empty map\n     but: map was [{}]",
            s.notes
                .iter()
                .map(|(k, v)| format!("<{k}={v}>"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .into());
    }
    assert_session(
        realm,
        Some(&s),
        &user2,
        "127.0.0.6",
        started + 100,
        started + 100,
        Some(&["test-app", "third-party"]),
    )
    .await?;
    job.commit().await
}

async fn test_create_client_session() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let s = deref(job.get(&realm.id, &sessions[0], false).await?)?;
    junit::assert_equals(2, s.clients.len(), None)?;
    let test_app = client_id_of(&realm, "test-app")?;
    let c = deref(s.client(&test_app))?;
    junit::assert_null(c.action.as_deref(), None)?;
    junit::assert_equals_str(Some("test-app"), Some(&client_client_id(&realm, c)?), None)?;
    junit::assert_equals_str(Some(&sessions[0]), Some(&s.id), None)?;
    junit::assert_equals_str(Some("http://redirect"), c.redirect_uri.as_deref(), None)?;
    junit::assert_equals_str(
        Some("state"),
        c.notes.get("state").map(String::as_str),
        None,
    )?;
    job.commit().await
}

/// `testUpdateClientSession` (`getAuthenticatedClientSessions().get(uuid)`) and
/// `testUpdateClientSessionWithGetByClientId` (`getAuthenticatedClientSessionByClient(uuid)`): the same steps.
async fn test_update_client_session(_by_client: bool) -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let id = &sessions[0];
    let client = client_id_of(&realm, "test-app")?;
    let mut job = Job::new();
    let s = deref(job.get(&realm.id, id, false).await?)?;
    let c = deref(s.client(&client))?;
    let time = c.timestamp;
    junit::assert_null(c.action.as_deref(), None)?;
    job.update_client(id, false, &client, |c| {
        c.action = Some("LOGGED_OUT".into());
        c.set_timestamp(time + 10);
    })
    .await?;
    let s = deref(job.get(&realm.id, id, false).await?)?;
    let updated = deref(s.client(&client))?;
    junit::assert_equals_str(Some("LOGGED_OUT"), updated.action.as_deref(), None)?;
    junit::assert_equals(time + 10, updated.timestamp, None)?;
    job.commit().await
}

async fn test_update_client_session_in_same_transaction() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let id = &sessions[0];
    let client = client_id_of(&realm, "test-app")?;
    let mut job = Job::new();
    deref(job.get(&realm.id, id, false).await?)?;
    let found = job
        .update_client(id, false, &client, |c| {
            c.action = Some("LOGGED_OUT".into());
            c.notes.insert("foo".into(), "bar".into());
        })
        .await?;
    deref(found.then_some(()))?;
    let s = deref(job.get(&realm.id, id, false).await?)?;
    let updated = deref(s.client(&client))?;
    junit::assert_equals_str(Some("LOGGED_OUT"), updated.action.as_deref(), None)?;
    junit::assert_equals_str(
        Some("bar"),
        updated.notes.get("foo").map(String::as_str),
        None,
    )?;
    job.commit().await
}

async fn test_get_user_sessions() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    let listed = job.by_user(&realm.id, &user1.id, false).await?;
    assert_sessions(&listed, &[&sessions[0], &sessions[1]])?;
    let listed = job.by_user(&realm.id, &user2.id, false).await?;
    assert_sessions(&listed, &[&sessions[2]])?;
    job.commit().await
}

async fn test_remove_user_sessions_by_user() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    create_sessions().await?;

    let mut job = Job::new();
    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    let kept: HashMap<String, usize> = job
        .by_user(&realm.id, &user2.id, false)
        .await?
        .into_iter()
        .map(|s| (s.id, s.clients.len()))
        .collect();
    // `removeUserSessions(realm, user1)`.
    for s in job.by_user(&realm.id, &user1.id, false).await? {
        job.remove(&s.id, false).await?;
    }
    job.commit().await?;

    let mut job = Job::new();
    junit::assert_equals(
        0,
        job.by_user(&realm.id, &user1.id, false).await?.len(),
        None,
    )?;
    let user_sessions = job.by_user(&realm.id, &user2.id, false).await?;
    // `assertSame(1, userSessions.size())`: the same cached `Integer`.
    junit::assert_equals(1, user_sessions.len(), None)?;
    for s in &user_sessions {
        let kept = deref(kept.get(&s.id).copied())?;
        junit::assert_equals(kept, s.clients.len(), None)?;
    }
    job.commit().await
}

async fn test_remove_user_session() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    // `createSessions(kcSession)` inside the job runs its own job.
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let s = deref(job.get(&realm.id, &sessions[0], false).await?)?;
    job.remove(&s.id, false).await?;
    job.commit().await?;

    let mut job = Job::new();
    let s = job.get(&realm.id, &sessions[0], false).await?;
    junit::assert_null(s.as_ref().map(|s| s.id.as_str()), None)?;
    job.commit().await
}

async fn test_remove_user_sessions_by_realm() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    create_sessions().await?;
    remove_realm_sessions(&realm.id).await?;
    let mut job = Job::new();
    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    junit::assert_equals(
        0,
        job.by_user(&realm.id, &user1.id, false).await?.len(),
        None,
    )?;
    junit::assert_equals(
        0,
        job.by_user(&realm.id, &user2.id, false).await?.len(),
        None,
    )?;
    job.commit().await
}

async fn test_on_client_removed() -> Result<(), Stop> {
    let sessions = create_sessions().await?;
    let realm = realm_named(TEST)?;
    let third_party = client_id_of(&realm, "third-party")?;
    let mut job = Job::new();
    let mut kept: HashMap<String, Vec<String>> = HashMap::new();
    for id in &sessions {
        let s = deref(job.get(&realm.id, id, false).await?)?;
        let ids = s
            .clients
            .iter()
            .map(|c| c.client_id.clone())
            .filter(|c| *c != third_party)
            .collect();
        kept.insert(s.id.clone(), ids);
    }
    // `realm.removeClient(uuid)`: the client's rows go with its client sessions (`onClientRemoved`).
    let removed = super::remove_client(TEST, &third_party).await?;
    for id in &sessions {
        let s = deref(job.get(&realm.id, id, false).await?)?;
        let ids: Vec<String> = s.clients.iter().map(|c| c.client_id.clone()).collect();
        assert_set_equals(deref(kept.get(&s.id))?, &ids)?;
    }
    job.commit().await?;
    if removed {
        // Revert client: `realm.addClient("third-party")`.
        let realm = realm_named(TEST)?;
        let mut st = super::job(&realm).await?;
        super::add_client(&mut st, &realm.id, None, "third-party")?;
        super::commit_job(st).await?;
    }
    Ok(())
}

/// `testRemoveUserSessionsByExpired` (the Infinispan time service: see the module documentation).
async fn test_remove_by_expired() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let client = client_id_of(&realm, "test-app")?;
    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    let mut expired = Vec::new();
    let mut valid = Vec::new();
    let mut valid_clients = Vec::new();

    // An user session older than the max lifespan.
    let mut job = Job::new();
    crate::clock::set_offset(-(realm.column_i64("sso_max_lifespan") as i32 + 1));
    let s = job.create_user_session(None, &realm.id, &user1.id, "127.0.0.1", FORM, false, false);
    expired.push(s.id.clone());
    job.create_client_session(&s.id, false, &client).await?;
    job.commit().await?;

    // An user session whose last refresh exceeds the max idle timeout.
    let mut job = Job::new();
    crate::clock::set_offset(-(realm.column_i64("sso_idle_timeout") as i32 + 180 + 1));
    let s = job.create_user_session(None, &realm.id, &user2.id, "127.0.0.1", FORM, false, false);
    expired.push(s.id.clone());
    job.commit().await?;

    // A valid one with its client session.
    crate::clock::set_offset(0);
    let mut job = Job::new();
    let s = job.create_user_session(None, &realm.id, &user1.id, "127.0.0.1", FORM, false, false);
    valid.push(s.id.clone());
    job.create_client_session(&s.id, false, &client).await?;
    valid_clients.push(format!("{}.{client}", s.id));
    job.commit().await?;

    let r = realm_named(TEST)?;
    crate::oidc::session::remove_expired(&r).await?;

    assert_expired_and_valid(&realm, &client, &expired, &valid, &valid_clients).await
}

async fn assert_expired_and_valid(
    realm: &Realm,
    client: &str,
    expired: &[String],
    valid: &[String],
    valid_clients: &[String],
) -> Result<(), Stop> {
    let mut job = Job::new();
    for e in expired {
        let s = job.get(&realm.id, e, false).await?;
        junit::assert_null(s.as_ref().map(|s| s.id.as_str()), None)?;
    }
    for v in valid {
        let s = job.get(&realm.id, v, false).await?;
        junit::assert_not_null(s.is_some(), None)?;
        let s = deref(s)?;
        let c = s.client(client);
        junit::assert_not_null(c.is_some(), None)?;
        junit::assert_true(valid_clients.contains(&deref(c)?.id(&s.id)), None)?;
    }
    job.commit().await
}

async fn test_transient_user_session() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let client = client_id_of(&realm, "test-app")?;
    let user1 = user_named(&realm, "user1").await?;
    let id = crate::crypto::uuid_v4();

    let mut job = Job::new();
    let before = session_count(&client, false).await?;
    let s = job.create_user_session(
        Some(id.clone()),
        &realm.id,
        &user1.id,
        "127.0.0.1",
        FORM,
        true,
        true,
    );
    job.create_client_session(&id, false, &client).await?;
    let s = deref(job.get(&realm.id, &s.id, false).await?)?;
    assert_session(
        &realm,
        Some(&s),
        &user1,
        "127.0.0.1",
        s.started,
        s.started,
        Some(&["test-app"]),
    )
    .await?;
    let found = job.get(&realm.id, &id, false).await?;
    junit::assert_equals_str(Some(&s.id), found.as_ref().map(|f| f.id.as_str()), None)?;
    junit::assert_equals(session_count(&client, false).await?, before, None)?;
    job.commit().await?;

    let mut job = Job::new();
    let s = job.get(&realm.id, &id, false).await?;
    junit::assert_null(s.as_ref().map(|s| s.id.as_str()), None)?;
    job.commit().await
}

/// `UPDATE REALM` of the remember-me columns (`setSsoSessionMaxLifespanRememberMe`, `setSsoSessionIdleTimeoutRememberMe`,
/// `setRememberMe`), then the read model reloaded.
async fn set_remember_me(realm_id: &str, lifespan: i64, idle: i64, on: bool) -> Result<(), Stop> {
    super::commit(&[Write::Update {
        table: "realm",
        key: vec![("id", json!(realm_id))],
        set: vec![
            ("sso_max_lifespan_remember_me", json!(lifespan)),
            ("sso_idle_timeout_remember_me", json!(idle)),
            ("remember_me", json!(on)),
        ],
    }])
    .await
}

async fn test_remove_by_expired_remember_me() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let previous_lifespan = realm.column_i64("sso_max_lifespan_remember_me");
    let previous_idle = realm.column_i64("sso_idle_timeout_remember_me");
    let r = remove_by_expired_remember_me(&realm).await;
    crate::clock::set_offset(0);
    set_remember_me(&realm.id, previous_lifespan, previous_idle, false).await?;
    r
}

async fn remove_by_expired_remember_me(realm: &Realm) -> Result<(), Stop> {
    let client = client_id_of(realm, "test-app")?;
    set_remember_me(
        &realm.id,
        realm.column_i64("sso_max_lifespan") * 4,
        realm.column_i64("sso_idle_timeout") * 4,
        true,
    )
    .await?;
    let user1 = user_named(realm, "user1").await?;
    let user2 = user_named(realm, "user2").await?;
    let mut expired = Vec::new();
    let mut valid = Vec::new();
    let mut valid_clients = Vec::new();

    // Older than the default max lifespan but not the remember-me one; idle past the default but not remember-me's.
    let r = realm_named(TEST)?;
    let mut job = Job::new();
    crate::clock::set_offset(-(r.column_i64("sso_max_lifespan") as i32 * 2));
    let s = job.create_user_session(None, &r.id, &user1.id, "127.0.0.1", FORM, true, false);
    job.create_client_session(&s.id, false, &client).await?;
    crate::clock::set_offset(-(r.column_i64("sso_idle_timeout") as i32 * 2));
    let time = now();
    job.update(&s.id, false, |s| {
        s.set_last_session_refresh(time);
        if let Some(c) = s.client_mut(&client) {
            c.set_timestamp(time);
        }
    })
    .await?;
    valid.push(s.id.clone());
    valid_clients.push(format!("{}.{client}", s.id));
    job.commit().await?;

    // Older than the remember-me max lifespan.
    let r = realm_named(TEST)?;
    let mut job = Job::new();
    crate::clock::set_offset(-(r.column_i64("sso_max_lifespan_remember_me") as i32 + 1));
    let s = job.create_user_session(None, &r.id, &user1.id, "127.0.0.1", FORM, true, false);
    expired.push(s.id);
    job.commit().await?;

    // Idle past the remember-me idle timeout.
    let r = realm_named(TEST)?;
    let mut job = Job::new();
    crate::clock::set_offset(-(r.column_i64("sso_idle_timeout_remember_me") as i32 + 180 + 1));
    let s = job.create_user_session(None, &r.id, &user2.id, "127.0.0.1", FORM, true, false);
    expired.push(s.id);
    job.commit().await?;

    crate::clock::set_offset(0);
    let r = realm_named(TEST)?;
    crate::oidc::session::remove_expired(&r).await?;

    assert_expired_and_valid(realm, &client, &expired, &valid, &valid_clients).await
}

/// KEYCLOAK-2508: `removeExpired` an hour-thousand ahead, then `removeUserSession` of a session it removed: nothing
/// thrown.
async fn test_removing_expired_session() -> Result<(), Stop> {
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let realm = realm_named(TEST)?;
    let s = deref(job.get(&realm.id, &sessions[0], false).await?)?;
    crate::clock::set_offset(3_600_000);
    crate::oidc::session::remove_expired(&realm).await?;
    job.remove(&s.id, false).await?;
    job.commit().await
}

async fn test_get_by_client() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let sessions = create_sessions().await?;
    let mut job = Job::new();
    let test_app = client_id_of(&realm, "test-app")?;
    let third_party = client_id_of(&realm, "third-party")?;
    let listed = job.by_client(&realm.id, &test_app, false, 0, None).await?;
    assert_sessions(&listed, &[&sessions[0], &sessions[1], &sessions[2]])?;
    let listed = job
        .by_client(&realm.id, &third_party, false, 0, None)
        .await?;
    assert_sessions(&listed, &[&sessions[0]])?;
    job.commit().await
}

async fn test_get_by_client_paginated() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let test_app = client_id_of(&realm, "test-app")?;
    let user1 = user_named(&realm, "user1").await?;
    let mut job = Job::new();
    for i in 0..25 {
        crate::clock::set_offset(i);
        let s = job.create_user_session(
            None,
            &realm.id,
            &user1.id,
            &format!("127.0.0.{i}"),
            FORM,
            false,
            false,
        );
        job.create_client_session(&s.id, false, &test_app).await?;
        let started = s.started;
        job.update(&s.id, false, |s| {
            if let Some(c) = s.client_mut(&test_app) {
                c.redirect_uri = Some("http://redirect".into());
                c.notes.insert("state".into(), "state".into());
                c.set_timestamp(started);
            }
            s.set_last_session_refresh(started);
        })
        .await?;
    }
    crate::clock::set_offset(0);
    job.commit().await?;

    let mut job = Job::new();
    for (first, max, expected) in [
        (0, 1, 1),
        (0, 10, 10),
        (10, 10, 10),
        (20, 10, 5),
        (30, 10, 0),
    ] {
        let n = job
            .by_client(&realm.id, &test_app, false, first, Some(max))
            .await?
            .len();
        junit::assert_equals(expected as i64, n as i64, None)?;
    }
    job.commit().await
}

/// `testCreateAndGetInSameTransaction`: all in the request's session, committed when the body returns.
async fn test_create_and_get_in_same_transaction() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let client = client_id_of(&realm, "test-app")?;
    let user1 = user_named(&realm, "user1").await?;
    let mut job = Job::new();
    let s = job.create_user_session(None, &realm.id, &user1.id, "127.0.0.2", FORM, true, false);
    create_client_session(&mut job, &s.id, &client, "http://redirect", Some("state")).await?;
    let loaded = job.get(&realm.id, &s.id, false).await?;
    let loaded_client = loaded.as_ref().and_then(|l| l.client(&client).cloned());
    junit::assert_not_null(loaded.is_some(), None)?;
    junit::assert_not_null(loaded_client.is_some(), None)?;
    let loaded = deref(loaded)?;
    junit::assert_equals_str(Some(&s.id), Some(&loaded.id), None)?;
    junit::assert_equals(1, loaded.clients.len(), None)?;
    job.commit().await
}

/// `testAuthenticatedClientSessions`: all in the request's session.
async fn test_authenticated_client_sessions() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    // `realm.setSsoSessionIdleTimeout(1800)`, `setSsoSessionMaxLifespan(36000)`.
    super::commit(&[Write::Update {
        table: "realm",
        key: vec![("id", json!(realm.id))],
        set: vec![
            ("sso_idle_timeout", json!(1800)),
            ("sso_max_lifespan", json!(36000)),
        ],
    }])
    .await?;
    let user1 = user_named(&realm, "user1").await?;
    let client1 = client_id_of(&realm, "test-app")?;
    let client2 = client_id_of(&realm, "third-party")?;
    let mut job = Job::new();
    let s = job.create_user_session(None, &realm.id, &user1.id, "127.0.0.2", FORM, true, false);
    let id = s.id.clone();

    job.create_client_session(&id, false, &client1).await?;
    let time1 = now();
    job.update_client(&id, false, &client1, |c| {
        c.action = Some("foo1".into());
        c.set_timestamp(time1);
    })
    .await?;
    job.create_client_session(&id, false, &client2).await?;
    let time2 = now();
    job.update_client(&id, false, &client2, |c| {
        c.action = Some("foo2".into());
        c.set_timestamp(time2);
    })
    .await?;

    let s = deref(job.get(&realm.id, &id, false).await?)?;
    junit::assert_equals(2, s.clients.len(), None)?;
    assert_client_session(&realm, &s, &client1, "test-app", "foo1", time1)?;
    assert_client_session(&realm, &s, &client2, "third-party", "foo2", time2)?;

    job.update_client(&id, false, &client1, |c| {
        c.action = Some("foo1-updated".into())
    })
    .await?;
    let s = deref(job.get(&realm.id, &id, false).await?)?;
    assert_client_session(&realm, &s, &client1, "test-app", "foo1-updated", time1)?;

    // Rewrite session2.
    job.create_client_session(&id, false, &client2).await?;
    let time3 = now();
    job.update_client(&id, false, &client2, |c| {
        c.action = Some("foo2-rewrited".into());
        c.set_timestamp(time3);
    })
    .await?;
    let s = deref(job.get(&realm.id, &id, false).await?)?;
    junit::assert_equals(2, s.clients.len(), None)?;
    assert_client_session(&realm, &s, &client1, "test-app", "foo1-updated", time1)?;
    assert_client_session(&realm, &s, &client2, "third-party", "foo2-rewrited", time3)?;

    // `detachFromUserSession()` of client1's.
    job.update(&id, false, |s| s.clients.retain(|c| c.client_id != client1))
        .await?;
    let s = deref(job.get(&realm.id, &id, false).await?)?;
    junit::assert_equals(1, s.clients.len(), None)?;
    junit::assert_null(s.client(&client1).map(|c| c.client_id.as_str()), None)?;
    job.commit().await
}

/// `testAuthenticatedClientSession(clientSession, clientId, userSessionId, action, timestamp)`.
fn assert_client_session(
    realm: &Realm,
    s: &UserSession,
    client: &str,
    expected_client_id: &str,
    expected_action: &str,
    expected_timestamp: i64,
) -> Result<(), Stop> {
    let c = deref(s.client(client))?;
    junit::assert_equals_str(
        Some(expected_client_id),
        Some(&client_client_id(realm, c)?),
        None,
    )?;
    junit::assert_equals_str(Some(&s.id), Some(&s.id), None)?;
    junit::assert_equals_str(Some(expected_action), c.action.as_deref(), None)?;
    junit::assert_equals(expected_timestamp, c.timestamp, None)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// UserSessionProviderOfflineTest

async fn offline_sessions_crud() -> Result<(), Stop> {
    let realm = realm_named(TEST)?;
    let mut job = Job::new();
    create_sessions_in(&mut job, &realm).await?;
    job.commit().await?;

    // Persist the 3 user sessions and their client sessions as offline.
    let test_app = client_id_of(&realm, "test-app")?;
    let third_party = client_id_of(&realm, "third-party")?;
    let mut offline: Vec<(String, Vec<String>)> = Vec::new();
    let mut job = Job::new();
    for s in job.by_client(&realm.id, &test_app, false, 0, None).await? {
        let ids = create_offline_session_include_client_sessions(&mut job, &s).await?;
        offline.push((s.id.clone(), ids));
    }
    job.commit().await?;

    let user1 = user_named(&realm, "user1").await?;
    let user2 = user_named(&realm, "user2").await?;
    let mut job = Job::new();
    for (id, clients) in &offline {
        let s = job.get(&realm.id, id, true).await?;
        junit::assert_not_null(s.is_some(), None)?;
        let ids: Vec<String> = deref(s)?.clients.into_iter().map(|c| c.client_id).collect();
        assert_set_equals(&ids, clients)?;
    }
    let clients = clients_with_offline_token(&mut job, &realm, &user1.id).await?;
    junit::assert_equals(2, clients.len(), None)?;
    for c in &clients {
        junit::assert_true(c == "test-app" || c == "third-party", None)?;
    }
    let clients = clients_with_offline_token(&mut job, &realm, &user2.id).await?;
    junit::assert_equals(1, clients.len(), None)?;
    junit::assert_equals_str(Some("test-app"), clients.first().map(String::as_str), None)?;
    junit::assert_equals(session_count(&test_app, true).await?, 3, None)?;
    junit::assert_equals(session_count(&third_party, true).await?, 1, None)?;
    revoke_offline_token(&mut job, &realm.id, &user1.id, &test_app).await?;
    job.commit().await?;

    let mut job = Job::new();
    let listed = job
        .by_client(&realm.id, &third_party, true, 0, Some(10))
        .await?;
    junit::assert_equals(1, listed.len(), None)?;
    junit::assert_equals_str(Some("127.0.0.1"), listed[0].ip_address.as_deref(), None)?;
    let user = deref(user_of(&listed[0]).await?)?;
    junit::assert_equals_str(Some("user1"), Some(&user.username), None)?;
    let clients = clients_with_offline_token(&mut job, &realm, &user1.id).await?;
    junit::assert_equals(1, clients.len(), None)?;
    junit::assert_equals_str(
        Some("third-party"),
        clients.first().map(String::as_str),
        None,
    )?;
    let clients = clients_with_offline_token(&mut job, &realm, &user2.id).await?;
    junit::assert_equals(1, clients.len(), None)?;
    junit::assert_equals_str(Some("test-app"), clients.first().map(String::as_str), None)?;
    revoke_offline_token(&mut job, &realm.id, &user1.id, &third_party).await?;
    job.commit().await?;

    let mut job = Job::new();
    junit::assert_equals(session_count(&test_app, true).await?, 1, None)?;
    junit::assert_equals(session_count(&third_party, true).await?, 0, None)?;
    let listed = job
        .by_client(&realm.id, &test_app, true, 0, Some(10))
        .await?;
    junit::assert_equals(1, listed.len(), None)?;
    junit::assert_equals_str(Some("127.0.0.3"), listed[0].ip_address.as_deref(), None)?;
    let user = deref(user_of(&listed[0]).await?)?;
    junit::assert_equals_str(Some("user2"), Some(&user.username), None)?;
    let clients = clients_with_offline_token(&mut job, &realm, &user1.id).await?;
    junit::assert_equals(0, clients.len(), None)?;
    job.commit().await
}

/// The first job of the offline realm tests: realm `foo` (`createRealm`, default role, the session timeouts), the
/// given clients, `user3`, and `user3`'s session with a client session of each client. Its realm and session ids.
async fn foo_realm_with_session(clients: &[&str]) -> Result<(String, String), Stop> {
    let realm = super::create_realm(&crate::crypto::uuid_v4(), "foo").await?;
    super::commit(&[Write::Update {
        table: "realm",
        key: vec![("id", json!(realm.id))],
        set: vec![
            ("sso_idle_timeout", json!(1800)),
            ("sso_max_lifespan", json!(36000)),
            ("offline_session_idle_timeout", json!(2_592_000)),
        ],
    }])
    .await?;
    let mut writes = super::set_realm_attribute(&realm.id, "offlineSessionMaxLifespan", "5184000");
    let mut st = super::job(&realm).await?;
    for c in clients {
        super::add_client(&mut st, &realm.id, None, c)?;
    }
    let (_, client_writes) = st.finish();
    writes.extend(client_writes);
    super::commit(&writes).await?;
    let realm = realm_named("foo")?;
    let mut st = user_job(&realm.id).await?;
    super::add_user(&mut st, &realm.id, "user3")?;
    super::commit_job(st).await?;

    let user3 = user_named(&realm, "user3").await?;
    let mut job = Job::new();
    let s = job.create_user_session(None, &realm.id, &user3.id, "127.0.0.1", FORM, true, false);
    for c in clients {
        let id = client_id_of(&realm, c)?;
        create_client_session(&mut job, &s.id, &id, "http://redirect", Some("state")).await?;
    }
    job.commit().await?;
    Ok((realm.id.clone(), s.id))
}

/// A staging over the rows `UserProvider.addUser` reads and writes.
async fn user_job(realm_id: &str) -> Result<crate::realm::rows::Staging, Stop> {
    let by_realm = || vec![("realm_id", json!(realm_id))];
    let tables = crate::admin::clients::stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("realm_default_groups", by_realm()),
        ("required_action_provider", by_realm()),
        ("user_entity", by_realm()),
    ])
    .await?;
    Ok(crate::realm::rows::Staging::stored(tables))
}

/// A job that makes `user_session` offline with its client sessions.
async fn make_offline(realm_id: &str, user_session: &str) -> Result<(), Stop> {
    let mut job = Job::new();
    let s = deref(job.get(realm_id, user_session, false).await?)?;
    create_offline_session_include_client_sessions(&mut job, &s).await?;
    job.commit().await
}

async fn offline_on_realm_removed() -> Result<(), Stop> {
    let (realm_id, session_id) = foo_realm_with_session(&["foo-app"]).await?;

    let mut job = Job::new();
    let s = deref(job.get(&realm_id, &session_id, false).await?)?;
    create_offline_session_include_client_sessions(&mut job, &s).await?;
    let offline = deref(job.get(&realm_id, &session_id, true).await?)?;
    junit::assert_equals(1, offline.clients.len(), None)?;
    let realm = deref(crate::realm::realm_by_id(&realm_id))?;
    junit::assert_equals_str(
        Some("foo-app"),
        Some(&client_client_id(&realm, &offline.clients[0])?),
        None,
    )?;
    let user = deref(user_of(&offline).await?)?;
    junit::assert_equals_str(Some("user3"), Some(&user.username), None)?;
    job.commit().await?;

    super::remove_realm_by_id(&realm_id).await?;

    // `createRealm(realmId, "foo")` again, with `foo-app` and `user3`.
    let realm = super::create_realm(&realm_id, "foo").await?;
    let mut st = super::job(&realm).await?;
    super::add_client(&mut st, &realm.id, None, "foo-app")?;
    super::commit_job(st).await?;
    let mut st = user_job(&realm.id).await?;
    super::add_user(&mut st, &realm.id, "user3")?;
    super::commit_job(st).await?;

    let realm = deref(crate::realm::realm_by_id(&realm_id))?;
    let foo_app = client_id_of(&realm, "foo-app")?;
    junit::assert_equals(session_count(&foo_app, true).await?, 0, None)?;
    super::remove_realm_by_id(&realm_id).await
}

async fn offline_on_client_removed() -> Result<(), Stop> {
    let (realm_id, session_id) = foo_realm_with_session(&["foo-app", "bar-app"]).await?;
    let started = now();
    let r = offline_on_client_removed_jobs(&realm_id, &session_id, started).await;
    // finally: `user3` removed, then the realm.
    let realm = deref(crate::realm::realm_by_id(&realm_id))?;
    let user3 = user_named(&realm, "user3").await?;
    super::remove_user(&realm, &user3.id).await?;
    super::remove_realm_by_id(&realm_id).await?;
    r
}

async fn offline_on_client_removed_jobs(
    realm_id: &str,
    session_id: &str,
    started: i64,
) -> Result<(), Stop> {
    make_offline(realm_id, session_id).await?;

    let realm = deref(crate::realm::realm_by_id(realm_id))?;
    let mut job = Job::new();
    let offline = job.get(realm_id, session_id, true).await?;
    let user3 = user_named(&realm, "user3").await?;
    assert_session(
        &realm,
        offline.as_ref(),
        &user3,
        "127.0.0.1",
        started,
        started,
        None,
    )
    .await?;
    job.commit().await?;
    let foo_app = client_id_of(&realm, "foo-app")?;
    super::remove_client(&realm.name, &foo_app).await?;

    let realm = deref(crate::realm::realm_by_id(realm_id))?;
    let mut job = Job::new();
    let offline = deref(job.get(realm_id, session_id, true).await?)?;
    junit::assert_equals(1, offline.clients.len(), None)?;
    junit::assert_equals_str(
        Some("bar-app"),
        Some(&client_client_id(&realm, &offline.clients[0])?),
        None,
    )?;
    job.commit().await?;
    let bar_app = client_id_of(&realm, "bar-app")?;
    super::remove_client(&realm.name, &bar_app).await?;

    let mut job = Job::new();
    let offline = deref(job.get(realm_id, session_id, true).await?)?;
    junit::assert_equals(0, offline.clients.len(), None)?;
    job.commit().await
}

async fn offline_on_user_removed() -> Result<(), Stop> {
    let (realm_id, session_id) = foo_realm_with_session(&["foo-app"]).await?;
    let started = now();
    let r = async {
        make_offline(&realm_id, &session_id).await?;
        let realm = deref(crate::realm::realm_by_id(&realm_id))?;
        let user3 = user_named(&realm, "user3").await?;
        let mut job = Job::new();
        let offline = job.get(&realm_id, &session_id, true).await?;
        assert_session(
            &realm,
            offline.as_ref(),
            &user3,
            "127.0.0.1",
            started,
            started,
            None,
        )
        .await?;
        job.commit().await
    }
    .await;
    let realm = deref(crate::realm::realm_by_id(&realm_id))?;
    let user3 = user_named(&realm, "user3").await?;
    super::remove_user(&realm, &user3.id).await?;
    super::remove_realm(&realm).await?;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> UserSession {
        UserSession {
            id: "s1".into(),
            realm_id: "r".into(),
            user_id: "u".into(),
            ip_address: Some("127.0.0.1".into()),
            auth_method: Some("form".into()),
            remember_me: true,
            started: 100,
            last_session_refresh: 100,
            data_started: 0,
            notes: Notes::new(),
            state: None,
            broker_session_id: None,
            broker_user_id: None,
            offline: false,
            clients: Vec::new(),
        }
    }

    #[test]
    fn user_session_data_is_jacksons_non_null_in_field_order() {
        assert_eq!(
            session().data(),
            r#"{"ipAddress":"127.0.0.1","authMethod":"form","rememberMe":true,"started":0,"notes":{}}"#
        );
    }

    #[test]
    fn a_new_client_session_carries_the_start_notes_and_no_protocol() {
        let s = session();
        let mut c = ClientSession::new("c1", &s, 105);
        c.redirect_uri = Some("http://redirect".into());
        c.notes.insert("state".into(), "state".into());
        assert_eq!(
            c.data(),
            r#"{"redirectUri":"http://redirect","notes":{"clientId":"c1","startedAt":"105","state":"state","userSessionRememberMe":"true","userSessionStartedAt":"100"}}"#
        );
    }

    #[test]
    fn refresh_and_timestamp_only_move_forward() {
        let mut s = session();
        s.set_last_session_refresh(90);
        assert_eq!(s.last_session_refresh, 100);
        s.set_last_session_refresh(110);
        assert_eq!(s.last_session_refresh, 110);
        let mut c = ClientSession::new("c1", &s, 105);
        c.set_timestamp(100);
        assert_eq!(c.timestamp, 105);
    }

    #[test]
    fn a_changed_session_updates_its_row_and_its_client_rows() {
        let mut s = session();
        s.clients.push(ClientSession::new("c1", &s, 100));
        s.clients.push(ClientSession::new("c2", &s, 100));
        let loaded = Loaded {
            session: s.clone(),
            version: 3,
            client_versions: HashMap::from([("c1".into(), 1), ("c2".into(), 0)]),
        };
        let mut now = s.clone();
        now.set_last_session_refresh(120);
        now.clients.retain(|c| c.client_id != "c2");
        now.client_mut("c1").unwrap().action = Some("LOGGED_OUT".into());
        now.clients
            .push(ClientSession::new("c3", &now.clone(), 120));
        let writes = update_writes(&loaded, &now);
        assert_eq!(writes.len(), 4);
        assert!(
            matches!(&writes[0], Write::Update { table: "offline_user_session", set, .. }
            if set.contains(&("version", json!(4))))
        );
        assert!(
            matches!(&writes[1], Write::Delete { table: "offline_client_session", key }
            if key.contains(&("client_id", json!("c2"))))
        );
        assert!(
            matches!(&writes[2], Write::Update { table: "offline_client_session", set, .. }
            if set.contains(&("version", json!(2))))
        );
        assert!(matches!(
            &writes[3],
            Write::Insert {
                table: "offline_client_session",
                ..
            }
        ));
    }

    #[test]
    fn an_unchanged_session_writes_nothing() {
        let mut s = session();
        s.clients.push(ClientSession::new("c1", &s, 100));
        let loaded = Loaded {
            session: s.clone(),
            version: 0,
            client_versions: HashMap::new(),
        };
        assert!(update_writes(&loaded, &s).is_empty());
    }
}
