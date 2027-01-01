//! User and client sessions as Keycloak 26.5.3 persists them with persistent user sessions on (the default): rows of
//! `OFFLINE_USER_SESSION` and `OFFLINE_CLIENT_SESSION`, `offline_flag` `0` for online and `1` for offline sessions,
//! with the `DATA` JSON of `PersistentUserSessionAdapter` and `PersistentAuthenticatedClientSessionAdapter`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};

use crate::json::{JMap, JValue, ObjectWriter};
use crate::store::{self, Write};

/// A session created by a grant: one user session and the client session of the requesting client.
pub struct NewSession {
    pub id: String,
    pub user_id: String,
    pub realm_id: String,
    /// Epoch seconds.
    pub started: i64,
    pub ip_address: String,
    /// `authMethod`: `openid-connect`, or `client_auth` for a service account.
    pub auth_method: &'static str,
    /// `UserSessionModel.State`: `LOGGED_IN` after an authentication flow; a service account's session has none.
    pub state: Option<&'static str>,
    pub remember_me: bool,
    pub user_notes: JMap,
    pub client_internal_id: String,
    pub client_notes: JMap,
    /// `brokerSessionId` (`alias.sid` of a brokered login), the `BROKER_SESSION_ID` column and data member.
    pub broker_session_id: Option<String>,
    /// `brokerUserId` (`alias.id` of a brokered login), a data member.
    pub broker_user_id: Option<String>,
}

impl NewSession {
    /// `PersistentUserSessionData`: brokerSessionId, brokerUserId (a brokered login's), ipAddress, authMethod,
    /// rememberMe, started (always 0), notes, state.
    pub fn user_data(&self) -> String {
        let mut notes = String::new();
        crate::json::write_map(&self.user_notes, &mut notes);
        ObjectWriter::new()
            .str("brokerSessionId", self.broker_session_id.as_deref())
            .str("brokerUserId", self.broker_user_id.as_deref())
            .str(
                "ipAddress",
                Some(self.ip_address.as_str()).filter(|ip| !ip.is_empty()),
            )
            .str("authMethod", Some(self.auth_method))
            .raw(
                "rememberMe",
                if self.remember_me { "true" } else { "false" },
            )
            .num("started", Some(0))
            .raw("notes", &notes)
            .str("state", self.state)
            .finish()
    }

    /// `PersistentClientSessionData`: authMethod, notes. An offline client session holds a `ConcurrentHashMap` copy of
    /// the online one's notes; the notes' order is not contract, the same for both.
    pub fn client_data(&self, _offline: bool) -> String {
        let mut notes = String::new();
        crate::json::write_map(&self.client_notes, &mut notes);
        ObjectWriter::new()
            .str("authMethod", Some("openid-connect"))
            .raw("notes", &notes)
            .finish()
    }

    /// The rows of the session with the given flag (`"0"` online, `"1"` offline).
    pub fn writes(&self, offline_flag: &str) -> Vec<Write> {
        vec![
            Write::Insert {
                table: "offline_user_session",
                values: vec![
                    ("user_session_id", json!(self.id)),
                    ("user_id", json!(self.user_id)),
                    ("realm_id", json!(self.realm_id)),
                    ("created_on", json!(self.started)),
                    ("offline_flag", json!(offline_flag)),
                    ("data", json!(self.user_data())),
                    ("last_session_refresh", json!(self.started)),
                    ("broker_session_id", json!(self.broker_session_id)),
                    ("version", json!(0)),
                    ("remember_me", json!(self.remember_me)),
                ],
            },
            Write::Insert {
                table: "offline_client_session",
                values: vec![
                    ("user_session_id", json!(self.id)),
                    ("client_id", json!(self.client_internal_id)),
                    ("offline_flag", json!(offline_flag)),
                    ("timestamp", json!(self.started)),
                    ("data", json!(self.client_data(offline_flag == "1"))),
                    ("client_storage_provider", json!("local")),
                    ("external_client_id", json!("local")),
                    ("version", json!(0)),
                ],
            },
        ]
    }
}

/// `DeviceActivityManager.attachDevice`: the `KC_DEVICE_NOTE` user session note, when the request has a device.
pub fn attach_device(notes: &mut JMap, device: Option<String>) {
    if let Some(device) = device {
        notes.insert("KC_DEVICE_NOTE".to_owned(), JValue::str(device));
    }
}

/// The client session notes a password grant leaves: `clientId`, `iss`, `scope` (when sent), `startedAt`,
/// `userSessionStartedAt`, `level-of-authentication` (a `HashMap` upstream).
pub fn client_notes(
    client_internal_id: &str,
    issuer: &str,
    scope: Option<&str>,
    started: i64,
) -> JMap {
    let mut notes = JMap::new();
    notes.insert("clientId".to_owned(), JValue::str(client_internal_id));
    notes.insert(
        "userSessionStartedAt".to_owned(),
        JValue::str(started.to_string()),
    );
    notes.insert("iss".to_owned(), JValue::str(issuer));
    if let Some(scope) = scope {
        notes.insert("scope".to_owned(), JValue::str(scope));
    }
    notes.insert("startedAt".to_owned(), JValue::str(started.to_string()));
    notes.insert("level-of-authentication".to_owned(), JValue::str("-1"));
    notes
}

/// The `authenticators-completed` user session note: execution id to completion time. Each completion re-reads the
/// note into a `LinkedHashMap` (Jackson's default `Map`), so the JSON keeps completion order.
pub fn authenticators_completed(executions: &[String], time: i64) -> String {
    let entries: Vec<String> = executions
        .iter()
        .map(|id| format!("{}:{time}", crate::json::json_string(id)))
        .collect();
    format!("{{{}}}", entries.join(","))
}

/// `AuthenticatorUtils.updateCompletedExecutions` for one execution over the previous user session's note: the
/// previous entries in their order (`putAll`), then `execution_id` at `time` (an existing key keeps its place).
pub fn authenticators_completed_merged(
    previous: Option<&str>,
    execution_id: &str,
    time: i64,
) -> String {
    let mut entries: Vec<(String, i64)> = previous.map(ordered_completed).unwrap_or_default();
    match entries.iter_mut().find(|(id, _)| id == execution_id) {
        Some(entry) => entry.1 = time,
        None => entries.push((execution_id.to_owned(), time)),
    }
    let entries: Vec<String> = entries
        .iter()
        .map(|(id, t)| format!("{}:{t}", crate::json::json_string(id)))
        .collect();
    format!("{{{}}}", entries.join(","))
}

/// The note a step-up leaves: `CookieAuthenticator`'s step-up branch merges the previous user session's note with the
/// cookie execution into the authentication session (`updateCompletedExecutions(authSession, authResult.session(),
/// cookie)`, then `attempted`); each form that completes afterwards runs with no user session attached and puts only
/// its own execution at `time`. A forced re-authentication (`requireReauthentication`) never gets here: no merge.
pub fn authenticators_completed_step_up(
    previous: Option<&str>,
    cookie_execution: &str,
    executions: &[String],
    time: i64,
) -> String {
    let mut entries: Vec<(String, i64)> = previous.map(ordered_completed).unwrap_or_default();
    let completed = std::iter::once(cookie_execution).chain(executions.iter().map(String::as_str));
    for execution in completed {
        match entries.iter_mut().find(|(id, _)| id == execution) {
            Some(entry) => entry.1 = time,
            None => entries.push((execution.to_owned(), time)),
        }
    }
    let entries: Vec<String> = entries
        .iter()
        .map(|(id, t)| format!("{}:{t}", crate::json::json_string(id)))
        .collect();
    format!("{{{}}}", entries.join(","))
}

/// The note's `{"<execution id>": <time>}` entries in the note's own order (`LinkedHashMap`); empty when it is not
/// such a map.
fn ordered_completed(note: &str) -> Vec<(String, i64)> {
    let Ok(parsed) = serde_json::from_str::<std::collections::BTreeMap<String, i64>>(note) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, i64)> = parsed.into_iter().collect();
    entries.sort_by_key(|(id, _)| note.find(&format!("{}:", crate::json::json_string(id))));
    entries
}

/// A persisted user session as a refresh reads it back: the `OFFLINE_USER_SESSION` row and the requesting client's
/// `OFFLINE_CLIENT_SESSION` row of the same flag.
#[derive(Debug, Clone)]
pub struct StoredSession {
    pub id: String,
    pub user_id: String,
    pub realm_id: String,
    pub offline: bool,
    /// `getStarted`: the row's `created_on`, epoch seconds.
    pub started: i64,
    pub last_session_refresh: i64,
    pub version: i64,
    pub remember_me: bool,
    /// The user session's notes (`PersistentUserSessionData.notes`).
    pub notes: serde_json::Map<String, Value>,
    /// `PersistentUserSessionData.ipAddress`.
    pub ip_address: String,
    pub client: Option<StoredClientSession>,
    /// `getBrokerSessionId` (`PersistentUserSessionData.brokerSessionId`).
    pub broker_session_id: Option<String>,
    /// `getBrokerUserId` (`PersistentUserSessionData.brokerUserId`).
    pub broker_user_id: Option<String>,
    /// `getState() == LOGGING_OUT` (`PersistentUserSessionData.state`), set by [`set_logging_out`]: every node and a
    /// restarted one read it from the row.
    pub logging_out: bool,
    /// The user a transient session (`UserSessionUtil.createTransientSessionForClient`) was made for, already loaded
    /// and checked enabled: the token request needs no second read. `None` for a stored session.
    pub transient_user: Option<Box<crate::users::User>>,
}

impl StoredSession {
    /// `DefaultKeycloakContext.setUserSession`: `DefaultMappedDiagnosticContextProvider.update` puts the user id, the
    /// session id and the session's IP address into the request's MDC.
    pub fn set_context(&self) {
        // `DefaultKeycloakContext.trace(UserSessionModel)`.
        crate::tracing_provider::trace_context_session(&self.id);
        crate::logging::mdc_request_put("userId", Some(&self.user_id));
        crate::logging::mdc_request_put("sessionId", Some(&self.id));
        let ip = Some(self.ip_address.as_str()).filter(|ip| !ip.is_empty());
        crate::logging::mdc_request_put("ipAddress", ip);
    }

    /// The user session's string notes, for the note mappers.
    pub fn note_strings(&self) -> HashMap<String, String> {
        self.notes
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect()
    }
}

/// A persisted client session.
#[derive(Debug, Clone)]
pub struct StoredClientSession {
    pub client_id: String,
    pub timestamp: i64,
    pub version: i64,
    pub notes: serde_json::Map<String, Value>,
    /// `getAction` (`PersistentClientSessionData.action`), `LOGGED_OUT` once logged out.
    pub action: Option<String>,
}

impl StoredClientSession {
    pub fn note(&self, name: &str) -> Option<&str> {
        self.notes.get(name).and_then(Value::as_str)
    }

    /// The client session's string notes, for the `acr` mapper.
    pub fn note_strings(&self) -> HashMap<String, String> {
        self.notes
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect()
    }

    /// `getStarted`: the `startedAt` note, else the timestamp.
    pub fn started(&self) -> i64 {
        self.note("startedAt")
            .and_then(|s| s.parse().ok())
            .unwrap_or(self.timestamp)
    }
}

/// `PersistentClientSessionData` with the given notes, as `JpaChangesPerformer` writes a client session it read back
/// (Jackson's `LinkedHashMap` order upstream; the notes' order is not contract).
fn client_data_with_notes(notes: &serde_json::Map<String, Value>) -> String {
    let entries: Vec<String> = notes
        .iter()
        .map(|(name, v)| format!("{}:{}", Value::String(name.clone()), v))
        .collect();
    ObjectWriter::new()
        .str("authMethod", Some("openid-connect"))
        .raw("notes", &format!("{{{}}}", entries.join(",")))
        .finish()
}

/// A numeric column as PostgreSQL (number) or the in-memory tables (number or string) hold it.
fn int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

fn notes_of(data: &Value) -> serde_json::Map<String, Value> {
    data.as_str()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .and_then(|d| d.get("notes").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

/// The `action` of a client session's data.
fn action_of(data: &Value) -> Option<String> {
    data.as_str()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .and_then(|d| d.get("action").and_then(Value::as_str).map(str::to_owned))
}

/// The broker session id of an `OFFLINE_USER_SESSION` row: its `BROKER_SESSION_ID` column, else the data member.
fn broker_session_id_of(row: crate::realm::Row<'_>, data: &Value) -> Option<String> {
    row.value("broker_session_id")
        .as_str()
        .or_else(|| data["brokerSessionId"].as_str())
        .map(str::to_owned)
}

/// `getUserSession` / `findOfflineUserSession` on persistent sessions, with the client session of `client_id`.
pub async fn load(
    id: &str,
    offline: bool,
    client_id: &str,
) -> Result<Option<StoredSession>, String> {
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserSessions);
    let flag = if offline { "1" } else { "0" };
    // The user session and the client session are independent reads: one round trip on PostgreSQL.
    let user_key = [
        ("user_session_id", json!(id)),
        ("offline_flag", json!(flag)),
    ];
    let client_key = [
        ("user_session_id", json!(id)),
        ("offline_flag", json!(flag)),
        ("client_id", json!(client_id)),
    ];
    let mut answers = store::backend()
        .select_many(&[
            ("offline_user_session", &user_key[..]),
            ("offline_client_session", &client_key[..]),
        ])
        .await?
        .into_iter();
    let (Some(users), Some(clients)) = (answers.next(), answers.next()) else {
        return Err("session query answered nothing".into());
    };
    let Some(row) = users.first() else {
        return Ok(offline.then(|| cached_offline(id)).flatten());
    };
    let client = clients.first().map(|c| StoredClientSession {
        client_id: c.str("client_id").to_owned(),
        timestamp: int(c.value("timestamp")),
        version: int(c.value("version")),
        notes: notes_of(c.value("data")),
        action: action_of(c.value("data")),
    });
    let data = row
        .value("data")
        .as_str()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .unwrap_or(Value::Null);
    Ok(Some(StoredSession {
        id: row.str("user_session_id").to_owned(),
        user_id: row.str("user_id").to_owned(),
        realm_id: row.str("realm_id").to_owned(),
        offline,
        started: int(row.value("created_on")),
        last_session_refresh: int(row.value("last_session_refresh")),
        version: int(row.value("version")),
        remember_me: row.value("remember_me").as_bool().unwrap_or(false),
        notes: data["notes"].as_object().cloned().unwrap_or_default(),
        ip_address: data["ipAddress"].as_str().unwrap_or_default().to_owned(),
        client,
        broker_session_id: broker_session_id_of(row, &data),
        broker_user_id: data["brokerUserId"].as_str().map(str::to_owned),
        logging_out: logging_out_of(&data),
        transient_user: None,
    }))
}

/// `UserSessionModel.State.LOGGING_OUT` as `DATA.state` names it.
const LOGGING_OUT: &str = "LOGGING_OUT";

fn logging_out_of(data: &Value) -> bool {
    data["state"].as_str() == Some(LOGGING_OUT)
}

/// `userSession.setState(LOGGING_OUT)` on a persistent session ([`set_state`]).
pub async fn set_logging_out(us: &StoredSession) -> Result<(), String> {
    set_state(us, LOGGING_OUT).await
}

/// `userSession.setState`: the row's `DATA` rewritten with the state, its `version` moved on. A session that is gone
/// or already in that state is left as it is.
pub async fn set_state(us: &StoredSession, state: &str) -> Result<(), String> {
    change_user_data(&us.id, us.offline, |data| {
        let changed = data["state"].as_str() != Some(state);
        data["state"] = json!(state);
        changed
    })
    .await
}

/// A change to the user session's `DATA` (`PersistentUserSessionData`): rewritten, its `version` moved on, when
/// `change` says so. A session that is gone is left alone.
pub async fn change_user_data(
    id: &str,
    offline: bool,
    change: impl FnOnce(&mut Value) -> bool,
) -> Result<(), String> {
    let flag = if offline { "1" } else { "0" };
    let key = vec![
        ("user_session_id", json!(id)),
        ("offline_flag", json!(flag)),
    ];
    change_data("offline_user_session", key, change).await
}

/// [`change_user_data`] for the client session of `client_internal_id` (`PersistentClientSessionData`: `notes`,
/// `action`).
pub async fn change_client_data(
    id: &str,
    offline: bool,
    client_internal_id: &str,
    change: impl FnOnce(&mut Value) -> bool,
) -> Result<(), String> {
    let flag = if offline { "1" } else { "0" };
    let key = vec![
        ("user_session_id", json!(id)),
        ("offline_flag", json!(flag)),
        ("client_id", json!(client_internal_id)),
    ];
    change_data("offline_client_session", key, change).await
}

async fn change_data(
    table: &'static str,
    key: Vec<(&'static str, Value)>,
    change: impl FnOnce(&mut Value) -> bool,
) -> Result<(), String> {
    let rows = store::backend().select(table, &key).await?;
    let Some(row) = rows.first() else {
        return Ok(());
    };
    let Some(mut data) = row
        .value("data")
        .as_str()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .filter(Value::is_object)
    else {
        return Ok(());
    };
    if !change(&mut data) {
        return Ok(());
    }
    let set = vec![
        ("data", json!(data.to_string())),
        ("version", json!(int(row.value("version")) + 1)),
    ];
    store::backend()
        .execute(&[Write::Update { table, key, set }])
        .await
}

/// The stored `UserSessionModel.State` of an online session.
pub async fn state(id: &str) -> Result<Option<String>, String> {
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[("user_session_id", json!(id)), ("offline_flag", json!("0"))],
        )
        .await?;
    Ok(rows.first().and_then(|row| {
        let data: Value = serde_json::from_str(row.value("data").as_str()?).ok()?;
        data["state"].as_str().map(str::to_owned)
    }))
}

/// The end of a browser logout (`AuthenticationManager.finishBrowserLogout`): a session with a client session still
/// `LOGGING_OUT` (its logout message waits as an artifact) stays, `LOGGED_OUT_UNCONFIRMED`, until the artifact is
/// resolved; any other is removed.
pub async fn end_browser_session(us: &StoredSession) -> Result<(), String> {
    let unconfirmed = client_sessions(&us.id, us.offline)
        .await?
        .iter()
        .any(|c| c.action.as_deref() == Some(LOGGING_OUT));
    if unconfirmed {
        return set_state(us, "LOGGED_OUT_UNCONFIRMED").await;
    }
    store::backend()
        .execute(&remove_user_session_writes(&us.id, us.offline))
        .await
}

impl StoredSession {
    /// What a refresh at `now` writes (`clientSession.setTimestamp`, `userSession.setLastSessionRefresh`): the new
    /// time and the row's next `version`, each only when the time moves forward. The `DATA` JSON is not rewritten
    /// (verified on the oracle's rows).
    ///
    /// With `notes` (rotation's use counters), the client session's `DATA` is rewritten with them.
    pub fn refresh_writes(
        &self,
        now: i64,
        notes: Option<&serde_json::Map<String, Value>>,
    ) -> Vec<Write> {
        let flag = if self.offline { "1" } else { "0" };
        let mut writes = Vec::new();
        if let Some(c) = &self.client
            && (now > c.timestamp || notes.is_some())
        {
            let mut set = vec![
                ("timestamp", json!(now.max(c.timestamp))),
                ("version", json!(c.version + 1)),
            ];
            if let Some(notes) = notes {
                set.push(("data", json!(client_data_with_notes(notes))));
            }
            writes.push(Write::Update {
                table: "offline_client_session",
                key: vec![
                    ("user_session_id", json!(self.id)),
                    ("client_id", json!(c.client_id)),
                    ("offline_flag", json!(flag)),
                ],
                set,
            });
        }
        if now > self.last_session_refresh {
            writes.push(Write::Update {
                table: "offline_user_session",
                key: vec![
                    ("user_session_id", json!(self.id)),
                    ("offline_flag", json!(flag)),
                ],
                set: vec![
                    ("last_session_refresh", json!(now)),
                    ("version", json!(self.version + 1)),
                ],
            });
        }
        writes
    }
}

/// `UserSessionModel.getAuthenticatedClientSessions`: the client sessions (`OFFLINE_CLIENT_SESSION` rows) of a user
/// session of the given flag, in row order (a map upstream; its order is not contract).
pub async fn client_sessions(id: &str, offline: bool) -> Result<Vec<StoredClientSession>, String> {
    let flag = if offline { "1" } else { "0" };
    Ok(store::backend()
        .select(
            "offline_client_session",
            &[
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?
        .iter()
        .map(|c| StoredClientSession {
            client_id: c.str("client_id").to_owned(),
            timestamp: int(c.value("timestamp")),
            version: int(c.value("version")),
            notes: notes_of(c.value("data")),
            action: action_of(c.value("data")),
        })
        .collect())
}

/// The client sessions (`OFFLINE_CLIENT_SESSION` rows) a user session of the given flag still has.
pub async fn client_session_count(id: &str, offline: bool) -> Result<usize, String> {
    let flag = if offline { "1" } else { "0" };
    Ok(store::backend()
        .select(
            "offline_client_session",
            &[
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?
        .iter()
        .count())
}

/// `removeUserSession` / `removeOfflineUserSession` on persistent sessions: the user session row and every client
/// session row of that flag.
///
/// The removal also drops the session from the node-local cache (`cached_offline`), as Keycloak's
/// `removeOfflineUserSession` removes the cache entry.
pub fn remove_user_session_writes(id: &str, offline: bool) -> Vec<Write> {
    let flag = if offline { "1" } else { "0" };
    if offline {
        offline_cache()
            .lock()
            .expect("offline session cache")
            .remove(id);
    }
    vec![
        Write::Delete {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        },
        Write::Delete {
            table: "offline_user_session",
            key: vec![
                ("user_session_id", json!(id)),
                ("offline_flag", json!(flag)),
            ],
        },
    ]
}

/// `AuthenticatedClientSessionModel.detachFromUserSession` on persistent sessions: the client session row goes.
pub fn detach_client_session_writes(
    id: &str,
    offline: bool,
    client_internal_id: &str,
) -> Vec<Write> {
    let flag = if offline { "1" } else { "0" };
    vec![Write::Delete {
        table: "offline_client_session",
        key: vec![
            ("user_session_id", json!(id)),
            ("offline_flag", json!(flag)),
            ("client_id", json!(client_internal_id)),
        ],
    }]
}

/// `detachFromUserSession` (`AuthenticatedClientSessionAdapter`) on persistent sessions: the client session row goes,
/// and an offline user session left without client sessions loses its row too
/// (`JpaUserSessionPersisterProvider.removeClientSession`); an online one stays. Keycloak leaves that offline user
/// session in the node's session cache, where later requests still find it without the client session ("Session
/// doesn't have required client" rather than "Offline user session not found"); `cached_offline` keeps it likewise.
pub async fn detach_writes(
    stored: &StoredSession,
    client_internal_id: &str,
) -> Result<Vec<Write>, String> {
    let id = stored.id.as_str();
    if stored.offline && client_session_count(id, true).await? <= 1 {
        let writes = remove_user_session_writes(id, true);
        let mut residue = stored.clone();
        residue.client = None;
        offline_cache()
            .lock()
            .expect("offline session cache")
            .insert(id.to_owned(), residue);
        return Ok(writes);
    }
    Ok(detach_client_session_writes(
        id,
        stored.offline,
        client_internal_id,
    ))
}

fn offline_cache() -> &'static Mutex<HashMap<String, StoredSession>> {
    static CACHE: OnceLock<Mutex<HashMap<String, StoredSession>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// An offline user session whose row is gone while Keycloak's node-local cache would still hold it (`detach_writes`),
/// without client sessions. Process-local, as the cache is node-local: a restarted oracle no longer finds it either.
fn cached_offline(id: &str) -> Option<StoredSession> {
    offline_cache()
        .lock()
        .expect("offline session cache")
        .get(id)
        .cloned()
}

/// Detaches the client session of `client_internal_id` and removes the user session when no client session is left
/// (`TokenRevocationEndpoint.revokeClientSession`, `UserSessionManager.removeClientFromOfflineUserSession`). `false`
/// when there was no such client session.
pub async fn detach_client_session(
    id: &str,
    offline: bool,
    client_internal_id: &str,
) -> Result<bool, String> {
    let Some(stored) = load(id, offline, client_internal_id).await? else {
        return Ok(false);
    };
    if stored.client.is_none() {
        return Ok(false);
    }
    let mut writes = detach_client_session_writes(id, offline, client_internal_id);
    if client_session_count(id, offline).await? <= 1 {
        writes = remove_user_session_writes(id, offline);
    }
    store::backend().execute(&writes).await?;
    Ok(true)
}

/// A persisted user session with every client session of its flag, as `getUserSessionsStream` /
/// `getOfflineUserSessionsStream` give them to the admin API.
#[derive(Debug, Clone)]
pub struct ListedSession {
    pub session: StoredSession,
    /// `PersistentUserSessionData.ipAddress`.
    pub ip_address: String,
    pub clients: Vec<StoredClientSession>,
}

/// The user sessions of the given flag a user has in a realm, ordered by id (`findUserSessionsByUserId`'s
/// `ORDER BY sess.userSessionId`), each with its client sessions. Validity is the caller's to check.
pub async fn user_sessions(
    realm_id: &str,
    user_id: &str,
    offline: bool,
) -> Result<Vec<ListedSession>, String> {
    let flag = if offline { "1" } else { "0" };
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[
                ("user_id", json!(user_id)),
                ("realm_id", json!(realm_id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?;
    let mut listed = Vec::new();
    for row in rows.iter() {
        listed.push(listed_session(row, offline).await?);
    }
    listed.sort_by(|a, b| a.session.id.cmp(&b.session.id));
    Ok(listed)
}

/// A listed session from its `OFFLINE_USER_SESSION` row, with every client session of its flag.
async fn listed_session(
    row: crate::realm::Row<'_>,
    offline: bool,
) -> Result<ListedSession, String> {
    let data = row
        .value("data")
        .as_str()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .unwrap_or(Value::Null);
    let id = row.str("user_session_id").to_owned();
    let clients = client_sessions(&id, offline).await?;
    Ok(ListedSession {
        ip_address: data["ipAddress"].as_str().unwrap_or_default().to_owned(),
        session: StoredSession {
            id,
            user_id: row.str("user_id").to_owned(),
            realm_id: row.str("realm_id").to_owned(),
            offline,
            started: int(row.value("created_on")),
            last_session_refresh: int(row.value("last_session_refresh")),
            version: int(row.value("version")),
            remember_me: row.value("remember_me").as_bool().unwrap_or(false),
            notes: data["notes"].as_object().cloned().unwrap_or_default(),
            ip_address: data["ipAddress"].as_str().unwrap_or_default().to_owned(),
            client: None,
            broker_session_id: broker_session_id_of(row, &data),
            broker_user_id: data["brokerUserId"].as_str().map(str::to_owned),
            logging_out: logging_out_of(&data),
            transient_user: None,
        },
        clients,
    })
}

/// The user sessions of the given flag in a realm that hold a client session of `client_internal_id`, ordered by id
/// (`findUserSessionsByClientId`'s join and `ORDER BY sess.userSessionId`), each with every client session of its
/// flag. The idle cut-off and validity are the caller's to check, paging too (`paginatedStream` after them).
pub async fn client_user_sessions(
    realm_id: &str,
    client_internal_id: &str,
    offline: bool,
) -> Result<Vec<ListedSession>, String> {
    let flag = if offline { "1" } else { "0" };
    let client_rows = store::backend()
        .select(
            "offline_client_session",
            &[
                ("client_id", json!(client_internal_id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?;
    let mut listed = Vec::new();
    for c in client_rows.iter() {
        let rows = store::backend()
            .select(
                "offline_user_session",
                &[
                    ("user_session_id", json!(c.str("user_session_id"))),
                    ("realm_id", json!(realm_id)),
                    ("offline_flag", json!(flag)),
                ],
            )
            .await?;
        if let Some(row) = rows.first() {
            listed.push(listed_session(row, offline).await?);
        }
    }
    listed.sort_by(|a, b| a.session.id.cmp(&b.session.id));
    Ok(listed)
}

/// `findClientSessionsCountByClient`: the client sessions of the given flag a client has, expired or not.
pub async fn client_session_count_of_client(
    client_internal_id: &str,
    offline: bool,
) -> Result<usize, String> {
    let flag = if offline { "1" } else { "0" };
    Ok(store::backend()
        .select(
            "offline_client_session",
            &[
                ("client_id", json!(client_internal_id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?
        .iter()
        .count())
}

/// `UserSessionProvider.removeUserSessions(realm)` on persistent sessions (`JpaUserSessionPersisterProvider`'s
/// `deleteClientSessionsByRealm` and `deleteUserSessionsByRealm`): every user session of the realm, online and
/// offline, with its client sessions. The node-local offline residues of the realm go too
/// (`onRemoveUserSessionsEvent`).
pub async fn remove_realm_sessions_writes(realm_id: &str) -> Result<Vec<Write>, String> {
    offline_cache()
        .lock()
        .expect("offline session cache")
        .retain(|_, s| s.realm_id != realm_id);
    let rows = store::backend()
        .select("offline_user_session", &[("realm_id", json!(realm_id))])
        .await?;
    let mut writes = Vec::new();
    for row in rows.iter() {
        writes.push(Write::Delete {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(row.str("user_session_id"))),
                ("offline_flag", row.value("offline_flag").clone()),
            ],
        });
    }
    writes.push(Write::Delete {
        table: "offline_user_session",
        key: vec![("realm_id", json!(realm_id))],
    });
    Ok(writes)
}

/// `JpaUserSessionPersisterProvider.getUserSessionsCountsByClients` (`findClientSessionsClientIds`): the client
/// sessions of the given flag per client id, over the realm's user sessions refreshed at or after
/// `oldest_refresh` (epoch seconds), in first-seen order (a map upstream; its order is not contract).
pub async fn client_session_counts(
    realm_id: &str,
    offline: bool,
    oldest_refresh: i64,
) -> Result<Vec<(String, i64)>, String> {
    let flag = if offline { "1" } else { "0" };
    let users = store::backend()
        .select(
            "offline_user_session",
            &[("realm_id", json!(realm_id)), ("offline_flag", json!(flag))],
        )
        .await?;
    let mut counts: Vec<(String, i64)> = Vec::new();
    for row in users.iter() {
        if int(row.value("last_session_refresh")) < oldest_refresh {
            continue;
        }
        let clients = store::backend()
            .select(
                "offline_client_session",
                &[
                    ("user_session_id", json!(row.str("user_session_id"))),
                    ("offline_flag", json!(flag)),
                ],
            )
            .await?;
        for c in clients.iter() {
            let id = c.str("client_id");
            match counts.iter_mut().find(|(k, _)| k == id) {
                Some((_, n)) => *n += 1,
                None => counts.push((id.to_owned(), 1)),
            }
        }
    }
    Ok(counts)
}

// ---------------------------------------------------------------------------------------------------------------
// Expiration
// ---------------------------------------------------------------------------------------------------------------

/// `SessionTimeoutHelper.PERIODIC_CLEANER_IDLE_TIMEOUT_WINDOW_SECONDS`: the slack the cleaner leaves past every limit.
const CLEANER_WINDOW: i64 = 180;

/// `Details.USER_SESSION_EXPIRED_REASON`.
const EXPIRED_REASON: &str = "user_session_expired";
/// `Details.INVALID_USER_SESSION_REMEMBER_ME_REASON`.
const INVALID_REMEMBER_ME_REASON: &str = "invalid_user_session_remember_me";

/// `RealmExpiration.fromRealm`: the realm's limits in seconds, each `SessionExpirationUtils` getter falling back to its
/// `Constants` default when not positive; `offline_lifespan` is `None` without `offlineSessionMaxLifespanEnabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealmExpiration {
    pub lifespan: i64,
    pub max_idle: i64,
    pub offline_lifespan: Option<i64>,
    pub offline_max_idle: i64,
    pub remember_me_lifespan: i64,
    pub remember_me_max_idle: i64,
}

impl RealmExpiration {
    pub fn of(realm: &crate::realm::Realm) -> RealmExpiration {
        let positive_or = |v: i64, default: i64| if v <= 0 { default } else { v };
        let max_idle = positive_or(realm.column_i64("sso_idle_timeout"), 1800);
        let lifespan = positive_or(realm.column_i64("sso_max_lifespan"), 36000);
        // `RealmAdapter.getAttribute(name, int)`: the default when the attribute is absent.
        let attr = |name: &str| {
            realm
                .attribute(name)
                .and_then(|v| v.trim().parse::<i64>().ok())
        };
        let offline_lifespan =
            (realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true")).then(|| {
                positive_or(
                    attr("offlineSessionMaxLifespan").unwrap_or(5_184_000),
                    5_184_000,
                )
            });
        RealmExpiration {
            lifespan,
            max_idle,
            offline_lifespan,
            offline_max_idle: positive_or(
                realm.column_i64("offline_session_idle_timeout"),
                2_592_000,
            ),
            remember_me_lifespan: lifespan.max(realm.column_i64("sso_max_lifespan_remember_me")),
            remember_me_max_idle: max_idle.max(realm.column_i64("sso_idle_timeout_remember_me")),
        }
    }

    pub fn lifespan(&self, remember_me: bool) -> i64 {
        if remember_me {
            self.remember_me_lifespan
        } else {
            self.lifespan
        }
    }

    pub fn max_idle(&self, remember_me: bool) -> i64 {
        if remember_me {
            self.remember_me_max_idle
        } else {
            self.max_idle
        }
    }
}

/// An `OFFLINE_USER_SESSION` row as the expiration queries project it.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpiryRow {
    pub id: String,
    pub user_id: String,
    pub offline: bool,
    pub created_on: i64,
    pub last_session_refresh: i64,
    /// The `REMEMBER_ME` column (null on rows written before 26.5).
    pub remember_me: Option<bool>,
    /// `PersistentUserSessionData.rememberMe`, read from `DATA` (`UserSessionIdAndRememberMe`).
    pub data_remember_me: bool,
}

/// What `removeExpired` does to one realm's rows.
#[derive(Debug, Default, PartialEq)]
pub struct ExpiryPlan {
    /// Sessions to delete with their client sessions of the same flag, with the event reason, in query order.
    pub delete: Vec<(ExpiryRow, &'static str)>,
    /// `updateUserSessionRememberMeColumn`: online sessions whose null column gets a value.
    pub set_remember_me: Vec<(String, bool)>,
}

/// `JpaUserSessionPersisterProvider.removeExpired(realm)` at `now` over the realm's rows
/// (`UserSessionExpirationLogic`):
/// 1. offline sessions idle past `offlineMaxIdle` or (with the max lifespan on) created before `offlineLifespan`;
/// 2. online sessions with a null `REMEMBER_ME` past the shorter idle or lifespan get the column from `DATA`, or are
///    deleted as invalid when they are remember-me sessions and the realm has remember me off;
/// 3. online sessions past their idle or lifespan, plain then (realm remember me on) remember-me ones; with the realm's
///    remember me off, every remember-me session left is invalid.
///
/// Every limit has the cleaner's 180-second window added, except the column migration's.
pub fn expiry_plan(
    rows: &[ExpiryRow],
    expiration: &RealmExpiration,
    realm_remember_me: bool,
    now: i64,
) -> ExpiryPlan {
    let mut plan = Planner {
        plan: ExpiryPlan::default(),
        gone: std::collections::HashSet::new(),
    };
    // The column as the queries see it after the migration's updates.
    let mut column: HashMap<&str, Option<bool>> = rows
        .iter()
        .filter(|r| !r.offline)
        .map(|r| (r.id.as_str(), r.remember_me))
        .collect();
    let offline = || rows.iter().filter(|r| r.offline);
    let online = || rows.iter().filter(|r| !r.offline);

    // `expireOfflineSessions`: last refresh, then created on (0 when the max lifespan is off: no row is older).
    let oldest_refresh = now - expiration.offline_max_idle - CLEANER_WINDOW;
    for r in offline().filter(|r| r.last_session_refresh < oldest_refresh) {
        plan.take(r, EXPIRED_REASON);
    }
    let oldest_created = expiration
        .offline_lifespan
        .map_or(0, |l| now - l - CLEANER_WINDOW);
    for r in offline().filter(|r| r.created_on < oldest_created) {
        plan.take(r, EXPIRED_REASON);
    }

    // `migrateRememberMe`: by last refresh, then by created on, against the shorter of the two limits, no window.
    let migrate_refresh = now - expiration.max_idle.min(expiration.remember_me_max_idle);
    let migrate_created = now - expiration.lifespan.min(expiration.remember_me_lifespan);
    for by_refresh in [true, false] {
        for r in online() {
            let due = if by_refresh {
                r.last_session_refresh < migrate_refresh
            } else {
                r.created_on < migrate_created
            };
            if !due || column.get(r.id.as_str()).copied().flatten().is_some() || plan.is_gone(r) {
                continue;
            }
            if !r.data_remember_me {
                column.insert(&r.id, Some(false));
                plan.plan.set_remember_me.push((r.id.clone(), false));
            } else if realm_remember_me {
                column.insert(&r.id, Some(true));
                plan.plan.set_remember_me.push((r.id.clone(), true));
            } else {
                plan.take(r, INVALID_REMEMBER_ME_REASON);
            }
        }
    }

    // `expireRegularSessions`: last refresh, then created on, for one `REMEMBER_ME` value.
    let with = |rm: bool| {
        let column = &column;
        move |r: &&ExpiryRow| column.get(r.id.as_str()).copied().flatten() == Some(rm)
    };
    let regular = |plan: &mut Planner, rm: bool| {
        let oldest_refresh = now - expiration.max_idle(rm) - CLEANER_WINDOW;
        let oldest_created = now - expiration.lifespan(rm) - CLEANER_WINDOW;
        for r in online()
            .filter(with(rm))
            .filter(|r| r.last_session_refresh < oldest_refresh)
        {
            plan.take(r, EXPIRED_REASON);
        }
        for r in online()
            .filter(with(rm))
            .filter(|r| r.created_on < oldest_created)
        {
            plan.take(r, EXPIRED_REASON);
        }
    };
    regular(&mut plan, false);
    if realm_remember_me {
        regular(&mut plan, true);
    } else {
        // `deleteInvalidSessions`: `findInvalidRegularUserSessions`, every remember-me session.
        for r in online().filter(with(true)) {
            plan.take(r, INVALID_REMEMBER_ME_REASON);
        }
    }
    plan.plan
}

/// An [`ExpiryPlan`] being built: each session is deleted once, by the first query that finds it (later queries no
/// longer see its row).
struct Planner {
    plan: ExpiryPlan,
    gone: std::collections::HashSet<(String, bool)>,
}

impl Planner {
    fn is_gone(&self, row: &ExpiryRow) -> bool {
        self.gone.contains(&(row.id.clone(), row.offline))
    }

    fn take(&mut self, row: &ExpiryRow, reason: &'static str) {
        if self.gone.insert((row.id.clone(), row.offline)) {
            self.plan.delete.push((row.clone(), reason));
        }
    }
}

/// The realm's `OFFLINE_USER_SESSION` rows as the expiration queries read them.
async fn expiry_rows(realm_id: &str) -> Result<Vec<ExpiryRow>, String> {
    let rows = store::backend()
        .select("offline_user_session", &[("realm_id", json!(realm_id))])
        .await?;
    Ok(rows
        .iter()
        .map(|row| ExpiryRow {
            id: row.str("user_session_id").to_owned(),
            user_id: row.str("user_id").to_owned(),
            offline: row.str("offline_flag") == "1"
                || row.value("offline_flag").as_i64() == Some(1),
            created_on: int(row.value("created_on")),
            last_session_refresh: int(row.value("last_session_refresh")),
            remember_me: row.value("remember_me").as_bool(),
            data_remember_me: row
                .value("data")
                .as_str()
                .and_then(|d| serde_json::from_str::<Value>(d).ok())
                .is_some_and(|d| match &d["rememberMe"] {
                    Value::Bool(b) => *b,
                    Value::String(s) => s.eq_ignore_ascii_case("true"),
                    _ => false,
                }),
        })
        .collect())
}

/// `UserSessionPersisterProvider.removeExpired(realm)` on persistent sessions: deletes the expired user sessions of the
/// realm (online and offline) with their client sessions, fills the null `REMEMBER_ME` columns it comes across, and
/// sends a `USER_SESSION_DELETED` event (`reason` detail, no client, no address) per deleted session.
///
/// It deletes rows only: the cached copy of a session it deletes stays readable until its cache entry expires
/// (`crate::oidc::session_cache`), and the run purges the cached copies whose entries did.
pub async fn remove_expired(realm: &crate::realm::Realm) -> Result<(), String> {
    super::session_cache::purge_expired(realm);
    let now = crate::clock::current_time();
    let rows = expiry_rows(&realm.id).await?;
    let plan = expiry_plan(
        &rows,
        &RealmExpiration::of(realm),
        realm.column_bool("remember_me"),
        now,
    );
    if plan.delete.is_empty() && plan.set_remember_me.is_empty() {
        return Ok(());
    }
    let mut cached = Vec::new();
    for (row, _) in &plan.delete {
        if !super::session_cache::holds(&row.id, row.offline) {
            continue;
        }
        if let Some(session) = load(&row.id, row.offline, "").await? {
            let count = client_session_count(&row.id, row.offline).await?;
            cached.push((session, count));
        }
    }
    let mut writes = Vec::new();
    for (id, value) in &plan.set_remember_me {
        writes.push(Write::Update {
            table: "offline_user_session",
            key: vec![("user_session_id", json!(id)), ("offline_flag", json!("0"))],
            set: vec![("remember_me", json!(value))],
        });
    }
    let request = crate::http1::Request {
        method: String::new(),
        target: String::new(),
        headers: Vec::new(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    let mut events = super::event::EventBuilder::new(realm, &request);
    for (row, reason) in &plan.delete {
        let flag = if row.offline { "1" } else { "0" };
        writes.push(Write::Delete {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(row.id)),
                ("offline_flag", json!(flag)),
            ],
        });
        writes.push(Write::Delete {
            table: "offline_user_session",
            key: vec![
                ("user_session_id", json!(row.id)),
                ("offline_flag", json!(flag)),
            ],
        });
        if row.offline {
            offline_cache()
                .lock()
                .expect("offline session cache")
                .remove(&row.id);
        }
        events
            .event("USER_SESSION_DELETED")
            .user(Some(&row.user_id))
            .session(Some(&row.id))
            .detail(super::event::details::REASON, Some(reason))
            .success();
    }
    let detached = super::session_cache::detach(realm, cached);
    let result = store::backend().execute(&writes).await;
    super::session_cache::keep(detached);
    result?;
    events.flush().await;
    Ok(())
}

/// `InfinispanUserSessionProviderFactory`'s `sessionExpirationPeriod` default and floor, in seconds.
const DEFAULT_EXPIRATION_PERIOD: u64 = 180;
const MIN_EXPIRATION_PERIOD: u64 = 60;

/// `InfinispanUserSessionProviderFactory.init` / `postInit`: reads `sessionExpirationPeriod` (a WARN and the floor
/// below 60 seconds) and starts the `LocalExpirationTask`: one period after start, then one period after each run
/// finished, `removeExpired` for every realm. Needs a Tokio runtime (none: no task, as in one-shot commands).
pub fn init_expiration(config: &crate::config::Config) {
    let configured = config
        .value("spi-user-sessions--infinispan--session-expiration-period")
        .and_then(|v| v.trim().parse::<i64>().ok());
    let period = match configured {
        Some(p) if p < MIN_EXPIRATION_PERIOD as i64 => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.models.sessions.infinispan.InfinispanUserSessionProviderFactory",
                logger_class: "org.jboss.logging.Logger",
                thread: "main",
                thread_id: 1,
                message: &format!(
                    "Invalid user session expiration task period of {p} seconds. Setting it to {MIN_EXPIRATION_PERIOD} seconds"
                ),
            });
            MIN_EXPIRATION_PERIOD
        }
        Some(p) => p as u64,
        None => DEFAULT_EXPIRATION_PERIOD,
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(period)).await;
                // `BaseExpirationTask.purgeExpired`: every realm; a failure is logged and the next run scheduled. The
                // run's duration goes to `keycloak_session_expiration_task_seconds` (`ExpirationTaskFactory`).
                let started = std::time::Instant::now();
                for realm in crate::realm::realms() {
                    if let Err(e) = remove_expired(&realm).await {
                        crate::logging::log(&crate::logging::Record {
                            level: crate::logging::Level::Error,
                            category: "org.keycloak.models.sessions.infinispan.expiration.BaseExpirationTask",
                            logger_class: "org.jboss.logging.Logger",
                            thread: "user-session-purge-expired",
                            thread_id: 1,
                            message: &format!("Unexpected error while removing expired entries from database: {e}"),
                        });
                        break;
                    }
                }
                crate::metrics::session_expiration_task(started.elapsed());
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        id: &str,
        offline: bool,
        created_on: i64,
        refresh: i64,
        rm: Option<bool>,
        data_rm: bool,
    ) -> ExpiryRow {
        ExpiryRow {
            id: id.into(),
            user_id: "u".into(),
            offline,
            created_on,
            last_session_refresh: refresh,
            remember_me: rm,
            data_remember_me: data_rm,
        }
    }

    const NOW: i64 = 1_000_000_000;

    fn defaults() -> RealmExpiration {
        RealmExpiration {
            lifespan: 36000,
            max_idle: 1800,
            offline_lifespan: None,
            offline_max_idle: 2_592_000,
            remember_me_lifespan: 36000,
            remember_me_max_idle: 1800,
        }
    }

    fn deleted(plan: &ExpiryPlan) -> Vec<(&str, &str)> {
        plan.delete
            .iter()
            .map(|(r, reason)| (r.id.as_str(), *reason))
            .collect()
    }

    /// Master's defaults (remember me off, offline max lifespan off): the window, the invalid remember-me sessions,
    /// and the column migration.
    #[test]
    fn realm_without_remember_me() {
        let rows = vec![
            row("fresh", false, NOW - 100, NOW - 100, Some(false), false),
            row("idle", false, NOW - 100, NOW - 1981, Some(false), false),
            row("window", false, NOW - 100, NOW - 1980, Some(false), false),
            row("max", false, NOW - 36181, NOW, Some(false), false),
            row("rm", false, NOW, NOW, Some(true), true),
            row("null-rm", false, NOW, NOW - 1801, None, true),
            row("null-plain", false, NOW, NOW - 1801, None, false),
            row("null-fresh", false, NOW, NOW, None, true),
            row("off-idle", true, NOW, NOW - 2_592_181, Some(false), false),
            row("off-old", true, 0, NOW, Some(false), false),
        ];
        let plan = expiry_plan(&rows, &defaults(), false, NOW);
        assert_eq!(
            deleted(&plan),
            vec![
                ("off-idle", EXPIRED_REASON),
                ("null-rm", INVALID_REMEMBER_ME_REASON),
                ("idle", EXPIRED_REASON),
                ("max", EXPIRED_REASON),
                ("rm", INVALID_REMEMBER_ME_REASON),
            ]
        );
        assert_eq!(plan.set_remember_me, vec![("null-plain".to_owned(), false)]);
    }

    /// Remember me on, the offline max lifespan on: remember-me limits, migration to `true`.
    #[test]
    fn realm_with_remember_me_and_offline_lifespan() {
        let e = RealmExpiration {
            lifespan: 3600,
            max_idle: 600,
            offline_lifespan: Some(5000),
            offline_max_idle: 2000,
            remember_me_lifespan: 7200,
            remember_me_max_idle: 1200,
        };
        let rows = vec![
            row("idle", false, NOW, NOW - 781, Some(false), false),
            row("rm-keep", false, NOW, NOW - 781, Some(true), true),
            row("rm-idle", false, NOW, NOW - 1381, Some(true), true),
            row("rm-max", false, NOW - 7381, NOW, Some(true), true),
            row("max", false, NOW - 3781, NOW, Some(false), false),
            row("null-rm", false, NOW, NOW - 900, None, true),
            row("off-idle", true, NOW, NOW - 2181, None, false),
            row("off-max", true, NOW - 5181, NOW, None, false),
            row("off-keep", true, NOW - 5180, NOW - 2180, None, false),
        ];
        let plan = expiry_plan(&rows, &e, true, NOW);
        assert_eq!(
            deleted(&plan),
            vec![
                ("off-idle", EXPIRED_REASON),
                ("off-max", EXPIRED_REASON),
                ("idle", EXPIRED_REASON),
                ("max", EXPIRED_REASON),
                ("rm-idle", EXPIRED_REASON),
                ("rm-max", EXPIRED_REASON),
            ]
        );
        assert_eq!(plan.set_remember_me, vec![("null-rm".to_owned(), true)]);
    }

    /// A rotation rewrite writes every note (their order is not contract).
    #[test]
    fn rewritten_client_data_keeps_every_note() {
        let data = json!(
            r#"{"authMethod":"openid-connect","notes":{"clientId":"c","scope":"openid","iss":"http://x/realms/master"}}"#
        );
        let mut notes = notes_of(&data);
        notes.insert("refreshTokenPrefix".into(), json!("j"));
        assert_eq!(
            client_data_with_notes(&notes),
            r#"{"authMethod":"openid-connect","notes":{"clientId":"c","iss":"http://x/realms/master","refreshTokenPrefix":"j","scope":"openid"}}"#
        );
    }

    /// The rows an oracle password grant left (research persistence §5.1, `pg-sample-rows-26.5.3.txt`).
    #[test]
    fn data_json_matches_the_oracles_rows() {
        let notes = client_notes(
            "08c736fc-bed6-4c6c-a76e-a282ca8d461b",
            "http://127.0.0.1:38481/realms/master",
            None,
            1790922831,
        );
        let s = NewSession {
            broker_session_id: None,
            broker_user_id: None,
            id: "x".into(),
            user_id: "u".into(),
            realm_id: "r".into(),
            started: 1790922831,
            ip_address: "172.26.0.1".into(),
            auth_method: "openid-connect",
            state: Some("LOGGED_IN"),
            remember_me: false,
            user_notes: JMap::new(),
            client_internal_id: "08c736fc-bed6-4c6c-a76e-a282ca8d461b".into(),
            client_notes: notes,
        };
        assert_eq!(
            s.client_data(false),
            r#"{"authMethod":"openid-connect","notes":{"clientId":"08c736fc-bed6-4c6c-a76e-a282ca8d461b","iss":"http://127.0.0.1:38481/realms/master","level-of-authentication":"-1","startedAt":"1790922831","userSessionStartedAt":"1790922831"}}"#
        );
        assert!(s.user_data().starts_with(
            r#"{"ipAddress":"172.26.0.1","authMethod":"openid-connect","rememberMe":false,"started":0,"notes":{}"#
        ));
        // The offline rows of the oracle's swap test (tests/postgres_tokens.rs) and research persistence §5.1.
        let offline = NewSession {
            client_notes: client_notes(
                "08c736fc-bed6-4c6c-a76e-a282ca8d461b",
                "http://127.0.0.1:38481/realms/master",
                Some("offline_access"),
                1790922848,
            ),
            ..s
        };
        assert_eq!(
            offline.client_data(true),
            r#"{"authMethod":"openid-connect","notes":{"clientId":"08c736fc-bed6-4c6c-a76e-a282ca8d461b","iss":"http://127.0.0.1:38481/realms/master","level-of-authentication":"-1","scope":"offline_access","startedAt":"1790922848","userSessionStartedAt":"1790922848"}}"#
        );
        assert_eq!(
            authenticators_completed(
                &[
                    "125cc910-a1f3-4464-b3f9-ddeb45230a6e".into(),
                    "803c12db-8576-473d-a9d5-d8460329004a".into()
                ],
                1790922831
            ),
            r#"{"125cc910-a1f3-4464-b3f9-ddeb45230a6e":1790922831,"803c12db-8576-473d-a9d5-d8460329004a":1790922831}"#
        );
    }
}
