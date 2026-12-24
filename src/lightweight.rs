//! Transient users (`Profile.Feature.TRANSIENT_USERS`, `LightweightUserAdapter`): an identity provider with
//! `doNotStoreUsers` logs its users in without storing them. The user lives in the `keycloak.userModel` note of its
//! user session (`SESSION_NOTE_LIGHTWEIGHT_USER`, a JSON of the adapter's `@JsonIncludeProperties`) and its id is
//! `lightweight-` plus the user session's id, so every lookup by that id reads the session.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use serde_json::{Value, json};

use crate::store::Write;
use crate::users::User;

/// `LightweightUserAdapter.ID_PREFIX`.
pub const ID_PREFIX: &str = "lightweight-";

/// `Constants.SESSION_NOTE_LIGHTWEIGHT_USER`.
pub const NOTE: &str = "keycloak.userModel";

/// `LightweightUserAdapter.isLightweightUser(String)`: the feature is on and the id has the prefix.
pub fn is_id(id: &str) -> bool {
    crate::realm::features::enabled("transient-users") && id.starts_with(ID_PREFIX)
}

/// `LightweightUserAdapter.getLightweightUserId`: the owning user session's id.
pub fn session_id(id: &str) -> Option<&str> {
    id.strip_prefix(ID_PREFIX)
}

/// `LightweightConsentEntity`.
#[derive(Debug, Clone, PartialEq)]
pub struct Consent {
    pub client_id: String,
    pub created_date: i64,
    pub last_updated_date: i64,
    pub granted_client_scopes_ids: Vec<String>,
}

impl Consent {
    fn to_json(&self) -> Value {
        json!({
            "clientId": self.client_id,
            "createdDate": self.created_date,
            "grantedClientScopesIds": self.granted_client_scopes_ids,
            "lastUpdatedDate": self.last_updated_date,
        })
    }

    fn from_json(v: &Value) -> Option<Consent> {
        Some(Consent {
            client_id: v["clientId"].as_str()?.to_owned(),
            created_date: v["createdDate"].as_i64().unwrap_or(0),
            last_updated_date: v["lastUpdatedDate"].as_i64().unwrap_or(0),
            granted_client_scopes_ids: strings(&v["grantedClientScopesIds"]),
        })
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// A transient user with its consents.
#[derive(Debug, Clone)]
pub struct Lightweight {
    pub user: User,
    pub consents: Vec<Consent>,
}

impl Lightweight {
    /// A new transient user (`new LightweightUserAdapter(session, rootSessionId)`, `setUsername`, `setEnabled(true)`):
    /// no default role and no default groups (`addDefaults` is not called).
    pub fn new(realm_id: &str, session_id: &str, username: &str) -> Lightweight {
        Lightweight {
            user: User {
                id: format!("{ID_PREFIX}{session_id}"),
                realm_id: realm_id.to_owned(),
                username: crate::user_profile::java_lower(username),
                enabled: true,
                created_timestamp: Some(crate::clock::current_time_millis()),
                ..User::default()
            },
            consents: Vec::new(),
        }
    }

    /// A user model as it is when its session is created, with no consent yet.
    pub fn of(user: &User) -> Lightweight {
        Lightweight {
            user: user.clone(),
            consents: take_pending(&user.id)
                .map(|l| l.consents)
                .unwrap_or_default(),
        }
    }

    /// `serialize()`: the adapter's JSON.
    pub fn serialize(&self) -> String {
        let u = &self.user;
        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        attributes.insert("username".to_owned(), vec![u.username.clone()]);
        for (name, value) in [
            ("email", &u.email),
            ("firstName", &u.first_name),
            ("lastName", &u.last_name),
        ] {
            if let Some(v) = value {
                attributes.insert(name.to_owned(), vec![v.clone()]);
            }
        }
        for (name, value) in &u.attributes {
            attributes
                .entry(name.clone())
                .or_default()
                .push(value.clone());
        }
        let record = json!({
            "id": u.id,
            "createdTimestamp": u.created_timestamp,
            "emailVerified": u.email_verified,
            "enabled": u.enabled,
            "roleIds": u.role_ids,
            "groupIds": u.groups.iter().map(|g| g.id.clone()).collect::<Vec<_>>(),
            "attributes": attributes,
            "requiredActions": u.required_actions,
            "federationLink": u.federation_link,
            "consents": self.consents.iter().map(Consent::to_json).collect::<Vec<_>>(),
            "serviceAccountClientLink": u.service_account_client_link,
            "readonly": false,
        });
        record.to_string()
    }

    /// `fromString`: the user of `realm_id` the note holds.
    pub async fn parse(realm_id: &str, text: &str) -> Result<Option<Lightweight>, String> {
        let Ok(record) = serde_json::from_str::<Value>(text) else {
            return Ok(None);
        };
        let mut attributes: BTreeMap<String, Vec<String>> = record["attributes"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), strings(v))).collect())
            .unwrap_or_default();
        let mut take = |name: &str| attributes.remove(name).and_then(|v| v.into_iter().next());
        let username = take("username").unwrap_or_default();
        let email = take("email");
        let first_name = take("firstName");
        let last_name = take("lastName");
        let mut groups = Vec::new();
        let mut group_attributes = Vec::new();
        for id in strings(&record["groupIds"]) {
            if let Some((g, lineage)) = crate::users::group_with_lineage(&id).await? {
                groups.push(g);
                group_attributes.push(lineage);
            }
        }
        let user = User {
            id: record["id"].as_str().unwrap_or_default().to_owned(),
            realm_id: realm_id.to_owned(),
            username,
            email,
            email_verified: record["emailVerified"].as_bool().unwrap_or(false),
            enabled: record["enabled"].as_bool().unwrap_or(false),
            first_name,
            last_name,
            created_timestamp: record["createdTimestamp"].as_i64(),
            federation_link: record["federationLink"].as_str().map(str::to_owned),
            service_account_client_link: record["serviceAccountClientLink"]
                .as_str()
                .map(str::to_owned),
            // `NotBeforeCheck.forModel`: the creation time, in seconds.
            not_before: record["createdTimestamp"].as_i64().map_or(0, |t| t / 1000),
            attributes: attributes
                .into_iter()
                .flat_map(|(k, vs)| vs.into_iter().map(move |v| (k.clone(), v)))
                .collect(),
            required_actions: strings(&record["requiredActions"]),
            role_ids: strings(&record["roleIds"]),
            groups,
            group_attributes,
            ..User::default()
        };
        let consents = record["consents"]
            .as_array()
            .map(|a| a.iter().filter_map(Consent::from_json).collect())
            .unwrap_or_default();
        Ok(Some(Lightweight { user, consents }))
    }

    /// The writes that store this user in the notes of its user session `session_id`, online and offline.
    pub async fn note_writes(&self, session_id: &str) -> Result<Vec<Write>, String> {
        let text = self.serialize();
        let mut writes = Vec::new();
        for flag in ["0", "1"] {
            writes.extend(
                crate::oidc::browser::user_note_writes_flag(session_id, flag, &[(NOTE, &text)])
                    .await?,
            );
        }
        Ok(writes)
    }
}

/// The transient user of the id `lightweight-<session id>`: the note of its online user session, else of its offline
/// one (`PersistentUserSessionAdapter.getUser`), else the login in progress's.
pub async fn load(id: &str) -> Result<Option<Lightweight>, String> {
    match load_session(id).await? {
        Some(light) => Ok(Some(light)),
        None => Ok(get_pending(id)),
    }
}

/// [`load`] from the user session alone.
async fn load_session(id: &str) -> Result<Option<Lightweight>, String> {
    let Some(sid) = session_id(id) else {
        return Ok(None);
    };
    for offline in [false, true] {
        let Some(session) = crate::oidc::session::load(sid, offline, "").await? else {
            continue;
        };
        if let Some(text) = session.notes.get(NOTE).and_then(Value::as_str) {
            return Lightweight::parse(&session.realm_id, text).await;
        }
    }
    Ok(None)
}

/// A transient user whose user session does not exist yet (its login's flow, the consent screen included: the adapter
/// lived in the authentication session's note), by user id, with when it was put. [`Lightweight::of`] hands its
/// consents to the new session.
fn pending() -> &'static Mutex<HashMap<String, (i64, Lightweight)>> {
    static PENDING: OnceLock<Mutex<HashMap<String, (i64, Lightweight)>>> = OnceLock::new();
    PENDING.get_or_init(Mutex::default)
}

/// How long a login's transient user is kept without a session (an authentication session's lifespan is shorter).
const PENDING_MS: i64 = 3_600_000;

/// Keeps the user of a login in progress.
pub fn put_pending(light: &Lightweight) {
    let now = crate::clock::current_time_millis();
    if let Ok(mut m) = pending().lock() {
        m.retain(|_, (at, _)| now - *at < PENDING_MS);
        m.insert(light.user.id.clone(), (now, light.clone()));
    }
}

fn get_pending(user_id: &str) -> Option<Lightweight> {
    pending()
        .lock()
        .ok()
        .and_then(|m| m.get(user_id).map(|(_, l)| l.clone()))
}

fn take_pending(user_id: &str) -> Option<Lightweight> {
    pending()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(user_id))
        .map(|(_, l)| l)
}

/// `UserConsentManager.getConsentsStream` of a transient user.
pub async fn consents(user_id: &str) -> Result<Vec<Consent>, String> {
    Ok(load(user_id).await?.map(|l| l.consents).unwrap_or_default())
}

/// The writes that store `consents` as the transient user's (`update()` of the adapter: its note is serialized
/// again); a user with no session yet keeps them for its session.
pub async fn save_consents(user_id: &str, consents: Vec<Consent>) -> Result<Vec<Write>, String> {
    if let Some(mut light) = load_session(user_id).await? {
        light.consents = consents;
        return light
            .note_writes(session_id(user_id).unwrap_or_default())
            .await;
    }
    if let Some(mut light) = get_pending(user_id) {
        light.consents = consents;
        put_pending(&light);
    }
    Ok(Vec::new())
}

/// The writes a mapper or the identity provider prepared for a stored user, applied to a transient user's model:
/// `user_entity` updates, `user_attribute`, `user_role_mapping` and `user_group_membership` rows.
pub async fn apply(user: &mut User, writes: &[Write]) -> Result<(), String> {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let column = |values: &[(&'static str, Value)], name: &str| {
        values
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
    };
    for write in writes {
        match write {
            Write::Update {
                table: "user_entity",
                set,
                ..
            } => {
                for (name, value) in set {
                    match *name {
                        "first_name" => user.first_name = text(value),
                        "last_name" => user.last_name = text(value),
                        "email" => user.email = text(value),
                        "email_verified" => user.email_verified = value.as_bool().unwrap_or(false),
                        "enabled" => user.enabled = value.as_bool().unwrap_or(false),
                        _ => {}
                    }
                }
            }
            Write::Delete {
                table: "user_attribute",
                key,
            } => {
                if let Some(name) = key
                    .iter()
                    .find(|(k, _)| *k == "name")
                    .and_then(|(_, v)| text(v))
                {
                    user.attributes.retain(|(n, _)| *n != name);
                }
            }
            Write::Insert {
                table: "user_attribute",
                values,
            } => {
                let name = column(values, "name")
                    .and_then(|v| text(&v))
                    .unwrap_or_default();
                let value = column(values, "value")
                    .and_then(|v| text(&v))
                    .or_else(|| column(values, "long_value").and_then(|v| text(&v)))
                    .unwrap_or_default();
                user.attributes.push((name, value));
            }
            Write::Insert {
                table: "user_role_mapping",
                values,
            } => {
                if let Some(role) = column(values, "role_id").and_then(|v| text(&v))
                    && !user.role_ids.contains(&role)
                {
                    user.role_ids.push(role);
                }
            }
            Write::Delete {
                table: "user_role_mapping",
                key,
            } => {
                if let Some(role) = key
                    .iter()
                    .find(|(k, _)| *k == "role_id")
                    .and_then(|(_, v)| text(v))
                {
                    user.role_ids.retain(|r| *r != role);
                }
            }
            Write::Insert {
                table: "user_group_membership",
                values,
            } => {
                if let Some(id) = column(values, "group_id").and_then(|v| text(&v))
                    && !user.groups.iter().any(|g| g.id == id)
                    && let Some((g, lineage)) = crate::users::group_with_lineage(&id).await?
                {
                    user.groups.push(g);
                    user.group_attributes.push(lineage);
                }
            }
            Write::Delete {
                table: "user_group_membership",
                key,
            } => {
                if let Some(id) = key
                    .iter()
                    .find(|(k, _)| *k == "group_id")
                    .and_then(|(_, v)| text(v))
                {
                    if let Some(at) = user.groups.iter().position(|g| g.id == id) {
                        user.groups.remove(at);
                        user.group_attributes.remove(at);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
