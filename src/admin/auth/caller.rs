//! The admin API caller's user session, client session and user, read fresh on every request.
//!
//! On PostgreSQL the whole lookup is one statement: the session (`offline_user_session`), whether the token's client
//! still has its client session (`offline_client_session`), and the user with everything `UserAdapter` exposes
//! (attributes, required actions, role mappings, credentials, direct groups with their ancestors, the groups' role
//! mappings and attributes). Before, that took 8 round trips plus 2-3 per group level. Nothing is cached, so the next
//! request sees a logout, a revoked client session, a disabled user or a removed role mapping exactly when the oracle
//! does, whichever code path wrote it.
//!
//! On the dev stores, while the boot transaction is open, and for users that come from a user storage provider (a
//! `f:` storage id or a federation link), the lookup is the store's row selects and [`crate::users::by_id`], as before.

use std::collections::HashMap;

use serde_json::{Value, json};
use tokio_postgres::types::Type;

use crate::store;
use crate::users::{self, Credential, Group, User};

/// The `offline_user_session` columns the validity checks read.
#[derive(Debug, Default)]
pub(crate) struct SessionRow {
    pub user_id: String,
    pub created_on: i64,
    pub last_session_refresh: Option<i64>,
    pub remember_me: bool,
    pub data: Option<String>,
}

/// A user and the role ids `user.hasRole` starts from: its own mappings, then each direct group's and its ancestors'
/// (`RoleUtils.addGroupRoles`), as `oidc::verify::user_role_ids` lists them.
pub(crate) struct Loaded {
    pub user: User,
    pub mapped_role_ids: Vec<String>,
}

/// The user of a session or token, read in the same statement when it could be.
pub(crate) enum UserLookup {
    Loaded(Box<Loaded>),
    /// Not read yet: through `users::by_id` (storage ids, federated users, the dev stores).
    ById(String),
    Missing,
}

impl UserLookup {
    pub async fn resolve(self) -> Result<Option<Loaded>, String> {
        crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
        match self {
            UserLookup::Loaded(l) => Ok(Some(*l)),
            UserLookup::Missing => Ok(None),
            UserLookup::ById(id) => match users::by_id(&id).await? {
                Some(user) => Ok(Some(with_mapped_roles(user).await?)),
                None => Ok(None),
            },
        }
    }
}

/// A user read elsewhere, with the role ids of its groups and their ancestors read from the store.
pub(crate) async fn with_mapped_roles(user: User) -> Result<Loaded, String> {
    let mapped_role_ids = crate::oidc::verify::user_role_ids(&user).await?;
    Ok(Loaded {
        user,
        mapped_role_ids,
    })
}

/// A session and what came with it.
pub(crate) struct Session {
    pub row: SessionRow,
    /// The token's client's client session, when there is one.
    pub client_session: Option<ClientSessionRow>,
    pub user: UserLookup,
}

/// `UserSessionUtil.findValidSessionForAccessToken`'s reads: the session `sid` of `realm_id` (online or offline by
/// `flag`), whether client `client_id` (internal id) has a client session in it, and the session's user.
pub(crate) async fn session(
    sid: &str,
    flag: &str,
    realm_id: &str,
    client_id: &str,
) -> Result<Option<Session>, String> {
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserSessions);
    if let Some(q) = postgres_qualifier() {
        let found = one_statement(&q, Lookup::Session, &[sid, flag, realm_id, client_id]).await?;
        let Some(row) = found.get("s").filter(|s| s.is_object()) else {
            return Ok(None);
        };
        let row = SessionRow {
            user_id: row["user_id"].as_str().unwrap_or_default().to_owned(),
            created_on: row["created_on"].as_i64().unwrap_or(0),
            last_session_refresh: row["last_session_refresh"].as_i64(),
            remember_me: row["remember_me"].as_bool().unwrap_or(false),
            data: row["data"].as_str().map(str::to_owned),
        };
        let user = user_of(&row.user_id, &found);
        return Ok(Some(Session {
            client_session: found["cs"]
                .as_array()
                .map(|cs| ClientSessionRow::of(&cs[0], cs.get(1).unwrap_or(&Value::Null))),
            row,
            user,
        }));
    }
    let backend = store::backend();
    let sessions = backend
        .select(
            "offline_user_session",
            &[
                ("user_session_id", json!(sid)),
                ("offline_flag", json!(flag)),
                ("realm_id", json!(realm_id)),
            ],
        )
        .await?;
    let Some(s) = sessions.first() else {
        return Ok(None);
    };
    let row = SessionRow {
        user_id: s.str("user_id").to_owned(),
        created_on: s.get("created_on").as_i64().unwrap_or(0),
        last_session_refresh: s.get("last_session_refresh").as_i64(),
        remember_me: s.value("remember_me").as_bool().unwrap_or(false),
        data: s.value("data").as_str().map(str::to_owned),
    };
    let client_session = backend
        .select(
            "offline_client_session",
            &[
                ("user_session_id", json!(sid)),
                ("client_id", json!(client_id)),
                ("offline_flag", json!(flag)),
            ],
        )
        .await?
        .first()
        .map(|c| ClientSessionRow::of(c.value("timestamp"), c.value("data")));
    let user = UserLookup::ById(row.user_id.clone());
    Ok(Some(Session {
        row,
        client_session,
        user,
    }))
}

/// The `offline_client_session` columns `checkTokenIssuedAt` reads.
pub(crate) struct ClientSessionRow {
    timestamp: i64,
    data: Option<String>,
}

impl ClientSessionRow {
    /// A row's timestamp (a number on PostgreSQL, a number or a string in the in-memory tables) and data.
    fn of(timestamp: &Value, data: &Value) -> Self {
        Self {
            timestamp: timestamp
                .as_i64()
                .or_else(|| timestamp.as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(0),
            data: data.as_str().map(str::to_owned),
        }
    }

    /// `AccessToken.isIssuedBeforeSessionStart(clientSession.getStarted())`: `getStarted` is the data's `startedAt`
    /// note, else the timestamp. The timestamp only moves forward from the start, so a token issued at or after it
    /// is decided without parsing the data (every admin request).
    pub fn issued_before(&self, iat: i64) -> bool {
        if iat + 1 >= self.timestamp {
            return false;
        }
        let started = self
            .data
            .as_deref()
            .and_then(|d| serde_json::from_str::<Value>(d).ok())
            .and_then(|d| {
                d["notes"]["startedAt"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(self.timestamp);
        iat + 1 < started
    }
}

/// `getUserById` of a token's subject (a transient session's user).
pub(crate) async fn user(id: &str) -> Result<UserLookup, String> {
    match postgres_qualifier() {
        Some(q) if crate::providers::custom_storage::storage_id(id).is_none() => {
            let found = one_statement(&q, Lookup::User, &[id]).await?;
            Ok(user_of(id, &found))
        }
        _ => Ok(UserLookup::ById(id.to_owned())),
    }
}

/// The schema qualifier when the one-statement read applies: PostgreSQL, outside the boot transaction (whose
/// uncommitted rows only the store's own connection sees).
fn postgres_qualifier() -> Option<String> {
    let pg = store::installed()?.postgres()?;
    (!pg.in_boot()).then(|| pg.qualifier.clone())
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Lookup {
    /// `$1` session id, `$2` offline flag, `$3` realm id, `$4` client's internal id.
    Session,
    /// `$1` user id.
    User,
}

/// The statement of `lookup` for schema qualifier `q`. Rows come in physical order (`ORDER BY ctid`), as the store's
/// selects return them.
fn sql(q: &str, lookup: Lookup) -> String {
    let (session, user) = match lookup {
        Lookup::Session => (
            format!(
                "s AS (SELECT user_id, created_on, last_session_refresh, remember_me, data FROM {q}offline_user_session \
                 WHERE user_session_id = $1 AND offline_flag = $2 AND realm_id = $3), "
            ),
            "(SELECT user_id FROM s LIMIT 1)",
        ),
        Lookup::User => (String::new(), "$1"),
    };
    let session_fields = match lookup {
        Lookup::Session => format!(
            "'s', (SELECT row_to_json(s) FROM s LIMIT 1), \
             'cs', (SELECT json_build_array(timestamp, data) FROM {q}offline_client_session \
             WHERE user_session_id = $1 AND client_id = $4 AND offline_flag = $2 LIMIT 1), "
        ),
        Lookup::User => String::new(),
    };
    format!(
        "WITH RECURSIVE {session}\
         u AS (SELECT id, realm_id, username, email, email_verified, enabled, first_name, last_name, created_timestamp, \
         federation_link, service_account_client_link, not_before FROM {q}user_entity WHERE id = {user}), \
         m AS (SELECT group_id, ctid AS c FROM {q}user_group_membership WHERE user_id = (SELECT id FROM u)), \
         g AS (SELECT k.id, k.name, k.parent_group, k.type FROM {q}keycloak_group k WHERE k.id IN (SELECT group_id FROM m) \
         UNION SELECT k.id, k.name, k.parent_group, k.type FROM {q}keycloak_group k JOIN g ON k.id = g.parent_group) \
         SELECT json_build_object({session_fields}\
         'u', (SELECT row_to_json(u) FROM u), \
         'a', (SELECT json_agg(json_build_array(name, coalesce(value, long_value)) ORDER BY ctid) FROM {q}user_attribute \
         WHERE user_id = (SELECT id FROM u)), \
         'ra', (SELECT json_agg(required_action ORDER BY ctid) FROM {q}user_required_action WHERE user_id = (SELECT id FROM u)), \
         'r', (SELECT json_agg(role_id ORDER BY ctid) FROM {q}user_role_mapping WHERE user_id = (SELECT id FROM u)), \
         'c', (SELECT json_agg(json_build_array(id, type, secret_data, credential_data, priority, created_date, version, \
         user_label) ORDER BY ctid) FROM {q}credential WHERE user_id = (SELECT id FROM u)), \
         'm', (SELECT json_agg(group_id ORDER BY c) FROM m), \
         'g', (SELECT json_agg(json_build_array(id, name, parent_group, type)) FROM g), \
         'gr', (SELECT json_agg(json_build_array(group_id, role_id) ORDER BY ctid) FROM {q}group_role_mapping \
         WHERE group_id IN (SELECT id FROM g)), \
         'ga', (SELECT json_agg(json_build_array(group_id, name, value) ORDER BY ctid) FROM {q}group_attribute \
         WHERE group_id IN (SELECT id FROM g)))::text"
    )
}

/// Runs `lookup` on a pooled connection: one round trip once the connection has the statement prepared.
async fn one_statement(q: &str, lookup: Lookup, params: &[&str]) -> Result<Value, String> {
    let sql = sql(q, lookup);
    let types = vec![Type::TEXT; params.len()];
    let client = match crate::storage::postgres::pool::get().await {
        Some(c) => c?,
        None => return Err("no PostgreSQL pool".to_owned()),
    };
    let statement = client
        .prepare_typed_cached(&sql, &types)
        .await
        .map_err(|e| e.to_string())?;
    let args: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
        .iter()
        .map(|p| p as &(dyn tokio_postgres::types::ToSql + Sync))
        .collect();
    let row = client
        .query_one(&statement, &args)
        .await
        .map_err(|e| e.to_string())?;
    let text: String = row.get(0);
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn strings(v: &Value) -> impl Iterator<Item = String> + '_ {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|x| x.as_str().unwrap_or_default().to_owned())
}

fn tuples(v: &Value) -> impl Iterator<Item = &Vec<Value>> + '_ {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

/// The user `id` from the statement's answer; storage-provider users (`f:` ids, a federation link) go through
/// `users::by_id`, which validates them against their provider.
fn user_of(id: &str, found: &Value) -> UserLookup {
    if crate::providers::custom_storage::storage_id(id).is_some() {
        return UserLookup::ById(id.to_owned());
    }
    let u = &found["u"];
    if !u.is_object() {
        return UserLookup::Missing;
    }
    if !u["federation_link"].is_null() {
        return UserLookup::ById(id.to_owned());
    }
    UserLookup::Loaded(Box::new(build(u, found)))
}

/// A keycloak_group row of the statement's `g`.
struct GroupRow {
    name: String,
    parent: Option<String>,
    kind: i64,
}

/// `users::load` over the statement's answer.
fn build(u: &Value, found: &Value) -> Loaded {
    let rows: HashMap<String, GroupRow> = tuples(&found["g"])
        .map(|g| {
            let id = g
                .first()
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let row = GroupRow {
                name: g
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                parent: g
                    .get(2)
                    .and_then(Value::as_str)
                    .filter(|p| !p.trim().is_empty())
                    .map(str::to_owned),
                kind: g.get(3).and_then(Value::as_i64).unwrap_or(0),
            };
            (id, row)
        })
        .collect();
    let mut group_roles: HashMap<&str, Vec<String>> = HashMap::new();
    for gr in tuples(&found["gr"]) {
        if let (Some(g), Some(r)) = (
            gr.first().and_then(Value::as_str),
            gr.get(1).and_then(Value::as_str),
        ) {
            group_roles.entry(g).or_default().push(r.to_owned());
        }
    }
    let mut group_attrs: HashMap<&str, Vec<(String, String)>> = HashMap::new();
    for ga in tuples(&found["ga"]) {
        if let Some(g) = ga.first().and_then(Value::as_str) {
            group_attrs.entry(g).or_default().push((
                ga.get(1)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                ga.get(2)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            ));
        }
    }
    // `users::group`: a realm group (type 0) with its path; organization groups are left out.
    let group = |id: &str| -> Option<Group> {
        let first = rows.get(id)?;
        if first.kind != 0 {
            return None;
        }
        let mut chain = vec![first.name.clone()];
        let mut next = first.parent.as_deref();
        while let Some(pid) = next {
            let Some(p) = rows.get(pid) else { break };
            chain.push(p.name.clone());
            next = p.parent.as_deref();
            if chain.len() > 100 {
                break;
            }
        }
        chain.reverse();
        Some(Group {
            id: id.to_owned(),
            name: first.name.clone(),
            parent: first.parent.clone(),
            role_ids: group_roles.get(id).cloned().unwrap_or_default(),
            path: crate::admin::groups::build_path(&chain),
        })
    };
    let mut groups: Vec<Group> = strings(&found["m"]).filter_map(|id| group(&id)).collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    // `users::lineage_attributes`: the group's attributes, then each ancestor's.
    let group_attributes = groups
        .iter()
        .map(|g| {
            let mut lineage = Vec::new();
            let mut next = Some(g.id.as_str());
            while let Some(id) = next.take() {
                lineage.push(group_attrs.get(id).cloned().unwrap_or_default());
                next = rows.get(id).and_then(|r| r.parent.as_deref());
                if lineage.len() > 100 {
                    break;
                }
            }
            lineage
        })
        .collect();
    let role_ids: Vec<String> = strings(&found["r"]).collect();
    // `users::group_role_ids_with_parents` for each direct group, after the user's own mappings.
    let mut mapped_role_ids = role_ids.clone();
    for g in &groups {
        mapped_role_ids.extend(g.role_ids.iter().cloned());
        let mut parent = g.parent.as_deref();
        let mut depth = 0;
        while let Some(pid) = parent {
            let Some(p) = group(pid) else { break };
            mapped_role_ids.extend(p.role_ids);
            parent = rows.get(pid).and_then(|r| r.parent.as_deref());
            depth += 1;
            if depth > 100 {
                break;
            }
        }
    }
    let mut credentials: Vec<Credential> = tuples(&found["c"])
        .map(|c| {
            let at = |i: usize| c.get(i).unwrap_or(&Value::Null);
            Credential {
                id: at(0).as_str().unwrap_or_default().to_owned(),
                kind: at(1).as_str().unwrap_or_default().to_owned(),
                secret_data: at(2).as_str().unwrap_or_default().to_owned(),
                credential_data: at(3).as_str().unwrap_or_default().to_owned(),
                priority: at(4).as_i64().unwrap_or(0),
                created_date: at(5).as_i64(),
                version: at(6).as_i64().unwrap_or(0),
                user_label: text(at(7)),
            }
        })
        .collect();
    credentials.sort_by_key(|c| c.priority);
    let user = User {
        id: u["id"].as_str().unwrap_or_default().to_owned(),
        realm_id: u["realm_id"].as_str().unwrap_or_default().to_owned(),
        username: u["username"].as_str().unwrap_or_default().to_owned(),
        email: text(&u["email"]),
        email_verified: u["email_verified"].as_bool().unwrap_or(false),
        enabled: u["enabled"].as_bool().unwrap_or(false),
        first_name: text(&u["first_name"]),
        last_name: text(&u["last_name"]),
        created_timestamp: u["created_timestamp"].as_i64(),
        federation_link: None,
        service_account_client_link: text(&u["service_account_client_link"]),
        not_before: u["not_before"].as_i64().unwrap_or(0),
        attributes: tuples(&found["a"])
            .map(|a| {
                (
                    a.first()
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    a.get(1)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect(),
        required_actions: strings(&found["ra"]).collect(),
        role_ids,
        groups,
        group_attributes,
        credentials,
        ..User::default()
    };
    Loaded {
        user,
        mapped_role_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Groups `/top/mid` (member) and `org` (an organization group, type 1, member) with role mappings and attributes.
    #[test]
    fn builds_groups_lineage_and_mapped_roles_as_users_load_does() {
        let found = json!({
            "u": {"id": "u1", "realm_id": "r", "username": "x", "email": null, "email_verified": false, "enabled": true,
                  "first_name": null, "last_name": "l", "created_timestamp": 5, "federation_link": null,
                  "service_account_client_link": null, "not_before": 0},
            "a": [["k", "v"]], "ra": ["VERIFY_EMAIL"], "r": ["ru"],
            "c": [["c2", "otp", "s", "d", 20, 1, null, null], ["c1", "password", "s", "d", 10, 1, 1, "l"]],
            "m": ["org", "mid"],
            "g": [["mid", "mid", "top", 0], ["org", "org", " ", 1], ["top", "top", " ", 0]],
            "gr": [["mid", "rm"], ["top", "rt"], ["org", "ro"]],
            "ga": [["top", "a", "t"]],
        });
        let l = build(&found["u"], &found);
        assert_eq!(l.user.groups.len(), 1);
        assert_eq!(l.user.groups[0].path, "/top/mid");
        assert_eq!(l.user.groups[0].parent.as_deref(), Some("top"));
        assert_eq!(
            l.user.group_attributes,
            vec![vec![vec![], vec![("a".to_owned(), "t".to_owned())]]]
        );
        assert_eq!(l.mapped_role_ids, vec!["ru", "rm", "rt"]);
        assert_eq!(
            l.user
                .credentials
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c1", "c2"]
        );
        assert_eq!(l.user.attributes, vec![("k".to_owned(), "v".to_owned())]);
        assert_eq!(l.user.last_name.as_deref(), Some("l"));
    }
}
