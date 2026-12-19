//! Admin API writes on SQL Server against the oracle, the counterpart of `tests/postgres_admin.rs`'s swap
//! tests and of `tests/mysql_admin.rs` (1368, 1374) and `tests/oracle_admin.rs` (1326, 1380): the oracle and keyclaw each
//! start on their own SQL Server database, a request list runs against each, and the statuses, the error answers and the
//! rows each request list added to (or removed from) the database are compared after structural id normalisation
//! (`canonical_ids`), generated key material masked. The step lists are a snapshot copied from `tests/oracle_admin.rs` and
//! `tests/oracle/lifecycles.rs` (themselves copies of `tests/postgres_admin.rs`'s), in `tests/mssql/lifecycles.rs`.
//!
//! SQL Server and the oracle run on a dc-pool amd64 stand (never emulated on the Mac); the suite runs ON the stand
//! (`KEYCLOAK_RS_MSSQL_ORACLE_SSH="sh -c"`), so keyclaw reaches the database directly. Variables: see
//! `tests/mssql/admin_harness.rs`. Without them `cargo test` returns at once; run with `--test-threads=1`.
//! `KEYCLOAK_RS_MSSQL_SCENARIOS=user,client` runs a subset of the lifecycles (names in `scenarios()`).

#[path = "common/canonical.rs"]
mod canonical;
#[path = "mssql/create_sessions.rs"]
mod create_sessions;
#[path = "mssql/admin_harness.rs"]
mod harness;
#[path = "mssql/lifecycles.rs"]
mod lifecycles;
mod postgres_support;
#[path = "mssql/swaps.rs"]
mod swaps;

use harness::*;
use postgres_support::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const ADMIN: [(&str, &str); 2] = [
    ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
    ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
];

/// This suite's name for the scoped comparison rules (`canonical::SET_VALUED`): the same as `postgres_admin`.
const SUITE: &str = "postgres_admin";

/// Tables left out: Liquibase's, and the sessions the admin's own login writes.
const SKIPPED: [&str; 8] = [
    "databasechangelog",
    "databasechangeloglock",
    "offline_user_session",
    "offline_client_session",
    "user_session",
    "client_session",
    "user_session_note",
    "client_session_note",
];

type Rows = BTreeMap<String, Vec<Value>>;

/// Every table's rows, keyed by lower-case table name.
fn contents(db: &Db) -> Rows {
    db.texts(
        "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'dbo' AND TABLE_TYPE = 'BASE TABLE'",
    )
    .into_iter()
    .filter(|t| !SKIPPED.contains(&t.to_lowercase().as_str()))
    .map(|t| {
        let rows = db.rows(&t);
        (t.to_lowercase(), rows)
    })
    .collect()
}

/// An answer body as compared: ids and the users' `createdTimestamp` masked, JSON in canonical form.
fn answer_masked(body: &str) -> String {
    let created = regex::Regex::new(r#""createdTimestamp":[0-9]+"#).unwrap();
    canonical::text_in(
        &created.replace_all(&uuid_masked(body), r#""createdTimestamp":0"#),
        SUITE,
    )
}

/// Rows of `after` not in `before` (a multiset difference), and rows of `before` missing from `after`.
fn delta(before: &Rows, after: &Rows) -> (Rows, Rows) {
    let (mut added, mut removed) = (Rows::new(), Rows::new());
    for table in before.keys().chain(after.keys()) {
        let old = before.get(table).cloned().unwrap_or_default();
        let new = after.get(table).cloned().unwrap_or_default();
        let mut remaining = old.clone();
        let mut fresh = Vec::new();
        for row in &new {
            match remaining.iter().position(|r| r == row) {
                Some(i) => {
                    remaining.remove(i);
                }
                None => fresh.push(row.clone()),
            }
        }
        if !fresh.is_empty() {
            added.insert(table.clone(), fresh);
        }
        if !remaining.is_empty() {
            removed.insert(table.clone(), remaining);
        }
    }
    (added, removed)
}

fn admin_token(port: u16) -> String {
    let (status, body) = slow_http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &[(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "token: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    v["access_token"].as_str().unwrap().to_owned()
}

fn request(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    // A fresh token per request: master's access tokens live 60 s.
    slow_http(
        port,
        method,
        path,
        &[
            (
                "Authorization".into(),
                format!("Bearer {}", admin_token(port)),
            ),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(body),
    )
}

/// Generated key material masked; stored JSON in canonical form (`canonical::text_in`); ids made structural.
fn normalised(rows: Rows, order: &[&str]) -> Rows {
    let rows = rows
        .into_iter()
        .map(|(table, rows)| {
            let rows = rows
                .into_iter()
                .map(|mut r| {
                    if table == "component_config"
                        && ["privateKey", "certificate", "secret"]
                            .contains(&r["name"].as_str().unwrap_or_default())
                    {
                        r["value"] = Value::String("{{generated}}".into());
                    }
                    for v in r.as_object_mut().unwrap().values_mut() {
                        if let Value::String(s) = v {
                            *s = canonical::text_in(s, SUITE);
                        }
                    }
                    r
                })
                .collect();
            (table, rows)
        })
        .collect();
    canonical_ids(&rows, order)
}

/// The table order of `canonical_ids` (a realm's rows first, as the PostgreSQL golden has them), then the rest.
fn table_order(sets: &[&Rows]) -> Vec<String> {
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("src/realm/golden/new_realm.json")).unwrap(),
    )
    .unwrap();
    let mut order: Vec<String> = golden["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    for set in sets {
        for t in set.keys() {
            if !order.contains(t) {
                order.push(t.clone());
            }
        }
    }
    order
}

/// Differences between the oracle's and keyclaw's (added, removed) rows, as text; empty when equal.
fn differences(oracle: (Rows, Rows), rs: (Rows, Rows)) -> Vec<String> {
    let order = table_order(&[&oracle.0, &oracle.1, &rs.0, &rs.1]);
    let order: Vec<&str> = order.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for (what, o, r) in [("added", oracle.0, rs.0), ("removed", oracle.1, rs.1)] {
        let (o, r) = (normalised(o, &order), normalised(r, &order));
        let tables: std::collections::BTreeSet<&String> = o.keys().chain(r.keys()).collect();
        for t in tables {
            let (a, b) = (o.get(t), r.get(t));
            if a != b {
                out.push(format!(
                    "{what} {t}:\n  oracle only: {:?}\n  keyclaw only: {:?}",
                    a.into_iter()
                        .flatten()
                        .filter(|x| !b.is_some_and(|b| b.contains(x)))
                        .collect::<Vec<_>>(),
                    b.into_iter()
                        .flatten()
                        .filter(|x| !a.is_some_and(|a| a.contains(x)))
                        .collect::<Vec<_>>()
                ));
            }
        }
    }
    out
}

/// The realms the swap creates, in order: plain, with a caller id and scalar settings, and a duplicate.
const CREATES: [&str; 3] = [
    r#"{"realm":"swap-one"}"#,
    r#"{"realm":"Swap Two","id":"swap-two-id","enabled":false,"displayName":"Two","accessTokenLifespan":120,"bruteForceProtected":true,"failureFactor":5,"sslRequired":"none","registrationEmailAsUsername":true,"duplicateEmailsAllowed":true,"attributes":{"custom":"x","nulled":null}}"#,
    r#"{"realm":"swap-one"}"#,
];

/// Runs `CREATES` against the server on `port`: the answers and the rows added, references to master's own rows given
/// fixed names so they do not depend on which added row names them first.
fn create_all(db: &Db, port: u16) -> (Vec<(u16, String)>, (Rows, Rows)) {
    let before = contents(db);
    let answers = CREATES
        .iter()
        .map(|b| request(port, "POST", "/admin/realms", b))
        .collect();
    let after = contents(db);
    let master = db.texts("SELECT ID FROM REALM WHERE NAME = 'master'")[0].clone();
    let admin = db.texts(&format!(
        "SELECT ID FROM KEYCLOAK_ROLE WHERE REALM_ID = '{master}' AND CLIENT IS NULL AND NAME = 'admin'"
    ))[0]
        .clone();
    let (mut added, removed) = delta(&before, &after);
    for rows in added.values_mut() {
        for row in rows.iter_mut() {
            for v in row.as_object_mut().unwrap().values_mut() {
                if v.as_str() == Some(&master) {
                    *v = Value::String("{{realm:master}}".into());
                } else if v.as_str() == Some(&admin) {
                    *v = Value::String("{{realm-role:master:admin}}".into());
                }
            }
        }
    }
    (answers, (added, removed))
}

#[test]
fn swap_new_realm_rows_equal_the_oracles() {
    let Some(target) = enabled() else { return };
    let (odb, rdb) = (Db::new(target), Db::schema_only(target));
    let mut oracle_side = None;
    oracle(&odb, &mut |p| oracle_side = Some(create_all(&odb, p)));
    let mut rs_side = None;
    rs(&rdb, &ADMIN, &mut |p| rs_side = Some(create_all(&rdb, p)));
    let ((oa, orows), (ra, rrows)) = (oracle_side.unwrap(), rs_side.unwrap());
    let canonical_answers = |answers: Vec<(u16, String)>| -> Vec<(u16, String)> {
        answers
            .into_iter()
            .map(|(s, b)| (s, canonical::text_in(&b, SUITE)))
            .collect()
    };
    assert_eq!(canonical_answers(ra), canonical_answers(oa));
    let d = differences(orows, rrows);
    assert!(d.is_empty(), "{}", d.join("\n"));
}

/// The database port, when the opt-in variables are set; otherwise the test returns at once.
fn enabled() -> Option<u16> {
    let port = harness::port()?;
    if std::env::var_os("KEYCLOAK_RS_MSSQL_ORACLE_SSH").is_none()
        || std::env::var_os("KEYCLOAK_RS_MSSQL_ORACLE_PORT").is_none()
    {
        eprintln!("skipped: set KEYCLOAK_RS_MSSQL_ORACLE_SSH and KEYCLOAK_RS_MSSQL_ORACLE_PORT");
        return None;
    }
    Some(port)
}

// ---- the request lifecycles of postgres_admin.rs, replayed against the oracle and keyclaw -------------

type Step = (&'static str, &'static str, &'static str);

/// `{{user:<realm>:<username>}}`, `{{client:..}}`, `{{scope:..}}`, `{{mapper:<realm>:<client or scope>:<name>}}`,
/// `{{group:..}}`, `{{role:..}}`, `{{client-role:<realm>:<clientId>:<name>}}` in a step: the ids earlier steps created.
fn resolve_placeholders(db: &Db, text: &str) -> String {
    let mut text = text.to_owned();
    for (kind, sql) in [
        (
            "user",
            "SELECT u.ID FROM USER_ENTITY u JOIN REALM r ON r.ID = u.REALM_ID WHERE r.NAME = '{0}' AND u.USERNAME = '{1}'",
        ),
        (
            "client",
            "SELECT c.ID FROM CLIENT c JOIN REALM r ON r.ID = c.REALM_ID WHERE r.NAME = '{0}' AND c.CLIENT_ID = '{1}'",
        ),
        (
            "scope",
            "SELECT s.ID FROM CLIENT_SCOPE s JOIN REALM r ON r.ID = s.REALM_ID WHERE r.NAME = '{0}' AND s.NAME = '{1}'",
        ),
        (
            "component",
            "SELECT c.ID FROM COMPONENT c JOIN REALM r ON r.ID = c.REALM_ID WHERE r.NAME = '{0}' AND c.NAME = '{1}'",
        ),
        (
            "resource",
            "SELECT x.ID FROM RESOURCE_SERVER_RESOURCE x JOIN CLIENT c ON c.ID = x.RESOURCE_SERVER_ID \
             JOIN REALM r ON r.ID = c.REALM_ID WHERE r.NAME = '{0}' AND x.NAME = '{1}'",
        ),
        (
            "org",
            "SELECT o.ID FROM ORG o JOIN REALM r ON r.ID = o.REALM_ID WHERE r.NAME = '{0}' AND o.NAME = '{1}'",
        ),
        (
            "org-group",
            "SELECT g.ID FROM KEYCLOAK_GROUP g JOIN ORG o ON o.GROUP_ID = g.ID JOIN REALM r ON r.ID = o.REALM_ID \
             WHERE r.NAME = '{0}' AND o.NAME = '{1}'",
        ),
        (
            "group",
            "SELECT g.ID FROM KEYCLOAK_GROUP g JOIN REALM r ON r.ID = g.REALM_ID WHERE r.NAME = '{0}' AND g.NAME = '{1}'",
        ),
        (
            "role",
            "SELECT k.ID FROM KEYCLOAK_ROLE k JOIN REALM r ON r.ID IN (k.REALM, k.REALM_ID) WHERE r.NAME = '{0}' \
             AND k.CLIENT_ROLE = 0 AND k.NAME = '{1}'",
        ),
        (
            "client-role",
            "SELECT k.ID FROM KEYCLOAK_ROLE k JOIN CLIENT c ON c.ID = k.CLIENT JOIN REALM r ON r.ID = c.REALM_ID \
             WHERE r.NAME = '{0}' AND c.CLIENT_ID = '{1}' AND k.NAME = '{2}'",
        ),
        (
            "mapper",
            "SELECT m.ID FROM PROTOCOL_MAPPER m LEFT JOIN CLIENT c ON c.ID = m.CLIENT_ID \
             LEFT JOIN CLIENT_SCOPE s ON s.ID = m.CLIENT_SCOPE_ID JOIN REALM r ON r.ID = COALESCE(c.REALM_ID, s.REALM_ID) \
             WHERE r.NAME = '{0}' AND (c.CLIENT_ID = '{1}' OR s.NAME = '{1}') AND m.NAME = '{2}'",
        ),
    ] {
        let open = format!("{{{{{kind}:");
        while let Some(start) = text.find(&open) {
            let end = text[start..].find("}}").unwrap() + start;
            let mut query = sql.to_owned();
            for (i, part) in text[start + open.len()..end].split(':').enumerate() {
                query = query.replace(&format!("{{{i}}}"), part);
            }
            let id = db.texts(&query).first().cloned().unwrap_or_default();
            text.replace_range(start..end + 2, &id);
        }
    }
    text
}

/// Whose token a step carries: a fresh admin token (a token that cannot be had, the realm it is asked of being gone, is sent
/// as none), none at all, or one an earlier answer carried.
enum Bearer {
    Admin,
    None,
    Token(String),
}

fn lifecycle_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    bearer: Bearer,
    media_type: &str,
) -> (u16, String) {
    let mut headers = Vec::new();
    let token = match bearer {
        Bearer::None => None,
        Bearer::Token(t) => Some(t),
        Bearer::Admin => {
            let (status, token) = slow_http(
                port,
                "POST",
                "/realms/master/protocol/openid-connect/token",
                &[(
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                )],
                Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
            );
            (status == 200).then(|| {
                let v: Value = serde_json::from_str(&dechunk(&token)).unwrap();
                v["access_token"].as_str().unwrap().to_owned()
            })
        }
    };
    if let Some(t) = token {
        headers.push(("Authorization".to_owned(), format!("Bearer {t}")));
    }
    if body.is_some() {
        headers.push(("Content-Type".to_owned(), media_type.to_owned()));
    }
    slow_http(port, method, path, &headers, body)
}

/// Replays `steps`: the answers' statuses and the rows the requests added and removed, with master's, the admin user's
/// and `admin-cli`'s ids named, admin event ids, times and addresses masked, UUIDs inside event representations masked.
fn lifecycle(db: &Db, port: u16, steps: &[Step]) -> (Vec<u16>, Rows, Rows) {
    let (statuses, added, removed, _) = lifecycle_answers(db, port, steps);
    (statuses, added, removed)
}

/// [`lifecycle`], also returning each answer's body (dechunked, as received).
fn lifecycle_answers(db: &Db, port: u16, steps: &[Step]) -> (Vec<u16>, Rows, Rows, Vec<String>) {
    let mut answers = Vec::new();
    let before = contents(db);
    let one = |sql: &str| db.texts(sql).first().cloned().unwrap_or_default();
    let master = one("SELECT ID FROM REALM WHERE NAME = 'master'");
    let names = [
        (master.clone(), "{{realm:master}}"),
        (
            one(&format!(
                "SELECT ID FROM KEYCLOAK_ROLE WHERE REALM_ID = '{master}' AND CLIENT IS NULL AND NAME = 'admin'"
            )),
            "{{realm-role:master:admin}}",
        ),
        (
            one(&format!(
                "SELECT ID FROM USER_ENTITY WHERE REALM_ID = '{master}' AND USERNAME = 'admin'"
            )),
            "{{user:admin}}",
        ),
        (
            one(&format!(
                "SELECT ID FROM CLIENT WHERE REALM_ID = '{master}' AND CLIENT_ID = 'admin-cli'"
            )),
            "{{client:admin-cli}}",
        ),
    ];
    let mut statuses = Vec::new();
    // Values earlier answers carried (`{{captured:<name>}}`), for the client registration steps.
    let mut captured: BTreeMap<String, String> = BTreeMap::new();
    for (method, path, body) in steps {
        let resolve = |text: &str| {
            let mut text = resolve_placeholders(db, text);
            for (k, v) in &captured {
                text = text.replace(&format!("{{{{captured:{k}}}}}"), v);
            }
            text
        };
        let (path, body) = (resolve(path), resolve(body));
        // A body starting `AS:<name>\n` is sent with the captured token `<name>` (`AS:-` without any); then `CT:<type>\n`
        // sets the `Content-Type`.
        let (bearer, body) = match body.strip_prefix("AS:").and_then(|b| b.split_once('\n')) {
            Some(("-", rest)) => (Bearer::None, rest.to_owned()),
            Some((n, rest)) => (
                Bearer::Token(captured.get(n).cloned().unwrap_or_default()),
                rest.to_owned(),
            ),
            None => (Bearer::Admin, body.clone()),
        };
        let (media_type, body) = match body.strip_prefix("CT:").and_then(|b| b.split_once('\n')) {
            Some((m, rest)) => (m.to_owned(), rest.to_owned()),
            None => ("application/json".to_owned(), body),
        };
        let body = match body.strip_prefix("GET:") {
            Some(get) => {
                let (status, rep) = lifecycle_request(port, "GET", get, None, Bearer::Admin, "");
                assert_eq!(status, 200, "{get}");
                Some(dechunk(&rep))
            }
            None if body.is_empty() => None,
            None => Some(body),
        };
        let (status, answer) =
            lifecycle_request(port, method, &path, body.as_deref(), bearer, &media_type);
        let answer = dechunk(&answer);
        eprintln!("{method} {path} -> {status} {answer}");
        statuses.push(status);
        answers.push(answer.clone());
        if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(&answer) {
            for key in [
                "id",
                "token",
                "client_id",
                "registration_access_token",
                "registrationAccessToken",
            ] {
                if let Some(v) = m.get(key).and_then(Value::as_str) {
                    captured.insert(key.to_owned(), v.to_owned());
                }
            }
        }
    }
    let after = contents(db);
    let name = |rows: Rows| -> Rows {
        rows.into_iter()
            .map(|(table, rows)| {
                let rows =
                    rows.into_iter()
                        .map(|mut r| {
                            for v in r.as_object_mut().unwrap().values_mut() {
                                if let Some((_, n)) = names.iter().find(|(id, _)| {
                                    !id.is_empty() && v.as_str() == Some(id.as_str())
                                }) {
                                    *v = Value::String((*n).to_owned());
                                }
                            }
                            if table == "admin_event_entity" {
                                r["id"] = json!("<id>");
                                r["admin_event_time"] = json!(0);
                                r["ip_address"] = json!("<ip>");
                                if let Some(rep) = r["representation"].as_str() {
                                    r["representation"] = json!(uuid_masked(rep));
                                }
                            }
                            r
                        })
                        .collect();
                (table, rows)
            })
            .collect()
    };
    let (added, removed) = delta(&before, &after);
    (statuses, name(added), name(removed), answers)
}

type Volatile = fn(Rows) -> Rows;

/// The scenarios in the order they run on one start; the realm lifecycle is last (it deletes `master`).
fn scenarios() -> Vec<(&'static str, Vec<Step>, Volatile)> {
    use lifecycles::*;
    // Lists built at run time live for the process.
    fn leak(v: Vec<(&'static str, &'static str, String)>) -> Vec<Step> {
        v.into_iter()
            .map(|(m, p, b)| (m, p, &*Box::leak(b.into_boxed_str())))
            .collect()
    }
    fn plus(mut a: Vec<Step>, extra: Vec<String>) -> Vec<Step> {
        for b in extra {
            a.push(("POST", "/admin/realms", Box::leak(b.into_boxed_str())));
        }
        a
    }
    vec![
        ("user", USER_LIFECYCLE.to_vec(), user_volatile),
        ("client", CLIENT_LIFECYCLE.to_vec(), client_volatile),
        ("role", ROLE_LIFECYCLE.to_vec(), client_volatile),
        ("group", GROUP_LIFECYCLE.to_vec(), group_volatile),
        (
            "partial-import",
            PARTIAL_IMPORT_LIFECYCLE.to_vec(),
            group_volatile,
        ),
        (
            "password-history",
            PASSWORD_HISTORY_LIFECYCLE.to_vec(),
            user_volatile,
        ),
        (
            "user-storage-removal",
            USER_STORAGE_REMOVAL.to_vec(),
            component_volatile,
        ),
        (
            "hashed-password",
            HASHED_PASSWORD_LIFECYCLE.to_vec(),
            hashed_password_volatile,
        ),
        ("idp", IDP_LIFECYCLE.to_vec(), user_volatile),
        ("idp-types", IDP_TYPES_LIFECYCLE.to_vec(), user_volatile),
        (
            "federated-identity",
            FEDERATED_IDENTITY_LIFECYCLE.to_vec(),
            user_volatile,
        ),
        (
            "mapper-sync",
            MAPPER_SYNC_LIFECYCLE.to_vec(),
            group_volatile,
        ),
        (
            "registration",
            REGISTRATION_LIFECYCLE.to_vec(),
            registration_volatile,
        ),
        (
            "registration-authz",
            AUTHZ_REGISTRATION_LIFECYCLE.to_vec(),
            |r| authz_volatile(registration_volatile(r)),
        ),
        ("authz", AUTHZ_LIFECYCLE.to_vec(), authz_volatile),
        (
            "organization",
            ORGANIZATION_LIFECYCLE.to_vec(),
            organization_volatile,
        ),
        (
            "organization-idp",
            ORGANIZATION_IDP_LIFECYCLE.to_vec(),
            organization_idp_volatile,
        ),
        (
            "organization-group",
            ORG_GROUP_LIFECYCLE.to_vec(),
            organization_volatile,
        ),
        (
            "client-node",
            CLIENT_NODE_LIFECYCLE.to_vec(),
            client_node_volatile,
        ),
        (
            "admin-permissions",
            ADMIN_PERMISSIONS_LIFECYCLE.to_vec(),
            client_volatile,
        ),
        (
            "fgap-removal",
            FGAP_REMOVAL_LIFECYCLE.to_vec(),
            fgap_removal_volatile,
        ),
        (
            "authentication",
            AUTHENTICATION_LIFECYCLE.to_vec(),
            user_volatile,
        ),
        (
            "required-action",
            REQUIRED_ACTIONS_LIFECYCLE.to_vec(),
            user_volatile,
        ),
        (
            "localization",
            LOCALIZATION_LIFECYCLE.to_vec(),
            user_volatile,
        ),
        (
            "flow-overrides",
            FLOW_OVERRIDES_LIFECYCLE.to_vec(),
            client_volatile,
        ),
        (
            "frontchannel",
            FRONTCHANNEL_LIFECYCLE.to_vec(),
            frontchannel_volatile,
        ),
        ("import", IMPORTS.to_vec(), import_volatile),
        ("import-4", IMPORTS_039_4.to_vec(), import_039_4_volatile),
        ("import-5", IMPORTS_0039.to_vec(), import_0039_volatile),
        ("component", leak(component_lifecycle()), component_volatile),
        ("ldap", leak(ldap_lifecycle()), user_volatile),
        (
            "import-2",
            plus(IMPORTS_039_2.to_vec(), flow_imports()),
            import_volatile,
        ),
        (
            "import-3",
            plus(IMPORTS_039_3.to_vec(), upstream_exports()),
            import_039_3_volatile,
        ),
        ("realm", LIFECYCLE.to_vec(), |r| r),
    ]
}

/// Every selected scenario on the oracle (one start) and on keyclaw (one start); returns the differences per scenario.
fn swap_lifecycles() -> Vec<(String, Vec<String>)> {
    let Some(target) = enabled() else {
        return vec![];
    };
    let only = std::env::var("KEYCLOAK_RS_MSSQL_SCENARIOS").ok();
    let chosen: Vec<_> = scenarios()
        .into_iter()
        .filter(|(n, _, _)| only.as_ref().is_none_or(|o| o.split(',').any(|x| x == *n)))
        .collect();
    let (odb, rdb) = (Db::new(target), Db::schema_only(target));
    let mut oracle_side = Vec::new();
    oracle(&odb, &mut |p| {
        for (name, steps, _) in &chosen {
            eprintln!("== oracle {name}");
            oracle_side.push(lifecycle_answers(&odb, p, steps));
        }
    });
    let mut rs_side = Vec::new();
    rs(&rdb, &ADMIN, &mut |p| {
        for (name, steps, _) in &chosen {
            eprintln!("== keyclaw {name}");
            rs_side.push(lifecycle_answers(&rdb, p, steps));
        }
    });
    chosen
        .iter()
        .zip(oracle_side.into_iter().zip(rs_side))
        .map(
            |((name, steps, volatile), ((os, oa, orm, oans), (rs_s, ra, rrm, rans)))| {
                let mut d = Vec::new();
                if os != rs_s {
                    d.push(format!("statuses: oracle {os:?}, keyclaw {rs_s:?}"));
                }
                // Error answers (status 400 and up, driver text of the SQL Server JDBC driver included) must read the same.
                for (i, ((o, r), status)) in oans.iter().zip(&rans).zip(&os).enumerate() {
                    if *status >= 400 && answer_masked(o) != answer_masked(r) {
                        d.push(format!(
                            "error answer of {} {} ({status}):\n  oracle:  {}\n  keyclaw: {}",
                            steps[i].0,
                            steps[i].1,
                            answer_masked(o),
                            answer_masked(r)
                        ));
                    }
                }
                let order = table_order(&[&oa, &orm, &ra, &rrm]);
                let order: Vec<&str> = order.iter().map(String::as_str).collect();
                for (what, o, r) in [("added", oa, ra), ("removed", orm, rrm)] {
                    let (o, r) = (
                        normalised(volatile(o), &order),
                        normalised(volatile(r), &order),
                    );
                    let tables: std::collections::BTreeSet<&String> =
                        o.keys().chain(r.keys()).collect();
                    for t in tables {
                        let (a, b) = (o.get(t), r.get(t));
                        if a != b {
                            d.push(format!(
                                "{what} {t}:\n  oracle only: {:?}\n  keyclaw only: {:?}",
                                a.into_iter()
                                    .flatten()
                                    .filter(|x| !b.is_some_and(|b| b.contains(x)))
                                    .collect::<Vec<_>>(),
                                b.into_iter()
                                    .flatten()
                                    .filter(|x| !a.is_some_and(|a| a.contains(x)))
                                    .collect::<Vec<_>>()
                            ));
                        }
                    }
                }
                (name.to_string(), d)
            },
        )
        .collect()
}

fn swap_lifecycles_equal_the_oracles_inner() {
    let results = swap_lifecycles();
    let mut failed = false;
    for (name, d) in &results {
        if d.is_empty() {
            eprintln!("SCENARIO {name}: equal to the oracle");
        } else {
            failed = true;
            eprintln!("SCENARIO {name}: DIFFERS\n{}", d.join("\n"));
        }
    }
    assert!(
        !failed,
        "scenarios differing from the oracle: see SCENARIO lines"
    );
}

#[test]
fn swap_lifecycles_equal_the_oracles() {
    swap_lifecycles_equal_the_oracles_inner()
}

/// One request of the lifecycle the swap test replays: method, path, body. A body of `GET:<path>` is the answer of a
/// `GET` of that path, put back as it came.
const LIFECYCLE: [(&str, &str, &str); 20] = [
    (
        "PUT",
        "/admin/realms/master",
        r#"{"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"life","enabled":true,"groups":[{"name":"g1"},{"name":"g2"}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/life",
        r#"{"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"displayName":"Life"}"#,
    ),
    (
        "PUT",
        "/admin/realms/life",
        r#"{"accessTokenLifespan":"120","registrationEmailAsUsername":true,"passwordPolicy":"length(9) and digits","eventsListeners":["jboss-logging","email"],"enabledEventTypes":["LOGIN","LOGOUT"],"supportedLocales":["en","de"],"internationalizationEnabled":true,"defaultLocale":"de","requiredCredentials":["password","otp"],"smtpServer":{"host":"h","from":"a@b.c","auth":"true","user":"u","password":"p"},"browserSecurityHeaders":{"xFrameOptions":"DENY"},"otpPolicyType":"hotp","webAuthnPolicyRpEntityName":"rp","webAuthnPolicyExtraOrigins":["https://a"],"attributes":{"custom":"x","nulled":null,"cibaExpiresIn":"200"},"bruteForceStrategy":0}"#,
    ),
    ("PUT", "/admin/realms/life", "GET:/admin/realms/life"),
    (
        "PUT",
        "/admin/realms/life",
        r#"{"smtpServer":{"host":"h2","from":"a@b.c","auth":"true","user":"u","password":"**********"},"clientProfiles":{"profiles":[]},"clientPolicies":{"policies":[]}}"#,
    ),
    // Client profiles and policies: stored, a refused policy leaves them, and a put-back keeps them.
    (
        "PUT",
        "/admin/realms/life",
        r#"{"clientProfiles":{"profiles":[{"name":"jc","executors":[{"executor":"jwt-claim-enforcer","configuration":{"claim-name":"sub","b":1.50,"a":[1,null]}}]}]},"clientPolicies":{"policies":[{"name":"p","enabled":true,"conditions":[{"condition":"grant-type","configuration":{"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"]}}],"profiles":["jc","fapi-ciba"]}]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/life",
        r#"{"clientPolicies":{"policies":[{"name":"p","profiles":["missing"]}]}}"#,
    ),
    ("PUT", "/admin/realms/life", "GET:/admin/realms/life"),
    // Default groups: set, an unknown path refused (nothing written), replaced.
    (
        "PUT",
        "/admin/realms/life",
        r#"{"defaultGroups":["/g2","g1"]}"#,
    ),
    (
        "PUT",
        "/admin/realms/life",
        r#"{"defaultGroups":["/g1","/nope"]}"#,
    ),
    ("PUT", "/admin/realms/life", r#"{"defaultGroups":["/g1/"]}"#),
    ("PUT", "/admin/realms/life", r#"{"realm":"Life 2"}"#),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"gone","id":"gone-id"}"#,
    ),
    ("PUT", "/admin/realms/gone", r#"{"realm":"Life 2"}"#),
    ("DELETE", "/admin/realms/gone", ""),
    ("DELETE", "/admin/realms/master", ""),
    ("PUT", "/admin/realms/master", "GET:/admin/realms/master"),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"gone","id":"gone-id-2"}"#,
    ),
    ("DELETE", "/admin/realms/gone", ""),
];

/// A chunked HTTP/1.1 body decoded (`postgres_support::http` returns it raw).
fn dechunk(body: &str) -> String {
    if body.starts_with('{') || body.starts_with('[') || body.is_empty() {
        return body.to_owned();
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        out.push_str(&after[..n]);
        rest = &after[n + 2..];
    }
    out
}

fn uuid_masked(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let candidate = s.get(i..i + 36).filter(|c| {
            c.bytes().enumerate().all(|(k, ch)| match k {
                8 | 13 | 18 | 23 => ch == b'-',
                _ => ch.is_ascii_hexdigit(),
            })
        });
        if let Some(_) = candidate {
            out.push_str("<uuid>");
            i += 36;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// The user requests, on a realm with admin events and details on: creates with attributes, required
/// actions and a temporary password, the user profile's unmanaged policy, a long attribute value, partial and
/// attribute updates, a password reset, the email constraint under duplicate emails, a delete and a profile reset.
const USER_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ul","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/ul/users",
        r#"{"username":"Alice","email":"Alice@Example.com","firstName":"A","lastName":"L","enabled":true,"requiredActions":["VERIFY_EMAIL"],"attributes":{"dropped":["x"]},"credentials":[{"type":"password","value":"pw","temporary":true}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/ul/users/profile",
        r#"{"attributes":[{"name":"username"},{"name":"email"},{"name":"firstName","permissions":{"edit":["admin"]}},{"name":"lastName","permissions":{"edit":["admin"]}}],"unmanagedAttributePolicy":"ENABLED"}"#,
    ),
    (
        "POST",
        "/admin/realms/ul/users",
        r#"{"username":"bob","email":"bob@example.com","attributes":{"big":["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],"multi":["a","b"]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/ul/users/{{user:ul:alice}}",
        r#"{"firstName":"New","requiredActions":["UPDATE_PROFILE"],"emailVerified":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/ul/users/{{user:ul:bob}}",
        r#"{"attributes":{"multi":["c"]},"lastName":"Builder"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ul/users/{{user:ul:alice}}/reset-password",
        r#"{"value":"secret","temporary":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/ul",
        r#"{"duplicateEmailsAllowed":true}"#,
    ),
    (
        "POST",
        "/admin/realms/ul/users",
        r#"{"username":"carol","email":"alice@example.com","credentials":[{"type":"password","value":"pw2"}]}"#,
    ),
    ("DELETE", "/admin/realms/ul/users/{{user:ul:bob}}", ""),
    ("PUT", "/admin/realms/ul/users/profile", "null"),
    (
        "DELETE",
        "/admin/realms/ul/users/{{user:ul:carol}}/credentials/nope",
        "",
    ),
];

/// Random or time-dependent user columns masked (JSON text columns are canonicalised by [`normalised`]).
fn user_volatile(mut rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "user_entity" => r["created_timestamp"] = json!(0),
                "credential" => {
                    r["created_date"] = json!(0);
                    r["secret_data"] = json!("<secret>");
                }
                "admin_event_entity" => {
                    if let Some(path) = r["resource_path"].as_str() {
                        r["resource_path"] = json!(uuid_masked(path));
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

/// Client, protocol mapper and client scope administration, in the shapes upstream's test framework and
/// suites send (`OAuthClientSupplier`, `ClientSupplier`, `*ProtocolMapperTest`, `ClientScopeEvaluateTest`).
const CLIENT_LIFECYCLE: [(&str, &str, &str); 31] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cl","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"test-app","enabled":true,"serviceAccountsEnabled":true,"directAccessGrantsEnabled":true,"attributes":{"oauth2.jwt.authorization.grant.enabled":"true","oauth2.jwt.authorization.grant.idp":"authorization-grant-idp-alias"},"secret":"test-secret","redirectUris":["http://127.0.0.1:8500/callback/oauth"]}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"test-app"}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"oidcMapperClient","name":"oidcMapperClient","protocol":"openid-connect","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"samlMapperClient","name":"samlMapperClient","protocol":"saml","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"pub","publicClient":true,"rootUrl":"http://localhost:8080/app","protocol":"openid-connect"}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients",
        r#"{"clientId":"bearer","bearerOnly":true,"webOrigins":["+"],"defaultClientScopes":["email"],"optionalClientScopes":["phone"]}"#,
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:test-app}}",
        r#"{"clientId":"test-app","serviceAccountsEnabled":false,"redirectUris":["http://b/*"],"attributes":{"x":"1","oauth2.jwt.authorization.grant.idp":""},"protocolMappers":[{"name":"hc","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y","id.token.claim":"true"}}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:test-app}}",
        r#"{"clientId":"renamed","serviceAccountsEnabled":true,"webOrigins":["+"],"publicClient":false,"protocolMappers":[{"name":"hc","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"z"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/protocol-mappers/models",
        r#"{"protocol":"openid-connect","name":"web-origins","protocolMapper":"oidc-allowed-origins-mapper","config":{}}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/protocol-mappers/models",
        r#"{"protocol":"openid-connect","name":"web-origins","protocolMapper":"oidc-allowed-origins-mapper","config":{}}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/protocol-mappers/models",
        r#"{"protocol":"openid-connect","name":"hr","protocolMapper":"oidc-hardcoded-role-mapper","config":{"role":"myrole","empty":""}}"#,
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/protocol-mappers/models/{{mapper:cl:oidcMapperClient:hr}}",
        r#"{"id":"{{mapper:cl:oidcMapperClient:hr}}","protocol":"openid-connect","name":"hr","protocolMapper":"oidc-hardcoded-role-mapper","config":{"role":"other"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/protocol-mappers/models/{{mapper:cl:oidcMapperClient:web-origins}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/cl/clients/{{client:cl:samlMapperClient}}/protocol-mappers/add-models",
        r#"[{"protocol":"saml","name":"rl","protocolMapper":"saml-role-list-mapper","config":{"single":"false"}},{"protocol":"saml","name":"rn","protocolMapper":"saml-role-name-mapper","config":{"role":"a","new.role.name":"b"}}]"#,
    ),
    (
        "POST",
        "/admin/realms/cl/client-scopes",
        r#"{"name":"oidcMapperClient-scope","protocol":"openid-connect"}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/client-scopes",
        r#"{"name":"full-scope","description":"d","protocol":"saml","attributes":{"include.in.token.scope":"true"},"protocolMappers":[{"name":"m","protocol":"saml","protocolMapper":"saml-role-list-mapper","config":{"single":"true"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/cl/client-scopes/{{scope:cl:oidcMapperClient-scope}}/protocol-mappers/models",
        r#"{"protocol":"openid-connect","name":"hr","protocolMapper":"oidc-hardcoded-role-mapper","config":{"role":"myrole"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/cl/client-scopes/{{scope:cl:full-scope}}",
        r#"{"name":"full-scope","description":"e","attributes":{"include.in.token.scope":"false","x":"y"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/cl/default-default-client-scopes/{{scope:cl:oidcMapperClient-scope}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/cl/default-optional-client-scopes/{{scope:cl:phone}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/default-client-scopes/{{scope:cl:basic}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/optional-client-scopes/{{scope:cl:oidcMapperClient-scope}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:oidcMapperClient}}/default-client-scopes/{{scope:cl:basic}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/cl/client-scopes/{{scope:cl:oidcMapperClient-scope}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/cl/clients/{{client:cl:pub}}/client-secret",
        "",
    ),
    (
        "GET",
        "/admin/realms/cl/clients/{{client:cl:samlMapperClient}}/service-account-user",
        "",
    ),
    (
        "PUT",
        "/admin/realms/cl/clients/{{client:cl:samlMapperClient}}",
        r#"{"serviceAccountsEnabled":true}"#,
    ),
    (
        "DELETE",
        "/admin/realms/cl/clients/{{client:cl:renamed}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/cl/clients/{{client:cl:samlMapperClient}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/cl/clients/{{client:cl:realm-management}}",
        "",
    ),
];

/// Generated secrets, SAML key material and their creation times masked.
fn client_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = user_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if !r["secret"].is_null() && r["secret"] != "test-secret" => {
                    r["secret"] = json!("<generated>")
                }
                "client_attributes"
                    if [
                        "client.secret.creation.time",
                        "saml.signing.certificate",
                        "saml.signing.private.key",
                    ]
                    .contains(&r["name"].as_str().unwrap_or_default()) =>
                {
                    r["value"] = json!("<generated>")
                }
                "admin_event_entity" => {
                    if let Some(rep) = r["representation"].as_str()
                        && rep.starts_with("{\"type\":\"secret\"")
                    {
                        r["representation"] = json!(rep);
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

/// Role administration (the requests of `admin_roles`): realm and client roles with attributes, composites
/// added at create time and later, a refused duplicate, renames by name and by id (attributes replaced), composites
/// removed, the realm's default role extended, and deletes cascading through composites, scope mappings, client scope
/// role mappings and user and group role mappings.
const ROLE_LIFECYCLE: [(&str, &str, &str); 30] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"rw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    ("POST", "/admin/realms/rw/clients", r#"{"clientId":"app"}"#),
    (
        "POST",
        "/admin/realms/rw/clients",
        r#"{"clientId":"other","fullScopeAllowed":false}"#,
    ),
    (
        "POST",
        "/admin/realms/rw/roles",
        r#"{"name":"role-a","description":"Role A","attributes":{"k1":["v1"],"k2":["v2.1","v2.2"]}}"#,
    ),
    ("POST", "/admin/realms/rw/roles", r#"{"name":"role-b"}"#),
    ("POST", "/admin/realms/rw/roles", r#"{"name":"role-d"}"#),
    (
        "POST",
        "/admin/realms/rw/clients/{{client:rw:app}}/roles",
        r#"{"name":"c1","description":"C1","attributes":{"x":["1"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/rw/clients/{{client:rw:app}}/roles",
        r#"{"name":"c2"}"#,
    ),
    (
        "POST",
        "/admin/realms/rw/roles",
        r#"{"name":"comp","composite":true,"composites":{"realm":["role-d","role-b"],"client":{"app":["c1"]}}}"#,
    ),
    ("POST", "/admin/realms/rw/roles", r#"{"name":"role-a"}"#),
    (
        "POST",
        "/admin/realms/rw/roles",
        r#"{"name":"bad","composite":true,"composites":{"realm":["nope"]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/rw/roles/role-a",
        r#"{"name":"role-a2","description":"Role A2","attributes":{"k2":["v2.3"],"k3":["v3"]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/rw/roles/role-a2",
        r#"{"name":"role-b"}"#,
    ),
    (
        "PUT",
        "/admin/realms/rw/roles-by-id/{{role:rw:role-b}}",
        r#"{"name":"role-b2","description":"B"}"#,
    ),
    (
        "PUT",
        "/admin/realms/rw/clients/{{client:rw:app}}/roles/c2",
        r#"{"name":"c2r","attributes":{"y":["2"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/rw/roles/role-a2/composites",
        r#"[{"id":"{{role:rw:role-b2}}"},{"id":"{{client-role:rw:app:c1}}","name":"c1"},{"id":"{{client-role:rw:app:c2r}}","name":"c2r"}]"#,
    ),
    (
        "DELETE",
        "/admin/realms/rw/roles/comp/composites",
        r#"[{"id":"{{role:rw:role-b2}}"}]"#,
    ),
    (
        "POST",
        "/admin/realms/rw/roles/default-roles-rw/composites",
        r#"[{"id":"{{role:rw:role-d}}"}]"#,
    ),
    (
        "POST",
        "/admin/realms/rw/clients/{{client:rw:other}}/scope-mappings/realm",
        r#"[{"id":"{{role:rw:role-d}}"},{"id":"{{role:rw:role-a2}}"}]"#,
    ),
    (
        "POST",
        "/admin/realms/rw/clients/{{client:rw:other}}/scope-mappings/clients/{{client:rw:app}}",
        r#"[{"id":"{{client-role:rw:app:c1}}","name":"c1"}]"#,
    ),
    (
        "POST",
        "/admin/realms/rw/client-scopes/{{scope:rw:email}}/scope-mappings/realm",
        r#"[{"id":"{{role:rw:role-d}}"}]"#,
    ),
    (
        "POST",
        "/admin/realms/rw/users",
        r#"{"username":"user1","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/rw/users/{{user:rw:user1}}/role-mappings/realm",
        r#"[{"id":"{{role:rw:role-d}}","name":"role-d"},{"id":"{{role:rw:comp}}","name":"comp"}]"#,
    ),
    ("POST", "/admin/realms/rw/groups", r#"{"name":"g"}"#),
    (
        "POST",
        "/admin/realms/rw/groups/{{group:rw:g}}/role-mappings/clients/{{client:rw:app}}",
        r#"[{"id":"{{client-role:rw:app:c1}}","name":"c1"}]"#,
    ),
    ("DELETE", "/admin/realms/rw/roles/role-d", ""),
    (
        "DELETE",
        "/admin/realms/rw/clients/{{client:rw:app}}/roles/c1",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/rw/roles-by-id/{{role:rw:role-b2}}",
        "",
    ),
    ("DELETE", "/admin/realms/rw/roles/nope", ""),
    ("DELETE", "/admin/realms/rw/clients/{{client:rw:app}}", ""),
];

/// Group administration (the requests of `admin_groups`, `admin_users_groups` and `admin_role_mappings`):
/// groups and subgroups with attributes, a refused duplicate, a rename, moves under another group and to the top
/// level, default groups, memberships (a user created with groups, joins and a leave), realm and client role mappings
/// of users and groups granted and revoked, and deletes cascading through subgroups, memberships, mappings and default
/// groups.
const GROUP_LIFECYCLE: [(&str, &str, &str); 32] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"gw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    ("POST", "/admin/realms/gw/clients", r#"{"clientId":"app"}"#),
    (
        "POST",
        "/admin/realms/gw/clients/{{client:gw:app}}/roles",
        r#"{"name":"c1"}"#,
    ),
    ("POST", "/admin/realms/gw/roles", r#"{"name":"r1"}"#),
    (
        "POST",
        "/admin/realms/gw/roles",
        r#"{"name":"r2","composite":true,"composites":{"realm":["r1"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups",
        r#"{"name":"top","description":"Top","attributes":{"a":["1","2"],"b":["x"]}}"#,
    ),
    ("POST", "/admin/realms/gw/groups", r#"{"name":"other"}"#),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:top}}/children",
        r#"{"name":"child","attributes":{"c":["3"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:child}}/children",
        r#"{"name":"grand"}"#,
    ),
    ("POST", "/admin/realms/gw/groups", r#"{"name":"top"}"#),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:top}}/children",
        r#"{"name":"child"}"#,
    ),
    (
        "PUT",
        "/admin/realms/gw/groups/{{group:gw:top}}",
        r#"{"name":"top2","description":"Renamed","attributes":{"b":["y"],"d":["4"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:other}}/children",
        r#"{"id":"{{group:gw:child}}","name":"child"}"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups",
        r#"{"id":"{{group:gw:grand}}","name":"grand"}"#,
    ),
    (
        "PUT",
        "/admin/realms/gw/default-groups/{{group:gw:top2}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/gw/default-groups/{{group:gw:grand}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/gw/default-groups/{{group:gw:grand}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/gw/users",
        r#"{"username":"user1","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/gw/users",
        r#"{"username":"user2","enabled":true,"groups":["/other/child"]}"#,
    ),
    (
        "PUT",
        "/admin/realms/gw/users/{{user:gw:user1}}/groups/{{group:gw:child}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/gw/users/{{user:gw:user1}}/groups/{{group:gw:grand}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/gw/users/{{user:gw:user2}}/groups/{{group:gw:child}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/gw/users/{{user:gw:user1}}/role-mappings/realm",
        r#"[{"id":"{{role:gw:r1}}","name":"r1"},{"id":"{{role:gw:r2}}","name":"r2"}]"#,
    ),
    (
        "POST",
        "/admin/realms/gw/users/{{user:gw:user1}}/role-mappings/clients/{{client:gw:app}}",
        r#"[{"id":"{{client-role:gw:app:c1}}","name":"c1"}]"#,
    ),
    (
        "DELETE",
        "/admin/realms/gw/users/{{user:gw:user1}}/role-mappings/realm",
        r#"[{"id":"{{role:gw:r1}}","name":"r1"}]"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:top2}}/role-mappings/realm",
        r#"[{"id":"{{role:gw:r1}}","name":"r1"},{"id":"{{role:gw:r2}}","name":"r2"}]"#,
    ),
    (
        "POST",
        "/admin/realms/gw/groups/{{group:gw:child}}/role-mappings/clients/{{client:gw:app}}",
        r#"[{"id":"{{client-role:gw:app:c1}}","name":"c1"}]"#,
    ),
    (
        "DELETE",
        "/admin/realms/gw/groups/{{group:gw:top2}}/role-mappings/realm",
        r#"[{"id":"{{role:gw:r2}}","name":"r2"}]"#,
    ),
    ("DELETE", "/admin/realms/gw/groups/{{group:gw:top2}}", ""),
    ("DELETE", "/admin/realms/gw/users/{{user:gw:user2}}", ""),
    ("DELETE", "/admin/realms/gw/groups/{{group:gw:other}}", ""),
    ("DELETE", "/admin/realms/gw/roles/r2", ""),
];

/// [`client_volatile`], with `keycloak_group` rows ordered by their name paths: `canonical_ids` names a parent from
/// whichever row it meets first, and rows otherwise come in the order of their random ids, so a subgroup met before
/// its parent would name the parent after itself on one side only.
fn group_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    if let Some(groups) = rows.get_mut("keycloak_group") {
        let by_id: BTreeMap<String, (String, String)> = groups
            .iter()
            .map(|g| {
                let field = |k: &str| g[k].as_str().unwrap_or_default().to_owned();
                (field("id"), (field("name"), field("parent_group")))
            })
            .collect();
        let path = |id: &str| {
            let mut names = Vec::new();
            let mut at = id.to_owned();
            while let Some((name, parent)) = by_id.get(&at) {
                names.push(name.clone());
                at = parent.clone();
            }
            names.reverse();
            names
        };
        groups.sort_by_cached_key(|g| path(g["id"].as_str().unwrap_or_default()));
    }
    rows
}

/// Partial import: clients (one with a service account, the account imported as a user), users with
/// attributes, required actions and a password, groups with a subgroup and a role mapping, realm and client roles,
/// an identity provider and its mapper, each added, then skipped, then overwritten (an overwritten client takes its
/// roles and service account user along), the default role overwritten, a refused `FAIL` import, and the admin events.
const PARTIAL_IMPORT_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"piw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"FAIL","clients":[{"clientId":"pc","name":"pc","redirectUris":["http://localhost/pc/*"],"protocolMappers":[{"name":"hc","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y"}}]},{"clientId":"psa","serviceAccountsEnabled":true,"publicClient":false,"secret":"test-secret"},{"clientId":"account"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"FAIL","users":[{"username":"service-account-psa","enabled":true,"serviceAccountClientId":"psa"},{"username":"PU","email":"PU@Foo.com","firstName":"f","lastName":"l","enabled":true,"attributes":{"a":["1","2"]},"requiredActions":["terms_and_conditions"],"credentials":[{"type":"password","value":"Secret-1"}]},{"username":"keep","email":"keep@foo.com","enabled":true,"emailVerified":true,"attributes":{"b":["x"]},"requiredActions":["VERIFY_EMAIL"],"realmRoles":["offline_access"],"credentials":[{"type":"password","value":"Secret-2"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"FAIL","groups":[{"name":"pg","path":"/pg","description":"G","attributes":{"k":["v"]},"realmRoles":["offline_access"],"subGroups":[{"name":"sub","path":"/pg/sub"}]},{"name":"kg","path":"/kg","attributes":{"q":["1"]},"subGroups":[{"name":"ks","path":"/kg/ks","realmRoles":["offline_access"]}]}],"roles":{"realm":[{"name":"pr","description":"R","attributes":{"k":["v"]}},{"name":"prc","composites":{"realm":["pr"],"client":{"pc":["pcr"]}}}],"client":{"pc":[{"name":"pcr","description":"C"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"FAIL","identityProviders":[{"alias":"github","providerId":"github","enabled":true,"authenticateByDefault":false,"firstBrokerLoginFlowAlias":"first broker login","config":{"clientSecret":"secret","clientId":"github"}}],"identityProviderMappers":[{"name":"m","identityProviderAlias":"github","identityProviderMapper":"keycloak-oidc-role-to-role-idp-mapper","config":{"external.role":"IDP.TEST_ROLE","syncMode":"FORCE","role":"pr"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"SKIP","clients":[{"clientId":"pc"}],"users":[{"username":"pu"}],"groups":[{"name":"pg","path":"/pg"}],"roles":{"realm":[{"name":"pr"}],"client":{"pc":[{"name":"pcr"}]}},"identityProviders":[{"alias":"github","providerId":"github"}],"identityProviderMappers":[{"name":"m","identityProviderAlias":"github","identityProviderMapper":"hardcoded-role-idp-mapper"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","clients":[{"clientId":"psa","publicClient":true}],"users":[{"username":"pu","email":"new@foo.com","enabled":true}],"groups":[{"name":"pg","path":"/pg"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","roles":{"realm":[{"name":"pr","description":"R2"}],"client":{"pc":[{"name":"pcr"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","identityProviders":[{"alias":"github","providerId":"github","displayName":"GitHub","config":{"clientSecret":"secret2","clientId":"github"}}],"identityProviderMappers":[{"name":"m","identityProviderAlias":"github","identityProviderMapper":"hardcoded-role-idp-mapper","config":{"role":"pr","syncMode":"INHERIT"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","roles":{"realm":[{"name":"default-roles-piw","description":"${role_default-roles}","composite":true}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"FAIL","users":[{"username":"pu"}],"groups":[{"name":"new","path":"/new"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/piw/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","clients":[{"clientId":"pc","protocolMappers":[{"name":"hc2","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"z"}}]}]}"#,
    ),
];
