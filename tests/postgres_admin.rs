//! Realm creation through the admin API on PostgreSQL: the rows `POST /admin/realms` writes.
//!
//! - `KEYCLOAK_RS_RECORD=1 cargo test --test postgres_admin record_new_realm_golden` records the oracle's rows for a
//!   new realm into `src/realm/golden/new_realm.json`: every row the request adds, table by table in physical order.
//! - `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_admin` creates the same realms on the oracle and on keyclaw,
//!   each on its own database, and compares the rows each one added after structural id normalisation.
//!
//! Both need docker (a live oracle container); without their variable they return at once, so the CI `postgres` job
//! (`KEYCLOAK_RS_POSTGRES`, no Docker) runs this target and passes.

#[path = "common/canonical.rs"]
mod canonical;
mod postgres_support;

use postgres_support::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

/// The realm name the golden is recorded with; keyclaw substitutes the requested name for it. Mixed case, so the
/// places Keycloak lowercases the name (`default-roles-<name>`) are told apart from the ones that keep it.
const TEMPLATE_NAME: &str = "Zz-Template-Realm-Zz";

/// This suite's name for the scoped comparison rules (`canonical::SET_VALUED`).
const SUITE: &str = "postgres_admin";

/// Every table: its columns and its rows in physical order.
type Snapshot = BTreeMap<String, (Vec<String>, Vec<Value>)>;

/// Tables the snapshot leaves out: Liquibase's, and the sessions the admin's own login writes.
const SKIPPED: [&str; 4] = [
    "databasechangelog",
    "databasechangeloglock",
    "offline_user_session",
    "offline_client_session",
];

/// Rows of tab-separated `name\tjson` records, where the JSON may span lines.
fn records(text: &str, names: &[String]) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        match line
            .split_once('\t')
            .filter(|(n, _)| names.iter().any(|t| t == n))
        {
            Some((name, rest)) => {
                if let Some((n, json)) = current.take() {
                    out.insert(n, serde_json::from_str(&json).unwrap());
                }
                current = Some((name.to_owned(), rest.to_owned()));
            }
            None => {
                let (_, json) = current.as_mut().expect("record start");
                json.push('\n');
                json.push_str(line);
            }
        }
    }
    if let Some((n, json)) = current {
        out.insert(n, serde_json::from_str(&json).unwrap());
    }
    out
}

fn psql_tab(pg: &Pg, db: &str, sql: &str) -> String {
    let out = docker(&[
        "exec",
        &pg.name,
        "psql",
        "-U",
        DB_USER,
        "-d",
        db,
        "-X",
        "-q",
        "-At",
        "-F",
        "\t",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Every table's columns and rows in physical order, in two `psql` round trips.
fn snapshot(pg: &Pg, db: &str) -> Snapshot {
    let tables: Vec<String> = pg
        .tables(db)
        .into_iter()
        .filter(|t| !SKIPPED.contains(&t.as_str()))
        .collect();
    let names = tables
        .iter()
        .map(|t| format!("'{t}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let columns = records(
        &psql_tab(
            pg,
            db,
            &format!(
                "SELECT table_name, json_agg(column_name::text ORDER BY ordinal_position) FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name IN ({names}) GROUP BY table_name"
            ),
        ),
        &tables,
    );
    let sql = tables
        .iter()
        .map(|t| {
            let select = columns[t]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| format!("\"{}\"", c.as_str().unwrap()))
                .collect::<Vec<_>>()
                .join(", ");
            format!("SELECT '{t}', coalesce(json_agg(json_build_array({select}) ORDER BY ctid), '[]')::text FROM {t}")
        })
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let rows = records(&psql_tab(pg, db, &sql), &tables);
    tables
        .iter()
        .map(|t| {
            let cols = columns[t]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            (
                t.clone(),
                (cols, rows[t].as_array().cloned().unwrap_or_default()),
            )
        })
        .collect()
}

/// Rows of `after` that `before` does not have, per table, in `after`'s order; panics on removed rows (an update
/// shows as one removed and one added row).
fn added(before: &Snapshot, after: &Snapshot) -> (Snapshot, Vec<String>) {
    let mut out = BTreeMap::new();
    let mut changed = Vec::new();
    for (table, (columns, rows)) in after {
        let old = before
            .get(table)
            .map(|(_, r)| r.clone())
            .unwrap_or_default();
        let mut remaining = old.clone();
        let mut new_rows = Vec::new();
        for row in rows {
            if let Some(i) = remaining.iter().position(|r| r == row) {
                remaining.remove(i);
            } else {
                new_rows.push(row.clone());
            }
        }
        if !remaining.is_empty() {
            changed.push(format!(
                "{table}: {} row(s) changed or removed: {remaining:?}",
                remaining.len()
            ));
        }
        if !new_rows.is_empty() {
            out.insert(table.clone(), (columns.clone(), new_rows));
        }
    }
    (out, changed)
}

/// `postgres_support::http` with the state of the keyclaw this thread started attached to an answer that has no
/// status (closed, reset or silent past the read timeout), as `postgres_tokens` does. Shadows the glob
/// import, so every call here gets it. Timeouts are the support function's.
fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    let started = std::time::Instant::now();
    let (status, answer) = postgres_support::http(port, method, path, headers, body);
    if status != 0 {
        return (status, answer);
    }
    (
        0,
        no_answer(&format!("{method} {path}"), started, &format!("{answer:?}")),
    )
}

/// The text a no-answer carries: what was asked, how long it took, and keyclaw's state (`rs_state_report`; none when
/// the server is the oracle).
fn no_answer(what: &str, started: std::time::Instant, partial: &str) -> String {
    let report = rs_state_report()
        .unwrap_or_else(|| "(no keyclaw state: this server is not keyclaw)".to_owned());
    format!(
        "no answer to {what} after {:.1?}; partial body {partial}\n{report}",
        started.elapsed()
    )
}

fn admin_token(port: u16) -> String {
    let (status, body) = http(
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

fn create_realm_with(port: u16, token: &str, body: &str) -> (u16, String) {
    http(
        port,
        "POST",
        "/admin/realms",
        &[
            ("Authorization".into(), format!("Bearer {token}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        Some(body),
    )
}

/// Ids in the added rows that name rows which existed before the request (the master realm, its roles): replaced by
/// symbolic placeholders keyclaw resolves against its own master realm. Panics on a reference of a kind it does
/// not know, so a new one is noticed when the golden is re-recorded.
fn external_refs(before: &Snapshot, added: &mut Snapshot) {
    let mut known: BTreeMap<String, String> = BTreeMap::new();
    let col = |columns: &[String], name: &str| columns.iter().position(|c| c == name);
    for (table, (columns, rows)) in before {
        let Some(id) = col(columns, "id") else {
            continue;
        };
        for row in rows {
            let Some(value) = row[id].as_str() else {
                continue;
            };
            let placeholder = match table.as_str() {
                "realm" => format!(
                    "{{{{realm:{}}}}}",
                    row[col(columns, "name").unwrap()].as_str().unwrap()
                ),
                "keycloak_role" => {
                    let realm_id = row[col(columns, "realm_id").unwrap()]
                        .as_str()
                        .unwrap_or_default();
                    let realm = before["realm"]
                        .1
                        .iter()
                        .find(|r| r[col(&before["realm"].0, "id").unwrap()] == realm_id);
                    let client = row[col(columns, "client").unwrap()].as_str();
                    match (realm, client) {
                        (Some(r), None) => format!(
                            "{{{{realm-role:{}:{}}}}}",
                            r[col(&before["realm"].0, "name").unwrap()]
                                .as_str()
                                .unwrap(),
                            row[col(columns, "name").unwrap()].as_str().unwrap()
                        ),
                        _ => format!("{{{{unknown:{table}:{value}}}}}"),
                    }
                }
                _ => format!("{{{{unknown:{table}:{value}}}}}"),
            };
            known.entry(value.to_owned()).or_insert(placeholder);
        }
    }
    let new_ids: std::collections::HashSet<String> = added
        .values()
        .flat_map(|(columns, rows)| {
            let id = col(columns, "id");
            rows.iter()
                .filter_map(move |r| id.and_then(|i| r[i].as_str().map(str::to_owned)))
        })
        .collect();
    for (table, (_, rows)) in added.iter_mut() {
        for row in rows.iter_mut() {
            for v in row.as_array_mut().unwrap() {
                let Some(s) = v.as_str() else { continue };
                if new_ids.contains(s) {
                    continue;
                }
                if let Some(p) = known.get(s) {
                    assert!(
                        !p.starts_with("{{unknown:"),
                        "{table}: a reference keyclaw cannot resolve: {p}"
                    );
                    *v = Value::String(p.clone());
                }
            }
        }
    }
}

/// Key material and per-run values the golden keeps as placeholders.
fn placeholders(table: &str, columns: &[String], rows: &mut [Value]) {
    let col = |name: &str| columns.iter().position(|c| c == name);
    for row in rows.iter_mut() {
        let row = row.as_array_mut().unwrap();
        if table == "component_config" {
            let name = row[col("name").unwrap()]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if ["privateKey", "certificate", "secret", "kid"].contains(&name.as_str()) {
                // The secret providers' `kid` is a random UUID, remapped anyway; only key material is generated.
                if name != "kid" {
                    row[col("value").unwrap()] = Value::String("{{generated}}".into());
                }
            }
        }
    }
}

#[test]
fn record_new_realm_golden() {
    if std::env::var_os("KEYCLOAK_RS_RECORD").is_none() {
        return;
    }
    let pg = Pg::start("record-new-realm");
    let mut recorded = None;
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        let token = admin_token(port);
        let before = snapshot(&pg, DB_NAME);
        let (status, body) =
            create_realm_with(port, &token, &format!(r#"{{"realm":"{TEMPLATE_NAME}"}}"#));
        assert_eq!(status, 201, "create: {body}");
        let after = snapshot(&pg, DB_NAME);
        let diff = added(&before, &after);
        recorded = Some((before, diff));
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let (before, (mut tables, changed)) = recorded.expect("recorded");
    assert!(
        changed.is_empty(),
        "the request changed existing rows: {changed:#?}"
    );
    external_refs(&before, &mut tables);
    let mut out = Vec::new();
    for (table, (columns, rows)) in tables.iter_mut() {
        placeholders(table, columns, rows);
        out.push(json!({ "name": table, "columns": columns, "rows": rows }));
    }
    // Insert order: the realm row first is not enough for foreign keys, so keep a dependency-safe order: the master
    // realm golden's table order, then the rest.
    let golden_dir = manifest_dir().join("src/realm/golden");
    let master: Value =
        serde_json::from_str(&std::fs::read_to_string(golden_dir.join("master.json")).unwrap())
            .unwrap();
    let order: Vec<String> = master["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    out.sort_by_key(|t| {
        let name = t["name"].as_str().unwrap();
        order.iter().position(|o| o == name).unwrap_or(usize::MAX)
    });
    std::fs::write(
        golden_dir.join("new_realm.json"),
        serde_json::to_string_pretty(&json!({
            "recorded": format!(
                "Keycloak 26.5.3 on postgres:18.1-alpine: rows added by POST /admin/realms {{\"realm\":\"{TEMPLATE_NAME}\"}} as admin (tests/postgres_admin.rs record_new_realm_golden)"
            ),
            "name": TEMPLATE_NAME,
            "tables": out,
        }))
        .unwrap()
            + "\n",
    )
    .unwrap();
}

fn db_args(pg: &Pg) -> Vec<String> {
    let mut args = vec![
        format!("--db-url-host={}", pg.name),
        format!("--db-url-database={DB_NAME}"),
        format!("--db-username={DB_USER}"),
        format!("--db-password={DB_PASSWORD}"),
    ];
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    args
}

/// Rows of `after` not in `before` (both sorted per table), as a multiset difference.
fn added_rows(
    before: &BTreeMap<String, Vec<Value>>,
    after: &BTreeMap<String, Vec<Value>>,
) -> BTreeMap<String, Vec<Value>> {
    let mut out = BTreeMap::new();
    for (table, rows) in after {
        let mut remaining = before.get(table).cloned().unwrap_or_default();
        let mut new_rows = Vec::new();
        for row in rows {
            if let Some(i) = remaining.iter().position(|r| r == row) {
                remaining.remove(i);
            } else {
                new_rows.push(row.clone());
            }
        }
        assert!(
            remaining.is_empty(),
            "{table}: rows changed or removed: {remaining:?}"
        );
        if !new_rows.is_empty() {
            out.insert(table.clone(), new_rows);
        }
    }
    out
}

/// Generated key material masked; stored JSON (credential data, admin event representations and details, the user
/// profile config) in canonical form (`canonical::text_in`: member order and declared sets' order are not
/// compared); ids made structural.
fn normalised(rows: BTreeMap<String, Vec<Value>>, order: &[&str]) -> BTreeMap<String, Vec<Value>> {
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

/// The realms the swap test creates, in order: plain, with a caller id and scalar settings, and a duplicate.
const CREATES: [&str; 3] = [
    r#"{"realm":"swap-one"}"#,
    r#"{"realm":"Swap Two","id":"swap-two-id","enabled":false,"displayName":"Two","accessTokenLifespan":120,"bruteForceProtected":true,"failureFactor":5,"sslRequired":"none","registrationEmailAsUsername":true,"duplicateEmailsAllowed":true,"clientSessionIdleTimeout":600,"attributes":{"custom":"x","nulled":null}}"#,
    r#"{"realm":"swap-one"}"#,
];

fn create_all(pg: &Pg, db: &str, port: u16) -> (Vec<(u16, String)>, BTreeMap<String, Vec<Value>>) {
    let tables: Vec<String> = pg
        .tables(db)
        .into_iter()
        .filter(|t| !SKIPPED.contains(&t.as_str()))
        .collect();
    let before = contents(pg, db, &tables);
    // A fresh token per request: master's access tokens live 60 s, less than a snapshot can take on a loaded host.
    let answers = CREATES
        .iter()
        .map(|b| create_realm_with(port, &admin_token(port), b))
        .collect();
    let after = contents(pg, db, &tables);
    // References to master's own rows get fixed names, so they do not depend on which added row names them first.
    let master = pg
        .psql(db, "SELECT id FROM realm WHERE name = 'master'")
        .trim()
        .to_owned();
    let admin = pg
        .psql(db, &format!("SELECT id FROM keycloak_role WHERE realm_id = '{master}' AND client IS NULL AND name = 'admin'"))
        .trim()
        .to_owned();
    let mut rows = added_rows(&before, &after);
    for rows in rows.values_mut() {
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
    (answers, rows)
}

#[test]
fn swap_new_realm_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let pg = Pg::start("swap-new-realm");
    pg.create_database("rs");
    let mut oracle = None;
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle = Some(create_all(&pg, DB_NAME, port))
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let mut rs = None;
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| rs = Some(create_all(&pg, "rs", port)));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle_answers, oracle_rows) = oracle.unwrap();
    let (rs_answers, rs_rows) = rs.unwrap();
    let canonical_answers = |answers: Vec<(u16, String)>| -> Vec<(u16, String)> {
        answers
            .into_iter()
            .map(|(status, body)| (status, canonical::text_in(&body, SUITE)))
            .collect()
    };
    assert_eq!(
        canonical_answers(rs_answers),
        canonical_answers(oracle_answers)
    );
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("src/realm/golden/new_realm.json")).unwrap(),
    )
    .unwrap();
    let order: Vec<String> = golden["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let order: Vec<&str> = order.iter().map(String::as_str).collect();
    let (oracle_rows, rs_rows) = (normalised(oracle_rows, &order), normalised(rs_rows, &order));
    let tables: std::collections::BTreeSet<&String> =
        oracle_rows.keys().chain(rs_rows.keys()).collect();
    let mut differences = Vec::new();
    for t in tables {
        let (o, r) = (oracle_rows.get(t), rs_rows.get(t));
        if o != r {
            differences.push(format!(
                "{t}:\n  oracle only: {:?}\n  keyclaw only: {:?}",
                o.into_iter()
                    .flatten()
                    .filter(|x| !r.is_some_and(|r| r.contains(x)))
                    .collect::<Vec<_>>(),
                r.into_iter()
                    .flatten()
                    .filter(|x| !o.is_some_and(|o| o.contains(x)))
                    .collect::<Vec<_>>()
            ));
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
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

/// `{{user:<realm>:<username>}}`, `{{client:<realm>:<clientId>}}`, `{{scope:<realm>:<name>}}` and
/// `{{mapper:<realm>:<client id or scope name>:<name>}}`, `{{group:<realm>:<name>}}`, `{{role:<realm>:<name>}}` and
/// `{{client-role:<realm>:<clientId>:<name>}}`, `{{resource:<realm>:<name>}}` (an authorization resource),
/// `{{org:<realm>:<name>}}` and `{{org-group:<realm>:<organization name>}}` (an organization's internal group) in a
/// step's path or body: the ids of what earlier steps created.
fn resolve_placeholders(pg: &Pg, db: &str, text: &str) -> String {
    let mut text = text.to_owned();
    for (kind, sql) in [
        (
            "user",
            "SELECT u.id FROM user_entity u JOIN realm r ON r.id = u.realm_id WHERE r.name = '{0}' AND u.username = '{1}'",
        ),
        (
            "client",
            "SELECT c.id FROM client c JOIN realm r ON r.id = c.realm_id WHERE r.name = '{0}' AND c.client_id = '{1}'",
        ),
        (
            "scope",
            "SELECT s.id FROM client_scope s JOIN realm r ON r.id = s.realm_id WHERE r.name = '{0}' AND s.name = '{1}'",
        ),
        (
            "component",
            "SELECT c.id FROM component c JOIN realm r ON r.id = c.realm_id WHERE r.name = '{0}' AND c.name = '{1}'",
        ),
        // Group names are unique per realm in the flows that use this.
        (
            "group",
            "SELECT g.id FROM keycloak_group g JOIN realm r ON r.id = g.realm_id WHERE r.name = '{0}' AND g.name = '{1}'",
        ),
        (
            "role",
            "SELECT k.id FROM keycloak_role k JOIN realm r ON r.id IN (k.realm, k.realm_id) WHERE r.name = '{0}' \
             AND NOT k.client_role AND k.name = '{1}'",
        ),
        (
            "client-role",
            "SELECT k.id FROM keycloak_role k JOIN client c ON c.id = k.client JOIN realm r ON r.id = c.realm_id \
             WHERE r.name = '{0}' AND c.client_id = '{1}' AND k.name = '{2}'",
        ),
        (
            "resource",
            "SELECT x.id FROM resource_server_resource x JOIN client c ON c.id = x.resource_server_id \
             JOIN realm r ON r.id = c.realm_id WHERE r.name = '{0}' AND x.name = '{1}'",
        ),
        (
            "org",
            "SELECT o.id FROM org o JOIN realm r ON r.id = o.realm_id WHERE r.name = '{0}' AND o.name = '{1}'",
        ),
        // The organization's internal group (type 1), which no admin API reveals.
        (
            "org-group",
            "SELECT g.id FROM keycloak_group g JOIN org o ON o.group_id = g.id JOIN realm r ON r.id = o.realm_id \
             WHERE r.name = '{0}' AND o.name = '{1}'",
        ),
        (
            "mapper",
            "SELECT m.id FROM protocol_mapper m LEFT JOIN client c ON c.id = m.client_id \
             LEFT JOIN client_scope s ON s.id = m.client_scope_id JOIN realm r ON r.id = coalesce(c.realm_id, s.realm_id) \
             WHERE r.name = '{0}' AND (c.client_id = '{1}' OR s.name = '{1}') AND m.name = '{2}'",
        ),
    ] {
        let open = format!("{{{{{kind}:");
        while let Some(start) = text.find(&open) {
            let end = text[start..].find("}}").unwrap() + start;
            let parts: Vec<String> = text[start + open.len()..end]
                .split(':')
                .map(str::to_owned)
                .collect();
            let mut query = sql.to_owned();
            for (i, part) in parts.iter().enumerate() {
                query = query.replace(&format!("{{{i}}}"), part);
            }
            let id = pg.psql(db, &query).trim().to_owned();
            text.replace_range(start..end + 2, &id);
        }
    }
    text
}

/// Replays [`LIFECYCLE`] and returns the answers' statuses and the rows the requests added and removed, with master's,
/// the admin user's and `admin-cli`'s ids named, admin event ids, times and addresses masked, and UUIDs inside event
/// representations masked.
fn lifecycle(
    pg: &Pg,
    db: &str,
    port: u16,
    steps: &[(&str, &str, &str)],
) -> (
    Vec<u16>,
    BTreeMap<String, Vec<Value>>,
    BTreeMap<String, Vec<Value>>,
) {
    let (statuses, added, removed, _) = lifecycle_answers(pg, db, port, steps);
    (statuses, added, removed)
}

/// [`lifecycle`], also returning each answer's body (dechunked, as received).
fn lifecycle_answers(
    pg: &Pg,
    db: &str,
    port: u16,
    steps: &[(&str, &str, &str)],
) -> (
    Vec<u16>,
    BTreeMap<String, Vec<Value>>,
    BTreeMap<String, Vec<Value>>,
    Vec<String>,
) {
    let tables: Vec<String> = pg
        .tables(db)
        .into_iter()
        .filter(|t| !SKIPPED.contains(&t.as_str()))
        .collect();
    let before = contents(pg, db, &tables);
    let mut statuses = Vec::new();
    let mut answers = Vec::new();
    // Values earlier answers carried (`{{captured:<name>}}`), for the client registration steps.
    let mut captured: BTreeMap<String, String> = BTreeMap::new();
    for (method, path, body) in steps {
        let (method, body) = (*method, *body);
        let resolve = |text: &str| {
            let mut text = resolve_placeholders(pg, db, text);
            for (k, v) in &captured {
                text = text.replace(&format!("{{{{captured:{k}}}}}"), v);
            }
            text
        };
        let path = resolve(path);
        let body = resolve(body);
        let path = path.as_str();
        // A body starting `AS:<name>\n` is sent with the captured token `<name>` (`AS:-` without any) instead of the
        // admin's.
        let (bearer, body) = match body.strip_prefix("AS:").and_then(|b| b.split_once('\n')) {
            Some(("-", rest)) => (None, rest.to_owned()),
            Some((name, rest)) => (
                Some(captured.get(name).cloned().unwrap_or_default()),
                rest.to_owned(),
            ),
            None => (Some(admin_token(port)), body.clone()),
        };
        // Then a body starting `CT:<media type>\n` is sent with that `Content-Type` instead of `application/json`
        // (`text/plain`, `multipart/form-data; boundary=...`).
        let (media_type, body) = match body.strip_prefix("CT:").and_then(|b| b.split_once('\n')) {
            Some((media_type, rest)) => (media_type.to_owned(), rest.to_owned()),
            None => ("application/json".to_owned(), body),
        };
        let mut auth = vec![("Content-Type".to_owned(), media_type)];
        if let Some(token) = bearer {
            auth.insert(0, ("Authorization".to_owned(), format!("Bearer {token}")));
        }
        let body = match body.strip_prefix("GET:") {
            Some(get) => {
                let (status, rep) = http(port, "GET", get, &auth[..1], None);
                assert_eq!(status, 200, "{get}");
                Some(dechunk(&rep))
            }
            None if body.is_empty() => None,
            None => Some(body.clone()),
        };
        let headers: Vec<(String, String)> = if body.is_some() {
            auth.clone()
        } else {
            auth.iter()
                .filter(|(k, _)| k == "Authorization")
                .cloned()
                .collect()
        };
        let (status, answer) = http(port, method, path, &headers, body.as_deref());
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
    let after = contents(pg, db, &tables);
    let one = |sql: &str| pg.psql(db, sql).trim().to_owned();
    let master = one("SELECT id FROM realm WHERE name = 'master'");
    let names = [
        (master.clone(), "{{realm:master}}"),
        (
            one(&format!(
                "SELECT id FROM keycloak_role WHERE realm_id = '{master}' AND client IS NULL AND name = 'admin'"
            )),
            "{{realm-role:master:admin}}",
        ),
        (
            one(&format!(
                "SELECT id FROM user_entity WHERE realm_id = '{master}' AND username = 'admin'"
            )),
            "{{user:admin}}",
        ),
        (
            one(&format!(
                "SELECT id FROM client WHERE realm_id = '{master}' AND client_id = 'admin-cli'"
            )),
            "{{client:admin-cli}}",
        ),
    ];
    let diff = |a: &BTreeMap<String, Vec<Value>>, b: &BTreeMap<String, Vec<Value>>| {
        let mut out = BTreeMap::new();
        for (table, rows) in b {
            let mut remaining = a.get(table).cloned().unwrap_or_default();
            let mut new_rows = Vec::new();
            for row in rows {
                match remaining.iter().position(|r| r == row) {
                    Some(i) => {
                        remaining.remove(i);
                    }
                    None => new_rows.push(row.clone()),
                }
            }
            if !new_rows.is_empty() {
                out.insert(table.clone(), new_rows);
            }
        }
        out
    };
    let name = |rows: BTreeMap<String, Vec<Value>>| -> BTreeMap<String, Vec<Value>> {
        rows.into_iter()
            .map(|(table, rows)| {
                let rows = rows
                    .into_iter()
                    .map(|mut r| {
                        for v in r.as_object_mut().unwrap().values_mut() {
                            if let Some((_, n)) =
                                names.iter().find(|(id, _)| v.as_str() == Some(id.as_str()))
                            {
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
    (
        statuses,
        name(diff(&before, &after)),
        name(diff(&after, &before)),
        answers,
    )
}

#[test]
fn swap_realm_update_removal_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let pg = Pg::start("swap-realm-lifecycle");
    pg.create_database("rs");
    let mut oracle = None;
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle = Some(lifecycle(&pg, DB_NAME, port, &LIFECYCLE))
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let mut rs = None;
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| {
        rs = Some(lifecycle(&pg, "rs", port, &LIFECYCLE))
    });
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle_statuses, oracle_added, oracle_removed) = oracle.unwrap();
    let (rs_statuses, rs_added, rs_removed) = rs.unwrap();
    assert_eq!(rs_statuses, oracle_statuses);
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
    for t in oracle_added
        .keys()
        .chain(rs_added.keys())
        .chain(oracle_removed.keys())
        .chain(rs_removed.keys())
    {
        if !order.contains(t) {
            order.push(t.clone());
        }
    }
    let order: Vec<&str> = order.iter().map(String::as_str).collect();
    let mut differences = Vec::new();
    for (what, o, r) in [
        ("added", oracle_added, rs_added),
        ("removed", oracle_removed, rs_removed),
    ] {
        let (o, r) = (normalised(o, &order), normalised(r, &order));
        let tables: std::collections::BTreeSet<&String> = o.keys().chain(r.keys()).collect();
        for t in tables {
            let (a, b) = (o.get(t), r.get(t));
            if a != b {
                differences.push(format!(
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
    assert!(differences.is_empty(), "{}", differences.join("\n"));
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

#[test]
fn swap_user_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-users", &USER_LIFECYCLE, &user_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// password changes under `passwordHistory` / `passwordAge` keep the replaced password as a
/// `password-history` row and trim the history (priority shifts and version bumps included). Each user is imported
/// with a password only, so the import's own credential priorities (a separate quirk) do not show.
const PASSWORD_HISTORY_LIFECYCLE: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ph","enabled":true,"passwordPolicy":"passwordHistory(3)","users":[{"username":"pa","enabled":true,"credentials":[{"type":"password","value":"Pass-1"}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-3"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-4"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}/reset-password",
        r#"{"type":"password","value":"Pass-5"}"#,
    ),
    (
        "PUT",
        "/admin/realms/ph/users/{{user:ph:pa}}",
        r#"{"credentials":[{"type":"password","value":"Pass-6"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"pc","enabled":true,"passwordPolicy":"passwordHistory(2) and passwordAge(1)","users":[{"username":"pc","enabled":true,"credentials":[{"type":"password","value":"C-1"}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/pc/users/{{user:pc:pc}}/reset-password",
        r#"{"type":"password","value":"C-2"}"#,
    ),
];

#[test]
fn swap_password_history_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-password-history",
        &PASSWORD_HISTORY_LIFECYCLE,
        &user_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Replays `steps` on the oracle and on keyclaw, each on its own database, and returns the differences between the
/// statuses and between the rows each one added and removed (after `volatile` masked what is random by design).
fn swap_lifecycle(
    name: &str,
    steps: &[(&str, &str, &str)],
    volatile: &dyn Fn(BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>>,
    extra_args: &[&str],
) -> Vec<String> {
    let pg = Pg::start(name);
    pg.create_database("rs");
    let mut oracle = None;
    let mut args = db_args(&pg);
    args.extend(extra_args.iter().map(|s| s.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle = Some(lifecycle(&pg, DB_NAME, port, steps))
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let mut rs = None;
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    rs_args.extend(extra_args.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| {
        rs = Some(lifecycle(&pg, "rs", port, steps))
    });
    let rs_stderr = format!("{}\n--stdout--\n{}", run.stderr, run.stdout);
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle_statuses, oracle_added, oracle_removed) = oracle.unwrap();
    let (rs_statuses, rs_added, rs_removed) = rs.unwrap();
    // `KEYCLOAK_RS_DUMP=<dir>`: both sides' added rows as recorded, for reading the differences in full.
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}-rs.stderr")), &rs_stderr).unwrap();
        for (side, rows) in [("oracle", &oracle_added), ("rs", &rs_added)] {
            std::fs::write(
                dir.join(format!("{name}-{side}.json")),
                serde_json::to_string_pretty(rows).unwrap(),
            )
            .unwrap();
        }
    }
    let mut differences = Vec::new();
    if rs_statuses != oracle_statuses {
        differences.push(format!(
            "statuses: oracle {oracle_statuses:?}, keyclaw {rs_statuses:?}"
        ));
    }
    differences.extend(row_differences(
        oracle_added,
        rs_added,
        oracle_removed,
        rs_removed,
        volatile,
    ));
    differences
}

/// The differences between the rows the oracle and keyclaw added and removed, after `volatile` and [`normalised`]
/// (tables in the realm golden's order first, for `canonical_ids`).
fn row_differences(
    oracle_added: BTreeMap<String, Vec<Value>>,
    rs_added: BTreeMap<String, Vec<Value>>,
    oracle_removed: BTreeMap<String, Vec<Value>>,
    rs_removed: BTreeMap<String, Vec<Value>>,
    volatile: &dyn Fn(BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>>,
) -> Vec<String> {
    let mut differences = Vec::new();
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
    for t in oracle_added
        .keys()
        .chain(rs_added.keys())
        .chain(oracle_removed.keys())
        .chain(rs_removed.keys())
    {
        if !order.contains(t) {
            order.push(t.clone());
        }
    }
    let order: Vec<&str> = order.iter().map(String::as_str).collect();
    for (what, o, r) in [
        ("added", oracle_added, rs_added),
        ("removed", oracle_removed, rs_removed),
    ] {
        let (o, r) = (
            normalised(volatile(o), &order),
            normalised(volatile(r), &order),
        );
        let tables: std::collections::BTreeSet<&String> = o.keys().chain(r.keys()).collect();
        for t in tables {
            let (a, b) = (o.get(t), r.get(t));
            if a != b {
                differences.push(format!(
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
    differences
}

/// Realm imports with sub-collections, one realm per collection, in the shapes upstream's test framework
/// sends (`RealmConfigBuilder`, `ClientConfigBuilder`, `UserConfigBuilder`, `IdentityProviderBuilder`, client
/// policies) and a few export-style extras.
const IMPORTS: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-clients","enabled":true,"clients":[{"clientId":"test-public","enabled":true,"publicClient":true},{"clientId":"conf","enabled":true,"publicClient":false,"secret":"test-secret","attributes":{"oauth2.jwt.authorization.grant.enabled":"true"}},{"clientId":"sa","enabled":true,"serviceAccountsEnabled":true,"clientAuthenticatorType":"federated-jwt","attributes":{"jwt.credential.issuer":"idp","jwt.credential.sub":"ext"}},{"clientId":"web","enabled":true,"secret":"s","name":"Web","description":"d","rootUrl":"http://localhost:8080","baseUrl":"/app","adminUrl":"http://localhost:8080/admin","redirectUris":["http://localhost:8080/*","/rel/*"],"directAccessGrantsEnabled":true,"consentRequired":true,"defaultClientScopes":["email","profile"],"optionalClientScopes":["address"],"protocolMappers":[{"name":"hc","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y","access.token.claim":"true","empty":""}}]},{"clientId":"gen","enabled":true},{"clientId":"bearer","bearerOnly":true,"webOrigins":["+"],"fullScopeAllowed":false}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-idps","enabled":true,"identityProviders":[{"alias":"oidc-idp","providerId":"oidc","enabled":true,"config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","validateSignature":"true","supportsClientAssertions":"true"}},{"alias":"kc","providerId":"keycloak-oidc","displayName":"KC","enabled":false,"trustEmail":true,"storeToken":true,"linkOnly":true,"hideOnLogin":true,"firstBrokerLoginFlowAlias":"first broker login","config":{"clientId":"c","clientSecret":"s","authorizationUrl":"http://localhost/auth","tokenUrl":"http://localhost/token","empty":""}}],"identityProviderMappers":[{"name":"m","identityProviderAlias":"oidc-idp","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","syncMode":"INHERIT"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // Preview providers: refused while their features are off (the server here runs without features).
        r#"{"realm":"imp-idps-preview","enabled":true,"identityProviders":[{"alias":"spiffe-idp","providerId":"spiffe","enabled":true,"config":{"trustDomain":"spiffe://mytrust-domain","bundleEndpoint":"http://127.0.0.1:8500/idp/jwks"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-policies","enabled":true,"clientProfiles":{"profiles":[{"name":"executor","description":"executor description","executors":[{"executor":"downscope-assertion-grant-enforcer","configuration":{}}]}]},"clientPolicies":{"policies":[{"name":"policy","description":"description of policy","enabled":true,"conditions":[{"condition":"grant-type","configuration":{"is-negative-logic":false,"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"]}}],"profiles":["executor"]}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-roles","enabled":true,"clients":[{"clientId":"app"}],"roles":{"realm":[{"name":"r1","description":"d","attributes":{"a":["1","2"]}},{"name":"r2","composite":true,"composites":{"realm":["r1"],"client":{"app":["c1"]}}}],"client":{"app":[{"name":"c1"},{"name":"c2","composite":true,"composites":{"realm":["r1"]}}]}},"defaultRoles":["r1"],"scopeMappings":[{"client":"app","roles":["r2"]}],"clientScopeMappings":{"app":[{"client":"app","roles":["c2"]}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-groups","enabled":true,"clients":[{"clientId":"gapp"}],"roles":{"realm":[{"name":"gr"}],"client":{"gapp":[{"name":"gc"}]}},"groups":[{"name":"g1","attributes":{"k":["v"]},"realmRoles":["gr"],"clientRoles":{"gapp":["gc"]},"subGroups":[{"name":"g1a"}]},{"name":"g2"}],"defaultGroups":["/g2"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-users","enabled":true,"clients":[{"clientId":"uapp"},{"clientId":"svc","serviceAccountsEnabled":true,"secret":"x"}],"roles":{"realm":[{"name":"ur"}],"client":{"uapp":[{"name":"uc"}]}},"groups":[{"name":"ug"}],"identityProviders":[{"alias":"idp","providerId":"oidc","enabled":true,"config":{"issuer":"http://127.0.0.1:8500"}}],"users":[{"username":"Basic-User","enabled":true,"email":"Basic@Localhost","firstName":"First","lastName":"Last","emailVerified":true,"credentials":[{"type":"password","value":"password"}],"realmRoles":["ur"],"clientRoles":{"uapp":["uc"]},"groups":["/ug"],"requiredActions":["VERIFY_EMAIL"],"attributes":{"x":["1","2"]},"federatedIdentities":[{"identityProvider":"idp","userId":"basic-user-id","userName":"basic-user"}]},{"username":"plain","enabled":false},{"username":"service-account-svc","enabled":true,"serviceAccountClientId":"svc","realmRoles":["ur"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-lists","enabled":true,"eventsEnabled":true,"eventsListeners":["jboss-logging","email"],"enabledEventTypes":["LOGIN","LOGOUT"],"internationalizationEnabled":true,"supportedLocales":["en","de"],"defaultLocale":"en","smtpServer":{"host":"localhost","port":"3025","from":"admin@localhost"},"requiredCredentials":["password"],"browserSecurityHeaders":{"xFrameOptions":"DENY"}}"#,
    ),
];

/// Clients whose secret the import generates (no `secret` given, confidential).
const GENERATED_SECRETS: [&str; 5] = ["gen", "sa", "app", "gapp", "uapp"];

/// The user columns [`user_volatile`] masks, plus generated client secrets and their creation times.
fn import_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = user_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client"
                    if GENERATED_SECRETS.contains(&r["client_id"].as_str().unwrap_or_default()) =>
                {
                    r["secret"] = json!("<generated>")
                }
                "client_attributes" if r["name"] == "client.secret.creation.time" => {
                    r["value"] = json!("<time>")
                }
                _ => {}
            }
        }
    }
    rows
}

#[test]
fn swap_realm_import_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-import", &IMPORTS, &import_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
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

#[test]
fn swap_client_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-clients", &CLIENT_LIFECYCLE, &client_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

const KP: &str = "org.keycloak.keys.KeyProvider";

/// Key provider components: creates with generated material, a refused configuration, updates (a key size
/// change regenerating, a representation without `providerType` failing in the admin event), a delete.
fn component_lifecycle() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "POST",
            "/admin/realms",
            r#"{"realm":"cmpw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#.into(),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"h","providerId":"hmac-generated","providerType":"{KP}","config":{{"priority":["5"],"secretSize":["32"],"algorithm":["HS384"],"blank":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"r","providerId":"rsa-generated","providerType":"{KP}","config":{{"keySize":["1024"],"active":["false"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"e","providerId":"ecdsa-generated","providerType":"{KP}","config":{{"ecdsaEllipticCurveKey":["P-384"],"ecGenerateCertificate":["true"],"enabled":null}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/cmpw/components",
            format!(r#"{{"name":"bad","providerId":"hmac-generated","providerType":"{KP}","config":{{"secretSize":["1234"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:h}}",
            format!(r#"{{"name":"h2","providerId":"hmac-generated","providerType":"{KP}","config":{{"priority":["7"],"secret":["**********"],"enabled":["false"],"active":null}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:r}}",
            format!(r#"{{"providerId":"rsa-generated","providerType":"{KP}","config":{{"keySize":["2048"],"active":[""]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/cmpw/components/{{component:cmpw:r}}",
            r#"{"name":"untyped","config":{"priority":["3"]}}"#.into(),
        ),
        ("DELETE", "/admin/realms/cmpw/components/{{component:cmpw:e}}", String::new()),
    ]
}

/// Key material the providers generate, beside what [`normalised`] masks.
fn component_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = user_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            if table == "component_config"
                && ["kid", "ecdsaPrivateKey", "ecdsaPublicKey"]
                    .contains(&r["name"].as_str().unwrap_or_default())
            {
                r["value"] = json!("<generated>");
            }
        }
    }
    rows
}

#[test]
fn swap_component_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let steps = component_lifecycle();
    let steps: Vec<(&str, &str, &str)> =
        steps.iter().map(|(m, p, b)| (*m, *p, b.as_str())).collect();
    let differences = swap_lifecycle("swap-components", &steps, &component_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Identity providers and their mappers through the admin API: creates of each modelled config class
/// (every representation field, the legacy hide flag, a masked secret, refused configurations and duplicates),
/// updates (masked secret kept, rename moving a user's federated identity, another provider id), mapper create /
/// update / delete, and deletes taking the provider's mappers and links with them. The oracle runs `start --optimized`
/// without the preview features, so the SPIFFE, Kubernetes and JWT grant providers are refused as unknown here (the
/// `admin_idp` oracle scenario covers them).
const IDP_LIFECYCLE: [(&str, &str, &str); 17] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"idpw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"identityProviders":[{"alias":"ren","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500"}}],"users":[{"username":"linked","enabled":true,"federatedIdentities":[{"identityProvider":"ren","userId":"ext-id","userName":"ext"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","validateSignature":"true","supportsClientAssertions":"true","clientSecret":"s3cret","empty":""}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"full","displayName":"Full","providerId":"keycloak-oidc","enabled":false,"updateProfileFirstLoginMode":"on","trustEmail":true,"storeToken":false,"addReadTokenRoleOnCreate":true,"authenticateByDefault":false,"linkOnly":true,"firstBrokerLoginFlowAlias":"first broker login","postBrokerLoginFlowAlias":"browser","config":{"a":"1","hideOnLoginPage":"true","clientSecret":"${vault.x}"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"sp","providerId":"spiffe","config":{"trustDomain":"spiffe://test","bundleEndpoint":"https://localhost"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"k8","providerId":"kubernetes","config":{"issuer":"http://127.0.0.1:8500"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"jg","providerId":"jwt-authorization-grant","config":{"issuer":"http://127.0.0.1:8500"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"bad","providerId":"spiffe","config":{"trustDomain":"bad"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc"}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ext",
        r#"{"alias":"ext","providerId":"oidc","hideOnLogin":true,"config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","supportsClientAssertions":"true","clientSecret":"**********"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ren",
        r#"{"alias":"ren2","providerId":"oidc","displayName":"Renamed","config":{"issuer":"http://127.0.0.1:8501"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/full",
        r#"{"alias":"full","providerId":"oauth2","config":{"userInfoUrl":"http://localhost/u","userIDClaim":"sub","userNameClaim":"u","emailClaim":"e"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01","name":"m1","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","empty":"","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e02","name":"m2","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers/0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e01","name":"m1b","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"b"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ext/mappers/0e5b9a35-3c47-4c55-9a4b-6a4f1f6f0e02",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ren2",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/idpw/identity-provider/instances/ext",
        "",
    ),
];

#[test]
fn swap_identity_provider_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-idps", &IDP_LIFECYCLE, &user_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// User federated identities: links added on create and through `users/{id}/federated-identity/{alias}`
/// (an alias without an identity provider included), a duplicate, removals (a missing link), the identity provider's
/// removal taking its links along, and the admin events.
const FEDERATED_IDENTITY_LIFECYCLE: [(&str, &str, &str); 9] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fiw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"identityProviders":[{"alias":"idp1","providerId":"oidc","config":{"clientId":"c","clientSecret":"s"}}],"users":[{"username":"fed1","enabled":true},{"username":"fed2","enabled":true,"federatedIdentities":[{"identityProvider":"idp1","userId":"f2-id","userName":"f2"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/idp1",
        r#"{"userId":"f1-id","userName":"f1"}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/idp1",
        r#"{"userId":"again"}"#,
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/nope",
        r#"{"identityProvider":"x","userId":"n-id"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        "",
    ),
    (
        "POST",
        "/admin/realms/fiw/users/{{user:fiw:fed2}}/federated-identity/idp1",
        r#"{"userId":"f2-new"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fiw/identity-provider/instances/idp1",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fiw/users/{{user:fiw:fed1}}/federated-identity/nope",
        "",
    ),
];

#[test]
fn swap_federated_identity_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-federated-identities",
        &FEDERATED_IDENTITY_LIFECYCLE,
        &user_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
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

#[test]
fn swap_partial_import_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-partial-import",
        &PARTIAL_IMPORT_LIFECYCLE,
        &group_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Hashed passwords over existing ones (the non-`GET` requests of
/// `admin_credential_hashed_password_over_existing`): a realm import with two hashed passwords per user, a hashed one
/// after a `value` one and the reverse; PUT users with a hashed password over the existing one (without and with an
/// id and label), then with an OTP and another password; POST users and partial import with two hashed passwords. The
/// `credential` rows, `version` included (a column the admin API does not show).
const HASHED_PASSWORD_LIFECYCLE: [(&str, &str, &str); 6] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm": "org", "enabled": true, "users": [{"id": "bbbbbbbb-0000-0000-0000-000000000001", "username": "imp2", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-a"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-b", "userLabel": "second", "createdDate": 1000}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000002", "username": "impvh", "enabled": true, "credentials": [{"type": "password", "value": "pw1"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000003", "username": "imphv", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-c", "userLabel": "first", "createdDate": 1000}, {"type": "password", "value": "pw1"}]}, {"id": "bbbbbbbb-0000-0000-0000-000000000004", "username": "loc1", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-d", "userLabel": "first", "createdDate": 1000}]}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}"}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "password", "secretData": "{\"value\":\"z\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":3,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-d", "userLabel": "ignored"}]}"#,
    ),
    (
        "PUT",
        "/admin/realms/org/users/bbbbbbbb-0000-0000-0000-000000000004",
        r#"{"credentials": [{"type": "otp", "secretData": "{\"value\":\"s\"}", "credentialData": "{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}"}, {"type": "password", "secretData": "{\"value\":\"w\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":4,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "third", "createdDate": 2000}]}"#,
    ),
    (
        "POST",
        "/admin/realms/org/users",
        r#"{"username": "new1", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/org/partialImport",
        r#"{"ifResourceExists": "FAIL", "users": [{"id": "bbbbbbbb-0000-0000-0000-000000000005", "username": "pimp", "enabled": true, "credentials": [{"type": "password", "secretData": "{\"value\":\"x\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "id": "cred-e"}, {"type": "password", "secretData": "{\"value\":\"y\",\"salt\":\"\",\"additionalParameters\":{}}", "credentialData": "{\"hashIterations\":2,\"algorithm\":\"pbkdf2-sha256\",\"additionalParameters\":{}}", "userLabel": "second"}]}]}"#,
    ),
];

/// [`user_volatile`], with the stored hashes and creation dates the requests carried kept: only `value` passwords
/// (random salt) and credentials created without a `createdDate` are masked.
fn hashed_password_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let kept: Vec<(Value, Value)> = rows
        .get("credential")
        .into_iter()
        .flatten()
        .map(|r| (r["secret_data"].clone(), r["created_date"].clone()))
        .collect();
    let mut rows = user_volatile(rows);
    if let Some(credentials) = rows.get_mut("credential") {
        for (r, (secret, created)) in credentials.iter_mut().zip(kept) {
            // The requests' hashes have an empty salt; `value` passwords get a random one.
            if secret.as_str().is_some_and(|s| s.contains(r#""salt":"""#)) {
                r["secret_data"] = secret;
            }
            if [json!(1000), json!(2000)].contains(&created) {
                r["created_date"] = created;
            }
        }
    }
    rows
}

#[test]
fn swap_hashed_password_credential_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-hashed-passwords",
        &HASHED_PASSWORD_LIFECYCLE,
        &hashed_password_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Initial access tokens and client registration: the `client_initial_access` rows (created, counted down,
/// removed), clients registered through the `openid-connect` and `default` providers with their registration tokens,
/// an update with the registration access token, and the admin events of the initial access resource.
const REGISTRATION_LIFECYCLE: [(&str, &str, &str); 9] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"reg","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/reg/clients-initial-access",
        r#"{"count":2,"expiration":0,"webOrigins":["https://origin1"]}"#,
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/openid-connect",
        "AS:token\n{\"client_name\":\"c1\",\"redirect_uris\":[\"https://app/cb\"],\"grant_types\":[\"authorization_code\",\"client_credentials\",\"refresh_token\"],\"scope\":\"address\",\"backchannel_logout_uri\":\"https://app/bl\"}",
    ),
    (
        "PUT",
        "/realms/reg/clients-registrations/openid-connect/{{captured:client_id}}",
        "AS:registration_access_token\n{\"client_id\":\"{{captured:client_id}}\",\"client_name\":\"updated\",\"redirect_uris\":[\"https://app/cb2\"]}",
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/default",
        "AS:token\n{\"clientId\":\"dflt\",\"redirectUris\":[\"https://d/*\"],\"attributes\":{\"a\":\"b\"}}",
    ),
    (
        "POST",
        "/realms/reg/clients-registrations/default",
        "AS:token\n{\"clientId\":\"refused\"}",
    ),
    (
        "POST",
        "/admin/realms/reg/clients-initial-access",
        r#"{"count":1,"expiration":60}"#,
    ),
    (
        "DELETE",
        "/admin/realms/reg/clients-initial-access/{{captured:id}}",
        "",
    ),
    (
        "DELETE",
        "/realms/reg/clients-registrations/default/dflt",
        "AS:registrationAccessToken\n",
    ),
];

/// Generated secrets, initial access timestamps and registration token ids masked (ids stay structural).
fn registration_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client_initial_access" => r["timestamp"] = json!(0),
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                // The service account of a client registered without a client id is named after its random id.
                "user_entity" => {
                    if let Some(name) = r["username"].as_str() {
                        r["username"] = json!(uuid_masked(name));
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

#[test]
fn swap_client_registration_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-registration",
        &REGISTRATION_LIFECYCLE,
        &registration_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Client registration with inline `jwks` (EC and AKP keys) and `subject_type` pairwise: the `jwt.credential.*` and
/// `jwks.string` attributes, the pairwise protocol mappers created, updated and removed, a refused AKP key and a
/// refused `jwks` with `jwks_uri` (nothing written).
const JWKS_PAIRWISE_REGISTRATION_LIFECYCLE: [(&str, &str, &str); 10] = [
    (
        "POST",
        "/admin/realms",
        r##"{"realm":"rj","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"##,
    ),
    (
        "POST",
        "/admin/realms/rj/clients-initial-access",
        r##"{"count":20,"expiration":0}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"ec","token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"MNOSTmWBTHUrlpB8LMMDXEHmFvVdSNl8x0OQn29kiEg","y":"j7Oi9m4XT0EE0mLLM5oSkocGQsH6NVt0ozgkTRYNF-o","kid":"k256","use":"sig","alg":"ES256"}]}}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"akp","token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ","kid":"akp44","use":"sig"}]}}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"pw","redirect_uris":["https://app.example/cb","https://app.example/cb2"],"subject_type":"pairwise"}"##,
    ),
    (
        "PUT",
        "/realms/rj/clients-registrations/openid-connect/{{captured:client_id}}",
        r##"AS:registration_access_token
{"client_id":"{{captured:client_id}}","redirect_uris":["https://app.example/cb3"],"subject_type":"pairwise","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"MNOSTmWBTHUrlpB8LMMDXEHmFvVdSNl8x0OQn29kiEg","y":"j7Oi9m4XT0EE0mLLM5oSkocGQsH6NVt0ozgkTRYNF-o","kid":"k256","use":"sig","alg":"ES256"}]}}"##,
    ),
    (
        "PUT",
        "/realms/rj/clients-registrations/openid-connect/{{captured:client_id}}",
        r##"AS:registration_access_token
{"client_id":"{{captured:client_id}}","redirect_uris":["https://app.example/cb3"],"subject_type":"public"}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"pwakp","redirect_uris":["https://app.example/cb"],"subject_type":"pairwise","token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ","kid":"akp44","use":"sig"}]}}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"bad","jwks":{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ","kid":"akp44","use":"sig"}]}}"##,
    ),
    (
        "POST",
        "/realms/rj/clients-registrations/openid-connect",
        r##"AS:token
{"client_name":"both","jwks_uri":"https://app.example/jwks","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"MNOSTmWBTHUrlpB8LMMDXEHmFvVdSNl8x0OQn29kiEg","y":"j7Oi9m4XT0EE0mLLM5oSkocGQsH6NVt0ozgkTRYNF-o","kid":"k256","use":"sig","alg":"ES256"}]}}"##,
    ),
];

#[test]
fn swap_client_registration_jwks_and_pairwise_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-registration-jwks",
        &JWKS_PAIRWISE_REGISTRATION_LIFECYCLE,
        &jwks_pairwise_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// [`registration_volatile`], and the pairwise mappers' generated salt (`pairwiseSubAlgorithmSalt`) masked.
fn jwks_pairwise_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = registration_volatile(rows);
    if let Some(config) = rows.get_mut("protocol_mapper_config") {
        for r in config {
            if r["name"] == "pairwiseSubAlgorithmSalt" {
                r["value"] = json!("<generated>");
            }
        }
    }
    rows
}

/// Client registration with authorization services (the requests of `client_registration_authorization`):
/// default registrations with the flag (with and without a service account), refused as public, with settings only and
/// with the flag off; an update importing settings (scopes, resources, client / scope / resource policies), an update
/// resetting them, a public update; settings on a plain client's update, a flag-only update on another (ignored); and an openid-connect registration with the
/// `uma-ticket` grant type, updated without it. Each update follows its client's create: the registration access token
/// is the last answer's.
const AUTHZ_REGISTRATION_LIFECYCLE: [(&str, &str, &str); 16] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"azr","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/azr/clients-initial-access",
        r#"{"count":50,"expiration":0}"#,
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a2\",\"serviceAccountsEnabled\":true,\"authorizationServicesEnabled\":true,\"authorizationSettings\":{\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a3\",\"publicClient\":true,\"authorizationServicesEnabled\":true}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a4\",\"authorizationSettings\":{\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a5\",\"authorizationServicesEnabled\":false}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"a1\",\"authorizationServicesEnabled\":true}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\",\"authorizationSettings\":{\"decisionStrategy\":\"AFFIRMATIVE\",\"scopes\":[{\"name\":\"read\"},{\"name\":\"write\",\"displayName\":\"Write\"}],\"resources\":[{\"name\":\"r1\",\"scopes\":[{\"name\":\"read\"}]},{\"name\":\"r2\",\"uris\":[\"/r2/*\"],\"attributes\":{\"k\":[\"v\"]}}],\"policies\":[{\"name\":\"p1\",\"type\":\"client\",\"config\":{\"clients\":\"[\\\"a1\\\"]\"}},{\"name\":\"perm1\",\"type\":\"scope\",\"config\":{\"scopes\":\"[\\\"read\\\"]\",\"applyPolicies\":\"[\\\"p1\\\"]\"}},{\"name\":\"perm2\",\"type\":\"resource\",\"config\":{\"resources\":\"[\\\"r2\\\"]\",\"applyPolicies\":\"[\\\"p1\\\"]\"}}]}}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/a1",
        "AS:registrationAccessToken\n{\"clientId\":\"a1\",\"publicClient\":true,\"authorizationServicesEnabled\":false}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"c1\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/c1",
        "AS:registrationAccessToken\n{\"clientId\":\"c1\",\"authorizationSettings\":{\"policyEnforcementMode\":\"PERMISSIVE\",\"allowRemoteResourceManagement\":false,\"scopes\":[{\"name\":\"read\"}]}}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/default",
        "AS:token\n{\"clientId\":\"c2\"}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/default/c2",
        "AS:registrationAccessToken\n{\"clientId\":\"c2\",\"authorizationServicesEnabled\":true}",
    ),
    (
        "POST",
        "/realms/azr/clients-registrations/openid-connect",
        "AS:token\n{\"client_name\":\"o1\",\"redirect_uris\":[\"http://x/cb\"],\"grant_types\":[\"authorization_code\",\"urn:ietf:params:oauth:grant-type:uma-ticket\"]}",
    ),
    (
        "PUT",
        "/realms/azr/clients-registrations/openid-connect/{{captured:client_id}}",
        "AS:registration_access_token\n{\"client_id\":\"{{captured:client_id}}\",\"redirect_uris\":[\"http://x/cb\"],\"grant_types\":[\"authorization_code\"]}",
    ),
];

#[test]
fn swap_client_registration_authorization_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let volatile = |rows| authz_volatile(registration_volatile(rows));
    let differences = swap_lifecycle(
        "swap-registration-authz",
        &AUTHZ_REGISTRATION_LIFECYCLE,
        &volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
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

#[test]
fn swap_role_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-roles", &ROLE_LIFECYCLE, &client_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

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

#[test]
fn swap_group_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-groups", &GROUP_LIFECYCLE, &group_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Organizations (item 154's patch queue §4): organizations with domains, attributes, an alias, a
/// description and a redirect URL, a refused one reusing a domain, members added (one user in two organizations), an
/// update replacing name, domains and attributes and disabling it, a member removed and an organization deleted; the
/// `org`, `org_domain`, internal group (type 1), group attribute and membership rows, and the admin events.
const ORGANIZATION_LIFECYCLE: [(&str, &str, &str); 13] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"osw","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com","verified":true}],"attributes":{"k":["v1","v2"]},"description":"d","redirectUrl":"https://acme.com/r"}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"beta","alias":"b-alias","domains":[{"name":"beta.org"},{"name":"beta.net"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Charlie","attributes":{"tier":["gold"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations",
        r#"{"name":"Other2","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/users",
        r#"{"username":"alice","email":"alice@acme.com","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members",
        "{{user:osw:alice}}",
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members",
        "{{user:osw:bob}}",
    ),
    (
        "POST",
        "/admin/realms/osw/organizations/{{org:osw:beta}}/members",
        "{{user:osw:alice}}",
    ),
    (
        "PUT",
        "/admin/realms/osw/organizations/{{org:osw:beta}}",
        r#"{"name":"beta2","alias":"b-alias","description":"new","enabled":false,"domains":[{"name":"beta.org","verified":true}],"attributes":{"x":["1"]}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/osw/organizations/{{org:osw:Acme}}/members/{{user:osw:bob}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/osw/organizations/{{org:osw:Charlie}}",
        "",
    ),
];

/// [`group_volatile`], with `group_attribute` rows ordered by name and value: `canonical_ids` names an organization's
/// internal group after the first of its attribute rows it meets, and rows otherwise come in insertion order, which
/// is not compared.
fn organization_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = group_volatile(rows);
    if let Some(attributes) = rows.get_mut("group_attribute") {
        attributes.sort_by_cached_key(|a| (a["name"].to_string(), a["value"].to_string()));
    }
    rows
}

#[test]
fn swap_organization_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-organizations",
        &ORGANIZATION_LIFECYCLE,
        &organization_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Organization identity providers: brokers created with `kc.org.domain`, created already linked through
/// `organizationId` and through the `kc.org` config entry, linked and unlinked through
/// `organizations/{id}/identity-providers`, an update that cannot move the link and drops a blank domain, a domain
/// removed from the organization clearing the broker's `kc.org.domain`, and an organization deleted with a broker
/// linked; the `IDENTITY_PROVIDER.ORGANIZATION_ID` and `IDENTITY_PROVIDER_CONFIG` rows, and the admin events.
const ORGANIZATION_IDP_LIFECYCLE: [(&str, &str, &str); 13] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"oiw","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations",
        r#"{"name":"beta","domains":[{"name":"beta.org"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b1","providerId":"oidc","config":{"clientId":"c","clientSecret":"s","kc.org.domain":"acme.com","kc.org.broker.redirect.mode.email-matches":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b2","providerId":"oidc","config":{"clientId":"c"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b3","providerId":"oidc","organizationId":"{{org:oiw:beta}}","config":{"clientId":"c","kc.org.domain":"beta.org"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/identity-provider/instances",
        r#"{"alias":"b4","providerId":"oidc","config":{"clientId":"c","kc.org":"{{org:oiw:beta}}","kc.org.domain":"ANY"}}"#,
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}/identity-providers",
        "b1",
    ),
    (
        "POST",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}/identity-providers",
        "\"b2\"",
    ),
    (
        "PUT",
        "/admin/realms/oiw/identity-provider/instances/b2",
        r#"{"alias":"b2","providerId":"oidc","organizationId":"{{org:oiw:beta}}","config":{"clientId":"c","kc.org.domain":" "}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/oiw/organizations/{{org:oiw:beta}}/identity-providers/b4",
        "",
    ),
    (
        "PUT",
        "/admin/realms/oiw/organizations/{{org:oiw:Acme}}",
        r#"{"name":"Acme","alias":"Acme","domains":[{"name":"acme.org"}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/oiw/organizations/{{org:oiw:beta}}",
        "",
    ),
];

/// [`organization_volatile`], with `identity_provider` rows ordered by alias: `canonical_ids` names an organization
/// after the first broker row that links it, and an `UPDATE` moves a row to the end of PostgreSQL's physical order,
/// which is not compared.
fn organization_idp_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = organization_volatile(rows);
    if let Some(idps) = rows.get_mut("identity_provider") {
        idps.sort_by_cached_key(|r| r["provider_alias"].to_string());
    }
    rows
}

#[test]
fn swap_organization_identity_provider_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-organization-idps",
        &ORGANIZATION_IDP_LIFECYCLE,
        &organization_idp_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// The organization internal group guard (item 107's patch queue §1): an organization's group (type 1)
/// reached through `groups/{id}/**`, a top-level and a child move by id, `users/{id}/groups/{groupId}` and
/// `default-groups/{groupId}`; only the realm, organization, users, membership and `reg` group rows and the admin
/// events are written.
const ORG_GROUP_LIFECYCLE: [(&str, &str, &str); 21] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"og","enabled":true,"organizationsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/organizations",
        r#"{"name":"Acme","attributes":{"tier":["gold"]}}"#,
    ),
    (
        "POST",
        "/admin/realms/og/users",
        r#"{"username":"alice","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/og/organizations/{{org:og:Acme}}/members",
        "{{user:og:alice}}",
    ),
    ("POST", "/admin/realms/og/groups", r#"{"name":"reg"}"#),
    ("GET", "/admin/realms/og/groups/{{org-group:og:Acme}}", ""),
    (
        "PUT",
        "/admin/realms/og/groups/{{org-group:og:Acme}}",
        r#"{"name":"renamed"}"#,
    ),
    (
        "DELETE",
        "/admin/realms/og/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/children",
        "",
    ),
    (
        "POST",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/children",
        r#"{"name":"sub"}"#,
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/members",
        "",
    ),
    (
        "GET",
        "/admin/realms/og/groups/{{org-group:og:Acme}}/role-mappings",
        "",
    ),
    (
        "POST",
        "/admin/realms/og/groups",
        r#"{"id":"{{org-group:og:Acme}}","name":"x"}"#,
    ),
    (
        "POST",
        "/admin/realms/og/groups/{{group:og:reg}}/children",
        r#"{"id":"{{org-group:og:Acme}}","name":"x"}"#,
    ),
    (
        "PUT",
        "/admin/realms/og/users/{{user:og:bob}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/users/{{user:og:alice}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/users/{{user:og:bob}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/og/users/{{user:og:alice}}/groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/og/default-groups/{{org-group:og:Acme}}",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/og/default-groups/{{org-group:og:Acme}}",
        "",
    ),
];

#[test]
fn swap_organization_group_guard_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-organization-groups",
        &ORG_GROUP_LIFECYCLE,
        &organization_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// item 196's patch queue §2: a database written with the default features, an organization `Acme` with
/// member alice; the same database after a restart with `--features-disabled=organization`.
const ORG_GROUP_FEATURE_OFF_SETUP: [(&str, &str, &str); 5] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"osw196","enabled":true,"organizationsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/users",
        r#"{"username":"alice","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/users",
        r#"{"username":"bob","enabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/organizations",
        r#"{"name":"Acme","domains":[{"name":"acme.com"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/osw196/organizations/{{org:osw196:Acme}}/members",
        "{{user:osw196:alice}}",
    ),
];

/// With `organization` off, the organization's group is an ordinary group to `groups/{id}/**`, membership and default
/// groups, while `GET groups` and `GET users/{id}/groups` still leave it out and `groups/count` counts it.
const ORG_GROUP_FEATURE_OFF: [(&str, &str, &str); 16] = [
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/members",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/children",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/role-mappings",
        "",
    ),
    ("GET", "/admin/realms/osw196/groups", ""),
    (
        "GET",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups/count",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/users/{{user:osw196:bob}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/users/{{user:osw196:alice}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}/members",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/osw196/users/{{user:osw196:bob}}/groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/default-groups/{{org-group:osw196:Acme}}",
        "",
    ),
    ("GET", "/admin/realms/osw196/default-groups", ""),
    (
        "DELETE",
        "/admin/realms/osw196/default-groups/{{org-group:osw196:Acme}}",
        "",
    ),
    (
        "PUT",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        r#"{"name":"renamed","attributes":{"k":["v1","v2"]}}"#,
    ),
    (
        "GET",
        "/admin/realms/osw196/groups/{{org-group:osw196:Acme}}",
        "",
    ),
];

/// As `postgres_support::run_oracle_with`, but `start` without `--optimized`: features are build-time options, which
/// `start --optimized` would not apply to the image's build (`build --db=postgres`, default features).
fn run_oracle_rebuilt_with(pg: &Pg, args: &[&str], during: &mut dyn FnMut(u16)) -> Run {
    let image = oracle_image();
    let oracle = Container::named(unique("oracle"));
    let name = &oracle.name;
    let mut cmd: Vec<&str> = vec![
        "run",
        "-d",
        "--name",
        name,
        "--network",
        &pg.network,
        "-p",
        "127.0.0.1::8080",
        &image,
        "start",
        "--db=postgres",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend_from_slice(args);
    assert!(docker(&cmd).status.success(), "docker run {name}");
    let deadline = std::time::Instant::now() + startup_timeout();
    let started = loop {
        let logs = docker(&["logs", name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break true;
        }
        let running = docker(&["inspect", "-f", "{{.State.Running}}", name]);
        if String::from_utf8_lossy(&running.stdout).trim() != "true" {
            break false;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not start in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    if started {
        let mapping = docker(&["port", name, "8080/tcp"]);
        let port = String::from_utf8_lossy(&mapping.stdout)
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("mapped HTTP port");
        during(port);
        let _ = docker(&["stop", "-t", "30", name]);
    }
    let exit = String::from_utf8_lossy(&docker(&["wait", name]).stdout)
        .trim()
        .parse()
        .ok();
    let logs = docker(&["logs", name]);
    drop(oracle);
    Run {
        started,
        exit,
        stdout: String::from_utf8_lossy(&logs.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&logs.stderr).into_owned(),
    }
}

/// An answer body as compared: ids and the users' `createdTimestamp` masked, JSON in canonical form.
fn answer_masked(body: &str) -> String {
    let created = regex::Regex::new(r#""createdTimestamp":[0-9]+"#).unwrap();
    canonical::text_in(
        &created.replace_all(&uuid_masked(body), r#""createdTimestamp":0"#),
        SUITE,
    )
}

#[test]
fn swap_organization_group_with_organization_feature_off_equals_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    const OFF: &str = "--features-disabled=organization";
    let pg = Pg::start("swap-org-group-feature-off");
    pg.create_database("rs");
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut setup = None;
    let run = run_oracle_with(&pg, &args, &mut |port| {
        setup = Some(lifecycle(&pg, DB_NAME, port, &ORG_GROUP_FEATURE_OFF_SETUP).0)
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let oracle_setup = setup.take().unwrap();
    let mut oracle = None;
    let mut off_args = args.clone();
    off_args.push(OFF);
    let run = run_oracle_rebuilt_with(&pg, &off_args, &mut |port| {
        oracle = Some(lifecycle_answers(
            &pg,
            DB_NAME,
            port,
            &ORG_GROUP_FEATURE_OFF,
        ))
    });
    assert!(
        run.started,
        "the oracle did not start with {OFF}:\n{}",
        run.stdout
    );
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| {
        setup = Some(lifecycle(&pg, "rs", port, &ORG_GROUP_FEATURE_OFF_SETUP).0)
    });
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs_setup = setup.take().unwrap();
    assert_eq!(rs_setup, oracle_setup, "setup statuses");
    assert_eq!(oracle_setup, [201, 201, 201, 201, 201], "setup statuses");
    let mut rs = None;
    rs_args.push(OFF.to_owned());
    let run = run_rs_with(&rs_args, &mut |port| {
        rs = Some(lifecycle_answers(&pg, "rs", port, &ORG_GROUP_FEATURE_OFF))
    });
    assert!(
        run.started,
        "keyclaw did not start with {OFF}:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle_statuses, oracle_added, oracle_removed, oracle_answers) = oracle.unwrap();
    let (rs_statuses, rs_added, rs_removed, rs_answers) = rs.unwrap();
    let mut differences = Vec::new();
    for (i, ((step, o), r)) in ORG_GROUP_FEATURE_OFF
        .iter()
        .zip(&oracle_answers)
        .zip(&rs_answers)
        .enumerate()
    {
        let (o, r) = (
            (oracle_statuses[i], answer_masked(o)),
            (rs_statuses[i], answer_masked(r)),
        );
        if o != r {
            differences.push(format!(
                "{} {}: oracle {o:?}, keyclaw {r:?}",
                step.0, step.1
            ));
        }
    }
    differences.extend(row_differences(
        oracle_added,
        rs_added,
        oracle_removed,
        rs_removed,
        &organization_volatile,
    ));
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Identity provider mapper config sync (the requests of `admin_idp_mapper_sync`): role and group
/// mappers on two providers, then realm and client role renames (a dotted client role name), a description-only role
/// update, a group rename, moves to the top level and under another group, renames of groups whose names hold `*` and
/// `_`, a rename to a name with a slash, and client updates (a `clientId` rename, one without `clientId` and one with
/// `"clientId":null`, both of which drop the client prefix); the `idp_mapper_config` rows each one rewrites, and the
/// admin events.
const MAPPER_SYNC_LIFECYCLE: [(&str, &str, &str); 50] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"msw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    ("POST", "/admin/realms/msw/clients", r#"{"clientId":"app"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r1"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r1x"}"#),
    ("POST", "/admin/realms/msw/roles", r#"{"name":"r2"}"#),
    (
        "POST",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles",
        r#"{"name":"c1"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles",
        r#"{"name":"c.dot"}"#,
    ),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"g"}"#),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:g}}/children",
        r#"{"name":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:sub}}/children",
        r#"{"name":"leaf"}"#,
    ),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"h"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"gx"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"s*t"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"a_c"}"#),
    ("POST", "/admin/realms/msw/groups", r#"{"name":"k"}"#),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances",
        r#"{"alias":"ext","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","clientId":"x","clientSecret":"s3cret"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances",
        r#"{"alias":"ext2","providerId":"oidc","config":{"issuer":"http://127.0.0.1:8500","useJwksUrl":"true","jwksUrl":"http://127.0.0.1:8500/idp/jwks","clientId":"x","clientSecret":"s3cret"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"hardcoded-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"client-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"dotted-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c.dot","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"near-role","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"r1x","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        r#"{"name":"other-idp-role","identityProviderAlias":"ext2","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app.c1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"group","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"subgroup","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g/sub","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"leaf","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/g/sub/leaf","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"near-group","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/gx","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"star-wild","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/sXYt/z","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"under-near","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/abc/q","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"attribute-with-role","identityProviderAlias":"ext","identityProviderMapper":"hardcoded-attribute-idp-mapper","config":{"attribute":"a","attribute.value":"v","role":"r1","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"k-sub","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-group-idp-mapper","config":{"group":"/k/q","syncMode":"INHERIT"}}"#,
    ),
    ("PUT", "/admin/realms/msw/roles/r1", r#"{"name":"r1-new"}"#),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles/c1",
        r#"{"name":"c2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}/roles/c.dot",
        r#"{"name":"c.renamed"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/roles/r2",
        r#"{"description":"no name"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:g}}",
        r#"{"name":"g2"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups",
        r#"{"id":"{{group:msw:sub}}","name":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/msw/groups/{{group:msw:h}}/children",
        r#"{"id":"{{group:msw:sub}}","name":"sub"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:s*t}}",
        r#"{"name":"st2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/groups/{{group:msw:k}}",
        r#"{"name":"k/z"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app}}",
        r#"{"clientId":"app2"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app2}}",
        r#"{"description":"no clientId"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext2/mappers",
        "",
    ),
    (
        "POST",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        r#"{"name":"client-role-2","identityProviderAlias":"ext","identityProviderMapper":"oidc-hardcoded-role-idp-mapper","config":{"role":"app2.c2","syncMode":"INHERIT"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/msw/clients/{{client:msw:app2}}",
        r#"{"clientId":null,"description":"null clientId"}"#,
    ),
    (
        "GET",
        "/admin/realms/msw/identity-provider/instances/ext/mappers",
        "",
    ),
];

#[test]
fn swap_idp_mapper_sync_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-mapper-sync",
        &MAPPER_SYNC_LIFECYCLE,
        &group_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Registered nodes, the registration access token, pushes and generated client key pairs.
const CLIENT_NODE_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cn","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients",
        r#"{"clientId":"app","publicClient":true,"registeredNodes":{"n1":11}}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/nodes",
        r#"{"node":"n2"}"#,
    ),
    (
        "PUT",
        "/admin/realms/cn/clients/{{client:cn:app}}",
        r#"{"clientId":"app","publicClient":true,"frontchannelLogout":false,"registeredNodes":{"n3":5,"n1":12}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/cn/clients/{{client:cn:app}}/nodes/n3",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/registration-access-token",
        "",
    ),
    (
        "GET",
        "/admin/realms/cn/clients/{{client:cn:app}}/test-nodes-available",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/push-revocation",
        "",
    ),
    ("POST", "/admin/realms/cn/push-revocation", ""),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/jwt.credential/generate",
        "",
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/jwt.credential/generate-and-download",
        r#"{"format":"JKS","keyPassword":"k","storePassword":"s","keySize":1024}"#,
    ),
    (
        "POST",
        "/admin/realms/cn/clients/{{client:cn:app}}/certificates/saml.signing/generate",
        "",
    ),
];

/// [`client_volatile`] plus what the registration requests make random or time-dependent: the registration token id, the
/// time a node registers at now, generated keys and certificates, and the token and key material in event
/// representations.
fn client_node_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let generated =
        regex::Regex::new(r#"("(registrationAccessToken|privateKey|certificate)":)"[^"]*""#)
            .unwrap();
    let node_time = regex::Regex::new(r#""n2":[0-9]+"#).unwrap();
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                "client_node_registrations" if r["name"] == "n2" => r["value"] = json!(0),
                "client_attributes"
                    if r["name"].as_str().is_some_and(|n| {
                        n.ends_with(".private.key") || n.ends_with(".certificate")
                    }) =>
                {
                    r["value"] = json!("<generated>")
                }
                "admin_event_entity" => {
                    if let Some(rep) = r["representation"].as_str() {
                        let rep = generated.replace_all(rep, "$1\"<generated>\"");
                        let rep = node_time.replace_all(&rep, "\"n2\":0");
                        r["representation"] = json!(rep);
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

#[test]
fn swap_client_node_and_key_pair_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-client-nodes",
        &CLIENT_NODE_LIFECYCLE,
        &client_node_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// A request with a binary body and answer (`Connection: close`, the answer read to the end and de-chunked).
fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let started = std::time::Instant::now();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) else {
        let partial = format!("{:?}", String::from_utf8_lossy(&raw));
        return (
            0,
            no_answer(&format!("{method} {path}"), started, &partial).into_bytes(),
        );
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[split..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body.as_slice();
        while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..eol]).trim(), 16)
                .unwrap_or(0);
            if size == 0 {
                break;
            }
            out.extend_from_slice(&rest[eol + 2..eol + 2 + size]);
            rest = &rest[eol + 2 + size + 2..];
        }
        body = out;
    }
    (status, body)
}

/// A `multipart/form-data` body of text fields and one `file` part.
fn multipart(fields: &[(&str, &str)], file: &[u8]) -> (String, Vec<u8>) {
    const BOUNDARY: &str = "kcrsSwapBoundary102";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: text/plain\r\n\r\n{value}\r\n")
                .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"store\"\r\nContent-Type: application/octet-stream\r\n\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={BOUNDARY}"), body)
}

/// What a downloaded key store holds, compared instead of its bytes (salts and entry times differ by design): per
/// alias, the entry kind and whether its key, certificate chain or trusted certificate is the client's stored one or
/// the realm's RS256 certificate.
fn describe_keystore(
    format: &str,
    bytes: &[u8],
    store_password: &str,
    key_password: &str,
    client_key: Option<&str>,
    client_cert: Option<&str>,
    realm_cert: &str,
) -> Value {
    use keyclaw::crypto::keystore::{self, Entry};
    let store = match keystore::load(format, bytes, store_password) {
        Ok(s) => s,
        Err(e) => return json!({ "unreadable": e.message() }),
    };
    let b64 = |b: &[u8]| keyclaw::crypto::b64(b);
    // Keys compared as keys: SUN and BouncyCastle encode the same PKCS #8 key differently.
    let same_key = |pkcs8: &[u8], stored: Option<&str>| {
        let stored = stored.and_then(keyclaw::crypto::b64_decode);
        match (rsa_key(pkcs8), stored.as_deref().and_then(rsa_key)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    };
    let which = |der: &[u8]| {
        let text = b64(der);
        if Some(text.as_str()) == client_cert {
            "client certificate".to_owned()
        } else if text == realm_cert {
            "realm certificate".to_owned()
        } else {
            "another certificate".to_owned()
        }
    };
    let mut aliases = store.aliases();
    aliases.sort();
    let mut out = serde_json::Map::new();
    for alias in aliases {
        // Which password opens the entry: the key password, else the store password.
        let (opened, read) = match store.entry(&alias, key_password) {
            Ok(e) => ("key password", Ok(e)),
            Err(_) => ("store password", store.entry(&alias, store_password)),
        };
        let entry = match read {
            Ok(Some(Entry::PrivateKey { key, chain })) => json!({
                "kind": "PrivateKeyEntry",
                "opened with": opened,
                "key": if same_key(&key.pkcs8, client_key) { "client key" } else { "another key" },
                "chain": chain.iter().map(|c| which(c)).collect::<Vec<_>>(),
            }),
            Ok(Some(Entry::TrustedCertificate(c))) => {
                json!({ "kind": "TrustedCertificateEntry", "certificate": which(&c) })
            }
            Ok(Some(other)) => json!({ "kind": other.class_name() }),
            Ok(None) => json!(null),
            Err(e) => json!({ "error": e.message() }),
        };
        out.insert(alias, entry);
    }
    Value::Object(out)
}

/// An RSA private key from its PKCS #8 or PKCS #1 encoding.
fn rsa_key(der: &[u8]) -> Option<rsa::PrivateKey> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    rsa::PrivateKey::from_pkcs8_der(der)
        .or_else(|_| rsa::PrivateKey::from_pkcs1_der(der))
        .ok()
}

fn rsa_key_pkcs1(der: &[u8]) -> bool {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    rsa::PrivateKey::from_pkcs1_der(der).is_ok()
}

/// Upload of a JKS key store and of a PEM certificate, and the key stores `download` and `generate-and-download` write
/// (JKS, PKCS12 and BCFKS, key and store passwords apart), parsed; then uploads of EC and Ed25519
/// keys from each format and of PKCS12 stores under BouncyCastle's password rules.
fn keystore_round_trips(port: u16) -> Vec<Value> {
    // A fresh token per request: on a loaded host the oracle's run outlasts the master realm's 60-second tokens.
    let bearer = || ("Authorization", format!("Bearer {}", admin_token(port)));
    let json_type = ("Content-Type", "application/json".to_owned());
    let call = |method: &str, path: &str, body: Option<&str>| -> (u16, String) {
        let mut headers = vec![(
            "Authorization".to_owned(),
            format!("Bearer {}", admin_token(port)),
        )];
        if body.is_some() {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        let (status, body) = http(port, method, path, &headers, body);
        (status, dechunk(&body))
    };
    let mut out = Vec::new();
    assert_eq!(
        call(
            "POST",
            "/admin/realms",
            Some(r#"{"realm":"ks","enabled":true}"#)
        )
        .0,
        201
    );
    assert_eq!(
        call(
            "POST",
            "/admin/realms/ks/clients",
            Some(r#"{"clientId":"app","secret":"s"}"#)
        )
        .0,
        201
    );
    let (_, clients) = call("GET", "/admin/realms/ks/clients?clientId=app", None);
    let id = serde_json::from_str::<Value>(&clients).unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, keys) = call("GET", "/admin/realms/ks/keys", None);
    let keys: Value = serde_json::from_str(&keys).unwrap();
    let realm_cert = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["algorithm"] == "RS256" && k["status"] == "ACTIVE")
        .and_then(|k| k["certificate"].as_str())
        .unwrap()
        .to_owned();
    let base = format!("/admin/realms/ks/clients/{id}/certificates/jwt.credential");
    let stored = |out: &mut Vec<Value>| -> (Option<String>, Option<String>) {
        let (_, rep) = call("GET", &base, None);
        let rep: Value = serde_json::from_str(&rep).unwrap();
        let (key, cert) = (
            rep["privateKey"].as_str().map(str::to_owned),
            rep["certificate"].as_str().map(str::to_owned),
        );
        out.push(
            json!({ "stored": { "privateKey": key.is_some(), "certificate": cert.is_some() } }),
        );
        (key, cert)
    };
    // A JKS store of a key pair made here, uploaded.
    let key = keyclaw::crypto::RsaKey::generate(2048).unwrap();
    let cert = key.self_signed_v1("uploaded", 1_700_000_000_000);
    let pkcs8 = {
        use rsa::pkcs8::EncodePrivateKey;
        let der = keyclaw::crypto::b64_decode(&key.stored_private_key()).unwrap();
        let private =
            <rsa::PrivateKey as rsa::pkcs1::DecodeRsaPrivateKey>::from_pkcs1_der(&der).unwrap();
        private.to_pkcs8_der().unwrap().as_bytes().to_vec()
    };
    let jks = {
        let options = jks::KeyStoreOptions {
            min_password_len: 0,
            ..jks::KeyStoreOptions::default()
        };
        let mut store = jks::KeyStore::with_options(options);
        let entry = jks::PrivateKeyEntry {
            creation_time: std::time::SystemTime::now(),
            private_key: pkcs8.clone(),
            certificate_chain: vec![jks::Certificate {
                cert_type: "X.509".into(),
                content: cert.clone(),
            }],
        };
        store
            .set_private_key_entry("clientkey", entry, b"keypass")
            .unwrap();
        let mut bytes = Vec::new();
        store.store(&mut bytes, b"storepass").unwrap();
        bytes
    };
    let upload = |kind: &str, fields: &[(&str, &str)], file: &[u8]| -> (u16, Value) {
        let (content_type, body) = multipart(fields, file);
        let (status, answer) = http_bytes(
            port,
            "POST",
            &format!("{base}/{kind}"),
            &[bearer(), ("Content-Type", content_type)],
            &body,
        );
        (
            status,
            serde_json::from_slice(&answer).unwrap_or(Value::Null),
        )
    };
    let fields = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "keypass"),
        ("storePassword", "storepass"),
    ];
    let (status, rep) = upload("upload", &fields, &jks);
    let extracted = rep["privateKey"]
        .as_str()
        .and_then(keyclaw::crypto::b64_decode)
        .unwrap_or_default();
    out.push(json!({
        "upload JKS": status,
        "key extracted": rsa_key(&extracted).is_some() && rsa_key(&extracted) == rsa_key(&pkcs8),
        "key encoding": if rsa_key_pkcs1(&extracted) { "PKCS#1" } else { "other" },
        "certificate extracted": rep["certificate"].as_str() == Some(keyclaw::crypto::b64(&cert).as_str()),
    }));
    let wrong = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "keypass"),
        ("storePassword", "nope"),
    ];
    out.push(json!({ "wrong store password": upload("upload", &wrong, &jks) }));
    let other_alias = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "other"),
        ("keyPassword", "keypass"),
        ("storePassword", "storepass"),
    ];
    out.push(json!({ "unknown alias": upload("upload", &other_alias, &jks) }));
    let wrong_key = [
        ("keystoreFormat", "JKS"),
        ("keyAlias", "clientkey"),
        ("keyPassword", "nope"),
        ("storePassword", "storepass"),
    ];
    let (status, rep) = upload("upload", &wrong_key, &jks);
    out.push(json!({
        "wrong key password": status,
        "privateKey": rep["privateKey"].is_string(),
        "certificate extracted": rep["certificate"].as_str() == Some(keyclaw::crypto::b64(&cert).as_str()),
    }));
    let (_, _) = upload("upload", &fields, &jks);
    let (client_key, client_cert) = stored(&mut out);
    let download = |kind: &str, config: &str| -> (u16, Vec<u8>) {
        http_bytes(
            port,
            "POST",
            &format!("{base}/{kind}"),
            &[bearer(), json_type.clone()],
            config.as_bytes(),
        )
    };
    for format in ["JKS", "PKCS12", "BCFKS"] {
        for realm_certificate in ["", r#","realmCertificate":false"#] {
            let config = format!(
                r#"{{"format":"{format}","keyAlias":"Alias","keyPassword":"keyPass","storePassword":" storePass "{realm_certificate}}}"#
            );
            let (status, bytes) = download("download", &config);
            out.push(json!({
                "download": config,
                "status": status,
                "store": describe_keystore(format, &bytes, "storePass", "keyPass", client_key.as_deref(), client_cert.as_deref(), &realm_cert),
            }));
        }
    }
    // The certificate alone.
    let (status, _) = upload(
        "upload-certificate",
        &[("keystoreFormat", "Certificate PEM")],
        keyclaw::crypto::b64(&cert).as_bytes(),
    );
    out.push(json!({ "upload-certificate": status }));
    let (client_key, client_cert) = stored(&mut out);
    for format in ["JKS", "PKCS12", "BCFKS"] {
        let config =
            format!(r#"{{"format":"{format}","storePassword":"storePass","realmAlias":"Realm"}}"#);
        let (status, bytes) = download("download", &config);
        out.push(json!({
            "download": config,
            "status": status,
            "store": describe_keystore(format, &bytes, "storePass", "", client_key.as_deref(), client_cert.as_deref(), &realm_cert),
        }));
    }
    // A new key pair: only its certificate is kept.
    for format in ["JKS", "PKCS12", "BCFKS"] {
        let config = format!(
            r#"{{"format":"{format}","keyAlias":"gen","keyPassword":"k","storePassword":"s","keySize":1024,"validity":1}}"#
        );
        let (status, bytes) = download("generate-and-download", &config);
        let (stored_key, stored_cert) = stored(&mut out);
        let store = describe_keystore(
            format,
            &bytes,
            "s",
            "k",
            None,
            stored_cert.as_deref(),
            &realm_cert,
        );
        out.push(json!({ "generate-and-download": config, "status": status, "store": store, "key kept": stored_key.is_some() }));
    }
    // What uploads of other keys store, answered verbatim (the fixtures' keys and certificates are fixed). The PKCS12
    // store is BouncyCastle's: any key password opens a key protected with the store password, and a key protected with
    // another password (`pkcs12-sun-rsa-keypw.p12`, written by SUN with key password keypass) fails the load.
    let fixture = |name: &str| {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/crypto/keystore/testdata")
                .join(name),
        )
        .unwrap()
    };
    for (format, file, alias, key_password, store_password) in [
        (
            "JKS",
            "jks-ec.jks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-ec.p12",
            "keyalias",
            Some("password"),
            "password",
        ),
        // keytool's P-256 key: SUN's `privateKey` octets carry no `[0]`, BouncyCastle answers them with it.
        (
            "PKCS12",
            "pkcs12-sun-ec.p12",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-ec.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "JKS",
            "jks-ed25519.jks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-ed25519.p12",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-ed25519.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "keyalias",
            Some("keypassword"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "keyalias",
            Some("nope"),
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-rsa-keypw.p12",
            "KEYALIAS",
            None,
            "password",
        ),
        (
            "PKCS12",
            "pkcs12-sun-rsa-keypw.p12",
            "keyalias",
            Some("keypass"),
            "storepass",
        ),
        (
            "PKCS12",
            "pkcs12-sun-rsa-keypw.p12",
            "keyalias",
            Some("storepass"),
            "storepass",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            Some("keypassword"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            Some("password"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "keyalias",
            None,
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa-keypw.bcfks",
            "KEYALIAS",
            Some("keypassword"),
            "password",
        ),
        (
            "BCFKS",
            "bcfks-rsa.bcfks",
            "keyalias",
            Some("password"),
            "nope",
        ),
        ("JKS", "jks-ec.jks", "keyalias", None, "password"),
    ] {
        let mut fields = vec![
            ("keystoreFormat", format),
            ("keyAlias", alias),
            ("storePassword", store_password),
        ];
        if let Some(key_password) = key_password {
            fields.push(("keyPassword", key_password));
        }
        let (status, rep) = upload("upload", &fields, &fixture(file));
        let (_, stored) = call("GET", &base, None);
        out.push(json!({
            "upload": [format, file, alias, key_password, store_password],
            "status": status,
            "answer": rep,
            "stored": serde_json::from_str::<Value>(&stored).unwrap_or(Value::Null),
        }));
    }
    out
}

#[test]
fn swap_client_keystores_parse_equal_to_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let pg = Pg::start("swap-keystores");
    pg.create_database("rs");
    let mut oracle = None;
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle = Some(keystore_round_trips(port))
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let mut rs = None;
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| rs = Some(keystore_round_trips(port)));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle, rs) = (oracle.unwrap(), rs.unwrap());
    let differences: Vec<String> = oracle
        .iter()
        .zip(rs.iter())
        .filter(|(o, r)| o != r)
        .map(|(o, r)| format!("oracle:      {o}\nkeyclaw: {r}"))
        .collect();
    assert_eq!(oracle.len(), rs.len());
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Fine-grained admin permissions v2: `adminPermissionsEnabled` through `PUT /admin/realms/{realm}`
/// (enable, disable, enable again) and through the realm import, on and off (`AdminPermissionsSchema.init`: the
/// `admin-permissions` client, its resource server, scopes and resource types), and the removal of a realm that has
/// them.
const ADMIN_PERMISSIONS_LIFECYCLE: [(&str, &str, &str); 8] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgap",
        r#"{"adminPermissionsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-imp","enabled":true,"adminPermissionsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-off","enabled":true,"adminPermissionsEnabled":false}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgap-del","enabled":true,"adminPermissionsEnabled":true}"#,
    ),
    ("DELETE", "/admin/realms/fgap-del", ""),
];

#[test]
fn swap_admin_permissions_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-admin-permissions",
        &ADMIN_PERMISSIONS_LIFECYCLE,
        &client_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Fine-grained admin permissions v2 object removal (the writes of `admin_fgap_object_removal`): user,
/// group, role and client policies and `Users` / `Groups` / `Roles` / `Clients` permissions on `admin-permissions`,
/// resource permissions on an ordinary resource server's user-owned resource; then a user removed, a user owning that
/// resource removed, a group with a subgroup, a realm role, a service account switched off and two clients (one with a
/// client role and a service account) removed. Each removal touches its own objects, so the end rows show each one.
const FGAP_REMOVAL_LIFECYCLE: [(&str, &str, &str); 30] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fgr","enabled":true,"adminPermissionsEnabled":true,"users":[{"username":"alice","enabled":true},{"username":"bob","enabled":true},{"username":"carol","enabled":true}],"groups":[{"name":"g1","subGroups":[{"name":"g1sub"}]},{"name":"g2"}],"roles":{"realm":[{"name":"r1"},{"name":"r2"}],"client":{"c2":[{"name":"cr"}]}},"clients":[{"clientId":"c1"},{"clientId":"c2","secret":"s","serviceAccountsEnabled":true},{"clientId":"rs","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"resources":[{"name":"bob-res","owner":{"name":"bob"},"ownerManagedAccess":true},{"name":"shared-res"}],"policies":[{"name":"cp-c2","type":"client","config":{"clients":"[\"c2\"]"}},{"name":"cp-c1c2","type":"client","config":{"clients":"[\"c1\",\"c2\"]"}}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:rs}}/authz/resource-server/permission/resource",
        r#"{"name":"bob-perm","resources":["{{resource:fgr:bob-res}}"],"policies":["cp-c1c2"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:rs}}/authz/resource-server/permission/resource",
        r#"{"name":"both-perm","resources":["{{resource:fgr:bob-res}}","shared-res"],"policies":["cp-c2"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/user",
        r#"{"name":"pu","users":["{{user:fgr:alice}}","{{user:fgr:bob}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/user",
        r#"{"name":"pu-a","users":["{{user:fgr:alice}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/group",
        r#"{"name":"pg","groups":[{"id":"{{group:fgr:g1sub}}"},{"id":"{{group:fgr:g2}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/group",
        r#"{"name":"pg-sub","groups":[{"id":"{{group:fgr:g1sub}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/role",
        r#"{"name":"pr","roles":[{"id":"{{role:fgr:r1}}"},{"id":"{{client-role:fgr:c2:cr}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/role",
        r#"{"name":"pr-cr","roles":[{"id":"{{client-role:fgr:c2:cr}}"}]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/client",
        r#"{"name":"pc","clients":["{{client:fgr:c1}}","{{client:fgr:c2}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/policy/client",
        r#"{"name":"pc-2","clients":["{{client:fgr:c2}}"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-users","resourceType":"Users","resources":["alice","bob","carol"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-alice","resourceType":"Users","resources":["alice"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-ab","resourceType":"Users","resources":["alice","bob"],"scopes":["manage"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-sa","resourceType":"Users","resources":["service-account-c2"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-groups","resourceType":"Groups","resources":["{{group:fgr:g1}}","{{group:fgr:g1sub}}","{{group:fgr:g2}}"],"scopes":["view"],"policies":["pg"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-g1","resourceType":"Groups","resources":["{{group:fgr:g1}}","{{group:fgr:g1sub}}"],"scopes":["manage"],"policies":["pg"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-roles","resourceType":"Roles","resources":["{{role:fgr:r1}}","{{client-role:fgr:c2:cr}}","{{role:fgr:r2}}"],"scopes":["map-role"],"policies":["pr"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-cr","resourceType":"Roles","resources":["{{client-role:fgr:c2:cr}}"],"scopes":["map-role-composite"],"policies":["pr"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-clients","resourceType":"Clients","resources":["c1","c2"],"scopes":["view"],"policies":["pc"]}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-c2","resourceType":"Clients","resources":["c2"],"scopes":["manage"],"policies":["pc"]}"#,
    ),
    ("DELETE", "/admin/realms/fgr/users/{{user:fgr:alice}}", ""),
    ("DELETE", "/admin/realms/fgr/users/{{user:fgr:bob}}", ""),
    ("DELETE", "/admin/realms/fgr/groups/{{group:fgr:g1}}", ""),
    (
        "DELETE",
        "/admin/realms/fgr/roles-by-id/{{role:fgr:r1}}",
        "",
    ),
    (
        "POST",
        "/admin/realms/fgr/clients",
        r#"{"clientId":"c3","secret":"s","serviceAccountsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fgr/clients/{{client:fgr:admin-permissions}}/authz/resource-server/permission/scope",
        r#"{"name":"perm-sa3","resourceType":"Users","resources":["service-account-c3","carol"],"scopes":["view"],"policies":["pu"]}"#,
    ),
    (
        "PUT",
        "/admin/realms/fgr/clients/{{client:fgr:c3}}",
        r#"{"clientId":"c3","serviceAccountsEnabled":false}"#,
    ),
    ("DELETE", "/admin/realms/fgr/clients/{{client:fgr:c2}}", ""),
    ("DELETE", "/admin/realms/fgr/clients/{{client:fgr:c1}}", ""),
];

/// [`authz_volatile`], with ids inside a policy's JSON config that name no row left (objects removed in the flow, kept
/// in user, group and role policies' stored config) replaced by `<removed>` first.
fn fgap_removal_volatile(mut rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let ids: std::collections::BTreeSet<String> = rows
        .values()
        .flatten()
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect();
    let gone = |v: &Value| -> Value {
        match v {
            Value::String(s) if s.len() == 36 && !ids.contains(s) => json!("<removed>"),
            Value::Object(m) => {
                let mut m = m.clone();
                if let Some(Value::String(id)) = m.get("id")
                    && id.len() == 36
                    && !ids.contains(id)
                {
                    m.insert("id".into(), json!("<removed>"));
                }
                Value::Object(m)
            }
            other => other.clone(),
        }
    };
    for r in rows.get_mut("policy_config").into_iter().flatten() {
        if let Some(Value::Array(items)) = r["value"]
            .as_str()
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
        {
            let items: Vec<Value> = items.iter().map(gone).collect();
            r["value"] = json!(Value::Array(items).to_string());
        }
    }
    authz_volatile(rows)
}

#[test]
fn swap_fgap_object_removal_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-fgap-removal",
        &FGAP_REMOVAL_LIFECYCLE,
        &fgap_removal_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Authentication management: flows created (a given id, sub-flows), executions added by provider and by
/// representation, raised and updated, authenticator configs on an execution and standalone (created, updated,
/// removed), a flow with sub-flows and configs copied, a flow renamed and an execution deep-deleted, with their admin
/// events. Ids the steps address are given in the requests, so no lookup is needed.
const AUTHENTICATION_LIFECYCLE: [(&str, &str, &str); 15] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"authw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows",
        r#"{"id":"11111111-1111-4111-8111-111111111111","alias":"swap-flow","description":"d","providerId":"basic-flow","topLevel":true}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/executions/execution",
        r#"{"provider":"auth-cookie"}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/executions/flow",
        r#"{"alias":"swap-sub","type":"basic-flow","description":"sub"}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-sub/executions/execution",
        r#"{"provider":"conditional-user-configured","priority":7}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions",
        r#"{"id":"22222222-2222-4222-8222-222222222222","authenticator":"idp-create-user-if-unique","requirement":"ALTERNATIVE","parentFlow":"11111111-1111-4111-8111-111111111111","priority":40}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222/config",
        r#"{"id":"33333333-3333-4333-8333-333333333333","alias":"swap-cfg","config":{"require.password.update.after.registration":"true","blank":""}}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222/raise-priority",
        "",
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/flows/swap-flow/executions",
        r#"{"id":"22222222-2222-4222-8222-222222222222","requirement":"REQUIRED","priority":5}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/config",
        r#"{"id":"44444444-4444-4444-8444-444444444444","alias":"standalone","config":{"a":"1"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/config/44444444-4444-4444-8444-444444444444",
        r#"{"alias":"standalone2","config":{"b":"2"}}"#,
    ),
    (
        "POST",
        "/admin/realms/authw/authentication/flows/swap-flow/copy",
        r#"{"newName":"swap-copy"}"#,
    ),
    (
        "PUT",
        "/admin/realms/authw/authentication/flows/11111111-1111-4111-8111-111111111111",
        r#"{"alias":"swap-flow2","description":"renamed","providerId":"basic-flow","topLevel":true}"#,
    ),
    (
        "DELETE",
        "/admin/realms/authw/authentication/config/44444444-4444-4444-8444-444444444444",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/authw/authentication/executions/22222222-2222-4222-8222-222222222222",
        "",
    ),
];

#[test]
fn swap_authentication_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-authentication",
        &AUTHENTICATION_LIFECYCLE,
        &user_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Required actions under `/authentication`: updates (renamed, a partial PUT nulling the alias), configs
/// (set, a validation refusal, removed), raise / lower priority, removal and registration (the next priority).
const REQUIRED_ACTIONS_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"raw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_PROFILE",
        r#"{"alias":"UP2","name":"Upd","enabled":true,"priority":5,"defaultAction":true,"config":{"a":"b","c":""}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/TERMS_AND_CONDITIONS",
        r#"{"name":"T&C"}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_PASSWORD/config",
        r#"{"config":{"max_auth_age":"60","other":"x"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        r#"{"config":{"verifyEmail":"true","max_auth_age":"-1"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        r#"{"config":{"verifyEmail":"true","emailResendCooldownSeconds":"45"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/raw/authentication/required-actions/UPDATE_EMAIL/config",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/required-actions/update_user_locale/raise-priority",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/required-actions/CONFIGURE_TOTP/lower-priority",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/raw/authentication/required-actions/delete_account",
        "",
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/register-required-action",
        r#"{"providerId":"delete_account","name":"DA"}"#,
    ),
    (
        "POST",
        "/admin/realms/raw/authentication/register-required-action",
        r#"{"providerId":"TERMS_AND_CONDITIONS","name":"TC"}"#,
    ),
];

#[test]
fn swap_required_action_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-required-actions",
        &REQUIRED_ACTIONS_LIFECYCLE,
        &user_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

const USP: &str = "org.keycloak.storage.UserStorageProvider";
const LMT: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";

/// Built-in `ldap` user storage providers through the admin components endpoints: refused configurations
/// (custom filter, an unknown edit mode), creates of a writable, an Active Directory read-only and a Kerberos-enabled
/// provider (their default mappers, the vendor's `krbPrincipalAttribute`, the realm's `auth-spnego` executions switched
/// to ALTERNATIVE), updates (a refused filter, the username LDAP attribute propagated to the `username` mapper, a masked
/// bind credential kept, Kerberos switched off and on again: the rows show the last switch), and a delete taking the
/// mappers with it. Ids are given, since a new provider's short id is random.
fn ldap_lifecycle() -> Vec<(&'static str, &'static str, String)> {
    vec![
        (
            "POST",
            "/admin/realms",
            r#"{"realm":"ldw","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#.into(),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"name":"bad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"customUserSearchFilter":["dc=x"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"name":"bad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["writable"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-one","name":"one","providerId":"ldap","providerType":"{USP}","config":{{"priority":["2"],"editMode":["WRITABLE"],"bindDn":["cn=manager"],"bindCredential":["password"],"blank":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-ad","name":"ad","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["READ_ONLY"],"vendor":["ad"],"usernameLDAPAttribute":["sAMAccountName"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-krb","name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["true"],"syncRegistrations":["true"],"usePasswordModifyExtendedOp":["true"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-one",
            format!(r#"{{"name":"one","providerId":"ldap","providerType":"{USP}","config":{{"priority":["2"],"editMode":["WRITABLE"],"customUserSearchFilter":["(dc=x"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-one",
            format!(r#"{{"name":"one2","providerId":"ldap","providerType":"{USP}","config":{{"priority":["3"],"editMode":["WRITABLE"],"bindDn":["cn=updated"],"bindCredential":["**********"],"customUserSearchFilter":["(dc=x)"],"usernameLDAPAttribute":["cn"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-krb",
            format!(r#"{{"name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["false"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/ldapw-krb",
            format!(r#"{{"name":"krb","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["WRITABLE"],"allowKerberosAuthentication":["true"]}}}}"#),
        ),
        ("DELETE", "/admin/realms/ldw/components/ldapw-ad", String::new()),
        // item 058-c2: LDAP mappers created and updated directly (the group mapper's onCreate/onUpdate
        // under a provider that does not import), the `kerberos` user storage factory (trimmed configuration, the
        // auth-spnego switch on create, update and removal), the declarative user profile component.
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"ldapw-noimp","name":"noimp","providerId":"ldap","providerType":"{USP}","config":{{"editMode":["READ_ONLY"],"importEnabled":["false"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"m-group","name":"grp","parentId":"ldapw-noimp","providerId":"group-ldap-mapper","providerType":"{LMT}","config":{{"groups.dn":["ou=g,dc=x"],"mode":["IMPORT"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"m-role","name":"hr","parentId":"ldapw-one","providerId":"hardcoded-ldap-role-mapper","providerType":"{LMT}","config":{{"role":["offline_access"]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/m-group",
            format!(r#"{{"name":"grp","parentId":"ldapw-noimp","providerId":"group-ldap-mapper","providerType":"{LMT}","config":{{"groups.dn":["ou=g2,dc=x"],"mode":["IMPORT"],"groups.path":[""]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            format!(r#"{{"id":"krb-sp","name":"kerberos","providerId":"kerberos","providerType":"{USP}","config":{{"priority":["2"],"serverPrincipal":[" HTTP/h@R "],"kerberosRealm":["R "]}}}}"#),
        ),
        (
            "PUT",
            "/admin/realms/ldw/components/krb-sp",
            format!(r#"{{"name":"kerberos","providerId":"kerberos","providerType":"{USP}","config":{{"priority":["3"],"keyTab":[" /kt"]}}}}"#),
        ),
        (
            "POST",
            "/admin/realms/ldw/components",
            r#"{"id":"up-c","name":"up","providerId":"declarative-user-profile","providerType":"org.keycloak.userprofile.UserProfileProvider","config":{"kc.user.profile.config":["{\"attributes\":[{\"name\":\"username\"},{\"name\":\"email\"}]}"]}}"#.into(),
        ),
        ("DELETE", "/admin/realms/ldw/components/krb-sp", String::new()),
        ("DELETE", "/admin/realms/ldw/components/ldapw-noimp", String::new()),
    ]
}

#[test]
fn swap_ldap_provider_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let steps = ldap_lifecycle();
    let steps: Vec<(&str, &str, &str)> =
        steps.iter().map(|(m, p, b)| (*m, *p, b.as_str())).collect();
    let differences = swap_lifecycle("swap-ldap", &steps, &user_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Client authorization services: a realm import with resource servers (none, a service account, full
/// settings: scopes, resources with uris, attributes and an undeclared scope, a user-owned resource, role / user / client
/// / group / time / aggregate policies and resource and scope permissions), clients created, enabled, disabled, forced
/// off by `publicClient`, refused as public, and removed with their resource servers, and a realm removed with one;
/// clients created, updated and imported with `authorizationSettings` and no `authorizationServicesEnabled`.
const AUTHZ_LIFECYCLE: [(&str, &str, &str); 22] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"roles":{"realm":[{"name":"r1"}],"client":{"rs-settings":[{"name":"cr"}]}},"groups":[{"name":"g1"}],"users":[{"username":"alice","enabled":true}],"clients":[{"clientId":"rs-plain","secret":"s","directAccessGrantsEnabled":true,"authorizationServicesEnabled":true},{"clientId":"rs-sa","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true},{"clientId":"rs-settings","secret":"s","authorizationServicesEnabled":true,"authorizationSettings":{"allowRemoteResourceManagement":false,"policyEnforcementMode":"PERMISSIVE","decisionStrategy":"AFFIRMATIVE","scopes":[{"name":"read"},{"name":"write","displayName":"W","iconUri":"http://i"}],"resources":[{"name":"res1","type":"urn:t","displayName":"R1","uris":["/a","/b"],"ownerManagedAccess":true,"icon_uri":"http://r","scopes":[{"name":"read"},{"name":"delete"}],"attributes":{"k":["v1","v2"]}},{"name":"res2","owner":{"name":"alice"}}],"policies":[{"name":"rp","type":"role","logic":"POSITIVE","decisionStrategy":"UNANIMOUS","config":{"roles":"[{\"id\":\"r1\",\"required\":true},{\"id\":\"rs-settings/cr\"}]","fetchRoles":"true"}},{"name":"up","type":"user","config":{"users":"[\"alice\"]"}},{"name":"cp","type":"client","config":{"clients":"[\"rs-plain\"]"}},{"name":"gp","type":"group","config":{"groups":"[{\"path\":\"/g1\",\"extendChildren\":false}]","groupsClaim":""}},{"name":"tp","type":"time","logic":"NEGATIVE","config":{"nbf":"2020-01-01 00:00:00"}},{"name":"agg","type":"aggregate","decisionStrategy":"AFFIRMATIVE","config":{"applyPolicies":"[\"rp\",\"up\"]"}},{"name":"perm-res","type":"resource","config":{"resources":"[\"res1\"]","applyPolicies":"[\"agg\"]"}},{"name":"perm-scope","type":"scope","description":"d","config":{"resources":"[\"res1\"]","scopes":"[\"read\"]","applyPolicies":"[\"cp\"]"}}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-nousers","enabled":true,"clients":[{"clientId":"rs-plain","secret":"s","authorizationServicesEnabled":true},{"clientId":"rs-sa","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-new","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-set","secret":"s","serviceAccountsEnabled":true,"authorizationServicesEnabled":true,"authorizationSettings":{"policyEnforcementMode":"DISABLED","scopes":[{"name":"s1"}],"resources":[{"name":"x","uris":["/x"],"attributes":{"a":["1"]},"scopes":[{"name":"s1"}]}],"policies":[{"name":"up","type":"user","config":{"users":"[\"alice\"]"}},{"name":"perm","type":"scope","config":{"resources":"[\"x\"]","scopes":"[\"s1\"]","applyPolicies":"[\"up\"]"}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-plain","secret":"s"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","authorizationServicesEnabled":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new","authorizationServicesEnabled":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-plain}}",
        r#"{"clientId":"c-plain","publicClient":true,"frontchannelLogout":false,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-pub","publicClient":true,"serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-nosa","secret":"s","authorizationServicesEnabled":true}"#,
    ),
    // `authorizationSettings` alone enables authorization services (`getAuthorizationServicesEnabled()`).
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so","secret":"s","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so-nosa","secret":"s","authorizationSettings":{"scopes":[{"name":"read"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms/az/clients",
        r#"{"clientId":"c-so-plain","secret":"s"}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-so-plain}}",
        r#"{"clientId":"c-so-plain","authorizationSettings":{"scopes":[{"name":"w"}]}}"#,
    ),
    (
        "PUT",
        "/admin/realms/az/clients/{{client:az:c-new}}",
        r#"{"clientId":"c-new","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"w"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-so","enabled":true,"clients":[{"clientId":"so-sa","secret":"s","serviceAccountsEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}]}},{"clientId":"so-nosa","secret":"s","authorizationSettings":{"scopes":[{"name":"x"}]}}]}"#,
    ),
    ("DELETE", "/admin/realms/az/clients/{{client:az:c-set}}", ""),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"az-del","enabled":true,"users":[{"username":"bob","enabled":true}],"clients":[{"clientId":"rs","secret":"s","authorizationServicesEnabled":true,"authorizationSettings":{"scopes":[{"name":"read"}],"resources":[{"name":"res","uris":["/r"],"attributes":{"a":["1"]},"scopes":[{"name":"read"}]}],"policies":[{"name":"up","type":"user","config":{"users":"[\"bob\"]"}},{"name":"perm","type":"scope","config":{"resources":"[\"res\"]","scopes":"[\"read\"]","applyPolicies":"[\"up\"]"}}]}}]}"#,
    ),
    ("DELETE", "/admin/realms/az-del", ""),
];

/// [`client_volatile`], resource attribute row ids masked, and the ids a policy's configuration names inside its JSON
/// text (users, clients, groups, roles) replaced by those rows' names, its sets sorted (a `HashSet`'s order is not
/// contract).
fn authz_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for (table, column) in [
        ("user_entity", "username"),
        ("client", "client_id"),
        ("keycloak_group", "name"),
        ("keycloak_role", "name"),
    ] {
        for r in rows.get(table).into_iter().flatten() {
            if let (Some(id), Some(name)) = (r["id"].as_str(), r[column].as_str()) {
                names.insert(id.to_owned(), format!("<{table}:{name}>"));
            }
        }
    }
    let rename = |v: &Value| -> Value {
        match v {
            Value::String(s) => json!(names.get(s).cloned().unwrap_or_else(|| s.clone())),
            Value::Object(m) => {
                let mut m = m.clone();
                if let Some(Value::String(id)) = m.get("id")
                    && let Some(n) = names.get(id)
                {
                    m.insert("id".into(), json!(n));
                }
                Value::Object(m)
            }
            other => other.clone(),
        }
    };
    // A resource attribute row's own id is random and names nothing; the rows are sorted so that the resource they
    // name is labelled the same way on both sides.
    if let Some(attributes) = rows.get_mut("resource_attribute") {
        for r in attributes.iter_mut() {
            r["id"] = json!("<id>");
        }
        attributes.sort_by_key(|r| (r["name"].to_string(), r["value"].to_string()));
    }
    for r in rows.get_mut("policy_config").into_iter().flatten() {
        if let Some(Value::Array(items)) = r["value"]
            .as_str()
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
        {
            let mut items: Vec<String> = items.iter().map(|i| rename(i).to_string()).collect();
            items.sort();
            r["value"] = json!(format!("[{}]", items.join(",")));
        }
    }
    rows
}

#[test]
fn swap_client_authorization_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-authz", &AUTHZ_LIFECYCLE, &authz_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Realm imports of the settings a full `RealmRepresentation` carries (item 039-2): the default role, OTP and WebAuthn
/// policies, localization texts, flow bindings by alias, the organization and verifiable-credential switches, a
/// current `keycloakVersion`; then authenticator configs, flows and required actions, and a built-in client.
const IMPORTS_039_2: [(&str, &str, &str); 4] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings","enabled":true,"keycloakVersion":"26.5.3","defaultRole":{"id":"0e9f9d4e-2f7b-4d43-9d39-8e1f3c1a0b01","name":"default-roles-imp-settings","composite":true,"clientRole":false,"containerId":"x","attributes":{"a":["1"]}},"otpPolicyType":"hotp","otpPolicyAlgorithm":"HmacSHA256","otpPolicyDigits":8,"otpPolicyLookAheadWindow":2,"otpPolicyPeriod":45,"otpPolicyCodeReusable":true,"otpSupportedApplications":["FreeOTP"],"webAuthnPolicyRpEntityName":"rp","webAuthnPolicySignatureAlgorithms":["ES256"],"webAuthnPolicyAttestationConveyancePreference":"direct","webAuthnPolicyCreateTimeout":30,"webAuthnPolicyAvoidSameAuthenticatorRegister":true,"webAuthnPolicyAcceptableAaguids":["a1","a2"],"webAuthnPolicyExtraOrigins":[],"webAuthnPolicyPasswordlessRpId":"localhost","webAuthnPolicyPasswordlessPasskeysEnabled":true,"localizationTexts":{"en":{"a":"A","b":"B"},"de":{"a":"Ä"}},"browserFlow":"direct grant","registrationFlow":"registration","directGrantFlow":"browser","resetCredentialsFlow":"reset credentials","clientAuthenticationFlow":"clients","dockerAuthenticationFlow":"docker auth","firstBrokerLoginFlow":"browser","organizationsEnabled":true,"verifiableCredentialsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings-bad-flow","browserFlow":"nope"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-settings-otp-only","otpPolicyType":"totp"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // `AdminConsoleWhoAmILocaleTest`'s locale-on realm: the built-in `admin-cli` given by the representation.
        r#"{"realm":"imp-admin-cli","enabled":true,"internationalizationEnabled":true,"supportedLocales":["en","de"],"defaultLocale":"en","users":[{"username":"u","enabled":true,"email":"u@x.org","emailVerified":true,"firstName":"My","lastName":"Locale","attributes":{"locale":["de"]},"credentials":[{"type":"password","value":"password"}],"clientRoles":{"realm-management":["realm-admin"]}}],"clients":[{"clientId":"admin-cli","enabled":true,"name":"admin-cli","secret":"secret","attributes":{"security.admin.console":"true"},"directAccessGrantsEnabled":true},{"clientId":"admin-cli-not-allowed","enabled":true,"name":"admin-cli-not-allowed","secret":"secret","attributes":{"security.admin.console":null},"directAccessGrantsEnabled":true}]}"#,
    ),
];

/// The authentication part of upstream's full export `testrealm-user-null-attr.json` (`UserAttributesTest`): flows with
/// sub-flows and configs, authenticator configs, required actions and the flow bindings; the configs alone
/// (`RealmCreateTest`'s `testrealm-keycloak-6146.json`); one custom flow, so `migrateFlows` adds the defaults back;
/// required actions without `delete_account`, with a duplicate alias.
fn flow_imports() -> Vec<String> {
    let resources = manifest_dir()
        .join("upstream/keycloak/tests/base/src/test/resources/org/keycloak/tests/admin");
    let read = |p: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(resources.join(p)).unwrap()).unwrap()
    };
    let export = read("user/testrealm-user-null-attr.json");
    let mut flows = json!({"realm": "imp-flows", "enabled": true});
    for k in [
        "authenticationFlows",
        "authenticatorConfig",
        "requiredActions",
        "browserFlow",
        "registrationFlow",
        "directGrantFlow",
        "resetCredentialsFlow",
        "clientAuthenticationFlow",
        "dockerAuthenticationFlow",
    ] {
        flows[k] = export[k].clone();
    }
    let configs = json!({"realm": "imp-config-only", "authenticatorConfig": read("realm/testrealm-keycloak-6146.json")["authenticatorConfig"]});
    vec![
        flows.to_string(),
        configs.to_string(),
        json!({"realm": "imp-one-flow", "browserFlow": "mine", "authenticatorConfig": [{"alias": "c1", "config": {"k": "v", "e": ""}}],
               "authenticationFlows": [
                   {"alias": "mine", "providerId": "basic-flow", "topLevel": true, "builtIn": false, "authenticationExecutions": [
                       {"authenticator": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10, "authenticatorFlow": false},
                       {"requirement": "ALTERNATIVE", "priority": 20, "flowAlias": "mine forms", "authenticatorFlow": true},
                       {"authenticator": "identity-provider-redirector", "authenticatorConfig": "c1", "requirement": "DISABLED", "authenticatorFlow": false}]},
                   {"alias": "mine forms", "providerId": "basic-flow", "topLevel": false, "builtIn": false, "authenticationExecutions": [
                       {"authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10}]}],
               "requiredActions": [{"alias": "configure_totp", "name": "Configure Totp", "providerId": "configure_totp", "enabled": true, "priority": 5, "config": {"a": "1", "b": ""}},
                                   {"alias": "custom", "name": "Custom", "providerId": "custom", "defaultAction": true}]})
        .to_string(),
        json!({"realm": "imp-dup-action", "requiredActions": [{"alias": "x", "providerId": "x"}, {"alias": "x", "providerId": "x"}]}).to_string(),
        json!({"realm": "imp-bad-config-ref", "authenticationFlows": [{"alias": "f", "topLevel": true, "authenticationExecutions": [
            {"authenticator": "auth-cookie", "authenticatorConfig": "missing", "requirement": "REQUIRED"}]}]})
        .to_string(),
    ]
}

#[test]
fn swap_realm_import_settings_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let flows = flow_imports();
    let mut steps: Vec<(&str, &str, &str)> = IMPORTS_039_2.to_vec();
    steps.extend(flows.iter().map(|b| ("POST", "/admin/realms", b.as_str())));
    let differences = swap_lifecycle("swap-import-039-2", &steps, &import_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Identity providers beyond OIDC basics: the social providers with config classes of their own and the
/// SAML broker created (the SAML one from imported metadata configuration, legacy `hideOnLoginPage` included),
/// updated, refused by their validation, given a mapper, partially imported, and deleted (the SAML one kept, so its
/// rows are compared), with the admin events.
const IDP_TYPES_LIFECYCLE: [(&str, &str, &str); 10] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"idpt","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"google","providerId":"google","config":{"clientId":"c","clientSecret":"s","hostedDomain":"example.com","userIp":"true","offlineAccess":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"ms","providerId":"microsoft","displayName":"MS","enabled":false,"config":{"clientId":"c","tenantId":"t"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"so","providerId":"stackoverflow","config":{"clientId":"c","key":"k","authorizationUrl":"ftp://x"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances",
        r#"{"alias":"saml","providerId":"saml","config":{"validateSignature":"true","hideOnLoginPage":"true","signingCertificate":"MIIB","postBindingLogout":"true","singleLogoutServiceUrl":"http://localhost:8080/auth/realms/master/protocol/saml","postBindingResponse":"true","nameIDPolicyFormat":"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent","idpEntityId":"http://localhost:8080/auth/realms/master","loginHint":"false","enabledFromMetadata":"true","postBindingAuthnRequest":"true","singleSignOnServiceUrl":"http://localhost:8080/auth/realms/master/protocol/saml","wantAuthnRequestsSigned":"true","addExtensionsElementWithKeyInfo":"false","artifactBindingResponse":"false","emptyOne":""}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpt/identity-provider/instances/saml",
        r#"{"alias":"saml","providerId":"saml","displayName":"SAML","trustEmail":true,"config":{"singleSignOnServiceUrl":"https://idp.example/sso","principalType":"ATTRIBUTE","nameIDPolicyFormat":"urn:oasis:names:tc:SAML:2.0:nameid-format:transient","signSpMetadata":"true"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/idpt/identity-provider/instances/saml",
        r#"{"alias":"saml","providerId":"saml","config":{"useMetadataDescriptorUrl":"true"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/identity-provider/instances/saml/mappers",
        r#"{"id":"0e5b9a35-3c47-4c55-9a4b-6a4f1f6f1150","name":"att","identityProviderAlias":"saml","identityProviderMapper":"saml-user-attribute-idp-mapper","config":{"attribute.name":"mail","user.attribute":"email","syncMode":"INHERIT"}}"#,
    ),
    (
        "POST",
        "/admin/realms/idpt/partialImport",
        r#"{"ifResourceExists":"OVERWRITE","identityProviders":[{"alias":"google","providerId":"google","config":{"clientId":"g2"}},{"alias":"stackoverflow","providerId":"stackoverflow","config":{"key":"k2"}},{"alias":"paypal","providerId":"paypal","config":{"sandbox":"true"}},{"alias":"os","providerId":"openshift-v4","config":{"baseUrl":"https://api.example"}}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/idpt/identity-provider/instances/ms",
        "",
    ),
];

#[test]
fn swap_identity_provider_types_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle("swap-idp-types", &IDP_TYPES_LIFECYCLE, &user_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Realm imports of client scopes, components, built-in clients and the deprecated collections (item 039-3): client
/// scopes with mappers, attributes and the realm's default lists; the built-in `offline_access` and
/// `uma_authorization` given by representation; key providers and client registration policies; built-in clients that
/// replace the ones `RealmManager` would set up; `applications`, `oauthClients` and `applicationScopeMappings`.
const IMPORTS_039_3: [(&str, &str, &str); 11] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-scopes","clientScopes":[{"name":"s1","description":"d","protocol":"openid-connect","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"false","empty":"","nul":null},"protocolMappers":[{"name":"m1","protocol":"openid-connect","protocolMapper":"oidc-hardcoded-claim-mapper","config":{"claim.name":"x","claim.value":"y","id.token.claim":"true","e":""}}]},{"id":"3f1e2a6c-5b7d-4c8e-9f01-23456789abcd","name":"s2","protocol":"saml"},{"name":"s3"}],"defaultDefaultClientScopes":["s1","missing","s3"],"defaultOptionalClientScopes":["s2"],"clients":[{"clientId":"c1","publicClient":true},{"clientId":"c2","publicClient":true,"defaultClientScopes":["s3"],"optionalClientScopes":["s1"]}],"roles":{"realm":[{"name":"r"}]},"scopeMappings":[{"clientScope":"s1","roles":["r"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-scopes-empty","clientScopes":[]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-both","clientScopes":[{"id":"9a0b1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d","name":"offline_access","protocol":"openid-connect","attributes":{"display.on.consent.screen":"true"}}],"roles":{"realm":[{"id":"0b1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d3e","name":"offline_access","description":"mine"},{"name":"uma_authorization","description":"uma"}]},"scopeMappings":[{"clientScope":"offline_access","roles":["offline_access"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-role","roles":{"realm":[{"id":"1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f","name":"offline_access","description":"mine"}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-offline-scope","clientScopes":[{"name":"offline_access","protocol":"openid-connect"},{"name":"other"}],"defaultOptionalClientScopes":["offline_access"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-keys","components":{"org.keycloak.keys.KeyProvider":[{"id":"2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a","name":"hmac","providerId":"hmac-generated","subComponents":{},"config":{"priority":["50"],"algorithm":["HS256"]}},{"name":"aes","providerId":"aes-generated","config":{"priority":["10"]}}],"org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy":[{"name":"Max Clients Limit","providerId":"max-clients","subType":"anonymous","subComponents":{},"config":{"max-clients":["20"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-bad-component","components":{"org.keycloak.keys.KeyProvider":[{"name":"x","providerId":"nope","config":{}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        // `realm-management` without `admin-cli` (its setup postponed) and with only some admin roles.
        r#"{"realm":"imp-rm","clients":[{"clientId":"realm-management","bearerOnly":true,"name":"RM"}],"roles":{"client":{"realm-management":[{"name":"realm-admin","composite":true,"composites":{"client":{"realm-management":["view-users"]}}},{"name":"view-users"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-console","clients":[{"clientId":"security-admin-console","publicClient":true,"redirectUris":["/admin/imp-console/console/*"]},{"clientId":"broker","bearerOnly":true}],"roles":{"client":{"broker":[{"name":"read-token","description":"rt"}]}}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-account","clients":[{"clientId":"account","publicClient":true},{"clientId":"account-console","publicClient":true}],"roles":{"client":{"account":[{"name":"manage-account"},{"name":"view-profile"}]}},"defaultRoles":["x"]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"imp-deprecated","applications":[{"name":"app","secret":"s","redirectUris":["http://localhost/*"]}],"oauthClients":[{"name":"oc","secret":"s"}],"roles":{"realm":[{"name":"u","composite":true,"composites":{"application":{"app":["ar"]}}}],"application":{"app":[{"name":"ar"}]}},"applicationScopeMappings":{"app":[{"client":"oc","roles":["ar"]}]},"clientTemplates":[{"name":"tpl","protocol":"openid-connect"}],"users":[{"username":"du","applicationRoles":{"app":["ar"]}}]}"#,
    ),
];

/// Upstream's full exports: `UserAttributesTest`'s `testrealm-user-null-attr.json` (built-in clients, client scopes,
/// components, flows) and `RealmCreateTest`'s `testrealm.json` (deprecated `applications`, `oauthClients`,
/// `applicationScopeMappings`).
fn upstream_exports() -> Vec<String> {
    let resources = manifest_dir()
        .join("upstream/keycloak/tests/base/src/test/resources/org/keycloak/tests/admin");
    ["user/testrealm-user-null-attr.json", "realm/testrealm.json"]
        .iter()
        .map(|p| std::fs::read_to_string(resources.join(p)).unwrap())
        .collect()
}

/// [`import_volatile`], with user attributes in name order: the order a user's attributes are written in is not
/// contract, and the structural id labels follow the rows' order.
fn import_039_3_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    if let Some(attributes) = rows.get_mut("user_attribute") {
        attributes.sort_by_key(|r| (r["name"].to_string(), r["value"].to_string()));
    }
    rows
}

#[test]
fn swap_realm_import_scopes_components_and_built_in_clients_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let exports = upstream_exports();
    let mut steps: Vec<(&str, &str, &str)> = IMPORTS_039_3.to_vec();
    steps.extend(
        exports
            .iter()
            .map(|b| ("POST", "/admin/realms", b.as_str())),
    );
    let differences = swap_lifecycle("swap-import-039-3", &steps, &import_039_3_volatile, &[]);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Realm imports of item 039-4: what `RepresentationToModel.createClient` applies beyond the client's columns (flow
/// binding overrides, registered nodes, the deprecated `clientTemplate`, SAML clients), users' `clientConsents`, an
/// `OPTIONAL` execution (`MigrateTo8_0_0`), the failures of `admin_realm_import_extras`, two consents to one client,
/// the realm-level `privateKey` (`DefaultKeyProviders.createProviders(realm, privateKey, certificate)`) and
/// organizations (`importOrganizations`, the failures of `admin_realm_import_organizations`, a disabled organization
/// with an identity provider and a MANAGED member).
const IMPORTS_039_4: [(&str, &str, &str); 26] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ix","enabled":true,"authenticationFlows":[{"id":"0f1e2d3c-0000-4000-8000-000000000001","alias":"my-browser","description":"mine","providerId":"basic-flow","topLevel":true,"builtIn":false,"authenticationExecutions":[{"authenticator":"auth-cookie","requirement":"ALTERNATIVE","priority":10,"authenticatorFlow":false},{"authenticator":"auth-otp-form","requirement":"OPTIONAL","priority":20,"authenticatorFlow":false}]}],"clients":[{"clientId":"c1","secret":"s1","authenticationFlowBindingOverrides":{"browser":"0f1e2d3c-0000-4000-8000-000000000001","direct_grant":""},"registeredNodes":{"node-a":1700000000},"clientTemplate":"service_account"},{"clientId":"urn:sp","protocol":"saml","redirectUris":["https://sp.example/*"],"attributes":{"saml.signature.algorithm":"RSA_SHA256"}},{"clientId":"urn:sp2","protocol":"saml","attributes":{"saml.artifact.binding.identifier":"given"}},{"clientId":"c4","secret":"s4","clientTemplate":"service_account","defaultClientScopes":["email"]},{"clientId":"c5","secret":"s5","clientTemplate":"phone"}],"users":[{"username":"alice","enabled":true,"clientConsents":[{"clientId":"c1","grantedClientScopes":["email"],"createdDate":1,"lastUpdatedDate":2},{"clientId":"c5","grantedClientScopes":["profile","profile"]}]},{"username":"bob","clientConsents":[{"clientId":"c1","grantedRealmRoles":["offline_access","x"]}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf1","clients":[{"clientId":"c","authenticationFlowBindingOverrides":{"browser":"no-such-flow"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf2","users":[{"username":"u","clientConsents":[{"clientId":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf3","clients":[{"clientId":"c"}],"users":[{"username":"u","clientConsents":[{"clientId":"c","grantedClientScopes":["nope"]}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf4","clients":[{"clientId":"c","registeredNodes":{"n":null}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf6","clients":[{"clientId":"c","publicClient":true,"consentRequired":true}],"users":[{"username":"u","clientConsents":[{"clientId":"c","grantedRealmRoles":["offline_access"]}]}],"clientScopes":[{"name":"only","protocol":"openid-connect"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ixf5","clients":[{"clientId":"c"}],"users":[{"username":"u","clientConsents":[{"clientId":"c"},{"clientId":"c"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk","enabled":true,"privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","certificate":"MIIC/zCCAeegAwIBAgIUdIPUwN1UgBuiqRZHCZqNQE5a5wQwDQYJKoZIhvcNAQELBQAwDjEMMAoGA1UEAwwDaXBrMCAXDTI2MTAxMDAwMTA0NloYDzIxMjYwOTE2MDAxMDQ2WjAOMQwwCgYDVQQDDANpcGswggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC3GPyTi6QCe5IPi0uky1WdRL9FBJfn0U3mA4UGh/iDC/qlCinRrMrhHM2SP923vuU1C43240jRAk2R0XB6I05r6Wga9Db2QVeBsUBx+52Nst5pTw50srGfu+ao57nVeBu04IQ0gKlkgk26AYrgFMjick1Qin4+NxzNDNKltwLTPzSvHHWU5acHTlV9W+eAhqOaBQ2JSWtIvfASThTUw8wUM/lC2xchDj/8UCtCeFN9TiQyadjsSlLuPlcYdvpsC2vI+wsFh1AmjLnZZxrXP85z8+/tAZFE9mWV7y1cA/dstknmbQX6JzRpGgzFb7fMCh+UlXdmxZ+s+291ZdIiDtKjAgMBAAGjUzBRMB0GA1UdDgQWBBQ9FtIzK44y1rcjJ1SrvgNpPZhHxjAfBgNVHSMEGDAWgBQ9FtIzK44y1rcjJ1SrvgNpPZhHxjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBqq/mlrQcICrWAPmwrU59X7LRdNzP61sI2vmGjaIJjUwbW+LPxB+L+yNYocZXzRNQgY28zt1TLCT+D+r6y0QpmZ4q4gu05rFGaW8ZDUuS5IjuQgN5Kxk7VpGUbZGU2KKxIQ3OdCAYkR1U5MP5eE5aaXV5W5MJo75VY/UBZgAmzMesrrdO0KDLyt78+PNUUdG7lJ8r8/hWo80I0/b/u2mAP9f3hTvELDVuEjGDINiv8/JjmStCDt8YO/XGYDJA7ATGWBkjssbZ9ca4ETue2chYanpKergvB2nCjC7ouMEGWo8P89q9kv/v8haQIa2fzV7thok2FeV6Pj0oZDVOWWvEm","publicKey":"ignored"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk2","privateKey":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==\n-----END RSA PRIVATE KEY-----"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk3","privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","components":{"org.keycloak.keys.KeyProvider":[{"name":"h","providerId":"hmac-generated","config":{"priority":["5"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk4","privateKey":"nonsense"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"ipk5","privateKey":"MIIEpAIBAAKCAQEAtxj8k4ukAnuSD4tLpMtVnUS/RQSX59FN5gOFBof4gwv6pQop0azK4RzNkj/dt77lNQuN9uNI0QJNkdFweiNOa+loGvQ29kFXgbFAcfudjbLeaU8OdLKxn7vmqOe51XgbtOCENICpZIJNugGK4BTI4nJNUIp+PjcczQzSpbcC0z80rxx1lOWnB05VfVvngIajmgUNiUlrSL3wEk4U1MPMFDP5QtsXIQ4//FArQnhTfU4kMmnY7EpS7j5XGHb6bAtryPsLBYdQJoy52Wca1z/Oc/Pv7QGRRPZlle8tXAP3bLZJ5m0F+ic0aRoMxW+3zAoflJV3ZsWfrPtvdWXSIg7SowIDAQABAoIBABJeLNRmYU0odVYe3LdK+Ks+vstfMxf73Msy1jD6CfmnhXzyAJD6ux2LJKpDwuvQeDDymErIsUDacMqsjpKKIS9dKmbt0eexVWR60iK9IaiZ5Yr99c7KMFx8Xp7aJD/gfTMPhOO5doTRN5ft2K8zFpX07oGiaxi1sat2WllqexuS4zkyoHVuYHyZsMjbCt4xEjfViT8OiJkK1et45tAEJyrWtoM8czPWMef/ivhg1anS6vpca7TStdfMp/kkW0FIGRjlg92MopqrUtXr16/d1aEAYrUyOGX2KccRrbeIOkNdaMhGqlNAMPQHfP1j0Arw74qwJL8YMfaCEtLc2f6cnfUCgYEA+6q3rX65h1ywL/4fhlkh+NFLR74m4i3qURYmCNnYdJOJ6t4zszfEdmUV8ffr31j6uL5HAQaExIpTL5M7AqlFtHiS1v00vtSAiPWPP0lAXdZA0isGG0iyVkjTH+48yxLWK/2SHes8Q98NJn3+TBQoaii0Gcr4cUmYpqEI3qyTG98CgYEAukAIlsnXFenOyPBWxV87sCRMeDmImzpFnUx0RuWkDt0M1D2jnZtRd+P/DujwGGCoWhiEp17zdUFXZG2HBoNY9083DYoam3i3WBxf7GMqMcGonT0WrNKtZekUKAP3HUJFqYkCrZOAiF7juLTeD7J4V506Obe4+FB/1sqaKuiUob0CgYEA9Y+nd79eMmlLdRjGE+Ym0s0NYmx1Ll7U8tfktuAxZ9aKTUURNz8kEM4jsp1RZvZAdkEbsTF2HPxHnPVRMBCQ9j5sMSCR9d4NqRXJ91t3Vdh4GVpns/mkIbMfZlmkshWoKvZaO51LiYI8J6HqnrtQj/01drFo58mDDJu2tue3BwsCgYBNf7OTOu16us1Go2sXuabWhmQjap1DKh4pc9S2Y3u+i5B5CCT6wdRGdOJ+y8KMAjxLMQSRuFrJoaTBrymONj1gut+HjL3Bj5uK2FO5wxGdnp2QwAidZRSt4Sx38h5zWE4wW0h3/XZwSDutceUs1vBoVI4T0jTvbl+jeq5nyFuAaQKBgQDiUi4urs7DqYlKkhxSapJ3zaWGER6uPZ3bC8dVpYgQcTtu4GGZ4KF3Y3sX4pB3tjdP/4I973OSyzSNMCwHc6vWCd53p2PIbMNLCA2zws5BDtqpV0XWzY5tbhzvlSTwl9UBJLP4izV2LP9py+g/9kU3CCp4izxGj6lnBMi6+BOx6A==","certificate":"nonsense"}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"io","enabled":true,"organizationsEnabled":true,"identityProviders":[{"alias":"idp1","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example/auth","tokenUrl":"https://idp.example/token","kc.org.domain":"a.example"}},{"alias":"idp2","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"https://idp.example/auth","tokenUrl":"https://idp.example/token","kc.org.domain":"a.example"}}],"users":[{"username":"alice","enabled":true},{"username":"bob","enabled":true}],"organizations":[{"name":"Org A","alias":"orga","description":"d","redirectUrl":"https://a.example/x","attributes":{"k":["v1","v2"],"e":[]},"domains":[{"name":"a.example","verified":true},null,{"name":" "},{"name":"a.example"}],"identityProviders":[{"alias":"idp1"}],"members":[{"username":"alice","membershipType":"MANAGED"},{"username":"Bob"}]},{"name":"orgb","redirectUrl":"","enabled":false,"domains":[{"name":"B.example"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof1","organizationsEnabled":true,"organizations":[{"name":" "}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof2","organizationsEnabled":true,"organizations":[{"name":"x"},{"name":"y","alias":"x"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof3","organizationsEnabled":true,"organizations":[{"name":"x"},{"name":"x","alias":"z"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof4","organizationsEnabled":true,"organizations":[{"name":"x","redirectUrl":"ftp://nope"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof5","organizationsEnabled":true,"organizations":[{"name":"x","identityProviders":[{"alias":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof6","organizationsEnabled":true,"organizations":[{"name":"x","members":[{"username":"nobody"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof7","organizationsEnabled":true,"users":[{"username":"u"}],"organizations":[{"name":"x","members":[{"username":"u"},{"username":"u"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof8","organizationsEnabled":true,"identityProviders":[{"alias":"i","providerId":"oidc","config":{"clientId":"x"}}],"organizations":[{"name":"x","identityProviders":[{"alias":"i"}]},{"name":"y","identityProviders":[{"alias":"i"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof9","organizationsEnabled":true,"organizations":[{"name":"x","domains":[{"name":"not a domain"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof10","organizationsEnabled":true,"organizations":[{"name":"x","domains":[{"name":"d.example"}]},{"name":"y","domains":[{"name":"d.example"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof11","organizationsEnabled":true,"organizations":[{"name":"with space"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"iof12","organizationsEnabled":false,"organizations":[{"name":"x"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"io-off","organizationsEnabled":true,"identityProviders":[{"alias":"i","providerId":"oidc","enabled":true,"config":{"clientId":"x"}}],"users":[{"username":"m"}],"organizations":[{"name":"off","enabled":false,"identityProviders":[{"alias":"i"}],"members":[{"username":"m","membershipType":"MANAGED"}]}]}"#,
    ),
];

/// [`import_volatile`], with generated SAML client secrets and the consents' dates masked.
fn import_039_4_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if r["protocol"] == "saml" => r["secret"] = json!("<generated>"),
                "user_consent" => {
                    r["created_date"] = json!("<time>");
                    r["last_updated_date"] = json!("<time>");
                }
                _ => {}
            }
        }
    }
    rows
}

#[test]
fn swap_realm_import_client_extras_consents_and_private_key_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-import-039-4",
        &IMPORTS_039_4,
        &import_039_4_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// `RealmLocalizationResource` writes on a realm imported with texts: a text put into an existing and a
/// new locale (empty: the harness sends a body-less `PUT` without a media type, which the `text/plain` method takes),
/// JSON maps merged into a new and an existing locale (numbers and booleans as strings, a null value removing its
/// key), a `null` map for a new locale (stored as `null`), a text and a locale deleted, an unknown locale's delete
/// refused; then `text/plain` texts put into an existing and a new locale, a JSON file uploaded as
/// `multipart/form-data` into a new and an existing locale, and an upload without a `file` part refused. No admin
/// events, although the realm records them.
const LOCALIZATION_LIFECYCLE: [(&str, &str, &str); 14] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"swl","enabled":true,"defaultLocale":"en","adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"localizationTexts":{"en":{"a":"A","b":"B"},"de":{"a":"A-de"}}}"#,
    ),
    ("PUT", "/admin/realms/swl/localization/en/c", ""),
    ("PUT", "/admin/realms/swl/localization/fr/x", ""),
    (
        "POST",
        "/admin/realms/swl/localization/es",
        r#"{"a":"1","n":1,"t":true,"z":null}"#,
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        r#"{"b":"B2","a":null,"d":"D"}"#,
    ),
    ("POST", "/admin/realms/swl/localization/nl", "null"),
    ("DELETE", "/admin/realms/swl/localization/de/a", ""),
    ("DELETE", "/admin/realms/swl/localization/fr", ""),
    ("DELETE", "/admin/realms/swl/localization/zz", ""),
    (
        "PUT",
        "/admin/realms/swl/localization/en/t",
        "CT:text/plain\nText en",
    ),
    (
        "PUT",
        "/admin/realms/swl/localization/pt/t",
        "CT:text/plain; charset=UTF-8\nTexto pt ã",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/it",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"file\"; filename=\"it.json\"\r\nContent-Type: application/json\r\n\r\n{\"a\":\"A-it\",\"b\":\"B-it\"}\r\n--kcrsLoc131--\r\n",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"file\"; filename=\"en.json\"\r\nContent-Type: application/octet-stream\r\n\r\n{\"b\":\"B3\",\"f\":\"F\"}\r\n--kcrsLoc131--\r\n",
    ),
    (
        "POST",
        "/admin/realms/swl/localization/en",
        "CT:multipart/form-data; boundary=kcrsLoc131\n--kcrsLoc131\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\n{\"g\":\"G\"}\r\n--kcrsLoc131--\r\n",
    ),
];

#[test]
fn swap_realm_localization_rows_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-localization",
        &LOCALIZATION_LIFECYCLE,
        &user_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Client `authenticationFlowBindingOverrides` set, cleared and mis-set through the admin API, and a flow bound under
/// a name `isFlowUsed` ignores deleted.
const FLOW_OVERRIDES_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fob","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/authentication/flows",
        r#"{"id":"flow-one","alias":"one","providerId":"basic-flow","topLevel":true,"builtIn":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/authentication/flows",
        r#"{"id":"flow-two","alias":"two","providerId":"basic-flow","topLevel":true,"builtIn":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-a","clientId":"a","authenticationFlowBindingOverrides":{"browser":"flow-one","direct_grant":"","x":null}}"#,
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-b","clientId":"b","authenticationFlowBindingOverrides":{"browser":"nope"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"direct_grant":"flow-two","other":"flow-one"}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"browser":"","other":null,"nothere":" "}}"#,
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"name":"renamed","authenticationFlowBindingOverrides":{"browser":"nope"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fob/authentication/flows/flow-two",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fob/clients/client-a",
        r#"{"frontchannelLogout":false,"authenticationFlowBindingOverrides":{"direct_grant":"flow-one","other":"flow-two"}}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fob/authentication/flows/flow-two",
        "",
    ),
    (
        "POST",
        "/admin/realms/fob/clients",
        r#"{"id":"client-c","clientId":"c","authenticationFlowBindingOverrides":{"browser":"flow-one"}}"#,
    ),
];

#[test]
fn swap_client_flow_binding_override_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-flow-overrides",
        &FLOW_OVERRIDES_LIFECYCLE,
        &client_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// `frontchannelLogout` of admin client updates that leave it out, and of the registration access token's answer, which
/// the ACTION event records: no field masked.
const FRONTCHANNEL_LIFECYCLE: [(&str, &str, &str); 12] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fcl","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients",
        r#"{"id":"client-p","clientId":"p","publicClient":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-p",
        r#"{"clientId":"p","publicClient":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/client-p/registration-access-token",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-p",
        r#"{"frontchannelLogout":false}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/client-p/registration-access-token",
        "",
    ),
    (
        "POST",
        "/admin/realms/fcl/clients",
        r#"{"id":"client-c","clientId":"c","protocol":"openid-connect","publicClient":false}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-c",
        r#"{"frontchannelLogout":true}"#,
    ),
    (
        "POST",
        "/admin/realms/fcl/clients/client-c/registration-access-token",
        "",
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-c",
        r#"{"bearerOnly":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-c",
        r#"{"publicClient":true}"#,
    ),
    (
        "PUT",
        "/admin/realms/fcl/clients/client-c",
        r#"{"publicClient":false,"bearerOnly":false}"#,
    ),
];

/// [`client_volatile`] plus the registration token id on the client, and the token and the secret's creation time in the
/// ACTION events.
fn frontchannel_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = client_volatile(rows);
    let token = regex::Regex::new(
        r#"("(registrationAccessToken|client\.secret\.creation\.time)":)"[^"]*""#,
    )
    .unwrap();
    for (table, rows) in rows.iter_mut() {
        for r in rows.iter_mut() {
            match table.as_str() {
                "client" if !r["registration_token"].is_null() => {
                    r["registration_token"] = json!("<generated>")
                }
                "admin_event_entity" => {
                    if let Some(rep) = r["representation"].as_str() {
                        r["representation"] =
                            json!(token.replace_all(rep, "$1\"<generated>\"").into_owned());
                    }
                }
                _ => {}
            }
        }
    }
    rows
}

#[test]
fn swap_client_frontchannel_logout_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-frontchannel",
        &FRONTCHANNEL_LIFECYCLE,
        &frontchannel_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Removing a user storage provider that has imported users: `UserStorageManager.preRemove` deletes the
/// provider's imported users with their role mappings, group memberships, credentials, attributes, required actions
/// and identity provider links; another provider's users and local users stay.
const USER_STORAGE_REMOVAL: [(&str, &str, &str); 3] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fedr","enabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true,"roles":{"realm":[{"name":"r1"}],"client":{"app":[{"name":"c1"}]}},"groups":[{"name":"g1"}],"clients":[{"clientId":"app","publicClient":true,"redirectUris":["http://localhost/*"]}],"identityProviders":[{"alias":"idp","providerId":"oidc","enabled":true,"config":{"clientId":"x","clientSecret":"y","authorizationUrl":"http://localhost/auth","tokenUrl":"http://localhost/token"}}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"aaaaaaaa-0000-0000-0000-000000000001","name":"krb1","providerId":"kerberos","config":{"kerberosRealm":["EX.COM"],"serverPrincipal":["HTTP/h@EX.COM"],"keyTab":["/tmp/k"],"editMode":["UNSYNCED"]}},{"id":"aaaaaaaa-0000-0000-0000-000000000002","name":"krb2","providerId":"kerberos","config":{"kerberosRealm":["EX.COM"],"serverPrincipal":["HTTP/h@EX.COM"],"keyTab":["/tmp/k"],"editMode":["UNSYNCED"]}}]},"users":[{"id":"bbbbbbbb-0000-0000-0000-000000000001","username":"fed1","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000001","email":"fed1@ex.com","attributes":{"a":["1","2"]},"realmRoles":["r1"],"clientRoles":{"app":["c1"]},"groups":["/g1"],"requiredActions":["UPDATE_PASSWORD"],"credentials":[{"type":"password","value":"pw"}],"federatedIdentities":[{"identityProvider":"idp","userId":"u1","userName":"u1"}]},{"id":"bbbbbbbb-0000-0000-0000-000000000002","username":"fed2","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000001"},{"id":"bbbbbbbb-0000-0000-0000-000000000003","username":"fed3","enabled":true,"federationLink":"aaaaaaaa-0000-0000-0000-000000000002","realmRoles":["r1"],"attributes":{"b":["3"]}},{"id":"bbbbbbbb-0000-0000-0000-000000000004","username":"local1","enabled":true,"realmRoles":["r1"],"groups":["/g1"]}]}"#,
    ),
    (
        "DELETE",
        "/admin/realms/fedr/components/aaaaaaaa-0000-0000-0000-000000000001",
        "",
    ),
    (
        "DELETE",
        "/admin/realms/fedr/components/aaaaaaaa-0000-0000-0000-000000000001",
        "",
    ),
];

#[test]
fn swap_user_storage_removal_rows_and_admin_events_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-user-storage-removal",
        &USER_STORAGE_REMOVAL,
        &component_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// Usernames (Keycloak lowercases them) and organization names whose Java string order and `en_US.utf8` order
/// differ: punctuation, case and a non-ASCII letter.
const COLLATION_USERS: [&str; 10] = [
    "beta", "Alpha", "alpha2", "_under", "zeta", "zed", "a-c", "abc", "émile", "eve",
];
const COLLATION_ORGS: [&str; 7] = ["beta", "Alpha", "alpha2", "_under", "Zeta", "zed", "émile"];

/// The lists the oracle orders in SQL (`ORDER BY username`, `ORDER BY name`): `GET users` in each search branch
/// (`search`, `username`, `email`, `q`), paged or not, `GET organizations`, an organization's members, a group's
/// members and a realm or client role's users.
fn collation_lifecycle() -> Vec<(&'static str, String, String)> {
    let mut steps = vec![
        (
            "POST",
            "/admin/realms".to_owned(),
            r#"{"realm":"ord","enabled":true,"organizationsEnabled":true}"#.to_owned(),
        ),
        (
            "PUT",
            "/admin/realms/ord/users/profile".to_owned(),
            r#"{"attributes":[{"name":"username"},{"name":"email"},{"name":"firstName","permissions":{"edit":["admin"]}},{"name":"lastName","permissions":{"edit":["admin"]}}],"unmanagedAttributePolicy":"ENABLED"}"#.to_owned(),
        ),
    ];
    for (i, u) in COLLATION_USERS.iter().enumerate() {
        steps.push((
            "POST",
            "/admin/realms/ord/users".to_owned(),
            format!(r#"{{"username":"{u}","email":"u{i}@x.org","enabled":true,"attributes":{{"k":["v"]}}}}"#),
        ));
    }
    for o in COLLATION_ORGS {
        steps.push((
            "POST",
            "/admin/realms/ord/organizations".to_owned(),
            format!(r#"{{"name":"{o}"}}"#),
        ));
    }
    for u in COLLATION_USERS {
        steps.push((
            "POST",
            "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members".to_owned(),
            format!("{{{{user:ord:{}}}}}", u.to_lowercase()),
        ));
    }
    // A group, a realm role and a client role holding every user (`getGroupMembersStream`, `getRoleMembersStream`).
    steps.push((
        "POST",
        "/admin/realms/ord/groups".to_owned(),
        r#"{"name":"holders"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/roles".to_owned(),
        r#"{"name":"holder"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/clients".to_owned(),
        r#"{"clientId":"capp"}"#.to_owned(),
    ));
    steps.push((
        "POST",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles".to_owned(),
        r#"{"name":"cholder"}"#.to_owned(),
    ));
    for u in COLLATION_USERS {
        let user = format!("{{{{user:ord:{}}}}}", u.to_lowercase());
        steps.push((
            "PUT",
            format!("/admin/realms/ord/users/{user}/groups/{{{{group:ord:holders}}}}"),
            String::new(),
        ));
        steps.push((
            "POST",
            format!("/admin/realms/ord/users/{user}/role-mappings/realm"),
            r#"[{"id":"{{role:ord:holder}}","name":"holder"}]"#.to_owned(),
        ));
        steps.push((
            "POST",
            format!("/admin/realms/ord/users/{user}/role-mappings/clients/{{{{client:ord:capp}}}}"),
            r#"[{"id":"{{client-role:ord:capp:cholder}}","name":"cholder"}]"#.to_owned(),
        ));
    }
    steps.extend(collation_name_lists());
    for get in [
        "/admin/realms/ord/groups/{{group:ord:holders}}/members?briefRepresentation=true",
        "/admin/realms/ord/groups/{{group:ord:holders}}/members?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/roles/holder/users?briefRepresentation=true",
        "/admin/realms/ord/roles/holder/users?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles/cholder/users?briefRepresentation=true",
        "/admin/realms/ord/clients/{{client:ord:capp}}/roles/cholder/users?first=2&max=3&briefRepresentation=true",
    ] {
        steps.push(("GET", get.to_owned(), String::new()));
    }
    for get in [
        "/admin/realms/ord/users?briefRepresentation=true",
        "/admin/realms/ord/users?first=2&max=3&briefRepresentation=true",
        "/admin/realms/ord/users?search=a&briefRepresentation=true",
        "/admin/realms/ord/users?search=a&first=1&max=2&briefRepresentation=true",
        "/admin/realms/ord/users?username=e&briefRepresentation=true",
        "/admin/realms/ord/users?email=x.org&first=1&max=4&briefRepresentation=true",
        "/admin/realms/ord/users?email=x.org&exact=false&briefRepresentation=true",
        "/admin/realms/ord/users?q=k:v&briefRepresentation=true",
        "/admin/realms/ord/users?q=k:v&first=3&max=3&briefRepresentation=true",
        "/admin/realms/ord/organizations",
        "/admin/realms/ord/organizations?first=1&max=2",
        "/admin/realms/ord/organizations?search=a",
        "/admin/realms/ord/organizations?search=e&first=1&max=2",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members?first=2&max=3",
        "/admin/realms/ord/organizations/{{org:ord:Alpha}}/members?search=a",
    ] {
        steps.push(("GET", get.to_owned(), String::new()));
    }
    steps
}

/// Subgroup names (of `parent`) and identity provider aliases (URL-safe) whose Java and `en_US.utf8` orders differ.
const COLLATION_SUBGROUPS: [&str; 6] = ["sub-b", "Sub_a", "suba", "_sub", "subZ", "subz2"];
const COLLATION_ALIASES: [&str; 7] = ["beta", "Alpha", "alpha2", "_under", "Zeta", "zed", "a-c"];
/// Client role names (on each [`COLLATION_ORGS`] client) whose Java and `en_US.utf8` orders differ.
const COLLATION_CLIENT_ROLES: [&str; 4] = ["b-x", "Bx", "bx2", "_bx"];

/// the lists Keycloak orders by name, alias or client id: realm and client roles (`RoleEntity.java:57-66`),
/// a role's composites and groups, a user's role mappings, top-level groups and subgroups (`JpaRealmProvider.java:541`
/// to `:777`, `GroupAdapter.java:182`), a user's groups, authorization resources, scopes, policies and permissions
/// (`JPAResourceStore.java:199`, `JPAScopeStore.java:155`, `JPAPolicyStore.java:201`), identity providers
/// (`JpaIdentityProviderStorageProvider.java:311`, `:357`), an organization's brokers and clients
/// (`JpaRealmProvider.java:936`). Names from [`COLLATION_ORGS`]; user `abc` holds every role and group. The
/// `ui-ext` available client roles, ordered by `clientId`, then role name (`JpaRealmProvider.java:397`).
fn collation_name_lists() -> Vec<(&'static str, String, String)> {
    let r = "/admin/realms/ord";
    let mut steps = Vec::new();
    let mut post = |path: String, body: String| steps.push(("POST", path, body));
    post(
        format!("{r}/clients"),
        r#"{"clientId":"authz","publicClient":false,"serviceAccountsEnabled":true,"authorizationServicesEnabled":true}"#
            .to_owned(),
    );
    post(format!("{r}/groups"), r#"{"name":"parent"}"#.to_owned());
    for n in COLLATION_ORGS {
        post(format!("{r}/roles"), format!(r#"{{"name":"{n}"}}"#));
        post(
            format!("{r}/clients/{{{{client:ord:capp}}}}/roles"),
            format!(r#"{{"name":"{n}"}}"#),
        );
        post(format!("{r}/groups"), format!(r#"{{"name":"{n}"}}"#));
        post(format!("{r}/clients"), format!(r#"{{"clientId":"{n}"}}"#));
        let rs = format!("{r}/clients/{{{{client:ord:authz}}}}/authz/resource-server");
        post(format!("{rs}/resource"), format!(r#"{{"name":"{n}"}}"#));
        post(format!("{rs}/scope"), format!(r#"{{"name":"{n}"}}"#));
        post(
            format!("{rs}/policy/role"),
            format!(r#"{{"name":"{n}","roles":[{{"id":"{{{{role:ord:holder}}}}"}}]}}"#),
        );
        post(
            format!("{rs}/permission/resource"),
            format!(r#"{{"name":"perm {n}","resources":["{n}"]}}"#),
        );
        // roles on several clients, so that both keys of the `ui-ext` client role lists matter.
        for role in COLLATION_CLIENT_ROLES {
            post(
                format!("{r}/clients/{{{{client:ord:{n}}}}}/roles"),
                format!(r#"{{"name":"{role}"}}"#),
            );
        }
    }
    for n in COLLATION_SUBGROUPS {
        post(
            format!("{r}/groups/{{{{group:ord:parent}}}}/children"),
            format!(r#"{{"name":"{n}"}}"#),
        );
    }
    for a in COLLATION_ALIASES {
        post(
            format!("{r}/identity-provider/instances"),
            format!(r#"{{"alias":"{a}","providerId":"oidc","config":{{"clientId":"c"}}}}"#),
        );
        post(
            format!("{r}/organizations/{{{{org:ord:Alpha}}}}/identity-providers"),
            format!(r#""{a}""#),
        );
    }
    let roles: Vec<String> = COLLATION_ORGS
        .iter()
        .map(|n| format!(r#"{{"id":"{{{{role:ord:{n}}}}}","name":"{n}"}}"#))
        .collect();
    let roles = format!("[{}]", roles.join(","));
    post(format!("{r}/roles/holder/composites"), roles.clone());
    post(
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm"),
        roles,
    );
    for n in COLLATION_ORGS.iter().chain(&COLLATION_SUBGROUPS) {
        steps.push((
            "PUT",
            format!("{r}/users/{{{{user:ord:abc}}}}/groups/{{{{group:ord:{n}}}}}"),
            String::new(),
        ));
        steps.push((
            "POST",
            format!("{r}/groups/{{{{group:ord:{n}}}}}/role-mappings/realm"),
            r#"[{"id":"{{role:ord:holder}}","name":"holder"}]"#.to_owned(),
        ));
    }
    let authz = "/admin/realms/ord/clients/{{client:ord:authz}}/authz/resource-server";
    for get in [
        format!("{r}/roles?briefRepresentation=true"),
        format!("{r}/roles?first=1&max=3"),
        format!("{r}/roles?search=a"),
        format!("{r}/roles?search=e&first=1&max=2"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles?first=1&max=3"),
        format!("{r}/clients/{{{{client:ord:capp}}}}/roles?search=a"),
        format!("{r}/roles/holder/composites"),
        format!("{r}/roles-by-id/{{{{role:ord:holder}}}}/composites?first=1&max=3"),
        format!("{r}/roles-by-id/{{{{role:ord:holder}}}}/composites?search=e"),
        format!("{r}/roles/holder/composites/realm"),
        format!("{r}/roles/holder/groups"),
        format!("{r}/roles/holder/groups?first=1&max=3"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm"),
        format!("{r}/users/{{{{user:ord:abc}}}}/role-mappings/realm/composite"),
        format!("{r}/groups"),
        format!("{r}/groups?first=1&max=3"),
        format!("{r}/groups?search=a"),
        format!("{r}/groups?search=sub"),
        format!("{r}/groups?search=e&first=1&max=2"),
        format!("{r}/groups?briefRepresentation=false"),
        format!("{r}/groups/{{{{group:ord:parent}}}}"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children?first=1&max=2"),
        format!("{r}/groups/{{{{group:ord:parent}}}}/children?search=a"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?first=1&max=3"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?search=a"),
        format!("{r}/users/{{{{user:ord:abc}}}}/groups?briefRepresentation=false"),
        format!("{authz}/resource"),
        format!("{authz}/resource?first=1&max=3"),
        format!("{authz}/resource?name=a"),
        format!("{authz}/scope"),
        format!("{authz}/scope?first=1&max=3"),
        format!("{authz}/scope?name=e"),
        format!("{authz}/policy"),
        format!("{authz}/policy?first=1&max=3"),
        format!("{authz}/policy?name=a"),
        format!("{authz}/permission"),
        format!("{authz}/permission?first=1&max=3"),
        format!("{r}/identity-provider/instances"),
        format!("{r}/identity-provider/instances?first=1&max=3"),
        format!("{r}/identity-provider/instances?search=a"),
        format!("{r}/identity-provider/instances?briefRepresentation=true"),
        format!("{r}/organizations/{{{{org:ord:Alpha}}}}/identity-providers"),
        format!("{r}/clients"),
        format!("{r}/clients?first=1&max=3"),
        format!("{r}/clients?clientId=a&search=true"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=0&max=1000"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=3&max=7"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?first=20&max=11"),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=b&max=1000"),
        format!(
            "{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=a&first=2&max=5"
        ),
        format!("{r}/ui-ext/available-roles/groups/{{{{group:ord:parent}}}}?search=%C3%A9&max=100"),
    ] {
        steps.push(("GET", get, String::new()));
    }
    steps
}

/// The lists of [`collation_name_lists`] the oracle serves from a cache's `HashSet` (`RealmCacheSession.java:722`,
/// `:757`, role composites and mappings, `CachedOrganization.java:57`): their order is no contract, so they are
/// compared with every array sorted.
const COLLATION_UNORDERED: [&str; 8] = [
    "/admin/realms/ord/roles?briefRepresentation=true",
    "/admin/realms/ord/clients/{{client:ord:capp}}/roles",
    "/admin/realms/ord/roles/holder/composites",
    "/admin/realms/ord/roles/holder/composites/realm",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings/realm",
    "/admin/realms/ord/users/{{user:ord:abc}}/role-mappings/realm/composite",
    "/admin/realms/ord/organizations/{{org:ord:Alpha}}/identity-providers",
];

/// The client lists of [`collation_name_lists`]: compared by their `clientId`s only, since the clients carry
/// generated secrets and scope lists in no contract order.
const COLLATION_CLIENT_IDS: [&str; 3] = [
    "/admin/realms/ord/clients",
    "/admin/realms/ord/clients?first=1&max=3",
    "/admin/realms/ord/clients?clientId=a&search=true",
];

/// The `clientId`s of a JSON array `body`, in order; any other body unchanged.
fn client_ids(body: &str) -> String {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            Value::Array(items.iter().map(|c| c["clientId"].clone()).collect()).to_string()
        }
        _ => body.to_owned(),
    }
}

/// A JSON `body` with every array sorted by its elements' text; any other body unchanged.
fn arrays_sorted(body: &str) -> String {
    fn sort(v: &mut Value) {
        match v {
            Value::Array(items) => {
                items.iter_mut().for_each(sort);
                items.sort_by_key(|x| x.to_string());
            }
            Value::Object(m) => m.values_mut().for_each(sort),
            _ => {}
        }
    }
    match serde_json::from_str::<Value>(body) {
        Ok(mut v) => {
            sort(&mut v);
            v.to_string()
        }
        Err(_) => body.to_owned(),
    }
}

/// on a glibc PostgreSQL (`en_US.utf8`), the oracle lists users, organizations and members in the
/// database collation's order, `first`/`max` pages included; keyclaw answers the same.
#[test]
fn swap_lists_in_the_database_collation_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let owned = collation_lifecycle();
    let steps: Vec<(&str, &str, &str)> = owned
        .iter()
        .map(|(m, p, b)| (*m, p.as_str(), b.as_str()))
        .collect();
    let pg = Pg::start_image("swap-collation", GLIBC_POSTGRES_IMAGE);
    assert_eq!(
        pg.psql(
            DB_NAME,
            "SELECT datcollate FROM pg_database WHERE datname = current_database()"
        )
        .trim(),
        "en_US.utf8"
    );
    pg.create_database("rs");
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut oracle = None;
    let run = run_oracle_with(&pg, &args, &mut |port| {
        oracle = Some(lifecycle_answers(&pg, DB_NAME, port, &steps))
    });
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let mut rs = None;
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| {
        rs = Some(lifecycle_answers(&pg, "rs", port, &steps))
    });
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let (oracle_statuses, _, _, oracle_answers) = oracle.unwrap();
    let (rs_statuses, _, _, rs_answers) = rs.unwrap();
    let mut differences = Vec::new();
    for (i, ((step, o), r)) in steps
        .iter()
        .zip(&oracle_answers)
        .zip(&rs_answers)
        .enumerate()
    {
        let (mut o, mut r) = (answer_masked(o), answer_masked(r));
        if COLLATION_UNORDERED.contains(&step.1) {
            (o, r) = (arrays_sorted(&o), arrays_sorted(&r));
        }
        if COLLATION_CLIENT_IDS.contains(&step.1) {
            (o, r) = (client_ids(&o), client_ids(&r));
        }
        // The `ui-ext` client role lists must hold roles on the oracle, or their comparison proves nothing.
        if step.1.contains("/ui-ext/available-roles/") {
            assert_eq!(oracle_statuses[i], 200, "{}: {o}", step.1);
            assert!(o.starts_with("[{"), "{}: {o}", step.1);
        }
        let (o, r) = ((oracle_statuses[i], o), (rs_statuses[i], r));
        if o != r {
            differences.push(format!(
                "{} {}: oracle {o:?}, keyclaw {r:?}",
                step.0, step.1
            ));
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

// ---- the session rows `UserSessionProviderTest.createSessions` writes ----

/// `UserSessionProviderTest.before`'s lambda (`lambda$before$417d1c58$1`, keycloak-tests-base 26.5.3), as
/// `RunOnServerClient.run` serializes it: `user1` and `user2` added to realm `test` with their emails.
const SESSIONS_BEFORE_LAMBDA: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAHZyADBvcmcua2V5Y2xvYWsudGVzdHMubW9kZWwuVXNlclNlc3Npb25Qcm92aWRlclRlc3QAAAAAAAAAAAAAAHhwdABDb3JnL2tleWNsb2FrL3Rlc3RmcmFtZXdvcmsvcmVtb3RlL3Byb3ZpZGVycy9ydW5vbnNlcnZlci9SdW5PblNlcnZlcnQAA3J1bnQAKChMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KVZ0ADBvcmcva2V5Y2xvYWsvdGVzdHMvbW9kZWwvVXNlclNlc3Npb25Qcm92aWRlclRlc3R0ABhsYW1iZGEkYmVmb3JlJDQxN2QxYzU4JDFxAH4AC3EAfgAL";

/// `RunTestOnServer("org.keycloak.tests.model.UserSessionProviderTest", "testCreateSessions")`, as
/// `RemoteTestFrameworkExtension` serializes it.
const SESSIONS_CREATE_SESSIONS: &str = "rO0ABXNyAD1vcmcua2V5Y2xvYWsudGVzdGZyYW1ld29yay5yZW1vdGUucnVub25zZXJ2ZXIuUnVuVGVzdE9uU2VydmVyAVdhDGcctsYCAAJMAAl0ZXN0Q2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAAp0ZXN0TWV0aG9kcQB+AAF4cHQAMG9yZy5rZXljbG9hay50ZXN0cy5tb2RlbC5Vc2VyU2Vzc2lvblByb3ZpZGVyVGVzdHQAEnRlc3RDcmVhdGVTZXNzaW9ucw==";

/// The oracle image with the remote-providers JAR (`testing-run-on-server`) in `providers/`, built for `db=postgres`.
const ORACLE_REMOTE_IMAGE: &str = "keycloak-rs-oracle-postgres-remote:26.5.3";
/// The class server's JARs (`tests/fixtures/class-server/`): what `RunTestOnServer` loads the test class and its
/// imports from, as `tests/scenarios/run_on_server_classes.json` lists them.
const SESSIONS_CLASS_SERVER: [&str; 9] = [
    "keycloak-tests-base-26.5.3-tests.jar",
    "keycloak-tests-utils-26.5.3.jar",
    "keycloak-test-framework-remote-26.5.3.jar",
    "keycloak-test-framework-core-26.5.3.jar",
    "keycloak-admin-client-tests-26.5.3.jar",
    "opentest4j-1.3.0.jar",
    "junit-jupiter-api-5.13.4.jar",
    "junit-platform-commons-1.13.4.jar",
    "hamcrest-2.2.jar",
];
const REMOTE_PROVIDERS_JAR: &str = "keycloak-test-framework-remote-providers-26.5.3.jar";
const SESSIONS_GOLDEN: &str = "tests/postgres_admin/create_sessions_offline_rows.golden.json";

fn docker_checked(args: &[&str]) -> String {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn remote_oracle_image() -> String {
    if !docker(&["image", "inspect", ORACLE_REMOTE_IMAGE])
        .status
        .success()
    {
        let builder = Container::named(unique("oracle-remote-build"));
        let builder = &builder.name;
        let jar = manifest_dir()
            .join("tests/fixtures/providers")
            .join(REMOTE_PROVIDERS_JAR);
        docker_checked(&[
            "create",
            "--name",
            builder,
            ORACLE_BASE_IMAGE,
            "build",
            "--db=postgres",
        ]);
        let copied = docker(&[
            "cp",
            jar.to_str().unwrap(),
            &format!("{builder}:/opt/keycloak/providers/"),
        ]);
        let built = copied.status.success() && docker(&["start", "-a", builder]).status.success();
        if built {
            docker_checked(&[
                "commit",
                "-c",
                r#"CMD ["start","--optimized"]"#,
                builder,
                ORACLE_REMOTE_IMAGE,
            ]);
        }
        assert!(built, "building {ORACLE_REMOTE_IMAGE} failed");
    }
    ORACLE_REMOTE_IMAGE.to_owned()
}

/// The oracle with the remote providers on `pg`, in `/opt/keycloak/bin` as upstream's framework starts it, with the
/// class-server sidecar (busybox `httpd` on :8500 in its network namespace, `TestClassLoader`'s
/// `http://localhost:8500/test-classes/`); `during` gets the HTTP port. Both containers are removed on return or panic.
fn run_remote_oracle(pg: &Pg, args: &[&str], during: &mut dyn FnMut(u16)) {
    let image = remote_oracle_image();
    let oracle = Container::named(unique("oracle-remote"));
    let name = &oracle.name;
    let sidecar = Container::named(format!("{name}-classes"));
    let sidecar = &sidecar.name;
    let mut cmd: Vec<&str> = vec![
        "run",
        "-d",
        "--name",
        name,
        "-w",
        "/opt/keycloak/bin",
        "--network",
        &pg.network,
        "-p",
        "127.0.0.1::8080",
        &image,
        "start",
        "--optimized",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend_from_slice(args);
    docker_checked(&cmd);
    let deadline = std::time::Instant::now() + startup_timeout();
    loop {
        let logs = docker(&["logs", name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break;
        }
        let running = docker_checked(&["inspect", "-f", "{{.State.Running}}", name]);
        assert!(
            running.trim() == "true",
            "the oracle stopped:\n{}",
            String::from_utf8_lossy(&logs.stdout)
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not start in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let script = "set -e; mkdir -p /www/test-classes; cd /www/test-classes; \
        for j in /jars/*.jar; do unzip -qo \"$j\"; done; touch /www/ready; exec httpd -f -p 8500 -h /www";
    docker_checked(&[
        "create",
        "--name",
        sidecar,
        &format!("--network=container:{name}"),
        "busybox:1.37.0",
        "sh",
        "-c",
        script,
    ]);
    let dir = std::env::temp_dir().join(format!("{sidecar}-jars"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for jar in SESSIONS_CLASS_SERVER {
        std::fs::copy(
            manifest_dir().join("tests/fixtures/class-server").join(jar),
            dir.join(jar),
        )
        .unwrap();
    }
    let copied = docker(&[
        "cp",
        &format!("{}/.", dir.display()),
        &format!("{sidecar}:/jars"),
    ]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        copied.status.success(),
        "docker cp: {}",
        String::from_utf8_lossy(&copied.stderr)
    );
    docker_checked(&["start", sidecar]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !docker(&[
        "exec",
        sidecar,
        "wget",
        "-q",
        "-O",
        "/dev/null",
        "http://127.0.0.1:8500/ready",
    ])
    .status
    .success()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the class server did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let mapping = docker_checked(&["port", name, "8080/tcp"]);
    let port = mapping
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .expect("mapped HTTP port");
    during(port);
}

/// What upstream's framework does for `UserSessionProviderTest.testCreateSessions`: the managed realm
/// (`UserSessionProviderRealm`: `test`, clients `test-app` and `third-party`, `RealmConfigBuilder`'s `enabled`), the
/// `@BeforeEach` lambda, then the test body on the server. Each must answer 204 (`testing-run-on-server` answers a
/// lambda that returns normally without a body).
fn create_sessions_flow(port: u16) {
    let token = admin_token(port);
    let realm = json!({
        "realm": "test",
        "enabled": true,
        "clients": [
            { "clientId": "test-app", "enabled": true },
            { "clientId": "third-party", "enabled": true },
        ],
    });
    let (status, body) = create_realm_with(port, &token, &realm.to_string());
    assert_eq!(status, 201, "create realm: {body}");
    for (what, payload) in [
        ("before", SESSIONS_BEFORE_LAMBDA),
        ("testCreateSessions", SESSIONS_CREATE_SESSIONS),
    ] {
        let (status, body) = http(
            port,
            "POST",
            "/realms/master/testing-run-on-server?executionId=1",
            &[("Content-Type".into(), "text/plain;charset=utf-8".into())],
            Some(payload),
        );
        assert_eq!(status, 204, "{what}: {body}");
    }
}

/// Realm `test`'s `OFFLINE_USER_SESSION` and `OFFLINE_CLIENT_SESSION` rows with their foreign keys resolved: each
/// row's columns as stored, plus the username, realm name and `clientId` the ids name.
fn create_sessions_raw_rows(pg: &Pg) -> Value {
    let sql = "SELECT json_build_object(\
        'user_sessions', (SELECT coalesce(json_agg(json_build_object('row', to_jsonb(s), 'username', u.username)), '[]') \
            FROM offline_user_session s JOIN realm r ON r.id = s.realm_id LEFT JOIN user_entity u ON u.id = s.user_id \
            WHERE r.name = 'test'), \
        'client_sessions', (SELECT coalesce(json_agg(json_build_object('row', to_jsonb(c), 'clientId', cl.client_id)), '[]') \
            FROM offline_client_session c LEFT JOIN client cl ON cl.id = c.client_id \
            WHERE c.user_session_id IN (SELECT s.user_session_id FROM offline_user_session s JOIN realm r \
                ON r.id = s.realm_id WHERE r.name = 'test')))::text";
    serde_json::from_str(pg.psql(DB_NAME, sql).trim()).expect("session rows as JSON")
}

/// Keys of a session's `DATA` whose values are times: masked to `<time>` (the run's clock), kept when absent.
const SESSION_DATA_TIMES: [&str; 5] = [
    "started",
    "timestamp",
    "lastSessionRefresh",
    "startedAt",
    "userSessionStartedAt",
];

/// `DATA` parsed, string values with UUIDs masked, and the time-valued keys (top level and notes) masked.
fn masked_data(data: &Value) -> Value {
    let mut parsed: Value = match data.as_str() {
        Some(text) => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(uuid_masked(text)))
        }
        None => data.clone(),
    };
    fn walk(v: &mut Value) {
        match v {
            Value::String(s) => *s = uuid_masked(s),
            Value::Array(items) => items.iter_mut().for_each(walk),
            Value::Object(map) => {
                for (k, x) in map.iter_mut() {
                    if SESSION_DATA_TIMES.contains(&k.as_str()) && !x.is_null() {
                        *x = Value::String("<time>".into());
                    } else {
                        walk(x);
                    }
                }
            }
            _ => {}
        }
    }
    walk(&mut parsed);
    parsed
}

/// The rows as the golden keeps them: each user session named by its `ipAddress` (unique in `createSessions`), user
/// and client ids by username and `clientId`, the realm by name, times and `VERSION` masked, `DATA` parsed and
/// masked; sorted by those names.
fn create_sessions_rows(pg: &Pg) -> Value {
    let raw = create_sessions_raw_rows(pg);
    let mut labels = BTreeMap::new();
    let mut user_sessions = Vec::new();
    for entry in raw["user_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let data = masked_data(&row["data"]);
        let label = format!("session:{}", data["ipAddress"].as_str().unwrap_or("?"));
        labels.insert(
            row["user_session_id"].as_str().unwrap().to_owned(),
            label.clone(),
        );
        let r = row.as_object_mut().unwrap();
        r.insert("user_session_id".into(), Value::String(label));
        r.insert(
            "user_id".into(),
            Value::String(format!(
                "user:{}",
                entry["username"].as_str().unwrap_or("?")
            )),
        );
        r.insert("realm_id".into(), Value::String("realm:test".into()));
        r.insert("data".into(), data);
        for k in ["created_on", "last_session_refresh", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        user_sessions.push(row);
    }
    let mut client_sessions = Vec::new();
    for entry in raw["client_sessions"].as_array().unwrap() {
        let mut row = entry["row"].clone();
        let r = row.as_object_mut().unwrap();
        let id = r["user_session_id"].as_str().unwrap().to_owned();
        r.insert(
            "user_session_id".into(),
            Value::String(labels.get(&id).cloned().unwrap_or(id)),
        );
        let client = format!("client:{}", entry["clientId"].as_str().unwrap_or("?"));
        // The `clientId` note names the client's internal id: shown as the client it names when it is the row's own.
        let raw_client = r["client_id"].clone();
        let mut data: Value = r["data"]
            .as_str()
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or(Value::Null);
        if data["notes"]["clientId"] == raw_client {
            data["notes"]["clientId"] = Value::String(client.clone());
        }
        let data = masked_data(&if data.is_null() {
            r["data"].clone()
        } else {
            data
        });
        r.insert("client_id".into(), Value::String(client));
        r.insert("data".into(), data);
        for k in ["timestamp", "version"] {
            if r.get(k).is_some_and(|v| !v.is_null()) {
                r.insert(k.into(), Value::String(format!("<{k}>")));
            }
        }
        client_sessions.push(row);
    }
    let key = |v: &Value| format!("{}|{}", v["user_session_id"], v["client_id"]);
    user_sessions.sort_by_key(key);
    client_sessions.sort_by_key(key);
    json!({ "offline_user_session": user_sessions, "offline_client_session": client_sessions })
}

/// `KEYCLOAK_RS_RECORD=1 cargo test --test postgres_admin record_create_sessions_offline_rows_golden`:
/// the oracle runs `UserSessionProviderTest.testCreateSessions` itself (remote providers, class server) and the rows
/// it persists for realm `test` (persistent user sessions, the 26.5.3 default) become the golden.
#[test]
fn record_create_sessions_offline_rows_golden() {
    if std::env::var_os("KEYCLOAK_RS_RECORD").is_none() {
        return;
    }
    let pg = Pg::start("record-create-sessions");
    let args = db_args(&pg);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut rows = None;
    run_remote_oracle(&pg, &args, &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&pg));
    });
    let rows = rows.expect("recorded");
    let golden = json!({
        "recorded": "Keycloak 26.5.3 on postgres:18.1-alpine with keycloak-test-framework-remote-providers 26.5.3 and a class server: realm test's OFFLINE_USER_SESSION / OFFLINE_CLIENT_SESSION rows after UserSessionProviderTest's @BeforeEach and testCreateSessions (tests/postgres_admin.rs record_create_sessions_offline_rows_golden)",
        "rows": rows,
    });
    let path = manifest_dir().join(SESSIONS_GOLDEN);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
}

/// `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_admin create_sessions_offline_rows_equal_the_golden`: keyclaw with the same provider JAR runs the same flow; its rows for realm `test` equal the golden, `DATA`
/// compared as JSON (key order is not contract).
#[test]
fn create_sessions_offline_rows_equal_the_golden() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join(SESSIONS_GOLDEN)).unwrap(),
    )
    .unwrap();
    let pg = Pg::start("create-sessions");
    let mut args = rs_db_args(&pg, DB_NAME);
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let jar = std::fs::read(
        manifest_dir()
            .join("tests/fixtures/providers")
            .join(REMOTE_PROVIDERS_JAR),
    )
    .unwrap();
    let path = format!("providers/{REMOTE_PROVIDERS_JAR}");
    let mut rows = None;
    let run = run_rs_in_bytes(&args, &[], &[(&path, &jar)], &mut |port| {
        create_sessions_flow(port);
        rows = Some(create_sessions_rows(&pg));
    });
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rows = rows.expect("rows read");
    assert!(
        rows == golden["rows"],
        "keyclaw:\n{}\ngolden:\n{}",
        serde_json::to_string_pretty(&rows).unwrap(),
        serde_json::to_string_pretty(&golden["rows"]).unwrap()
    );
}

/// Realm imports (the bodies of scenarios `admin_realm_import_claims`, `admin_realm_import_ldap_federation`
/// and `admin_realm_import_federated_users`): applications' `claims`, LDAP mappers whose validation looks up the
/// imported realm, the legacy `userFederationProviders` / `userFederationMappers` (default LDAP mappers, spnego
/// switched), and `federatedUsers` in the `fed_user_*` tables with their failures.
const IMPORTS_0039: [(&str, &str, &str); 25] = [
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cl","roles":{},"applications":[{"name":"app1","claims":{"name":true,"email":false}},{"name":"app2","claims":{"name":true},"protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"oidc-usermodel-property-mapper","config":{"user.attribute":"email","claim.name":"x"}}]}],"oauthClients":[{"name":"oc","claims":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"cl2","applications":[{"name":"app1","claims":{"name":true,"email":false}},{"name":"app2","claims":{"name":true},"protocolMappers":[{"name":"m","protocol":"openid-connect","protocolMapper":"oidc-usermodel-property-mapper","config":{"user.attribute":"email","claim.name":"x"}}]}],"oauthClients":[{"name":"oc","claims":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lm","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lm","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"hg","providerId":"hardcoded-ldap-group-mapper","config":{"group":["/g1/g2"]}},{"name":"hg2","providerId":"hardcoded-ldap-group-mapper","config":{"group":["g1"]}},{"name":"hr","providerId":"hardcoded-ldap-role-mapper","config":{"role":["c1.cr"]}},{"name":"hr2","providerId":"hardcoded-ldap-role-mapper","config":{"role":["r1"]}},{"name":"gm","providerId":"group-ldap-mapper","config":{"groups.dn":["ou=g,dc=example"],"mode":["READ_ONLY"],"groups.path":["/g1"]}},{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"],"write.only":["true"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf1","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf1","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"hardcoded-ldap-group-mapper","config":{"group":["/nope"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf2","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf2","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"hardcoded-ldap-role-mapper","config":{"role":["c1.nope"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf3","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf3","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["WRITABLE"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"x","providerId":"group-ldap-mapper","config":{"groups.dn":["ou=g"],"mode":["READ_ONLY"],"groups.path":["/g1/zz"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf4","roles":{"realm":[{"name":"r1"}],"client":{"c1":[{"name":"cr"}]}},"clients":[{"clientId":"c1"}],"groups":[{"name":"g1","subGroups":[{"name":"g2"}]}],"components":{"org.keycloak.storage.UserStorageProvider":[{"id":"ldap-lf4","name":"ldap","providerId":"ldap","config":{"enabled":["true"],"vendor":["other"],"editMode":["READ_ONLY"],"usernameLDAPAttribute":["uid"],"rdnLDAPAttribute":["uid"],"uuidLDAPAttribute":["entryUUID"],"userObjectClasses":["inetOrgPerson"],"connectionUrl":["ldap://ldap.example:389"],"usersDn":["ou=users,dc=example"],"authType":["none"],"importEnabled":["true"]},"subComponents":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"],"write.only":["true"]}}]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"lf5","components":{"org.keycloak.storage.ldap.mappers.LDAPStorageMapper":[{"name":"fn","providerId":"full-name-ldap-mapper","config":{"ldap.full.name.attribute":["cn"]}}]}}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf","userFederationProviders":[{"id":"fed-ldap-1","displayName":"ldap-one","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"},"priority":3,"fullSyncPeriod":-1,"changedSyncPeriod":86400},{"id":"fed-ldap-2","displayName":"ldap-two","providerName":"ldap","config":{"vendor":"ad","editMode":"WRITABLE","usernameLDAPAttribute":"cn","rdnLDAPAttribute":"cn","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"},"priority":1},{"displayName":"krb","providerName":"kerberos","config":{"serverPrincipal":" HTTP/x@R ","kerberosRealm":"R","keyTab":"/k"}},{"displayName":"other","providerName":"custom"}],"userFederationMappers":[{"id":"fm-1","name":"my-mapper","federationProviderDisplayName":"ldap-one","federationMapperType":"user-attribute-ldap-mapper","config":{"user.model.attribute":"email","ldap.attribute":"mail"}},{"name":"orphan","federationProviderDisplayName":"nope","federationMapperType":"user-attribute-ldap-mapper","config":{}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf2","groups":[{"name":"g"}],"userFederationProviders":[{"id":"k-ldap","displayName":"kl","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none","allowKerberosAuthentication":"true","kerberosRealm":"R","serverPrincipal":"HTTP/x@R","keyTab":"/k"}},{"id":"m-ldap","displayName":"ml","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"}}],"userFederationMappers":[{"name":"gm","federationProviderDisplayName":"ml","federationMapperType":"group-ldap-mapper","config":{"groups.dn":"ou=g","mode":"READ_ONLY","groups.path":"/g"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf3","userFederationProviders":[{"displayName":"k","providerName":"kerberos"}],"userFederationMappers":[{"name":"m","federationProviderDisplayName":"k","federationMapperType":"user-attribute-ldap-mapper"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"uf4","userFederationProviders":[{"id":"l4","displayName":"l","providerName":"ldap","config":{"vendor":"other","editMode":"WRITABLE","usernameLDAPAttribute":"uid","rdnLDAPAttribute":"uid","uuidLDAPAttribute":"entryUUID","userObjectClasses":"inetOrgPerson","connectionUrl":"ldap://ldap.example:389","usersDn":"ou=users,dc=example","authType":"none"}}],"userFederationMappers":[{"name":"m","federationProviderDisplayName":"l","federationMapperType":"hardcoded-ldap-group-mapper","config":{"group":"/nope"}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fu","roles":{"realm":[{"name":"r1"}]},"clients":[{"clientId":"c1","consentRequired":true}],"groups":[{"name":"g1"}],"identityProviders":[{"alias":"idp","providerId":"oidc","config":{"clientId":"x"}}],"federatedUsers":[{"id":"f:prov1:alice","username":"alice","attributes":{"a":["1","2"],"b":null},"requiredActions":["UPDATE_PASSWORD","UPDATE_PASSWORD","VERIFY_EMAIL"],"credentials":[{"type":"password","secretData":"{\"value\":\"x\",\"salt\":\"\"}","credentialData":"{\"hashIterations\":1,\"algorithm\":\"pbkdf2-sha256\"}","createdDate":5,"userLabel":"l"},{"id":"cred-2","type":"otp","secretData":"{}","credentialData":"{}"}],"realmRoles":["r1","newrole"],"clientRoles":{"c1":["cr","cr2"]},"groups":["/g1"],"federatedIdentities":[{"identityProvider":"idp","userId":"u1","userName":"un"}],"clientConsents":[{"clientId":"c1","grantedClientScopes":["email"],"grantedRealmRoles":["offline_access"]}],"notBefore":7},{"id":"plain-id","username":"bob","attributes":{"x":["y"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf1","federatedUsers":[{"id":"f:p:a","groups":["/nope"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf2","federatedUsers":[{"id":"f:p:a","clientRoles":{"nope":["x"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf3","federatedUsers":[{"id":"f:p:a","clientConsents":[{"clientId":"nope"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf4","federatedUsers":[{"id":"f:p:a","credentials":[{"type":"password","userLabel":"l"},{"type":"otp","userLabel":"l"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf5","federatedUsers":[{"username":"noid","attributes":{"a":["1"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf6","federatedUsers":[{"username":"noid"}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf7","clients":[{"clientId":"c"}],"federatedUsers":[{"id":"f:p:a","clientConsents":[{"clientId":"c"},{"clientId":"c"}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf8","federatedUsers":[{"id":"f:p:a"},{"id":"f:p:a","requiredActions":["X"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf9","federatedUsers":[{"id":"f:p:a","credentials":[{"type":"password","userLabel":"l"}]},{"id":"f:p:a","attributes":{"x":["1"]},"credentials":[{"type":"otp","userLabel":" L "}]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf10","federatedUsers":[{"clientRoles":{"nope":["x"]}}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf11","federatedUsers":[{"realmRoles":["r"]}]}"#,
    ),
    (
        "POST",
        "/admin/realms",
        r#"{"realm":"fuf12","clients":[{"clientId":"c"}],"federatedUsers":[{"clientConsents":[{"clientId":"c"}]}]}"#,
    ),
];

/// [`import_volatile`], with the generated secrets of the imports' confidential clients and the federated consents'
/// dates masked.
fn import_0039_volatile(rows: BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    let mut rows = import_volatile(rows);
    if let Some(clients) = rows.get_mut("client") {
        for r in clients.iter_mut() {
            if ["app1", "app2", "oc", "c1", "c"]
                .contains(&r["client_id"].as_str().unwrap_or_default())
            {
                r["secret"] = json!("<generated>");
            }
        }
    }
    if let Some(consents) = rows.get_mut("fed_user_consent") {
        for r in consents.iter_mut() {
            r["created_date"] = json!("<time>");
            r["last_updated_date"] = json!("<time>");
        }
    }
    rows
}

#[test]
fn swap_realm_import_claims_ldap_federation_and_federated_users_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let differences = swap_lifecycle(
        "swap-import-0039",
        &IMPORTS_0039,
        &import_0039_volatile,
        &[],
    );
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
