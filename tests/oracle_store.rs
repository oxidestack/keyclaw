//! Realms served from Oracle: `start` against an empty Oracle schema keeps the master realm and the realms the
//! admin API creates in the database, so a restarted keyclaw serves them, as Keycloak does. The database is the store
//! (`store::Database::Oracle`).
//!
//! - the master realm's rows (realm, attributes, clients, roles, flows and executions, components, ...) equal the oracle's after
//!   its own first start on the same Oracle Database, ids, secrets, keys and timestamps masked
//!   (`tests/oracle/master-rows.golden.txt`, recorded by `record-store.sh` on a stand);
//! - the token endpoint and `GET /admin/realms` answer from the database;
//! - a realm created through the admin API survives a restart.
//!
//! The dump is one code path for both sides: `KEYCLOAK_RS_ORACLE_ORACLE_USER=<user>` (the schema the oracle started on) makes
//! `record_master_rows` write the golden from it.
//!
//! Opt-in: `KEYCLOAK_RS_ORACLE=1` and `KEYCLOAK_RS_ORACLE_PORT` (as `oracle_schema.rs`: an Oracle Database on a dc-pool stand
//! reached through `ssh -L`). Without them `cargo test` returns at once.

mod oracle_support;
mod postgres_support;

use oracle_support::*;
use postgres_support::*;

const ADMIN: [(&str, &str); 2] = [
    ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
    ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
];

/// The tables of the master realm's rows (second criterion).
const TABLES: [&str; 14] = [
    "REALM",
    "REALM_ATTRIBUTE",
    "CLIENT",
    "CLIENT_ATTRIBUTES",
    "KEYCLOAK_ROLE",
    "COMPOSITE_ROLE",
    "AUTHENTICATION_FLOW",
    "AUTHENTICATION_EXECUTION",
    "AUTHENTICATOR_CONFIG",
    "COMPONENT",
    "COMPONENT_CONFIG",
    "REQUIRED_ACTION_PROVIDER",
    "CLIENT_SCOPE",
    "PROTOCOL_MAPPER",
];

/// Columns whose values are random or secret per run.
const SECRET_COLUMNS: [&str; 3] = ["SECRET", "CREATED_TIMESTAMP", "NOT_BEFORE"];

impl Db {
    fn run_with(&self, env: &[(&str, &str)], during: &mut dyn FnMut(u16)) -> Run {
        let jar = stub_driver_jar();
        run_rs_in_bytes(
            &self.args(),
            env,
            &[("providers/ojdbc17.jar", &jar)],
            during,
        )
    }

    /// The master realm's rows of the tables the ticket names, one line per row, values masked, rows sorted.
    fn master_rows(&self) -> String {
        let mut out = String::new();
        let uuid = regex::Regex::new(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        )
        .unwrap();
        let time = regex::Regex::new(r"\b\d{12,}\b").unwrap();
        let conn = self.conn();
        for table in TABLES {
            let columns: Vec<(String, String)> = conn
                .query(
                    &format!("SELECT column_name, data_type FROM user_tab_columns WHERE table_name = '{table}' ORDER BY column_id"),
                    &[],
                )
                .unwrap()
                .map(|r| {
                    let r = r.unwrap();
                    (r.get::<String>(0).unwrap(), r.get::<String>(1).unwrap())
                })
                .collect();
            let select: Vec<String> = columns
                .iter()
                .map(|(name, ty)| match ty.as_str() {
                    "RAW" | "LONG RAW" => format!("RAWTOHEX(\"{name}\")"),
                    "BLOB" => format!("RAWTOHEX(DBMS_LOB.SUBSTR(\"{name}\", 2000, 1))"),
                    "CLOB" | "NCLOB" => format!("DBMS_LOB.SUBSTR(\"{name}\", 4000, 1)"),
                    "BOOLEAN" => format!("CASE WHEN \"{name}\" IS NULL THEN NULL WHEN \"{name}\" THEN '1' ELSE '0' END"),
                    t if t.starts_with("TIMESTAMP") => format!("TO_CHAR(\"{name}\")"),
                    "NUMBER" => format!("TO_CHAR(\"{name}\")"),
                    _ => format!("\"{name}\""),
                })
                .collect();
            out.push_str(&format!(
                "-- {table}: {}\n",
                columns
                    .iter()
                    .map(|c| c.0.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            let rows = conn
                .query(&format!("SELECT {} FROM {table}", select.join(", ")), &[])
                .unwrap();
            let mut lines: Vec<String> = Vec::new();
            for row in rows {
                let row = row.unwrap();
                let cells: Vec<String> = columns
                    .iter()
                    .enumerate()
                    .map(|(i, (name, _))| {
                        let v = row
                            .get::<Option<String>>(i)
                            .unwrap()
                            .unwrap_or_else(|| "NULL".into());
                        if SECRET_COLUMNS.contains(&name.as_str()) || v.len() > 200 {
                            return "<masked>".to_owned();
                        }
                        let v = uuid.replace_all(&v, "<id>");
                        time.replace_all(&v, "<time>").into_owned()
                    })
                    .collect();
                // Key material and secrets of the components are random per run.
                if table == "COMPONENT_CONFIG"
                    && cells.len() == 4
                    && ["secret", "privateKey", "publicKey", "certificate", "kid"]
                        .contains(&cells[2].as_str())
                {
                    lines.push(format!("{}|{}|{}|<masked>", cells[0], cells[1], cells[2]));
                    continue;
                }
                lines.push(cells.join("|"));
            }
            lines.sort();
            for l in lines {
                out.push_str(&l);
                out.push('\n');
            }
        }
        out
    }
}

fn token(port: u16) -> String {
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
    assert_eq!(status, 200, "admin token: {body}");
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    json["access_token"].as_str().unwrap().to_owned()
}

fn bearer(port: u16) -> Vec<(String, String)> {
    vec![
        ("Authorization".into(), format!("Bearer {}", token(port))),
        ("Content-Type".into(), "application/json".into()),
    ]
}

fn first_difference(a: &str, b: &str) -> String {
    for (n, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}:\n  keyclaw: {x}\n  oracle:  {y}", n + 1);
        }
    }
    format!(
        "lengths {} vs {} lines",
        a.lines().count(),
        b.lines().count()
    )
}

fn golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/oracle/master-rows.golden.txt")
}

/// Writes the golden from the schema the oracle started on (`KEYCLOAK_RS_ORACLE_ORACLE_USER`).
#[test]
fn record_master_rows() {
    let Some(port) = port() else { return };
    let Ok(user) = std::env::var("KEYCLOAK_RS_ORACLE_ORACLE_USER") else {
        return;
    };
    let db = Db {
        port,
        name: user,
        keep: true,
    };
    std::fs::write(golden_path(), db.master_rows()).unwrap();
}

/// `start` on an empty schema serves the master realm from it.
#[test]
fn start_serves_the_master_realm_from_the_database() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut served = None;
    let run = db.run_with(&ADMIN, &mut |p| {
        let (status, body) = http(p, "GET", "/admin/realms", &bearer(p), None);
        let (wk, _) = http(
            p,
            "GET",
            "/realms/master/.well-known/openid-configuration",
            &[],
            None,
        );
        served = Some((status, body, wk));
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let (status, body, wk) = served.expect("served");
    assert_eq!(status, 200, "GET /admin/realms: {body}");
    assert_eq!(wk, 200);
    let realms: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(realms.as_array().unwrap().len(), 1, "{body}");
    assert_eq!(
        db.rows("SELECT NAME FROM REALM"),
        ["master"],
        "the master realm is a row of the database"
    );
    let want = std::fs::read_to_string(golden_path())
        .expect("tests/oracle/master-rows.golden.txt (record-store.sh)")
        .replace("\r\n", "\n");
    let got = db.master_rows();
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join("master-rows.actual.txt"),
            &got,
        );
    }
    assert!(
        got == want,
        "master rows differ: {}",
        first_difference(&got, &want)
    );
}

/// A realm created over the admin API, then keyclaw restarted on the same schema: the realm is served again.
#[test]
fn a_created_realm_survives_a_restart() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut created = None;
    let first = db.run_with(&ADMIN, &mut |p| {
        created = Some(http(
            p,
            "POST",
            "/admin/realms",
            &bearer(p),
            Some(r#"{"realm":"survivor","enabled":true,"displayName":"Survivor"}"#),
        ));
    });
    assert!(first.started, "first start: {}", first.lines().join("\n"));
    let (status, body) = created.expect("served");
    assert_eq!(
        status,
        201,
        "create realm: {body}\n{}",
        first.lines().join("\n")
    );
    let mut names = db.rows("SELECT NAME FROM REALM");
    names.sort();
    assert_eq!(names, ["master", "survivor"]);
    let mut served = None;
    let second = db.run_with(&[], &mut |p| {
        served = Some(http(p, "GET", "/admin/realms/survivor", &bearer(p), None));
    });
    assert!(
        second.started,
        "second start: {}",
        second.lines().join("\n")
    );
    let (status, body) = served.expect("served");
    assert_eq!(status, 200, "the realm after a restart: {body}");
    let realm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(realm["realm"], "survivor");
    assert_eq!(realm["displayName"], "Survivor");
    assert!(
        !second
            .lines()
            .iter()
            .any(|l| l.contains("Initializing master realm")),
        "the second start found its master realm"
    );
}

/// Two first starts at once on an empty schema: the `KEYCLOAK_BOOT` lock makes the second wait for the first's
/// master realm and find it, instead of both creating it (the realm name is unique: the loser would fail).
#[test]
fn two_simultaneous_first_starts_create_one_master_realm() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let runs: Vec<_> = (0..2)
        .map(|_| {
            let args = db.args();
            std::thread::spawn(move || {
                let jar = stub_driver_jar();
                run_rs_in_bytes(
                    &args,
                    &ADMIN,
                    &[("providers/ojdbc17.jar", &jar)],
                    &mut |_| {},
                )
            })
        })
        .collect();
    let runs: Vec<_> = runs.into_iter().map(|t| t.join().unwrap()).collect();
    for (i, run) in runs.iter().enumerate() {
        assert!(run.started, "start {i}: {}", run.lines().join("\n"));
    }
    assert_eq!(
        db.rows("SELECT NAME FROM REALM ORDER BY NAME"),
        ["master"],
        "one master realm"
    );
}

/// Duplicate creates answer as the oracle does on Oracle (`tests/oracle/duplicates.golden.json`, recorded from Keycloak 26.5.3
/// by `record-duplicates.py` on a stand): the conflict answers, and a partial import that meets ORA-00001 logs the driver's
/// `Caused by:` text (`<schema>` is the connected user, upper case).
#[test]
fn duplicate_creates_answer_as_the_oracle_does() {
    let Some(port) = port() else { return };
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/oracle/duplicates.golden.json"))
            .expect("tests/oracle/duplicates.golden.json (record-duplicates.py)"),
    )
    .unwrap();
    let db = Db::new(port);
    let mut failures: Vec<String> = Vec::new();
    let run = db.run_with(&ADMIN, &mut |p| {
        let post = |path: &str, body: &serde_json::Value| {
            http(p, "POST", path, &bearer(p), Some(&body.to_string()))
        };
        for create in golden["creates"].as_array().unwrap() {
            let path = create["path"].as_str().unwrap();
            let (status, answer) = post(path, &create["body"]);
            if status != 201 {
                failures.push(format!("{path} first create: {status} {answer}"));
            }
            let (status, answer) = post(path, &create["body"]);
            let want = &create["second"];
            let got: serde_json::Value = serde_json::from_str(&answer).unwrap_or_default();
            if status as u64 != want["status"].as_u64().unwrap() || got != want["answer"] {
                failures.push(format!(
                    "{path} second create: {status} {answer}, want {want}"
                ));
            }
        }
        let (status, answer) = post("/admin/realms", &serde_json::json!({"realm": "master"}));
        let got: serde_json::Value = serde_json::from_str(&answer).unwrap_or_default();
        if status as u64 != golden["realm"]["status"].as_u64().unwrap()
            || got != golden["realm"]["answer"]
        {
            failures.push(format!("duplicate realm: {status} {answer}"));
        }
        let import = &golden["partial_import"];
        for (kind, body) in import["bodies"].as_object().unwrap() {
            let (status, answer) = post("/admin/realms/master/partialImport", body);
            let got: serde_json::Value = serde_json::from_str(&answer).unwrap_or_default();
            if status as u64 != import["status"].as_u64().unwrap() || got != import["answer"] {
                failures.push(format!("partial import of {kind}: {status} {answer}"));
            }
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let realm_id = db
        .rows("SELECT ID FROM REALM WHERE NAME = 'master'")
        .remove(0);
    let log = run.lines().join("\n");
    for (kind, template) in golden["partial_import"]["caused_by"].as_object().unwrap() {
        let template = template
            .as_str()
            .unwrap()
            .replace("<realm>", &realm_id)
            .replace("<schema>", &db.name.to_uppercase());
        let found = log.lines().any(|l| {
            l.strip_prefix("Caused by: ")
                .is_some_and(|rest| rest == template)
        });
        assert!(
            found,
            "{kind}: no `Caused by: {template}` in the log:\n{log}"
        );
        // The driver's detail line (ORA-03301) follows it, naming the row's key values.
        let detail = golden["partial_import"]["detail"][kind]
            .as_str()
            .unwrap()
            .replace("<realm>", &realm_id);
        let lines: Vec<&str> = log.lines().collect();
        let at = lines
            .iter()
            .position(|l| {
                l.strip_prefix("Caused by: ")
                    .is_some_and(|rest| rest == template)
            })
            .unwrap();
        assert_eq!(
            lines.get(at + 1),
            Some(&detail.as_str()),
            "{kind}: the detail line"
        );
    }
}

/// An HTTP/1.0 exchange that decodes a chunked body as bytes (`postgres_support::http` speaks 1.1 and returns chunk framing,
/// which splits multi-byte characters).
fn exchange_10(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.0\r\nHost: localhost:{port}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let status = String::from_utf8_lossy(&raw[..split.unwrap_or(raw.len()).min(20)])
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let head = split.map_or(String::new(), |i| {
        String::from_utf8_lossy(&raw[..i]).to_ascii_lowercase()
    });
    let mut bytes = split.map_or(Vec::new(), |i| raw[i + 4..].to_vec());
    if head.contains("transfer-encoding: chunked") {
        // Chunk sizes count bytes, and a chunk may end inside a character: decode before reading it as text.
        let mut out = Vec::new();
        let mut rest = &bytes[..];
        while let Some(at) = rest.windows(2).position(|w| w == b"\r\n") {
            let size = String::from_utf8_lossy(&rest[..at]).trim().to_owned();
            let Ok(n) = usize::from_str_radix(&size, 16) else {
                break;
            };
            if n == 0 || rest.len() < at + 2 + n {
                break;
            }
            out.extend_from_slice(&rest[at + 2..at + 2 + n]);
            rest = rest.get(at + 2 + n + 2..).unwrap_or(&[]);
        }
        bytes = out;
    }
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The realm list and the sorted, paged user, group and client lists answer in the order the oracle's Oracle gives
/// (`tests/oracle/order.golden.json`, recorded from Keycloak 26.5.3 by `record-order.py` on a stand): names that differ
/// only by case or accent, `first`/`max` combinations including paging past the end.
#[test]
fn lists_answer_in_the_oracles_order() {
    let Some(port) = port() else { return };
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/oracle/order.golden.json"))
            .expect("tests/oracle/order.golden.json (record-order.py)"),
    )
    .unwrap();
    let db = Db::new(port);
    let mut failures: Vec<String> = Vec::new();
    let mut scan: Option<(String, Vec<String>)> = None;
    let run = db.run_with(&ADMIN, &mut |p| {
        let mut creates = golden["creates"].as_array().unwrap().iter();
        let mut post = |path: &str, body: serde_json::Value, failures: &mut Vec<String>| {
            let (status, answer) =
                exchange_10(p, "POST", path, &bearer(p), Some(&body.to_string()));
            let want = creates.next().unwrap();
            if want["path"] != path || status as u64 != want["status"].as_u64().unwrap() {
                failures.push(format!(
                    "POST {path} {body}: {status} {answer}, oracle {want}"
                ));
            }
        };
        // Created in descending id order: Oracle's scan of `REALM` returns the rows as they were inserted, so the list's order
        // differs from the id order the dev stores use (the golden's ids ascend in creation order).
        let realms = golden["realms"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .chain(std::iter::once(&golden["sorting"]));
        for r in realms {
            post(
                "/admin/realms",
                serde_json::json!({"id": r["id"], "realm": r["realm"], "enabled": true}),
                &mut failures,
            );
        }
        for u in golden["users"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/users",
                serde_json::json!({"username": u, "enabled": true}),
                &mut failures,
            );
        }
        for g in golden["groups"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/groups",
                serde_json::json!({"name": g}),
                &mut failures,
            );
        }
        for c in golden["clients"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/clients",
                serde_json::json!({"clientId": c}),
                &mut failures,
            );
        }
        for q in golden["queries"].as_array().unwrap() {
            let path = q["path"].as_str().unwrap();
            let key = q["key"].as_str().unwrap();
            let (status, answer) = exchange_10(p, "GET", path, &bearer(p), None);
            let got: Vec<serde_json::Value> =
                serde_json::from_str::<Vec<serde_json::Value>>(&answer)
                    .unwrap_or_default()
                    .iter()
                    .map(|x| x[key].clone())
                    .collect();
            if q["order"] == "database" {
                // `select realm.id from RealmEntity realm` has no ORDER BY: the order is Oracle's plan for it, the order
                // `SELECT ID FROM REALM` returns on the same database; the golden holds the names as a set.
                let mut sorted: Vec<String> = got
                    .iter()
                    .map(|x| x.as_str().unwrap_or("").to_owned())
                    .collect();
                let listed = sorted.clone();
                sorted.sort();
                if status as u64 != q["status"].as_u64().unwrap()
                    || serde_json::json!(sorted) != q["names"]
                {
                    failures.push(format!(
                        "GET {path}: {status} {listed:?}, oracle's realms {}",
                        q["names"]
                    ));
                }
                scan = Some((path.to_owned(), listed));
                continue;
            }
            if status as u64 != q["status"].as_u64().unwrap()
                || serde_json::Value::Array(got.clone()) != q["names"]
            {
                failures.push(format!(
                    "GET {path}: {status} {got:?}, oracle {}",
                    q["names"]
                ));
            }
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    if let Some((path, listed)) = scan {
        let names: std::collections::HashMap<String, String> = db
            .rows("SELECT ID || '|' || NAME FROM REALM")
            .into_iter()
            .filter_map(|r| r.split_once('|').map(|(i, n)| (i.to_owned(), n.to_owned())))
            .collect();
        let scanned: Vec<String> = db
            .rows("SELECT ID FROM REALM")
            .iter()
            .map(|i| names[i].clone())
            .collect();
        if listed != scanned {
            failures.push(format!(
                "GET {path}: {listed:?}, SELECT ID FROM REALM scans {scanned:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A write reloads the models of the realms it touched only: after the start, which reads every model table
/// whole once, creating realms, a group, a client and a user reads no model table whole again; the scoped statements
/// (`... WHERE REALM_ID IN ('..')`) do the reloads. The statements are in the log (`org.hibernate.SQL`).
#[test]
fn a_write_reloads_only_the_realms_it_touched() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut args = db.args();
    args.push("--log-level=INFO,org.hibernate.SQL:debug".into());
    let jar = stub_driver_jar();
    let run = run_rs_in_bytes(
        &args,
        &ADMIN,
        &[("providers/ojdbc17.jar", &jar)],
        &mut |p| {
            let post = |path: &str, body: &str| {
                let (status, answer) = exchange_10(p, "POST", path, &bearer(p), Some(body));
                assert_eq!(status, 201, "POST {path}: {answer}");
            };
            for r in ["r1", "r2", "r3"] {
                post(
                    "/admin/realms",
                    &format!(r#"{{"realm":"{r}","enabled":true}}"#),
                );
            }
            post("/admin/realms/r1/groups", r#"{"name":"g"}"#);
            post("/admin/realms/r2/clients", r#"{"clientId":"c"}"#);
            post(
                "/admin/realms/r3/users",
                r#"{"username":"uuu","enabled":true}"#,
            );
        },
    );
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let log = run.lines();
    let statements = |table: &str, scoped: bool| {
        let from = format!("FROM \"{table}\"");
        log.iter()
            .filter(|l| {
                l.contains("org.hibernate.SQL")
                    && l.contains(&from)
                    && l.contains(" WHERE ") == scoped
            })
            .count()
    };
    for table in ["REALM", "CLIENT", "KEYCLOAK_ROLE", "COMPONENT"] {
        assert_eq!(
            statements(table, false),
            1,
            "{table} read whole more than once:\n{}",
            log.join("\n")
        );
    }
    // The three realm creations each reload their realm (and master's); a role-only write patches the model instead.
    assert!(
        statements("REALM", true) >= 3,
        "scoped realm reloads: {}",
        statements("REALM", true)
    );
}

/// Concurrent requests use several sessions: 24 threads send 8 admin reads each (a users search and the
/// groups) while the schema user's sessions in `v$session` are sampled before and after; at least two of them must have
/// read blocks (`session logical reads` of `v$sesstat` grew). On one shared connection exactly one session does.
#[test]
fn concurrent_requests_use_several_sessions() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let name = db.name.clone();
    let reads = move || -> std::collections::BTreeMap<i64, i64> {
        let sys = connect(port, "system", SYSTEM_PASSWORD);
        sys.query(
            "SELECT s.sid, st.value FROM v$session s JOIN v$sesstat st ON st.sid = s.sid \
             JOIN v$statname n ON n.statistic# = st.statistic# AND n.name = 'session logical reads' \
             WHERE s.username = :1",
            &[&name.to_ascii_uppercase()],
        )
        .unwrap()
        .map(|r| {
            let r = r.unwrap();
            (r.get::<i64>(0).unwrap(), r.get::<Option<i64>>(1).unwrap().unwrap_or(0))
        })
        .collect()
    };
    let run = db.run_with(&ADMIN, &mut |p| {
        let headers = bearer(p);
        let before = reads();
        let workers: Vec<_> = (0..24)
            .map(|_| {
                let headers = headers.clone();
                std::thread::spawn(move || {
                    let mut failed = Vec::new();
                    for path in ["/admin/realms/master/users?username=admin", "/admin/realms/master/groups"]
                        .iter()
                        .cycle()
                        .take(8)
                    {
                        let (status, _) = http(p, "GET", path, &headers, None);
                        if status != 200 {
                            failed.push(format!("GET {path}: {status}"));
                        }
                    }
                    failed
                })
            })
            .collect();
        let failed: Vec<String> = workers.into_iter().flat_map(|w| w.join().unwrap()).collect();
        let after = reads();
        let busy: Vec<i64> = after
            .iter()
            .filter(|(sid, n)| **n > before.get(sid).copied().unwrap_or(0))
            .map(|(sid, _)| *sid)
            .collect();
        assert!(
            busy.len() >= 2,
            "{} session(s) read blocks under 24 concurrent requests: {busy:?} (of {} sessions: {before:?} -> {after:?})",
            busy.len(),
            after.len()
        );
        assert!(failed.is_empty(), "{failed:?}");
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
}

/// A realm's model is the same whichever reload built it: the scoped reload after a realm's creation and the
/// one after a change to its columns read its rows in one order, so the clients a `PUT` of the realm keeps from the first
/// build equal the second build's (the debug check in `realm::patch` panicked here, the `PUT` answering nothing). With
/// `KEYCLOAK_RS_CHECK_SCOPED` every scoped reload is also compared with a build from the whole tables.
#[test]
fn a_realm_put_keeps_the_clients_a_reload_builds() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut statuses = Vec::new();
    let run = db.run_with(
        &[ADMIN[0], ADMIN[1], ("KEYCLOAK_RS_CHECK_SCOPED", "1")],
        &mut |p| {
            for (method, path, body) in [
                (
                    "POST",
                    "/admin/realms",
                    r#"{"realm":"kept","enabled":true}"#,
                ),
                (
                    "PUT",
                    "/admin/realms/kept",
                    r#"{"realm":"kept","displayName":"Kept"}"#,
                ),
                (
                    "POST",
                    "/admin/realms/kept/clients",
                    r#"{"clientId":"probe"}"#,
                ),
                (
                    "PUT",
                    "/admin/realms/kept",
                    r#"{"realm":"kept","displayName":"Again"}"#,
                ),
            ] {
                // A token per call: the admin token lives 60 s, and a debug build's checked reloads over a tunnel are slow.
                let (status, answer) = exchange_10(p, method, path, &bearer(p), Some(body));
                statuses.push((status, format!("{method} {path} -> {status} {answer}")));
            }
        },
    );
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let codes: Vec<u16> = statuses.iter().map(|(s, _)| *s).collect();
    let calls: Vec<&str> = statuses.iter().map(|(_, c)| c.as_str()).collect();
    assert_eq!(
        codes,
        [201, 204, 201, 204],
        "{}\nlog:\n{}",
        calls.join("\n"),
        run.lines().join("\n")
    );
}

/// Upstream's `OracleTest` (`BasicDatabaseTest.testExportSucceeds`, then `testImportSucceeds`): `export --dir` of an
/// initialised Oracle schema, and `import --dir` of what it wrote into the same schema, print upstream's messages.
#[test]
fn export_then_import_succeeds() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let run = db.run(&[]);
    assert!(run.started, "{run:?}");

    let home = std::env::temp_dir().join(unique("oracle-export"));
    for dir in ["bin", "conf", "data", "providers"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    std::fs::write(home.join("providers/ojdbc17.jar"), stub_driver_jar()).unwrap();
    let export = home.join("export");
    let kc = |command: &str| {
        let out = output_retrying(
            std::process::Command::new(home.join("bin/kc.sh"))
                .arg(command)
                .arg(format!("--dir={}", export.display()))
                .args(db.args().into_iter().filter(|a| a.starts_with("--db")))
                .env_clear()
                .env("KC_RUN_IN_CONTAINER", "true"),
        )
        .expect("run keyclaw");
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success(),
            "{command} exited {}:\n{log}",
            out.status
        );
        log
    };
    let log = kc("export");
    for message in [
        "Full model export requested",
        "Export finished successfully",
    ] {
        assert!(log.contains(message), "no {message:?} in:\n{log}");
    }
    let log = kc("import");
    for message in [
        export.to_str().unwrap(),
        "Realm 'master' imported",
        "Import finished successfully",
    ] {
        assert!(log.contains(message), "no {message:?} in:\n{log}");
    }
    let _ = std::fs::remove_dir_all(&home);
}
