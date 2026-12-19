//! Realms served from SQL Server: `start` against an empty SQL Server database keeps the master realm
//! and the realms the admin API creates in the database, so a restarted keyclaw serves them, as Keycloak does. The
//! database is the store (`store::Database::MsSql`).
//!
//! - the master realm's rows (realm, attributes, clients, roles, flows and executions, components, default-role rows)
//!   equal the oracle's after its own first start on the same SQL Server, ids, secrets, keys and timestamps masked
//!   (`tests/mssql/master-rows.golden.txt`, recorded by `record-store.sh` on a stand);
//! - the token endpoint and `GET /admin/realms` answer from the database;
//! - a realm created through the admin API survives a restart.
//!
//! The dump is one code path for both sides: `KEYCLOAK_RS_MSSQL_ORACLE_DB=<database>` (a database the oracle started
//! on) makes `record_master_rows` write the golden from it.
//!
//! Opt-in: `KEYCLOAK_RS_MSSQL=1` and `KEYCLOAK_RS_MSSQL_PORT` (a SQL Server 2022 with `sa` / `Kc_Passw0rd!x` on
//! 127.0.0.1, reached through `ssh -L` from a dc-pool stand: `mssql/server` has no arm64 image). Without them
//! `cargo test` returns at once.

mod postgres_support;

use postgres_support::*;
use std::sync::atomic::{AtomicU32, Ordering};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn port() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MSSQL")?;
    std::env::var("KEYCLOAK_RS_MSSQL_PORT").ok()?.parse().ok()
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

async fn connect(
    port: u16,
    database: Option<&str>,
) -> Client<tokio_util::compat::Compat<TcpStream>> {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(AuthMethod::sql_server("sa", SA));
    config.encryption(EncryptionLevel::Off);
    config.trust_cert();
    if let Some(d) = database {
        config.database(d);
    }
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    Client::connect(config, tcp.compat_write()).await.unwrap()
}

/// A throwaway database, dropped with the value.
struct Db {
    port: u16,
    name: String,
    keep: bool,
}

impl Db {
    fn new(port: u16) -> Db {
        let name = format!(
            "kc1293_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        block_on(async {
            let mut c = connect(port, None).await;
            c.simple_query(format!("CREATE DATABASE {name}"))
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
        });
        Db {
            port,
            name,
            keep: false,
        }
    }

    /// An existing database (the oracle's), left alone.
    fn existing(port: u16, name: String) -> Db {
        Db {
            port,
            name,
            keep: true,
        }
    }

    fn args(&self) -> Vec<String> {
        vec![
            "--db=mssql".into(),
            format!(
                "--db-url=jdbc:sqlserver://127.0.0.1:{};databaseName={};encrypt=false",
                self.port, self.name
            ),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ]
    }

    /// Single-column text rows of `sql`.
    fn texts(&self, sql: &str) -> Vec<String> {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            let rows = c
                .simple_query(sql)
                .await
                .unwrap()
                .into_first_result()
                .await
                .unwrap();
            rows.into_iter()
                .map(|r| r.get::<&str, _>(0).unwrap_or("NULL").to_owned())
                .collect()
        })
    }

    /// The master realm's rows of the tables the ticket names, one line per row, values masked, rows sorted.
    fn master_rows(&self) -> String {
        let mut out = String::new();
        let uuid = regex::Regex::new(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        )
        .unwrap();
        let time = regex::Regex::new(r"\b\d{12,}\b").unwrap();
        for table in TABLES {
            let columns = self.texts(&format!(
                "SELECT c.name + '|' + ty.name FROM sys.columns c JOIN sys.types ty ON ty.user_type_id=c.user_type_id WHERE c.object_id=OBJECT_ID('dbo.{table}') ORDER BY c.column_id"
            ));
            let parts: Vec<String> = columns
                .iter()
                .map(|c| {
                    let (name, ty) = c.split_once('|').unwrap();
                    let value = if ty.contains("binary") {
                        format!("CONVERT(NVARCHAR(MAX), [{name}], 1)")
                    } else {
                        format!("CONVERT(NVARCHAR(MAX), [{name}])")
                    };
                    format!("ISNULL({value}, N'NULL')")
                })
                .collect();
            out.push_str(&format!(
                "-- {table}: {}\n",
                columns
                    .iter()
                    .map(|c| c.split_once('|').unwrap().0)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            let names: Vec<&str> = columns
                .iter()
                .map(|c| c.split_once('|').unwrap().0)
                .collect();
            let rows = self.texts(&format!(
                "SELECT CONCAT_WS(NCHAR(31), {}) FROM dbo.{table}",
                parts.join(", ")
            ));
            let mut lines: Vec<String> = rows
                .iter()
                .map(|row| {
                    let cells: Vec<String> = row
                        .split('\u{1f}')
                        .enumerate()
                        .map(|(i, v)| {
                            let name = names.get(i).copied().unwrap_or("");
                            if SECRET_COLUMNS.contains(&name) || v.len() > 200 {
                                return "<masked>".to_owned();
                            }
                            let v = uuid.replace_all(v, "<id>");
                            time.replace_all(&v, "<time>").into_owned()
                        })
                        .collect();
                    // Key material and secrets of the components are random per run.
                    if table == "COMPONENT_CONFIG"
                        && cells.len() == 4
                        && ["secret", "privateKey", "publicKey", "certificate", "kid"]
                            .contains(&cells[2].as_str())
                    {
                        return format!("{}|{}|{}|<masked>", cells[0], cells[1], cells[2]);
                    }
                    cells.join("|")
                })
                .collect();
            lines.sort();
            for l in lines {
                out.push_str(&l);
                out.push('\n');
            }
        }
        out
    }
}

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

impl Drop for Db {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let (port, name) = (self.port, self.name.clone());
        let _ = std::panic::catch_unwind(|| {
            block_on(async move {
                let mut c = connect(port, None).await;
                let _ = c
                    .simple_query(format!(
                        "ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name}"
                    ))
                    .await;
            })
        });
    }
}

const ADMIN: [(&str, &str); 2] = [
    ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
    ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
];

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
    manifest_dir().join("tests/mssql/master-rows.golden.txt")
}

/// Writes the golden from the database the oracle started on (`KEYCLOAK_RS_MSSQL_ORACLE_DB`).
#[test]
fn record_master_rows() {
    let Some(port) = port() else { return };
    let Ok(name) = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_DB") else {
        return;
    };
    std::fs::write(golden_path(), Db::existing(port, name).master_rows()).unwrap();
}

/// `start` on an empty database serves the master realm from it.
#[test]
fn start_serves_the_master_realm_from_the_database() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut served = None;
    let run = run_rs_in(&db.args(), &ADMIN, &[], &mut |p| {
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
        db.texts("SELECT NAME FROM REALM"),
        ["master"],
        "the master realm is a row of the database"
    );
    let want = std::fs::read_to_string(golden_path())
        .expect("tests/mssql/master-rows.golden.txt (record-store.sh)")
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

/// A realm created over the admin API, then keyclaw restarted on the same database: the realm is served again.
#[test]
fn a_created_realm_survives_a_restart() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut created = None;
    let first = run_rs_in(&db.args(), &ADMIN, &[], &mut |p| {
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
    assert_eq!(status, 201, "create realm: {body}");
    let mut names = db.texts("SELECT NAME FROM REALM");
    names.sort();
    assert_eq!(names, ["master", "survivor"]);
    let mut served = None;
    let second = run_rs_in(&db.args(), &[], &[], &mut |p| {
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

/// Two first starts at once on an empty database: the `KEYCLOAK_BOOT` lock makes the second wait for the
/// first's master realm and find it, instead of both creating it (the realm name is unique: the loser would fail).
#[test]
fn two_simultaneous_first_starts_create_one_master_realm() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let args = db.args();
    let runs: Vec<_> = (0..2)
        .map(|_| {
            let args = args.clone();
            std::thread::spawn(move || run_rs_in(&args, &ADMIN, &[], &mut |_| {}))
        })
        .collect();
    let runs: Vec<_> = runs.into_iter().map(|t| t.join().unwrap()).collect();
    for (i, run) in runs.iter().enumerate() {
        assert!(run.started, "start {i}: {}", run.lines().join("\n"));
    }
    assert_eq!(
        db.texts("SELECT NAME FROM REALM ORDER BY NAME"),
        ["master"],
        "one master realm"
    );
    let initialised = runs
        .iter()
        .filter(|r| {
            r.lines()
                .iter()
                .any(|l| l.contains("Initializing master realm"))
        })
        .count();
    assert_eq!(initialised, 1, "exactly one start created the master realm");
}

/// Duplicate creates answer as the oracle does on SQL Server (`tests/mssql/duplicates.golden.json`, recorded from
/// Keycloak 26.5.3 by `record-duplicates.py` on a stand): the conflict answers, and a partial import that meets
/// SQL Server's error 2627 logs the driver's `Caused by:` text.
#[test]
fn duplicate_creates_answer_as_the_oracle_does() {
    let Some(port) = port() else { return };
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/duplicates.golden.json"))
            .expect("tests/mssql/duplicates.golden.json (record-duplicates.py)"),
    )
    .unwrap();
    let db = Db::new(port);
    let mut failures: Vec<String> = Vec::new();
    let run = run_rs_in(&db.args(), &ADMIN, &[], &mut |p| {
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
        .texts("SELECT ID FROM REALM WHERE NAME = 'master'")
        .remove(0);
    let log = run.lines().join("\n");
    for (kind, template) in golden["partial_import"]["caused_by"].as_object().unwrap() {
        let template = template.as_str().unwrap().replace("<realm>", &realm_id);
        let found = log.lines().any(|l| {
            l.strip_prefix("Caused by: ")
                .is_some_and(|rest| rest == template)
        });
        assert!(
            found,
            "{kind}: no `Caused by: {template}` in the log:\n{log}"
        );
    }
}

/// The realm list and the sorted, paged user, group and client lists answer in the order the oracle's SQL Server gives
/// (`tests/mssql/order.golden.json`, recorded from Keycloak 26.5.3 by `record-order.py` on a stand): names that differ
/// only by case or accent, `first`/`max` combinations including paging past the end.
#[test]
fn lists_answer_in_the_oracles_order() {
    let Some(port) = port() else { return };
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/order.golden.json"))
            .expect("tests/mssql/order.golden.json (record-order.py)"),
    )
    .unwrap();
    let db = Db::new(port);
    let failures: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let scan: std::cell::RefCell<Option<(String, Vec<String>)>> = std::cell::RefCell::new(None);
    let run = run_rs_in(&db.args(), &ADMIN, &[], &mut |p| {
        let post = |path: &str, body: serde_json::Value| {
            let (status, answer) = http(p, "POST", path, &bearer(p), Some(&body.to_string()));
            if status != 201 {
                failures
                    .borrow_mut()
                    .push(format!("POST {path} {body}: {status} {answer}"));
            }
        };
        let realms = golden["realms"]
            .as_array()
            .unwrap()
            .iter()
            .chain(std::iter::once(&golden["sorting"]));
        for r in realms {
            post(
                "/admin/realms",
                serde_json::json!({"id": r["id"], "realm": r["realm"], "enabled": true}),
            );
        }
        for u in golden["users"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/users",
                serde_json::json!({"username": u, "enabled": true}),
            );
        }
        for g in golden["groups"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/groups",
                serde_json::json!({"name": g}),
            );
        }
        for c in golden["clients"].as_array().unwrap() {
            post(
                "/admin/realms/sorting/clients",
                serde_json::json!({"clientId": c}),
            );
        }
        for q in golden["queries"].as_array().unwrap() {
            let path = q["path"].as_str().unwrap();
            let key = q["key"].as_str().unwrap();
            let (status, answer) = http(p, "GET", path, &bearer(p), None);
            let answer = unchunked(&answer);
            let got: Vec<serde_json::Value> =
                serde_json::from_str::<Vec<serde_json::Value>>(&answer)
                    .unwrap_or_default()
                    .iter()
                    .map(|x| x[key].clone())
                    .collect();
            if q["order"] == "database" {
                // `select realm.id from RealmEntity realm` has no ORDER BY: SQL Server answers it from the narrowest
                // index holding the id (on MASTER_ADMIN_CLIENT, random per realm), so the oracle's order differs from
                // run to run and is the order `SELECT ID FROM REALM` returns on the same database.
                let mut sorted: Vec<String> = got
                    .iter()
                    .map(|x| x.as_str().unwrap_or("").to_owned())
                    .collect();
                let listed = sorted.clone();
                sorted.sort();
                if status as u64 != q["status"].as_u64().unwrap()
                    || serde_json::json!(sorted) != q["names"]
                {
                    failures.borrow_mut().push(format!(
                        "GET {path}: {status} {listed:?}, oracle's realms {}",
                        q["names"]
                    ));
                }
                *scan.borrow_mut() = Some((path.to_owned(), listed));
                continue;
            }
            if status as u64 != q["status"].as_u64().unwrap()
                || serde_json::Value::Array(got.clone()) != q["names"]
            {
                failures.borrow_mut().push(format!(
                    "GET {path}: {status} {got:?}, oracle {}",
                    q["names"]
                ));
            }
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    if let Some((path, listed)) = scan.into_inner() {
        let names: std::collections::HashMap<String, String> = db
            .texts("SELECT ID + '|' + NAME FROM REALM")
            .into_iter()
            .filter_map(|r| r.split_once('|').map(|(i, n)| (i.to_owned(), n.to_owned())))
            .collect();
        let scanned: Vec<String> = db
            .texts("SELECT ID FROM REALM")
            .iter()
            .map(|i| names[i].clone())
            .collect();
        if listed != scanned {
            failures.borrow_mut().push(format!(
                "GET {path}: {listed:?}, SELECT ID FROM REALM scans {scanned:?}"
            ));
        }
    }
    let failures = failures.into_inner();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A write reloads the models of the realms it touched only: after the start, which reads every model
/// table whole once, creating realms, a group, a client and a user reads no model table whole again; the scoped
/// statements (`... WHERE REALM_ID IN (@P1, ..)`) do the reloads. The statements are in the log (`org.hibernate.SQL`).
#[test]
fn a_write_reloads_only_the_realms_it_touched() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut args = db.args();
    args.push("--log-level=INFO,org.hibernate.SQL:debug".into());
    let run = run_rs_in(&args, &ADMIN, &[], &mut |p| {
        let post = |path: &str, body: &str| {
            let (status, answer) = http(p, "POST", path, &bearer(p), Some(body));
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
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    let log = run.lines();
    let statements = |table: &str, scoped: bool| {
        let from = format!("FROM [{table}]");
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

/// Concurrent requests use several connections, as Agroal's pool serves them on the oracle: with many
/// admin requests in flight (each finds its user, and the search finds users, in the database), `sys.dm_exec_sessions` shows
/// several sessions of the database that read pages while the requests ran (`logical_reads` grew). On one shared
/// connection exactly one session does.
#[test]
fn concurrent_requests_use_several_connections() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let args = db.args();
    let name = db.name.clone();
    let run = run_rs_in(&args, &ADMIN, &[], &mut |p| {
        let reads = || -> std::collections::BTreeMap<i16, i64> {
            block_on(async {
                let mut c = connect(port, Some(&name)).await;
                let rows = c
                    .simple_query(
                        "SELECT session_id, logical_reads FROM sys.dm_exec_sessions \
                         WHERE is_user_process = 1 AND database_id = DB_ID() AND session_id <> @@SPID",
                    )
                    .await
                    .unwrap()
                    .into_first_result()
                    .await
                    .unwrap();
                rows.iter()
                    .map(|r| (r.get::<i16, _>(0).unwrap(), r.get::<i64, _>(1).unwrap_or(0)))
                    .collect()
            })
        };
        let headers = bearer(p);
        let before = reads();
        let workers: Vec<_> = (0..24)
            .map(|_| {
                let headers = headers.clone();
                std::thread::spawn(move || {
                    let mut failed = Vec::new();
                    for path in [
                        "/admin/realms/master/users?username=admin",
                        "/admin/realms/master/groups",
                    ]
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
        let failed: Vec<String> = workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        let after = reads();
        let busy: Vec<i16> = after
            .iter()
            .filter(|(id, n)| **n > before.get(id).copied().unwrap_or(0))
            .map(|(id, _)| *id)
            .collect();
        assert!(
            busy.len() >= 2,
            "{} session(s) read pages under 24 concurrent requests: {busy:?} (of {} sessions: {before:?} -> {after:?})",
            busy.len(),
            after.len()
        );
        assert!(failed.is_empty(), "{failed:?}");
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
}

/// A realm's model is the same whichever reload built it (as 1366 for Oracle): the scoped reload after a
/// realm's creation and the one after a change to its columns read its rows in one order, so the clients a `PUT` of the
/// realm keeps from the first build equal the second build's (the debug check in `realm::patch` panicked here, the
/// `PUT` answering nothing). With `KEYCLOAK_RS_CHECK_SCOPED` every scoped reload is also compared with a build from the
/// whole tables.
#[test]
fn a_realm_put_keeps_the_clients_a_reload_builds() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let mut statuses = Vec::new();
    let run = run_rs_in(
        &db.args(),
        &[ADMIN[0], ADMIN[1], ("KEYCLOAK_RS_CHECK_SCOPED", "1")],
        &[],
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
                // A token per call: the admin token lives 60 s, and a debug build's checked reloads are slow.
                let (status, answer) = http(p, method, path, &bearer(p), Some(body));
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

/// `http` returns a chunked body undecoded: its chunks, joined.
fn unchunked(body: &str) -> String {
    let mut rest = body;
    let mut out = String::new();
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            return body.to_owned();
        };
        if n == 0 {
            return out;
        }
        let Some(chunk) = tail.get(..n) else {
            return body.to_owned();
        };
        out.push_str(chunk);
        rest = tail.get(n..).map_or("", |r| r.trim_start_matches("\r\n"));
    }
    body.to_owned()
}
