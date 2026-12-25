//! Realms served from MariaDB and MySQL: `start` against a throwaway `mariadb:11.8` / `mysql:8.4`
//! keeps the master realm and the realms the admin API creates in the database, so a restarted keyclaw serves them,
//! as Keycloak does. The database is the store: two keyclaw nodes on one database read each other's
//! writes.
//!
//! Opt-in (needs Docker): `KEYCLOAK_RS_MYSQL=1 cargo test --test mysql_store -- --test-threads=1`; plain `cargo test`
//! returns at once.

mod postgres_support;

use postgres_support::*;
use std::process::Command;
use std::time::{Duration, Instant};

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_MYSQL").is_some()
}

const MARIADB_IMAGE: &str = "mirror.gcr.io/mariadb:11.8";
const MYSQL_IMAGE: &str = "mirror.gcr.io/mysql:8.4";

struct Server {
    _guard: Container,
    name: String,
    vendor: &'static str,
    port: u16,
}

impl Server {
    fn start(vendor: &'static str) -> Server {
        let name = format!(
            "keycloak-rs-1186-t-{vendor}-{}-{}",
            std::process::id(),
            free_port()
        );
        let guard = Container::named(name.clone());
        let (image, prefix) = if vendor == "mariadb" {
            (MARIADB_IMAGE, "MARIADB")
        } else {
            (MYSQL_IMAGE, "MYSQL")
        };
        let env: Vec<String> = [
            ("ROOT_PASSWORD", "root"),
            ("DATABASE", "test"),
            ("USER", "test"),
            ("PASSWORD", "test"),
        ]
        .iter()
        .map(|(k, v)| format!("{prefix}_{k}={v}"))
        .collect();
        let mut args = vec!["run", "-d", "--name", &name, "-p", "127.0.0.1::3306"];
        for e in &env {
            args.extend(["-e", e.as_str()]);
        }
        args.push(image);
        let out = docker(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let port: u16 = String::from_utf8_lossy(&docker(&["port", &name, "3306/tcp"]).stdout)
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("published port");
        let server = Server {
            _guard: guard,
            name,
            vendor,
            port,
        };
        let started = Instant::now();
        let deadline = started + Duration::from_secs(180);
        // The image's init server listens on a socket only; TCP answers once the real one is up.
        loop {
            let probe = server.sql_raw("SELECT 1");
            if probe.status.success() {
                break;
            }
            if Instant::now() >= deadline {
                database_not_ready(&server.name, vendor, started, Some(&probe));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        server
    }

    fn sql_raw(&self, sql: &str) -> std::process::Output {
        let client = if self.vendor == "mariadb" {
            "mariadb"
        } else {
            "mysql"
        };
        Command::new("docker")
            .args([
                "exec",
                &self.name,
                client,
                "-uroot",
                "-proot",
                "-h127.0.0.1",
                "-N",
                "-B",
                "test",
                "-e",
                sql,
            ])
            .output()
            .expect("docker exec")
    }

    fn sql(&self, sql: &str) -> String {
        let out = self.sql_raw(sql);
        assert!(
            out.status.success(),
            "{sql}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn args(&self) -> Vec<String> {
        vec![
            format!("--db={}", self.vendor),
            format!(
                "--db-url=jdbc:{}://127.0.0.1:{}/test",
                self.vendor, self.port
            ),
            "--db-username=test".into(),
            "--db-password=test".into(),
        ]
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

/// A realm created over the admin API, then keyclaw restarted on the same database: the realm is served again, and its
/// row is in the database.
fn a_created_realm_survives_a_restart(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let server = Server::start(vendor);
    let mut created = None;
    let first = run_rs_in(&server.args(), &ADMIN, &[], &mut |port| {
        let (status, body) = http(
            port,
            "POST",
            "/admin/realms",
            &bearer(port),
            Some(r#"{"realm":"survivor","enabled":true,"displayName":"Survivor"}"#),
        );
        created = Some((status, body));
    });
    assert!(first.started, "first start: {}", first.lines().join("\n"));
    let (status, body) = created.expect("the first start served");
    assert_eq!(status, 201, "create realm: {body}");
    assert_eq!(
        server.sql("SELECT NAME FROM REALM ORDER BY NAME"),
        "master\nsurvivor",
        "the realms are rows of the database"
    );
    let mut served = None;
    // No bootstrap admin on the second start: the admin user must come back from the database too.
    let second = run_rs_in(&server.args(), &[], &[], &mut |port| {
        let (status, body) = http(port, "GET", "/admin/realms/survivor", &bearer(port), None);
        served = Some((status, body));
    });
    assert!(
        second.started,
        "second start: {}",
        second.lines().join("\n")
    );
    let (status, body) = served.expect("the second start served");
    assert_eq!(status, 200, "the realm after a restart: {body}");
    let realm: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(realm["realm"], "survivor");
    assert_eq!(realm["displayName"], "Survivor");
    assert_eq!(realm["enabled"], true);
    assert!(
        !second
            .lines()
            .iter()
            .any(|l| l.contains("Initializing master realm")),
        "the second start found its master realm: {}",
        second.lines().join("\n")
    );
}

#[test]
fn mariadb_a_created_realm_survives_a_restart() {
    a_created_realm_survives_a_restart("mariadb");
}

#[test]
fn mysql_a_created_realm_survives_a_restart() {
    a_created_realm_survives_a_restart("mysql");
}

/// Two keyclaw nodes on one database: a user one node creates is read by the other at once, because every
/// read goes to the database, as Keycloak's JPA store reads it. (A realm's own configuration is kept in each node's
/// read model and reloaded on that node's writes, as on PostgreSQL; across nodes that needs the cluster's
/// invalidation, M7.)
fn two_nodes_read_each_others_writes(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let server = Server::start(vendor);
    let mut seen = None;
    let first = run_rs_in(&server.args(), &ADMIN, &[], &mut |a| {
        let second = run_rs_in(&server.args(), &[], &[], &mut |b| {
            let (status, body) = http(
                a,
                "POST",
                "/admin/realms/master/users",
                &bearer(a),
                Some(r#"{"username":"shared-user","enabled":true,"firstName":"Shared"}"#),
            );
            assert_eq!(status, 201, "create the user on the first node: {body}");
            seen = Some(http(
                b,
                "GET",
                "/admin/realms/master/users?username=shared-user&exact=true",
                &bearer(b),
                None,
            ));
        });
        assert!(second.started, "second node: {}", second.lines().join("\n"));
    });
    assert!(first.started, "first node: {}", first.lines().join("\n"));
    let (status, body) = seen.expect("both nodes served");
    assert_eq!(status, 200, "users on the second node: {body}");
    let users: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = users
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|u| u["username"].as_str())
        .collect();
    assert_eq!(
        names,
        ["shared-user"],
        "the second node reads the first node's user: {body}"
    );
}

#[test]
fn mariadb_two_nodes_read_each_others_writes() {
    two_nodes_read_each_others_writes("mariadb");
}

#[test]
fn mysql_two_nodes_read_each_others_writes() {
    two_nodes_read_each_others_writes("mysql");
}

/// Two first starts at once on an empty database: the `KEYCLOAK_BOOT` lock makes the second wait for the
/// first's master realm and find it, instead of both creating it (the realm name is unique: the loser would fail).
fn two_simultaneous_first_starts_create_one_master_realm(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let server = Server::start(vendor);
    let args = server.args();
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
        server.sql("SELECT NAME FROM REALM ORDER BY NAME"),
        "master",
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

#[test]
fn mariadb_two_simultaneous_first_starts_create_one_master_realm() {
    two_simultaneous_first_starts_create_one_master_realm("mariadb");
}

#[test]
fn mysql_two_simultaneous_first_starts_create_one_master_realm() {
    two_simultaneous_first_starts_create_one_master_realm("mysql");
}

/// Duplicate creates answer as the oracle does on these vendors (`tests/mysql/duplicates.golden.json`, recorded from
/// Keycloak 26.5.3 on mariadb:11.8 and mysql:8.4): the conflict answers, and a partial import that meets MySQL's
/// errno 1062 logs the driver's `Caused by:` text.
fn duplicate_creates_answer_as_the_oracle_does(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("mysql/duplicates.golden.json")).unwrap();
    let server = Server::start(vendor);
    let mut failures: Vec<String> = Vec::new();
    let run = run_rs_in(&server.args(), &ADMIN, &[], &mut |port| {
        let post = |path: &str, body: &serde_json::Value| {
            let (status, answer) = http(port, "POST", path, &bearer(port), Some(&body.to_string()));
            (status, answer)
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
    let realm_id = server.sql("SELECT ID FROM REALM WHERE NAME = 'master'");
    let log = run.lines().join("\n");
    for (kind, template) in golden["partial_import"]["caused_by"][vendor]
        .as_object()
        .unwrap()
    {
        let template = template.as_str().unwrap().replace("<realm>", &realm_id);
        let (before, after) = template
            .split_once("<id>")
            .map_or((template.as_str(), ""), |p| p);
        let found = log.lines().any(|l| {
            l.strip_prefix("Caused by: ").is_some_and(|rest| {
                rest.starts_with(before)
                    && rest.ends_with(after)
                    && rest.len() >= before.len() + after.len()
            })
        });
        assert!(
            found,
            "{kind}: no `Caused by: {template}` in the log:\n{log}"
        );
    }
}

#[test]
fn mariadb_duplicate_creates_answer_as_the_oracle_does() {
    duplicate_creates_answer_as_the_oracle_does("mariadb");
}

#[test]
fn mysql_duplicate_creates_answer_as_the_oracle_does() {
    duplicate_creates_answer_as_the_oracle_does("mysql");
}

/// A chunked answer's body with its framing taken off (`http` hands the raw bytes back); a body that does not start
/// with a chunk size is returned as it is.
fn dechunked(body: &str) -> String {
    let mut rest = body;
    let mut out = String::new();
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.trim(), 16) else {
            return body.to_owned();
        };
        if n == 0 {
            break;
        }
        out.push_str(&tail[..n]);
        rest = tail[n..].trim_start_matches("\r\n");
    }
    out
}

/// `GET /admin/realms` lists realms in the order of `select realm.id from RealmEntity realm`, which has no `ORDER BY`
/// and which both vendors answer from the narrowest index holding `ID`, `IDX_REALM_MASTER_ADM_CLI`: the realms in the
/// order of their `MASTER_ADMIN_CLIENT` (`tests/mysql/realm-order-<vendor>.golden.json`, recorded from Keycloak 26.5.3
/// on mariadb:11.8 and mysql:8.4 by `tests/mysql/record-realm-order.sh`). Names that sort differently by name and by
/// creation order, and a restart (the model is then loaded whole), make a sorted answer fail.
fn realms_are_listed_in_the_oracles_order(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let golden: serde_json::Value = serde_json::from_str(if vendor == "mariadb" {
        include_str!("mysql/realm-order-mariadb.golden.json")
    } else {
        include_str!("mysql/realm-order-mysql.golden.json")
    })
    .unwrap();
    assert_eq!(golden["order"], "master_admin_client");
    assert_eq!(golden["matches"], true);
    let server = Server::start(vendor);
    let names = ["realm-c", "Realm-B", "realm-a", "Zeta", "alpha"];
    let listed = |port: u16| -> Vec<String> {
        let (status, body) = http(port, "GET", "/admin/realms", &bearer(port), None);
        assert_eq!(status, 200, "list realms: {body}");
        let body = dechunked(&body);
        let list: Vec<serde_json::Value> =
            serde_json::from_str(&body).unwrap_or_else(|e| panic!("list realms: {e}: {body}"));
        list.iter()
            .map(|r| r["realm"].as_str().unwrap().to_owned())
            .collect()
    };
    let index_order = |server: &Server| -> Vec<String> {
        server
            .sql("SELECT NAME FROM REALM ORDER BY MASTER_ADMIN_CLIENT")
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let mut failures: Vec<String> = Vec::new();
    let first = run_rs_in(&server.args(), &ADMIN, &[], &mut |port| {
        for name in names {
            let body = serde_json::json!({"realm": name, "enabled": true}).to_string();
            let (status, answer) = http(port, "POST", "/admin/realms", &bearer(port), Some(&body));
            if status != 201 {
                failures.push(format!("create {name}: {status} {answer}"));
            }
        }
        let (got, want) = (listed(port), index_order(&server));
        if got != want {
            failures.push(format!(
                "after the creates: {got:?}, the index order {want:?}"
            ));
        }
        // A write to one realm keeps the order.
        let (status, answer) = http(
            port,
            "PUT",
            "/admin/realms/Zeta",
            &bearer(port),
            Some(r#"{"displayName":"Z"}"#),
        );
        if status != 204 {
            failures.push(format!("PUT Zeta: {status} {answer}"));
        }
        let (got, want) = (listed(port), index_order(&server));
        if got != want {
            failures.push(format!("after a write: {got:?}, the index order {want:?}"));
        }
    });
    assert!(first.started, "first start: {}", first.lines().join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let mut restarted: Vec<String> = Vec::new();
    let second = run_rs_in(&server.args(), &[], &[], &mut |port| {
        restarted = listed(port);
    });
    assert!(
        second.started,
        "second start: {}",
        second.lines().join("\n")
    );
    assert_eq!(restarted, index_order(&server), "after a restart");
    // The scan is the oracle's: the same index.
    let explain = server.sql("EXPLAIN SELECT ID FROM REALM");
    assert!(
        explain.contains(golden["index"].as_str().unwrap()),
        "EXPLAIN SELECT ID FROM REALM: {explain}"
    );
}

#[test]
fn mariadb_realms_are_listed_in_the_oracles_order() {
    realms_are_listed_in_the_oracles_order("mariadb");
}

#[test]
fn mysql_realms_are_listed_in_the_oracles_order() {
    realms_are_listed_in_the_oracles_order("mysql");
}

/// A write to one realm reloads that realm's rows only, not every realm's: the server's statement log (`general_log`)
/// shows `REALM_ID IN (...)` reads of the model tables and no whole-table `SELECT ... FROM CLIENT`.
fn a_write_reloads_only_the_realms_it_touched(vendor: &'static str) {
    if !enabled() {
        return;
    }
    let server = Server::start(vendor);
    let mut failures: Vec<String> = Vec::new();
    let mut scoped = 0usize;
    let run = run_rs_in(&server.args(), &ADMIN, &[], &mut |port| {
        for name in ["one", "two"] {
            let body = serde_json::json!({"realm": name, "enabled": true}).to_string();
            let (status, answer) = http(port, "POST", "/admin/realms", &bearer(port), Some(&body));
            if status != 201 {
                failures.push(format!("create {name}: {status} {answer}"));
            }
        }
        server.sql("SET GLOBAL log_output = 'TABLE'");
        server.sql("SET GLOBAL general_log = 'ON'");
        server.sql("TRUNCATE mysql.general_log");
        let (status, answer) = http(
            port,
            "PUT",
            "/admin/realms/one",
            &bearer(port),
            Some(r#"{"displayName":"One"}"#),
        );
        if status != 204 {
            failures.push(format!("PUT one: {status} {answer}"));
        }
        server.sql("SET GLOBAL general_log = 'OFF'");
        let log = server.sql(
            "SELECT CONVERT(argument USING utf8mb4) FROM mysql.general_log WHERE command_type = 'Query' OR command_type = 'Execute'",
        );
        for line in log.lines() {
            let l = line.to_ascii_uppercase();
            if l.starts_with("SELECT") && l.contains(" FROM `CLIENT`") {
                if l.contains("REALM_ID IN (") {
                    scoped += 1;
                } else if !l.contains(" WHERE ") {
                    failures.push(format!("a whole-table read after a write: {line}"));
                }
            }
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(scoped > 0, "no scoped read of CLIENT in the statement log");
}

#[test]
fn mariadb_a_write_reloads_only_the_realms_it_touched() {
    a_write_reloads_only_the_realms_it_touched("mariadb");
}

#[test]
fn mysql_a_write_reloads_only_the_realms_it_touched() {
    a_write_reloads_only_the_realms_it_touched("mysql");
}
