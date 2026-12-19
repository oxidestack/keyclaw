//! MariaDB's and MySQL's connection pool and readiness check, mirroring `tests/mssql_pool.rs` and
//! `tests/mssql_readiness.rs`.
//!
//! - `/health/ready` and `/health` follow the database as the oracle's `KeycloakReadyHealthCheck` does: the answers
//!   while the server is up, stopped and started again equal the ones recorded from Keycloak 26.5.3 on the same server
//!   (`tests/mysql/readiness-<vendor>.golden.json`, from `record-readiness.sh`'s `readiness-<vendor>.raw.txt` by
//!   `record_readiness`), `Failing since` masked;
//! - the pool is sized by `db-pool-initial-size` / `db-pool-min-size`, seen as the server's sessions on the database,
//!   and `db-pool-max-size=4` with the tables locked serves the requests that hold a connection and fails the others
//!   after Agroal's 5 s acquisition timeout, as the oracle does (`tests/mysql/pool_sizes-<vendor>.golden.json`;
//!   `KEYCLOAK_RS_RECORD=1` rewrites the cases it runs from the oracle, started in a local container that reaches the
//!   server as `host.docker.internal`).
//!
//! Opt-in: `KEYCLOAK_RS_MYSQL=1` with `KEYCLOAK_RS_MYSQL_MARIADB_PORT` / `KEYCLOAK_RS_MYSQL_MYSQL_PORT` (servers with
//! `root` / `root`, see `tests/mysql/harness.rs`). The readiness test also needs `KEYCLOAK_RS_MYSQL_STOP_<VENDOR>` and
//! `KEYCLOAK_RS_MYSQL_START_<VENDOR>`: shell commands that stop and start that server (`docker stop` / `docker start`
//! of a container published on the same port). Without them `cargo test` returns at once. Run with `--test-threads=1`.

#[path = "mysql/harness.rs"]
mod harness;
mod postgres_support;

use harness::*;
use mysql_async::prelude::Queryable;
use postgres_support::*;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const ORACLE_CONTAINER: &str = "kc1255-oracle";

fn manifest_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn recording() -> bool {
    std::env::var_os("KEYCLOAK_RS_RECORD").is_some()
}

fn sh(command: &str) -> (bool, String) {
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .output()
        .expect("sh");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn shell(var: &str) {
    let command = std::env::var(var).unwrap_or_else(|_| panic!("{var} (see the header)"));
    let (ok, text) = sh(&command);
    assert!(ok, "{var} failed: {text}");
}

/// The server's sessions on `db`, the test's own (no database selected) left out.
fn sessions(db: &Db) -> usize {
    block_on(async {
        let mut c = connect(db.target.port, None).await;
        let n: Option<i64> = c
            .exec_first(
                "SELECT COUNT(*) FROM information_schema.processlist WHERE db = ?",
                (db.name.as_str(),),
            )
            .await
            .unwrap();
        n.unwrap_or(0) as usize
    })
}

/// The oracle's `start-dev` on `db` with `extra`, in a local container that reaches the server as
/// `host.docker.internal`; calls `during` with its HTTP port once it listens, then removes it.
fn oracle_run(db: &Db, extra: &[&str], during: &mut dyn FnMut(u16)) {
    let image = std::env::var("KEYCLOAK_RS_MYSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let vendor = db.target.vendor;
    let http = 28085u16;
    let name = format!("{ORACLE_CONTAINER}-{vendor}");
    let _ = sh(&format!("docker rm -f -v {name} >/dev/null 2>&1"));
    let url = format!(
        "jdbc:{vendor}://host.docker.internal:{}/{}",
        db.target.port, db.name
    );
    let run = format!(
        "docker run -d --name {name} -p 127.0.0.1:{http}:8080 -e KC_DB={vendor} -e 'KC_DB_URL={url}' \
         -e KC_DB_USERNAME=root -e KC_DB_PASSWORD=root -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
         -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin {image} start-dev --db={vendor} {}",
        extra.join(" ")
    );
    let (ok, text) = sh(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = Instant::now() + Duration::from_secs(900);
    loop {
        let (_, logs) = sh(&format!("docker logs {name} 2>&1"));
        if logs.contains("Listening on") {
            break;
        }
        let (_, running) = sh(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {name}"
        ));
        assert!(running.trim() == "true", "the oracle exited:\n{logs}");
        assert!(
            Instant::now() < deadline,
            "the oracle did not start:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    during(http);
    let _ = sh(&format!("docker rm -f -v {name} >/dev/null 2>&1"));
}

// ---------------------------------------------------------------------------------------------------------------
// Readiness

/// One management request: the raw answer and how long it took.
fn management_request(
    port: u16,
    method: &str,
    path: &str,
    timeout: Duration,
) -> (String, Duration) {
    use std::io::{Read, Write};
    let started = Instant::now();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(timeout)).unwrap();
    let head = format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().ok())?
                })
                .unwrap_or(0);
            if method == "HEAD" || body.len() >= length {
                break;
            }
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    }
    (
        String::from_utf8_lossy(&raw).into_owned(),
        started.elapsed(),
    )
}

/// An answer as compared: the status line, the headers (content length as `{{length}}`), the body with `Failing since`
/// masked (checked to be a `yyyy-MM-dd HH:mm:ss,SSS`).
fn summary(raw: &str) -> Value {
    let raw = raw.replace("\r\n", "\n");
    let (head, body) = raw.split_once("\n\n").unwrap_or((&raw, ""));
    let mut lines = head.lines();
    let status = lines.next().unwrap_or("").trim().to_owned();
    let headers: Vec<Value> = lines
        .map(|line| {
            let (name, value) = line.split_once(": ").unwrap_or((line, ""));
            if name.eq_ignore_ascii_case("content-length") {
                json!([name, "{{length}}"])
            } else {
                json!([name, value])
            }
        })
        .collect();
    let mut body: Value = if body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body.trim()).unwrap_or_else(|e| panic!("{e}: {raw}"))
    };
    if let Some(checks) = body["checks"].as_array_mut() {
        let shape = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}$").unwrap();
        for check in checks.iter_mut() {
            if let Some(since) = check["data"]["Failing since"].as_str() {
                assert!(shape.is_match(since), "{raw}");
                check["data"]["Failing since"] = json!("{{since}}");
            }
        }
    }
    json!({ "status": status, "headers": headers, "body": body })
}

fn readiness_golden_path(vendor: &str) -> std::path::PathBuf {
    manifest_dir().join(format!("tests/mysql/readiness-{vendor}.golden.json"))
}

/// Turns `readiness-<vendor>.raw.txt` (`record-readiness.sh`) into the golden: `[{phase, request, answer}]`, the
/// warm-up probe dropped. `KEYCLOAK_RS_MYSQL_READINESS_RAW=<file>` and `KEYCLOAK_RS_MYSQL_READINESS_VENDOR`.
#[test]
fn record_readiness() {
    let Ok(path) = std::env::var("KEYCLOAK_RS_MYSQL_READINESS_RAW") else {
        return;
    };
    let vendor = std::env::var("KEYCLOAK_RS_MYSQL_READINESS_VENDOR").expect("..._VENDOR");
    let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
    let mut steps = Vec::new();
    for block in text
        .split("@@ ")
        .filter(|b| !b.trim().is_empty() && !b.starts_with("took"))
    {
        let (title, rest) = block.split_once('\n').unwrap();
        let rest = rest.split("\n@@ took").next().unwrap_or("");
        let mut words: Vec<&str> = title.split_whitespace().collect();
        let path = words.pop().unwrap();
        let method = words.pop().unwrap();
        let phase = words.join(" ");
        if phase.contains("warm-up") {
            continue;
        }
        steps.push(json!({
            "phase": phase, "request": format!("{method} {path}"), "answer": summary(rest),
        }));
    }
    std::fs::write(
        readiness_golden_path(&vendor),
        serde_json::to_string_pretty(&steps).unwrap() + "\n",
    )
    .unwrap();
}

fn readiness(vendor: &'static str) {
    let Some(target) = port(vendor) else { return };
    let upper = vendor.to_uppercase();
    let (stop, start) = (
        format!("KEYCLOAK_RS_MYSQL_STOP_{upper}"),
        format!("KEYCLOAK_RS_MYSQL_START_{upper}"),
    );
    if std::env::var_os(&stop).is_none() {
        return;
    }
    let golden: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(readiness_golden_path(vendor))
            .expect("the readiness golden (record-readiness.sh)"),
    )
    .unwrap();
    let db = Db::new(target);
    let mut failures: Vec<String> = Vec::new();
    let mut args = db.args();
    args.extend(
        [
            "--health-enabled=true",
            "--metrics-enabled=true",
            "--cache=local",
        ]
        .map(str::to_owned),
    );
    let env = [
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
    ];
    let run = run_rs_ports(&args, &env, &[], &mut |_, management| {
        assert_ne!(management, 0, "no management interface");
        let short = Duration::from_secs(60);
        let _ = management_request(management, "GET", "/health/ready", short);
        let check = |phase: &str, step: &Value, failures: &mut Vec<String>| {
            let request = step["request"].as_str().unwrap();
            let (method, path) = request.split_once(' ').unwrap();
            let (raw, took) = management_request(management, method, path, short);
            let got = summary(&raw);
            if got != step["answer"] {
                failures.push(format!(
                    "{phase} {request} ({:.1} s): got {got}, oracle {}",
                    took.as_secs_f64(),
                    step["answer"]
                ));
            }
        };
        for step in golden.iter().filter(|s| s["phase"] == "up") {
            check("up", step, &mut failures);
        }
        shell(&stop);
        for step in golden.iter().filter(|s| s["phase"] == "stopped") {
            check("stopped", step, &mut failures);
        }
        shell(&start);
        // Wait (bounded) for the server to accept again, then for the first UP.
        let back = Instant::now();
        loop {
            let (raw, _) = management_request(management, "GET", "/health/ready", short);
            if raw.starts_with("HTTP/1.1 200") || back.elapsed() > Duration::from_secs(90) {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let last = golden
            .iter()
            .rev()
            .find(|s| s["phase"] == "started again")
            .unwrap();
        check("started again", last, &mut failures);
        if let Some(step) = golden
            .iter()
            .rev()
            .find(|s| s["request"] == "GET /health" && s["phase"] == "started again")
        {
            check("started again", step, &mut failures);
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The readiness answers while MariaDB is up, stopped and started again equal the oracle's.
#[test]
fn mariadb_readiness_follows_the_database_as_the_oracle() {
    readiness("mariadb");
}

/// The same on MySQL.
#[test]
fn mysql_readiness_follows_the_database_as_the_oracle() {
    readiness("mysql");
}

// ---------------------------------------------------------------------------------------------------------------
// Pool

/// The case's options on top of the connection options, and whether it locks the tables while it loads the server.
type PoolCase = (&'static str, &'static [&'static str], bool);

const POOL_CASES: [PoolCase; 2] = [
    ("min-size 7", &["--db-pool-min-size=7"], false),
    ("initial-size 9", &["--db-pool-initial-size=9"], false),
];
const EXHAUSTED_POOL_CASES: [PoolCase; 1] =
    [("max-size 4, exhausted", &["--db-pool-max-size=4"], true)];

fn golden_path(vendor: &str) -> std::path::PathBuf {
    manifest_dir().join(format!("tests/mysql/pool_sizes-{vendor}.golden.json"))
}

fn outcome(db: &Db, port: u16, initial: Option<usize>, lock: bool) -> Value {
    std::thread::sleep(Duration::from_secs(5));
    let idle = sessions(db);
    let mut outcome = serde_json::Map::new();
    match initial {
        Some(n) => outcome.insert(format!("idle at least {n}"), Value::Bool(idle >= n)),
        None => outcome.insert("idle".into(), idle.into()),
    };
    if !lock {
        return Value::Object(outcome);
    }
    let form = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let (status, body) = http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &form,
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    );
    assert_eq!(status, 200, "{body}");
    let token: Value = serde_json::from_str(&body).unwrap();
    let headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", token["access_token"].as_str().unwrap()),
        ),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ];
    let (waiting, answers) = std::thread::scope(|s| {
        // The holder: the tables the request reads and writes locked for 15 s on a connection of its own.
        let holder = s.spawn(|| {
            block_on(async {
                let mut c = connect(db.target.port, Some(&db.name)).await;
                c.query_drop("LOCK TABLES REALM WRITE, USER_ENTITY WRITE, CLIENT WRITE")
                    .await
                    .unwrap();
                c.query_drop("DO SLEEP(15)").await.unwrap();
                c.query_drop("UNLOCK TABLES").await.unwrap();
            })
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let held = block_on(async {
                let mut c = connect(db.target.port, None).await;
                let n: Option<i64> = c
                    .exec_first(
                        "SELECT COUNT(*) FROM information_schema.processlist WHERE db = ? \
                         AND info LIKE 'DO SLEEP%'",
                        (db.name.as_str(),),
                    )
                    .await
                    .unwrap();
                n.unwrap_or(0)
            });
            if held > 0 {
                break;
            }
            assert!(Instant::now() < deadline, "the lock was not taken");
            std::thread::sleep(Duration::from_millis(100));
        }
        let creators: Vec<_> = (0..8)
            .map(|i| {
                let headers = headers.clone();
                s.spawn(move || {
                    let started = Instant::now();
                    let (status, body) = http(
                        port,
                        "POST",
                        "/admin/realms",
                        &headers,
                        Some(&format!("{{\"realm\":\"pooled{i}\",\"enabled\":true}}")),
                    );
                    let took = started.elapsed().as_secs_f64();
                    let latency = if took < 3.0 {
                        "prompt"
                    } else if took < 10.0 {
                        "acquisition timeout"
                    } else {
                        "after the lock"
                    };
                    json!({"status": status, "body": body, "latency": latency})
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(9));
        let waiting = sessions(db);
        let mut answers: Vec<Value> = creators.into_iter().map(|c| c.join().unwrap()).collect();
        answers.sort_by_key(|a| a.to_string());
        holder.join().unwrap();
        (waiting, answers)
    });
    outcome.insert("connections while locked".into(), waiting.into());
    outcome.insert("answers".into(), Value::Array(answers));
    Value::Object(outcome)
}

fn pool_cases(vendor: &'static str, cases: &[PoolCase]) {
    let Some(target) = port(vendor) else { return };
    let mut outcomes = serde_json::Map::new();
    for (name, args, lock) in cases {
        let db = Db::new(target);
        let initial = args
            .iter()
            .find_map(|a| a.strip_prefix("--db-pool-initial-size="))
            .map(|n| n.parse().unwrap());
        let mut got = Value::Null;
        if recording() {
            oracle_run(&db, args, &mut |http| {
                got = outcome(&db, http, initial, *lock)
            });
        } else {
            let mut all = db.args();
            all.extend(args.iter().map(|a| a.to_string()));
            let admin = [
                ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
                ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
            ];
            let run = run_rs_in(&all, &admin, &[], &mut |http| {
                got = outcome(&db, http, initial, *lock)
            });
            assert!(run.started, "{run:?}");
        }
        outcomes.insert(name.to_string(), got);
    }
    let path = golden_path(vendor);
    let mut golden: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| Value::Object(Default::default()));
    if recording() {
        golden.as_object_mut().unwrap().extend(outcomes);
        std::fs::write(&path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
        return;
    }
    for (name, _, _) in cases {
        assert_eq!(outcomes[*name], golden[*name], "case {name}");
    }
}

/// The store's pool is sized by `db-pool-initial-size` and `db-pool-min-size` as Agroal's is on the oracle, seen as the
/// server's sessions on the database.
#[test]
fn mariadb_pool_sizes_follow_the_db_pool_options_as_the_oracle() {
    pool_cases("mariadb", &POOL_CASES);
}

#[test]
fn mysql_pool_sizes_follow_the_db_pool_options_as_the_oracle() {
    pool_cases("mysql", &POOL_CASES);
}

/// With `db-pool-max-size=4` the oracle never has more than four sessions, serves the requests that hold theirs and
/// fails the others after Agroal's 5 s acquisition timeout with its 500.
#[test]
fn mariadb_an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle() {
    pool_cases("mariadb", &EXHAUSTED_POOL_CASES);
}

#[test]
fn mysql_an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle() {
    pool_cases("mysql", &EXHAUSTED_POOL_CASES);
}
