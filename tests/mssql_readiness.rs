//! SQL Server's readiness check and connection pool.
//!
//! - `/health/ready` and `/health` follow the database as the oracle's `KeycloakReadyHealthCheck` does: the answers
//!   while SQL Server is up, stopped and started again equal the ones recorded from Keycloak 26.5.3 on the same SQL
//!   Server 2022 (`tests/mssql/readiness.golden.json`, from `record-readiness.sh`'s `readiness.raw.txt` by
//!   `record_readiness`), `Failing since` masked;
//! - the pool opens the `db-pool-initial-size` connections at the start: that many more sessions of the login are in
//!   `sys.dm_exec_sessions`.
//!
//! Opt-in: `KEYCLOAK_RS_MSSQL=1` and `KEYCLOAK_RS_MSSQL_PORT` (a SQL Server 2022 with `sa` / `Kc_Passw0rd!x` on
//! 127.0.0.1, reached through `ssh -L` from a dc-pool stand: `mssql/server` has no arm64 image). The readiness test
//! also needs `KEYCLOAK_RS_MSSQL_STOP` and `KEYCLOAK_RS_MSSQL_START`: shell commands that stop and start that server.
//! Without them `cargo test` returns at once. Run with `--test-threads=1`.

mod postgres_support;

use postgres_support::*;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";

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

fn texts(port: u16, sql: &str) -> Vec<String> {
    block_on(async {
        let mut c = connect(port, None).await;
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

struct Db {
    port: u16,
    name: String,
}

impl Db {
    fn new(port: u16, tag: &str) -> Db {
        let name = format!("kc1297_{tag}_{}", std::process::id());
        texts(port, &format!("CREATE DATABASE {name}; SELECT 'ok'"));
        Db { port, name }
    }

    fn args(&self, extra: &[&str]) -> Vec<String> {
        let mut args = vec![
            "--db=mssql".to_owned(),
            format!(
                "--db-url=jdbc:sqlserver://127.0.0.1:{};databaseName={};encrypt=false",
                self.port, self.name
            ),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let (port, name) = (self.port, self.name.clone());
        let _ = std::panic::catch_unwind(|| {
            texts(
                port,
                &format!(
                    "ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name}; SELECT 'ok'"
                ),
            )
        });
    }
}

fn manifest_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// One management request: the raw answer and how long it took (the answer ends at its length, a HEAD answer at its head).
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
/// masked (checked to be a recent `yyyy-MM-dd HH:mm:ss,SSS`) and the cluster check of later tickets dropped
/// (`docs/divergences.md`, M7: `start-dev` has `cache=local`, so there is none).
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

/// Turns `readiness.raw.txt` (`record-readiness.sh`) into the golden: `[{phase, request, answer}]`, the warm-up probe
/// dropped.
#[test]
fn record_readiness() {
    let Ok(path) = std::env::var("KEYCLOAK_RS_MSSQL_READINESS_RAW") else {
        return;
    };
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
        // `curl -I` answers a HEAD without a body.
        steps.push(json!({
            "phase": phase, "request": format!("{method} {path}"), "answer": summary(rest),
        }));
    }
    let out = manifest_dir().join("tests/mssql/readiness.golden.json");
    std::fs::write(out, serde_json::to_string_pretty(&steps).unwrap() + "\n").unwrap();
}

fn shell(var: &str) {
    let command = std::env::var(var).unwrap_or_else(|_| panic!("{var} (see the header)"));
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .status()
        .unwrap();
    assert!(status.success(), "{var} failed");
}

/// The readiness answers while SQL Server is up, stopped and started again equal the oracle's.
#[test]
fn readiness_follows_the_database_as_the_oracle() {
    let Some(port) = port() else { return };
    if std::env::var_os("KEYCLOAK_RS_MSSQL_STOP").is_none() {
        return;
    }
    let golden: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/readiness.golden.json"))
            .expect("tests/mssql/readiness.golden.json (record-readiness.sh)"),
    )
    .unwrap();
    let db = Db::new(port, "ready");
    let mut failures: Vec<String> = Vec::new();
    let args = db.args(&[
        "--health-enabled=true",
        "--metrics-enabled=true",
        "--cache=local",
    ]);
    let env = [
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
    ];
    let run = run_rs_ports(&args, &env, &[], &mut |_, management| {
        assert_ne!(management, 0, "no management interface");
        let short = Duration::from_secs(60);
        let _ = management_request(management, "GET", "/health/ready", short);
        let mut check = |phase: &str, step: &Value, failures: &mut Vec<String>| {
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
        shell("KEYCLOAK_RS_MSSQL_STOP");
        for step in golden.iter().filter(|s| s["phase"] == "stopped") {
            check("stopped", step, &mut failures);
        }
        shell("KEYCLOAK_RS_MSSQL_START");
        // The oracle's recovery is the last probe of its phase; the first probe after the server accepts again must
        // not be later than the oracle's, so wait (bounded) for the first UP, then compare the rest.
        let back = Instant::now();
        loop {
            let (raw, _) = management_request(management, "GET", "/health/ready", short);
            if raw.starts_with("HTTP/1.1 200") || back.elapsed() > Duration::from_secs(60) {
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
        let health = golden
            .iter()
            .rev()
            .find(|s| s["request"] == "GET /health" && s["phase"] == "started again");
        if let Some(step) = health {
            check("started again", step, &mut failures);
        }
    });
    assert!(run.started, "start: {}", run.lines().join("\n"));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `db-pool-initial-size=3`: the pool opens its connections when the server starts, so the login has more sessions
/// than the store's own (`sys.dm_exec_sessions`).
#[test]
fn the_pool_opens_its_initial_connections() {
    let Some(port) = port() else { return };
    let db = Db::new(port, "pool");
    let count = |sizes: &[&str]| {
        let mut sessions = 0usize;
        let args = db.args(sizes);
        let env = [
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ];
        let run = run_rs_in(&args, &env, &[], &mut |_| {
            sessions = texts(
                port,
                &format!(
                    "SELECT CAST(COUNT(*) AS varchar(10)) FROM sys.dm_exec_sessions s JOIN sys.databases d ON d.database_id = s.database_id WHERE s.is_user_process = 1 AND d.name = '{}'",
                    db.name
                ),
            )[0]
            .parse()
            .unwrap();
        });
        assert!(run.started, "start: {}", run.lines().join("\n"));
        sessions
    };
    let one = count(&["--db-pool-initial-size=1", "--db-pool-min-size=1"]);
    let five = count(&["--db-pool-initial-size=5", "--db-pool-min-size=5"]);
    // The boot leaves two connections in the oracle's pool whatever the sizes (tests/mssql_pool.rs), so a
    // size of 1 shows 2 sessions and a size of 5 shows 5.
    assert!(
        five >= 5 && one <= 2,
        "sessions with initial-size 5: {five}, with 1: {one}"
    );
}
