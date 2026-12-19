//! SQL Server's connection pool sizes and exhaustion, mirroring tests/postgres.rs's
//! `pool_sizes_follow_the_db_pool_options_as_the_oracle` and `an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle`.
//!
//! Each case starts the oracle (Keycloak 26.5.3 `start-dev --db=mssql`, host network, in a container on the stand) or
//! keyclaw on a fresh database of one SQL Server 2022 and records what the server sees: the sessions of the login on
//! that database once the server has settled (`sys.dm_exec_sessions`, the test's own left out by program name); with
//! `lock`, eight concurrent realm creations while `REALM`, `USER_ENTITY` and `CLIENT` are locked exclusively for
//! 15 s: the sessions while they wait and each answer's status, body and latency class. The oracle's outcomes are
//! `tests/mssql/pool_sizes.golden.json`; `KEYCLOAK_RS_RECORD=1` rewrites the cases it runs from the oracle.
//!
//! Opt-in and stand-local: run ON the dc-pool stand (docker, SQL Server 2022 on 127.0.0.1:1433, native amd64 build):
//! `KEYCLOAK_RS_MSSQL=1 KEYCLOAK_RS_MSSQL_PORT=1433`. Without them `cargo test` returns at once. `--test-threads=1`.

mod postgres_support;

use postgres_support::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";
const ORACLE: &str = "kc1365-oracle";
const TEST_APP: &str = "kc1365-test";
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn recording() -> bool {
    std::env::var_os("KEYCLOAK_RS_RECORD").is_some()
}

fn enabled() -> Option<u16> {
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
    config.application_name(TEST_APP);
    if let Some(d) = database {
        config.database(d);
    }
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    Client::connect(config, tcp.compat_write()).await.unwrap()
}

struct Db {
    port: u16,
    name: String,
}

impl Db {
    fn new(port: u16) -> Db {
        let name = format!(
            "kc1365_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let db = Db { port, name };
        db.admin(&format!("CREATE DATABASE {}", db.name));
        db
    }

    fn admin(&self, sql: &str) {
        block_on(async {
            let mut c = connect(self.port, None).await;
            c.simple_query(sql)
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
        });
    }

    fn texts(&self, sql: &str) -> Vec<String> {
        block_on(async {
            let mut c = connect(self.port, None).await;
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

    fn url(&self) -> String {
        format!(
            "jdbc:sqlserver://127.0.0.1:{};databaseName={};encrypt=false",
            self.port, self.name
        )
    }

    fn args(&self) -> Vec<String> {
        vec![
            "--db=mssql".into(),
            format!("--db-url={}", self.url()),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ]
    }

    /// The server's sessions on this database, the test's own left out.
    fn sessions(&self) -> usize {
        self.texts(&format!(
            "SELECT CAST(COUNT(*) AS varchar(10)) FROM sys.dm_exec_sessions s WHERE s.is_user_process = 1 \
             AND s.database_id = DB_ID('{}') AND ISNULL(s.program_name, '') <> '{TEST_APP}'",
            self.name
        ))[0]
            .parse()
            .unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::panic::catch_unwind(|| {
            self.admin(&format!(
                "ALTER DATABASE {0} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {0}",
                self.name
            ))
        });
    }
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

/// The oracle's `start-dev` on `db` with `extra`, as the stand's container on the host network; calls `during` with its
/// HTTP port once it listens, then removes it.
fn oracle_run(db: &Db, extra: &[&str], during: &mut dyn FnMut(u16)) {
    let image = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let http = 28081u16;
    let _ = sh(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let url = db.url();
    let run = format!(
        "docker run -d --name {ORACLE} --network host -e KC_DB=mssql -e 'KC_DB_URL={url}' -e KC_DB_USERNAME=sa \
         -e 'KC_DB_PASSWORD={SA}' -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
         {image} start-dev --db=mssql --http-port={http} --http-management-port=29001 {}",
        extra.join(" ")
    );
    let (ok, text) = sh(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        let (_, logs) = sh(&format!("docker logs {ORACLE} 2>&1"));
        if logs.contains("Listening on") {
            break;
        }
        let (_, running) = sh(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {ORACLE}"
        ));
        assert!(running.trim() == "true", "the oracle exited:\n{logs}");
        assert!(
            Instant::now() < deadline,
            "the oracle did not start:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    during(http);
    let _ = sh(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
}

/// The case's options on top of the connection options, and whether it locks the tables while it loads the server.
type PoolCase = (&'static str, &'static [&'static str], bool);

const POOL_CASES: [PoolCase; 2] = [
    ("min-size 7", &["--db-pool-min-size=7"], false),
    ("initial-size 9", &["--db-pool-initial-size=9"], false),
];
const EXHAUSTED_POOL_CASES: [PoolCase; 1] =
    [("max-size 4, exhausted", &["--db-pool-max-size=4"], true)];

fn golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/mssql/pool_sizes.golden.json")
}

fn outcome(db: &Db, port: u16, initial: Option<usize>, lock: bool) -> Value {
    std::thread::sleep(Duration::from_secs(5));
    let idle = db.sessions();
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
        // The holder: an exclusive table lock in a transaction, kept 15 s.
        let holder = s.spawn(|| {
            block_on(async {
                let mut c = connect(db.port, Some(&db.name)).await;
                c.simple_query(
                    "BEGIN TRAN; SELECT TOP 1 1 FROM REALM WITH (TABLOCKX, HOLDLOCK); \
                     SELECT TOP 1 1 FROM USER_ENTITY WITH (TABLOCKX, HOLDLOCK); \
                     SELECT TOP 1 1 FROM CLIENT WITH (TABLOCKX, HOLDLOCK); \
                     WAITFOR DELAY '00:00:15'; COMMIT TRAN",
                )
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
            })
        });
        let held = "SELECT CAST(COUNT(*) AS varchar(10)) FROM sys.dm_tran_locks WHERE resource_type = 'OBJECT' \
                    AND request_mode = 'X' AND request_status = 'GRANT' AND resource_database_id = DB_ID('{db}') \
                    AND resource_associated_entity_id = OBJECT_ID('{db}.dbo.CLIENT')"
            .replace("{db}", &db.name);
        let deadline = Instant::now() + Duration::from_secs(30);
        while db.texts(&held)[0] == "0" {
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
        let waiting = db.sessions();
        let mut answers: Vec<Value> = creators.into_iter().map(|c| c.join().unwrap()).collect();
        answers.sort_by_key(|a| a.to_string());
        holder.join().unwrap();
        (waiting, answers)
    });
    outcome.insert("connections while locked".into(), waiting.into());
    outcome.insert("answers".into(), Value::Array(answers));
    Value::Object(outcome)
}

/// The answers of the requests that held a connection through the lock: the concurrent realm creations deadlock on
/// SQL Server on the oracle too (error 1205 on `REALM`): one wins and the victims answer 409. The oracle
/// had 3 victims of 4 in both runs seen, keyclaw 3 and 2; how many lose is the server's timing. Each such answer is
/// compared as "created or duplicate", with at least one created.
fn normalised(outcome: &Value) -> Value {
    let mut outcome = outcome.clone();
    if let Some(answers) = outcome["answers"].as_array_mut() {
        let held = |a: &Value| a["latency"] == "after the lock";
        let created = answers
            .iter()
            .filter(|a| held(a) && a["status"] == 201)
            .count();
        assert!(created >= 1, "no request got through the lock: {answers:?}");
        for a in answers.iter_mut().filter(|a| held(a)) {
            assert!(a["status"] == 201 || a["status"] == 409, "{a}");
            *a = json!({"status": "201 or 409 (a deadlock victim)", "latency": "after the lock"});
        }
    }
    outcome
}

fn pool_cases(port: u16, cases: &[PoolCase]) {
    let mut outcomes = serde_json::Map::new();
    for (name, args, lock) in cases {
        let db = Db::new(port);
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
            for line in run
                .lines()
                .iter()
                .filter(|l| l.contains("ERROR") || l.contains("1205"))
            {
                eprintln!("rs: {line}");
            }
        }
        outcomes.insert(name.to_string(), got);
    }
    let path = golden_path();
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
        assert_eq!(
            normalised(&outcomes[*name]),
            normalised(&golden[*name]),
            "case {name}"
        );
    }
}

/// The store's pool is sized by `db-pool-initial-size` and `db-pool-min-size` as Agroal's is on the oracle, seen as the
/// server's sessions on the database: `min-size` once started, at least `initial-size`.
#[test]
fn pool_sizes_follow_the_db_pool_options_as_the_oracle() {
    let Some(port) = enabled() else { return };
    pool_cases(port, &POOL_CASES);
}

/// With `db-pool-max-size=4` the oracle never has more than four sessions, serves the requests that hold theirs and
/// fails the others after Agroal's 5 s acquisition timeout with its 500.
#[test]
fn an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle() {
    let Some(port) = enabled() else { return };
    pool_cases(port, &EXHAUSTED_POOL_CASES);
}
