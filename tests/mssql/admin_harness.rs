//! What `tests/mssql_admin.rs` needs: throwaway SQL Server databases, the oracle started on the stand
//! over ssh (or locally with `sh -c` when the suite runs ON the stand), keyclaw as a child process. The same harness as
//! `tests/mssql_tokens.rs` (1298), which owns its copy; modelled on `tests/mysql/harness.rs` and
//! `tests/oracle/admin_harness.rs`.
//!
//! Variables: `KEYCLOAK_RS_MSSQL=1`, `KEYCLOAK_RS_MSSQL_PORT` (SQL Server, `sa` / `Kc_Passw0rd!x`),
//! `KEYCLOAK_RS_MSSQL_ORACLE_SSH` (`sh -c` on the stand itself), `KEYCLOAK_RS_MSSQL_ORACLE_PORT` (the oracle's HTTP
//! port), optionally `KEYCLOAK_RS_MSSQL_ORACLE_IMAGE`.

#![allow(dead_code)]

use crate::postgres_support::*;
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

pub const SA: &str = "Kc_Passw0rd!x";
/// Set by a suite that wants the oracle to start without a bootstrap admin (`tests/mssql_swap.rs`'s table flows).
pub static NO_BOOTSTRAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn port() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MSSQL")?;
    std::env::var("KEYCLOAK_RS_MSSQL_PORT").ok()?.parse().ok()
}

pub fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

pub async fn connect(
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
pub struct Db {
    pub port: u16,
    pub name: String,
}

impl Db {
    pub fn new(port: u16) -> Db {
        let name = format!(
            "kc1299_{}_{}",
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
        Db { port, name }
    }

    /// keyclaw's connection options.
    pub fn args(&self) -> Vec<String> {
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

    /// The oracle's connection URL as the stand sees SQL Server (its own 127.0.0.1:1433).
    pub fn stand_url(&self) -> String {
        format!(
            "jdbc:sqlserver://127.0.0.1:1433;databaseName={};encrypt=false",
            self.name
        )
    }

    /// Runs a batch.
    pub fn exec(&self, sql: &str) {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            c.simple_query(sql)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .into_results()
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        });
    }

    /// Single-column text rows of `sql`.
    pub fn texts(&self, sql: &str) -> Vec<String> {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            let rows = c
                .simple_query(sql)
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .into_first_result()
                .await
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
            rows.into_iter()
                .map(|r| r.get::<&str, _>(0).unwrap_or("NULL").to_owned())
                .collect()
        })
    }

    /// The rows of a `SELECT` as JSON objects with lower-case column names (the shape `Pg::rows` returns): `BIT` as a
    /// boolean, binary columns as base64, the rest as numbers or text.
    pub fn rows_sql(&self, select: &str) -> Vec<Value> {
        let chunks = self.texts(&format!("{select} FOR JSON PATH, INCLUDE_NULL_VALUES"));
        if chunks.is_empty() {
            return Vec::new();
        }
        let Value::Array(rows) = serde_json::from_str(&chunks.concat()).expect("FOR JSON") else {
            panic!("not an array: {select}")
        };
        rows.into_iter()
            .map(|r| match r {
                Value::Object(m) => {
                    Value::Object(m.into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect())
                }
                other => other,
            })
            .collect()
    }

    pub fn rows(&self, table: &str) -> Vec<Value> {
        self.rows_sql(&format!("SELECT * FROM [{table}]"))
    }

    /// A database with the oracle's schema and Liquibase bookkeeping but no rows elsewhere: the oracle starts on it,
    /// stops, and every table but `DATABASECHANGELOG*` is emptied (constraints off around the deletes), so keyclaw
    /// starts on it without running ~900 changesets and creates the master realm itself.
    pub fn schema_only(port: u16) -> Db {
        let db = Db::new(port);
        oracle(&db, &mut |_| {});
        db.exec(
            "DECLARE @s NVARCHAR(MAX) = N''; \
             SELECT @s += N'ALTER TABLE ' + QUOTENAME(name) + N' NOCHECK CONSTRAINT ALL; ' FROM sys.tables; EXEC(@s); \
             SET @s = N''; \
             SELECT @s += N'DELETE FROM ' + QUOTENAME(name) + N'; ' FROM sys.tables WHERE UPPER(name) NOT LIKE 'DATABASECHANGELOG%'; EXEC(@s); \
             SET @s = N''; \
             SELECT @s += N'ALTER TABLE ' + QUOTENAME(name) + N' WITH CHECK CHECK CONSTRAINT ALL; ' FROM sys.tables; EXEC(@s);",
        );
        db
    }
}

impl Drop for Db {
    fn drop(&mut self) {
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

/// The oracle on the stand: `docker run` over ssh (or `sh -c`), removed with the value.
pub struct Oracle {
    ssh: Vec<String>,
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

impl Oracle {
    pub fn remote(&self, command: &str) -> (bool, String) {
        let out = std::process::Command::new(&self.ssh[0])
            .args(&self.ssh[1..])
            // Bounded on the stand: one `docker logs` over ssh once hung for 42 minutes.
            .arg(format!("timeout 120 sh -c {}", quote(command)))
            .output()
            .expect("ssh");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.remote(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    }
}

pub const ORACLE: &str = "kc1299-oracle";

/// Starts the oracle on `db` (`start-dev`, bootstrap admin `admin`/`admin`), calls `during` with its HTTP port once it
/// listens, stops it. A start that does not listen within 10 minutes, or exits, panics with its log.
pub fn oracle(db: &Db, during: &mut dyn FnMut(u16)) {
    oracle_with(db, &[], during)
}

pub fn oracle_with(db: &Db, extra: &[&str], during: &mut dyn FnMut(u16)) {
    oracle_full(db, extra, None, None, during)
}

/// [`oracle_with`] with its own `providers/` directory (on the stand, mounted read-only) and optionally the container's
/// working directory (`-w`; upstream's framework starts the oracle in `/opt/keycloak/bin`).
pub fn oracle_full(
    db: &Db,
    extra: &[&str],
    providers: Option<&str>,
    workdir: Option<&str>,
    during: &mut dyn FnMut(u16),
) {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .expect("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let http: u16 = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_PORT")
        .expect("KEYCLOAK_RS_MSSQL_ORACLE_PORT")
        .parse()
        .unwrap();
    let image = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let o = Oracle { ssh };
    let _ = o.remote(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let run = format!(
        "docker run -d --name {ORACLE} --network host {} {} -e KC_DB=mssql -e {} -e KC_DB_USERNAME=sa -e {} \
         {bootstrap} {image} start-dev --db=mssql \
         --http-port={http} --http-management-port={} {}",
        workdir.map(|w| format!("-w {w}")).unwrap_or_default(),
        providers
            .map(|p| format!("-v {}:/opt/keycloak/providers:ro", quote(p)))
            .unwrap_or_default(),
        quote(&format!("KC_DB_URL={}", db.stand_url())),
        quote(&format!("KC_DB_PASSWORD={SA}")),
        http + 1000,
        extra.join(" "),
        bootstrap = if NO_BOOTSTRAP.load(Ordering::SeqCst) {
            ""
        } else {
            "-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin"
        },
    );
    let (ok, text) = o.remote(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let (_, logs) = o.remote(&format!("docker logs {ORACLE} 2>&1"));
        if logs.contains("Listening on") {
            break;
        }
        let (_, running) = o.remote(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {ORACLE}"
        ));
        assert!(running.trim() == "true", "the oracle exited:\n{logs}");
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not start in time:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    during(http);
    // `KEYCLOAK_RS_MSSQL_ORACLE_LOG=<file>`: the oracle's log, appended, for diagnosis.
    if let Ok(path) = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_LOG") {
        let (_, logs) = o.remote(&format!("docker logs {ORACLE} 2>&1"));
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, logs.as_bytes()).unwrap();
    }
    let _ = o.remote(&format!("docker stop -t 30 {ORACLE}"));
}

/// The oracle container's log as lines, the leading timestamp of each dropped (as `Run::lines` does for keyclaw's).
/// Call it from the `during` callback of [`oracle_with`], while the container exists.
pub fn oracle_log_lines() -> Vec<String> {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .expect("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let o = Oracle { ssh };
    let (_, logs) = o.remote(&format!("docker logs {ORACLE} 2>&1"));
    let ts = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ").unwrap();
    logs.lines()
        .map(|l| ts.replace(l, "").into_owned())
        .collect()
}

pub fn rs(db: &Db, extra: &[(&str, &str)], during: &mut dyn FnMut(u16)) {
    rs_args(db, &[], extra, during)
}

pub const CLASS_SERVER: &str = "kc1397-classes";

/// The class server of upstream's test framework (`TestClassLoader` fetches from `http://localhost:8500/test-classes/`):
/// a busybox `httpd` on the host network serving the unzipped `jars_dir` (a directory on the stand), removed with the value.
pub struct ClassServer {
    ssh: Vec<String>,
}

impl ClassServer {
    pub fn start(jars_dir: &str) -> ClassServer {
        let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
            .expect("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let o = Oracle { ssh: ssh.clone() };
        let _ = o.remote(&format!("docker rm -f -v {CLASS_SERVER} >/dev/null 2>&1"));
        let script = "set -e; mkdir -p /www/test-classes; cd /www/test-classes; for j in /jars/*.jar; do unzip -qo \"$j\"; done; \
                      touch /www/ready; exec httpd -f -p 8500 -h /www";
        let (ok, text) = o.remote(&format!(
            "docker run -d --name {CLASS_SERVER} --network host -v {}:/jars:ro busybox:1.37.0 sh -c {}",
            quote(jars_dir),
            quote(script)
        ));
        assert!(ok, "docker run of the class server: {text}");
        let server = ClassServer { ssh };
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        loop {
            let (ready, _) = o.remote(&format!(
                "docker exec {CLASS_SERVER} wget -q -O /dev/null http://127.0.0.1:8500/ready"
            ));
            if ready {
                return server;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the class server did not start"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for ClassServer {
    fn drop(&mut self) {
        let o = Oracle {
            ssh: self.ssh.clone(),
        };
        let _ = o.remote(&format!("docker rm -f -v {CLASS_SERVER} >/dev/null 2>&1"));
    }
}

/// [`rs`] with files copied into keyclaw's home (`(path under the home, bytes)`, e.g. a provider JAR).
pub fn rs_with_files(
    db: &Db,
    extra: &[(&str, &str)],
    files: &[(&str, &[u8])],
    during: &mut dyn FnMut(u16),
) {
    let run = run_rs_in_bytes(&db.args(), extra, files, during);
    for line in run.stderr.lines().chain(run.stdout.lines()) {
        if line.contains("ERROR") {
            eprintln!("keyclaw: {line}");
        }
    }
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
}

/// [`rs`] with `args` after the database options.
pub fn rs_args(db: &Db, args: &[&str], extra: &[(&str, &str)], during: &mut dyn FnMut(u16)) {
    let args: Vec<String> = db
        .args()
        .into_iter()
        .chain(args.iter().map(|a| a.to_string()))
        .collect();
    let run = run_rs_in(&args, extra, &[], during);
    // keyclaw's own error lines, for a request that answered 500.
    for line in run.stderr.lines().chain(run.stdout.lines()) {
        if line.contains("ERROR") {
            eprintln!("keyclaw: {line}");
        }
    }
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
}

/// [`http`] with a 300 s read timeout and the time it took in the answer's failure text.
pub fn slow_http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    use std::io::{Read, Write};
    let started = std::time::Instant::now();
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    let read = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_else(|| {
            format!(
                "<no answer after {:?}: {read:?}; raw {} bytes>",
                started.elapsed(),
                raw.len()
            )
        });
    (status, body)
}
