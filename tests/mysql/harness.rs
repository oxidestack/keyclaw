//! What `tests/mysql_rows.rs` and `tests/mysql_admin.rs` share: the servers on a dc-pool stand (reached
//! through `ssh -L`), throwaway databases, the oracle started on the stand over ssh, keyclaw as a child process. The
//! same harness as `tests/mysql_tokens.rs` (1247), which owns its copy.
//!
//! Variables: `KEYCLOAK_RS_MYSQL=1`, `KEYCLOAK_RS_MYSQL_MARIADB_PORT`, `KEYCLOAK_RS_MYSQL_MYSQL_PORT`,
//! `KEYCLOAK_RS_MYSQL_ORACLE_SSH`, `KEYCLOAK_RS_MYSQL_ORACLE_PORT` (see `mysql_tokens.rs`).

#![allow(dead_code)]

use crate::postgres_support::*;
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

pub const ROOT: &str = "root";
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// The vendor under test and the tunnelled port of its server.
#[derive(Clone, Copy)]
pub struct Target {
    pub vendor: &'static str,
    pub port: u16,
}

/// The server of `vendor`: `KEYCLOAK_RS_MYSQL_MARIADB_PORT` / `KEYCLOAK_RS_MYSQL_MYSQL_PORT`, tunnelled to the stand's
/// 127.0.0.1:3306 / 3307 (`root` / `root`). Without `KEYCLOAK_RS_MYSQL` or the port the test returns at once.
pub fn port(vendor: &'static str) -> Option<Target> {
    std::env::var_os("KEYCLOAK_RS_MYSQL")?;
    let var = format!("KEYCLOAK_RS_MYSQL_{}_PORT", vendor.to_uppercase());
    let port = std::env::var(var).ok()?.parse().ok()?;
    Some(Target { vendor, port })
}

pub fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

pub async fn connect(port: u16, database: Option<&str>) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(port)
        .user(Some("root"))
        .pass(Some(ROOT))
        .public_key_retrieval(true)
        .db_name(database);
    mysql_async::Conn::new(opts).await.expect("connect")
}

/// One column value as JSON: `BIT` as a boolean, integers as numbers, the rest as text.
pub fn json_value(column: &mysql_async::Column, v: mysql_async::Value) -> Value {
    use mysql_async::Value as V;
    use mysql_async::consts::ColumnType;
    match v {
        V::NULL => Value::Null,
        V::Int(i) => Value::from(i),
        V::UInt(u) => Value::from(u),
        V::Bytes(b) if column.column_type() == ColumnType::MYSQL_TYPE_BIT => {
            Value::Bool(b.iter().any(|x| *x != 0))
        }
        V::Bytes(b) => Value::String(String::from_utf8_lossy(&b).into_owned()),
        V::Float(f) => Value::from(f as f64),
        V::Double(f) => Value::from(f),
        other => Value::String(format!("{other:?}")),
    }
}

/// A throwaway database, dropped with the value.
pub struct Db {
    pub target: Target,
    pub name: String,
}

impl Db {
    pub fn new(target: Target) -> Db {
        let name = format!(
            "kc1368_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        block_on(async {
            use mysql_async::prelude::Queryable;
            let mut c = connect(target.port, None).await;
            c.query_drop(format!("CREATE DATABASE {name}"))
                .await
                .unwrap();
        });
        Db { target, name }
    }

    /// keyclaw's connection options.
    pub fn args(&self) -> Vec<String> {
        vec![
            format!("--db={}", self.target.vendor),
            format!(
                "--db-url=jdbc:{}://127.0.0.1:{}/{}",
                self.target.vendor, self.target.port, self.name
            ),
            "--db-username=root".into(),
            format!("--db-password={ROOT}"),
        ]
    }

    /// The oracle's connection URL as the stand sees the server (its own 127.0.0.1:3306 / 3307).
    pub fn stand_url(&self) -> String {
        let port = if self.target.vendor == "mariadb" {
            3306
        } else {
            3307
        };
        format!(
            "jdbc:{}://127.0.0.1:{port}/{}",
            self.target.vendor, self.name
        )
    }

    /// Runs statements separated by `;` at a line end, on one connection (session variables persist).
    pub fn exec(&self, sql: &str) {
        block_on(async {
            use mysql_async::prelude::Queryable;
            let mut c = connect(self.target.port, Some(&self.name)).await;
            for stmt in sql.split(";\n") {
                let stmt = stmt.trim().trim_end_matches(';');
                if !stmt.is_empty() {
                    c.query_drop(stmt)
                        .await
                        .unwrap_or_else(|e| panic!("{stmt}: {e}"));
                }
            }
        });
    }

    /// The rows of a `SELECT` as JSON objects with lower-case column names (the shape `Pg::rows` returns).
    pub fn rows_sql(&self, select: &str) -> Vec<Value> {
        block_on(async {
            use mysql_async::prelude::Queryable;
            let mut c = connect(self.target.port, Some(&self.name)).await;
            let rows: Vec<mysql_async::Row> = c
                .exec(select, ())
                .await
                .unwrap_or_else(|e| panic!("{select}: {e}"));
            rows.into_iter()
                .map(|row| {
                    let columns = row.columns();
                    let values = row.unwrap();
                    Value::Object(
                        columns
                            .iter()
                            .zip(values)
                            .map(|(c, v)| (c.name_str().to_lowercase(), json_value(c, v)))
                            .collect(),
                    )
                })
                .collect()
        })
    }

    pub fn rows(&self, table: &str) -> Vec<Value> {
        self.rows_sql(&format!("SELECT * FROM {table}"))
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let (port, name) = (self.target.port, self.name.clone());
        let _ = std::panic::catch_unwind(|| {
            block_on(async move {
                use mysql_async::prelude::Queryable;
                let mut c = connect(port, None).await;
                let _ = c.query_drop(format!("DROP DATABASE {name}")).await;
            })
        });
    }
}

/// The oracle on the stand: `docker run` over ssh, removed with the value.
pub struct Oracle {
    ssh: Vec<String>,
    name: String,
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
        let _ = self.remote(&format!("docker rm -f -v {} >/dev/null 2>&1", self.name));
    }
}

pub const ORACLE: &str = "kc1368-oracle";

/// The oracle container of `vendor`: one per vendor, so the two vendors' tests can run side by side on one stand.
pub fn oracle_name(vendor: &str) -> String {
    format!("{ORACLE}-{vendor}")
}

/// Starts the oracle on `db` (`start-dev`, bootstrap admin `admin`/`admin`), calls `during` with its HTTP port once it
/// listens, stops it. A start that does not listen within 10 minutes, or exits, panics with its log.
pub fn oracle(db: &Db, during: &mut dyn FnMut(u16)) {
    oracle_with(db, &[], during)
}

/// [`oracle`] with `extra` arguments after `start-dev` (e.g. `--spi-scheduled--interval=5`).
pub fn oracle_with(db: &Db, extra: &[&str], during: &mut dyn FnMut(u16)) {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MYSQL_ORACLE_SSH")
        .expect("KEYCLOAK_RS_MYSQL_ORACLE_SSH")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    // `KEYCLOAK_RS_MYSQL_ORACLE_PORT_<VENDOR>` lets the vendors run at once on distinct ports.
    let http: u16 = std::env::var(format!(
        "KEYCLOAK_RS_MYSQL_ORACLE_PORT_{}",
        db.target.vendor.to_uppercase()
    ))
    .or_else(|_| std::env::var("KEYCLOAK_RS_MYSQL_ORACLE_PORT"))
    .expect("KEYCLOAK_RS_MYSQL_ORACLE_PORT")
    .parse()
    .unwrap();
    let image = std::env::var("KEYCLOAK_RS_MYSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let name = oracle_name(db.target.vendor);
    let o = Oracle {
        ssh,
        name: name.clone(),
    };
    let _ = o.remote(&format!("docker rm -f -v {name} >/dev/null 2>&1"));
    let run = format!(
        "docker run -d --name {name} --network host -e {} -e KC_DB_USERNAME=root -e {} \
         -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin {image} start-dev --db={} \
         --http-port={http} --http-management-port={} {}",
        quote(&format!("KC_DB_URL={}", db.stand_url())),
        quote(&format!("KC_DB_PASSWORD={ROOT}")),
        db.target.vendor,
        http + 1000,
        extra.join(" ")
    );
    let (ok, text) = o.remote(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let (_, logs) = o.remote(&format!("docker logs {name} 2>&1"));
        if logs.contains("Listening on") {
            break;
        }
        let (_, running) = o.remote(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {name}"
        ));
        assert!(running.trim() == "true", "the oracle exited:\n{logs}");
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not start in time:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    during(http);
    let _ = o.remote(&format!("docker stop -t 30 {name}"));
}

pub fn rs(db: &Db, extra: &[(&str, &str)], during: &mut dyn FnMut(u16)) {
    rs_args(db, &[], extra, during)
}

/// [`rs`] with `args` after the database options.
pub fn rs_args(db: &Db, args: &[&str], extra: &[(&str, &str)], during: &mut dyn FnMut(u16)) {
    let args: Vec<String> = db
        .args()
        .into_iter()
        .chain(args.iter().map(|a| a.to_string()))
        .collect();
    let run = run_rs_in(&args, extra, &[], during);
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
}

impl Db {
    /// Single-column text rows of `sql`.
    pub fn texts(&self, sql: &str) -> Vec<String> {
        self.rows_sql(sql)
            .into_iter()
            .map(|r| match r.as_object().unwrap().values().next().unwrap() {
                Value::Null => "NULL".to_owned(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect()
    }
}

/// [`http`] with a 300 s read timeout and the time it took in the answer's failure text: keyclaw's requests through
/// the tunnel to a database on the stand can be slow on a cold server.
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

impl Db {
    /// A database with the oracle's schema and Liquibase bookkeeping but no rows elsewhere: the oracle starts on it (a
    /// minute on the stand), stops, and every table but `DATABASECHANGELOG*` is emptied. keyclaw's own first start on
    /// a database it must build from nothing takes about 40 minutes through the tunnel (about 900 changesets at
    /// 0.5 s a round trip), so the tests that compare what keyclaw writes for the master realm and for requests start
    /// it on this one; the schema itself is the subject of `tests/mysql_schema.rs`.
    pub fn schema_only(target: Target) -> Db {
        let db = Db::new(target);
        oracle(&db, &mut |_| {});
        let tables = db.texts(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() \
             AND table_type = 'BASE TABLE' AND UPPER(table_name) NOT LIKE 'DATABASECHANGELOG%'",
        );
        let mut sql = String::from("SET FOREIGN_KEY_CHECKS = 0;\n");
        for t in tables {
            sql.push_str(&format!("TRUNCATE TABLE `{t}`;\n"));
        }
        db.exec(&sql);
        db
    }
}
