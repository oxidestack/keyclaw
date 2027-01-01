//! What `tests/oracle_admin.rs` needs: a throwaway Oracle user on the stand's Oracle Database Free, the oracle
//! (`quay.io/keycloak/keycloak:26.5.3` with `ojdbc17` and `orai18n` in `providers/`, fetched by `tests/oracle/stand-setup.sh`,
//! never into the repository) started by `docker run`, and keyclaw as a child process.
//!
//! Variables: `KEYCLOAK_RS_ORACLE=1`, `KEYCLOAK_RS_ORACLE_PORT` (the database's port on the stand, and on this host when
//! it is tunnelled: the same number), `KEYCLOAK_RS_ORACLE_KC_PORT`
//! (the oracle's HTTP port), `KEYCLOAK_RS_ORACLE_KC_PROVIDERS` (a directory with the two jars), and optionally
//! `KEYCLOAK_RS_ORACLE_KC_SSH` (the ssh command that reaches the stand; unset, `docker` runs on this host, which is how the
//! suite runs ON the stand, where a round trip costs nothing).

#![allow(dead_code)]

use crate::oracle_support;
use crate::postgres_support::*;
use serde_json::Value;
use std::time::Duration;

/// Set by `tests/oracle_swap.rs` for a start of the oracle without the bootstrap admin.
pub static NO_BOOTSTRAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn port() -> Option<u16> {
    oracle_support::port()
}

pub fn block_on_unused() {}

/// A throwaway Oracle user (schema), dropped with the value.
pub struct Db {
    inner: oracle_support::Db,
}

impl Db {
    pub fn new(port: u16) -> Db {
        Db {
            inner: oracle_support::Db::new(port),
        }
    }

    /// A fresh user called `name`, dropped with the value. One change set's checksum names the schema, so two
    /// databases hold equal `DATABASECHANGELOG` rows only under one name.
    pub fn named(port: u16, name: &str) -> Db {
        let mut inner = oracle_support::Db::named(port, Some(name.to_owned()));
        inner.keep = false;
        Db { inner }
    }

    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// The oracle's `KC_DB_URL` setting: the database as the stand sees it.
    pub fn stand_url(&self) -> String {
        format!(
            "KC_DB_URL=jdbc:oracle:thin:@//127.0.0.1:{}/FREEPDB1",
            self.inner.port
        )
    }

    /// keyclaw's connection options.
    pub fn args(&self) -> Vec<String> {
        self.inner.args()
    }

    pub fn exec(&self, sql: &str) {
        self.inner.exec(sql)
    }

    /// First column of each row as text (`NULL` for a null).
    pub fn texts(&self, sql: &str) -> Vec<String> {
        self.inner.rows(sql)
    }

    /// Every row of `table` as JSON objects with lower-case column names: numbers as numbers, `BOOLEAN` as booleans,
    /// everything else as text, a null as null.
    pub fn rows(&self, table: &str) -> Vec<Value> {
        let conn = self.inner.conn();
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
        assert!(!columns.is_empty(), "no table {table}");
        let select: Vec<String> = columns
            .iter()
            .map(|(name, ty)| match ty.as_str() {
                "RAW" | "LONG RAW" => format!("RAWTOHEX(\"{name}\")"),
                "BLOB" => format!("RAWTOHEX(DBMS_LOB.SUBSTR(\"{name}\", 2000, 1))"),
                "BOOLEAN" => format!(
                    "CASE WHEN \"{name}\" IS NULL THEN NULL WHEN \"{name}\" THEN '1' ELSE '0' END"
                ),
                t if t.starts_with("TIMESTAMP") || t == "NUMBER" => format!("TO_CHAR(\"{name}\")"),
                _ => format!("\"{name}\""),
            })
            .collect();
        conn.query(
            &format!("SELECT {} FROM \"{table}\"", select.join(", ")),
            &[],
        )
        .unwrap()
        .map(|row| {
            let row = row.unwrap();
            let mut obj = serde_json::Map::new();
            for (i, (name, ty)) in columns.iter().enumerate() {
                let text = row.get::<Option<String>>(i).unwrap();
                let value = match (text, ty.as_str()) {
                    (None, _) => Value::Null,
                    (Some(t), "BOOLEAN") => Value::Bool(t == "1"),
                    (Some(t), "NUMBER") => t
                        .parse::<i64>()
                        .map(Value::from)
                        .unwrap_or(Value::String(t)),
                    (Some(t), _) => Value::String(t),
                };
                obj.insert(name.to_lowercase(), value);
            }
            Value::Object(obj)
        })
        .collect()
    }

    /// A user with the oracle's schema and Liquibase bookkeeping but no rows elsewhere: the oracle starts on it, stops,
    /// and every table but `DATABASECHANGELOG*` is emptied (foreign keys disabled around the truncates), so keyclaw
    /// starts on it without running ~900 changesets and creates the master realm itself.
    pub fn schema_only(port: u16) -> Db {
        let db = Db::new(port);
        oracle(&db, &mut |_| {});
        db.exec(
            r#"
BEGIN
  FOR c IN (SELECT table_name, constraint_name FROM user_constraints WHERE constraint_type = 'R') LOOP
    EXECUTE IMMEDIATE 'ALTER TABLE "' || c.table_name || '" DISABLE CONSTRAINT "' || c.constraint_name || '"';
  END LOOP;
  FOR t IN (SELECT table_name FROM user_tables WHERE table_name NOT LIKE 'DATABASECHANGELOG%') LOOP
    EXECUTE IMMEDIATE 'TRUNCATE TABLE "' || t.table_name || '"';
  END LOOP;
  FOR c IN (SELECT table_name, constraint_name FROM user_constraints WHERE constraint_type = 'R') LOOP
    EXECUTE IMMEDIATE 'ALTER TABLE "' || c.table_name || '" ENABLE CONSTRAINT "' || c.constraint_name || '"';
  END LOOP;
END;
"#,
        );
        db
    }
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The oracle container: removed with the value.
pub struct Oracle {
    ssh: Vec<String>,
}

pub const ORACLE: &str = "kc1326-oracle";

impl Oracle {
    pub fn remote(&self, command: &str) -> (bool, String) {
        let mut cmd = if self.ssh.is_empty() {
            let mut c = std::process::Command::new("sh");
            c.arg("-c");
            c
        } else {
            let mut c = std::process::Command::new(&self.ssh[0]);
            c.args(&self.ssh[1..]);
            c
        };
        // Bounded: one `docker logs` over ssh once hung for 42 minutes.
        let out = cmd
            .arg(format!("timeout 120 sh -c {}", quote(command)))
            .output()
            .expect("run");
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

/// Starts the oracle on `db` (`start-dev`, bootstrap admin `admin`/`admin`), calls `during` with its HTTP port once it
/// listens, stops it. A start that does not listen within 10 minutes, or exits, panics with its log.
pub fn oracle(db: &Db, during: &mut dyn FnMut(u16)) {
    // `KEYCLOAK_RS_ORACLE_KC_ARGS` (whitespace separated) is appended to the oracle's `start-dev`, for diagnosis, e.g.
    // `--log-level=org.hibernate.SQL:debug`.
    let args = std::env::var("KEYCLOAK_RS_ORACLE_KC_ARGS").unwrap_or_default();
    let args: Vec<&str> = args.split_whitespace().collect();
    oracle_with(db, &args, during)
}

pub fn oracle_with(db: &Db, extra: &[&str], during: &mut dyn FnMut(u16)) {
    let providers =
        std::env::var("KEYCLOAK_RS_ORACLE_KC_PROVIDERS").expect("KEYCLOAK_RS_ORACLE_KC_PROVIDERS");
    oracle_full(db, extra, &providers, None, during)
}

/// [`oracle_with`] with its own `providers/` directory (on the stand) and optionally the container's working directory
/// (`-w`; upstream's framework starts the oracle in `/opt/keycloak/bin`).
pub fn oracle_full(
    db: &Db,
    extra: &[&str],
    providers: &str,
    workdir: Option<&str>,
    during: &mut dyn FnMut(u16),
) {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_ORACLE_KC_SSH")
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let http: u16 = std::env::var("KEYCLOAK_RS_ORACLE_KC_PORT")
        .expect("KEYCLOAK_RS_ORACLE_KC_PORT")
        .parse()
        .unwrap();
    let image = std::env::var("KEYCLOAK_RS_ORACLE_KC_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let o = Oracle { ssh };
    let _ = o.remote(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let run = format!(
        "docker run -d --name {ORACLE} --network host {} -v {}:/opt/keycloak/providers:ro -e KC_DB=oracle -e {} \
         -e KC_DB_USERNAME={} -e KC_DB_PASSWORD=kc {bootstrap} {image} start-dev --db=oracle --http-port={http} --http-management-port={} {}",
        workdir.map(|w| format!("-w {w}")).unwrap_or_default(),
        quote(providers),
        quote(&db.stand_url()),
        db.name(),
        http + 1000,
        extra.join(" "),
        bootstrap = if NO_BOOTSTRAP.load(std::sync::atomic::Ordering::SeqCst) {
            ""
        } else {
            "-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin"
        }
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
    // `KEYCLOAK_RS_ORACLE_KC_LOG=<file>`: the oracle's log, appended, for diagnosis.
    if let Ok(path) = std::env::var("KEYCLOAK_RS_ORACLE_KC_LOG") {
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

pub fn rs(db: &Db, extra: &[(&str, &str)], during: &mut dyn FnMut(u16)) {
    rs_with_files(db, extra, &[], during)
}

/// [`rs`] with more files copied into keyclaw's home (`(path under the home, bytes)`, e.g. a provider JAR).
pub fn rs_with_files(
    db: &Db,
    extra: &[(&str, &str)],
    files: &[(&str, &[u8])],
    during: &mut dyn FnMut(u16),
) {
    rs_full(db, extra, &[], files, during)
}

/// [`rs_with_files`] with more command line options after the database's.
pub fn rs_full(
    db: &Db,
    extra: &[(&str, &str)],
    more_args: &[&str],
    files: &[(&str, &[u8])],
    during: &mut dyn FnMut(u16),
) {
    let jar = oracle_support::stub_driver_jar();
    // `KEYCLOAK_RS_ORACLE_RS_ARGS="--log-level=org.hibernate.SQL:debug"`: extra keyclaw options, for diagnosis.
    let mut args = db.args();
    args.extend(more_args.iter().map(|a| (*a).to_owned()));
    if let Ok(more) = std::env::var("KEYCLOAK_RS_ORACLE_RS_ARGS") {
        args.extend(more.split_whitespace().map(str::to_owned));
    }
    let mut all: Vec<(&str, &[u8])> = vec![("providers/ojdbc17.jar", &jar)];
    all.extend_from_slice(files);
    let run = run_rs_in_bytes(&args, extra, &all, during);
    // keyclaw's own error and warning lines, for a request that answered 500.
    let lines: Vec<&str> = run.stderr.lines().chain(run.stdout.lines()).collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("ERROR") || line.contains("ORA-") {
            for before in &lines[i.saturating_sub(4)..i] {
                eprintln!("keyclaw (before): {before}");
            }
            eprintln!("keyclaw: {line}");
        }
    }
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
}

/// [`http`] with a 300 s read timeout and the time it took in the failure text.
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

pub const CLASS_SERVER: &str = "kc1386-classes";

/// The class server of upstream's test framework (`TestClassLoader` fetches from `http://localhost:8500/test-classes/`):
/// a busybox `httpd` on the host network serving the unzipped `jars_dir` (a directory on the stand), removed with the value.
pub struct ClassServer {
    ssh: Vec<String>,
}

impl ClassServer {
    pub fn start(jars_dir: &str) -> ClassServer {
        let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_ORACLE_KC_SSH")
            .unwrap_or_default()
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
