//! What the PostgreSQL tests share: a throwaway `postgres:18.1-alpine` per test on its own docker network, the oracle
//! image prebuilt for `db=postgres`, keyclaw as a child process with a temporary home, and readers for the schema
//! dump, the Liquibase bookkeeping rows and table contents.
//!
//! Two modes. The default starts a container per `Pg` and reads it through `docker exec`. With
//! `KEYCLOAK_RS_POSTGRES=<host:port>` (CI, where a job has a PostgreSQL service and no Docker socket) every `Pg` is the
//! one server there, and each database a test names is created under a name made unique per `Pg`, so tests running in
//! parallel do not meet; `psql` and `pg_dump` then run as client binaries (PostgreSQL 18, the server's major, so a dump
//! compares byte for byte with the golden). The server's user is `keycloak`/`password` and must be a superuser (the
//! `postgres` image's `POSTGRES_USER`). Recording goldens and the tests that stop or pause the server need Docker mode.
//!
//! Every container and network a test starts is removed when its handle drops. The one thing kept between runs is the
//! prebuilt oracle image (`keycloak-rs-oracle-postgres:26.5.3`), so the oracle starts with `--optimized` instead of
//! re-augmenting for 40 seconds on every start.

#![allow(dead_code)]

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "../common/keyclaw_home.rs"]
mod keyclaw_home;
#[path = "../common/port_guard.rs"]
mod port_guard;
#[path = "../common/server_dump.rs"]
mod server_dump;
#[allow(unused_imports)]
pub use keyclaw_home::{install_keyclaw, output_retrying, spawn_retrying};

pub const POSTGRES_IMAGE: &str = "postgres:18.1-alpine";
/// A PostgreSQL on glibc, whose `en_US.utf8` collation is not byte order (musl's, on Alpine, is): for the lists the
/// oracle orders in SQL.
pub const GLIBC_POSTGRES_IMAGE: &str = "postgres:17.11-bookworm";
pub const ORACLE_BASE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
pub const ORACLE_POSTGRES_IMAGE: &str = "keycloak-rs-oracle-postgres:26.5.3";
pub const DB_USER: &str = "keycloak";
pub const DB_PASSWORD: &str = "password";
pub const DB_NAME: &str = "keycloak";

/// How long a server gets to print its started line: `KEYCLOAK_RS_STARTUP_TIMEOUT` seconds (as the other suites read
/// it), 600 by default.
pub fn startup_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(600),
    )
}

static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

pub fn docker(args: &[&str]) -> Output {
    Command::new("docker").args(args).output().expect("docker")
}

fn docker_ok(args: &[&str]) -> String {
    let out = docker(args);
    assert!(
        out.status.success(),
        "docker {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `docker <args>` with its output (stdout then stderr), bounded to 30 s, so a wedged daemon cannot hide a report.
fn bounded(args: Vec<String>) -> String {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = Command::new("docker").args(&args).output();
        let _ = tx.send(match out {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => format!("docker did not run: {e}"),
        });
    });
    rx.recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| "(docker did not answer within 30 s)".to_owned())
}

/// Panics because a database container never answered its readiness probe, naming the cause instead of only the
/// vendor: how long the wait took, the container's state, the last probe's output and the last 60 lines
/// of the container's log. Every docker call here is bounded, so a wedged daemon cannot hide the report.
pub fn database_not_ready(
    name: &str,
    vendor: &str,
    started: Instant,
    last_probe: Option<&Output>,
) -> ! {
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let state = bounded(a(&[
        "inspect",
        "-f",
        "status={{.State.Status}} running={{.State.Running}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} \
         restarts={{.RestartCount}} started={{.State.StartedAt}} finished={{.State.FinishedAt}} error={{.State.Error}}",
        name,
    ]));
    let ports = bounded(a(&["port", name]));
    let logs = bounded(a(&["logs", "--tail", "60", name]));
    let probe = match last_probe {
        Some(o) => format!(
            "exit {:?}\nstdout: {}\nstderr: {}",
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).trim(),
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        None => "(none ran)".to_owned(),
    };
    panic!(
        "{vendor} did not become ready after {:.0?} (container {name})\n--- container state ---\n{}\n--- published ports ---\n{}\n--- last probe ---\n{probe}\n--- last 60 log lines ---\n{}",
        started.elapsed(),
        state.trim(),
        ports.trim(),
        logs.trim_end()
    );
}

/// `docker` for cleanup in `Drop`: never panics (a panic while unwinding would abort the test binary).
fn docker_quiet(args: &[&str]) -> Option<Output> {
    Command::new("docker").args(args).output().ok()
}

/// Whether `name` is a container or network this test process named with [`unique`] (`keycloak-rs-pg-*-<pid>-<n>`):
/// cleanup removes these and nothing else, since other sessions share the docker host.
fn ours(name: &str) -> bool {
    let infix = format!("-{}-", std::process::id());
    name.starts_with("keycloak-rs-pg-")
        && name
            .rsplit_once(&infix)
            .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A container this process creates, removed with its anonymous volumes when the handle drops: at the end of the
/// test, after a failed assertion, and while a panic (a startup timeout, say) unwinds. Removing a name that was never
/// created is harmless.
pub struct Container {
    pub name: String,
}

impl Container {
    /// A guard for the container about to be created as `name`.
    pub fn named(name: String) -> Container {
        Container { name }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker_quiet(&["rm", "-f", "-v", &self.name]);
    }
}

pub fn unique(tag: &str) -> String {
    format!(
        "keycloak-rs-pg-{tag}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

/// A port free at the time of the call. Racy as the port for a server to bind; fine for a port that is
/// meant to have no listener.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `KEYCLOAK_RS_POSTGRES=<host:port>`: the external server of the mode described at the top, if set.
pub fn external_server() -> Option<(String, u16)> {
    let spec = std::env::var("KEYCLOAK_RS_POSTGRES").ok()?;
    let (host, port) = spec
        .rsplit_once(':')
        .expect("KEYCLOAK_RS_POSTGRES=<host:port>");
    Some((
        host.to_owned(),
        port.parse().expect("KEYCLOAK_RS_POSTGRES port"),
    ))
}

/// Whether tests must stop here: they need a server of their own to stop, pause or hand to the oracle's container.
pub fn needs_docker(what: &str) -> bool {
    if external_server().is_some() {
        eprintln!("skipped with KEYCLOAK_RS_POSTGRES set: {what} needs Docker mode");
        return true;
    }
    false
}

/// A throwaway PostgreSQL server, reachable from the host on `port` and from containers on `network` as `name`.
/// In the external mode `name` and `network` are empty (no container), `host` is the server's, and `suffix` is
/// appended to every database name.
pub struct Pg {
    pub name: String,
    pub network: String,
    pub port: u16,
    pub host: String,
    suffix: Option<String>,
    databases: Mutex<Vec<String>>,
}

impl Pg {
    pub fn start(tag: &str) -> Pg {
        Pg::start_image(tag, POSTGRES_IMAGE)
    }

    /// [`Pg::start`] on another PostgreSQL image.
    pub fn start_image(tag: &str, image: &str) -> Pg {
        Pg::start_published(tag, image, "127.0.0.1::5432")
    }

    /// [`Pg::start`] on a host port fixed for the container's life, so a `docker stop` and `docker start` keep it.
    pub fn start_pinned(tag: &str) -> Pg {
        let publish = format!("127.0.0.1:{}:5432", free_port());
        Pg::start_published(tag, POSTGRES_IMAGE, &publish)
    }

    /// A `Pg` on the external server, with its database `keycloak` created.
    fn start_external(tag: &str, host: String, port: u16) -> Pg {
        assert!(
            std::env::var_os("KEYCLOAK_RS_RECORD").is_none(),
            "KEYCLOAK_RS_RECORD needs Docker mode: unset KEYCLOAK_RS_POSTGRES"
        );
        let unique = unique(tag);
        let pg = Pg {
            name: String::new(),
            network: String::new(),
            port,
            host,
            suffix: Some(unique.replace("keycloak-rs-pg-", "").replace('-', "_")),
            databases: Mutex::new(Vec::new()),
        };
        // The server may still be starting (a CI service has no readiness gate).
        let deadline = Instant::now() + Duration::from_secs(120);
        while !pg.psql_raw("postgres", "SELECT 1").status.success() {
            assert!(
                Instant::now() < deadline,
                "postgres service did not become ready"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        pg.create_database(DB_NAME);
        pg
    }

    /// The name `db` has on the server: itself in Docker mode, with this `Pg`'s suffix in the external mode (except
    /// the maintenance database `postgres`).
    pub fn db(&self, db: &str) -> String {
        match &self.suffix {
            Some(suffix) if db != "postgres" => format!("{db}_{suffix}"),
            _ => db.to_owned(),
        }
    }

    /// The host a keyclaw on this machine connects to.
    pub fn connect_host(&self) -> String {
        if self.suffix.is_some() {
            self.host.clone()
        } else {
            "127.0.0.1".to_owned()
        }
    }

    fn client(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("PGPASSWORD", DB_PASSWORD).args([
            "-h",
            &self.host,
            "-p",
            &self.port.to_string(),
            "-U",
            DB_USER,
        ]);
        cmd
    }

    fn start_published(tag: &str, image: &str, publish: &str) -> Pg {
        if let Some((host, port)) = external_server() {
            assert!(
                image == POSTGRES_IMAGE && publish == "127.0.0.1::5432",
                "this test needs Docker mode: unset KEYCLOAK_RS_POSTGRES"
            );
            return Pg::start_external(tag, host, port);
        }
        let name = unique(tag);
        docker_ok(&["network", "create", &name]);
        // From here `Pg`'s Drop owns the network and the container: a failed `docker run` or a server that never
        // becomes ready leaves nothing behind.
        let mut pg = Pg {
            port: 0,
            network: name.clone(),
            name,
            host: "127.0.0.1".to_owned(),
            suffix: None,
            databases: Mutex::new(Vec::new()),
        };
        // KEYCLOAK_RS_PG_TMPFS=1 (CI): the data directory of a throwaway database lives in memory, so its
        // fsyncs do not reach the CI VM's flush-bound disk. Only a container on the default image with a random
        // published port: the pinned one (`start_pinned`) is stopped and started and must keep its data.
        let tmpfs = std::env::var_os("KEYCLOAK_RS_PG_TMPFS").is_some()
            && image == POSTGRES_IMAGE
            && publish == "127.0.0.1::5432";
        let mut run = vec![
            "run",
            "-d",
            "--name",
            &pg.name,
            "--network",
            &pg.network,
            "-p",
            publish,
        ];
        if tmpfs {
            // The image's VOLUME is /var/lib/postgresql (PGDATA is below it since 18); the size is a cap, not memory taken.
            run.extend(["--tmpfs", "/var/lib/postgresql:rw,size=2g"]);
        }
        let user = format!("POSTGRES_USER={DB_USER}");
        let password = format!("POSTGRES_PASSWORD={DB_PASSWORD}");
        let db = format!("POSTGRES_DB={DB_NAME}");
        run.extend(["-e", &user, "-e", &password, "-e", &db, image]);
        docker_ok(&run);
        pg.wait_ready();
        let mapping = docker_ok(&["port", &pg.name, "5432/tcp"]);
        let port = mapping
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("mapped port");
        pg.port = port;
        pg
    }

    /// Waits until the server accepts TCP connections (after a start, or a `docker start` of a stopped container).
    pub fn wait_ready(&self) {
        let pg = self;
        // Generous: on a loaded host `docker exec` alone takes tens of seconds.
        let deadline = Instant::now() + Duration::from_secs(300);
        // The entrypoint's temporary server listens on the socket only; TCP readiness means the final server is up.
        loop {
            let out = docker(&[
                "exec",
                &pg.name,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                DB_USER,
            ]);
            if out.status.success() {
                break;
            }
            assert!(Instant::now() < deadline, "postgres did not become ready");
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Waits until a client on the docker network can open a session the way the oracle does: `psql` inside the
    /// container over TCP to the container's own network name (the name the oracle is given as `--db-url-host`) with
    /// the password, which is SCRAM on a fresh connection. `pg_isready` in [`Pg::wait_ready`] only proves the
    /// listener. Returns how long the last attempt took, for [`Pg::state_report`]..
    pub fn wait_connectable(&self) -> Duration {
        if self.suffix.is_some() {
            return Duration::ZERO;
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let began = Instant::now();
            let out = docker(&[
                "exec",
                "-e",
                &format!("PGPASSWORD={DB_PASSWORD}"),
                &self.name,
                "psql",
                "-h",
                &self.name,
                "-U",
                DB_USER,
                "-d",
                "postgres",
                "-X",
                "-q",
                "-At",
                "-c",
                "SELECT 1",
            ]);
            let took = began.elapsed();
            if out.status.success() {
                return took;
            }
            assert!(
                Instant::now() < deadline,
                "postgres did not accept a session over the network name in 120 s:\n{}",
                self.state_report()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// What a failed oracle start needs to tell a database that stopped answering from one that never could: the container's state (a paused or OOM-killed one is named), the session count against
    /// `max_connections` and the sessions by state, how long a fresh session takes to open now, the last 30 log lines,
    /// and the host's load. Every docker call is bounded, so a wedged daemon cannot hide the report.
    pub fn state_report(&self) -> String {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let load = std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_else(|_| "(no /proc/loadavg)".to_owned());
        if self.suffix.is_some() {
            let began = Instant::now();
            let out = self.psql_raw(
                "postgres",
                "SELECT count(*) || ' sessions of max_connections ' || current_setting('max_connections') FROM pg_stat_activity",
            );
            return format!(
                "external server {}:{}: {} (psql {:?} in {:.1?})\nhost load: {}",
                self.host,
                self.port,
                String::from_utf8_lossy(&out.stdout).trim(),
                out.status.code(),
                began.elapsed(),
                load.trim()
            );
        }
        let state = bounded(a(&[
            "inspect",
            "-f",
            "status={{.State.Status}} paused={{.State.Paused}} running={{.State.Running}} exit={{.State.ExitCode}} \
             oom={{.State.OOMKilled}} restarts={{.RestartCount}} started={{.State.StartedAt}} error={{.State.Error}}",
            &self.name,
        ]));
        let began = Instant::now();
        let sessions = bounded(a(&[
            "exec",
            "-e",
            &format!("PGPASSWORD={DB_PASSWORD}"),
            &self.name,
            "psql",
            "-h",
            &self.name,
            "-U",
            DB_USER,
            "-d",
            "postgres",
            "-X",
            "-q",
            "-At",
            "-c",
            "SELECT 'max_connections ' || current_setting('max_connections') || ', superuser_reserved ' || \
             current_setting('superuser_reserved_connections'); \
             SELECT coalesce(datname, '-') || ' ' || coalesce(state, '-') || ' ' || count(*) FROM pg_stat_activity \
             GROUP BY datname, state ORDER BY 1",
        ]));
        let session_probe = began.elapsed();
        let logs = bounded(a(&["logs", "--tail", "30", &self.name]));
        format!(
            "container {}: {}\n--- sessions (a fresh one took {:.1?}) ---\n{}\n--- last 30 database log lines ---\n{}\nhost load: {}",
            self.name,
            state.trim(),
            session_probe,
            sessions.trim(),
            logs.trim_end(),
            load.trim()
        )
    }

    /// Runs SQL through `psql` in the container (unaligned, tuples only, stop on the first error); returns stdout.
    pub fn psql(&self, db: &str, sql: &str) -> String {
        let out = self.psql_raw(db, sql);
        assert!(
            out.status.success(),
            "psql failed: {}\n{sql}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn psql_raw(&self, db: &str, sql: &str) -> Output {
        if self.suffix.is_some() {
            return self
                .client("psql")
                .args([
                    "-d",
                    &self.db(db),
                    "-X",
                    "-q",
                    "-At",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    sql,
                ])
                .output()
                .expect("psql");
        }
        docker(&[
            "exec",
            &self.name,
            "psql",
            "-U",
            DB_USER,
            "-d",
            db,
            "-X",
            "-q",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ])
    }

    /// `psql` for [`contents`]: tab-separated, tuples only.
    fn psql_table_dump(&self, db: &str, sql: &str) -> Output {
        if self.suffix.is_some() {
            return self
                .client("psql")
                .args([
                    "-d",
                    &self.db(db),
                    "-X",
                    "-q",
                    "-At",
                    "-F",
                    "\t",
                    "-v",
                    "ON_ERROR_STOP=1",
                    "-c",
                    sql,
                ])
                .output()
                .expect("psql");
        }
        docker(&[
            "exec",
            &self.name,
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
        ])
    }

    pub fn create_database(&self, db: &str) {
        if self.suffix.is_some() {
            let real = self.db(db);
            self.psql("postgres", &format!("CREATE DATABASE {real}"));
            self.databases.lock().unwrap().push(real);
            return;
        }
        self.psql(DB_NAME, &format!("CREATE DATABASE {db}"));
    }

    /// `pg_dump --schema-only` as the golden was taken: no owners, no privileges.
    pub fn schema_dump(&self, db: &str) -> String {
        if self.suffix.is_some() {
            let out = self
                .client("pg_dump")
                .args([
                    "--schema-only",
                    "--no-owner",
                    "--no-privileges",
                    &self.db(db),
                ])
                .output()
                .expect("pg_dump");
            assert!(
                out.status.success(),
                "pg_dump: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            // The client's minor is whatever the PGDG repository ships; the Docker mode's pg_dump is the server's own
            // version, which the dump also names on its `Dumped from database version` line.
            let server = self.psql("postgres", "SHOW server_version");
            let version = server.trim().split(' ').next().unwrap_or_default();
            let dump = String::from_utf8_lossy(&out.stdout).into_owned();
            let header = regex::Regex::new(r"(?m)^-- Dumped by pg_dump version .*$").unwrap();
            return header
                .replace(&dump, format!("-- Dumped by pg_dump version {version}"))
                .into_owned();
        }
        docker_ok(&[
            "exec",
            &self.name,
            "pg_dump",
            "-U",
            DB_USER,
            "--schema-only",
            "--no-owner",
            "--no-privileges",
            db,
        ])
    }

    fn json(&self, db: &str, sql: &str) -> Value {
        serde_json::from_str(self.psql(db, sql).trim()).expect("psql returned JSON")
    }

    pub fn changelog(&self, db: &str) -> Value {
        self.json(
            db,
            "SELECT coalesce(json_agg(t ORDER BY orderexecuted), '[]') FROM databasechangelog t",
        )
    }

    pub fn changelog_lock(&self, db: &str) -> Value {
        self.json(
            db,
            "SELECT coalesce(json_agg(t ORDER BY id), '[]') FROM databasechangeloglock t",
        )
    }

    pub fn migration_model(&self, db: &str) -> Value {
        self.json(
            db,
            "SELECT coalesce(json_agg(t ORDER BY update_time), '[]') FROM migration_model t",
        )
    }

    pub fn tables(&self, db: &str) -> Vec<String> {
        self.psql(
            db,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() \
             AND table_type = 'BASE TABLE' ORDER BY table_name",
        )
        .lines()
        .map(str::to_owned)
        .collect()
    }

    /// Every row of `table` as a JSON object, in no particular order.
    pub fn rows(&self, db: &str, table: &str) -> Vec<Value> {
        match self.json(
            db,
            &format!("SELECT coalesce(json_agg(t), '[]') FROM {table} t"),
        ) {
            Value::Array(rows) => rows,
            other => panic!("rows of {table}: {other}"),
        }
    }
}

impl Drop for Pg {
    fn drop(&mut self) {
        if self.suffix.is_some() {
            // Never a panic here: a test that failed is already unwinding. An unreachable server leaves its
            // databases for the service's end.
            for db in self.databases.lock().map(|d| d.clone()).unwrap_or_default() {
                let _ = self
                    .client("psql")
                    .args(["-d", "postgres", "-X", "-q", "-c"])
                    .arg(format!("DROP DATABASE IF EXISTS {db} WITH (FORCE)"))
                    .output();
            }
            return;
        }
        let _ = docker_quiet(&["rm", "-f", "-v", &self.name]);
        // A container of this process still attached (an oracle whose own guard did not run) keeps the network
        // alive, and leaked networks exhaust docker's address pools for every session on the host.
        if let Some(out) = docker_quiet(&[
            "network",
            "inspect",
            "-f",
            "{{range .Containers}}{{.Name}}\n{{end}}",
            &self.network,
        ]) {
            for name in String::from_utf8_lossy(&out.stdout).lines() {
                if ours(name.trim()) {
                    let _ = docker_quiet(&["rm", "-f", "-v", name.trim()]);
                }
            }
        }
        // `network rm` can fail transiently on a loaded host; try a few times while the network still exists.
        for _ in 0..5 {
            match docker_quiet(&["network", "rm", &self.network]) {
                Some(out) if out.status.success() => break,
                _ if !docker_quiet(&["network", "inspect", &self.network])
                    .is_some_and(|o| o.status.success()) =>
                {
                    break;
                }
                _ => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    }
}

/// The oracle image with `build --db=postgres` already applied, built once and kept as a local tag.
pub fn oracle_image() -> String {
    static BUILT: Mutex<bool> = Mutex::new(false);
    let mut built = BUILT.lock().unwrap();
    if !*built {
        let present = docker(&["image", "inspect", ORACLE_POSTGRES_IMAGE])
            .status
            .success();
        if !present {
            let base = std::env::var("KEYCLOAK_RS_ORACLE_IMAGE")
                .unwrap_or_else(|_| ORACLE_BASE_IMAGE.to_owned());
            let builder = Container::named(unique("oracle-build"));
            let builder = &builder.name;
            let out = docker(&["run", "--name", builder, &base, "build", "--db=postgres"]);
            let ok = out.status.success();
            if ok {
                docker_ok(&[
                    "commit",
                    "-c",
                    r#"CMD ["start","--optimized"]"#,
                    builder,
                    ORACLE_POSTGRES_IMAGE,
                ]);
            }
            assert!(ok, "oracle build: {}", String::from_utf8_lossy(&out.stdout));
        }
        *built = true;
    }
    ORACLE_POSTGRES_IMAGE.to_owned()
}

/// How a server run ended.
#[derive(Debug)]
pub struct Run {
    pub started: bool,
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// stdout and stderr lines without timestamps, thread-independent, for comparing log content.
    pub fn lines(&self) -> Vec<String> {
        let ts = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ").unwrap();
        self.stdout
            .lines()
            .chain(self.stderr.lines())
            .map(|l| ts.replace(l, "").into_owned())
            .collect()
    }
}

/// Starts the oracle on `pg`/`db` with `args` on top of the connection options; stops it after it has started.
pub fn run_oracle(pg: &Pg, db: &str, args: &[&str]) -> Run {
    let host = format!("--db-url-host={}", pg.name);
    let database = format!("--db-url-database={db}");
    let user = format!("--db-username={DB_USER}");
    let password = format!("--db-password={DB_PASSWORD}");
    let mut all: Vec<&str> = vec![&host, &database, &user, &password];
    all.extend_from_slice(args);
    run_oracle_args(pg, &all)
}

/// Starts the oracle `start --optimized` on `pg`'s network with exactly `args` (no connection options added).
pub fn run_oracle_args(pg: &Pg, args: &[&str]) -> Run {
    run_oracle_with(pg, args, &mut |_| {})
}

/// As [`run_oracle_args`], calling `during` with the host port of the oracle's HTTP listener once it has started.
pub fn run_oracle_with(pg: &Pg, args: &[&str], during: &mut dyn FnMut(u16)) -> Run {
    let image = oracle_image();
    // The oracle opens its first sessions within seconds of starting and gives each 5 s (Agroal's acquisition
    // timeout), so the database must already answer a session over the network name.
    let connect_took = pg.wait_connectable();
    // Removed on every exit, a panic included: a running oracle would also keep `pg`'s network alive.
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
        "--optimized",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend_from_slice(args);
    docker_ok(&cmd);
    let deadline = Instant::now() + startup_timeout();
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
            Instant::now() < deadline,
            "the oracle did not start in time"
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    if started {
        let mapping = docker_ok(&["port", name, "8080/tcp"]);
        let port = mapping
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("mapped HTTP port");
        during(port);
        let _ = docker(&["stop", "-t", "30", name]);
    }
    let exit = docker_ok(&["wait", name]).trim().parse().ok();
    let logs = docker(&["logs", name]);
    let mut stdout = String::from_utf8_lossy(&logs.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&logs.stderr).into_owned();
    if !started {
        // The callers print `stdout` when the oracle did not start: add what tells a database that stopped answering
        // (the oracle's "Acquisition timeout while waiting for new connection") from one that never could.
        stdout.push_str(&format!(
            "\n--- oracle stderr ---\n{}\n--- database, now (before the start a session opened in {:.1?}) ---\n{}\n",
            stderr.trim_end(),
            connect_took,
            pg.state_report()
        ));
    }
    drop(oracle);
    Run {
        started,
        exit,
        stdout,
        stderr,
    }
}

fn rs_home() -> PathBuf {
    let home = std::env::temp_dir().join(unique("home"));
    let _ = std::fs::remove_dir_all(&home);
    for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
    std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// The connection options that point keyclaw at `pg`/`db` from the host.
pub fn rs_db_args(pg: &Pg, db: &str) -> Vec<String> {
    vec![
        "--db=postgres".into(),
        format!("--db-url-host={}", pg.connect_host()),
        format!("--db-url-port={}", pg.port),
        format!("--db-url-database={}", pg.db(db)),
        format!("--db-username={DB_USER}"),
        format!("--db-password={DB_PASSWORD}"),
    ]
}

/// Starts keyclaw `start` with `args`, on ephemeral ports; stops it with SIGTERM once it has started.
pub fn run_rs(args: &[String]) -> Run {
    run_rs_with(args, &mut |_| {})
}

/// As [`run_rs`], calling `during` with the HTTP port once keyclaw has started.
pub fn run_rs_with(args: &[String], during: &mut dyn FnMut(u16)) -> Run {
    run_rs_in(args, &[], &[], during)
}

/// As [`run_rs_with`], with `env` added to the process environment and `files` (paths relative to the Keycloak home,
/// e.g. `data/import/master-realm.json`, and their contents) written into the home before the start.
pub fn run_rs_in(
    args: &[String],
    env: &[(&str, &str)],
    files: &[(&str, &str)],
    during: &mut dyn FnMut(u16),
) -> Run {
    let files: Vec<(&str, &[u8])> = files.iter().map(|(p, c)| (*p, c.as_bytes())).collect();
    run_rs_in_bytes(args, env, &files, during)
}

/// As [`run_rs_in`], with binary `files` (a provider JAR under `providers/`).
pub fn run_rs_in_bytes(
    args: &[String],
    env: &[(&str, &str)],
    files: &[(&str, &[u8])],
    during: &mut dyn FnMut(u16),
) -> Run {
    run_rs_ports(args, env, files, &mut |http, _| during(http))
}

/// The keyclaw a harness started last and has not yet stopped: what [`rs_state_report`] describes.
struct LiveRs {
    pid: u32,
    http: u16,
    management: Option<u16>,
    stdout: server_dump::StderrTail,
    stderr: server_dump::StderrTail,
}

thread_local! {
    // One per test thread: tests run in parallel and each calls `during` on its own thread.
    static LIVE_RS: std::cell::RefCell<Option<LiveRs>> = const { std::cell::RefCell::new(None) };
}

/// What the keyclaw started by [`run_rs_ports`] is doing now, for a probe that got no answer from it (
/// as `tests/oracle.rs` does for a scenario step): its process state, thread stacks, last output lines
/// and whether its listeners answer a liveness probe. Call it from inside the `during` closure, on the thread that
/// started the server; `None` outside one.
pub fn rs_state_report() -> Option<String> {
    LIVE_RS.with(|live| {
        let live = live.borrow();
        let live = live.as_ref()?;
        report_of(live)
    })
}

fn report_of(live: &LiveRs) -> Option<String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    Some(runtime.block_on(server_dump::report(server_dump::Subject {
        pid: Some(live.pid),
        http_port: live.http,
        management_port: live.management,
        stdout: &live.stdout,
        stderr: &live.stderr,
    })))
}

/// As [`run_rs_in_bytes`], calling `during` with the HTTP port and the management port (0 when there is none).
pub fn run_rs_ports(
    args: &[String],
    env: &[(&str, &str)],
    files: &[(&str, &[u8])],
    during: &mut dyn FnMut(u16, u16),
) -> Run {
    let home = rs_home();
    for (path, content) in files {
        let path = home.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    // The database keeps what a start writes, so this server is not started twice: its ports are chosen here, among
    // those nobody holds, and the bound ones reported through a file.
    let mut ports_file = home.as_os_str().to_owned();
    ports_file.push(".ports");
    let ports_file = PathBuf::from(ports_file);
    let _ = std::fs::remove_file(&ports_file);
    let mut child = spawn_retrying(
        Command::new(home.join("bin/kc.sh"))
            .arg("start")
            .arg("--http-enabled=true")
            .arg("--hostname-strict=false")
            .args(args)
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .env("KEYCLOAK_RS_BIND_PORTS", port_guard::bind_ports())
            .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .expect("spawn keyclaw");
    let stdout = Arc::new(Mutex::new(String::new()));
    let stderr = Arc::new(Mutex::new(String::new()));
    // The last lines of each stream, for [`rs_state_report`].
    let out_tail = server_dump::StderrTail::default();
    let err_tail = server_dump::StderrTail::default();
    let drain =
        |stream: Box<dyn Read + Send>, sink: Arc<Mutex<String>>, tail: server_dump::StderrTail| {
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    tail.push(line.clone());
                    let mut s = sink.lock().unwrap();
                    s.push_str(&line);
                    s.push('\n');
                }
            })
        };
    let out_thread = drain(
        Box::new(child.stdout.take().unwrap()),
        stdout.clone(),
        out_tail.clone(),
    );
    let err_thread = drain(
        Box::new(child.stderr.take().unwrap()),
        stderr.clone(),
        err_tail.clone(),
    );
    // Generating RSA keys on a first start is slow in debug builds (seconds per 2048-bit key, a minute or more for
    // 4096 bits under a loaded test run); the oracle gets as long.
    let deadline = Instant::now() + startup_timeout();
    let mut started = false;
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if stdout.lock().unwrap().contains(" started in ") {
            started = true;
            // Written before the started line. The database keeps what this start wrote, so a stranger on keyclaw's
            // port fails with the culprit named instead of a restart.
            if let Err(strangers) = port_guard::check(&mut child, &ports_file) {
                port_guard::fail("a postgres run", &strangers);
            }
            let http = bound_http_port(&ports_file);
            let management = bound_port(&ports_file, "management").unwrap_or(0);
            LIVE_RS.with(|live| {
                *live.borrow_mut() = Some(LiveRs {
                    pid: child.id(),
                    http,
                    management: (management != 0).then_some(management),
                    stdout: out_tail.clone(),
                    stderr: err_tail.clone(),
                })
            });
            during(http, management);
            LIVE_RS.with(|live| *live.borrow_mut() = None);
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            // What the server printed before it went silent says where it stuck.
            let tail = |sink: &Arc<Mutex<String>>| {
                let text = sink.lock().unwrap().clone();
                let from = text.len().saturating_sub(4000);
                let from = (from..text.len())
                    .find(|i| text.is_char_boundary(*i))
                    .unwrap_or(text.len());
                text[from..].to_owned()
            };
            panic!(
                "keyclaw did not start or exit in time ({:?}); stdout tail:\n{}\nstderr tail:\n{}",
                startup_timeout(),
                tail(&stdout),
                tail(&stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let status = child.wait().unwrap();
    let _ = out_thread.join();
    let _ = err_thread.join();
    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_file(&ports_file);
    let stdout = stdout.lock().unwrap().clone();
    let stderr = stderr.lock().unwrap().clone();
    Run {
        started,
        exit: status.code(),
        stdout,
        stderr,
    }
}

/// The port of listener `name` from the file `KEYCLOAK_RS_PORTS_FILE` names (`http=54321,management=54322`).
fn bound_port(ports_file: &Path, name: &str) -> Option<u16> {
    let text = std::fs::read_to_string(ports_file).ok()?;
    text.split(',')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        .and_then(|port| port.trim().parse().ok())
}

/// The HTTP port from the file `KEYCLOAK_RS_PORTS_FILE` names (`http=54321,management=54322`).
fn bound_http_port(ports_file: &Path) -> u16 {
    let text = std::fs::read_to_string(ports_file).expect("keyclaw reports its bound ports");
    text.split(',')
        .find_map(|pair| pair.strip_prefix("http="))
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("no HTTP port in {text:?}"))
}

/// Rows of every table, each table's rows sorted by their JSON text so the comparison ignores physical order; one
/// `psql` round trip for all tables.
pub fn contents(pg: &Pg, db: &str, tables: &[String]) -> BTreeMap<String, Vec<Value>> {
    if tables.is_empty() {
        return BTreeMap::new();
    }
    let sql = tables
        .iter()
        .map(|t| format!("SELECT '{t}', coalesce(json_agg(t), '[]')::text FROM {t} t"))
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let out = pg.psql_table_dump(db, &sql);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // json_agg output can span lines; each table's record starts with its name and a tab.
    let mut result = BTreeMap::new();
    let mut current: Option<(String, String)> = None;
    for line in text.lines() {
        let starts = line
            .split_once('\t')
            .filter(|(name, _)| tables.iter().any(|t| t == name));
        match starts {
            Some((name, rest)) => {
                if let Some((n, json)) = current.take() {
                    result.insert(n, json);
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
        result.insert(n, json);
    }
    result
        .into_iter()
        .map(|(t, json)| {
            let mut rows: Vec<Value> = serde_json::from_str(&json).expect("table rows as JSON");
            rows.sort_by_key(|r| r.to_string());
            (t, rows)
        })
        .collect()
}

pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Where the embedded PostgreSQL snapshot lives.
pub fn golden_dir() -> PathBuf {
    manifest_dir().join("src/storage/postgres/golden")
}

/// A minimal HTTP/1.1 exchange for flow steps: `Connection: close`, the whole answer read; returns status and body.
pub fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    http_within(Duration::from_secs(30), port, method, path, headers, body)
}

/// [`http`] waiting up to `read_timeout` for each read; status 0 when nothing came back within it (or the connection
/// closed without an answer).
pub fn http_within(
    read_timeout: Duration,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    use std::io::Write;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(read_timeout)).unwrap();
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
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Replaces random UUIDs by labels that depend only on the data's structure, so two databases built with different
/// random ids compare equal exactly when they are the same graph. Rows are visited table by table; a row whose text
/// (labels known so far substituted, unknown ids blanked) is unique in its table names its unknown ids after itself.
/// Passes repeat until nothing new is named; ids still unnamed become `{{uuid}}`. The labels do not depend on the
/// order rows come in.
pub fn canonical_ids(
    tables: &BTreeMap<String, Vec<Value>>,
    order: &[&str],
) -> BTreeMap<String, Vec<Value>> {
    fn substitute(v: &Value, labels: &BTreeMap<String, String>) -> Value {
        match v {
            Value::String(s) if is_uuid(s) => {
                Value::String(labels.get(s).cloned().unwrap_or_else(|| "{{uuid}}".into()))
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| substitute(x, labels)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| (k.clone(), substitute(x, labels)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    fn unknown(v: &Value, labels: &BTreeMap<String, String>, out: &mut Vec<String>) {
        match v {
            Value::String(s) if is_uuid(s) && !labels.contains_key(s) && !out.contains(s) => {
                out.push(s.clone())
            }
            Value::Array(a) => a.iter().for_each(|x| unknown(x, labels, out)),
            Value::Object(o) => o.values().for_each(|x| unknown(x, labels, out)),
            _ => {}
        }
    }
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut progress = false;
        for table in order {
            let Some(rows) = tables.get(*table) else {
                continue;
            };
            let texts: Vec<String> = rows
                .iter()
                .map(|r| substitute(r, &labels).to_string())
                .collect();
            // Rows are visited in the order of their text, not as stored: an id that several unique rows hold is
            // named by the first of them, and a table's heap order is insertion order, which is not contract
            // . Visiting by text makes the labels a function of the rows' contents alone.
            let mut visit: Vec<(&Value, &String)> = rows.iter().zip(&texts).collect();
            visit.sort_by(|a, b| a.1.cmp(b.1));
            for (row, text) in visit {
                if texts.iter().filter(|t| *t == text).count() != 1 {
                    continue;
                }
                let mut ids = Vec::new();
                unknown(row, &labels, &mut ids);
                // Columns in name order (JSON objects are ordered maps here).
                let digest = {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    text.hash(&mut h);
                    h.finish()
                };
                for (i, id) in ids.into_iter().enumerate() {
                    labels.insert(id, format!("{{{{{table}#{i}:{digest:016x}}}}}"));
                    progress = true;
                }
            }
        }
        if !progress {
            break;
        }
    }
    tables
        .iter()
        .map(|(t, rows)| {
            let mut rows: Vec<Value> = rows.iter().map(|r| substitute(r, &labels)).collect();
            rows.sort_by_key(|r| r.to_string());
            (t.clone(), rows)
        })
        .collect()
}

#[cfg(test)]
mod state_report_tests {
    use super::*;

    /// the report a failed oracle start prints names a paused database. Docker mode with the swap suites
    /// only, and in `postgres_admin` alone (every test binary that includes this module would run it).
    #[test]
    fn state_report_names_a_paused_database() {
        if std::env::var_os("KEYCLOAK_RS_SWAP").is_none()
            || env!("CARGO_CRATE_NAME") != "postgres_admin"
        {
            return;
        }
        let pg = Pg::start("state-report");
        let took = pg.wait_connectable();
        let healthy = pg.state_report();
        assert!(
            healthy.contains("paused=false") && healthy.contains("max_connections 100"),
            "{healthy}"
        );
        docker_ok(&["pause", &pg.name]);
        let paused = pg.state_report();
        let _ = docker(&["unpause", &pg.name]);
        println!(
            "a session opened in {took:.1?}\n--- healthy ---\n{healthy}\n--- paused ---\n{paused}"
        );
        assert!(paused.contains("paused=true"), "{paused}");
    }

    /// the report of a keyclaw that gave no answer names the process, its last output and the probe. A
    /// `sleep` stands in for the server; in `postgres_tokens` alone (every test binary includes this module).
    #[test]
    fn rs_state_report_describes_a_running_server() {
        if env!("CARGO_CRATE_NAME") != "postgres_tokens" {
            return;
        }
        let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let tail = server_dump::StderrTail::default();
        tail.push("KC-SERVICES0009: last line".into());
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let report = report_of(&LiveRs {
            pid: child.id(),
            http: closed,
            management: None,
            stdout: tail,
            stderr: server_dump::StderrTail::default(),
        })
        .expect("a report");
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            report.contains("keyclaw process:") && report.contains("alive"),
            "{report}"
        );
        assert!(report.contains("KC-SERVICES0009: last line"), "{report}");
        assert!(report.contains("liveness probe"), "{report}");
    }
}
