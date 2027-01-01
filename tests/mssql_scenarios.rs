//! SQL Server counterparts of tests/postgres.rs scenarios: each starts the oracle (Keycloak 26.5.3 on the
//! dc-pool stand) and keyclaw on fresh databases of the same SQL Server 2022 with the same options, and compares what
//! each left behind.
//!
//! - `without_a_bootstrap_password_no_admin_is_created`: `KC-SERVICES0050` logged, no temporary admin, one realm;
//! - `the_rsa_key_size_spi_option_is_honoured`: `--spi-keys--rsa-generated--key-size` sizes only `rsa-generated`;
//! - `the_schema_option_places_everything_in_that_schema`: `--db-schema` puts the tables, Liquibase's included, in
//!   that schema, with the same columns and constraints as the oracle's.
//!
//! Opt-in, as tests/mssql_tokens.rs: `KEYCLOAK_RS_MSSQL=1`, `KEYCLOAK_RS_MSSQL_PORT` (SQL Server through `ssh -L`),
//! `KEYCLOAK_RS_MSSQL_ORACLE_SSH`, `KEYCLOAK_RS_MSSQL_ORACLE_PORT` (the oracle's HTTP port, tunnelled too), optional
//! `KEYCLOAK_RS_MSSQL_ORACLE_IMAGE`. Without them `cargo test` returns at once. Run with `--test-threads=1`.

mod postgres_support;

use postgres_support::*;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";
const ORACLE: &str = "kc1360-oracle";
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn enabled() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MSSQL")?;
    let port = std::env::var("KEYCLOAK_RS_MSSQL_PORT").ok()?.parse().ok()?;
    if std::env::var_os("KEYCLOAK_RS_MSSQL_ORACLE_SSH").is_none()
        || std::env::var_os("KEYCLOAK_RS_MSSQL_ORACLE_PORT").is_none()
    {
        eprintln!("skipped: set KEYCLOAK_RS_MSSQL_ORACLE_SSH and KEYCLOAK_RS_MSSQL_ORACLE_PORT");
        return None;
    }
    Some(port)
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
}

impl Db {
    fn new(port: u16) -> Db {
        let name = format!(
            "kc1360_{}_{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let db = Db { port, name };
        block_on(async {
            let mut c = connect(port, None).await;
            c.simple_query(format!("CREATE DATABASE {}", db.name))
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
        });
        db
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

    fn stand_url(&self) -> String {
        format!(
            "jdbc:sqlserver://127.0.0.1:1433;databaseName={};encrypt=false",
            self.name
        )
    }

    fn exec(&self, sql: &str) {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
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

struct Remote(Vec<String>);

impl Remote {
    fn run(&self, command: &str) -> (bool, String) {
        let out = std::process::Command::new(&self.0[0])
            .args(&self.0[1..])
            .arg(command)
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

impl Drop for Remote {
    fn drop(&mut self) {
        let _ = self.run(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    }
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The oracle's `start-dev` on `db` with `extra` arguments, as `login` (user, password), with or without the
/// bootstrap admin: its exit code when it exited, `None` when it listened (then it is stopped), and its log.
fn oracle_outcome(
    db: &Db,
    extra: &[&str],
    admin: bool,
    login: (&str, &str),
) -> (Option<i64>, String) {
    oracle_outcome_with(db, extra, admin, login, "")
}

/// As [`oracle_outcome`], with `docker_args` (a provider JAR's `-v`) between `docker run`'s own options and the image.
fn oracle_outcome_with(
    db: &Db,
    extra: &[&str],
    admin: bool,
    login: (&str, &str),
    docker_args: &str,
) -> (Option<i64>, String) {
    oracle_outcome_during(db, extra, admin, login, docker_args, &mut |_| {})
}

/// As [`oracle_outcome_with`], calling `during` with the oracle's HTTP port once it listens (before it is stopped).
fn oracle_outcome_during(
    db: &Db,
    extra: &[&str],
    admin: bool,
    login: (&str, &str),
    docker_args: &str,
    during: &mut dyn FnMut(u16),
) -> (Option<i64>, String) {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .unwrap()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let http: u16 = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let image = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let o = Remote(ssh);
    let _ = o.run(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let bootstrap = if admin {
        "-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin"
    } else {
        ""
    };
    let run = format!(
        "docker run -d --name {ORACLE} --network host -e KC_DB=mssql -e {} -e {} -e {} {bootstrap} {docker_args} \
         {image} start-dev --db=mssql --http-port={http} --http-management-port={} {}",
        quote(&format!("KC_DB_URL={}", db.stand_url())),
        quote(&format!("KC_DB_USERNAME={}", login.0)),
        quote(&format!("KC_DB_PASSWORD={}", login.1)),
        http + 1000,
        extra.join(" ")
    );
    let (ok, text) = o.run(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
        if logs.contains("Listening on") {
            during(http);
            let _ = o.run(&format!("docker stop -t 30 {ORACLE}"));
            let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
            return (None, logs);
        }
        let (_, running) = o.run(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {ORACLE}"
        ));
        if running.trim() != "true" {
            let (_, code) = o.run(&format!(
                "docker inspect -f '{{{{.State.ExitCode}}}}' {ORACLE}"
            ));
            // The log read above may predate the exit: read it again.
            let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
            return (Some(code.trim().parse().unwrap()), logs);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not start in time:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// The oracle's log of a start that must succeed.
fn oracle_log(db: &Db, extra: &[&str], admin: bool) -> String {
    let (exit, log) = oracle_outcome(db, extra, admin, ("sa", SA));
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{log}");
    log
}

/// keyclaw's log of a start on `db` with `args`.
fn rs_log(db: &Db, args: &[&str], admin: bool) -> String {
    let args: Vec<String> = db
        .args()
        .into_iter()
        .chain(args.iter().map(|a| a.to_string()))
        .collect();
    let env: &[(&str, &str)] = if admin {
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ]
    } else {
        &[]
    };
    let run = run_rs_in(&args, env, &[], &mut |_| {});
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    format!("{}\n{}", run.stdout, run.stderr)
}

/// The messages of `log` that name a code, `KC-SERVICES0050` and the temporary admin's.
fn admin_codes(log: &str) -> Vec<&'static str> {
    ["KC-SERVICES0050", "KC-SERVICES0077", "KC-SERVICES0078"]
        .into_iter()
        .filter(|c| log.contains(c))
        .collect()
}

fn no_admin_facts(db: &Db, log: &str) -> Vec<String> {
    let mut facts = vec![format!("codes {:?}", admin_codes(log))];
    for (name, sql) in [
        ("users", "SELECT CAST(count(*) AS varchar) FROM USER_ENTITY"),
        (
            "temp-admin clients",
            "SELECT CAST(count(*) AS varchar) FROM CLIENT WHERE CLIENT_ID = 'temp-admin'",
        ),
        ("realms", "SELECT CAST(count(*) AS varchar) FROM REALM"),
    ] {
        facts.push(format!("{name} {}", db.texts(sql).join(",")));
    }
    facts
}

#[test]
fn without_a_bootstrap_password_no_admin_is_created() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let o_log = oracle_log(&o, &[], false);
    let r_log = rs_log(&r, &[], false);
    let expected = no_admin_facts(&o, &o_log);
    assert_eq!(
        expected,
        [
            "codes [\"KC-SERVICES0050\"]",
            "users 0",
            "temp-admin clients 0",
            "realms 1"
        ],
        "the oracle's own facts"
    );
    assert_eq!(no_admin_facts(&r, &r_log), expected);
}

fn key_bits(db: &Db, provider: &str) -> usize {
    let stored = db.texts(&format!(
        "SELECT cc.VALUE FROM COMPONENT_CONFIG cc JOIN COMPONENT c ON c.ID = cc.COMPONENT_ID \
         WHERE c.PROVIDER_ID = '{provider}' AND cc.NAME = 'privateKey'"
    ));
    keyclaw::crypto::RsaKey::from_stored(stored[0].trim())
        .unwrap()
        .bits()
}

#[test]
fn the_rsa_key_size_spi_option_is_honoured() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let option = "--spi-keys--rsa-generated--key-size=4096";
    oracle_log(&o, &[option], true);
    rs_log(&r, &[option], true);
    let sizes = |db: &Db| {
        (
            key_bits(db, "rsa-generated"),
            key_bits(db, "rsa-enc-generated"),
        )
    };
    assert_eq!(sizes(&o), (4096, 2048), "the oracle's own sizes");
    assert_eq!(sizes(&r), sizes(&o));
}

/// What a database holds in `schema`: columns, constraints and indexes by name, and the changelog's size.
fn schema_facts(db: &Db, schema: &str) -> Vec<String> {
    let mut facts = db.texts(&format!(
        "SELECT 'col ' + c.TABLE_NAME COLLATE DATABASE_DEFAULT + '.' + c.COLUMN_NAME COLLATE DATABASE_DEFAULT + ' ' + c.DATA_TYPE COLLATE DATABASE_DEFAULT + ' ' + \
         CAST(ISNULL(c.CHARACTER_MAXIMUM_LENGTH, -2) AS varchar) + ' ' + c.IS_NULLABLE COLLATE DATABASE_DEFAULT \
         FROM INFORMATION_SCHEMA.COLUMNS c WHERE c.TABLE_SCHEMA = '{schema}' \
         UNION ALL SELECT 'obj ' + o.name COLLATE DATABASE_DEFAULT + ' ' + o.type_desc COLLATE DATABASE_DEFAULT + ' ' + ISNULL(p.name COLLATE DATABASE_DEFAULT, '-') \
         FROM sys.objects o LEFT JOIN sys.objects p ON p.object_id = o.parent_object_id \
         WHERE o.schema_id = SCHEMA_ID('{schema}') AND o.is_ms_shipped = 0 \
         UNION ALL SELECT 'idx ' + o.name COLLATE DATABASE_DEFAULT + '.' + i.name COLLATE DATABASE_DEFAULT + ' ' + i.type_desc COLLATE DATABASE_DEFAULT + ' ' + CAST(i.is_unique AS varchar) \
         FROM sys.indexes i JOIN sys.objects o ON o.object_id = i.object_id \
         WHERE o.schema_id = SCHEMA_ID('{schema}') AND o.is_ms_shipped = 0 AND i.name COLLATE DATABASE_DEFAULT IS NOT NULL"
    ));
    // Generated primary key names end in a random hex suffix.
    let random = regex::Regex::new(r"__[0-9A-F]{16}\b").unwrap();
    for fact in &mut facts {
        *fact = random.replace_all(fact, "__<hex>").into_owned();
    }
    facts.sort();
    facts.push(format!(
        "changelog {}",
        db.texts(&format!(
            "SELECT CAST(count(*) AS varchar) FROM {schema}.DATABASECHANGELOG"
        ))
        .join(",")
    ));
    facts
}

/// The `ExecutionExceptionHandler` messages of a log, without the envelope.
fn handler_errors(log: &str) -> Vec<String> {
    let line = regex::Regex::new(
        r"^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} )?ERROR\s+\[org\.keycloak\.quarkus\.runtime\.cli\.ExecutionExceptionHandler\] \(main\) (.*)$",
    )
    .unwrap();
    log.lines()
        // The oracle here is `start-dev` and keyclaw's harness runs `start`: the mode word differs, nothing else.
        .filter_map(|l| {
            line.captures(l)
                .map(|c| c[1].replace("(production) mode", "(development) mode"))
        })
        .collect()
}

/// A login of `db` whose default schema is `schema` (a `db_owner` user).
fn login_with_schema(db: &Db, schema: &str) -> (String, String) {
    let name = format!("kcs_{}", db.name);
    let password = "Kc_Passw0rd!s".to_owned();
    db.exec(&format!(
        "EXEC('CREATE SCHEMA {schema}'); \
         CREATE LOGIN {name} WITH PASSWORD = '{password}', CHECK_POLICY = OFF; \
         CREATE USER {name} FOR LOGIN {name} WITH DEFAULT_SCHEMA = {schema}; \
         ALTER ROLE db_owner ADD MEMBER {name}; GRANT CREATE SCHEMA TO {name}"
    ));
    (name, password)
}

fn drop_login(db: &Db, name: &str) {
    // The login is server-wide: dropped through master after the database goes (Drop of Db) is too late, so now.
    db.exec(&format!("DROP USER IF EXISTS {name}"));
    block_on(async {
        let mut c = connect(db.port, None).await;
        let _ = c.simple_query(format!("DROP LOGIN {name}")).await;
    });
}

/// `db-schema` that is not the login's own default schema: Liquibase refuses it on SQL Server (it cannot set a
/// default schema per session), keyclaw refuses with the same message and exit code.
#[test]
fn a_schema_option_that_is_not_the_logins_schema_fails_as_the_oracle() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    for db in [&o, &r] {
        db.exec("EXEC('CREATE SCHEMA kc_schema')");
    }
    let option = "--db-schema=kc_schema";
    let (exit, log) = oracle_outcome(&o, &[option], true, ("sa", SA));
    let want = handler_errors(&log);
    assert!(
        exit.is_some() && want.len() >= 2,
        "the oracle: {exit:?} {log}"
    );
    let args: Vec<String> = r.args().into_iter().chain([option.to_owned()]).collect();
    let run = run_rs_in(
        &args,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[],
        &mut |_| {},
    );
    assert!(!run.started, "keyclaw started: {run:?}");
    let got = handler_errors(&format!("{}\n{}", run.stdout, run.stderr));
    assert_eq!(got, want);
    assert_eq!(run.exit.map(i64::from), exit);
    // Nothing was created by either.
    for db in [&o, &r] {
        assert_eq!(
            db.texts("SELECT CAST(count(*) AS varchar) FROM sys.tables"),
            ["0"]
        );
    }
}

/// `db-schema` that is the login's default schema: everything, Liquibase's tables included, lands there.
#[test]
fn the_schema_option_places_everything_in_that_schema() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let (ou, op) = login_with_schema(&o, "kc_schema");
    let (ru, rp) = login_with_schema(&r, "kc_schema");
    let option = "--db-schema=kc_schema";
    let (exit, log) = oracle_outcome(&o, &[option], true, (&ou, &op));
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{log}");
    let mut args = r.args();
    args[2] = format!("--db-username={ru}");
    args[3] = format!("--db-password={rp}");
    args.push(option.to_owned());
    let run = run_rs_in(
        &args,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[],
        &mut |_| {},
    );
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let expected = schema_facts(&o, "kc_schema");
    assert!(
        expected.len() > 500,
        "the oracle's schema has {} facts",
        expected.len()
    );
    for (db, who) in [(&o, "oracle"), (&r, "keyclaw")] {
        assert_eq!(
            db.texts("SELECT CAST(count(*) AS varchar) FROM sys.tables WHERE schema_id = SCHEMA_ID('dbo')"),
            ["0"],
            "nothing of the {who}'s in dbo"
        );
    }
    let got = schema_facts(&r, "kc_schema");
    let diff = expected.iter().zip(&got).find(|(a, b)| a != b);
    drop_login(&o, &ou);
    drop_login(&r, &ru);
    assert!(
        expected == got,
        "{} vs {} facts; first difference {diff:?}",
        expected.len(),
        got.len()
    );
}

/// from 1363: the lock records of a new install under `--db-schema` (whether the oracle qualifies the
/// lock table's name) equal the oracle's: the JPA start and lock records of a start as a login whose default schema is
/// `kc_schema`, the schema's name masked.
#[test]
fn lock_records_under_the_schema_option_match_the_oracle() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let (ou, op) = login_with_schema(&o, "kc_schema");
    let (ru, rp) = login_with_schema(&r, "kc_schema");
    let level = jpa_level();
    let option = "--db-schema=kc_schema";
    let (exit, log) = oracle_outcome(&o, &[option, &level], true, (&ou, &op));
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{log}");
    let want = jpa_start_records(&o, &log);
    let mut args = r.args();
    args[2] = format!("--db-username={ru}");
    args[3] = format!("--db-password={rp}");
    args.push(option.to_owned());
    args.push(level);
    let run = run_rs_in(
        &args,
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ],
        &[],
        &mut |_| {},
    );
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let got = jpa_start_records(&r, &format!("{}\n{}", run.stdout, run.stderr));
    drop_login(&o, &ou);
    drop_login(&r, &ru);
    assert!(
        want.iter().any(|l| l.contains("lock table")),
        "the oracle's records: {want:?}"
    );
    assert!(
        got == want,
        "--- oracle\n{}\n--- keyclaw\n{}",
        want.join("\n"),
        got.join("\n")
    );
}

// ---- Database states: what a start does to a database that is not empty ----

impl Db {
    /// Every table's rows as JSON texts, sorted, by table name (one connection for all).
    fn all_rows(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            let mut texts = async |sql: &str| -> Vec<String> {
                c.simple_query(sql)
                    .await
                    .unwrap()
                    .into_first_result()
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|r| r.get::<&str, _>(0).unwrap_or("NULL").to_owned())
                    .collect()
            };
            let mut out = std::collections::BTreeMap::new();
            for t in texts("SELECT name FROM sys.tables ORDER BY name").await {
                let mut rows = texts(&format!(
                    "SELECT (SELECT x.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) FROM [{t}] x"
                ))
                .await;
                rows.sort();
                out.insert(t, rows);
            }
            out
        })
    }
}

fn stamp() -> String {
    format!(
        "{:?}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    )
}

/// The lines of a log that tell about the schema and the model version, without the envelope's time.
fn state_lines(log: &str) -> Vec<String> {
    let ts = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ").unwrap();
    log.lines()
        .map(|l| ts.replace(l, "").into_owned())
        .filter(|l| {
            l.contains("QuarkusJpaUpdaterProvider]") || l.contains("DefaultMigrationManager]")
        })
        .collect()
}

/// Both servers started on fresh databases: the oracle's and keyclaw's.
fn started_pair(port: u16) -> (Db, Db) {
    let (o, r) = (Db::new(port), Db::new(port));
    oracle_log(&o, &[], true);
    eprintln!("{} oracle started on {}", stamp(), o.name);
    rs_log(&r, &[], true);
    eprintln!("{} keyclaw started on {}", stamp(), r.name);
    (o, r)
}

#[test]
fn a_current_database_is_left_untouched() {
    let Some(port) = enabled() else { return };
    let (o, r) = started_pair(port);
    let (o_before, r_before) = (o.all_rows(), r.all_rows());
    let o_lines = state_lines(&oracle_log(&o, &[], false));
    let r_lines = state_lines(&rs_log(&r, &[], false));
    assert!(
        !o_lines.iter().any(|l| l.contains("database schema")),
        "the oracle: {o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    assert!(o.all_rows() == o_before, "the oracle changed its database");
    assert!(r.all_rows() == r_before, "keyclaw changed the database");
}

#[test]
fn a_newer_database_gets_keycloaks_warning_and_is_not_written() {
    let Some(port) = enabled() else { return };
    let (o, r) = started_pair(port);
    for db in [&o, &r] {
        db.exec("INSERT INTO MIGRATION_MODEL VALUES ('zzzzz', '26.6.0', 2000000000)");
    }
    let (o_before, r_before) = (o.all_rows(), r.all_rows());
    let o_lines = state_lines(&oracle_log(&o, &[], false));
    let r_lines = state_lines(&rs_log(&r, &[], false));
    assert!(
        o_lines.iter().any(|l| l == "WARN  [org.keycloak.storage.datastore.DefaultMigrationManager] (main) Possibly incorrect state of migration. You are trying to run server version '26.5.3' against database, which was already migrated to newer version '26.6.0'."),
        "the oracle: {o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    assert!(o.all_rows() == o_before, "the oracle wrote to its database");
    assert!(r.all_rows() == r_before, "keyclaw wrote to the database");
}

/// The model rows without their ids and times: versions in time order.
fn model_versions(db: &Db) -> Vec<String> {
    db.texts("SELECT VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME, VERSION")
}

#[test]
fn an_older_database_with_the_whole_changelog_gets_a_new_version_row() {
    // What a 26.5.0-26.5.2 database looks like: the same changesets, an older MIGRATION_MODEL row.
    let Some(port) = enabled() else { return };
    let (o, r) = started_pair(port);
    for db in [&o, &r] {
        db.exec(
            "UPDATE MIGRATION_MODEL SET VERSION = '26.5.2', UPDATE_TIME = UPDATE_TIME - 3600000",
        );
    }
    let o_lines = state_lines(&oracle_log(&o, &[], false));
    let r_lines = state_lines(&rs_log(&r, &[], false));
    assert_eq!(r_lines, o_lines);
    assert_eq!(
        model_versions(&o),
        ["26.5.2", "26.5.3"],
        "the oracle's own rows"
    );
    assert_eq!(model_versions(&r), model_versions(&o));
    let ids = |db: &Db| db.texts("SELECT CAST(count(DISTINCT ID) AS varchar) FROM MIGRATION_MODEL");
    assert_eq!(ids(&o), ["2"]);
    assert_eq!(ids(&r), ids(&o));
    // Nothing else changed in the schema's bookkeeping.
    let changelog = |db: &Db| db.texts("SELECT CAST(count(*) AS varchar) FROM DATABASECHANGELOG");
    assert_eq!(changelog(&r), changelog(&o));
}

#[test]
fn a_database_missing_changesets_is_updated() {
    let Some(port) = enabled() else { return };
    let (o, r) = started_pair(port);
    let changesets = "SELECT CAST(count(*) AS varchar) FROM DATABASECHANGELOG WHERE FILENAME = 'META-INF/jpa-changelog-26.6.0.xml'";
    for db in [&o, &r] {
        assert_eq!(db.texts(changesets), ["2"]);
        // A 26.5.2 database: without the two 26.6.0 change sets (and the indexes they create).
        db.exec(
            "DROP INDEX IDX_BROKER_LINK_USER_ID ON BROKER_LINK; \
             DROP INDEX IDX_BROKER_LINK_IDENTITY_PROVIDER ON BROKER_LINK; \
             DELETE FROM DATABASECHANGELOG WHERE FILENAME = 'META-INF/jpa-changelog-26.6.0.xml'; \
             DELETE FROM MIGRATION_MODEL; \
             INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) VALUES ('aaaaaaaaaaaaaaaaaaaaa', '26.5.2', 0)",
        );
        assert_eq!(db.texts(changesets), ["0"]);
    }
    let o_lines = state_lines(&oracle_log(&o, &[], false));
    let r_lines = state_lines(&rs_log(&r, &[], false));
    assert!(
        o_lines.iter().any(|l| l.ends_with(
            "(main) Updating database. Using changelog META-INF/jpa-changelog-master.xml"
        )),
        "the oracle: {o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    for db in [&o, &r] {
        assert_eq!(db.texts(changesets), ["2"]);
    }
    let latest =
        |db: &Db| db.texts("SELECT TOP 1 VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC");
    assert_eq!(latest(&o), ["26.5.3"]);
    assert_eq!(latest(&r), ["26.5.3"]);
    assert_eq!(
        schema_facts(&r, "dbo"),
        schema_facts(&o, "dbo"),
        "the schemas after the update"
    );
    // The change sets' rows are the oracle's (order, checksums).
    let rows = |db: &Db| {
        db.texts(
            "SELECT ID + '|' + AUTHOR + '|' + FILENAME + '|' + CAST(ORDEREXECUTED AS varchar) + '|' + MD5SUM + '|' + EXECTYPE \
             FROM DATABASECHANGELOG WHERE FILENAME = 'META-INF/jpa-changelog-26.6.0.xml' ORDER BY ORDEREXECUTED",
        )
    };
    assert_eq!(rows(&r), rows(&o));
    // A second start changes nothing.
    let before = r.all_rows();
    rs_log(&r, &[], false);
    assert!(
        r.all_rows() == before,
        "a second start changed the database"
    );
}

// ---- The old suite's provider JAR ----

const TESTSUITE_JAR: &str = "integration-arquillian-testsuite-providers-26.5.3.jar";
const INITIALIZING: &str = "INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml";
const INITIALIZING_EXAMPLE: &str = "INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Initializing database schema. Using changelog META-INF/example-changelog.xml";

fn jar_bytes() -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/providers")
            .join(TESTSUITE_JAR),
    )
    .unwrap()
}

/// The oracle's log of a start that must succeed with the JAR in `providers/` (uploaded from this checkout's
/// `tests/fixtures/providers/` to a temporary directory of the stand).
fn oracle_jar_log(db: &Db, admin: bool) -> String {
    let dir = RemoteDir::new(&[], &[]);
    dir.upload(TESTSUITE_JAR, &jar_bytes());
    let mount = format!(
        "-v {}/{TESTSUITE_JAR}:/opt/keycloak/providers/{TESTSUITE_JAR}:ro",
        dir.path
    );
    let (exit, log) = oracle_outcome_with(db, &[], admin, ("sa", SA), &mount);
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{log}");
    log
}

fn rs_jar_log(db: &Db, admin: bool) -> String {
    let env: &[(&str, &str)] = if admin {
        &[
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ]
    } else {
        &[]
    };
    let jar = jar_bytes();
    let path = format!("providers/{TESTSUITE_JAR}");
    let run = run_rs_in_bytes(&db.args(), env, &[(&path, &jar)], &mut |_| {});
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    format!("{}\n{}", run.stdout, run.stderr)
}

/// The rows of the example changelog's table, without their run time and deployment.
fn example_rows(db: &Db) -> Vec<String> {
    db.texts(
        "SELECT ID + '|' + AUTHOR + '|' + FILENAME + '|' + CAST(ORDEREXECUTED AS varchar) + '|' + ISNULL(MD5SUM, 'NULL') + '|' + \
         ISNULL(DESCRIPTION, 'NULL') + '|' + EXECTYPE + '|' + ISNULL(LIQUIBASE, 'NULL') FROM DATABASECHANGELOG_EXAMPLE_EN",
    )
}

/// with the old suite's JAR, `QuarkusJpaUpdaterProvider.update` runs the example JPA entity provider's
/// changelog after the master one under the same lock, into `DATABASECHANGELOG_EXAMPLE_EN`.
#[test]
fn an_empty_database_with_the_old_suite_jar_gets_the_oracles_schema() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let o_lines = state_lines(&oracle_jar_log(&o, true));
    let r_lines = state_lines(&rs_jar_log(&r, true));
    let position = |lines: &[String], want: &str| lines.iter().position(|l| l == want);
    assert!(
        matches!((position(&o_lines, INITIALIZING), position(&o_lines, INITIALIZING_EXAMPLE)), (Some(m), Some(e)) if m < e),
        "the oracle's lines, master first: {o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    let expected = schema_facts(&o, "dbo");
    assert!(expected.len() > 500, "{} facts", expected.len());
    let first = |a: &[String], b: &[String]| {
        a.iter()
            .zip(b)
            .find(|(x, y)| x != y)
            .map(|(x, y)| (x.clone(), y.clone()))
    };
    let got = schema_facts(&r, "dbo");
    assert!(
        expected == got,
        "schemas differ; first difference {:?}",
        first(&expected, &got)
    );
    assert!(
        expected.iter().any(|f| f.contains("EXAMPLE_COMPANY")),
        "the JAR's table is in the oracle's schema"
    );
    assert_eq!(
        example_rows(&o).len(),
        1,
        "the oracle's example changelog rows"
    );
    assert_eq!(example_rows(&r), example_rows(&o));
    // The JAR added to a database created without it: the example changelog alone, then nothing.
    let (o2, r2) = started_pair(port);
    let o_lines = state_lines(&oracle_jar_log(&o2, false));
    let r_lines = state_lines(&rs_jar_log(&r2, false));
    assert!(!o_lines.iter().any(|l| l == INITIALIZING), "{o_lines:?}");
    assert!(
        o_lines.iter().any(|l| l == INITIALIZING_EXAMPLE),
        "{o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    let got = schema_facts(&r2, "dbo");
    assert!(
        schema_facts(&o2, "dbo") == got,
        "schemas differ after adding the JAR"
    );
    assert!(
        got == expected,
        "adding the JAR leaves the schema a fresh start with it leaves"
    );
    assert_eq!(example_rows(&r2), example_rows(&o2));
    let (o_before, r_before) = (o2.all_rows(), r2.all_rows());
    let o_lines = state_lines(&oracle_jar_log(&o2, false));
    let r_lines = state_lines(&rs_jar_log(&r2, false));
    assert!(
        !o_lines.iter().any(|l| l.contains("database schema")),
        "{o_lines:?}"
    );
    assert_eq!(r_lines, o_lines);
    assert!(o2.all_rows() == o_before, "the oracle changed its database");
    assert!(r2.all_rows() == r_before, "keyclaw changed the database");
}

// ---- JPA start and slow-query log records (tests/postgres.rs on PostgreSQL) ----

/// The loggers of the JPA start (`QuarkusJpaConnectionProviderFactory`, `QuarkusJpaUpdaterProvider`) and of the
/// Liquibase DB lock, at DEBUG for the start records check.
const JPA_START_CATEGORIES: &[&str] = &[
    "org.keycloak.quarkus.runtime.storage.database",
    "org.keycloak.connections.jpa.updater.liquibase.lock",
];

fn log_record() -> regex::Regex {
    regex::Regex::new(r"^(TRACE|DEBUG|INFO|WARN|ERROR)\s+\[([^\]]+)\] \([^)]*\) (.*)$").unwrap()
}

/// The records of [`JPA_START_CATEGORIES`] a log has, as `LEVEL text` (level and text, not the envelope);
/// the JDBC URL (host, port, database) and the database name masked.
fn jpa_start_records(db: &Db, log: &str) -> Vec<String> {
    let record = log_record();
    let url = regex::Regex::new(r"jdbc:sqlserver://[^,}]*").unwrap();
    let ts = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ").unwrap();
    log.lines()
        .map(|l| ts.replace(l, "").into_owned())
        .filter_map(|l| {
            let c = record.captures(&l)?;
            JPA_START_CATEGORIES
                .iter()
                .any(|p| c[2].starts_with(p))
                .then(|| {
                    let text = url.replace_all(&c[3], "jdbc:sqlserver://{{url}}");
                    format!("{} {}", &c[1], text.replace(&db.name, "{{db}}"))
                })
        })
        .collect()
}

fn jpa_level() -> String {
    format!(
        "--log-level=info,{}",
        JPA_START_CATEGORIES
            .iter()
            .map(|c| format!("{c}:debug"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// `Database info`, the validation and update records, `Calling migrateModel` and the locks' records of a start on
/// SQL Server: a new install, a restart on the current database, and a start on a database an older 26.5.x migrated.
#[test]
fn jpa_start_records_match_the_oracle() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let level = jpa_level();
    let mut cases = Vec::new();
    for name in ["new_install", "restart", "older_model"] {
        if name == "older_model" {
            for db in [&o, &r] {
                db.exec("UPDATE MIGRATION_MODEL SET VERSION = '26.5.2', UPDATE_TIME = UPDATE_TIME - 3600000");
            }
        }
        let want = jpa_start_records(&o, &oracle_log(&o, &[&level], true));
        eprintln!("{} oracle {name}: {} records", stamp(), want.len());
        let got = jpa_start_records(&r, &rs_log(&r, &[&level], true));
        cases.push((name, want, got));
    }
    let mut failures = Vec::new();
    for (name, want, got) in &cases {
        assert!(
            want.iter().any(|l| l.contains("Database info")),
            "{name}: the oracle's records: {want:?}"
        );
        if got != want {
            failures.push(format!(
                "case {name}\n--- oracle\n{}\n--- keyclaw\n{}",
                want.join("\n"),
                got.join("\n")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// The threshold the slow-query case sets, and how long it holds `USER_ENTITY` locked: well above it, below the
/// 10000 ms default.
const SLOW_QUERY_THRESHOLD_MS: u64 = 300;
const SLOW_QUERY_HOLD: Duration = Duration::from_millis(6000);

/// An admin search for `admin` while `USER_ENTITY` is locked for [`SLOW_QUERY_HOLD`], so the user query waits on SQL
/// Server: the answer's status and whether it waited for the lock.
fn users_search_behind_a_lock(db: &Db, port: u16) -> serde_json::Value {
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
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = [(
        "Authorization".to_owned(),
        format!("Bearer {}", token["access_token"].as_str().unwrap()),
    )];
    let sql = format!(
        "BEGIN TRAN; SELECT TOP 1 1 FROM USER_ENTITY WITH (TABLOCKX, HOLDLOCK); WAITFOR DELAY '00:00:0{:.3}'; COMMIT",
        SLOW_QUERY_HOLD.as_secs_f64()
    );
    std::thread::scope(|s| {
        let holder = s.spawn(|| db.exec(&sql));
        // One connection polls: a new one through the tunnel takes longer than the lock is held would allow.
        block_on(async {
            let mut c = connect(db.port, Some(&db.name)).await;
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                let rows = c
                    .simple_query(
                        "SELECT CAST(count(*) AS varchar) FROM sys.dm_tran_locks \
                         WHERE resource_type = 'OBJECT' AND request_mode = 'X' AND request_status = 'GRANT' \
                         AND resource_database_id = DB_ID() AND resource_associated_entity_id = OBJECT_ID('USER_ENTITY')",
                    )
                    .await
                    .unwrap()
                    .into_first_result()
                    .await
                    .unwrap();
                if rows[0].get::<&str, _>(0) != Some("0") {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the lock was not taken"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let started = std::time::Instant::now();
        let (status, body) = http(
            port,
            "GET",
            "/admin/realms/master/users?username=admin",
            &bearer,
            None,
        );
        let took = started.elapsed();
        holder.join().unwrap();
        assert_eq!(status, 200, "{body}");
        serde_json::json!({
            "status": status,
            "waited above the threshold": took > Duration::from_millis(SLOW_QUERY_THRESHOLD_MS * 2),
        })
    })
}

/// What the two options would change in a log: the records under `org.hibernate.SQL_SLOW` or reporting a
/// slow query, and of the `org.hibernate.SQL` statement records (on, so `db-debug-jpql`'s comments would show),
/// whether there were any and how many begin with a `/* ... */` comment.
fn slow_query_and_jpql_records(log: &str) -> serde_json::Value {
    let record = log_record();
    let ts = regex::Regex::new(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ").unwrap();
    let slow = regex::Regex::new(r"(?i)slow ?query").unwrap();
    let mut slow_records = Vec::new();
    let (mut statements, mut commented) = (0, 0);
    for line in log.lines().map(|l| ts.replace(l, "").into_owned()) {
        let Some(c) = record.captures(&line) else {
            if slow.is_match(&line) {
                slow_records.push(line.clone());
            }
            continue;
        };
        if &c[2] == "org.hibernate.SQL" {
            statements += 1;
            if c[3].trim_start().starts_with("/*") {
                commented += 1;
            }
        } else if c[2].starts_with("org.hibernate.SQL_SLOW") || slow.is_match(&c[3]) {
            slow_records.push(format!("{} [{}] {}", &c[1], &c[2], &c[3]));
        }
    }
    serde_json::json!({
        "slow query records": slow_records,
        "statements logged": statements > 0,
        "statements with a comment": commented,
    })
}

/// `db-log-slow-queries-threshold` and `db-debug-jpql`: on 26.5.3 both reach Hibernate only in a build
/// step, so as run time options a query that waits five times the threshold logs no `org.hibernate.SQL_SLOW` record
/// and no statement carries a JPQL comment. keyclaw must log neither either.
#[test]
fn slow_query_threshold_and_jpql_comments_log_as_the_oracle() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let options = [
        "--bootstrap-admin-username=admin",
        "--bootstrap-admin-password=admin",
        &format!("--db-log-slow-queries-threshold={SLOW_QUERY_THRESHOLD_MS}"),
        "--db-debug-jpql=true",
        "--log-level=info,org.hibernate.SQL:debug",
    ];
    let mut o_search = serde_json::Value::Null;
    let (exit, o_log) = oracle_outcome_during(&o, &options, false, ("sa", SA), "", &mut |p| {
        o_search = users_search_behind_a_lock(&o, p)
    });
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{o_log}");
    let mut r_search = serde_json::Value::Null;
    let args: Vec<String> = r
        .args()
        .into_iter()
        .chain(options.iter().map(|a| a.to_string()))
        .collect();
    let run = run_rs_in(&args, &[], &[], &mut |p| {
        r_search = users_search_behind_a_lock(&r, p)
    });
    assert!(run.started, "{run:?}");
    let want = serde_json::json!({
        "users search": o_search,
        "records": slow_query_and_jpql_records(&o_log),
    });
    assert_eq!(
        want["users search"]["waited above the threshold"], true,
        "the oracle's own search: {want}"
    );
    assert_eq!(want["records"]["statements logged"], true, "{want}");
    let got = serde_json::json!({
        "users search": r_search,
        "records": slow_query_and_jpql_records(&format!("{}\n{}", run.stdout, run.stderr)),
    });
    assert_eq!(
        serde_json::to_string_pretty(&got).unwrap(),
        serde_json::to_string_pretty(&want).unwrap(),
        "{run:?}"
    );
}

// ---- the bootstrap rollbacks ----------------------------------------------------------------------

/// A directory on the stand holding `files` (relative path, content), removed on drop; a `fifo` is made too.
struct RemoteDir {
    ssh: Vec<String>,
    path: String,
}

impl RemoteDir {
    fn new(files: &[(&str, &str)], fifos: &[&str]) -> RemoteDir {
        use base64::Engine;
        let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
            .unwrap()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let path = format!(
            "/tmp/kc1364-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let remote = Remote(ssh.clone());
        let mut script = format!("rm -rf {path}; mkdir -p {path}; ");
        for (name, content) in files {
            let b64 = base64::engine::general_purpose::STANDARD.encode(content);
            script.push_str(&format!(
                "mkdir -p $(dirname {path}/{name}); echo {b64} | base64 -d > {path}/{name}; "
            ));
        }
        for name in fifos {
            script.push_str(&format!("mkfifo {path}/{name}; chmod 666 {path}/{name}; "));
        }
        script.push_str(&format!("chmod 755 {path}"));
        let (ok, text) = remote.run(&script);
        std::mem::forget(remote);
        assert!(ok, "preparing {path}: {text}");
        RemoteDir { ssh, path }
    }
}

impl RemoteDir {
    /// Runs `command` on the stand, without the `Remote`'s cleanup of the oracle container.
    fn run(&self, command: &str) -> String {
        let remote = Remote(self.ssh.clone());
        let (ok, text) = remote.run(command);
        std::mem::forget(remote);
        assert!(ok, "{command}: {text}");
        text
    }

    /// The realms of the `*-realm.json` files in the order the file system lists them, which is `File.listFiles`'s.
    fn listed_realms(&self) -> Vec<String> {
        self.run(&format!("ls -U {}", self.path))
            .lines()
            .filter_map(|n| n.strip_suffix("-realm.json"))
            .map(str::to_owned)
            .collect()
    }

    fn mkfifo(&self, name: &str) {
        let path = format!("{}/{name}", self.path);
        self.run(&format!("mkfifo {path} && chmod 666 {path}"));
    }

    /// Writes `bytes` (too long for a command line) to `name` through the command's standard input.
    fn upload(&self, name: &str, bytes: &[u8]) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let path = format!("{}/{name}", self.path);
        let mut child = Command::new(&self.ssh[0])
            .args(&self.ssh[1..])
            .arg(format!("cat > {path} && chmod 644 {path}"))
            .stdin(Stdio::piped())
            .spawn()
            .expect("ssh");
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        assert!(child.wait().unwrap().success(), "uploading {path}");
    }
}

impl Drop for RemoteDir {
    fn drop(&mut self) {
        let remote = Remote(self.ssh.clone());
        let _ = remote.run(&format!("rm -rf {}", self.path));
        std::mem::forget(remote);
    }
}

/// The oracle's `kc.sh <args>` (no `--db` flags beyond the environment), as `sa` on `db`, with `dir` mounted at
/// `/import`, until it exits, or, with `until`, until its log holds that text (then it is killed, as a crash would):
/// its exit code (`None` when killed) and its log.
fn oracle_cli(
    db: &Db,
    args: &str,
    env: &[(&str, &str)],
    dir: Option<&RemoteDir>,
    until: Option<&str>,
) -> (Option<i64>, String) {
    let ssh: Vec<String> = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_SSH")
        .unwrap()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let image = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let o = Remote(ssh);
    let _ = o.run(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let mut envs = String::new();
    for (k, v) in env {
        envs.push_str(&format!("-e {} ", quote(&format!("{k}={v}"))));
    }
    let mount = dir
        .map(|d| format!("-v {}:/import", d.path))
        .unwrap_or_default();
    let run = format!(
        "docker run -d --name {ORACLE} --network host -e KC_DB=mssql -e {} -e KC_DB_USERNAME=sa -e {} {envs} {mount} \
         {image} {args}",
        quote(&format!("KC_DB_URL={}", db.stand_url())),
        quote(&format!("KC_DB_PASSWORD={SA}")),
    );
    let (ok, text) = o.run(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
        if let Some(text) = until {
            if logs.contains(text) {
                let _ = o.run(&format!("docker kill {ORACLE}"));
                let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
                return (None, logs);
            }
        }
        let (_, running) = o.run(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {ORACLE}"
        ));
        if running.trim() != "true" {
            let (_, code) = o.run(&format!(
                "docker inspect -f '{{{{.State.ExitCode}}}}' {ORACLE}"
            ));
            let (_, logs) = o.run(&format!("docker logs {ORACLE} 2>&1"));
            return (Some(code.trim().parse().unwrap()), logs);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the oracle did not finish in time:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// keyclaw's `kc.sh import <flag>=<home>/<target>` on `db`, files written under a throwaway home first; with `until`,
/// killed once its output holds that text. The exit code (`None` when killed) and stdout plus stderr.
fn rs_import(
    db: &Db,
    flag: &str,
    target: &str,
    files: &[(&str, &str)],
    fifos: &[&str],
    env: &[(&str, &str)],
    until: Option<&str>,
) -> (Option<i32>, String) {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let home = std::env::temp_dir().join(unique("import-home"));
    for dir in ["bin", "conf", "data"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    install_keyclaw(&home.join("bin/kc.sh"));
    for (name, content) in files {
        let path = home.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    for name in fifos {
        let fifo = home.join(name);
        let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
        assert!(made.success(), "mkfifo {}", fifo.display());
    }
    let mut child = spawn_retrying(
        Command::new(home.join("bin/kc.sh"))
            .arg("import")
            .arg(format!("{flag}={}", home.join(target).display()))
            .args(db.args())
            .env_clear()
            .env("KC_RUN_IN_CONTAINER", "true")
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .expect("run keyclaw import");
    let (lines, seen) = std::sync::mpsc::channel();
    for stream in [
        Box::new(child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
        Box::new(child.stderr.take().unwrap()),
    ] {
        let lines = lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let _ = lines.send(line);
            }
        });
    }
    drop(lines);
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let mut log = Vec::new();
    let mut killed = false;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match seen.recv_timeout(left) {
            Ok(line) => {
                let hit = until.is_some_and(|u| line.contains(u));
                log.push(line);
                if hit {
                    let _ = child.kill();
                    killed = true;
                    break;
                }
            }
            // Both streams closed: the process exited.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(_) => {
                let _ = child.kill();
                panic!("keyclaw import did not finish:\n{}", log.join("\n"));
            }
        }
    }
    let status = child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&home);
    if until.is_some() {
        assert!(killed, "{:?} never logged:\n{}", until, log.join("\n"));
    }
    (if killed { None } else { status.code() }, log.join("\n"))
}

/// The `ExecutionExceptionHandler` lines of `log`, as keyclaw words them; the oracle's `start-dev` says
/// `(development)` where `start` says `(production)`.
fn handler_errors_of(log: &str) -> Vec<String> {
    log.lines()
        .filter_map(|l| l.split_once("ExecutionExceptionHandler] (main) "))
        .map(|(_, m)| m.replace("(development)", "(production)"))
        .collect()
}

/// What a rolled-back bootstrap leaves: the row counts of the tables the bootstrap fills.
fn table_counts(db: &Db) -> Vec<String> {
    [
        "REALM",
        "USER_ENTITY",
        "CLIENT",
        "KEYCLOAK_ROLE",
        "CREDENTIAL",
    ]
    .into_iter()
    .map(|t| {
        format!(
            "{t} {}",
            db.texts(&format!("SELECT CAST(count(*) AS varchar) FROM {t}"))
                .join(",")
        )
    })
    .collect()
}

/// One outcome of an import or a start, as the two targets are compared.
fn cli_facts(db: &Db, exit: Option<i64>, log: &str) -> serde_json::Value {
    serde_json::json!({
        "exit": exit,
        "errors": handler_errors_of(log),
        "codes": admin_codes(log),
        "counts": table_counts(db),
    })
}

/// On SQL Server: on a new install the master realm and the temporary admin are created in one transaction,
/// so `createTemporaryAdmin`'s abort (on the user, or on the service account after the user) leaves no realm, user or
/// client, and the next start is a new install.
#[test]
fn a_temporary_admin_abort_rolls_the_new_install_back() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let master = r#"{"realm":"master","enabled":true,"users":[{"username":"admin","enabled":true}],"clients":[{"clientId":"temp-admin","enabled":true}]}"#;
    let cases: [(&str, &[(&str, &str)]); 2] = [
        (
            "user account",
            &[
                ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
                ("KC_BOOTSTRAP_ADMIN_PASSWORD", "pw"),
            ],
        ),
        (
            "service account",
            &[
                ("KC_BOOTSTRAP_ADMIN_USERNAME", "boss"),
                ("KC_BOOTSTRAP_ADMIN_PASSWORD", "pw"),
                ("KC_BOOTSTRAP_ADMIN_CLIENT_SECRET", "s3cret"),
            ],
        ),
    ];
    for (what, env) in cases {
        let dir = RemoteDir::new(&[("realm.json", master)], &[]);
        let (exit, log) = oracle_cli(
            &o,
            "import --file=/import/realm.json",
            env,
            Some(&dir),
            None,
        );
        let want = cli_facts(&o, exit, &log);
        let message = format!(
            "ERROR: Aborting startup and the creation of the master realm, because the temporary admin {what} could not be created."
        );
        assert!(
            want["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| *e == message),
            "the oracle's own errors for {what}: {want}"
        );
        assert_eq!(want["exit"], 1, "{want}");
        assert!(
            want["counts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c.as_str().unwrap().ends_with(" 0")),
            "the oracle's own rollback for {what}: {want}\n{log}"
        );
        let (exit, log) = rs_import(
            &r,
            "--file",
            "data/realm.json",
            &[("data/realm.json", master)],
            &[],
            env,
            None,
        );
        let got = cli_facts(&r, exit.map(i64::from), &log);
        assert_eq!(
            serde_json::to_string_pretty(&got).unwrap(),
            serde_json::to_string_pretty(&want).unwrap(),
            "{what}\n{log}"
        );
    }
    let o_log = oracle_log(&o, &[], false);
    let r_log = rs_log(&r, &[], false);
    let expected = no_admin_facts(&o, &o_log);
    assert_eq!(
        expected[3], "realms 1",
        "the oracle's next start: {expected:?}"
    );
    assert_eq!(no_admin_facts(&r, &r_log), expected);
}

/// The answers of a started server after an import failure: the realm list, the two realms' public documents and the
/// master user count, with the token request of the bootstrap admin that precedes them.
fn after_import_failure(port: u16) -> serde_json::Value {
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
    let token: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = [(
        "Authorization".to_owned(),
        format!("Bearer {}", token["access_token"].as_str().unwrap()),
    )];
    let (status, body) = http(
        port,
        "GET",
        "/admin/realms?briefRepresentation=true",
        &bearer,
        None,
    );
    let realms: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = realms
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["realm"].as_str().unwrap())
        .collect();
    let mut answers = vec![serde_json::json!(["realms", status, names])];
    for (path, headers) in [
        ("/realms/app", &[][..]),
        ("/realms/app2", &[][..]),
        ("/admin/realms/master/users/count", &bearer[..]),
    ] {
        let (status, body) = http(port, "GET", path, headers, None);
        let body = if path.ends_with("count") {
            body
        } else {
            String::new()
        };
        answers.push(serde_json::json!([path, status, body]));
    }
    serde_json::Value::Array(answers)
}

/// On SQL Server: an import that fails part-way on a new install (`kc.sh import --dir`, then `start
/// --import-realm` with master and a realm whose users file names another realm) leaves nothing behind, and the start
/// after both is a new install that holds only master and its bootstrap admin.
#[test]
fn an_import_failure_on_a_new_install_rolls_the_new_install_back() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let given = [
        ("app2-realm.json", "{\"realm\":\"app2\",\"enabled\":true}\n"),
        (
            "app2-users-0.json",
            "{\"realm\":\"elsewhere\",\"users\":[{\"username\":\"u2\",\"enabled\":true}]}\n",
        ),
    ];
    let dir = RemoteDir::new(&given, &[]);
    let (exit, log) = oracle_cli(&o, "import --dir=/import", &[], Some(&dir), None);
    let want = cli_facts(&o, exit, &log);
    assert_eq!(want["exit"], 1, "{want}");
    assert!(
        want["errors"].as_array().unwrap().iter().any(|e| e
            == "ERROR: Trying to import users into invalid realm. Realm name: app2, Expected realm name: elsewhere"),
        "the oracle's own error: {want}"
    );
    assert!(
        want["counts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c.as_str().unwrap().ends_with(" 0")),
        "{want}"
    );
    let files: Vec<(String, &str)> = given
        .iter()
        .map(|(n, c)| (format!("data/given/{n}"), *c))
        .collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let (exit, log) = rs_import(&r, "--dir", "data/given", &files, &[], &[], None);
    let got = cli_facts(&r, exit.map(i64::from), &log);
    assert_eq!(
        serde_json::to_string_pretty(&got).unwrap(),
        serde_json::to_string_pretty(&want).unwrap(),
        "kc.sh import\n{log}"
    );

    let start = [
        (
            "master-realm.json",
            "{\"realm\":\"master\",\"enabled\":true}\n",
        ),
        ("app-realm.json", "{\"realm\":\"app\",\"enabled\":true}\n"),
        (
            "app-users-0.json",
            "{\"realm\":\"elsewhere\",\"users\":[{\"username\":\"u1\",\"enabled\":true}]}\n",
        ),
    ];
    let dir = RemoteDir::new(&start, &[]);
    let mount = format!("-v {}:/opt/keycloak/data/import", dir.path);
    let (exit, log) = oracle_outcome_with(&o, &["--import-realm"], true, ("sa", SA), &mount);
    let want = cli_facts(&o, exit, &log);
    assert_eq!(want["exit"], 1, "the oracle's own start: {want}\n{log}");
    assert!(
        log.contains("Realm 'master' imported"),
        "master is imported first, as the oracle does: {log}"
    );
    assert!(
        want["counts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c.as_str().unwrap().ends_with(" 0")),
        "{want}"
    );
    let files: Vec<(String, &str)> = start
        .iter()
        .map(|(n, c)| (format!("data/import/{n}"), *c))
        .collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let mut args = r.args();
    args.push("--import-realm".into());
    let admin = [
        ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
    ];
    let run = run_rs_in(&args, &admin, &files, &mut |_| {});
    assert!(!run.started, "{run:?}");
    let log = format!("{}\n{}", run.stdout, run.stderr);
    let got = cli_facts(&r, run.exit.map(i64::from), &log);
    assert_eq!(
        serde_json::to_string_pretty(&got).unwrap(),
        serde_json::to_string_pretty(&want).unwrap(),
        "start --import-realm\n{log}"
    );
    assert_eq!(
        log.contains("Realm 'master' imported"),
        true,
        "keyclaw imports master first: {log}"
    );

    // The start after both is a new install again: master and its admin only.
    let mut o_answers = serde_json::Value::Null;
    let (exit, o_log) = oracle_outcome_during(&o, &[], true, ("sa", SA), "", &mut |p| {
        o_answers = after_import_failure(p)
    });
    assert!(exit.is_none(), "the oracle exited {exit:?}:\n{o_log}");
    let mut r_answers = serde_json::Value::Null;
    let mut args = r.args();
    args.extend([
        "--bootstrap-admin-username=admin".to_owned(),
        "--bootstrap-admin-password=admin".to_owned(),
    ]);
    let run = run_rs_in(&args, &[], &[], &mut |p| {
        r_answers = after_import_failure(p)
    });
    assert!(run.started, "{run:?}");
    let want = serde_json::json!({
        "answers": o_answers,
        "codes": admin_codes(&o_log),
        "counts": table_counts(&o),
    });
    assert_eq!(
        want["answers"][0][2],
        serde_json::json!(["master"]),
        "the oracle's own realms: {want}"
    );
    let got = serde_json::json!({
        "answers": r_answers,
        "codes": admin_codes(&format!("{}\n{}", run.stdout, run.stderr)),
        "counts": table_counts(&r),
    });
    assert_eq!(
        serde_json::to_string_pretty(&got).unwrap(),
        serde_json::to_string_pretty(&want).unwrap(),
        "{run:?}"
    );
}

/// On SQL Server: a process that dies inside the new install's bootstrap leaves no realm. `kc.sh import
/// --dir` imports one realm, then blocks reading the other's users file (a FIFO) and is killed there: neither master
/// nor the imported realm may be in the database, on the oracle (`docker kill`) and on keyclaw alike. keyclaw imports
/// in name order (`a`, then `b`); the oracle in directory listing order (`DirImportProvider.getRealmsToImport`,
/// `File.listFiles`), so its FIFO goes to the realm the stand's directory lists second.
#[test]
fn a_process_killed_inside_the_new_install_bootstrap_leaves_sql_server_empty() {
    let Some(port) = enabled() else { return };
    let (o, r) = (Db::new(port), Db::new(port));
    let files = [
        ("a-realm.json", r#"{"realm":"a","enabled":true}"#),
        ("b-realm.json", r#"{"realm":"b","enabled":true}"#),
    ];
    let dir = RemoteDir::new(&files, &[]);
    let listed = dir.listed_realms();
    assert_eq!(listed.len(), 2, "{listed:?}");
    dir.mkfifo(&format!("{}-users-0.json", listed[1]));
    let first = format!("Realm '{}' imported", listed[0]);
    let (exit, log) = oracle_cli(&o, "import --dir=/import", &[], Some(&dir), Some(&first));
    assert_eq!(
        exit, None,
        "the oracle was killed after importing {}:\n{log}",
        listed[0]
    );
    let want = table_counts(&o);
    assert!(
        want.iter().all(|c| c.ends_with(" 0")),
        "the oracle's own rollback: {want:?}\n{log}"
    );
    let files: Vec<(String, &str)> = files
        .iter()
        .map(|(n, c)| (format!("data/import/{n}"), *c))
        .collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    let (exit, log) = rs_import(
        &r,
        "--dir",
        "data/import",
        &files,
        &["data/import/b-users-0.json"],
        &[],
        Some("Realm 'a' imported"),
    );
    assert_eq!(exit, None, "keyclaw was killed after importing a:\n{log}");
    assert_eq!(table_counts(&r), want, "{log}");
}
