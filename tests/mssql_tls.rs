//! SQL Server TLS on established sessions, the success side of what tests/mssql_failures.rs compares as
//! failures: for each JDBC `encrypt` / `trustServerCertificate` combination the oracle (Keycloak 26.5.3 `start-dev
//! --db=mssql`, a container on the stand) and keyclaw start on a fresh database and the test records whether the start
//! succeeded and the `encrypt_option` of the server's sessions on that database (`sys.dm_exec_connections`: the whole
//! session encrypted, or only the login). The oracle's outcomes are `tests/mssql/tls.golden.json`;
//! `KEYCLOAK_RS_RECORD=1` rewrites them from the oracle.
//!
//! Servers: `KEYCLOAK_RS_MSSQL_PORT` (the stand's default SQL Server 2022, self-signed certificate, 1433) and
//! `KEYCLOAK_RS_MSSQL_FE_PORT` (a second one with `forceencryption = 1`, e.g. 1434; cases for it are skipped without it).
//! More servers whose certificate a custom CA signed (`tests/mssql/tls/`: `ca.pem` signs `named.pem`, for the
//! DNS name `sql.kc1381.test` only, and `local.pem`, for `localhost` and the IP 127.0.0.1; `ca.jks`/`ca.p12` trust that
//! CA, `other.jks` another one, password `changeit`; the oracle's `keytool` made the stores): `KEYCLOAK_RS_MSSQL_NAMED_PORT`
//! and `KEYCLOAK_RS_MSSQL_LOCAL_PORT` (their cases are skipped without them). `{T}` in a case's properties is that
//! directory, which the oracle's container gets mounted at the same path.
//! Opt-in and stand-local as tests/mssql_pool.rs. `--test-threads=1`.

mod postgres_support;

use postgres_support::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";
const ORACLE: &str = "kc1365-tls-oracle";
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
    let forced = std::env::var("KEYCLOAK_RS_MSSQL_FE_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        == Some(port);
    config.encryption(if forced {
        EncryptionLevel::Required
    } else {
        EncryptionLevel::Off
    });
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

/// The oracle's `start-dev` on `url` as the stand's container on the host network; calls `during` once it listens and
/// returns whether it did (a start that exits is a failure of the start); the container is removed.
fn oracle_run(url: &str, java_opts: &str, during: &mut dyn FnMut(u16)) -> bool {
    let image = std::env::var("KEYCLOAK_RS_MSSQL_ORACLE_IMAGE")
        .unwrap_or_else(|_| "quay.io/keycloak/keycloak:26.5.3".into());
    let http = 28082u16;
    let dir = tls_dir();
    let _ = sh(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    let run = format!(
        "docker run -d --name {ORACLE} --network host -e KC_DB=mssql -e 'JAVA_OPTS_APPEND={java_opts}' -e 'KC_DB_URL={url}' -e KC_DB_USERNAME=sa \
         -e 'KC_DB_PASSWORD={SA}' -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
         -v {dir}:{dir}:ro {image} start-dev --db=mssql --http-port={http} --http-management-port=29002"
    );
    let (ok, text) = sh(&run);
    assert!(ok, "docker run of the oracle: {text}");
    let deadline = Instant::now() + Duration::from_secs(600);
    let started = loop {
        let (_, logs) = sh(&format!("docker logs {ORACLE} 2>&1"));
        if logs.contains("Listening on") {
            break true;
        }
        let (_, running) = sh(&format!(
            "docker inspect -f '{{{{.State.Running}}}}' {ORACLE}"
        ));
        if running.trim() != "true" {
            let errors: Vec<&str> = logs
                .lines()
                .filter(|l| l.contains("ERROR") || l.contains("Failed"))
                .collect();
            eprintln!("the oracle did not start: {}", errors.join(" | "));
            break false;
        }
        assert!(
            Instant::now() < deadline,
            "the oracle did not start:\n{logs}"
        );
        std::thread::sleep(Duration::from_secs(2));
    };
    if started {
        during(http);
    }
    let _ = sh(&format!("docker rm -f -v {ORACLE} >/dev/null 2>&1"));
    started
}

/// (name, server, JDBC properties after `databaseName`).
const CASES: &[(&str, &str, &str)] = &[
    ("encrypt_false", "plain", ";encrypt=false"),
    (
        "encrypt_false_trust",
        "plain",
        ";encrypt=false;trustServerCertificate=true",
    ),
    (
        "encrypt_true_trust",
        "plain",
        ";encrypt=true;trustServerCertificate=true",
    ),
    (
        "default_encrypt_trust",
        "plain",
        ";trustServerCertificate=true",
    ),
    ("encrypt_true_untrusted", "plain", ";encrypt=true"),
    ("force_encryption_encrypt_false", "force", ";encrypt=false"),
    (
        "force_encryption_trust",
        "force",
        ";encrypt=true;trustServerCertificate=true",
    ),
    (
        "ca_store_jks_hostname",
        "named",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=changeit;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_pkcs12_hostname",
        "named",
        ";encrypt=true;trustStore={T}/ca.p12;trustStorePassword=changeit;trustStoreType=PKCS12;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_jks_read_as_pkcs12",
        "named",
        ";trustStore={T}/ca.jks;trustStorePassword=changeit;trustStoreType=PKCS12;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_default_encrypt_hostname",
        "named",
        ";trustStore={T}/ca.jks;trustStorePassword=changeit;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_hostname_wrong",
        "named",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=changeit;hostNameInCertificate=wrong.kc1381.test",
    ),
    (
        "ca_store_no_hostname",
        "named",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=changeit",
    ),
    (
        "ca_not_trusted_hostname",
        "named",
        ";encrypt=true;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_other_store_hostname",
        "named",
        ";encrypt=true;trustStore={T}/other.jks;trustStorePassword=changeit;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_wrong_password",
        "named",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=nope;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_no_password",
        "named",
        ";encrypt=true;trustStore={T}/ca.jks;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_missing_file",
        "named",
        ";encrypt=true;trustStore={T}/absent.jks;trustStorePassword=changeit;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "ca_store_encrypt_false",
        "named",
        ";encrypt=false;trustStore={T}/ca.jks;trustStorePassword=changeit",
    ),
    (
        "ca_trust_server_certificate_wrong_hostname",
        "named",
        ";encrypt=true;trustServerCertificate=true;hostNameInCertificate=wrong.kc1381.test",
    ),
    // The system roots hold the test CA: keyclaw's through `SSL_CERT_FILE`, the oracle's JVM through its
    // default `javax.net.ssl.trustStore`; a public CA missing from the named store cannot be reproduced with a real one
    // (its key is not ours), so a CA the system trusts and the named store lacks stands for it.
    (
        "system_roots_other_store",
        "named",
        ";encrypt=true;trustStore={T}/other.jks;trustStorePassword=changeit;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "system_roots_no_store",
        "named",
        ";encrypt=true;hostNameInCertificate=sql.kc1381.test",
    ),
    (
        "local_store_ip",
        "local",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=changeit",
    ),
    (
        "local_store_hostname_localhost",
        "local",
        ";encrypt=true;trustStore={T}/ca.jks;trustStorePassword=changeit;hostNameInCertificate=localhost",
    ),
];

/// Cases run with the test CA among the system's trust roots.
const SYSTEM_ROOTS: &[&str] = &["system_roots_other_store", "system_roots_no_store"];

/// Cases where keyclaw differs from the oracle (none): compared and printed, not failed on.
const KNOWN_DIVERGENT: &[&str] = &[];

fn tls_dir() -> String {
    manifest_dir()
        .join("tests/mssql/tls")
        .to_string_lossy()
        .into_owned()
}

fn golden_path() -> std::path::PathBuf {
    manifest_dir().join("tests/mssql/tls.golden.json")
}

fn sessions_encryption(db: &Db) -> Value {
    let mut options = db.texts(&format!(
        "SELECT DISTINCT CAST(c.encrypt_option AS varchar(10)) FROM sys.dm_exec_connections c JOIN sys.dm_exec_sessions s \
         ON s.session_id = c.session_id WHERE s.is_user_process = 1 AND s.database_id = DB_ID('{}') \
         AND ISNULL(s.program_name, '') <> '{TEST_APP}'",
        db.name
    ));
    options.sort();
    json!(options)
}

fn case_outcome(
    plain: u16,
    force: Option<u16>,
    name: &str,
    server: &str,
    props: &str,
    record: bool,
) -> Option<Value> {
    let env_port = |name: &str| std::env::var(name).ok().and_then(|p| p.parse::<u16>().ok());
    let port = match server {
        "force" => force?,
        "named" => env_port("KEYCLOAK_RS_MSSQL_NAMED_PORT")?,
        "local" => env_port("KEYCLOAK_RS_MSSQL_LOCAL_PORT")?,
        _ => plain,
    };
    let db = Db::new(port);
    let props = props.replace("{T}", &tls_dir());
    let url = format!(
        "jdbc:sqlserver://127.0.0.1:{port};databaseName={}{props}",
        db.name
    );
    let mut outcome = json!({"started": false});
    let mut during = |_http: u16| {
        std::thread::sleep(Duration::from_secs(3));
        outcome = json!({"started": true, "encrypt_option": sessions_encryption(&db)});
    };
    if record {
        let java_opts = if SYSTEM_ROOTS.contains(&name) {
            format!(
                "-Djavax.net.ssl.trustStore={0}/ca.jks -Djavax.net.ssl.trustStorePassword=changeit",
                tls_dir()
            )
        } else {
            String::new()
        };
        let started = oracle_run(&url, &java_opts, &mut during);
        if !started {
            outcome = json!({"started": false});
        }
    } else {
        let args = vec![
            "--db=mssql".to_owned(),
            format!("--db-url={url}"),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ];
        let ca_file = format!("{}/ca.pem", tls_dir());
        let mut env = vec![
            ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
            ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
        ];
        if SYSTEM_ROOTS.contains(&name) {
            env.push(("SSL_CERT_FILE", ca_file.as_str()));
        }
        let _ = run_rs_in(&args, &env, &[], &mut during);
    }
    eprintln!("{name}: {outcome}");
    Some(outcome)
}

/// Whether the session is encrypted as a whole, or the login only, follows the URL (and the server's
/// `forceencryption`) as the oracle's driver does.
#[test]
fn tls_follows_the_encrypt_properties_as_the_oracle() {
    let Some(plain) = enabled() else { return };
    let force = std::env::var("KEYCLOAK_RS_MSSQL_FE_PORT")
        .ok()
        .and_then(|p| p.parse().ok());
    let only = std::env::var("KEYCLOAK_RS_MSSQL_CASE").ok();
    let path = golden_path();
    let mut golden: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    let mut failures = Vec::new();
    for (name, server, props) in CASES {
        if only.as_deref().is_some_and(|o| !name.contains(o)) {
            continue;
        }
        let Some(got) = case_outcome(plain, force, name, server, props, recording()) else {
            continue;
        };
        if recording() {
            golden[*name] = got;
        } else if got != golden[*name] && KNOWN_DIVERGENT.contains(name) {
            eprintln!(
                "{name}: known divergence, got {got}, oracle {}",
                golden[*name]
            );
        } else if got != golden[*name] {
            failures.push(format!("{name}: got {got}, oracle {}", golden[*name]));
        }
    }
    if recording() {
        std::fs::write(&path, serde_json::to_string_pretty(&golden).unwrap() + "\n").unwrap();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
