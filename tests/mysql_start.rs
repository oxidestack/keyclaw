//! MariaDB and MySQL in `start`, against throwaway `mariadb:11.8` and `mysql:8.4` containers:
//!
//! - `migration-strategy=manual` with `initialize-empty=false` on an empty database writes Liquibase's creation script
//!   to `migration-export`, leaves the two Liquibase tables, and exits 1 with `Database not initialized, please
//!   initialize database with <file>`. The script is the oracle's (`src/storage/mysql/golden/`); only the header's
//!   `Ran at` and `Against` lines and the deployment id differ per run.
//! - a `db-pool-max-lifetime` that is not below the server's `wait_timeout` (28800) warns with the oracle's text
//!   (`QuarkusJpaConnectionProviderFactory.checkMySQLWaitTimeout`); the vendor default (`PT7H50M`) does not.
//!
//! Opt-in like the swap harness (needs Docker): `KEYCLOAK_RS_MYSQL=1 cargo test --test mysql_start`; plain
//! `cargo test` returns at once. The oracle's texts were recorded by hand on the same images.

mod postgres_support;

use postgres_support::*;
use std::process::Command;
use std::time::{Duration, Instant};

const MARIADB_IMAGE: &str = "mirror.gcr.io/mariadb:11.8";
const MYSQL_IMAGE: &str = "mirror.gcr.io/mysql:8.4";

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_MYSQL").is_some()
}

struct Server {
    _guard: Container,
    name: String,
    vendor: &'static str,
    port: u16,
}

impl Server {
    fn start(vendor: &'static str) -> Server {
        let name = format!(
            "keycloak-rs-1178-t-{vendor}-{}-{}",
            std::process::id(),
            free_port()
        );
        let guard = Container::named(name.clone());
        let (image, env): (&str, [&str; 4]) = if vendor == "mariadb" {
            (
                MARIADB_IMAGE,
                [
                    "MARIADB_ROOT_PASSWORD=root",
                    "MARIADB_DATABASE=test",
                    "MARIADB_USER=test",
                    "MARIADB_PASSWORD=test",
                ],
            )
        } else {
            (
                MYSQL_IMAGE,
                [
                    "MYSQL_ROOT_PASSWORD=root",
                    "MYSQL_DATABASE=test",
                    "MYSQL_USER=test",
                    "MYSQL_PASSWORD=test",
                ],
            )
        };
        let mut args = vec!["run", "-d", "--name", &name, "-p", "127.0.0.1::3306"];
        for e in &env {
            args.extend(["-e", e]);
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

fn run(server: &Server, extra: &[&str]) -> Run {
    let mut args = server.args();
    args.extend(extra.iter().map(|s| s.to_string()));
    run_rs(&args)
}

/// The recorded script with the per-run fields blanked.
fn masked(script: &str) -> String {
    let deployment = regex::Regex::new(r"'\d{10}'\);$").unwrap();
    script
        .lines()
        .map(|l| {
            if l.starts_with("--  Ran at: ") {
                "--  Ran at: {{ran-at}}".to_owned()
            } else if l.starts_with("--  Against: ") {
                "--  Against: {{against}}".to_owned()
            } else {
                deployment.replace(l, "'{{deployment}}');").into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn recorded(vendor: &str) -> String {
    let path = manifest_dir().join(format!(
        "src/storage/mysql/golden/update-script-{vendor}.sql"
    ));
    std::fs::read_to_string(path)
        .unwrap()
        .replace("golden_db.", "test.")
}

fn manual(vendor: &'static str) {
    let server = Server::start(vendor);
    let dir = std::env::temp_dir().join(unique("mysql-export"));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("update.sql");
    let export = format!(
        "--spi-connections-jpa-quarkus-migration-export={}",
        file.display()
    );
    let run = run(
        &server,
        &[
            "--spi-connections-jpa-quarkus-migration-strategy=manual",
            "--spi-connections-jpa-quarkus-initialize-empty=false",
            &export,
        ],
    );
    let script = std::fs::read_to_string(&file);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    let lines = run.lines();
    assert!(
        lines.iter().any(|l| l == &format!(
            "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ERROR: Database not initialized, please initialize database with {}",
            file.display()
        )),
        "{run:?}"
    );
    let script = script.unwrap_or_else(|e| panic!("no export: {e}\n{run:?}"));
    assert!(script.contains("--  Ran at: "), "{script:.300}");
    let ran_at = script
        .lines()
        .find_map(|l| l.strip_prefix("--  Ran at: "))
        .unwrap();
    assert!(
        regex::Regex::new(r"^\d{1,2}/\d{1,2}/\d\d, \d{1,2}:\d\d\u{202f}(AM|PM)$")
            .unwrap()
            .is_match(ran_at),
        "{ran_at:?}"
    );
    let against = script
        .lines()
        .find_map(|l| l.strip_prefix("--  Against: "))
        .unwrap();
    if vendor == "mariadb" {
        assert_eq!(
            against,
            format!("test@jdbc:mariadb://127.0.0.1:{}/test", server.port)
        );
    } else {
        let user = against.split("@jdbc:").next().unwrap();
        assert!(user.starts_with("test@"), "{against}");
        assert!(
            against.ends_with(&format!("@jdbc:mysql://127.0.0.1:{}/test", server.port)),
            "{against}"
        );
    }
    let expected = masked(&recorded(vendor));
    let actual = masked(&script);
    if let Some((n, (e, a))) = expected
        .lines()
        .zip(actual.lines())
        .enumerate()
        .find(|(_, (e, a))| e != a)
    {
        panic!("line {}: oracle {e:.200}\nkeyclaw {a:.200}", n + 1);
    }
    assert_eq!(expected.lines().count(), actual.lines().count());
    assert_eq!(
        server.sql("SHOW TABLES"),
        "DATABASECHANGELOG\nDATABASECHANGELOGLOCK"
    );
    assert_eq!(
        server
            .sql("SELECT ID, LOCKED, LOCKGRANTED, LOCKEDBY FROM DATABASECHANGELOGLOCK ORDER BY ID"),
        "1\t0\tNULL\tNULL\n1000\t0\tNULL\tNULL"
    );
    assert_eq!(server.sql("SELECT COUNT(*) FROM DATABASECHANGELOG"), "0");
}

fn warning(vendor: &'static str) {
    let server = Server::start(vendor);
    let text = format!(
        "{vendor} 'wait_timeout=28800' is less than or equal to the configured 'db-pool-max-lifetime' duration. This can cause 'No operations allowed after connection closed' exceptions, which can impact Keycloak operations. To avoid such issues, set 'db-pool-max-lifetime' to a duration smaller than '28800' seconds."
    );
    let line = format!(
        "WARN  [org.keycloak.quarkus.runtime.storage.database.jpa.QuarkusJpaConnectionProviderFactory] (main) {text}"
    );
    let short = run(&server, &["--db-pool-max-lifetime=28800"]);
    assert!(short.started, "{short:?}");
    assert!(short.lines().contains(&line), "{short:?}");
    let default = run(&server, &[]);
    assert!(default.started, "{default:?}");
    assert!(
        !default.lines().iter().any(|l| l.contains("wait_timeout")),
        "{default:?}"
    );
}

#[test]
fn mariadb_manual_strategy_exports_the_oracles_script() {
    if enabled() {
        manual("mariadb");
    }
}

#[test]
fn mysql_manual_strategy_exports_the_oracles_script() {
    if enabled() {
        manual("mysql");
    }
}

#[test]
fn mariadb_warns_when_the_pool_lifetime_reaches_wait_timeout() {
    if enabled() {
        warning("mariadb");
    }
}

#[test]
fn mysql_warns_when_the_pool_lifetime_reaches_wait_timeout() {
    if enabled() {
        warning("mysql");
    }
}
