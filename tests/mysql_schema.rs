//! The schema `start` leaves on an empty MariaDB and MySQL database, against throwaway `mariadb:11.8` and
//! `mysql:8.4` containers: keyclaw's equals the oracle's (`src/storage/mysql/golden/schema-<vendor>.txt`, recorded by
//! a hand run of the oracle, `record.sh` beside the goldens): `SHOW CREATE TABLE` of
//! every table (without `AUTO_INCREMENT`), the change sets Liquibase recorded (without their run time and deployment
//! id), the two lock rows and the model version.
//!
//! - an empty database with the default strategy is initialised, and a second start leaves it unchanged;
//! - `migration-strategy=validate` on an empty database refuses (`Database not initialized, please enable database
//!   initialization`) and on the initialised one starts.
//!
//! Opt-in (needs Docker): `KEYCLOAK_RS_MYSQL=1 cargo test --test mysql_schema`; plain `cargo test` returns at once.

mod postgres_support;

use postgres_support::*;
use std::process::Command;
use std::time::{Duration, Instant};

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_MYSQL").is_some()
}

const MARIADB_IMAGE: &str = "mirror.gcr.io/mariadb:11.8";
const MYSQL_IMAGE: &str = "mirror.gcr.io/mysql:8.4";

struct Server {
    _guard: Container,
    name: String,
    vendor: &'static str,
    port: u16,
}

impl Server {
    fn start(vendor: &'static str) -> Server {
        let name = format!(
            "keycloak-rs-1184-t-{vendor}-{}-{}",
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

/// The canonical text of the database, as the goldens were dumped.
fn dump(server: &Server) -> String {
    let mut out = String::new();
    let mut tables: Vec<String> = server
        .sql("SHOW TABLES")
        .lines()
        .map(str::to_owned)
        .collect();
    tables.sort();
    let auto = regex::Regex::new(r" AUTO_INCREMENT=\d+").unwrap();
    for t in tables {
        out.push_str(&format!("-- {t}\n"));
        let create = server.sql(&format!("SHOW CREATE TABLE `{t}`"));
        let create = create.split_once('\t').map_or(create.as_str(), |(_, c)| c);
        out.push_str(&auto.replace_all(&create.replace("\\n", "\n"), ""));
        out.push_str("\n\n");
    }
    out.push_str("-- DATABASECHANGELOG\n");
    out.push_str(&server.sql("SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,IFNULL(CONTEXTS,'NULL'),IFNULL(LABELS,'NULL'),LIQUIBASE,IFNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED"));
    out.push_str("\n-- DATABASECHANGELOGLOCK\n");
    out.push_str(
        &server
            .sql("SELECT ID,LOCKED,IFNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID"),
    );
    out.push_str("\n-- MIGRATION_MODEL\n");
    // The tag is random per run; the goldens carry the oracle's.
    out.push_str(&format!(
        "TAG\t{}",
        server.sql("SELECT VERSION FROM MIGRATION_MODEL")
    ));
    out.push('\n');
    out
}

fn golden(vendor: &str) -> String {
    let text = std::fs::read_to_string(
        manifest_dir().join(format!("src/storage/mysql/golden/schema-{vendor}.txt")),
    )
    .unwrap();
    // `MIGRATION_MODEL`'s row: random tag, then the version.
    let (head, tail) = text.rsplit_once("-- MIGRATION_MODEL\n").unwrap();
    let version = tail.trim_end().rsplit('\t').next().unwrap();
    format!("{head}-- MIGRATION_MODEL\nTAG\t{version}\n")
}

fn first_difference(a: &str, b: &str) -> String {
    for (n, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}:\n  keyclaw: {x}\n  oracle:  {y}", n + 1);
        }
    }
    format!(
        "lengths {} vs {} lines",
        a.lines().count(),
        b.lines().count()
    )
}

fn schema(vendor: &'static str) {
    let server = Server::start(vendor);
    let first = run(&server, &[]);
    assert!(first.started, "{first:?}");
    let after_first = dump(&server);
    let want = golden(vendor);
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("schema-{vendor}.actual.txt")),
            &after_first,
        );
    }
    assert!(
        after_first == want,
        "{vendor} schema differs: {}",
        first_difference(&after_first, &want)
    );
    let second = run(&server, &[]);
    assert!(second.started, "{second:?}");
    assert!(
        dump(&server) == want,
        "{vendor}: a second start changed the database"
    );
}

fn validate(vendor: &'static str) {
    let server = Server::start(vendor);
    let empty = run(
        &server,
        &[
            "--spi-connections-jpa-quarkus-migration-strategy=validate",
            "--spi-connections-jpa-quarkus-initialize-empty=false",
        ],
    );
    assert!(!empty.started, "{empty:?}");
    assert_eq!(empty.exit, Some(1), "{empty:?}");
    assert!(
        empty.lines().iter().any(|l| l
            .ends_with("ERROR: Database not initialized, please enable database initialization")),
        "{empty:?}"
    );
    assert!(run(&server, &[]).started);
    let valid = run(
        &server,
        &["--spi-connections-jpa-quarkus-migration-strategy=validate"],
    );
    assert!(valid.started, "{valid:?}");
    // A change set that never ran: the database is outdated.
    server.sql(
        "DELETE FROM DATABASECHANGELOG WHERE ID = '26.6.0-45009-broker-link-identity-provider'",
    );
    server.sql("DELETE FROM MIGRATION_MODEL");
    let outdated = run(
        &server,
        &["--spi-connections-jpa-quarkus-migration-strategy=validate"],
    );
    assert!(!outdated.started, "{outdated:?}");
    assert!(
        outdated.lines().iter().any(
            |l| l.ends_with("ERROR: Database not up-to-date, please enable database migration")
        ),
        "{outdated:?}"
    );
}

#[test]
fn mariadb_schema_equals_the_oracles() {
    if enabled() {
        schema("mariadb");
    }
}

#[test]
fn mysql_schema_equals_the_oracles() {
    if enabled() {
        schema("mysql");
    }
}

#[test]
fn mariadb_validate_strategy() {
    if enabled() {
        validate("mariadb");
    }
}

#[test]
fn mysql_validate_strategy() {
    if enabled() {
        validate("mysql");
    }
}
