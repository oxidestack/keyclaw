//! The schema `start` leaves on an empty Oracle schema, compared with the oracle's goldens
//! (`src/storage/oracle/golden/schema-oracle.txt` and `update-script-oracle.sql`, recorded by `record.sh` from
//! quay.io/keycloak/keycloak:26.5.3 against gvenzl/oracle-free:23-slim): columns with defaults, indexes, constraints, the
//! `DATABASECHANGELOG` rows (`MD5SUM` included), the lock rows, the model version and the database's character set; and
//! `migration-strategy=manual`'s `updateSQL` export.
//!
//! - an empty schema with the default strategy is initialised, and a second start leaves it unchanged;
//! - `manual` on an empty schema writes the script and refuses; `validate` refuses, then starts on the initialised one.
//!
//! An Oracle "database" is a user: each test creates one (`kc1275_<pid>_<n>`) and drops it afterwards. The recorded script
//! names its tables `KEYCLOAK.<table>` (the oracle's user); the comparison puts the test user's name in its place.
//!
//! Opt-in: `KEYCLOAK_RS_ORACLE=1` and `KEYCLOAK_RS_ORACLE_PORT`, the Oracle Database `tests/oracle/record-failures.py
//! --servers` leaves running on a stand (`system` / `Kc_Passw0rd1`, service `FREEPDB1`), reached through `ssh -L`. Without
//! them `cargo test` returns at once.

mod oracle_support;
mod postgres_support;

use oracle_support::*;
use postgres_support::*;

fn golden() -> String {
    let text =
        std::fs::read_to_string(manifest_dir().join("src/storage/oracle/golden/schema-oracle.txt"))
            .unwrap()
            .replace("\r\n", "\n");
    let text: String = text
        .lines()
        .filter(|l| !l.starts_with("-- image: "))
        .map(|l| format!("{l}\n"))
        .collect();
    let (head, tail) = text.split_once("-- MIGRATION_MODEL\n").unwrap();
    let (model, db) = tail.split_once("-- database\n").unwrap();
    let version = model.trim_end().rsplit('|').next().unwrap();
    format!("{head}-- MIGRATION_MODEL\nTAG|{version}\n-- database\n{db}")
}

/// The user the goldens were recorded under, fresh and dropped at the end: one change set's checksum names the schema.
fn recording_user(port: u16) -> Db {
    let mut db = Db::named(port, Some("KEYCLOAK".into()));
    db.keep = false;
    db
}

#[test]
fn schema_equals_the_oracles() {
    let Some(port) = port() else { return };
    let db = recording_user(port);
    let first = db.run(&[]);
    assert!(first.started, "{first:?}");
    let after_first = mask_generated_names(&db.dump());
    let want = mask_generated_names(&golden());
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join("schema-oracle.actual.txt"),
            &after_first,
        );
    }
    assert!(
        after_first == want,
        "schema differs: {}",
        first_difference(&after_first, &want)
    );
    let second = db.run(&[]);
    assert!(second.started, "{second:?}");
    assert!(
        mask_generated_names(&db.dump()) == want,
        "a second start changed the database"
    );
}

/// The script with what differs per run masked: `Ran at`, `Against`, the schema's name and the deployment ids.
fn normalise(script: &str, user: &str) -> String {
    let deployment = regex::Regex::new(r"'\d{10}'\);\n").unwrap();
    let mut out = String::new();
    for line in script.replace("\r\n", "\n").lines() {
        if line.starts_with("-- Ran at: ") || line.starts_with("-- Against: ") {
            continue;
        }
        let line = line.replace(&format!("{user}."), "{{schema}}.");
        out.push_str(&deployment.replace(&format!("{line}\n"), "'{{deployment}}');\n"));
    }
    out
}

#[test]
fn manual_export_equals_the_oracles_script() {
    let Some(port) = port() else { return };
    let db = recording_user(port);
    let file = std::env::temp_dir().join(format!(
        "kc1275-export-{}-{}.sql",
        std::process::id(),
        db.name
    ));
    let _ = std::fs::remove_file(&file);
    let run = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=manual",
        "--spi-connections-jpa-quarkus-initialize-empty=false",
        &format!(
            "--spi-connections-jpa-quarkus-migration-export={}",
            file.display()
        ),
    ]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l.ends_with(&format!(
            "ERROR: Database not initialized, please initialize database with {}",
            file.display()
        ))),
        "{run:?}"
    );
    let got = String::from_utf8(std::fs::read(&file).unwrap()).unwrap();
    let _ = std::fs::remove_file(&file);
    let want = std::fs::read_to_string(
        manifest_dir().join("src/storage/oracle/golden/update-script-oracle.sql"),
    )
    .unwrap();
    let (got, want) = (normalise(&got, &db.name), normalise(&want, "KEYCLOAK"));
    assert!(
        got == want,
        "script differs: {}",
        first_difference(&got, &want)
    );
    // The export left the lock and changelog tables, empty, as Liquibase does; nothing else.
    assert_eq!(db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG"), ["0"]);
    assert_eq!(
        db.rows("SELECT ID||'|'||LOCKED FROM DATABASECHANGELOGLOCK ORDER BY ID"),
        ["1|FALSE", "1000|FALSE"]
    );
    assert_eq!(db.rows("SELECT COUNT(*) FROM user_tables"), ["2"]);
}

#[test]
fn validate_strategy() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let empty = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=validate",
        "--spi-connections-jpa-quarkus-initialize-empty=false",
    ]);
    assert!(!empty.started, "{empty:?}");
    assert_eq!(empty.exit, Some(1), "{empty:?}");
    assert!(
        empty.lines().iter().any(|l| l
            .ends_with("ERROR: Database not initialized, please enable database initialization")),
        "{empty:?}"
    );
    assert!(db.run(&[]).started);
    let valid = db.run(&["--spi-connections-jpa-quarkus-migration-strategy=validate"]);
    assert!(valid.started, "{valid:?}");
    db.exec(
        "DELETE FROM DATABASECHANGELOG WHERE ID = '26.6.0-45009-broker-link-identity-provider'",
    );
    db.exec("DELETE FROM MIGRATION_MODEL");
    let outdated = db.run(&["--spi-connections-jpa-quarkus-migration-strategy=validate"]);
    assert!(!outdated.started, "{outdated:?}");
    assert!(
        outdated.lines().iter().any(
            |l| l.ends_with("ERROR: Database not up-to-date, please enable database migration")
        ),
        "{outdated:?}"
    );
}

/// Acceptance: real Keycloak 26.5.3 started on a schema keyclaw initialised passes validation. This test only
/// initialises the user `KEYCLOAK_RS_ORACLE_KEEP=<NAME>` (password `kc`) and leaves it (dropping any of that name first);
/// the oracle is then started on the stand against it with `migration-strategy=validate` (RESULT.md).
#[test]
fn initialise_for_the_oracle() {
    let (Some(port), Ok(name)) = (port(), std::env::var("KEYCLOAK_RS_ORACLE_KEEP")) else {
        return;
    };
    let db = Db::named(port, Some(name));
    let run = db.run(&[]);
    assert!(run.started, "{run:?}");
}
