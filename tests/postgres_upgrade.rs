//! Updating an outdated PostgreSQL database, against throwaway `postgres:18.1-alpine`
//! containers. The fixtures `tests/postgres/old-<version>.sql` are dumps of databases real Keycloak 23.0.7, 24.0.5,
//! 25.0.6, 26.0.0, 26.1.5, 26.2.5, 26.3.5, 26.4.7 and 26.5.2 initialised (the 26.0.0 one with duplicate
//! `MIGRATION_MODEL` rows and a SAML client added, which the 26.2.6 and 26.4.0 change sets act on; the 23.0.7, 24.0.5
//! and 25.0.6 ones with identity providers, consents, a federated required action or an organization group, which the
//! custom changes of the 24.0.2, 25.0.0 and 26.0.0 change sets act on; `25.0.6-consent` is the 25.0.6 one in the state
//! where `unique-consentuser-edb-migration`'s precondition holds); the goldens `tests/postgres/upgrade-<version>.golden.txt` are what the
//! oracle (`quay.io/keycloak/keycloak:26.5.3`, default `update` strategy) leaves of them, recorded by
//! `tests/postgres/upgrade-record.sh` (the schema dump, the changelog rows, the model versions, row counts and the
//! migrated rows without their random ids; for the fixtures older than 26.0.0 also `upgrade-record-data.sh`, the rows
//! the custom changes act on). keyclaw's start on a restored fixture ends with the same text, and a
//! second start changes nothing.
//!
//! Opt-in (needs Docker): `KEYCLOAK_RS_POSTGRES_UPGRADE=1 cargo test --test postgres_upgrade`; plain `cargo test`
//! returns at once. The fixtures and goldens are re-recorded from the oracle with probe scripts that are not part of this repository.

mod postgres_support;

use postgres_support::*;
use std::process::{Command, Stdio};

fn enabled() -> bool {
    std::env::var_os("KEYCLOAK_RS_POSTGRES_UPGRADE").is_some() && !needs_docker("the upgrade tests")
}

fn restore(pg: &Pg, fixture: &str) {
    let file = manifest_dir().join("tests/postgres").join(fixture);
    let status = Command::new("docker")
        .args([
            "exec",
            "-i",
            &pg.name,
            "psql",
            "-U",
            DB_USER,
            "-d",
            DB_NAME,
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
        ])
        .stdin(Stdio::from(std::fs::File::open(&file).expect("fixture")))
        .stdout(Stdio::null())
        .status()
        .expect("docker exec psql");
    assert!(status.success(), "restoring {fixture}");
}

/// The output of a record script run in the database's container.
fn run_record_script(pg: &Pg, name: &str, must_succeed: bool) -> String {
    let script = std::fs::File::open(manifest_dir().join("tests/postgres").join(name))
        .expect("record script");
    let out = Command::new("docker")
        .args(["exec", "-i", &pg.name, "sh", "-s", "--", DB_NAME])
        .stdin(Stdio::from(script))
        .output()
        .expect("docker exec");
    assert!(
        !must_succeed || out.status.success(),
        "recording: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The canonical text of the database, from the script the goldens were recorded with.
fn record(pg: &Pg) -> String {
    run_record_script(pg, "upgrade-record.sh", true)
}

/// The canonical text of a database of a Keycloak before 26.0.0: the same script (whose identity provider query reads
/// columns 26.0.0 adds, so its status is not asked on a database that has not been updated) and the data script.
fn record_old(pg: &Pg) -> String {
    let mut text = run_record_script(pg, "upgrade-record.sh", false);
    text.push_str(&run_record_script(pg, "upgrade-record-data.sh", true));
    text
}

/// Whether the fixture `name` is of a Keycloak before 26.0.0 (its text is [`record_old`]'s).
fn is_old(name: &str) -> bool {
    !name.starts_with("26.")
}

fn record_of(pg: &Pg, name: &str) -> String {
    if is_old(name) {
        record_old(pg)
    } else {
        record(pg)
    }
}

fn first_difference(keyclaw: &str, oracle: &str) -> String {
    for (n, (x, y)) in keyclaw.lines().zip(oracle.lines()).enumerate() {
        if x != y {
            return format!("line {}:\n  keyclaw: {x}\n  oracle:  {y}", n + 1);
        }
    }
    format!(
        "lengths {} vs {} lines",
        keyclaw.lines().count(),
        oracle.lines().count()
    )
}

fn start(pg: &Pg, extra: &[&str]) -> Run {
    let mut args = rs_db_args(pg, DB_NAME);
    args.extend(extra.iter().map(|s| s.to_string()));
    run_rs(&args)
}

/// The migrators after the stored model `old` (a fixture name: its leading version) that the oracle logs.
fn migrators_after(old: &str) -> Vec<&'static str> {
    let version = |v: &str| -> Vec<u32> { v.split('.').filter_map(|p| p.parse().ok()).collect() };
    let stored = version(old.split('-').next().unwrap());
    [
        "24.0.0", "24.0.3", "25.0.0", "26.0.0", "26.1.0", "26.2.0", "26.3.0", "26.4.0", "26.4.3",
    ]
    .into_iter()
    .filter(|m| version(m) > stored)
    .collect()
}

fn upgrade(old: &str) {
    if !enabled() {
        return;
    }
    let pg = Pg::start("upgrade");
    restore(&pg, &format!("old-{old}.sql"));
    let before = record_of(&pg, old);
    let run = start(&pg, &[]);
    assert!(run.started, "{run:?}");
    let lines = run.lines();
    // A 26.5.2 database has every change set (it only gets its model migrated).
    assert!(
        old == "26.5.2" || lines.iter().any(|l| l == "INFO  [org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider] (main) Updating database. Using changelog META-INF/jpa-changelog-master.xml"),
        "{run:?}"
    );
    let after = record_of(&pg, old);
    let want = std::fs::read_to_string(
        manifest_dir().join(format!("tests/postgres/upgrade-{old}.golden.txt")),
    )
    .unwrap();
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("upgrade-{old}.actual.txt")),
            &after,
        );
    }
    assert!(
        after == want,
        "from {old}: the database differs from the oracle's: {}",
        first_difference(&after, &want)
    );
    assert_ne!(before, after);
    // The migrators' log lines, as the oracle's: a 26.0.0 model takes five, a 23.x one all nine.
    if old == "26.0.0" || is_old(old) {
        for version in migrators_after(old) {
            assert!(
                lines.iter().any(|l| l == &format!("INFO  [org.keycloak.storage.datastore.DefaultMigrationManager] (main) Migrating older model to {version}")),
                "{version}: {run:?}"
            );
        }
    }
    let second = start(&pg, &[]);
    assert!(second.started, "{second:?}");
    assert!(
        record_of(&pg, old) == want,
        "from {old}: a second start changed the database"
    );
}

#[test]
fn from_23_0_7() {
    upgrade("23.0.7");
}

#[test]
fn from_24_0_5() {
    upgrade("24.0.5");
}

#[test]
fn from_25_0_6() {
    upgrade("25.0.6");
}

/// `unique-consentuser-edb-migration`'s precondition holds (the change set `unique-consentuser` ran, the old consent
/// constraint stands): the consent cleanup runs and the database is updated, not refused.
#[test]
fn from_25_0_6_with_the_old_consent_constraint() {
    upgrade("25.0.6-consent");
}

#[test]
fn from_26_0_0() {
    upgrade("26.0.0");
}

#[test]
fn from_26_1_5() {
    upgrade("26.1.5");
}

#[test]
fn from_26_2_5() {
    upgrade("26.2.5");
}

#[test]
fn from_26_3_5() {
    upgrade("26.3.5");
}

#[test]
fn from_26_4_7() {
    upgrade("26.4.7");
}

#[test]
fn from_26_5_2() {
    upgrade("26.5.2");
}

fn handler_lines(run: &Run) -> Vec<String> {
    run.lines()
        .iter()
        .filter_map(|l| {
            l.strip_prefix(
                "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ",
            )
            .map(str::to_owned)
        })
        .collect()
}

#[test]
fn a_model_older_than_23_0_0_is_still_refused() {
    if !enabled() {
        return;
    }
    let pg = Pg::start("upgrade-refused");
    restore(&pg, "old-26.0.0.sql");
    pg.psql(
        DB_NAME,
        "DELETE FROM migration_model WHERE version NOT IN ('25.0.0'); UPDATE migration_model SET id = 'aaaaa', version = '22.0.5'",
    );
    let before = record(&pg);
    let run = start(&pg, &[]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1));
    let lines = handler_lines(&run);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("ERROR: keyclaw cannot update this database: ")),
        "{lines:?}"
    );
    assert_eq!(record(&pg), before);
}

/// The recorded script with what Liquibase writes per run masked: the `Ran at` and `Against` header lines and the
/// deployment id that ends every `DATABASECHANGELOG` insert (`'<10 digits>');`).
fn masked(script: &str) -> String {
    let deployment = regex::Regex::new(r"'\d{10}'\);$").unwrap();
    script
        .lines()
        .map(|l| {
            if l.starts_with("-- Ran at: ") {
                "-- Ran at: {{ran-at}}".to_owned()
            } else if l.starts_with("-- Against: ") {
                "-- Against: {{against}}".to_owned()
            } else {
                deployment.replace(l, "'{{deployment}}');").into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `migration-strategy=manual` on an outdated database: the script of the unrun change sets equals the
/// oracle's (`tests/postgres/manual-<old>.golden.sql`), the error line names the file, the exit code is 1 and nothing
/// of the database changes.
fn manual(old: &str) {
    if !enabled() {
        return;
    }
    let pg = Pg::start("upgrade-manual");
    restore(&pg, &format!("old-{old}.sql"));
    let before = record_of(&pg, old);
    let dir = std::env::temp_dir().join(unique("postgres-upgrade-export"));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("update.sql");
    let export = format!(
        "--spi-connections-jpa--quarkus--migration-export={}",
        file.display()
    );
    let run = start(
        &pg,
        &[
            "--spi-connections-jpa--quarkus--migration-strategy=manual",
            &export,
        ],
    );
    let script = std::fs::read_to_string(&file);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    let lines = handler_lines(&run);
    assert_eq!(
        lines[..2],
        [
            "ERROR: Failed to start server in (production) mode".to_owned(),
            format!(
                "ERROR: Database not up-to-date, please migrate database with {}",
                file.display()
            ),
        ],
        "{run:?}"
    );
    let script = script.unwrap_or_else(|e| panic!("no export: {e}\n{run:?}"));
    let want = std::fs::read_to_string(
        manifest_dir().join(format!("tests/postgres/manual-{old}.golden.sql")),
    )
    .unwrap();
    let (expected, actual) = (masked(&want), masked(&script));
    assert!(
        expected == actual,
        "from {old}: {}",
        first_difference(&actual, &expected)
    );
    assert_eq!(record_of(&pg, old), before, "nothing of the script ran");
}

#[test]
fn manual_from_23_0_7() {
    manual("23.0.7");
}

#[test]
fn manual_from_24_0_5() {
    manual("24.0.5");
}

#[test]
fn manual_from_25_0_6() {
    manual("25.0.6");
}

#[test]
fn manual_from_25_0_6_with_the_old_consent_constraint() {
    manual("25.0.6-consent");
}

#[test]
fn manual_from_26_0_0() {
    manual("26.0.0");
}

#[test]
fn manual_from_26_1_5() {
    manual("26.1.5");
}

#[test]
fn manual_from_26_2_5() {
    manual("26.2.5");
}

#[test]
fn manual_from_26_3_5() {
    manual("26.3.5");
}

#[test]
fn manual_from_26_4_7() {
    manual("26.4.7");
}

#[test]
fn validate_refuses_an_outdated_database_as_the_oracle_does() {
    if !enabled() {
        return;
    }
    for old in ["23.0.7", "26.0.0", "26.4.7"] {
        let pg = Pg::start("upgrade-validate");
        restore(&pg, &format!("old-{old}.sql"));
        let before = record_of(&pg, old);
        let run = start(
            &pg,
            &["--spi-connections-jpa--quarkus--migration-strategy=validate"],
        );
        assert!(!run.started, "{run:?}");
        assert_eq!(run.exit, Some(1), "{run:?}");
        assert_eq!(
            handler_lines(&run)[..2],
            [
                "ERROR: Failed to start server in (production) mode",
                "ERROR: Database not up-to-date, please enable database migration"
            ],
            "{run:?}"
        );
        assert_eq!(record_of(&pg, old), before);
    }
}
