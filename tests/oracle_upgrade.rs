//! Updating an outdated Oracle schema, compared with what quay.io/keycloak/keycloak:26.5.3 leaves after the
//! same update. The fixtures are Data Pump exports of users that real Keycloak 23.0.7, 24.0.5, 25.0.6, 26.0.8 and 26.2.5
//! initialised on Oracle Database Free (`tests/oracle/old-<v>.dmp`, written by `tests/oracle/record-upgrade.sh`); the goldens
//! are the oracle's schema dump (`upgrade-<v>.golden.txt`: columns, indexes, constraints, `DATABASECHANGELOG` with `MD5SUM`,
//! the model versions, character set and the data counts of `data-queries.txt`) and its `manual` script
//! (`manual-<v>.golden.sql`).
//!
//! - the default strategy updates the schema to the oracle's, and a second start leaves it unchanged;
//! - `manual` writes the oracle's incremental script, refuses to start and runs none of it.
//!
//! Opt-in as `oracle_schema.rs`: `KEYCLOAK_RS_ORACLE=1`, `KEYCLOAK_RS_ORACLE_PORT`. A fixture is loaded by
//! `tests/oracle/import-fixture.sh` on the stand: set `KEYCLOAK_RS_ORACLE_SSH` to the ssh command that reaches it (and
//! `KEYCLOAK_RS_ORACLE_CONTAINER` when the database container is not `kc1274-oracledb`).

mod oracle_support;
mod postgres_support;

use oracle_support::*;
use postgres_support::*;

const DATA_QUERIES: &str = include_str!("oracle/data-queries.txt");

fn dir() -> std::path::PathBuf {
    manifest_dir().join("tests/oracle")
}

impl Db {
    /// Loads the fixture of `version` into this (new, empty) user.
    fn import(&self, version: &str) {
        let out = std::process::Command::new(dir().join("import-fixture.sh"))
            .args([version, &self.name])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "import of {version}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `dump` and the data counts, with the model rows reduced to their versions and the generated values masked.
    fn full_dump(&self) -> String {
        let mut text = self.dump();
        text.push_str("-- data\n");
        let mut rows = Vec::new();
        for q in DATA_QUERIES.lines().filter(|q| !q.is_empty()) {
            rows.extend(self.rows(q));
        }
        text.push_str(&rows.iter().map(|r| format!("{r}\n")).collect::<String>());
        normalise_dump(&text)
    }
}

/// Model rows sorted by version (their tags are random), the data section sorted with UUIDs masked, generated names masked.
fn normalise_dump(text: &str) -> String {
    let uuid =
        regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let text = mask_generated_names(&text.replace("\r\n", "\n"));
    let mut out = String::new();
    let mut section = String::new();
    let mut rows: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(title) = line.strip_prefix("-- ") {
            flush(&mut out, &section, &mut rows);
            section = title.to_owned();
            out.push_str(line);
            out.push('\n');
        } else if section == "MIGRATION_MODEL" {
            rows.push(format!("TAG|{}", line.rsplit('|').next().unwrap_or("")));
        } else if section == "data" {
            rows.push(uuid.replace_all(line, "{{uuid}}").into_owned());
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    flush(&mut out, &section, &mut rows);
    out
}

fn flush(out: &mut String, _section: &str, rows: &mut Vec<String>) {
    rows.sort();
    for r in rows.drain(..) {
        out.push_str(&r);
        out.push('\n');
    }
}

fn golden(file: &str) -> String {
    let text = std::fs::read_to_string(dir().join(file)).unwrap();
    let text: String = text
        .lines()
        .filter(|l| !l.starts_with("-- image: "))
        .map(|l| format!("{l}\n"))
        .collect();
    normalise_dump(&text)
}

fn upgrade(old: &str) {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    db.import(old);
    let started = db.run(&[]);
    assert!(started.started, "{started:?}");
    let after = db.full_dump();
    let want = golden(&format!("upgrade-{old}.golden.txt"));
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("upgrade-{old}.actual.txt")),
            &after,
        );
    }
    assert!(
        after == want,
        "from {old}: the database differs: {}",
        first_difference(&after, &want)
    );
    let second = db.run(&[]);
    assert!(second.started, "{second:?}");
    assert!(
        db.full_dump() == want,
        "from {old}: a second start changed the database"
    );
}

#[test]
fn from_23_0_7_equals_the_oracles() {
    upgrade("23.0.7");
}

#[test]
fn from_24_0_5_equals_the_oracles() {
    upgrade("24.0.5");
}

#[test]
fn from_25_0_6_equals_the_oracles() {
    upgrade("25.0.6");
}

#[test]
fn from_26_0_8_equals_the_oracles() {
    upgrade("26.0.8");
}

#[test]
fn from_26_2_5_equals_the_oracles() {
    upgrade("26.2.5");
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

/// `migration-strategy=manual` on the imported fixture writes the oracle's incremental script, refuses to start, and runs
/// none of it.
fn manual(old: &str) {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    db.import(old);
    let before = db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG");
    let file = std::env::temp_dir().join(format!(
        "kc1276-export-{}-{}.sql",
        std::process::id(),
        db.name
    ));
    let _ = std::fs::remove_file(&file);
    let run = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=manual",
        &format!(
            "--spi-connections-jpa-quarkus-migration-export={}",
            file.display()
        ),
    ]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l.ends_with(&format!(
            "ERROR: Database not up-to-date, please migrate database with {}",
            file.display()
        ))),
        "{run:?}"
    );
    let got = std::fs::read(&file).unwrap_or_else(|e| panic!("no export: {e}\n{run:?}"));
    let _ = std::fs::remove_file(&file);
    let got = String::from_utf8(got).unwrap();
    let t = old.replace('.', "");
    let want = std::fs::read_to_string(dir().join(format!("manual-{old}.golden.sql"))).unwrap();
    let (got, want) = (
        normalise(&got, &db.name),
        normalise(&want, &format!("MAN{t}")),
    );
    assert!(
        got == want,
        "from {old}: script differs: {}",
        first_difference(&got, &want)
    );
    assert_eq!(db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG"), before);
}

#[test]
fn manual_from_23_0_7_equals_the_oracles_script() {
    manual("23.0.7");
}

#[test]
fn manual_from_24_0_5_equals_the_oracles_script() {
    manual("24.0.5");
}

#[test]
fn manual_from_25_0_6_equals_the_oracles_script() {
    manual("25.0.6");
}

#[test]
fn manual_from_26_0_8_equals_the_oracles_script() {
    manual("26.0.8");
}

#[test]
fn manual_from_26_2_5_equals_the_oracles_script() {
    manual("26.2.5");
}

/// `validate` on an outdated database refuses and changes nothing.
#[test]
fn validate_refuses_an_outdated_database() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    db.import("26.2.5");
    let before = db.full_dump();
    let run = db.run(&["--spi-connections-jpa-quarkus-migration-strategy=validate"]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(
            |l| l.ends_with("ERROR: Database not up-to-date, please enable database migration")
        ),
        "{run:?}"
    );
    assert!(db.full_dump() == before, "validate changed the database");
}

/// Acceptance: real Keycloak 26.5.3 started on a schema keyclaw updated passes validation. This test only updates the
/// fixture `KEYCLOAK_RS_ORACLE_KEEP_UPDATED=<user>:<version>` into the user (password `kc`) and leaves it; the oracle is then
/// started on the stand against it with `migration-strategy=validate` (RESULT.md).
#[test]
fn update_for_the_oracle() {
    let (Some(port), Ok(spec)) = (port(), std::env::var("KEYCLOAK_RS_ORACLE_KEEP_UPDATED")) else {
        return;
    };
    let (name, version) = spec.split_once(':').expect("<user>:<version>");
    let db = Db::named(port, Some(name.to_owned()));
    db.import(version);
    let run = db.run(&[]);
    assert!(run.started, "{run:?}");
}
