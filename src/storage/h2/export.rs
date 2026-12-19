//! `migration-strategy=manual` on an empty dev-file database: `QuarkusJpaUpdaterProvider.export` writes
//! Liquibase's update script of the master changelog instead of running it
//! (`QuarkusJpaConnectionProviderFactory.java:250-262`, `QuarkusJpaUpdaterProvider.java:87-130`), as on PostgreSQL
//! (`src/storage/postgres/export.rs`).
//!
//! The script is the oracle's, recorded verbatim from `start-dev` with
//! `migration-strategy=manual initialize-empty=false` on an empty `data/h2` (`golden/update-script.sql`); only what
//! Liquibase writes per run differs: the `Ran at` and `Against` header lines and the deployment id of the
//! `DATABASECHANGELOG` inserts, and the schema qualifier follows `db-schema` as the recorded program's does. As
//! Liquibase does when it renders the script, the database is left with its two changelog tables (an empty
//! `DATABASECHANGELOG`, the `DATABASECHANGELOGLOCK` rows): the recorded program's first statements, which create them.

use std::path::{Path, PathBuf};

use super::{
    CHANGELOG, Session, Settings, UPDATER, debug, log_lock_table_init, program, replay_dir,
    run_part,
};
use crate::config::Config;
use crate::logging;
use crate::storage::postgres::{self, Failure};

const SCRIPT: &str = include_str!("golden/update-script.sql");
/// The deployment id Liquibase gave the recorded run; every `DATABASECHANGELOG` insert of [`SCRIPT`] ends with it.
const RECORDED_DEPLOYMENT: &str = "'4396718161');";
/// The lock row whose commit ends the changelog tables' creation in the recorded program.
const LAST_LOCK_ROW: &str = "DATABASECHANGELOGLOCK (ID, LOCKED) VALUES (1000, FALSE)";

/// `getDatabaseUpdateFile` (`QuarkusJpaConnectionProviderFactory.java:216-219`): the `migration-export` option, by
/// default `keycloak-database-update.sql` relative to the working directory.
fn update_file(config: &Config) -> PathBuf {
    PathBuf::from(
        config
            .value("spi-connections-jpa--quarkus--migration-export")
            .or_else(|| config.value("spi-connections-jpa-quarkus-migration-export"))
            .unwrap_or_else(|| "keycloak-database-update.sql".into()),
    )
}

/// `File.getAbsolutePath`: a relative path joined to the working directory, not normalised.
fn absolute(path: &Path) -> String {
    if path.is_absolute() {
        return path.display().to_string();
    }
    std::env::current_dir()
        .map(|d| d.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

/// `FileNotFoundException`'s message: the path as given and the OS reason.
fn open_failure(path: &Path, e: &std::io::Error) -> Failure {
    let reason = e.to_string();
    let reason = reason
        .split(" (os error")
        .next()
        .unwrap_or(&reason)
        .to_owned();
    Failure(vec![
        "Failed to update database".into(),
        format!("{} ({reason})", path.display()),
    ])
}

/// The script for the schema `schema` (`None`: `PUBLIC`), the header's run time and target, and `deployment`.
fn render(schema: Option<&str>, ran_at: &str, against: &str, deployment: &str) -> String {
    let mut out = String::with_capacity(SCRIPT.len() + 4096);
    for line in SCRIPT.split_inclusive('\n') {
        if line.starts_with("-- Ran at: ") {
            out.push_str(&format!("-- Ran at: {ran_at}\n"));
        } else if line.starts_with("-- Against: ") {
            out.push_str(&format!("-- Against: {against}\n"));
        } else if line.starts_with("--") || line == "\n" {
            out.push_str(line);
        } else {
            let line = match schema {
                Some(schema) => line
                    .replace(" PUBLIC.", &format!(" {schema}."))
                    .replace("(PUBLIC.", &format!("({schema}.")),
                None => line.to_owned(),
            };
            match line.strip_suffix(&format!("{RECORDED_DEPLOYMENT}\n")) {
                Some(head) => out.push_str(&format!("{head}'{deployment}');\n")),
                None => out.push_str(&line),
            }
        }
    }
    out
}

/// `DatabaseMetaData.getURL` of H2's connection: the URL without its settings, and `getUserName` (empty) before it.
fn against(url: &str) -> String {
    format!("@{}", url.split(';').next().unwrap_or(url))
}

/// `DateFormat.getDateTimeInstance(SHORT, SHORT)` in the JVM's default locale (`en_US`, CLDR: `M/d/yy, h:mm a` with
/// a narrow no-break space before the marker) and zone, which h2-rs takes from `TZ` as the JVM does.
fn ran_at(s: &mut Session) -> Result<String, Failure> {
    let rows = s
        .query_quiet(
            "SELECT FORMATDATETIME(LOCALTIMESTAMP, 'M/d/yy, h:mm', 'en'), FORMATDATETIME(LOCALTIMESTAMP, 'a', 'en')",
            &[],
        )
        .map_err(|e| Failure(vec!["Failed to update database".into(), e]))?;
    let _ = s.conn().map(|c| c.rollback());
    match rows.first().map(|r| (r[0].clone(), r[1].clone())) {
        Some((Some(time), Some(marker))) => Ok(format!("{time}\u{202f}{marker}")),
        _ => Err(Failure(vec![
            "Failed to update database".into(),
            "no local time".into(),
        ])),
    }
}

/// The recorded program's opening, which creates `DATABASECHANGELOG` and `DATABASECHANGELOGLOCK` with its rows, for
/// the database at `url`; it closes its connections at the end.
fn changelog_tables(url: &str) -> String {
    let text = program(url, &postgres::deployment_id());
    let lines: Vec<&str> = text.lines().collect();
    let row = lines
        .iter()
        .position(|l| l.contains(LAST_LOCK_ROW))
        .expect("the recorded program inserts the lock rows");
    let end = row
        + lines[row..]
            .iter()
            .position(|l| *l == "conn1.commit();")
            .expect("the lock rows' commit");
    let mut out = lines[..=end].join("\n");
    out.push_str("\nconn0.close();\nconn1.close();\n");
    out
}

/// Writes the update script and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm on an empty database does
/// (`QuarkusJpaConnectionProviderFactory.java:256-258`).
pub(super) fn export_empty(config: &Config, s: &mut Session) -> Failure {
    let file = update_file(config);
    match export(s, &file) {
        Ok(()) => Failure(vec![format!(
            "Database not initialized, please initialize database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

fn export(s: &mut Session, file: &Path) -> Result<(), Failure> {
    // `QuarkusJpaConnectionProviderFactory.export`'s `waitForLock(DATABASE)` (`:292-294`) before the updater's export.
    let existing = s.changelog_tables();
    log_lock_table_init(&existing);
    debug(UPDATER, "Starting database update");
    // Liquibase has created its changelog tables by the time `new FileWriter(file)` runs: they stay when the file
    // cannot be opened too.
    let url = s.url.clone();
    let dir = replay_dir(&url).map_err(|e| Failure(vec![e]))?;
    let mut replayer = h2database::tools::trace_replay::Replayer::new(&dir);
    let created = run_part(&mut replayer, &changelog_tables(&url));
    s.columns.clear();
    created.map_err(|e| Failure(vec!["Failed to update database".into(), e]))?;
    let mut writer = std::fs::File::create(file).map_err(|e| open_failure(file, &e))?;
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {CHANGELOG}"),
    );
    let settings = Settings::of(&url);
    let script = render(
        settings.schema.as_deref(),
        &ran_at(s)?,
        &against(&settings.base),
        &postgres::deployment_id(),
    );
    std::io::Write::write_all(&mut writer, script.as_bytes())
        .map_err(|e| Failure(vec!["Failed to update database".into(), e.to_string()]))?;
    debug(
        UPDATER,
        &format!("Completed database update for changelog {CHANGELOG}"),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recorded_script_renders_back_to_itself() {
        let field = |name: &str| {
            SCRIPT
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            render(
                None,
                &field("-- Ran at: "),
                &field("-- Against: "),
                "4396718161"
            ),
            SCRIPT
        );
    }

    #[test]
    fn every_changelog_insert_carries_the_run_values() {
        let out = render(
            Some("KEYCLOAK"),
            "1/2/26, 3:04\u{202f}PM",
            "@jdbc:h2:file:/x/keycloakdb",
            "1234567890",
        );
        let inserts: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("INSERT INTO KEYCLOAK.DATABASECHANGELOG "))
            .collect();
        assert_eq!(inserts.len(), postgres::snapshot::changesets().len());
        assert!(inserts.iter().all(|l| l.ends_with(", '1234567890');")));
        assert!(!out.contains("PUBLIC."));
        assert!(!out.contains("4396718161"));
        assert!(out.contains(
            "\n-- Ran at: 1/2/26, 3:04\u{202f}PM\n-- Against: @jdbc:h2:file:/x/keycloakdb\n"
        ));
    }

    #[test]
    fn the_target_is_the_url_without_its_settings() {
        assert_eq!(
            against(
                "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_DELAY=0"
            ),
            "@jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb"
        );
    }

    #[test]
    fn the_changelog_tables_are_the_programs_opening() {
        let text = changelog_tables("jdbc:h2:file:/x/keycloakdb;NON_KEYWORDS=VALUE");
        assert!(text.contains("CREATE TABLE PUBLIC.DATABASECHANGELOG ("));
        assert!(text.contains("CREATE TABLE PUBLIC.DATABASECHANGELOGLOCK ("));
        assert!(text.contains(LAST_LOCK_ROW));
        assert!(!text.contains("INSERT INTO PUBLIC.DATABASECHANGELOG "));
        assert!(!text.contains("CREATE TABLE PUBLIC.REALM "));
        assert!(text.ends_with("conn1.commit();\nconn0.close();\nconn1.close();\n"));
    }
}
