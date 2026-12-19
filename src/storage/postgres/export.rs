//! `migration-strategy=manual` on an empty database: `QuarkusJpaUpdaterProvider.export` writes
//! Liquibase's update script of the master changelog instead of running it
//! (`QuarkusJpaConnectionProviderFactory.java:250-262`, `QuarkusJpaUpdaterProvider.java:87-130`).
//!
//! The script is the oracle's, recorded verbatim on an empty `public` schema of `postgres:18.1-alpine`
//! (`golden/update-script.sql`); only what Liquibase writes per run differs: the `Ran at` and `Against` header lines,
//! the schema qualifier and the deployment id of the `DATABASECHANGELOG` inserts. As Liquibase does when it renders
//! the script, the changelog table is created in the database (empty), after the lock table and its rows, and stays when the
//! file cannot be written.

use std::path::{Path, PathBuf};

use tokio_postgres::Client;

use super::url::{self, Datasource};
use super::{CHANGELOG, Failure, UPDATER, debug, deployment_id, snapshot};
use crate::config::Config;
use crate::logging;

pub(super) const SCRIPT: &str = include_str!("golden/update-script.sql");
/// The deployment id Liquibase gave the recorded run; every `DATABASECHANGELOG` insert of [`SCRIPT`] ends with it.
const RECORDED_DEPLOYMENT: &str = "'4396650706');";
const CHANGELOG_TABLE: &str = "databasechangelog";

/// `getDatabaseUpdateFile` (`QuarkusJpaConnectionProviderFactory.java:216-219`): the `migration-export` option, by
/// default `keycloak-database-update.sql` relative to the working directory.
pub(crate) fn update_file(config: &Config) -> PathBuf {
    PathBuf::from(
        super::spi_option(config, "migration-export")
            .unwrap_or_else(|| "keycloak-database-update.sql".into()),
    )
}

/// `File.getAbsolutePath`: a relative path joined to the working directory, not normalised.
pub(crate) fn absolute(path: &Path) -> String {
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

/// The script for `qualifier` (`public.`, `"MySch".`), the header's run time and target, and `deployment`.
pub(crate) fn render(qualifier: &str, ran_at: &str, against: &str, deployment: &str) -> String {
    let mut out = String::with_capacity(SCRIPT.len() + 4096);
    for line in SCRIPT.split_inclusive('\n') {
        if line.starts_with("-- Ran at: ") {
            out.push_str(&format!("-- Ran at: {ran_at}\n"));
        } else if line.starts_with("-- Against: ") {
            out.push_str(&format!("-- Against: {against}\n"));
        } else if line.starts_with("--") || line == "\n" {
            out.push_str(line);
        } else {
            let line = line.replace(" public.", &format!(" {qualifier}"));
            match line.strip_suffix(&format!("{RECORDED_DEPLOYMENT}\n")) {
                Some(head) => out.push_str(&format!("{head}'{deployment}');\n")),
                None => out.push_str(&line),
            }
        }
    }
    out
}

/// Liquibase's default schema as it qualifies names: `db-schema`, else the connection's `current_schema()`.
async fn script_qualifier(client: &Client, ds: &Datasource) -> Result<String, Failure> {
    if ds.schema.is_some() {
        return Ok(ds.qualifier());
    }
    let row = client
        .query_one("SELECT current_schema()", &[])
        .await
        .map_err(|e| Failure::sql(&e))?;
    Ok(row
        .get::<_, Option<String>>(0)
        .map(|s| format!("{}.", url::quote_identifier(&s)))
        .unwrap_or_default())
}

/// `DateFormat.getDateTimeInstance(SHORT, SHORT)` in the JVM's default locale (`en_US`, CLDR: `M/d/yy, h:mm a` with
/// a narrow no-break space before the marker) and zone, which is the session time zone [`super::session_config`] sets.
async fn ran_at(client: &Client) -> Result<String, Failure> {
    let row = client
        .query_one(
            "SELECT to_char(LOCALTIMESTAMP, 'FMMM/FMDD/YY, FMHH12:MI'), to_char(LOCALTIMESTAMP, 'AM')",
            &[],
        )
        .await
        .map_err(|e| Failure::sql(&e))?;
    let (time, marker): (String, String) = (row.get(0), row.get(1));
    Ok(format!("{time}\u{202f}{marker}"))
}

/// Writes the update script under the `DATABASE` lock and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm
/// on an empty database does (`QuarkusJpaConnectionProviderFactory.java:256-258`).
pub(crate) async fn export_empty(
    config: &Config,
    client: &Client,
    ds: &Datasource,
    q: &str,
) -> Failure {
    let file = update_file(config);
    match export(client, ds, q, &file).await {
        Ok(()) => Failure(vec![format!(
            "Database not initialized, please initialize database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

/// `migration-strategy=manual` on a database whose changelog is behind: Liquibase writes the script of
/// the unrun change sets and `createOrUpdateSchema` refuses to start, naming the file
/// (`QuarkusJpaConnectionProviderFactory.java:264-270`). Unlike on an empty database nothing is created first.
pub(crate) async fn export_outdated(config: &Config, client: &Client, ds: &Datasource) -> Failure {
    let file = update_file(config);
    match export_unrun(client, ds, &file).await {
        Ok(()) => Failure(vec![format!(
            "Database not up-to-date, please migrate database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

async fn export_unrun(client: &Client, ds: &Datasource, file: &Path) -> Result<(), Failure> {
    let lock = super::DbLock::acquire(ds, super::DATABASE_LOCK).await?;
    let written = async {
        debug(UPDATER, || "Starting database update".to_owned());
        let mut writer = std::fs::File::create(file).map_err(|e| open_failure(file, &e))?;
        logging::info(
            "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider",
            "main",
            &format!("Updating database. Using changelog {CHANGELOG}"),
        );
        let q = script_qualifier(client, ds).await?;
        let header = render_header(&ran_at(client).await?, &format!("{}@{}", ds.user, ds.url));
        let script = super::update::script(client, ds, &q, &header, &deployment_id()).await?;
        std::io::Write::write_all(&mut writer, script.as_bytes())
            .map_err(|e| Failure(vec!["Failed to update database".into(), e.to_string()]))?;
        debug(UPDATER, || {
            format!("Completed database update for changelog {CHANGELOG}")
        });
        Ok(())
    }
    .await;
    let released = lock.release().await;
    written.and(released)
}

/// The recorded script's header (from `-- Update Database Script` to its first change set; an empty database's script
/// opens with the creation banner, which an update script does not have) with the run's time and target.
fn render_header(ran_at: &str, against: &str) -> String {
    let mut out = String::new();
    let start = SCRIPT.find("-- Update Database Script").unwrap_or(0);
    let start = SCRIPT[..start].rfind("-- ****").unwrap_or(start);
    for line in SCRIPT[start..].split_inclusive('\n') {
        if line.starts_with("-- Changeset ") {
            break;
        }
        if line.starts_with("-- Ran at: ") {
            out.push_str(&format!("-- Ran at: {ran_at}\n"));
        } else if line.starts_with("-- Against: ") {
            out.push_str(&format!("-- Against: {against}\n"));
        } else {
            out.push_str(line);
        }
    }
    out
}

async fn export(client: &Client, ds: &Datasource, q: &str, file: &Path) -> Result<(), Failure> {
    let lock = super::DbLock::acquire(ds, super::DATABASE_LOCK).await?;
    let written = async {
        debug(UPDATER, || "Starting database update".to_owned());
        // Liquibase has created its changelog table by the time `new FileWriter(file)` runs: the oracle leaves it
        // when the file cannot be opened too.
        let ddl: Vec<String> = snapshot::statements()
            .iter()
            .filter(|s| s.table == CHANGELOG_TABLE)
            .map(|s| s.for_schema(q))
            .collect();
        client
            .batch_execute(&format!("BEGIN; {} COMMIT", ddl.join("\n")))
            .await
            .map_err(|e| Failure::sql(&e))?;
        let mut writer = std::fs::File::create(file).map_err(|e| open_failure(file, &e))?;
        logging::info(
            "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider",
            "main",
            &format!("Initializing database schema. Using changelog {CHANGELOG}"),
        );
        let script = render(
            &script_qualifier(client, ds).await?,
            &ran_at(client).await?,
            &format!("{}@{}", ds.user, ds.url),
            &deployment_id(),
        );
        std::io::Write::write_all(&mut writer, script.as_bytes())
            .map_err(|e| Failure(vec!["Failed to update database".into(), e.to_string()]))?;
        debug(UPDATER, || {
            format!("Completed database update for changelog {CHANGELOG}")
        });
        Ok(())
    }
    .await;
    let released = lock.release().await;
    written.and(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recorded_script_renders_back_to_itself() {
        let ran = SCRIPT
            .lines()
            .find_map(|l| l.strip_prefix("-- Ran at: "))
            .unwrap();
        let against = SCRIPT
            .lines()
            .find_map(|l| l.strip_prefix("-- Against: "))
            .unwrap();
        assert_eq!(render("public.", ran, against, "4396650706"), SCRIPT);
    }

    #[test]
    fn every_changelog_insert_carries_the_run_values() {
        let out = render(
            "\"MySch\".",
            "1/2/26, 3:04\u{202f}PM",
            "u@jdbc:x",
            "1234567890",
        );
        let inserts: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("INSERT INTO \"MySch\".databasechangelog "))
            .collect();
        assert_eq!(inserts.len(), snapshot::changesets().len());
        assert!(inserts.iter().all(|l| l.ends_with(", '1234567890');")));
        assert!(!out.contains(" public."));
        assert!(!out.contains("4396650706"));
        assert!(out.contains("\n-- Ran at: 1/2/26, 3:04\u{202f}PM\n-- Against: u@jdbc:x\n"));
    }
}
