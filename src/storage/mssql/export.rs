//! `migration-strategy=manual` on an empty SQL Server database: `QuarkusJpaUpdaterProvider.export` writes
//! Liquibase's creation script instead of running it (`QuarkusJpaConnectionProviderFactory.java:250-258`).
//!
//! The script is the oracle's, recorded verbatim (`golden/update-script-mssql.sql`, 1266). Only what
//! Liquibase writes per run differs: the `Ran at` and `Against` header lines, the `USE <database>;` line and the
//! deployment id of the `DATABASECHANGELOG` inserts. Line ends: the oracle writes `\r\n` after the two lines of each
//! drop-default-constraint batch and `\n` elsewhere (the golden is committed with `-text`, see `.gitattributes`), and so
//! does keyclaw. As Liquibase does, the lock table (rows 1 and 1000) and the
//! changelog table are created in the database, empty, and stay when the file cannot be written.

use std::path::Path;

use super::connect::Client;
use super::init::{create_tables, sql_failure};
use super::url::Datasource;
use crate::config::Config;
use crate::logging;
use crate::storage::postgres::export::{absolute, update_file};
use crate::storage::postgres::{CHANGELOG, Failure, UPDATER, debug, deployment_id};

/// The database the recorded run used.
const RECORDED_DATABASE: &str = "keycloak";

/// The text of a `DATABASECHANGELOG` insert before its deployment id (`'1234567890'`), if `line` is one.
fn deployment_split(line: &str) -> Option<&str> {
    if !line.starts_with("INSERT INTO DATABASECHANGELOG (") {
        return None;
    }
    let body = line.strip_suffix("')")?;
    let at = body.rfind('\'')?;
    body[at + 1..]
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then_some(&body[..at])
}

/// The `Against` line: the recorded one with this run's host, port, database, user and the connection properties the
/// URL set (the rest of the driver's property list is what the recorded run printed).
fn against_line(ds: &Datasource) -> String {
    let recorded = super::init::script();
    let line = recorded
        .lines()
        .find(|l| l.starts_with("-- Against: "))
        .unwrap_or("-- Against: ");
    let (_, rest) = line.split_once("jdbc:sqlserver://").unwrap_or(("", line));
    let (_, props) = rest.split_once(';').unwrap_or(("", ""));
    let mut props: Vec<(String, String)> = props
        .split(';')
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let set = |props: &mut Vec<(String, String)>, k: &str, v: &str| match props
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(k))
    {
        Some(p) => p.1 = v.to_owned(),
        None => props.push((k.to_owned(), v.to_owned())),
    };
    for (k, v) in &ds.props {
        set(&mut props, k, v);
    }
    if let Some(db) = &ds.database {
        set(&mut props, "databaseName", db);
    }
    let port = ds.port.clone().unwrap_or_else(|| "1433".into());
    let mut out = format!(
        "-- Against: {}@jdbc:sqlserver://{}:{port};",
        ds.user, ds.host
    );
    for (k, v) in props {
        out.push_str(&format!("{k}={v};"));
    }
    out
}

/// The script against `ds`, with the header's run time and target and `deployment`; `\n` line ends.
pub(crate) fn render(ds: &Datasource, ran_at: &str, deployment: &str) -> String {
    let database = ds.database.clone().unwrap_or_default();
    let against = against_line(ds);
    let mut out = String::new();
    for line in super::init::script().split_inclusive('\n') {
        let bare = line.strip_suffix('\n').unwrap_or(line);
        if bare.starts_with("-- Ran at: ") {
            out.push_str(&format!("-- Ran at: {ran_at}\n"));
        } else if bare.starts_with("-- Against: ") {
            out.push_str(&against);
            out.push('\n');
        } else if bare == format!("USE {RECORDED_DATABASE};") {
            out.push_str(&format!("USE {database};\n"));
        } else if let Some(head) = deployment_split(bare) {
            out.push_str(&format!("{head}'{deployment}')\n"));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Writes the update script under the `DATABASE` lock and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm
/// on an empty database does.
pub(crate) async fn export_empty(config: &Config, client: &mut Client, ds: &Datasource) -> Failure {
    let file = update_file(config);
    match export(client, ds, &file).await {
        Ok(()) => Failure(vec![format!(
            "Database not initialized, please initialize database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

/// Writes the incremental update script and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm on an outdated
/// database does.
pub(crate) async fn export_outdated(
    config: &Config,
    client: &mut Client,
    ds: &Datasource,
) -> Failure {
    let file = update_file(config);
    match export_script(client, ds, &file, true).await {
        Ok(()) => Failure(vec![format!(
            "Database not up-to-date, please migrate database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

async fn export(client: &mut Client, ds: &Datasource, file: &Path) -> Result<(), Failure> {
    export_script(client, ds, file, false).await
}

async fn export_script(
    client: &mut Client,
    ds: &Datasource,
    file: &Path,
    outdated: bool,
) -> Result<(), Failure> {
    // `CustomLockService.init` and Liquibase's own table creation run before the lock row is taken.
    create_tables(client).await?;
    debug(UPDATER, || "Starting database update".to_owned());
    let mut writer = std::fs::File::create(file)
        .map_err(|e| Failure(vec![format!("{} ({})", absolute(file), os_reason(&e))]))?;
    logging::info(
        "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider",
        "main",
        &format!(
            "{} Using changelog {CHANGELOG}",
            if outdated {
                "Updating database."
            } else {
                "Initializing database schema."
            }
        ),
    );
    let ran_at = ran_at(client).await?;
    let script = render(ds, &ran_at, &deployment_id());
    let script = if outdated {
        super::upgrade::incremental(client, &script).await?
    } else {
        script
    };
    std::io::Write::write_all(&mut writer, script.as_bytes())
        .map_err(|e| Failure(vec!["Failed to update database".into(), e.to_string()]))?;
    debug(UPDATER, || {
        format!("Completed database update for changelog {CHANGELOG}")
    });
    Ok(())
}

fn os_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "No such file or directory".into(),
        std::io::ErrorKind::PermissionDenied => "Permission denied".into(),
        _ => e.to_string(),
    }
}

/// `DateFormat.getDateTimeInstance(SHORT, SHORT)` in `en_US` (CLDR: `M/d/yy, h:mm a` with a narrow no-break space
/// before the marker), at UTC.
async fn ran_at(client: &mut Client) -> Result<String, Failure> {
    let rows = client
        .simple_query("SELECT FORMAT(GETUTCDATE(), 'M/d/yy, h:mm', 'en-US'), RIGHT(CONVERT(varchar(30), GETUTCDATE(), 100), 2)")
        .await
        .map_err(|e| sql_failure(&e))?
        .into_first_result()
        .await
        .map_err(|e| sql_failure(&e))?;
    let row = rows.first();
    let time: &str = row.and_then(|r| r.get(0)).unwrap_or_default();
    let marker: &str = row.and_then(|r| r.get(1)).unwrap_or_default();
    Ok(format!("{time}\u{202f}{marker}"))
}
