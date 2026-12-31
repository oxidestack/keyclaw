//! `migration-strategy=manual` on an empty Oracle schema: `QuarkusJpaUpdaterProvider.export` writes
//! Liquibase's creation script instead of running it (`QuarkusJpaConnectionProviderFactory.java:250-258`).
//!
//! The script is the oracle's, recorded verbatim (`golden/update-script-oracle.sql`, 1273). Only what Liquibase
//! writes per run differs: the `Ran at` and `Against` header lines, the schema the tables are named after (the connected
//! user's) and the deployment id of the `DATABASECHANGELOG` inserts. As Liquibase does, the lock table (rows 1 and 1000) and
//! the changelog table are created in the schema, empty, and stay when the file cannot be written.

use std::path::Path;

use oracledb::Connection;

use super::init::{
    RECORDED_SCHEMA, RECORDED_UNICODE_CHECKSUM, create_tables, schema_of, script, sql_failure,
    unicode_checksum,
};
use super::url::Datasource;
use crate::logging;
use crate::storage::postgres::export::absolute;
use crate::storage::postgres::{CHANGELOG, Failure, UPDATER, debug, deployment_id};

/// The text of a `DATABASECHANGELOG` insert before its deployment id (`'1234567890');`), if `line` is one.
fn deployment_split(line: &str) -> Option<&str> {
    if !line.starts_with("INSERT INTO KEYCLOAK.DATABASECHANGELOG (") {
        return None;
    }
    let body = line.strip_suffix("');")?;
    let at = body.rfind('\'')?;
    body[at + 1..]
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then_some(&body[..at])
}

/// The script against `ds`, with the header's run time and target, the user's schema and `deployment`.
pub(crate) fn render(ds: &Datasource, ran_at: &str, deployment: &str) -> String {
    let schema = schema_of(ds);
    let mut out = String::new();
    for line in script().split_inclusive('\n') {
        let bare = line.strip_suffix('\n').unwrap_or(line);
        if bare.starts_with("-- Ran at: ") {
            out.push_str(&format!("-- Ran at: {ran_at}\n"));
        } else if bare.starts_with("-- Against: ") {
            out.push_str(&format!("-- Against: {schema}@{}\n", ds.url));
        } else if let Some(head) = deployment_split(bare) {
            let head = head
                .replace(&format!("{RECORDED_SCHEMA}."), &format!("{schema}."))
                .replace(RECORDED_UNICODE_CHECKSUM, &unicode_checksum(&schema));
            out.push_str(&format!("{head}'{deployment}');\n"));
        } else {
            out.push_str(&line.replace(&format!("{RECORDED_SCHEMA}."), &format!("{schema}.")));
        }
    }
    out
}

/// Writes the creation script and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm on an empty schema does.
pub(crate) fn export_empty(file: &Path, conn: &Connection, ds: &Datasource) -> Failure {
    match export_script(conn, ds, file, false) {
        Ok(()) => Failure(vec![format!(
            "Database not initialized, please initialize database with {}",
            absolute(file)
        )]),
        Err(f) => f,
    }
}

fn export_script(
    conn: &Connection,
    ds: &Datasource,
    file: &Path,
    outdated: bool,
) -> Result<(), Failure> {
    // `CustomLockService.init` and Liquibase's own table creation run before the lock row is taken.
    create_tables(conn)?;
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
    let script = render(ds, &ran_at(conn)?, &deployment_id());
    let script = if outdated {
        super::upgrade::incremental(conn, &script, &schema_of(ds))?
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

/// Writes the incremental update script and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm on an outdated
/// schema does.
pub(crate) fn export_outdated(file: &Path, conn: &Connection, ds: &Datasource) -> Failure {
    match export_script(conn, ds, file, true) {
        Ok(()) => Failure(vec![format!(
            "Database not up-to-date, please migrate database with {}",
            absolute(file)
        )]),
        Err(f) => f,
    }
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
fn ran_at(conn: &Connection) -> Result<String, Failure> {
    let row = conn
        .query_row(
            "SELECT EXTRACT(MONTH FROM u) || '/' || EXTRACT(DAY FROM u) || '/' || TO_CHAR(u, 'YY'), TO_CHAR(u, 'FMHH12'), TO_CHAR(u, 'MI'), TO_CHAR(u, 'AM', 'NLS_DATE_LANGUAGE=AMERICAN') FROM (SELECT SYS_EXTRACT_UTC(SYSTIMESTAMP) u FROM dual)",
            &[],
        )
        .map_err(|e| sql_failure(&e))?;
    let get = |i: usize| row.get::<String>(i).map_err(|e| sql_failure(&e));
    Ok(format!(
        "{}, {}:{}\u{202f}{}",
        get(0)?,
        get(1)?,
        get(2)?,
        get(3)?
    ))
}
