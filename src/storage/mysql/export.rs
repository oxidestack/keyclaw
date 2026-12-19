//! `migration-strategy=manual` on an empty MariaDB or MySQL database: `QuarkusJpaUpdaterProvider.export`
//! writes Liquibase's creation script instead of running it (`QuarkusJpaConnectionProviderFactory.java:250-258`).
//!
//! The scripts are the oracle's, recorded verbatim on empty databases of `mariadb:11.8` and `mysql:8.4`
//! (`golden/update-script-<vendor>.sql`, database `golden_db`); only what Liquibase writes per run differs: the
//! `Ran at` and `Against` header lines, the database name that qualifies every table, and the deployment id of the
//! `DATABASECHANGELOG` inserts. As Liquibase does, the lock table (rows 1 and 1000) and the changelog table are
//! created in the database, empty, and stay when the file cannot be written.

use std::path::Path;

use mysql_async::prelude::Queryable;

use super::url::Datasource;
use crate::config::Config;
use crate::logging;
use crate::storage::postgres::export::{absolute, update_file};
use crate::storage::postgres::{CHANGELOG, Failure, UPDATER, debug, deployment_id};

const MARIADB_SCRIPT: &str = include_str!("golden/update-script-mariadb.sql");
const MYSQL_SCRIPT: &str = include_str!("golden/update-script-mysql.sql");
/// The database the recorded runs used; it qualifies every table of the scripts.
const RECORDED_DATABASE: &str = "golden_db";

/// Liquibase's boolean column type: `TINYINT(1)` on MariaDB, `TINYINT` on MySQL (the scripts differ in nothing else).
fn boolean_type(vendor: &str) -> &'static str {
    if vendor == "mariadb" {
        "TINYINT(1)"
    } else {
        "TINYINT"
    }
}

/// A database name as Liquibase qualifies with it: bare when it is only word characters, else in backticks.
fn qualifier(database: &str) -> String {
    if !database.is_empty()
        && database
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        format!("{database}.")
    } else {
        format!("`{}`.", database.replace('`', "``"))
    }
}

/// The script for `vendor` against `database`, with the header's run time and target and `deployment`.
pub(crate) fn render(
    vendor: &str,
    database: &str,
    ran_at: &str,
    against: &str,
    deployment: &str,
) -> String {
    let script = if vendor == "mariadb" {
        MARIADB_SCRIPT
    } else {
        MYSQL_SCRIPT
    };
    let recorded = format!("{RECORDED_DATABASE}.");
    let q = qualifier(database);
    let mut out = String::with_capacity(script.len() + 4096);
    for line in script.split_inclusive('\n') {
        if line.starts_with("--  Ran at: ") {
            out.push_str(&format!("--  Ran at: {ran_at}\n"));
        } else if line.starts_with("--  Against: ") {
            out.push_str(&format!("--  Against: {against}\n"));
        } else if line.starts_with("--") || line == "\n" {
            out.push_str(line);
        } else {
            let line = line.replace(&recorded, &q);
            match deployment_split(&line) {
                Some(head) => out.push_str(&format!("{head}'{deployment}');\n")),
                None => out.push_str(&line),
            }
        }
    }
    out
}

/// The text of a `DATABASECHANGELOG` insert before its deployment id (`'1234567890');`), if `line` is one.
fn deployment_split(line: &str) -> Option<&str> {
    if !line.starts_with("INSERT INTO ") || !line.contains("DATABASECHANGELOG (") {
        return None;
    }
    let body = line.strip_suffix("');\n")?;
    let at = body.rfind('\'')?;
    body[at + 1..]
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then_some(&body[..at])
}

/// Writes the update script under the `DATABASE` lock and refuses to start, as `createOrUpdateSchema`'s `MANUAL` arm
/// on an empty database does.
pub(crate) async fn export_empty(
    config: &Config,
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Failure {
    let file = update_file(config);
    match export(conn, ds, &file, false).await {
        Ok(()) => Failure(vec![format!(
            "Database not initialized, please initialize database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

/// Writes the incremental update script under the `DATABASE` lock and refuses to start, as `createOrUpdateSchema`'s
/// `MANUAL` arm on an outdated database does.
pub(crate) async fn export_outdated(
    config: &Config,
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Failure {
    let file = update_file(config);
    match export(conn, ds, &file, true).await {
        Ok(()) => Failure(vec![format!(
            "Database not up-to-date, please migrate database with {}",
            absolute(&file)
        )]),
        Err(f) => f,
    }
}

pub(crate) fn sql_failure(e: &mysql_async::Error) -> Failure {
    Failure(vec!["Failed to update database.".into(), e.to_string()])
}

pub(crate) async fn create_tables(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
) -> Result<(), mysql_async::Error> {
    let bool_type = boolean_type(&ds.vendor);
    conn.query_drop(format!(
        "CREATE TABLE IF NOT EXISTS DATABASECHANGELOGLOCK (ID INT NOT NULL, LOCKED {bool_type} NOT NULL, LOCKGRANTED datetime NULL, LOCKEDBY VARCHAR(255) NULL, CONSTRAINT PK_DATABASECHANGELOGLOCK PRIMARY KEY (ID))"
    ))
    .await?;
    conn.query_drop(format!(
        "INSERT IGNORE INTO DATABASECHANGELOGLOCK (ID, LOCKED) VALUES (1, 0), (1000, 0)"
    ))
    .await?;
    conn.query_drop(
        "CREATE TABLE IF NOT EXISTS DATABASECHANGELOG (ID VARCHAR(255) NOT NULL, AUTHOR VARCHAR(255) NOT NULL, FILENAME VARCHAR(255) NOT NULL, DATEEXECUTED datetime NOT NULL, ORDEREXECUTED INT NOT NULL, EXECTYPE VARCHAR(10) NOT NULL, MD5SUM VARCHAR(35) NULL, DESCRIPTION VARCHAR(255) NULL, COMMENTS VARCHAR(255) NULL, TAG VARCHAR(255) NULL, LIQUIBASE VARCHAR(20) NULL, CONTEXTS VARCHAR(255) NULL, LABELS VARCHAR(255) NULL, DEPLOYMENT_ID VARCHAR(10) NULL, PRIMARY KEY (ID, AUTHOR, FILENAME))",
    )
    .await
}

/// `DateFormat.getDateTimeInstance(SHORT, SHORT)` in `en_US` (CLDR: `M/d/yy, h:mm a` with a narrow no-break space
/// before the marker), at UTC.
async fn ran_at(conn: &mut mysql_async::Conn) -> Result<String, Failure> {
    let row: Option<(String, String)> = conn
        .query_first("SELECT DATE_FORMAT(UTC_TIMESTAMP(), '%c/%e/%y, %l:%i'), DATE_FORMAT(UTC_TIMESTAMP(), '%p')")
        .await
        .map_err(|e| sql_failure(&e))?;
    let (time, marker) = row.unwrap_or_default();
    Ok(format!("{time}\u{202f}{marker}"))
}

/// `DatabaseMetaData.getUserName()`: MySQL Connector/J gives `USER()` (`user@client-host`), MariaDB Connector/J the
/// user the connection was opened with.
async fn against(conn: &mut mysql_async::Conn, ds: &Datasource) -> Result<String, Failure> {
    let user = if ds.vendor == "mysql" {
        conn.query_first::<String, _>("SELECT USER()")
            .await
            .map_err(|e| sql_failure(&e))?
            .unwrap_or_else(|| ds.user.clone())
    } else {
        ds.user.clone()
    };
    Ok(format!("{user}@{}", ds.metadata_url()))
}

async fn export(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
    file: &Path,
    outdated: bool,
) -> Result<(), Failure> {
    // `CustomLockService.init` and Liquibase's own table creation run before the lock row is taken.
    create_tables(conn, ds).await.map_err(|e| sql_failure(&e))?;
    conn.query_drop("START TRANSACTION")
        .await
        .map_err(|e| sql_failure(&e))?;
    conn.query_drop("SELECT ID FROM DATABASECHANGELOGLOCK WHERE ID=1000 FOR UPDATE")
        .await
        .map_err(|e| sql_failure(&e))?;
    let written = write_script(conn, ds, file, outdated).await;
    let released = conn.query_drop("COMMIT").await.map_err(|e| sql_failure(&e));
    written.and(released)
}

async fn write_script(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
    file: &Path,
    outdated: bool,
) -> Result<(), Failure> {
    debug(UPDATER, || "Starting database update".to_owned());
    let mut writer = std::fs::File::create(file).map_err(|e| open_failure(file, &e))?;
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
    let (ran_at, against) = (ran_at(conn).await?, against(conn, ds).await?);
    let script = if outdated {
        incremental(conn, ds, &ran_at, &against).await?
    } else {
        render(
            &ds.vendor,
            &ds.database,
            &ran_at,
            &against,
            &deployment_id(),
        )
    };
    std::io::Write::write_all(&mut writer, script.as_bytes())
        .map_err(|e| Failure(vec!["Failed to update database".into(), e.to_string()]))?;
    debug(UPDATER, || {
        format!("Completed database update for changelog {CHANGELOG}")
    });
    Ok(())
}

/// The update script of a database whose changelog is behind: the creation script's change sets that have not run, in
/// order, as Liquibase's `updateSQL` writes them against that database. Preconditions are evaluated against the
/// database as it is (nothing of the script has run), `ORDEREXECUTED` continues the table's, and the charset change
/// reads the database's defaults.
async fn incremental(
    conn: &mut mysql_async::Conn,
    ds: &Datasource,
    ran_at: &str,
    against: &str,
) -> Result<String, Failure> {
    use super::init;
    let full = render(&ds.vendor, &ds.database, ran_at, against, &deployment_id());
    let (header, blocks) = init::blocks(&full);
    // The update script's banner, without the creation script's.
    let lines: Vec<&str> = header.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .position(|l| *l == "--  Update Database Script\n")
        .map_or(0, |i| i.saturating_sub(1));
    let mut out: String = lines[at..].concat();
    let ran = init::ran_changesets(conn).await;
    let q = qualifier(&ds.database);
    let mut order = init::next_order(conn).await;
    // `changeSetExecuted` counts the change sets earlier in the script; the other checks read the database as it is.
    let mut executed = ran.clone();
    for block in blocks {
        if ran.contains(&block.key) {
            continue;
        }
        let key = block.key.clone();
        let pre = init::precondition(&key.0);
        let holds = match &pre {
            Some(p) if p.in_script => init::holds(conn, p, &executed)
                .await
                .map_err(|e| sql_failure(&e))?,
            _ => true,
        };
        executed.insert(key);
        let mut text = block.text;
        if !holds {
            text = without_statements(&text)
                .replace("', 'EXECUTED', NULL, NULL", "', 'MARK_RAN', NULL, NULL");
        } else {
            let changes = init::precondition_changes(&block.key.0, &q);
            if !changes.is_empty() {
                text = with_statements(&text, &changes);
                text = text.replace("', 'MARK_RAN', NULL, NULL", "', 'EXECUTED', NULL, NULL");
            }
            if block.key.0 == "26.4.0-40933-saml-encryption-attributes"
                && init::realms_exist(conn)
                    .await
                    .map_err(|e| sql_failure(&e))?
            {
                text = with_statements(&text, &crate::storage::model_upgrade::saml_statements(&q));
            }
            if block.key.0 == "24.0.2-27228"
                && init::realms_exist(conn)
                    .await
                    .map_err(|e| sql_failure(&e))?
            {
                text = with_statements(&text, &[init::federated_terms_statement(&q)]);
            }
            if block.key.0 == "unique-consentuser-mysql" {
                text = with_leading_statements(&text, &init::consent_constraint_statements(&q));
            }
            if block.key.0 == "26.0.0-idps-for-login" {
                let changes = init::idps_for_login_statements(conn, &q)
                    .await
                    .map_err(|e| sql_failure(&e))?;
                text = with_statements(&text, &changes);
            }
            // The custom changes' deletes are written as the script's statements, against the rows as they are.
            let duplicates = match block.key.0.as_str() {
                "26.2.6-39866-duplicate" => Some(init::older_duplicate_versions(conn).await),
                "26.2.6-40088-duplicate" => Some(init::duplicate_update_times(conn).await),
                _ => None,
            };
            if let Some(ids) = duplicates {
                let ids = ids.map_err(|e| sql_failure(&e))?;
                let deletes: Vec<String> = ids
                    .chunks(20)
                    .map(|chunk| {
                        let list: Vec<String> = chunk
                            .iter()
                            .map(|id| format!("'{}'", id.replace('\'', "''")))
                            .collect();
                        format!(
                            "DELETE FROM {q}MIGRATION_MODEL WHERE ID IN ({})",
                            list.join(",")
                        )
                    })
                    .collect();
                text = with_statements(&text, &deletes);
            }
            if block.key.0 == "26.5.0-mysql-mariadb-default-charset-collation" {
                let changes = init::charset_statements(conn, &q)
                    .await
                    .map_err(|e| sql_failure(&e))?;
                text = with_statements(&text, &changes);
            }
        }
        out.push_str(&set_order(&text, order));
        order += 1;
    }
    Ok(out)
}

/// `text` as a change set that did not run is written: its comments and its `DATABASECHANGELOG` insert only.
fn without_statements(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.starts_with("--")
            || (line.starts_with("INSERT INTO ") && line.contains("DATABASECHANGELOG ("))
        {
            out.push_str(line);
        }
    }
    if text.ends_with("\n\n") {
        out.push('\n');
    }
    out
}

/// `text` with `statements` written before its `DATABASECHANGELOG` insert.
fn with_statements(text: &str, statements: &[String]) -> String {
    let mut out = String::with_capacity(text.len() + 256);
    for line in text.split_inclusive('\n') {
        if line.starts_with("INSERT INTO ") && line.contains("DATABASECHANGELOG (") {
            for s in statements {
                out.push_str(&format!("{s};\n\n"));
            }
        }
        out.push_str(line);
    }
    out
}

/// `text` with `statements` written before its first statement, after the change set's comment lines.
fn with_leading_statements(text: &str, statements: &[String]) -> String {
    let mut out = String::with_capacity(text.len() + 2048);
    let mut done = false;
    for line in text.split_inclusive('\n') {
        if !done && !line.starts_with("--") && !line.trim().is_empty() {
            for s in statements {
                out.push_str(&format!("{s};\n\n"));
            }
            done = true;
        }
        out.push_str(line);
    }
    out
}

/// `text` with the `ORDEREXECUTED` of its `DATABASECHANGELOG` insert (the number after `NOW(), `) set to `order`.
fn set_order(text: &str, order: i32) -> String {
    let Some(at) = text.find("NOW(), ") else {
        return text.to_owned();
    };
    let from = at + "NOW(), ".len();
    let digits = text[from..].bytes().take_while(u8::is_ascii_digit).count();
    format!("{}{order}{}", &text[..from], &text[from + digits..])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recorded_script_renders_back_to_itself() {
        for (vendor, script) in [("mariadb", MARIADB_SCRIPT), ("mysql", MYSQL_SCRIPT)] {
            let field = |prefix: &str| {
                script
                    .lines()
                    .find_map(|l| l.strip_prefix(prefix))
                    .unwrap()
                    .to_owned()
            };
            let deployment = script
                .lines()
                .find(|l| deployment_split(&format!("{l}\n")).is_some())
                .map(|l| {
                    l.trim_end_matches("');")
                        .rsplit('\'')
                        .next()
                        .unwrap()
                        .to_owned()
                })
                .unwrap();
            let rendered = render(
                vendor,
                RECORDED_DATABASE,
                &field("--  Ran at: "),
                &field("--  Against: "),
                &deployment,
            );
            assert!(rendered == script, "{vendor} differs");
        }
    }

    #[test]
    fn a_database_name_with_other_characters_is_quoted() {
        assert_eq!(qualifier("kc_1"), "kc_1.");
        assert_eq!(qualifier("my-db"), "`my-db`.");
    }
}
