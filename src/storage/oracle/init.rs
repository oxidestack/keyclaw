//! Initialising and validating the schema on Oracle: Liquibase's `update` on an empty schema, replaced by the
//! oracle's recorded creation script (`golden/update-script-oracle.sql`: the schema is contract), and
//! `listUnrunChangeSets` against the change sets that script records.
//!
//! The script is `updateSQL` of the whole master changelog: one statement per line, ended by `;`, and one
//! `DATABASECHANGELOG` insert per change set; its tables are `KEYCLOAK.<table>` (the user the recording ran as), which
//! becomes the connected user's schema. Oracle's DDL is not transactional (every statement commits), so a change set that
//! fails half way stays half done, as under Liquibase. Run statement by statement, a change set at a time, it leaves the
//! schema the oracle's own start leaves (`tests/oracle_schema.rs` compares both with `golden/schema-oracle.txt`). The rows
//! of `DATABASECHANGELOG` are the oracle's (checksum and `EXECTYPE`), not `updateSQL`'s: preconditions are evaluated before
//! the script runs there, so the seven change sets that drop an index the script creates are `MARK_RAN` in it and `EXECUTED`
//! in a real run ([`drop_changes`]). The `DATABASE` lock is a row lock (`SELECT ... FOR UPDATE`) held on a connection of its
//! own, as `CustomLockService` does.

use std::collections::HashSet;

use md5::{Digest, Md5};
use oracledb::Connection;

use super::connect::open_blocking;
use super::url::Datasource;
use crate::logging;
use crate::storage::postgres::{
    CHANGELOG, DATABASE_LOCK, Failure, KEYCLOAK_BOOT_LOCK, ModelVersion, Status, UPDATER, VERSION,
    now_millis, random_tag,
};

const SCRIPT: &str = include_str!("golden/update-script-oracle.sql");
const SCHEMA: &str = include_str!("golden/schema-oracle.txt");

/// The schema the recorded script names.
pub(crate) const RECORDED_SCHEMA: &str = "KEYCLOAK";

/// The failure of a statement: Keycloak's `Failed to update database.` and the driver's message.
pub(crate) fn sql_failure(e: &oracledb::Error) -> Failure {
    Failure(vec!["Failed to update database.".into(), e.to_string()])
}

/// The recorded script, byte for byte (it is pure `\n`).
pub(crate) fn script() -> &'static str {
    SCRIPT
}

/// The schema `ds`'s user owns: its name, upper-cased as Oracle folds an unquoted identifier.
pub(crate) fn schema_of(ds: &Datasource) -> String {
    ds.user.to_uppercase()
}

/// A change set as `DATABASECHANGELOG` records it: `(ID, AUTHOR, FILENAME)`.
pub(crate) type ChangeSet = (String, String, String);

/// What the oracle recorded for a change set (`golden/schema-oracle.txt`), without its run time and deployment id.
pub(crate) struct Row {
    pub(crate) key: ChangeSet,
    pub(crate) order: i32,
    pub(crate) md5: String,
    pub(crate) description: String,
    pub(crate) comments: String,
    pub(crate) exectype: String,
    pub(crate) contexts: Option<String>,
    pub(crate) labels: Option<String>,
    pub(crate) liquibase: String,
    pub(crate) tag: Option<String>,
}

/// The checksum of `2.5.0-unicode-oracle` as recorded, under the user [`RECORDED_SCHEMA`].
pub(crate) const RECORDED_UNICODE_CHECKSUM: &str = "9:34e382512b546bcc34ba4b05428667d7";

/// The checksums of that change set's changes before and after its one `<sql>` change.
const UNICODE_BEFORE_SQL: [&str; 14] = [
    "8faa6d5744627d652be3bcc89de388c1",
    "70b98c1e786469408c7690d65decc1d2",
    "a11b7ee67cb346a8f5ba40f2d29f08a0",
    "b4dbf1a5a4a46ba3fe7ae8e25a1e8e3d",
    "e9740b2412a4a494f11cf92c9cb6a2ae",
    "592ea547f6f9907f899737438d15c5ca",
    "a7cf844a99cec51093ea782aa5621c2c",
    "24aad737cf878f6a7c7330a2086292a5",
    "35a4b6d25b33576a29bb8bd251282953",
    "d82bd364e2d0c8d3a9e6d9c311e7eec8",
    "98660c58fdec2331447eef0c98e1f511",
    "e538a625d2da91c7df72b0e848b6d37d",
    "93cd32f5173b3a9aa3a632a7357a2743",
    "18039f59484aa220eb41360c87dbfb86",
];
const UNICODE_AFTER_SQL: [&str; 4] = [
    "14c790904bc4f9e9c16710c07e10a824",
    "ffae61cfb13a22a186f3290882d1a9e6",
    "b2978a887c9eb92c7343b43a9ff963e3",
    "e01788f0aaee16c78468a6d011d4c0f6",
];

/// The checksum of `2.5.0-unicode-oracle` in `schema`. Its `<sql>` names `${database.defaultSchemaName}`, so it differs
/// per schema. Liquibase's version 9: the MD5 of every change's checksum, each followed by `:`; the SQL change's is the
/// MD5 of its statement with all white space removed.
pub(crate) fn unicode_checksum(schema: &str) -> String {
    let sql = format!("UPDATE{schema}.COMPONENT_CONFIGSETVALUE_NEW=VALUE,VALUE=NULL");
    let sql = md5_hex(&sql);
    let changes: String = UNICODE_BEFORE_SQL
        .iter()
        .copied()
        .chain([sql.as_str()])
        .chain(UNICODE_AFTER_SQL)
        .map(|c| format!("9:{c}:"))
        .collect();
    format!("9:{}", md5_hex(&changes))
}

fn md5_hex(text: &str) -> String {
    Md5::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The checksum Liquibase writes for `r` in `schema`.
pub(crate) fn checksum(r: &Row, schema: &str) -> String {
    if r.md5 == RECORDED_UNICODE_CHECKSUM {
        unicode_checksum(schema)
    } else {
        r.md5.clone()
    }
}

/// The oracle's `DATABASECHANGELOG` rows, in execution order.
pub(crate) fn rows() -> Vec<Row> {
    let text = SCHEMA.replace("\r\n", "\n");
    let start = text
        .find("-- DATABASECHANGELOG\n")
        .expect("golden changelog section");
    let body = &text[start + "-- DATABASECHANGELOG\n".len()..];
    let body = body
        .split("-- DATABASECHANGELOGLOCK")
        .next()
        .unwrap_or(body);
    let null = |f: &str| (f != "NULL").then(|| f.to_owned());
    body.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('|').collect();
            // ID|AUTHOR|FILENAME|ORDER|MD5|DESCRIPTION|COMMENTS|EXECTYPE|CONTEXTS|LABELS|LIQUIBASE|TAG; a description
            // may hold a `|`, so the tail is counted from the end.
            let n = f.len();
            Row {
                key: (f[0].into(), f[1].into(), f[2].into()),
                order: f[3].parse().expect("order"),
                md5: f[4].into(),
                description: f[5..n - 6].join("|"),
                comments: f[n - 6].into(),
                exectype: f[n - 5].into(),
                contexts: null(f[n - 4]),
                labels: null(f[n - 3]),
                liquibase: f[n - 2].into(),
                tag: null(f[n - 1]),
            }
        })
        .collect()
}

/// The change sets of the master changelog, in execution order.
pub(crate) fn changesets() -> Vec<ChangeSet> {
    rows().into_iter().map(|r| r.key).collect()
}

/// A change set of the creation script: its key and the script text from its `-- Changeset` line on.
pub(crate) struct Block {
    pub(crate) key: ChangeSet,
    pub(crate) text: String,
}

/// The creation script split at its `-- Changeset <file>::<id>::<author>` lines: the text before the first, and the
/// change sets in execution order.
pub(crate) fn blocks(script: &str) -> (String, Vec<Block>) {
    let mut header = String::new();
    let mut out: Vec<Block> = Vec::new();
    for line in script.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("-- Changeset ") {
            let mut parts = rest.trim_end().split("::");
            let (file, id, author) = (
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            );
            out.push(Block {
                key: (id.to_owned(), author.to_owned(), file.to_owned()),
                text: String::new(),
            });
        }
        match out.last_mut() {
            Some(b) => b.text.push_str(line),
            None => header.push_str(line),
        }
    }
    (header, out)
}

/// The statements of a block: its non-comment lines without the closing `;`, the `DATABASECHANGELOG` insert (which keyclaw
/// writes with the oracle's values) left out. `KEYCLOAK.` becomes `<schema>.`.
pub(crate) fn statements(text: &str, schema: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with("--"))
        .filter(|l| !l.starts_with("INSERT INTO KEYCLOAK.DATABASECHANGELOG ("))
        .map(|l| {
            l.strip_suffix(';')
                .unwrap_or(l)
                .replace(&format!("{RECORDED_SCHEMA}."), &format!("{schema}."))
        })
        .collect()
}

/// What a real run does for the change sets whose precondition `updateSQL` finds false: they drop an index an earlier
/// change set created. Names are the script's.
pub(crate) fn drop_changes(id: &str, schema: &str) -> Vec<String> {
    let drop = |index: &str| vec![format!("DROP INDEX {schema}.{index}")];
    match id {
        "25.0.0-28265-index-cleanup-uss-createdon" => drop("IDX_OFFLINE_USS_CREATEDON"),
        "25.0.0-28265-index-cleanup-uss-preload" => drop("IDX_OFFLINE_USS_PRELOAD"),
        "25.0.0-28265-index-cleanup-uss-by-usersess" => drop("IDX_OFFLINE_USS_BY_USERSESS"),
        "25.0.0-28265-index-cleanup-css-preload" => drop("IDX_OFFLINE_CSS_PRELOAD"),
        "26.0.0-32583-drop-redundant-index-on-client-session" => drop("IDX_US_SESS_ID_ON_CL_SESS"),
        "26.5.0-drop-sess-refresh-idx" => drop("IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH"),
        "26.5.0-remove-workflow-provider-id-column" => vec![
            format!("DROP INDEX {schema}.IDX_WORKFLOW_STATE_PROVIDER"),
            format!(
                "CREATE INDEX {schema}.IDX_WORKFLOW_STATE_PROVIDER ON {schema}.WORKFLOW_STATE(RESOURCE_ID)"
            ),
            format!("ALTER TABLE {schema}.WORKFLOW_STATE DROP COLUMN WORKFLOW_PROVIDER_ID"),
        ],
        _ => Vec::new(),
    }
}

pub(crate) fn run(conn: &Connection, sql: &str) -> Result<(), Failure> {
    conn.execute(sql, &[])
        .map(|_| ())
        .map_err(|e| sql_failure(&e))
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, Failure> {
    let row = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM user_tables WHERE table_name = '{name}'"),
            &[],
        )
        .map_err(|e| sql_failure(&e))?;
    Ok(row.get::<i64>(0).map_err(|e| sql_failure(&e))? > 0)
}

/// A node that starts at the same time as another one creates the same table or lock row: the loser's
/// `ORA-00955` (name already used) and `ORA-00001` (row exists) mean the other node got there first.
fn racing<T: Default>(result: Result<T, Failure>) -> Result<T, Failure> {
    match result {
        Err(f)
            if f.0
                .iter()
                .any(|l| l.contains("ORA-00955") || l.contains("ORA-00001")) =>
        {
            Ok(T::default())
        }
        other => other,
    }
}

/// `CustomLockService.init` and Liquibase's own table creation (the shapes `golden/schema-oracle.txt` lists).
pub(crate) fn create_tables(conn: &Connection) -> Result<(), Failure> {
    if !table_exists(conn, "DATABASECHANGELOGLOCK")? {
        racing(run(
            conn,
            "CREATE TABLE DATABASECHANGELOGLOCK (ID INTEGER NOT NULL, LOCKED BOOLEAN NOT NULL, LOCKGRANTED TIMESTAMP, LOCKEDBY VARCHAR2(255), CONSTRAINT PK_DATABASECHANGELOGLOCK PRIMARY KEY (ID))",
        ))?;
    }
    for id in [DATABASE_LOCK, KEYCLOAK_BOOT_LOCK] {
        let row = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM DATABASECHANGELOGLOCK WHERE ID = {id}"),
                &[],
            )
            .map_err(|e| sql_failure(&e))?;
        if row.get::<i64>(0).map_err(|e| sql_failure(&e))? == 0 {
            racing(run(
                conn,
                &format!("INSERT INTO DATABASECHANGELOGLOCK (ID, LOCKED) VALUES ({id}, FALSE)"),
            ))?;
        }
    }
    conn.commit().map_err(|e| sql_failure(&e))?;
    if !table_exists(conn, "DATABASECHANGELOG")? {
        racing(run(
            conn,
            "CREATE TABLE DATABASECHANGELOG (ID VARCHAR2(255) NOT NULL, AUTHOR VARCHAR2(255) NOT NULL, FILENAME VARCHAR2(255) NOT NULL, DATEEXECUTED TIMESTAMP NOT NULL, ORDEREXECUTED INTEGER NOT NULL, EXECTYPE VARCHAR2(10) NOT NULL, MD5SUM VARCHAR2(35), DESCRIPTION VARCHAR2(255), COMMENTS VARCHAR2(255), TAG VARCHAR2(255), LIQUIBASE VARCHAR2(20), CONTEXTS VARCHAR2(255), LABELS VARCHAR2(255), DEPLOYMENT_ID VARCHAR2(10))",
        ))?;
    }
    Ok(())
}

/// The `DATABASECHANGELOGLOCK` row of `DATABASE` locked by a transaction of a connection of its own, released by
/// committing.
pub(crate) struct Lock {
    conn: Connection,
}

impl Lock {
    pub(crate) fn acquire(ds: &Datasource, main: &Connection) -> Result<Lock, Failure> {
        create_tables(main)?;
        Self::acquire_namespace(ds, DATABASE_LOCK)
    }

    /// The row lock of `namespace` (`DATABASE` or `KEYCLOAK_BOOT`, `DBLockProvider.Namespace`); the tables exist. The
    /// statement blocks while another node holds the row (the driver has no call timeout here), as Keycloak's lock provider
    /// does up to its `lockWaitTimeout`.
    pub(crate) fn acquire_namespace(ds: &Datasource, namespace: i32) -> Result<Lock, Failure> {
        let conn = open_blocking(ds)?;
        conn.query_row(
            &format!("SELECT ID FROM DATABASECHANGELOGLOCK WHERE ID = {namespace} FOR UPDATE"),
            &[],
        )
        .map_err(|e| sql_failure(&e))?;
        Ok(Lock { conn })
    }

    /// [`Lock::release`] on a blocking thread.
    pub(crate) async fn release_async(self) -> Result<(), Failure> {
        tokio::task::spawn_blocking(move || self.release())
            .await
            .map_err(|e| Failure(vec![e.to_string()]))?
    }

    pub(crate) fn release(mut self) -> Result<(), Failure> {
        let out = self.conn.commit().map_err(|e| sql_failure(&e));
        let _ = self.conn.close();
        out
    }
}

/// The change sets `DATABASECHANGELOG` records (`classpath:` dropped); none when the table does not exist.
pub(crate) fn ran_changesets(conn: &Connection) -> HashSet<ChangeSet> {
    let Ok(cursor) = conn.query("SELECT ID, AUTHOR, FILENAME FROM DATABASECHANGELOG", &[]) else {
        return HashSet::new();
    };
    cursor
        .filter_map(|r| {
            let r = r.ok()?;
            let (id, author, file): (String, String, String) =
                (r.get(0).ok()?, r.get(1).ok()?, r.get(2).ok()?);
            let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
            Some((id, author, file))
        })
        .collect()
}

/// `listUnrunChangeSets` over what `DATABASECHANGELOG` records (`classpath:` dropped, extra rows ignored).
pub(crate) fn judge(conn: &Connection) -> Status {
    let ran = ran_changesets(conn);
    let all = changesets();
    let unrun: Vec<&ChangeSet> = all.iter().filter(|c| !ran.contains(*c)).collect();
    if unrun.is_empty() {
        Status::Valid
    } else if unrun.len() == all.len() {
        Status::Empty
    } else {
        Status::Outdated {
            first_unrun: unrun[0].0.clone(),
            unrun: unrun.len(),
        }
    }
}

/// `MigrationModelAdapter.getStoredVersions`: the newest row of `MIGRATION_MODEL`, if the table exists.
pub(crate) fn latest_migration(conn: &Connection) -> Option<(String, String)> {
    let row = conn
        .query_row(
            "SELECT ID, VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC FETCH FIRST 1 ROWS ONLY",
            &[],
        )
        .ok()?;
    Some((row.get::<String>(0).ok()?, row.get::<String>(1).ok()?))
}

/// Liquibase `update` on an empty schema: the DDL and the changelog rows, with the deployment id of this run.
pub(crate) fn initialize(conn: &Connection, schema: &str) -> Result<usize, Failure> {
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {CHANGELOG}"),
    );
    let deployment = crate::storage::postgres::deployment_id();
    let mut recorded: std::collections::HashMap<ChangeSet, Row> =
        rows().into_iter().map(|r| (r.key.clone(), r)).collect();
    let (_, blocks) = blocks(script());
    let mut run_count = 0;
    for block in blocks {
        let Some(r) = recorded.remove(&block.key) else {
            return Err(Failure(vec![format!(
                "Failed to update database.\nchange set {} is not in the recorded changelog",
                block.key.0
            )]));
        };
        let drops = drop_changes(&block.key.0, schema);
        let exectype = if drops.is_empty() {
            r.exectype.as_str()
        } else {
            "EXECUTED"
        };
        // One round trip per change set: its statements and the changelog row run in one anonymous block (each DDL
        // statement commits on its own, so the block is no more atomic than the statements one by one).
        let mut sql = String::from("BEGIN\n");
        if r.exectype == "EXECUTED" || !drops.is_empty() {
            for stmt in statements(&block.text, schema)
                .into_iter()
                .chain(drops.iter().cloned())
            {
                sql.push_str(&format!("EXECUTE IMMEDIATE {};\n", literal(&stmt)));
            }
        }
        sql.push_str(&format!(
            "EXECUTE IMMEDIATE {};\nCOMMIT;\nEND;",
            literal(&changelog_insert(&r, exectype, &deployment, schema))
        ));
        run(conn, &sql)?;
        run_count += 1;
    }
    Ok(run_count)
}

pub(crate) fn literal(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}

pub(crate) fn nullable(v: &Option<String>) -> String {
    v.as_deref().map_or("NULL".into(), literal)
}

fn changelog_insert(r: &Row, exectype: &str, deployment: &str, schema: &str) -> String {
    format!(
        "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) VALUES ({}, {}, {}, SYSTIMESTAMP, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})",
        literal(&r.key.0),
        literal(&r.key.1),
        literal(&r.key.2),
        r.order,
        literal(&checksum(r, schema)),
        literal(&r.description),
        literal(&r.comments),
        literal(exectype),
        nullable(&r.contexts),
        nullable(&r.labels),
        literal(&r.liquibase),
        literal(deployment),
        nullable(&r.tag),
    )
}

/// `migrateModel` on a schema whose changelog is complete: one with no model version and no realms gets the current version
/// stored once (a fresh 5-character tag, unique in the table, and the time in seconds), as
/// `MigrationModelAdapter.setStoredVersion` does. Returns the tag. A schema with realms and no model version, or an older
/// model whose data needs Keycloak's migrators, is refused.
pub(crate) fn migrate_model(conn: &Connection) -> Result<String, Failure> {
    use crate::storage::postgres::{LATEST_MIGRATOR, newer_model, unsupported_model_migration};
    let latest = latest_migration(conn);
    let stored = latest.as_ref().and_then(|(_, v)| ModelVersion::parse(v));
    let current = ModelVersion::parse(VERSION).unwrap_or(ModelVersion(0, 0, 0));
    match stored {
        None => {
            let n = conn
                .query_row("SELECT COUNT(*) FROM REALM", &[])
                .and_then(|r| r.get::<i64>(0))
                .map_err(|e| sql_failure(&e))?;
            if n > 0 {
                return Err(unsupported_model_migration("none"));
            }
        }
        // Keycloak 24.0.0's data needs the migrators after it only (`upgrade::migrate_data`).
        Some(v) if v < super::upgrade::FIRST_SUPPORTED => {
            return Err(unsupported_model_migration(&latest.unwrap().1));
        }
        Some(v) if v < LATEST_MIGRATOR => super::upgrade::migrate_data(conn, v)?,
        Some(v) if current < v => newer_model(&latest.as_ref().unwrap().1)?,
        Some(_) => {}
    }
    if stored.is_some_and(|v| v >= current) {
        return Ok(latest.map(|(id, _)| id).unwrap_or_default());
    }
    store_version(conn)
}

fn store_version(conn: &Connection) -> Result<String, Failure> {
    let mut tag = random_tag();
    loop {
        let taken = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM MIGRATION_MODEL WHERE ID = {}",
                    literal(&tag)
                ),
                &[],
            )
            .and_then(|r| r.get::<i64>(0))
            .map_err(|e| sql_failure(&e))?;
        if taken == 0 {
            break;
        }
        tag = random_tag();
    }
    let now = (now_millis() / 1000) as i64;
    run(
        conn,
        &format!(
            "INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) VALUES ({}, {}, {now})",
            literal(&tag),
            literal(VERSION)
        ),
    )?;
    conn.commit().map_err(|e| sql_failure(&e))?;
    Ok(tag)
}

/// The completion record of a start that updated the database.
pub(crate) fn log_completed() {
    crate::storage::postgres::debug(UPDATER, || {
        format!("Completed database update for changelog {CHANGELOG}")
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both values are the oracle's, started on the users `KEYCLOAK` and `KC1275_1_0`.
    #[test]
    fn the_unicode_change_sets_checksum_names_the_schema() {
        assert_eq!(unicode_checksum("KEYCLOAK"), RECORDED_UNICODE_CHECKSUM);
        assert_eq!(
            unicode_checksum("KC1275_1_0"),
            "9:ab895fd9a312f58d84c71e01d71f3472"
        );
    }

    #[test]
    fn the_script_and_the_oracles_rows_agree() {
        let (_, blocks) = blocks(script());
        let keys: Vec<ChangeSet> = blocks.iter().map(|b| b.key.clone()).collect();
        assert_eq!(keys, changesets());
        assert_eq!(keys.len(), 179);
    }

    #[test]
    fn statements_are_single_lines_without_the_changelog_insert() {
        let (_, blocks) = blocks(script());
        let first = statements(&blocks[0].text, "ME");
        assert!(first[0].starts_with("CREATE TABLE ME.APPLICATION_DEFAULT_ROLES"));
        assert!(first.iter().all(|s| !s.ends_with(';')));
        let all: Vec<String> = blocks
            .iter()
            .flat_map(|b| statements(&b.text, "ME"))
            .collect();
        assert!(
            all.iter().all(|s| !s.contains("KEYCLOAK.")
                && !s.starts_with("INSERT INTO ME.DATABASECHANGELOG ("))
        );
    }

    #[test]
    fn the_seven_index_drops_are_the_marked_run_change_sets() {
        let marked: Vec<String> = rows()
            .into_iter()
            .filter(|r| r.exectype == "EXECUTED" && !drop_changes(&r.key.0, "S").is_empty())
            .map(|r| r.key.0)
            .collect();
        assert_eq!(marked.len(), 7);
    }
}
