//! Initialising and validating the schema on SQL Server: Liquibase's `update` on an empty database,
//! replaced by the oracle's recorded creation script (`golden/update-script-mssql.sql`: the schema is
//! contract), and `listUnrunChangeSets` against the change sets that script records.
//!
//! The script is `updateSQL` of the whole master changelog: `GO`-separated batches of DDL and one `DATABASECHANGELOG`
//! insert per change set. Run batch by batch, a change set per transaction (SQL Server's DDL is transactional, and
//! Liquibase runs a change set in one), it leaves the schema the oracle's own start leaves (`tests/mssql_schema.rs`
//! compares both with `golden/schema-mssql.txt`). The rows of `DATABASECHANGELOG` are the oracle's (checksum and
//! `EXECTYPE`), not `updateSQL`'s: preconditions are evaluated before the script runs there, so the seven change sets
//! that drop an index the script creates are `MARK_RAN` in it and `EXECUTED` in a real run ([`drop_changes`]).
//! The `DATABASE` lock is a row lock held on a connection of its own, as `CustomLockService` does.

use std::collections::HashSet;

use super::connect::Client;
use super::url::Datasource;
use crate::logging;
use crate::storage::postgres::{
    CHANGELOG, DATABASE_LOCK, Failure, KEYCLOAK_BOOT_LOCK, Status, UPDATER, VERSION, now_millis,
    random_tag,
};

/// The example JPA entity provider's names (`org.keycloak.testsuite.domainextension.jpa`, the old suite JAR), as
/// `providers::example_entity` has them: kept here so that storage does not depend on providers.
mod example {
    pub(crate) const CHANGELOG: &str = "META-INF/example-changelog.xml";
    pub(crate) const CHANGELOG_TABLE: &str = "DATABASECHANGELOG_EXAMPLE_EN";
    pub(crate) const CHANGESET: (&str, &str, &str) = (
        "example-1.0",
        "erik.mulder@docdatapayments.com",
        "META-INF/example-changelog.xml",
    );
}

static EXAMPLE_JAR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called by `providers::install` once it has scanned `providers/`: whether the old suite JAR is deployed.
pub fn register_example_jar(deployed: bool) {
    EXAMPLE_JAR.store(deployed, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the old suite JAR that carries the example JPA entity provider is deployed.
pub(crate) fn example_enabled() -> bool {
    EXAMPLE_JAR.load(std::sync::atomic::Ordering::SeqCst)
}

const SCRIPT: &str = include_str!("golden/update-script-mssql.sql");
const SCHEMA: &str = include_str!("golden/schema-mssql.txt");

/// The failure of a statement: Keycloak's `Failed to update database.` and the driver's message.
pub(crate) fn sql_failure(e: &tiberius::error::Error) -> Failure {
    Failure(vec!["Failed to update database.".into(), e.to_string()])
}

/// The recorded script, byte for byte: the oracle writes `\r\n` after the two lines of each drop-default-constraint
/// batch (`DECLARE @sql` and `SELECT @sql`) and `\n` elsewhere; `.gitattributes` keeps it so ([`super::export`]).
pub(crate) fn script() -> &'static str {
    SCRIPT
}

/// A change set as `DATABASECHANGELOG` records it: `(ID, AUTHOR, FILENAME)`.
pub(crate) type ChangeSet = (String, String, String);

/// What the oracle recorded for a change set (`golden/schema-mssql.txt`), without its run time and deployment id.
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

/// The batches of a block: the text between `GO` lines, comment lines dropped; the `DATABASECHANGELOG` insert (which
/// keyclaw writes with the oracle's values) is not among them.
pub(crate) fn batches(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.split_inclusive('\n') {
        if line.trim_end() == "GO" {
            let b = current.trim();
            if !b.is_empty() && !b.starts_with("INSERT INTO DATABASECHANGELOG (") {
                out.push(b.to_owned());
            }
            current.clear();
        } else if current.is_empty() && (line.starts_with("--") || line.trim().is_empty()) {
            continue;
        } else {
            current.push_str(line);
        }
    }
    out
}

/// What a real run does for the change sets whose precondition `updateSQL` finds false: they drop an index an earlier
/// change set created. Table names are the script's.
pub(crate) fn drop_changes(id: &str) -> Vec<String> {
    let drop = |index: &str, table: &str| vec![format!("DROP INDEX {index} ON {table}")];
    match id {
        "25.0.0-28265-index-cleanup-uss-createdon" => {
            drop("IDX_OFFLINE_USS_CREATEDON", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-uss-preload" => {
            drop("IDX_OFFLINE_USS_PRELOAD", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-uss-by-usersess" => {
            drop("IDX_OFFLINE_USS_BY_USERSESS", "OFFLINE_USER_SESSION")
        }
        "25.0.0-28265-index-cleanup-css-preload" => {
            drop("IDX_OFFLINE_CSS_PRELOAD", "OFFLINE_CLIENT_SESSION")
        }
        "26.0.0-32583-drop-redundant-index-on-client-session" => {
            drop("IDX_US_SESS_ID_ON_CL_SESS", "OFFLINE_CLIENT_SESSION")
        }
        "26.5.0-drop-sess-refresh-idx" => drop(
            "IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH",
            "OFFLINE_USER_SESSION",
        ),
        "26.5.0-remove-workflow-provider-id-column" => vec![
            "DROP INDEX IDX_WORKFLOW_STATE_PROVIDER ON WORKFLOW_STATE".into(),
            "CREATE NONCLUSTERED INDEX IDX_WORKFLOW_STATE_PROVIDER ON WORKFLOW_STATE(RESOURCE_ID)".into(),
            "DECLARE @sql [nvarchar](MAX)\nSELECT @sql = N'ALTER TABLE WORKFLOW_STATE DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'WORKFLOW_STATE') AND [c].[name] = N'WORKFLOW_PROVIDER_ID'\nEXEC sp_executesql @sql".into(),
            "ALTER TABLE WORKFLOW_STATE DROP COLUMN WORKFLOW_PROVIDER_ID".into(),
        ],
        _ => Vec::new(),
    }
}

pub(crate) async fn run(client: &mut Client, sql: &str) -> Result<(), Failure> {
    client
        .simple_query(sql)
        .await
        .map_err(|e| sql_failure(&e))?
        .into_results()
        .await
        .map_err(|e| sql_failure(&e))?;
    Ok(())
}

/// `CustomLockService.init` and Liquibase's own table creation (the shapes `golden/schema-mssql.txt` lists).
pub(crate) async fn create_tables(client: &mut Client) -> Result<(), Failure> {
    run(client, "IF OBJECT_ID('DATABASECHANGELOGLOCK', 'U') IS NULL CREATE TABLE DATABASECHANGELOGLOCK (ID int NOT NULL, LOCKED bit NOT NULL, LOCKGRANTED datetime2(3), LOCKEDBY nvarchar(255), CONSTRAINT PK_DATABASECHANGELOGLOCK PRIMARY KEY (ID))").await?;
    for id in [DATABASE_LOCK, KEYCLOAK_BOOT_LOCK] {
        run(client, &format!("IF NOT EXISTS (SELECT 1 FROM DATABASECHANGELOGLOCK WHERE ID = {id}) INSERT INTO DATABASECHANGELOGLOCK (ID, LOCKED) VALUES ({id}, 0)")).await?;
    }
    run(client, "IF OBJECT_ID('DATABASECHANGELOG', 'U') IS NULL CREATE TABLE DATABASECHANGELOG (ID nvarchar(255) NOT NULL, AUTHOR nvarchar(255) NOT NULL, FILENAME nvarchar(255) NOT NULL, DATEEXECUTED datetime2(3) NOT NULL, ORDEREXECUTED int NOT NULL, EXECTYPE nvarchar(10) NOT NULL, MD5SUM nvarchar(35), DESCRIPTION nvarchar(255), COMMENTS nvarchar(255), TAG nvarchar(255), LIQUIBASE nvarchar(20), CONTEXTS nvarchar(255), LABELS nvarchar(255), DEPLOYMENT_ID nvarchar(10))").await
}

/// The old suite JAR's example changelog (`META-INF/example-changelog.xml`, the same on every database
/// but its tables' types): its changelog table, `EXAMPLE_COMPANY` with `PK_COMPANY`, and the change set's row (the
/// oracle's on PostgreSQL: checksum and description do not depend on the database), atomically.
pub(crate) async fn initialize_example(client: &mut Client) -> Result<(), Failure> {
    use example::{CHANGELOG, CHANGELOG_TABLE};
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {CHANGELOG}"),
    );
    let deployment = crate::storage::postgres::deployment_id();
    let mut sql = String::from("SET XACT_ABORT ON;\nBEGIN TRANSACTION;\n");
    for ddl in [
        format!("CREATE TABLE {CHANGELOG_TABLE} (ID nvarchar(255) NOT NULL, AUTHOR nvarchar(255) NOT NULL, FILENAME nvarchar(255) NOT NULL, DATEEXECUTED datetime2(3) NOT NULL, ORDEREXECUTED int NOT NULL, EXECTYPE nvarchar(10) NOT NULL, MD5SUM nvarchar(35), DESCRIPTION nvarchar(255), COMMENTS nvarchar(255), TAG nvarchar(255), LIQUIBASE nvarchar(20), CONTEXTS nvarchar(255), LABELS nvarchar(255), DEPLOYMENT_ID nvarchar(10))"),
        "CREATE TABLE EXAMPLE_COMPANY (ID varchar(36) NOT NULL, NAME varchar(255) NOT NULL, REALM_ID varchar(36) NOT NULL)".to_owned(),
        "ALTER TABLE EXAMPLE_COMPANY ADD CONSTRAINT PK_COMPANY PRIMARY KEY (ID)".to_owned(),
    ] {
        sql.push_str(&format!("EXEC sp_executesql {};\n", literal(&ddl)));
    }
    for c in crate::storage::postgres::snapshot::example_changesets() {
        let text = |v: &Option<String>| nullable(v);
        sql.push_str(&format!(
            "INSERT INTO {CHANGELOG_TABLE} (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) VALUES ({}, {}, {}, GETDATE(), {}, {}, {}, {}, {}, {}, {}, {}, {}, {});\n",
            literal(&c.id),
            literal(&c.author),
            literal(&c.filename),
            c.orderexecuted,
            text(&c.md5sum),
            text(&c.description),
            text(&c.comments),
            literal(&c.exectype),
            text(&c.contexts),
            text(&c.labels),
            text(&c.liquibase),
            literal(&deployment),
            text(&c.tag),
        ));
    }
    sql.push_str("COMMIT TRANSACTION;");
    if let Err(f) = run(client, &sql).await {
        let _ = run(client, "IF @@TRANCOUNT > 0 ROLLBACK").await;
        return Err(f);
    }
    Ok(())
}

/// Whether the example changelog's change set is recorded in its changelog table (a missing table: not run).
pub(crate) async fn example_ran(client: &mut Client) -> bool {
    use example::{CHANGELOG_TABLE, CHANGESET};
    let Ok(stream) = client
        .simple_query(format!(
            "SELECT ID, AUTHOR, FILENAME FROM {CHANGELOG_TABLE}"
        ))
        .await
    else {
        return false;
    };
    let Ok(rows) = stream.into_first_result().await else {
        return false;
    };
    rows.iter().any(|r| {
        let file = r.get::<&str, _>(2).unwrap_or_default();
        let file = file.strip_prefix("classpath:").unwrap_or(file);
        (r.get::<&str, _>(0), r.get::<&str, _>(1), Some(file))
            == (Some(CHANGESET.0), Some(CHANGESET.1), Some(CHANGESET.2))
    })
}

/// A `DATABASECHANGELOGLOCK` row lock (`DATABASE` by default) held in a transaction of a connection of its own,
/// released by committing.
pub(crate) struct Lock {
    client: Client,
    namespace: i32,
}

/// `LiquibaseDBLockProvider`'s, `CustomLockService`'s and `CustomLockDatabaseChangeLogGenerator`'s loggers.
const LOCK_PROVIDER: &str =
    "org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProvider";
const LOCK_SERVICE: &str = "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService";
const LOCK_GENERATOR: &str =
    "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockDatabaseChangeLogGenerator";
/// The logger of the Liquibase database object Keycloak creates for SQL Server.
const CUSTOM_DATABASE: &str =
    "org.keycloak.quarkus.runtime.storage.database.liquibase.database.CustomMSSQLDatabase";

/// `DBLockProvider.Namespace`'s name for its id.
fn namespace_name(namespace: i32) -> &'static str {
    if namespace == KEYCLOAK_BOOT_LOCK {
        "KEYCLOAK_BOOT"
    } else {
        "DATABASE"
    }
}

/// Whether `db-schema` is set: Liquibase then sets the schema itself and logs no `Set default schema name` (the oracle
/// with `--db-schema=kc_schema` logs none).
static SCHEMA_OPTION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_schema_option(set: bool) {
    SCHEMA_OPTION.store(set, std::sync::atomic::Ordering::Relaxed);
}

/// `CustomMSSQLDatabase`'s record each time Liquibase's database object is created on a connection
/// (`setDefaultSchemaName`): the connection's schema. Asked only when the record is logged; none with
/// `db-schema` set.
pub(crate) async fn log_default_schema(client: &mut Client) {
    if SCHEMA_OPTION.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if !logging::enabled(logging::Level::Debug, CUSTOM_DATABASE) {
        return;
    }
    let Ok(stream) = client.simple_query("SELECT SCHEMA_NAME()").await else {
        return;
    };
    let Ok(rows) = stream.into_first_result().await else {
        return;
    };
    if let Some(schema) = rows.first().and_then(|r| r.get::<&str, _>(0)) {
        crate::storage::postgres::debug(CUSTOM_DATABASE, || {
            format!("Set default schema name to {schema}")
        });
    }
}

/// `LiquibaseDBLockProvider.waitForLock`'s attempts (`DEFAULT_MAX_ATTEMPTS`) and the first backoff of
/// `Retry.executeWithBackoff` (10 ms, doubling, with jitter).
const LOCK_ATTEMPTS: u32 = 10;

/// `CustomLockService.init` under two simultaneous first starts: whichever creates the lock table or inserts its rows
/// second fails (error 2714 / 2627); upstream logs `Failed to create lock table. Maybe other transaction created in
/// the meantime. Retrying...` (or the insert's twin), throws `LockRetryException` and the provider retries the whole
/// acquisition, where the table and rows now exist. The batches of [`create_tables`] are idempotent, so retrying
/// them is the same.
async fn retry_create_tables(client: &mut Client) -> Result<(), Failure> {
    let mut backoff = 10u64;
    let mut attempt = 1;
    loop {
        match create_tables(client).await {
            Ok(()) => return Ok(()),
            Err(_) if attempt < LOCK_ATTEMPTS => {
                let exists = lock_table_state(client).await.0;
                logging::log_lazy(logging::Level::Warn, LOCK_SERVICE, "main", 1, || {
                    if exists {
                        "Failed to insert first record to the lock table. Maybe other transaction inserted in the meantime. Retrying...".to_owned()
                    } else {
                        "Failed to create lock table. Maybe other transaction created in the meantime. Retrying...".to_owned()
                    }
                });
                let jitter = u64::from(now_millis() as u32 % 7) * backoff / 10;
                tokio::time::sleep(std::time::Duration::from_millis(backoff + jitter)).await;
                backoff *= 2;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

impl Lock {
    pub(crate) async fn acquire(ds: &Datasource) -> Result<Lock, Failure> {
        Self::acquire_namespace(ds, DATABASE_LOCK).await
    }

    /// The row lock of `namespace` (`DATABASE` or `KEYCLOAK_BOOT`, `DBLockProvider.Namespace`), with the records of
    /// `LiquibaseDBLockProvider.waitForLock` and `CustomLockService`.
    pub(crate) async fn acquire_namespace(
        ds: &Datasource,
        namespace: i32,
    ) -> Result<Lock, Failure> {
        use crate::storage::postgres::debug;
        let mut client = super::connect::open_waiting(ds).await?;
        log_default_schema(&mut client).await;
        debug(LOCK_PROVIDER, || {
            format!("Going to lock namespace={}", namespace_name(namespace))
        });
        let (table_exists, rows) = lock_table_state(&mut client).await;
        retry_create_tables(&mut client).await?;
        if !table_exists {
            debug(LOCK_SERVICE, || {
                "Created database lock table with name: DATABASECHANGELOGLOCK".to_owned()
            });
        }
        if rows < 2 {
            debug(LOCK_SERVICE, || {
                "Initialized record in the database lock table".to_owned()
            });
        }
        debug(LOCK_SERVICE, || "Trying to lock database".to_owned());
        debug(LOCK_GENERATOR, || {
            format!(
                "SQL command for pessimistic lock: SELECT ID FROM DATABASECHANGELOGLOCK WITH (UPDLOCK, ROWLOCK) WHERE ID={namespace}"
            )
        });
        run(&mut client, "BEGIN TRANSACTION").await?;
        run(
            &mut client,
            &format!(
                "SELECT ID FROM DATABASECHANGELOGLOCK WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE ID = {namespace}"
            ),
        )
        .await?;
        debug(LOCK_SERVICE, || {
            "Successfully acquired database lock".to_owned()
        });
        Ok(Lock { client, namespace })
    }

    pub(crate) async fn release(mut self) -> Result<(), Failure> {
        use crate::storage::postgres::debug;
        debug(LOCK_PROVIDER, || {
            format!(
                "Going to release database lock namespace={}",
                namespace_name(self.namespace)
            )
        });
        debug(LOCK_SERVICE, || "Going to release database lock".to_owned());
        run(&mut self.client, "COMMIT").await
    }
}

/// Whether the lock table exists and how many rows it has (0 when it does not).
async fn lock_table_state(client: &mut Client) -> (bool, i32) {
    let exists = async {
        let rows = client
            .simple_query("SELECT CASE WHEN OBJECT_ID('DATABASECHANGELOGLOCK', 'U') IS NULL THEN 0 ELSE 1 END")
            .await
            .ok()?
            .into_first_result()
            .await
            .ok()?;
        rows.first()?.get::<i32, _>(0)
    }
    .await
    .unwrap_or(0);
    if exists == 0 {
        return (false, 0);
    }
    let rows = async {
        let rows = client
            .simple_query("SELECT COUNT(*) FROM DATABASECHANGELOGLOCK")
            .await
            .ok()?
            .into_first_result()
            .await
            .ok()?;
        rows.first()?.get::<i32, _>(0)
    }
    .await
    .unwrap_or(0);
    (true, rows)
}

/// The change sets `DATABASECHANGELOG` records (`classpath:` dropped); none when the table does not exist.
pub(crate) async fn ran_changesets(client: &mut Client) -> HashSet<ChangeSet> {
    let Ok(stream) = client
        .simple_query("SELECT ID, AUTHOR, FILENAME FROM DATABASECHANGELOG")
        .await
    else {
        return HashSet::new();
    };
    let Ok(rows) = stream.into_first_result().await else {
        return HashSet::new();
    };
    rows.iter()
        .filter_map(|r| {
            let (id, author, file): (&str, &str, &str) = (r.get(0)?, r.get(1)?, r.get(2)?);
            Some((
                id.to_owned(),
                author.to_owned(),
                file.strip_prefix("classpath:").unwrap_or(file).to_owned(),
            ))
        })
        .collect()
}

/// `listUnrunChangeSets` over what `DATABASECHANGELOG` records (`classpath:` dropped, extra rows ignored).
pub(crate) async fn judge(client: &mut Client) -> Status {
    let ran = ran_changesets(client).await;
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
pub(crate) async fn latest_migration(client: &mut Client) -> Option<(String, String)> {
    let rows = client
        .simple_query("SELECT TOP 1 ID, VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC")
        .await
        .ok()?
        .into_first_result()
        .await
        .ok()?;
    let r = rows.first()?;
    Some((
        r.get::<&str, _>(0)?.to_owned(),
        r.get::<&str, _>(1)?.to_owned(),
    ))
}

/// Liquibase `update` on an empty database: the DDL and the changelog rows, with the deployment id of this run.
pub(crate) async fn initialize(client: &mut Client) -> Result<usize, Failure> {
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
        // One request per change set: every batch of it runs under its own `sp_executesql` (a batch compiles as the
        // script's `GO` would have it) inside one transaction, so a change set costs one round trip.
        let sql = change_set_sql(&block, &r, &deployment);
        if let Err(f) = run(client, &sql).await {
            let _ = run(client, "IF @@TRANCOUNT > 0 ROLLBACK").await;
            return Err(f);
        }
        run_count += 1;
    }
    Ok(run_count)
}

pub(crate) fn literal(v: &str) -> String {
    format!("N'{}'", v.replace('\'', "''"))
}

pub(crate) fn nullable(v: &Option<String>) -> String {
    v.as_deref().map_or("NULL".into(), literal)
}

/// The SQL of one change set: its batches (and, for a change set the oracle's run executed after `updateSQL` marked it
/// as run, the index drop) and the oracle's `DATABASECHANGELOG` row, in one transaction.
fn change_set_sql(block: &Block, r: &Row, deployment: &str) -> String {
    let drops = drop_changes(&block.key.0);
    let mut sql = String::from("SET XACT_ABORT ON;\nBEGIN TRANSACTION;\n");
    if r.exectype == "EXECUTED" || !drops.is_empty() {
        for batch in batches(&block.text)
            .into_iter()
            .chain(drops.iter().cloned())
        {
            sql.push_str(&format!("EXEC sp_executesql {};\n", literal(&batch)));
        }
    }
    let exectype = if drops.is_empty() {
        r.exectype.as_str()
    } else {
        "EXECUTED"
    };
    sql.push_str(&format!(
        "INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) VALUES ({}, {}, {}, GETDATE(), {}, {}, {}, {}, {}, {}, {}, {}, {}, {});\nCOMMIT TRANSACTION;",
        literal(&r.key.0),
        literal(&r.key.1),
        literal(&r.key.2),
        r.order,
        literal(&r.md5),
        literal(&r.description),
        literal(&r.comments),
        literal(exectype),
        nullable(&r.contexts),
        nullable(&r.labels),
        literal(&r.liquibase),
        literal(deployment),
        nullable(&r.tag),
    ));
    sql
}

/// `migrateModel` on a database whose changelog is complete: a database with no model version and no realms, or an
/// older one, gets the current version stored once (a fresh 5-character tag, unique in the table, and the time in
/// seconds), as `MigrationModelAdapter.setStoredVersion` does. Returns the tag. The data of an older model is migrated
/// by [`super::upgrade::migrate_data`]; a database with realms and no model version is refused.
pub(crate) async fn migrate_model(client: &mut Client) -> Result<String, Failure> {
    use crate::storage::postgres::{ModelVersion, newer_model, unsupported_model_migration};
    let latest = latest_migration(client).await;
    let stored = latest.as_ref().and_then(|(_, v)| ModelVersion::parse(v));
    let current = ModelVersion::parse(VERSION).unwrap_or(ModelVersion(0, 0, 0));
    match stored {
        None => {
            let realms = client
                .simple_query("SELECT COUNT(*) FROM REALM")
                .await
                .map_err(|e| sql_failure(&e))?
                .into_first_result()
                .await
                .map_err(|e| sql_failure(&e))?;
            let n: i32 = realms.first().and_then(|r| r.get(0)).unwrap_or(0);
            if n > 0 {
                return Err(unsupported_model_migration("none"));
            }
        }
        // Keycloak 24.0.0's data needs the migrators after it only (`upgrade::migrate_data`).
        Some(v) if v < super::upgrade::FIRST_SUPPORTED => {
            return Err(unsupported_model_migration(&latest.unwrap().1));
        }
        Some(v) if v < crate::storage::postgres::LATEST_MIGRATOR => {
            super::upgrade::migrate_data(client, v).await?
        }
        Some(v) if current < v => newer_model(&latest.as_ref().unwrap().1)?,
        Some(_) => {}
    }
    if stored.is_some_and(|v| v >= current) {
        return Ok(latest.map(|(id, _)| id).unwrap_or_default());
    }
    store_version(client).await
}

async fn store_version(client: &mut Client) -> Result<String, Failure> {
    let mut tag = random_tag();
    loop {
        let taken = client
            .query("SELECT 1 FROM MIGRATION_MODEL WHERE ID = @P1", &[&tag])
            .await
            .map_err(|e| sql_failure(&e))?
            .into_first_result()
            .await
            .map_err(|e| sql_failure(&e))?;
        if taken.is_empty() {
            break;
        }
        tag = random_tag();
    }
    let now = (now_millis() / 1000) as i64;
    client
        .execute(
            "INSERT INTO MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) VALUES (@P1, @P2, @P3)",
            &[&tag, &VERSION, &now],
        )
        .await
        .map_err(|e| sql_failure(&e))?;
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

    #[test]
    fn the_script_and_the_oracles_rows_agree() {
        let (_, blocks) = blocks(script());
        let keys: Vec<ChangeSet> = blocks.iter().map(|b| b.key.clone()).collect();
        assert_eq!(keys, changesets());
        assert_eq!(keys.len(), 179);
    }

    #[test]
    fn batches_split_at_go_and_leave_the_changelog_insert_out() {
        let (_, blocks) = blocks(script());
        let first = batches(&blocks[0].text);
        assert_eq!(first.len(), 91);
        assert!(first[0].starts_with("CREATE TABLE APPLICATION_DEFAULT_ROLES"));
        assert!(
            blocks
                .iter()
                .flat_map(|b| batches(&b.text))
                .all(|b| !b.starts_with("INSERT INTO DATABASECHANGELOG ("))
        );
    }

    #[test]
    fn the_seven_index_drops_are_the_marked_run_change_sets() {
        let marked: Vec<String> = rows()
            .into_iter()
            .filter(|r| r.exectype == "EXECUTED" && !drop_changes(&r.key.0).is_empty())
            .map(|r| r.key.0)
            .collect();
        assert_eq!(marked.len(), 7);
    }
}
