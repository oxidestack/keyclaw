//! What Keycloak 26.5.3 does with a PostgreSQL database at startup (`QuarkusJpaConnectionProviderFactory.postInit`,
//! `quarkus/runtime/.../storage/database/jpa/QuarkusJpaConnectionProviderFactory.java:98-134`), with the golden
//! snapshot in place of Liquibase (persistence research §1.5, §1.6):
//!
//! 1. Read the newest `MIGRATION_MODEL` row; a failing query means an empty database.
//! 2. Unless it says `26.5.3`, judge the master changelog as Liquibase's `listUnrunChangeSets` does: every changeset
//!    recorded is `VALID`, none is `EMPTY`, anything between is `OUTDATED`.
//! 3. `EMPTY`: under the `DATABASE` lock, apply the snapshot's DDL and its 179 `DATABASECHANGELOG` rows.
//! 4. Under the `DATABASE` lock again, the model migration: a new `MIGRATION_MODEL` row when the stored version is
//!    missing or older, a warning when it is newer.
//!
//! What needs Liquibase changesets or `MigrateTo*` migrators keyclaw does not have is refused with a message that
//! says so (`docs/divergences.md`).

pub(crate) mod export;
pub(crate) mod migrate;
pub mod model;
pub mod pool;
pub mod snapshot;
mod tls;
pub(crate) mod update;
pub mod url;

use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::Client;

use crate::config::Config;
use crate::logging;
use url::Datasource;

/// The server version `MIGRATION_MODEL` rows carry.
pub const VERSION: &str = "26.5.3";
/// The newest `MigrateTo*` migrator of 26.5.3 (`DefaultMigrationManager.java:90-135`).
pub(crate) const LATEST_MIGRATOR: ModelVersion = ModelVersion(26, 4, 3);
/// `DBLockProvider.Namespace.DATABASE` and `KEYCLOAK_BOOT`.
pub const DATABASE_LOCK: i32 = 1;
pub const KEYCLOAK_BOOT_LOCK: i32 = 1000;
const LOCK_NAMESPACES: [i32; 2] = [DATABASE_LOCK, KEYCLOAK_BOOT_LOCK];
const RESOURCE_TAG_CHARSET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Why startup stopped: the messages `ExecutionExceptionHandler` prints after `Failed to start server`, each without
/// its `ERROR: ` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub Vec<String>);

impl Failure {
    pub(crate) fn sql(e: &tokio_postgres::Error) -> Failure {
        Failure(vec!["Failed to update database.".into(), driver_message(e)])
    }
}

/// A startup failure reported as one line (`PostMigrationEvent`'s).
impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure(vec![message])
    }
}

/// `ModelVersion`: `major.minor.micro`, qualifiers dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelVersion(pub u32, pub u32, pub u32);

impl ModelVersion {
    pub fn parse(s: &str) -> Option<ModelVersion> {
        let mut parts = s.split(['.', '-']).map(|p| {
            p.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u32>()
                .ok()
        });
        Some(ModelVersion(
            parts.next()??,
            parts.next().flatten().unwrap_or(0),
            parts.next().flatten().unwrap_or(0),
        ))
    }
}

/// `ModelVersion.toString`: `major.minor.micro`.
impl std::fmt::Display for ModelVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// `DefaultMigrationManager.SNAPSHOT_VERSION`: `Constants.SNAPSHOT_VERSION` (`999.0.0-SNAPSHOT`) as a model version.
pub(crate) const SNAPSHOT_VERSION: ModelVersion = ModelVersion(999, 0, 0);

/// `DefaultMigrationManager.migrate`'s two refusals (`DefaultMigrationManager.java:155-158` and `:169-172`), the
/// `ModelException` message, for the server version `current` and the stored model version `stored`
/// (`MigrationModel.getStoredVersion`, `None` on an empty database): a nightly server on a database a release
/// migrated, unless `allow_existing_to_snapshot` (`spi-datastore-legacy-allow-migrate-existing-database-to-snapshot`);
/// and a server older than a database a snapshot migrated. keyclaw's own version is never a snapshot, so at startup
/// only the second can apply; the old suite's `MigrationDeniedTest` reaches both.
pub(crate) fn migration_denied(
    current: ModelVersion,
    stored: Option<ModelVersion>,
    allow_existing_to_snapshot: bool,
) -> Option<String> {
    let database = stored?;
    if current == SNAPSHOT_VERSION && database < SNAPSHOT_VERSION && !allow_existing_to_snapshot {
        return Some(format!(
            "Incorrect state of migration. You are trying to run nightly server version '{current}' against a database, which was previously migrated to version '{database}'. This indicates that you are trying to run development server version against production database, which can result in a loss or corruption of data, and also does not allow upgrading. If it is intended, use the option spi-datastore-legacy-allow-migrate-existing-database-to-snapshot of the datastore provider when starting the server and explicitly set it to true."
        ));
    }
    // `else if (currentVersion.lessThan(databaseVersion))` after the migrations, which run only below the latest one.
    if database >= LATEST_MIGRATOR && current < database && database == SNAPSHOT_VERSION {
        return Some(format!(
            "Incorrect state of migration. You are trying to run server version '{current}' against a database which was migrated to snapshot version '{database}'. Databases that have been migrated to a snapshot version can't be migrated to a released version of Keycloak or to a more recent snapshot version."
        ));
    }
    None
}

/// `MigrationModel.getStoredVersion` once startup migrated the model: the newer version a database already carried
/// ([`newer_model`]), otherwise the server's own, which startup stored.
static NEWER_STORED_VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The stored model version of the running server's database (`MigrationModel.getStoredVersion` after
/// `DefaultMigrationManager.migrate`).
pub(crate) fn stored_version() -> String {
    NEWER_STORED_VERSION
        .get()
        .cloned()
        .unwrap_or_else(|| VERSION.to_owned())
}

/// The result of Liquibase's validation of the master changelog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Valid,
    Empty,
    /// Some changesets are recorded; the first unrun one and how many are unrun.
    Outdated {
        first_unrun: String,
        unrun: usize,
    },
}

/// `--spi-connections-jpa--quarkus--migration-strategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    Update,
    Validate,
    Manual,
}

fn spi_option(config: &Config, name: &str) -> Option<String> {
    config
        .value(&format!("spi-connections-jpa--quarkus--{name}"))
        .or_else(|| config.value(&format!("spi-connections-jpa-quarkus-{name}")))
}

pub(crate) fn strategy(config: &Config) -> Strategy {
    match spi_option(config, "migration-strategy")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("validate") => Strategy::Validate,
        Some("manual") => Strategy::Manual,
        _ => Strategy::Update,
    }
}

pub(crate) fn initialize_empty(config: &Config) -> bool {
    spi_option(config, "initialize-empty").is_none_or(|v| !v.eq_ignore_ascii_case("false"))
}

/// The driver's message for an error, as pgjdbc words it where the two differ.
pub(crate) fn driver_message(e: &tokio_postgres::Error) -> String {
    if let Some(db) = e.as_db_error() {
        return format!("{}: {}", db.severity(), db.message());
    }
    e.to_string()
}

fn io_kind(e: &tokio_postgres::Error) -> Option<std::io::ErrorKind> {
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        source = s.source();
    }
    None
}

/// What every connection to `ds` opens with: the datasource's settings, and the session time zone pgjdbc sends.
pub(crate) fn session_config(ds: &Datasource) -> tokio_postgres::Config {
    let mut config = ds.tokio_config();
    // pgjdbc sends the JVM's zone as the session time zone; the image runs in UTC.
    config.options(format!(
        "-c TimeZone={}",
        std::env::var("TZ")
            .ok()
            .filter(|z| !z.is_empty())
            .unwrap_or_else(|| "UTC".into())
    ));
    config
}

/// A connection from the pool ([`pool`], configured from `ds` by the first call), with pgjdbc's failure messages when
/// a new one cannot be opened.
pub(crate) async fn connect(ds: &Datasource) -> Result<pool::Connection, Failure> {
    let failed = |lines: Vec<String>| {
        let mut all = vec!["Failed to obtain JDBC connection".to_owned()];
        all.extend(lines);
        Failure(all)
    };
    let first = &ds.hosts[0];
    if tokio::net::lookup_host((first.name.as_str(), first.port))
        .await
        .is_err()
    {
        return Err(failed(vec![
            "The connection attempt failed.".into(),
            first.name.clone(),
        ]));
    }
    if let Some(lines) = tls::invalid_mode(ds) {
        return Err(failed(lines));
    }
    pool::install(ds).await;
    let taken = pool::acquire().await.expect("the pool was installed above");
    match taken {
        Ok(client) => Ok(client),
        Err(deadpool_postgres::PoolError::Backend(e)) => {
            Err(failed(if let Some(lines) = tls::failure_lines(&e) {
                lines
            } else if e.as_db_error().is_some() {
                vec![driver_message(&e)]
            } else if io_kind(&e) == Some(std::io::ErrorKind::ConnectionRefused) {
                vec![
                    format!(
                        "Connection to {}:{} refused. Check that the hostname and port are correct and that the postmaster is accepting TCP/IP connections.",
                        first.name, first.port
                    ),
                    "Connection refused".into(),
                ]
            } else if format!("{e:?}").contains("password missing") {
                vec!["The server requested SCRAM-based authentication, but no password was provided.".into()]
            } else {
                vec!["The connection attempt failed.".into(), e.to_string()]
            }))
        }
        Err(e) => Err(acquisition_failure(&e)),
    }
}

/// The cache container's start, on the first session that needs it: the node joins the cluster when
/// [`crate::caches::channel::OPTION`] says so; otherwise only the pool sees it ([`pool::cache_container_start`]).
pub(crate) async fn start_cache_container(config: &Config, ds: &Datasource) -> Result<(), Failure> {
    if crate::caches::channel::enabled(config) {
        return crate::caches::channel::start(config, ds)
            .await
            .map_err(Failure);
    }
    pool::cache_container_start(clustered(config))
        .await
        .map_err(|e| acquisition_failure(&e))
}

/// The embedded caches are clustered (`cache=ispn`, the production default): their container's start uses the pool.
pub(crate) fn clustered(config: &Config) -> bool {
    config.value("cache").is_none_or(|v| v != "local")
}

/// A boot step that found no connection in the pool within the acquisition timeout, as the oracle's
/// `ExecutionExceptionHandler` prints it; another pool failure with its
/// text.
pub(crate) fn acquisition_failure(e: &deadpool_postgres::PoolError) -> Failure {
    match e {
        deadpool_postgres::PoolError::Timeout(_) => Failure(vec![
            "Database operation failed".into(),
            pool::ACQUISITION_TIMEOUT_MESSAGE.into(),
            "Sorry, acquisition timeout!".into(),
        ]),
        e => Failure(vec![e.to_string()]),
    }
}

/// `LiquibaseDBLockProvider`'s, `CustomLockService`'s and `CustomLockDatabaseChangeLogGenerator`'s loggers.
const LOCK_PROVIDER: &str =
    "org.keycloak.connections.jpa.updater.liquibase.lock.LiquibaseDBLockProvider";
const LOCK_SERVICE: &str = "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService";
const LOCK_GENERATOR: &str =
    "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockDatabaseChangeLogGenerator";
/// `QuarkusJpaConnectionProviderFactory`'s and `QuarkusJpaUpdaterProvider`'s loggers.
const JPA: &str =
    "org.keycloak.quarkus.runtime.storage.database.jpa.QuarkusJpaConnectionProviderFactory";
pub(crate) const UPDATER: &str =
    "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider";
/// `QuarkusJpaUpdaterProvider`'s master changelog.
pub(crate) const CHANGELOG: &str = "META-INF/jpa-changelog-master.xml";
use crate::providers::example_entity::CHANGELOG as EXAMPLE_CHANGELOG;
/// The example changelog's table as Liquibase names it on PostgreSQL (lower case).
const EXAMPLE_TABLE: &str = "databasechangelog_example_en";

/// A DEBUG record of the JPA start, on the main thread.
pub(crate) fn debug(category: &str, message: impl FnOnce() -> String) {
    logging::log_lazy(logging::Level::Debug, category, "main", 1, message);
}

/// A TRACE record of the JPA start, on the main thread (`CustomLockService.init`'s).
fn trace(category: &str, message: impl FnOnce() -> String) {
    logging::log_lazy(logging::Level::Trace, category, "main", 1, message);
}

/// `DBLockProvider.Namespace`'s name for its id.
fn namespace_name(namespace: i32) -> &'static str {
    match namespace {
        KEYCLOAK_BOOT_LOCK => "KEYCLOAK_BOOT",
        _ => "DATABASE",
    }
}

/// Liquibase's `escapeTableName` of the lock table on PostgreSQL: always schema-qualified, by `db-schema` or else the
/// connection's `current_schema()` (Liquibase's default schema), as the oracle prints `public.databasechangeloglock`.
/// Asked only when a record that names it is logged; empty when the query fails.
async fn escaped_lock_table(client: &Client, ds: &Datasource) -> String {
    let q = match &ds.schema {
        Some(_) => ds.qualifier(),
        None => match client.query_one("SELECT current_schema()", &[]).await {
            Ok(row) => row
                .get::<_, Option<String>>(0)
                .map(|s| format!("{}.", url::quote_identifier(&s)))
                .unwrap_or_default(),
            Err(_) => String::new(),
        },
    };
    format!("{q}{}", snapshot::LOCK_TABLE)
}

/// A held `DATABASECHANGELOGLOCK` row lock: `CustomLockService.waitForLock` on a pool connection of its own; released
/// by committing (`CustomLockService.java:258-262`). One dropped unreleased closes its connection instead of giving it
/// back with the transaction open, so the database releases the row.
pub struct DbLock {
    client: Option<pool::Connection>,
    namespace: i32,
}

impl Drop for DbLock {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            drop(deadpool_postgres::Object::take(client));
        }
    }
}

impl DbLock {
    pub async fn acquire(ds: &Datasource, namespace: i32) -> Result<DbLock, Failure> {
        let client = connect(ds).await?;
        let q = ds.qualifier();
        let table = format!("{q}{}", snapshot::LOCK_TABLE);
        debug(LOCK_PROVIDER, || {
            format!("Going to lock namespace={}", namespace_name(namespace))
        });
        let escaped = if logging::enabled(logging::Level::Debug, LOCK_SERVICE)
            || logging::enabled(logging::Level::Debug, LOCK_GENERATOR)
        {
            escaped_lock_table(&client, ds).await
        } else {
            String::new()
        };
        // `CustomLockService.init`: create the table when missing, then insert the missing namespace rows, each step
        // committed on its own; a concurrent node doing the same makes a step fail, which is retried.
        let mut attempt = 0;
        loop {
            attempt += 1;
            match Self::init(&client, &q, &table, &escaped).await {
                Ok(()) => break,
                Err(_) if attempt < 10 => {
                    let _ = client.batch_execute("ROLLBACK").await;
                    tokio::time::sleep(std::time::Duration::from_millis(10 * attempt)).await;
                }
                Err(e) => return Err(Failure::sql(&e)),
            }
        }
        debug(LOCK_SERVICE, || "Trying to lock database".to_owned());
        let sql = format!("SELECT ID FROM {table} WHERE ID={namespace} FOR UPDATE");
        debug(LOCK_GENERATOR, || {
            // `CustomLockDatabaseChangeLogGenerator`'s statement for PostgreSQL (`:60-83`).
            format!(
                "SQL command for pessimistic lock: SELECT ID FROM {escaped} WHERE ID={namespace} FOR UPDATE"
            )
        });
        client
            .batch_execute(&format!("BEGIN; {sql}"))
            .await
            .map_err(|e| Failure::sql(&e))?;
        debug(LOCK_SERVICE, || {
            "Successfully acquired database lock".to_owned()
        });
        Ok(DbLock {
            client: Some(client),
            namespace,
        })
    }

    async fn init(
        client: &Client,
        q: &str,
        table: &str,
        escaped: &str,
    ) -> Result<(), tokio_postgres::Error> {
        let exists = client
            .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
            .await?
            .get::<_, bool>(0);
        if !exists {
            trace(LOCK_SERVICE, || "Create Database Lock Table".to_owned());
            let ddl: Vec<String> = snapshot::statements()
                .iter()
                .filter(|s| s.table == snapshot::LOCK_TABLE)
                .map(|s| s.for_schema(q))
                .collect();
            client
                .batch_execute(&format!("BEGIN; {} COMMIT", ddl.join(" ")))
                .await?;
            debug(LOCK_SERVICE, || {
                format!("Created database lock table with name: {escaped}")
            });
        }
        let present: Vec<i32> = client
            .query(&format!("SELECT ID FROM {table}"), &[])
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let missing: Vec<String> = LOCK_NAMESPACES
            .iter()
            .filter(|id| !present.contains(id))
            .map(|id| format!("INSERT INTO {table} (ID, LOCKED) VALUES ({id}, FALSE);"))
            .collect();
        if !missing.is_empty() {
            trace(LOCK_SERVICE, || {
                // `currentIdsInDatabaseChangeLogLockTable`, a Java `HashSet<Integer>`'s `toString`: the namespace ids
                // (1, 1000) iterate in ascending order.
                let mut ids = present.clone();
                ids.sort_unstable();
                let ids: Vec<String> = ids.iter().map(i32::to_string).collect();
                format!(
                    "Initialize Database Lock Table, current locks [{}]",
                    ids.join(", ")
                )
            });
            client
                .batch_execute(&format!("BEGIN; {} COMMIT", missing.join(" ")))
                .await?;
            debug(LOCK_SERVICE, || {
                "Initialized record in the database lock table".to_owned()
            });
        }
        Ok(())
    }

    pub async fn release(mut self) -> Result<(), Failure> {
        debug(LOCK_PROVIDER, || {
            format!(
                "Going to release database lock namespace={}",
                namespace_name(self.namespace)
            )
        });
        debug(LOCK_SERVICE, || "Going to release database lock".to_owned());
        let client = self.client.take().expect("a held lock has its connection");
        client
            .batch_execute("COMMIT")
            .await
            .map_err(|e| Failure::sql(&e))
    }
}

async fn latest_migration(client: &Client, q: &str) -> Option<(String, String)> {
    let rows = client
        .simple_query(&format!(
            "SELECT ID, VERSION FROM {q}MIGRATION_MODEL ORDER BY UPDATE_TIME DESC"
        ))
        .await
        .ok()?;
    rows.into_iter().find_map(|m| match m {
        tokio_postgres::SimpleQueryMessage::Row(r) => {
            Some((r.get(0)?.to_owned(), r.get(1)?.to_owned()))
        }
        _ => None,
    })
}

/// `listUnrunChangeSets` against the recorded `(ID, AUTHOR, FILENAME)` triples; extra rows (a newer Keycloak's) are
/// not unrun and so never fail validation.
pub async fn judge(client: &Client, q: &str) -> Status {
    let ran: std::collections::HashSet<(String, String, String)> = match client
        .query(
            &format!("SELECT ID, AUTHOR, FILENAME FROM {q}DATABASECHANGELOG"),
            &[],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| {
                let file: String = r.get(2);
                let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
                (r.get(0), r.get(1), file)
            })
            .collect(),
        Err(_) => Default::default(),
    };
    judge_recorded(&ran)
}

/// `listUnrunChangeSets` over the `(ID, AUTHOR, FILENAME)` triples a database records (`classpath:` dropped); the
/// dev-file store judges its changelog the same way.
pub(crate) fn judge_recorded(ran: &std::collections::HashSet<(String, String, String)>) -> Status {
    let unrun: Vec<&snapshot::ChangeSet> = snapshot::changesets()
        .iter()
        .filter(|c| !ran.contains(&(c.id.clone(), c.author.clone(), c.filename.clone())))
        .collect();
    if unrun.is_empty() {
        Status::Valid
    } else if unrun.len() == snapshot::changesets().len() {
        Status::Empty
    } else {
        Status::Outdated {
            first_unrun: unrun[0].id.clone(),
            unrun: unrun.len(),
        }
    }
}

pub(crate) fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Liquibase's deployment id: the epoch milliseconds without their first three digits.
pub(crate) fn deployment_id() -> String {
    now_millis().to_string()[3..].to_owned()
}

pub(crate) fn random_tag() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 5];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let mut seed = now_millis() as u64 ^ u64::from(std::process::id());
        for b in &mut bytes {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (seed >> 33) as u8;
        }
    }
    bytes
        .iter()
        .map(|b| RESOURCE_TAG_CHARSET[usize::from(*b) % RESOURCE_TAG_CHARSET.len()] as char)
        .collect()
}

/// Liquibase `update` on an empty database, replaced by the snapshot: the DDL and the changelog rows, atomically.
async fn initialize(client: &mut Client, q: &str) -> Result<(), tokio_postgres::Error> {
    logging::info(
        "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider",
        "main",
        "Initializing database schema. Using changelog META-INF/jpa-changelog-master.xml",
    );
    let tx = client.transaction().await?;
    let ddl: Vec<String> = snapshot::statements()
        .iter()
        .filter(|s| s.table != snapshot::LOCK_TABLE)
        .map(|s| s.for_schema(q))
        .collect();
    tx.batch_execute(&ddl.join("\n")).await?;
    let insert = tx
        .prepare(&format!(
            "INSERT INTO {q}DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, \
             DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) \
             VALUES ($1, $2, $3, clock_timestamp()::timestamp, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
        ))
        .await?;
    let deployment = deployment_id();
    for c in snapshot::changesets() {
        tx.execute(
            &insert,
            &[
                &c.id,
                &c.author,
                &c.filename,
                &c.orderexecuted,
                &c.md5sum,
                &c.description,
                &c.comments,
                &c.exectype,
                &c.contexts,
                &c.labels,
                &c.liquibase,
                &deployment,
                &c.tag,
            ],
        )
        .await?;
    }
    tx.commit().await
}

/// The example JPA entity provider's changelog (the old suite's JAR), replaced by its snapshot: its
/// changelog table, `example_company` and its row, atomically, with a deployment id of its own (Liquibase's services
/// are reset between changelogs).
async fn initialize_example(client: &mut Client, q: &str) -> Result<(), tokio_postgres::Error> {
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {EXAMPLE_CHANGELOG}"),
    );
    let tx = client.transaction().await?;
    let ddl: Vec<String> = snapshot::example_statements()
        .iter()
        .map(|s| s.for_schema(q))
        .collect();
    tx.batch_execute(&ddl.join("\n")).await?;
    let insert = tx
        .prepare(&format!(
            "INSERT INTO {q}{} (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, \
             EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID, TAG) \
             VALUES ($1, $2, $3, clock_timestamp()::timestamp, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            EXAMPLE_TABLE
        ))
        .await?;
    let deployment = deployment_id();
    for c in snapshot::example_changesets() {
        tx.execute(
            &insert,
            &[
                &c.id,
                &c.author,
                &c.filename,
                &c.orderexecuted,
                &c.md5sum,
                &c.description,
                &c.comments,
                &c.exectype,
                &c.contexts,
                &c.labels,
                &c.liquibase,
                &deployment,
                &c.tag,
            ],
        )
        .await?;
    }
    tx.commit().await
}

/// Whether the example changelog's changeset is recorded in its changelog table (a missing table: not run).
async fn example_ran(client: &Client, q: &str) -> bool {
    use crate::providers::example_entity::CHANGESET;
    let Ok(rows) = client
        .query(
            &format!("SELECT ID, AUTHOR, FILENAME FROM {q}{EXAMPLE_TABLE}"),
            &[],
        )
        .await
    else {
        return false;
    };
    rows.iter().any(|r| {
        let file: String = r.get(2);
        let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
        (
            r.get::<_, String>(0).as_str(),
            r.get::<_, String>(1).as_str(),
            file.as_str(),
        ) == CHANGESET
    })
}

/// `MigrationModelAdapter.setStoredVersion`: a fresh 5-character tag, unique in the table, and the time in seconds.
async fn store_version(client: &Client, q: &str) -> Result<String, tokio_postgres::Error> {
    let mut tag = random_tag();
    while !client
        .query(
            &format!("SELECT 1 FROM {q}MIGRATION_MODEL WHERE ID = $1"),
            &[&tag],
        )
        .await?
        .is_empty()
    {
        tag = random_tag();
    }
    let now = (now_millis() / 1000) as i64;
    client
        .execute(
            &format!(
                "INSERT INTO {q}MIGRATION_MODEL (ID, VERSION, UPDATE_TIME) VALUES ($1, $2, $3)"
            ),
            &[&tag, &VERSION, &now],
        )
        .await?;
    Ok(tag)
}

/// `DefaultMigrationManager.migrate`, for the cases keyclaw can carry out; returns the resource tag.
async fn migrate_model(client: &Client, q: &str) -> Result<String, Failure> {
    let latest = latest_migration(client, q).await;
    let stored = latest.as_ref().and_then(|(_, v)| ModelVersion::parse(v));
    let current = ModelVersion::parse(VERSION).unwrap();
    match stored {
        None => {
            let realms = client
                .query_one(&format!("SELECT count(*) FROM {q}REALM"), &[])
                .await
                .map_err(|e| Failure::sql(&e))?
                .get::<_, i64>(0);
            if realms > 0 {
                return Err(unsupported_model_migration("none"));
            }
        }
        // The migrators and change sets from 23.0.0 on are carried out; older models are not.
        Some(v) if v < update::FIRST_SUPPORTED => {
            return Err(unsupported_model_migration(&latest.unwrap().1));
        }
        Some(v) if v < LATEST_MIGRATOR => migrate::migrate_data(client, q, v).await?,
        Some(v) if current < v => newer_model(&latest.as_ref().unwrap().1)?,
        Some(_) => {}
    }
    if stored.is_none_or(|v| v < current) {
        store_version(client, q).await.map_err(|e| Failure::sql(&e))
    } else {
        Ok(latest.map(|(id, _)| id).unwrap_or_default())
    }
}

/// `DefaultMigrationManager.migrate` on a database a newer Keycloak migrated (`:169-176`): refused when that was a
/// snapshot ([`migration_denied`]), otherwise a warning. `stored` is the newest `MIGRATION_MODEL.VERSION` as stored.
pub(crate) fn newer_model(stored: &str) -> Result<(), Failure> {
    let database = ModelVersion::parse(stored).unwrap_or(ModelVersion(0, 0, 0));
    let current = ModelVersion::parse(VERSION).unwrap();
    if let Some(message) = migration_denied(current, Some(database), false) {
        return Err(Failure(vec![message]));
    }
    let _ = NEWER_STORED_VERSION.set(stored.to_owned());
    newer_model_warning(database);
    Ok(())
}

/// `DefaultMigrationManager.migrate`'s warning for a database a newer Keycloak migrated: the version as
/// `ModelVersion.toString` prints it.
fn newer_model_warning(stored: ModelVersion) {
    logging::log(&logging::Record {
        level: logging::Level::Warn,
        category: "org.keycloak.storage.datastore.DefaultMigrationManager",
        logger_class: "org.jboss.logging.Logger",
        thread: "main",
        thread_id: 1,
        message: &format!(
            "Possibly incorrect state of migration. You are trying to run server version '{VERSION}' against database, which was already migrated to newer version '{stored}'."
        ),
    });
}

/// `QuarkusJpaConnectionProviderFactory.migration`'s refusal of an empty database when `initialize-empty` is off and
/// the strategy is not `update` (`:252-262`).
pub(crate) fn not_initialized(strategy: Strategy) -> Failure {
    Failure(vec![match strategy {
        Strategy::Validate => "Database not initialized, please enable database initialization".into(),
        _ => "keyclaw cannot export the database initialization script (migration-strategy=manual) yet; use migration-strategy=update.".into(),
    }])
}

/// `migration-strategy=manual` on a database a custom changelog (a provider JAR's JPA entity provider) has not run on:
/// Keycloak exports the update script and stops (`QuarkusJpaConnectionProviderFactory.java:268-270`).
pub(crate) fn custom_not_exported() -> Failure {
    Failure(vec![
        "keyclaw cannot export the database update script (migration-strategy=manual) yet; use migration-strategy=update."
            .into(),
    ])
}

/// `QuarkusJpaConnectionProviderFactory.migration`'s refusal of a database whose changelog is behind (`:264-273`);
/// under `update`, keyclaw's own refusal ([`outdated`]).
pub(crate) fn not_up_to_date(strategy: Strategy, first_unrun: &str, unrun: usize) -> Failure {
    match strategy {
        Strategy::Validate => Failure(vec![
            "Database not up-to-date, please enable database migration".into(),
        ]),
        _ => outdated(first_unrun, unrun),
    }
}

/// The refusal of a database whose changelog is behind 26.5.3's (`migration-strategy=update`).
pub(crate) fn outdated(first_unrun: &str, unrun: usize) -> Failure {
    Failure(vec![format!(
        "keyclaw cannot update this database: {unrun} changesets of Keycloak {VERSION}'s changelog have not run on it, the first being '{first_unrun}'. Start Keycloak {VERSION} on it once to update it, then start keyclaw."
    )])
}

pub(crate) fn unsupported_model_migration(stored: &str) -> Failure {
    Failure(vec![format!(
        "keyclaw cannot migrate the data of this database: it was last migrated by Keycloak version '{stored}', and migrating it to '{VERSION}' needs Keycloak's model migrations. Start Keycloak {VERSION} on it once, then start keyclaw."
    )])
}

/// Liquibase's failure when `db-schema` names a schema that does not exist: it cannot create its changelog table.
fn missing_schema(schema: &str) -> Failure {
    let permission = format!(
        "An error occurred while attempting to create the database changelog table.  Please make sure that you have both read and write permissions for the '{schema}.databasechangelog' table."
    );
    let missing = format!("ERROR: schema \"{schema}\" does not exist");
    Failure(vec![
        format!(
            "liquibase.exception.ChangeLogParseException: liquibase.exception.SetupException: {permission}"
        ),
        format!("liquibase.exception.SetupException: {permission}"),
        permission.clone(),
        permission,
        format!("liquibase.exception.DatabaseException: {missing}"),
        missing.clone(),
        missing,
    ])
}

/// `QuarkusJpaConnectionProviderFactory.createOperationalInfo` (`:221-233`): pgjdbc's `DatabaseMetaData` (the URL the
/// pool was given, the user, `server_version`, the driver the image ships) as a `LinkedHashMap`'s `toString`. A query
/// that fails logs nothing more.
async fn log_operational_info(client: &Client, ds: &Datasource) {
    if !logging::enabled(logging::Level::Debug, JPA) {
        return;
    }
    let Ok(row) = client.query_one("SHOW server_version", &[]).await else {
        return;
    };
    let version: String = row.get(0);
    debug(JPA, || {
        format!(
            "Database info: {{databaseUrl={}, databaseUser={}, databaseProduct=PostgreSQL {version}, databaseDriver={PGJDBC}}}",
            ds.url, ds.user
        )
    });
}

/// The JDBC driver of the 26.5.3 image (`org.postgresql.postgresql-42.7.7`), as `getDriverName() + " " +
/// getDriverVersion()`.
const PGJDBC: &str = "PostgreSQL JDBC Driver 42.7.7";

/// Brings the database to the state Keycloak 26.5.3 leaves at the end of `postInit`; returns the resource tag
/// (`Version.RESOURCES_VERSION`, the newest `MIGRATION_MODEL.ID`).
pub async fn bootstrap(config: &Config) -> Result<String, Failure> {
    let ds = Datasource::from_config(config).map_err(|m| Failure(vec![m]))?;
    let mut client = connect(&ds).await?;
    let q = ds.qualifier();
    let latest = latest_migration(&client, &q).await;
    log_operational_info(&client, &ds).await;
    debug(UPDATER, || "Validating if database is updated".to_owned());
    // `requiresMigration`: only then does `validate` judge the master changelog; otherwise it is VALID and `postInit`
    // runs no `initSchema`. A provider's custom changelog is judged either way (`QuarkusJpaUpdaterProvider.validate`,
    // :232-265): the old suite JAR's example changelog.
    let requires_migration = !matches!(&latest, Some((_, version)) if version == VERSION);
    let example = crate::providers::example_entity::enabled();
    let example_unrun = example && !example_ran(&client, &q).await;
    if let Some((id, _)) = latest
        .as_ref()
        .filter(|_| !requires_migration && !example_unrun)
    {
        if example {
            debug(UPDATER, || {
                format!(
                    "Validation passed. Database is up-to-date for changelog {EXAMPLE_CHANGELOG}"
                )
            });
        }
        debug(JPA, || "Database is up-to-date".to_owned());
        let id = id.clone();
        // The startup connection goes back to the pool: the cache container's start and the startup job take theirs.
        drop(client);
        super::application_bootstrap(config, true, crate::realm::bootstrap_postgres(config, &ds))
            .await?;
        return Ok(id);
    }
    if let Some(schema) = &ds.schema {
        let exists = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)",
                &[schema],
            )
            .await
            .map_err(|e| Failure::sql(&e))?
            .get::<_, bool>(0);
        if !exists {
            return Err(missing_schema(schema));
        }
    }
    let strategy = strategy(config);
    let master = if requires_migration {
        judge(&client, &q).await
    } else {
        Status::Valid
    };
    match master {
        Status::Valid => {
            if requires_migration {
                debug(UPDATER, || {
                    format!("Validation passed. Database is up-to-date for changelog {CHANGELOG}")
                });
            }
            if example_unrun {
                // A custom changelog that is not VALID makes the database OUTDATED; `update` runs only it.
                match strategy {
                    Strategy::Update => {}
                    Strategy::Validate => return Err(not_up_to_date(strategy, "", 0)),
                    Strategy::Manual => return Err(custom_not_exported()),
                }
                let lock = DbLock::acquire(&ds, DATABASE_LOCK).await?;
                debug(UPDATER, || "Starting database update".to_owned());
                if requires_migration {
                    debug(UPDATER, || {
                        format!("Database is up to date for changelog {CHANGELOG}")
                    });
                }
                if !example_ran(&client, &q).await {
                    initialize_example(&mut client, &q)
                        .await
                        .map_err(|e| Failure::sql(&e))?;
                    super::log_update_summary(snapshot::example_changesets().len(), 0);
                    debug(UPDATER, || {
                        format!("Completed database update for changelog {EXAMPLE_CHANGELOG}")
                    });
                } else {
                    debug(UPDATER, || {
                        format!("Database is up to date for changelog {EXAMPLE_CHANGELOG}")
                    });
                }
                lock.release().await?;
            } else {
                if example {
                    debug(UPDATER, || {
                        format!(
                            "Validation passed. Database is up-to-date for changelog {EXAMPLE_CHANGELOG}"
                        )
                    });
                }
                debug(JPA, || "Database is up-to-date".to_owned());
            }
            if let Some((id, _)) = latest.as_ref().filter(|_| !requires_migration) {
                let id = id.clone();
                drop(client);
                super::application_bootstrap(
                    config,
                    true,
                    crate::realm::bootstrap_postgres(config, &ds),
                )
                .await?;
                return Ok(id);
            }
        }
        Status::Empty if initialize_empty(config) || strategy == Strategy::Update => {
            let lock = DbLock::acquire(&ds, DATABASE_LOCK).await?;
            debug(UPDATER, || "Starting database update".to_owned());
            // A node that held the lock before us may have initialised the database in the meantime.
            if judge(&client, &q).await == Status::Empty {
                initialize(&mut client, &q)
                    .await
                    .map_err(|e| Failure::sql(&e))?;
                super::log_update_summary(snapshot::changesets().len(), 0);
                debug(UPDATER, || {
                    format!("Completed database update for changelog {CHANGELOG}")
                });
            } else {
                debug(UPDATER, || {
                    format!("Database is up to date for changelog {CHANGELOG}")
                });
            }
            if example && !example_ran(&client, &q).await {
                initialize_example(&mut client, &q)
                    .await
                    .map_err(|e| Failure::sql(&e))?;
                super::log_update_summary(snapshot::example_changesets().len(), 0);
                debug(UPDATER, || {
                    format!("Completed database update for changelog {EXAMPLE_CHANGELOG}")
                });
            }
            lock.release().await?;
        }
        // `MANUAL` writes the update script and stops; with a provider's custom changelog Keycloak appends its export
        // too, which keyclaw does not render yet.
        Status::Empty if strategy == Strategy::Manual && !example => {
            return Err(export::export_empty(config, &client, &ds, &q).await);
        }
        Status::Empty => return Err(not_initialized(strategy)),
        Status::Outdated { first_unrun, unrun } => {
            debug(UPDATER, || {
                format!("Validation failed. Database is not up-to-date for changelog {CHANGELOG}")
            });
            // `update` on a database a Keycloak 23.0.0 or later initialised; `manual` writes the script
            // of the unrun change sets; `validate` refuses, as do older databases.
            if strategy == Strategy::Manual
                && latest
                    .as_ref()
                    .and_then(|(_, v)| ModelVersion::parse(v))
                    .is_some_and(|v| v >= update::FIRST_SUPPORTED)
                && !example
            {
                return Err(export::export_outdated(config, &client, &ds).await);
            }
            let carried_out = strategy == Strategy::Update
                && latest
                    .as_ref()
                    .and_then(|(_, v)| ModelVersion::parse(v))
                    .is_some_and(|v| v >= update::FIRST_SUPPORTED);
            if !carried_out {
                return Err(not_up_to_date(strategy, &first_unrun, unrun));
            }
            let lock = DbLock::acquire(&ds, DATABASE_LOCK).await?;
            debug(UPDATER, || "Starting database update".to_owned());
            // A node that held the lock before us may have updated the database in the meantime.
            let done = if judge(&client, &q).await == Status::Valid {
                Ok((0, snapshot::changesets().len()))
            } else {
                update::update(&mut client, &ds, &q).await
            };
            let done = match done {
                Ok(counts) if example && !example_ran(&client, &q).await => {
                    initialize_example(&mut client, &q)
                        .await
                        .map(|()| counts)
                        .map_err(|e| Failure::sql(&e))
                }
                other => other,
            };
            let released = lock.release().await;
            let (run, previously) = done?;
            released?;
            super::log_update_summary(run, previously);
        }
    }
    // `runJobInTransaction(factory, this::initSchema)` (`QuarkusJpaConnectionProviderFactory.java:126-128`,
    // `:195-210`): `migrateModel` under the `DATABASE` lock.
    let transaction = super::transaction::begin(super::transaction::Context::Task, "main");
    debug(JPA, || "Calling migrateModel".to_owned());
    // Its session is the first to start the cache container.
    if let Err(lines) = super::cluster_health_init(config) {
        transaction.rollback();
        return Err(Failure(lines));
    }
    let tag = match DbLock::acquire(&ds, DATABASE_LOCK).await {
        Ok(lock) => {
            // `migrateModel`'s first cache use starts the container, holding the lock and the session.
            let tag = match start_cache_container(config, &ds).await {
                Ok(()) => migrate_model(&client, &q).await,
                Err(e) => Err(e),
            };
            lock.release().await.and(tag)
        }
        Err(e) => Err(e),
    };
    match tag {
        Ok(_) => transaction.commit(),
        Err(_) => transaction.rollback(),
    }
    let tag = tag?;
    drop(client);
    super::application_bootstrap(config, true, crate::realm::bootstrap_postgres(config, &ds))
        .await?;
    Ok(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_is_denied_across_snapshot_and_release() {
        let v = |s| ModelVersion::parse(s);
        // `MigrationDeniedTest.testMigrationDeniedWithDBSnapshotAndServerNonSnapshot`.
        let denied = migration_denied(v("23.0.0").unwrap(), v("999.0.0-SNAPSHOT"), false).unwrap();
        assert!(denied.starts_with("Incorrect state of migration. You are trying to run server version '23.0.0' against a database which was migrated to snapshot version '999.0.0'."));
        // `testMigrationDeniedWithDBNonSnapshotAndServerSnapshot`.
        let denied = migration_denied(v("999.0.0-SNAPSHOT").unwrap(), v("23.0.0"), false).unwrap();
        assert!(denied.starts_with("Incorrect state of migration. You are trying to run nightly server version '999.0.0' against a database, which was previously migrated to version '23.0.0'."));
        assert_eq!(
            migration_denied(v("999.0.0").unwrap(), v("23.0.0"), true),
            None
        );
        // A newer release, an empty database, the same snapshot: no refusal.
        assert_eq!(
            migration_denied(v(VERSION).unwrap(), v("26.6.0"), false),
            None
        );
        assert_eq!(migration_denied(v(VERSION).unwrap(), None, false), None);
        assert_eq!(
            migration_denied(SNAPSHOT_VERSION, Some(SNAPSHOT_VERSION), false),
            None
        );
        // The startup case the oracle refuses.
        assert_eq!(
            newer_model("999.0.0-SNAPSHOT"),
            Err(Failure(vec!["Incorrect state of migration. You are trying to run server version '26.5.3' against a database which was migrated to snapshot version '999.0.0'. Databases that have been migrated to a snapshot version can't be migrated to a released version of Keycloak or to a more recent snapshot version.".into()]))
        );
        assert_eq!(ModelVersion(26, 6, 0).to_string(), "26.6.0");
    }

    #[test]
    fn model_versions_compare_numerically() {
        assert!(ModelVersion::parse("26.5.2").unwrap() < ModelVersion::parse("26.5.3").unwrap());
        assert!(ModelVersion::parse("26.10.0").unwrap() > ModelVersion::parse("26.5.3").unwrap());
        assert_eq!(
            ModelVersion::parse("999.0.0-SNAPSHOT"),
            Some(ModelVersion(999, 0, 0))
        );
        assert_eq!(ModelVersion::parse("x"), None);
    }

    #[test]
    fn tags_and_deployment_ids_have_keycloaks_shape() {
        let tag = random_tag();
        assert_eq!(tag.len(), 5);
        assert!(tag.bytes().all(|b| RESOURCE_TAG_CHARSET.contains(&b)));
        assert_eq!(deployment_id().len(), 10);
    }
}
