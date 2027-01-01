//! Row-level access to what changes while the server runs (users, credentials, sessions), over one interface for both
//! stores: the in-memory tables of the dev stores (dev-mem keeps nothing; dev-file loads its H2 database at startup and
//! commits every write there before applying it in memory) and a database (PostgreSQL, MariaDB/MySQL:
//! [`Database`]), where every read goes to the database and writes commit in one transaction, as
//! Keycloak's request transaction does.

use serde_json::{Map, Value};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Mutex, OnceLock};

use crate::realm::{Row, Table, Tables};

/// One change to one table. Values are JSON; PostgreSQL converts them with `json_populate_record`, so they follow the
/// column types (booleans, integers, text).
#[derive(Debug, Clone)]
pub enum Write {
    Insert {
        table: &'static str,
        values: Vec<(&'static str, Value)>,
    },
    /// Sets `set` on the rows whose columns equal `key`.
    Update {
        table: &'static str,
        key: Vec<(&'static str, Value)>,
        set: Vec<(&'static str, Value)>,
    },
    Delete {
        table: &'static str,
        key: Vec<(&'static str, Value)>,
    },
    /// Deletes the rows whose `column` holds one of `values` (compared as text); nothing when `values` is empty.
    DeleteIn {
        table: &'static str,
        column: &'static str,
        values: Vec<String>,
    },
}

/// The column of `table` that holds a user's key and is checked where a row of it is added (`KeyUtils.assertValidKey`,
/// from the setters of the JPA entities of these tables).
fn user_key_column(table: &str) -> Option<&'static str> {
    match table {
        "offline_user_session"
        | "broker_link"
        | "fed_user_required_action"
        | "fed_user_role_mapping"
        | "fed_user_group_membership" => Some("user_id"),
        "federated_user" => Some("id"),
        _ => None,
    }
}

/// `KeyUtils.isValidKey`: a UUID, `f:<UUID or 22-character id>:<anything>`, or `lightweight-<UUID>`.
fn is_valid_key(key: &str) -> bool {
    fn uuid(s: &[u8]) -> bool {
        s.len() == 36
            && s.iter().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == b'-',
                _ => c.is_ascii_hexdigit(),
            })
    }
    if let Some(rest) = key.strip_prefix("f:") {
        return rest.split_once(':').is_some_and(|(provider, external)| {
            let short = provider.len() == 22
                && provider
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            // Java's `.` stops at a line terminator.
            (short || uuid(provider.as_bytes()))
                && !external.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        });
    }
    let id = key
        .strip_prefix(crate::lightweight::ID_PREFIX)
        .unwrap_or(key);
    uuid(id.as_bytes())
}

fn check_user_key(key: &Value) {
    let Some(key) = key.as_str().filter(|k| !is_valid_key(k)) else {
        return;
    };
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.storage.jpa.KeyUtils",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!(
            "The given key is not a valid key per specification, future migration might fail: {key}"
        ),
    });
}

/// [`check_user_key`] for every row `writes` adds.
fn check_inserted_keys(writes: &[Write]) {
    for w in writes {
        if let Write::Insert { table, values } = w
            && let Some(column) = user_key_column(table)
            && let Some((_, key)) = values.iter().find(|(c, _)| *c == column)
        {
            check_user_key(key);
        }
    }
}

impl Write {
    /// The table the write changes.
    pub fn table(&self) -> &'static str {
        match self {
            Write::Insert { table, .. }
            | Write::Update { table, .. }
            | Write::Delete { table, .. }
            | Write::DeleteIn { table, .. } => table,
        }
    }

    /// A write that changes nothing (a `DeleteIn` without values).
    fn is_noop(&self) -> bool {
        matches!(self, Write::DeleteIn { values, .. } if values.is_empty())
    }
}

pub enum Backend {
    Memory(Mutex<Tables>),
    /// The database is the store: every read is a query, every request's writes one transaction, the
    /// realm models reloaded from it. The vendor's SQL lives in its [`Database`] adapter only.
    Database(Database),
}

/// The database-read backend's vendor: its SQL dialect and its connections.
pub enum Database {
    Postgres(Postgres),
    /// MariaDB and MySQL (`storage::mysql::store`).
    MySql(crate::storage::mysql::store::Store),
    /// SQL Server (`storage::mssql::store`).
    MsSql(crate::storage::mssql::store::Store),
    /// Oracle (`storage::oracle::store`).
    Oracle(crate::storage::oracle::store::Store),
}

/// The PostgreSQL adapter of the database-read backend.
pub struct Postgres {
    /// The store's own connection: the boot transaction's, the read model's reloads, readiness.
    pub client: StoreClient,
    /// The schema qualifier for statements (`"schema".` or empty).
    pub qualifier: String,
    /// The schema columns are looked up in (empty: the connection's current schema).
    pub schema: String,
    columns: Mutex<std::collections::HashMap<String, Vec<String>>>,
    /// A boot transaction is open on `client`'s connection ([`Backend::begin_boot`]): writes run as savepoints
    /// inside it.
    boot: std::sync::atomic::AtomicBool,
}

impl Postgres {
    /// The adapter for schema qualifier `qualifier` (`"schema".` or empty) and column lookups in `schema`.
    pub fn new(qualifier: String, schema: String) -> Postgres {
        Postgres {
            client: StoreClient::new(),
            qualifier,
            schema,
            columns: Default::default(),
            boot: Default::default(),
        }
    }

    /// Whether the boot transaction is open (its uncommitted rows only the store's own connection sees).
    pub fn in_boot(&self) -> bool {
        self.boot.load(SeqCst)
    }
}

/// The PostgreSQL store's own connection. Like every keyclaw connection it is one of the pool's
/// (`storage::postgres::pool`): while the boot transaction is open it holds that transaction's connection, and
/// otherwise each [`StoreClient::lock`] takes one from the pool and gives it back when its guard goes. The lock also
/// serialises the store's own users (a read-model reload installs what it read before the next one reads).
pub struct StoreClient {
    /// The boot transaction's connection while it is open.
    boot: tokio::sync::Mutex<Option<crate::storage::postgres::pool::Connection>>,
}

impl Default for StoreClient {
    fn default() -> Self {
        Self::new()
    }
}

impl StoreClient {
    pub fn new() -> StoreClient {
        StoreClient {
            boot: tokio::sync::Mutex::new(None),
        }
    }

    /// Waits for the store's other users, then gives the boot transaction's connection while it is open, else one
    /// from the pool. Failing to get one (the acquisition timeout) surfaces at the first statement, as Hibernate's
    /// lazily acquired connection does.
    pub async fn lock(&self) -> StoreGuard<'_> {
        StoreGuard::new(self.boot.lock().await).await
    }

    /// Whether another user holds the store's connection now.
    pub fn in_use(&self) -> bool {
        self.boot.try_lock().is_err()
    }
}

/// The store's connection while [`StoreClient::lock`] holds it.
pub struct StoreGuard<'a> {
    boot: tokio::sync::MutexGuard<'a, Option<crate::storage::postgres::pool::Connection>>,
    /// The pool's connection when no boot transaction is open, or why there is none.
    pooled: Option<Result<crate::storage::postgres::pool::Connection, String>>,
}

impl<'a> StoreGuard<'a> {
    async fn new(
        boot: tokio::sync::MutexGuard<'a, Option<crate::storage::postgres::pool::Connection>>,
    ) -> StoreGuard<'a> {
        let pooled = match *boot {
            Some(_) => None,
            None => Some(
                crate::storage::postgres::pool::get()
                    .await
                    .unwrap_or_else(|| Err("no PostgreSQL pool".to_owned())),
            ),
        };
        StoreGuard { boot, pooled }
    }

    /// The connection, or why none could be had.
    pub fn client(&self) -> Result<&tokio_postgres::Client, String> {
        match (&*self.boot, &self.pooled) {
            (Some(boot), _) => Ok(boot),
            (None, Some(Ok(pooled))) => Ok(pooled),
            (None, Some(Err(e))) => Err(e.clone()),
            (None, None) => unreachable!("a guard without a boot connection takes a pooled one"),
        }
    }

    /// `Client::query` on the connection, its failure as text.
    pub async fn query(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<tokio_postgres::Row>, String> {
        self.client()?
            .query(sql, params)
            .await
            .map_err(|e| e.to_string())
    }

    /// `Client::query_one` on the connection, its failure as text.
    pub async fn query_one(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<tokio_postgres::Row, String> {
        self.client()?
            .query_one(sql, params)
            .await
            .map_err(|e| e.to_string())
    }

    /// `Client::query_typed` on the connection, its failure as text.
    pub async fn query_typed(
        &self,
        sql: &str,
        params: &[(
            &(dyn tokio_postgres::types::ToSql + Sync),
            tokio_postgres::types::Type,
        )],
    ) -> Result<Vec<tokio_postgres::Row>, String> {
        self.client()?
            .query_typed(sql, params)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Debug builds, dev stores: when a commit that touched a table the realm models are built from last happened, until a
/// check finds a model equal to its rows (PostgreSQL: [`PENDING_MODEL_WRITES`]). A concurrent writer commits its rows and installs its model a moment later; between the
/// two the rows run ahead of the model, and the debug consistency checks (`realm::patch::check`) must not call that
/// corruption. A difference with no commit in flight still fails them.
#[cfg(debug_assertions)]
static LAST_MODEL_COMMIT: Mutex<Option<std::time::Instant>> = Mutex::new(None);

/// The tables the realm models' kept parts (roles, clients, client scopes, keys) are built from, as
/// `realm::patch::parts` names them (a unit test there keeps the two in step).
pub(crate) const MODEL_PART_TABLES: &[&str] = &[
    "keycloak_role",
    "composite_role",
    "client",
    "client_attributes",
    "client_auth_flow_bindings",
    "web_origins",
    "redirect_uris",
    "client_scope_client",
    "scope_mapping",
    "client_scope",
    "client_scope_attributes",
    "client_scope_role_mapping",
    "protocol_mapper",
    "protocol_mapper_config",
    "component",
    "component_config",
];

/// Debug builds, PostgreSQL: the model-table writes whose rows may be committed while the writing task has not
/// installed its model yet. Unlike the dev stores, PostgreSQL commits outside any lock the model's reloads take, so
/// another task's reload can read rows that run ahead of the models it keeps. An entry is made before
/// the transaction (so the moment between `COMMIT` and its return is covered), dropped when the transaction fails or the
/// writing task installs its model ([`model_installed`]), and ignored after the in-flight window. A task's own entries
/// never excuse its own checks: a reload that keeps a part its own write changed still fails.
#[cfg(debug_assertions)]
static PENDING_MODEL_WRITES: Mutex<Vec<PendingModelWrite>> = Mutex::new(Vec::new());

#[cfg(debug_assertions)]
static NEXT_MODEL_WRITE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(debug_assertions)]
#[derive(Clone, Debug)]
struct PendingModelWrite {
    seq: u64,
    /// The writing task (`None` outside a tokio task: such an entry is every task's other).
    task: Option<tokio::task::Id>,
    at: std::time::Instant,
}

/// A PostgreSQL write's [`PENDING_MODEL_WRITES`] entry, `None` when it touches no model table (and in release builds).
type ModelWrite = Option<u64>;

/// Notes a PostgreSQL write about to run its transaction (a no-op in release builds).
fn begin_model_write(writes: &[Write]) -> ModelWrite {
    #[cfg(debug_assertions)]
    if writes
        .iter()
        .any(|w| MODEL_PART_TABLES.contains(&w.table()))
    {
        let seq = NEXT_MODEL_WRITE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        PENDING_MODEL_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(PendingModelWrite {
                seq,
                task: tokio::task::try_id(),
                at: std::time::Instant::now(),
            });
        return Some(seq);
    }
    #[cfg(not(debug_assertions))]
    let _ = writes;
    None
}

/// The transaction of `write` did not commit: nothing of it is in flight.
fn abandon_model_write(write: ModelWrite) {
    #[cfg(debug_assertions)]
    if let Some(seq) = write {
        PENDING_MODEL_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.seq != seq);
    }
    #[cfg(not(debug_assertions))]
    let _ = write;
}

/// The calling task has installed the realm model after its writes: they are no longer in flight (a no-op in release
/// builds and on the dev stores, which install under the lock they commit under).
pub(crate) fn model_installed() {
    #[cfg(debug_assertions)]
    if let Some(task) = tokio::task::try_id() {
        PENDING_MODEL_WRITES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|w| w.task != Some(task));
    }
}

/// Whether `pending` holds a write of a task other than `task` noted within `window`.
#[cfg(debug_assertions)]
fn others_in_flight(
    pending: &[PendingModelWrite],
    task: Option<tokio::task::Id>,
    window: std::time::Duration,
) -> bool {
    pending
        .iter()
        .any(|w| w.at.elapsed() < window && (w.task.is_none() || w.task != task))
}

/// Notes that `writes` were committed (a no-op in release builds).
fn note_commit(writes: &[Write]) {
    #[cfg(debug_assertions)]
    if writes
        .iter()
        .any(|w| MODEL_PART_TABLES.contains(&w.table()))
    {
        *LAST_MODEL_COMMIT.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(std::time::Instant::now());
    }
    #[cfg(not(debug_assertions))]
    let _ = writes;
}

/// Whether a model-table commit happened within `window` and no check has found the models equal to their rows since
/// (the dev stores), or another task's PostgreSQL model write is in flight ([`PENDING_MODEL_WRITES`]).
#[cfg(debug_assertions)]
pub(crate) fn commit_in_flight(window: std::time::Duration) -> bool {
    if LAST_MODEL_COMMIT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some_and(|at| at.elapsed() < window)
    {
        return true;
    }
    let mut pending = PENDING_MODEL_WRITES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    pending.retain(|w| w.at.elapsed() < window);
    others_in_flight(&pending, tokio::task::try_id(), window)
}

/// A check found the models equal to their rows: nothing is in flight.
#[cfg(debug_assertions)]
pub(crate) fn settled() {
    *LAST_MODEL_COMMIT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

static BACKEND: OnceLock<Backend> = OnceLock::new();

pub fn install(backend: Backend) {
    if BACKEND.set(backend).is_ok()
        && let Some(Backend::Memory(tables)) = BACKEND.get()
    {
        crate::realm::index::set_live(&tables.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

/// The store, once installed (`None` before startup has opened it).
pub fn installed() -> Option<&'static Backend> {
    BACKEND.get()
}

pub fn backend() -> &'static Backend {
    BACKEND.get().expect("store not installed")
}

/// A query result: rows of one table.
#[derive(Debug, Clone)]
pub struct Rows(pub Table);

impl Rows {
    pub fn iter(&self) -> impl Iterator<Item = Row<'_>> {
        self.0.rows.iter().map(|values| Row::new(&self.0, values))
    }

    pub fn first(&self) -> Option<Row<'_>> {
        self.iter().next()
    }

    pub fn is_empty(&self) -> bool {
        self.0.rows.is_empty()
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        other => Some(other.to_string()),
    }
}

/// `text(a) == text(b)` without allocating.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x == y,
        _ => crate::realm::index::key(a) == crate::realm::index::key(b),
    }
}

/// `key` resolved to column positions; `None` when the table lacks a key column (no row matches).
fn resolve<'k>(table: &Table, key: &'k [(&str, Value)]) -> Option<Vec<(usize, &'k Value)>> {
    key.iter()
        .map(|(c, v)| Some((table.columns.iter().position(|x| x == c)?, v)))
        .collect()
}

/// The positions of the rows of `table` (one of `tables`) that `key` may match, ascending: through an index on one of
/// its columns when `tables` are the live tables, else every row. Callers still check the key against each row.
fn candidates(tables: &Tables, table: &Table, key: &[(&str, Value)]) -> Vec<usize> {
    let mut best: Option<Vec<u32>> = None;
    for (c, v) in key {
        let Some(k) = crate::realm::index::key(v) else {
            continue;
        };
        if let Some(found) = crate::realm::index::positions(tables, table, c, &k)
            && best.as_ref().is_none_or(|b| found.len() < b.len())
        {
            best = Some(found);
        }
    }
    match best {
        Some(found) => found.into_iter().map(|p| p as usize).collect(),
        None => (0..table.rows.len()).collect(),
    }
}

/// Appends whole tables of rows to the in-memory tables, each row aligned to the stored columns (a column the store
/// lacks is added with its default).
fn insert_rows(store: &mut Tables, tables: &Tables) {
    for t in &tables.0 {
        if store.table(&t.name).is_none() {
            store.0.push(Table {
                name: t.name.clone(),
                columns: t.columns.clone(),
                rows: Vec::new(),
            });
        }
        let target = store.table_mut(&t.name).unwrap();
        for c in &t.columns {
            if !target.columns.contains(c) {
                target.columns.push(c.clone());
                for r in &mut target.rows {
                    r.push(default_for(&t.name, c));
                }
            }
        }
        for row in &t.rows {
            let aligned = target
                .columns
                .iter()
                .map(|c| {
                    t.columns
                        .iter()
                        .position(|x| x == c)
                        .map(|i| row[i].clone())
                        .unwrap_or_else(|| default_for(&t.name, c))
                })
                .collect();
            target.rows.push(aligned);
        }
    }
}

impl Backend {
    /// The rows of `table` whose columns equal the given values, in physical order.
    pub async fn select(&self, table: &str, key: &[(&str, Value)]) -> Result<Rows, String> {
        match self {
            Backend::Memory(tables) => {
                let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
                let Some(t) = tables.table(table) else {
                    return Ok(Rows(Table {
                        name: table.to_owned(),
                        columns: Vec::new(),
                        rows: Vec::new(),
                    }));
                };
                // The key's columns resolved once, not per candidate row; a column the table lacks matches no row.
                let rows = match resolve(t, key) {
                    Some(at) => candidates(&tables, t, key)
                        .into_iter()
                        .map(|p| &t.rows[p])
                        .filter(|r| at.iter().all(|(i, v)| same(&r[*i], v)))
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                };
                Ok(Rows(Table {
                    name: t.name.clone(),
                    columns: t.columns.clone(),
                    rows,
                }))
            }
            Backend::Database(Database::Postgres(pg)) => pg.select(table, key).await,
            Backend::Database(Database::MySql(m)) => m.select(table, key).await.map(Rows),
            Backend::Database(Database::MsSql(m)) => m.select(table, key).await.map(Rows),
            Backend::Database(Database::Oracle(m)) => m.select(table, key).await.map(Rows),
        }
    }
}

impl Backend {
    /// [`Backend::select`] of every `(table, key)` in `queries`, answered in order. On PostgreSQL they are one
    /// statement and so one round trip (and one snapshot); the other backends read them one after another.
    pub async fn select_many(
        &self,
        queries: &[(&str, &[(&str, Value)])],
    ) -> Result<Vec<Rows>, String> {
        match self {
            Backend::Database(Database::Postgres(pg)) if queries.len() > 1 => {
                pg.select_many(queries).await
            }
            _ => {
                let mut out = Vec::with_capacity(queries.len());
                for (table, key) in queries {
                    out.push(self.select(table, key).await?);
                }
                Ok(out)
            }
        }
    }
}

impl Postgres {
    async fn select_many(&self, queries: &[(&str, &[(&str, Value)])]) -> Result<Vec<Rows>, String> {
        let qualifier = &self.qualifier;
        let mut sql = String::from("SELECT json_build_array(");
        let mut params: Vec<Option<String>> = Vec::new();
        let mut all_columns = Vec::with_capacity(queries.len());
        for (n, (table, key)) in queries.iter().enumerate() {
            let columns = self.columns(table).await?;
            if n > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!(
                "(SELECT json_agg(json_build_array({})) FROM {qualifier}{table}",
                columns.join(", ")
            ));
            for (i, (c, v)) in key.iter().enumerate() {
                params.push(text(v));
                sql.push_str(if i == 0 { " WHERE " } else { " AND " });
                sql.push_str(&format!("{c}::text = ${}", params.len()));
            }
            sql.push(')');
            all_columns.push(columns);
        }
        sql.push_str(")::text");
        let typed = typed(&params);
        let client = self.connection().await?;
        let json: Option<String> = client
            .query_typed(&sql, &typed)
            .await
            .map_err(|e| e.to_string())?
            .first()
            .and_then(|r| r.get(0));
        let answers = json
            .and_then(|j| serde_json::from_str::<Vec<Option<Vec<Vec<Value>>>>>(&j).ok())
            .unwrap_or_default();
        let mut answers = answers.into_iter();
        Ok(queries
            .iter()
            .zip(all_columns)
            .map(|((table, _), columns)| {
                Rows(Table {
                    name: (*table).to_owned(),
                    columns,
                    rows: answers.next().flatten().unwrap_or_default(),
                })
            })
            .collect())
    }

    async fn select(&self, table: &str, key: &[(&str, Value)]) -> Result<Rows, String> {
        let qualifier = &self.qualifier;
        let columns = self.columns(table).await?;
        let select = columns.join(", ");
        let mut sql =
            format!("SELECT json_agg(json_build_array({select}))::text FROM {qualifier}{table}");
        let params: Vec<Option<String>> = key.iter().map(|(_, v)| text(v)).collect();
        for (i, (c, _)) in key.iter().enumerate() {
            sql.push_str(if i == 0 { " WHERE " } else { " AND " });
            sql.push_str(&format!("{c}::text = ${}", i + 1));
        }
        let typed = typed(&params);
        let client = self.connection().await?;
        // Typed parameters: one round trip, no separate prepare.
        let json: Option<String> = client
            .query_typed(&sql, &typed)
            .await
            .map_err(|e| e.to_string())?
            .first()
            .and_then(|r| r.get(0));
        let rows = json
            .and_then(|j| serde_json::from_str::<Vec<Vec<Value>>>(&j).ok())
            .unwrap_or_default();
        Ok(Rows(Table {
            name: table.to_owned(),
            columns,
            rows,
        }))
    }

    async fn columns(&self, table: &str) -> Result<Vec<String>, String> {
        let (schema, columns) = (&self.schema, &self.columns);
        if let Some(c) = columns.lock().unwrap().get(table) {
            return Ok(c.clone());
        }
        let found: Vec<String> = self
            .connection()
            .await?
            .query(
                "SELECT column_name::text FROM information_schema.columns WHERE table_schema = \
                 coalesce(nullif($1, ''), current_schema()) AND table_name = $2 ORDER BY ordinal_position",
                &[schema, &table],
            )
            .await
            .map_err(|e| e.to_string())?
            .iter()
            .map(|r| r.get(0))
            .collect();
        columns
            .lock()
            .unwrap()
            .insert(table.to_owned(), found.clone());
        Ok(found)
    }

    async fn insert_tables(&self, tables: &Tables, writes: &[Write]) -> Result<(), String> {
        let mut client = self.connection().await?;
        let write = begin_model_write(writes);
        let done = in_transaction(&mut client, Some(tables), &self.qualifier, writes)
            .await
            .map_err(|e| commit_error(&e));
        if done.is_err() {
            abandon_model_write(write);
        }
        done
    }

    async fn execute(&self, writes: &[Write]) -> Result<(), String> {
        // Nothing to write: no transaction (a `START TRANSACTION` and a `COMMIT` of nothing are two round trips).
        if writes.iter().all(Write::is_noop) {
            return Ok(());
        }
        let mut client = self.connection().await?;
        let write = begin_model_write(writes);
        let done = in_transaction(&mut client, None, &self.qualifier, writes)
            .await
            .map_err(|e| commit_error(&e));
        if done.is_err() {
            abandon_model_write(write);
        }
        done
    }
}

impl Backend {
    /// The PostgreSQL adapter, when the store is PostgreSQL (its own SQL for a caller's PostgreSQL-only statement).
    pub fn postgres(&self) -> Option<&Postgres> {
        match self {
            Backend::Database(Database::Postgres(pg)) => Some(pg),
            _ => None,
        }
    }

    /// The database-read adapter, when the database is the store.
    pub fn database(&self) -> Option<&Database> {
        match self {
            Backend::Database(db) => Some(db),
            Backend::Memory(_) => None,
        }
    }

    /// Inserts whole tables of rows and then applies `writes`, in one transaction (realm creation: the template's rows
    /// in table order, then the grants to the creator).
    pub async fn insert_tables(&self, tables: &Tables, writes: &[Write]) -> Result<(), String> {
        check_inserted_keys(writes);
        match self {
            Backend::Memory(store) => {
                if let Some(mirror) = crate::storage::mirror::installed() {
                    return self
                        .write_through(mirror, Some(tables.clone()), writes)
                        .await;
                }
                let mut store = store.lock().unwrap_or_else(|e| e.into_inner());
                insert_rows(&mut store, tables);
                for w in writes {
                    apply(&mut store, w);
                }
                note_commit(writes);
                Ok(())
            }
            Backend::Database(Database::Postgres(pg)) => pg.insert_tables(tables, writes).await,
            Backend::Database(Database::MySql(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(Some(tables), writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
            Backend::Database(Database::MsSql(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(Some(tables), writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
            Backend::Database(Database::Oracle(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(Some(tables), writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
        }
    }

    /// The durable mirror (the dev-file store's H2: `storage::mirror`) commits `tables` and `writes`
    /// first; the in-memory read model applies them after that commit, in commit order (`storage::h2::Store::write`,
    /// where writers queued together share one commit).
    async fn write_through(
        &self,
        mirror: crate::storage::mirror::Mirror,
        tables: Option<Tables>,
        writes: &[Write],
    ) -> Result<(), String> {
        let memory = match installed() {
            Some(installed @ Backend::Memory(memory)) if std::ptr::eq(installed, self) => memory,
            _ => {
                return Err("the dev-file store writes through the installed store only".to_owned());
            }
        };
        let _order = mirror.order().share().await;
        let after: crate::storage::h2::AfterCommit = Box::new(move |tables, writes| {
            // On the store's thread: a poisoned lock must not stop it (every later write would fail).
            let mut memory = memory.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tables) = tables {
                insert_rows(&mut memory, tables);
            }
            for w in writes {
                apply(&mut memory, w);
            }
            note_commit(writes);
        });
        mirror.write(tables, writes.to_vec(), after).await
    }

    /// Applies the writes in one transaction; once committed, the session cache follows the session rows it wrote
    /// (`crate::oidc::session_cache::observe`).
    pub async fn execute(&self, writes: &[Write]) -> Result<(), String> {
        check_inserted_keys(writes);
        let result = self.execute_writes(writes).await;
        if result.is_ok() {
            crate::oidc::session_cache::observe(writes);
            crate::realm::client_writes(writes);
        }
        result
    }

    async fn execute_writes(&self, writes: &[Write]) -> Result<(), String> {
        match self {
            Backend::Memory(tables) => {
                if let Some(mirror) = crate::storage::mirror::installed() {
                    return self.write_through(mirror, None, writes).await;
                }
                let mut tables = tables.lock().unwrap_or_else(|e| e.into_inner());
                for w in writes {
                    apply(&mut tables, w);
                }
                note_commit(writes);
                Ok(())
            }
            Backend::Database(Database::Postgres(pg)) => pg.execute(writes).await,
            Backend::Database(Database::MySql(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(None, writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
            Backend::Database(Database::MsSql(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(None, writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
            Backend::Database(Database::Oracle(m)) => {
                let write = begin_model_write(writes);
                let done = m.execute(None, writes).await;
                if done.is_err() {
                    abandon_model_write(write);
                }
                done
            }
        }
    }
}

impl Backend {
    /// Opens the new install's boot transaction (`KeycloakApplication.bootstrap`'s one transaction around
    /// `createMasterRealm`, the startup import and `createTemporaryAdmin`) on a database: until [`Backend::commit_boot`]
    /// or [`Backend::roll_back_boot`] every write runs as a savepoint inside it and reads see it. Nothing on the dev
    /// stores (dev-file holds its own, `storage::h2::Store::begin_boot`).
    pub async fn begin_boot(&self) -> Result<(), String> {
        match self {
            Backend::Database(Database::Postgres(pg)) => pg.begin_boot().await,
            Backend::Database(Database::MySql(m)) => m.begin_boot().await,
            Backend::Database(Database::MsSql(m)) => m.begin_boot().await,
            Backend::Database(Database::Oracle(m)) => m.begin_boot().await,
            Backend::Memory(_) => Ok(()),
        }
    }

    /// Commits the boot transaction; nothing when none is open.
    pub async fn commit_boot(&self) -> Result<(), String> {
        self.end_boot("COMMIT").await
    }

    /// Rolls the boot transaction back; nothing when none is open.
    pub async fn roll_back_boot(&self) -> Result<(), String> {
        self.end_boot("ROLLBACK").await
    }

    /// [`Backend::insert_tables`] without writes on PostgreSQL, keeping the driver's error (the master realm's insert,
    /// whose failure startup reports through it). Nothing on the dev stores.
    pub async fn insert_tables_postgres(
        &self,
        tables: &Tables,
    ) -> Result<(), crate::storage::postgres::Failure> {
        match self.postgres() {
            Some(pg) => pg.insert_tables_postgres(tables).await,
            None => Ok(()),
        }
    }

    async fn end_boot(&self, end: &str) -> Result<(), String> {
        match self {
            Backend::Database(Database::Postgres(pg)) => pg.end_boot(end).await,
            Backend::Database(Database::MySql(m)) => m.end_boot(end).await,
            Backend::Database(Database::MsSql(m)) => m.end_boot(end).await,
            Backend::Database(Database::Oracle(m)) => m.end_boot(end).await,
            Backend::Memory(_) => Ok(()),
        }
    }
}

impl Postgres {
    async fn begin_boot(&self) -> Result<(), String> {
        let (client, boot) = (&self.client, &self.boot);
        let mut held = client.boot.lock().await;
        let connection = crate::storage::postgres::pool::get()
            .await
            .unwrap_or_else(|| Err("no PostgreSQL pool".to_owned()))?;
        connection
            .batch_execute("BEGIN")
            .await
            .map_err(|e| e.to_string())?;
        *held = Some(connection);
        boot.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    async fn insert_tables_postgres(
        &self,
        tables: &Tables,
    ) -> Result<(), crate::storage::postgres::Failure> {
        let qualifier = &self.qualifier;
        // The boot transaction's connection while it is open, else one from the pool.
        let mut client = self
            .boot_or_pooled()
            .await
            .map_err(|e| crate::storage::postgres::acquisition_failure(&e))?;
        in_transaction(&mut client, Some(tables), qualifier, &[])
            .await
            .map_err(|e| crate::storage::postgres::Failure::sql(&e))
    }

    async fn end_boot(&self, end: &str) -> Result<(), String> {
        let (client, boot) = (&self.client, &self.boot);
        let mut held = client.boot.lock().await;
        if !boot.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        // The connection goes back to the pool once the transaction has ended.
        let Some(connection) = held.take() else {
            return Ok(());
        };
        connection
            .batch_execute(end)
            .await
            .map_err(|e| e.to_string())
    }
}

/// A connection of the PostgreSQL store for one statement or one transaction: a pooled one, or the boot
/// transaction's while it is open, so the boot's writes and reads share it.
enum Connection<'a> {
    Pooled(crate::storage::postgres::pool::Connection),
    /// Holds the boot connection (`Some`).
    Boot(tokio::sync::MutexGuard<'a, Option<crate::storage::postgres::pool::Connection>>),
}

impl Connection<'_> {
    fn in_boot(&self) -> bool {
        matches!(self, Connection::Boot(_))
    }
}

impl std::ops::Deref for Connection<'_> {
    type Target = tokio_postgres::Client;

    fn deref(&self) -> &tokio_postgres::Client {
        match self {
            Connection::Pooled(c) => c,
            Connection::Boot(c) => c.as_ref().expect("the boot connection is held"),
        }
    }
}

impl std::ops::DerefMut for Connection<'_> {
    fn deref_mut(&mut self) -> &mut tokio_postgres::Client {
        match self {
            Connection::Pooled(c) => c,
            Connection::Boot(c) => c.as_mut().expect("the boot connection is held"),
        }
    }
}

impl Postgres {
    /// The connection a PostgreSQL read or write runs on: the boot transaction's while it is open, else one from the
    /// pool, whose failure (Agroal's acquisition timeout) is the statement's.
    async fn connection(&self) -> Result<Connection<'_>, String> {
        self.boot_or_pooled()
            .await
            .map_err(|e| crate::storage::postgres::pool::message(&e))
    }

    async fn boot_or_pooled(&self) -> Result<Connection<'_>, deadpool_postgres::PoolError> {
        let (client, boot) = (&self.client, &self.boot);
        if boot.load(SeqCst) {
            let held = client.boot.lock().await;
            // Read under the lock: `begin_boot` and `end_boot` change it while holding the lock.
            if held.is_some() {
                return Ok(Connection::Boot(held));
            }
        }
        crate::storage::postgres::pool::acquire()
            .await
            .unwrap_or(Err(deadpool_postgres::PoolError::Closed))
            .map(Connection::Pooled)
    }
}

/// Whether a failed commit met a unique constraint the in-process checks did not see (a concurrent create): Hibernate's
/// `ConstraintViolationException`, which Keycloak turns into `ModelDuplicateException`. PostgreSQL says
/// `duplicate key value violates unique constraint`; the dev-file store's H2 reports `DUPLICATE_KEY_1`; MariaDB and
/// MySQL refuse with errno 1062 (SQLState 23000, `Duplicate entry '<value>' for key '<index>'`); SQL Server with
/// error 2627 or 2601; Oracle with ORA-00001.
pub fn unique_violation(error: &str) -> bool {
    error.contains("duplicate key")
        || crate::storage::h2::is_unique_violation(error)
        || crate::storage::mysql::is_unique_violation(error)
        || crate::storage::mssql::is_unique_violation(error)
        || crate::storage::oracle::is_unique_violation(error)
}

/// Runs `tables`' inserts and then `writes` in one transaction on `client`: its own, or a savepoint inside the open boot
/// transaction (rolled back to on failure, so the boot transaction stays usable and the failure is the caller's).
/// A failed write's error as text. `tokio_postgres::Error`'s `Display` is the bare `db error` for a server error, which
/// hides a unique violation caught only at the commit from `admin::unique_violation`: SQLSTATE 23505
/// keeps the server's message (`duplicate key value violates unique constraint ...`). Other errors read as before.
fn commit_error(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) if *db.code() == tokio_postgres::error::SqlState::UNIQUE_VIOLATION => {
            format!("{}: {}", db.severity(), db.message())
        }
        _ => e.to_string(),
    }
}

async fn in_transaction(
    client: &mut Connection<'_>,
    tables: Option<&Tables>,
    qualifier: &str,
    writes: &[Write],
) -> Result<(), tokio_postgres::Error> {
    if !client.in_boot() {
        let tx = client.transaction().await?;
        apply_postgres(&tx, tables, qualifier, writes).await?;
        return tx.commit().await;
    }
    client.batch_execute("SAVEPOINT store_write").await?;
    match apply_postgres(&**client, tables, qualifier, writes).await {
        Ok(()) => client.batch_execute("RELEASE SAVEPOINT store_write").await,
        Err(e) => {
            let _ = client
                .batch_execute("ROLLBACK TO SAVEPOINT store_write; RELEASE SAVEPOINT store_write")
                .await;
            Err(e)
        }
    }
}

async fn apply_postgres<C: tokio_postgres::GenericClient>(
    client: &C,
    tables: Option<&Tables>,
    qualifier: &str,
    writes: &[Write],
) -> Result<(), tokio_postgres::Error> {
    if let Some(tables) = tables {
        for statement in crate::realm::seed::inserts(tables, qualifier) {
            client.batch_execute(&statement).await?;
        }
    }
    for w in writes.iter().filter(|w| !w.is_noop()) {
        let (sql, params) = statement(qualifier, w);
        client.execute_typed(&sql, &typed(&params)).await?;
    }
    Ok(())
}

/// Every statement parameter here is text: typed up front, a statement runs in one round trip.
fn typed(
    params: &[Option<String>],
) -> Vec<(
    &(dyn tokio_postgres::types::ToSql + Sync),
    tokio_postgres::types::Type,
)> {
    params
        .iter()
        .map(|p| {
            (
                p as &(dyn tokio_postgres::types::ToSql + Sync),
                tokio_postgres::types::Type::TEXT,
            )
        })
        .collect()
}

fn object(values: &[(&str, Value)]) -> String {
    let mut m = Map::new();
    for (k, v) in values {
        m.insert((*k).to_owned(), v.clone());
    }
    Value::Object(m).to_string()
}

fn quoted(c: &str) -> String {
    // `timestamp` is a keyword in the offline_client_session table.
    if c == "timestamp" {
        "\"timestamp\"".into()
    } else {
        c.to_owned()
    }
}

fn statement(q: &str, w: &Write) -> (String, Vec<Option<String>>) {
    match w {
        Write::Insert { table, values } => {
            let cols: Vec<String> = values.iter().map(|(c, _)| quoted(c)).collect();
            let cols = cols.join(", ");
            (
                format!(
                    "INSERT INTO {q}{table} ({cols}) SELECT {cols} FROM json_populate_record(NULL::{q}{table}, $1::text::json)"
                ),
                vec![Some(object(values))],
            )
        }
        Write::Update { table, key, set } => {
            let assignments: Vec<String> = set
                .iter()
                .map(|(c, _)| format!("{} = r.{}", quoted(c), quoted(c)))
                .collect();
            let mut sql = format!(
                "UPDATE {q}{table} AS t SET {} FROM json_populate_record(NULL::{q}{table}, $1::text::json) AS r",
                assignments.join(", ")
            );
            let mut params = vec![Some(object(set))];
            for (i, (c, v)) in key.iter().enumerate() {
                sql.push_str(if i == 0 { " WHERE " } else { " AND " });
                sql.push_str(&format!("t.{}::text = ${}", quoted(c), i + 2));
                params.push(text(v));
            }
            (sql, params)
        }
        Write::DeleteIn {
            table,
            column,
            values,
        } => (
            format!(
                "DELETE FROM {q}{table} WHERE {}::text = ANY(string_to_array($1, chr(31)))",
                quoted(column)
            ),
            vec![Some(values.join("\u{1f}"))],
        ),
        Write::Delete { table, key } => {
            let mut sql = format!("DELETE FROM {q}{table}");
            let mut params = Vec::new();
            for (i, (c, v)) in key.iter().enumerate() {
                sql.push_str(if i == 0 { " WHERE " } else { " AND " });
                sql.push_str(&format!("{}::text = ${}", quoted(c), i + 1));
                params.push(text(v));
            }
            (sql, params)
        }
    }
}

/// The schema's column defaults, `(table, column)` lower case, typed as the read model types values: what the
/// database stores for a column an insert leaves out.
pub type Defaults = std::collections::HashMap<(String, String), Value>;

static DEFAULTS: OnceLock<Defaults> = OnceLock::new();

/// Installs the column defaults of the dev-file store's schema (read from H2 at startup), so the in-memory copy holds
/// what the database stored for an insert that leaves columns out.
pub fn install_defaults(defaults: Defaults) {
    let _ = DEFAULTS.set(defaults);
}

/// The value the in-memory tables take for a column an insert leaves out.
fn default_for(table: &str, column: &str) -> Value {
    column_default(DEFAULTS.get(), table, column)
}

/// `defaults`' value for the column (null for a column without one); without installed defaults (dev-mem, which keeps
/// no H2 schema yet), the defaults of the H2 schema the in-memory tables have needed so far.
fn column_default(defaults: Option<&Defaults>, table: &str, column: &str) -> Value {
    if let Some(defaults) = defaults {
        return defaults
            .get(&(table.to_owned(), column.to_owned()))
            .cloned()
            .unwrap_or(Value::Null);
    }
    match (table, column) {
        (_, "version") => Value::from(0),
        ("offline_client_session", "client_storage_provider" | "external_client_id") => {
            Value::from("local")
        }
        ("offline_user_session", "last_session_refresh") => Value::from(0),
        _ => Value::Null,
    }
}

fn apply(tables: &mut Tables, w: &Write) {
    apply_with(tables, w, DEFAULTS.get())
}

/// Applies `w` to the in-memory tables, a column an insert leaves out taking its value from `defaults`.
pub(crate) fn apply_with(tables: &mut Tables, w: &Write, defaults: Option<&Defaults>) {
    let default_for = |table: &str, column: &str| column_default(defaults, table, column);
    match w {
        Write::Insert { table, values } => {
            if tables.table(table).is_none() {
                tables.0.push(Table {
                    name: (*table).to_owned(),
                    columns: values.iter().map(|(c, _)| (*c).to_owned()).collect(),
                    rows: Vec::new(),
                });
            }
            let t = tables.table_mut(table).unwrap();
            for (c, _) in values {
                if !t.columns.iter().any(|x| x == c) {
                    t.columns.push((*c).to_owned());
                    for r in &mut t.rows {
                        r.push(default_for(table, c));
                    }
                }
            }
            let row = t
                .columns
                .iter()
                .map(|c| {
                    values
                        .iter()
                        .find(|(k, _)| k == c)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| default_for(table, c))
                })
                .collect();
            t.rows.push(row);
        }
        Write::Update { table, key, set } => {
            let Some(t) = tables.table(table) else {
                return;
            };
            let Some(resolved) = resolve(t, key) else {
                return;
            };
            let hits: Vec<usize> = candidates(tables, t, key)
                .into_iter()
                .filter(|&p| resolved.iter().all(|(i, v)| same(&t.rows[p][*i], v)))
                .collect();
            let live = crate::realm::index::is_live(tables);
            let t = tables.table_mut(table).unwrap();
            let idx: Vec<Option<usize>> = set
                .iter()
                .map(|(c, _)| t.columns.iter().position(|x| x == c))
                .collect();
            for p in hits {
                let r = &mut t.rows[p];
                for ((c, v), i) in set.iter().zip(&idx) {
                    if let Some(i) = i {
                        let old = std::mem::replace(&mut r[*i], v.clone());
                        if live {
                            crate::realm::index::on_update(table, c, p, &old, v);
                        }
                    }
                }
            }
        }
        Write::Delete { table, key } => {
            let Some(t) = tables.table(table) else {
                return;
            };
            let Some(resolved) = resolve(t, key) else {
                return;
            };
            let removed: Vec<usize> = candidates(tables, t, key)
                .into_iter()
                .filter(|&p| resolved.iter().all(|(i, v)| same(&t.rows[p][*i], v)))
                .collect();
            remove_rows(tables, table, &removed);
        }
        Write::DeleteIn {
            table,
            column,
            values,
        } => {
            let Some(t) = tables.table(table) else {
                return;
            };
            let Some(i) = t.columns.iter().position(|c| c == column) else {
                return;
            };
            let wanted: std::collections::HashSet<&str> =
                values.iter().map(String::as_str).collect();
            let mut removed: Vec<usize> = Vec::new();
            let mut indexed = true;
            for v in &wanted {
                match crate::realm::index::positions(tables, t, column, v) {
                    Some(found) => removed.extend(found.into_iter().map(|p| p as usize)),
                    None => {
                        indexed = false;
                        break;
                    }
                }
            }
            if indexed {
                removed.sort_unstable();
                removed.dedup();
            } else {
                removed = (0..t.rows.len())
                    .filter(|&p| {
                        crate::realm::index::key(&t.rows[p][i])
                            .is_some_and(|v| wanted.contains(v.as_ref()))
                    })
                    .collect();
            }
            remove_rows(tables, table, &removed);
        }
    }
}

/// Removes `table`'s rows at `removed` (ascending), keeping the others in order and the live indexes in step.
fn remove_rows(tables: &mut Tables, table: &str, removed: &[usize]) {
    if removed.is_empty() {
        return;
    }
    let live = crate::realm::index::is_live(tables);
    let t = tables.table_mut(table).unwrap();
    let mut pos = 0;
    let mut next = removed.iter().peekable();
    t.rows.retain(|_| {
        let gone = next.next_if_eq(&&pos).is_some();
        pos += 1;
        !gone
    });
    if live {
        crate::realm::index::on_delete(table, removed);
    }
}

#[cfg(test)]
mod tests {
    /// `KeyUtilsTest` of `model/jpa`.
    #[test]
    fn valid_keys_are_the_ones_key_utils_takes() {
        let uuid = "01234567-1234-1234-aAAf-123456789012";
        for key in [
            uuid.to_owned(),
            format!("f:{uuid}:dsadsada"),
            "f:22charsValidShort-uuid:dsadsada".to_owned(),
            "f:RaQXxaH_SGamVvd-6CBB2w:dsadsada".to_owned(),
            format!("lightweight-{uuid}"),
        ] {
            assert!(super::is_valid_key(&key), "{key}");
        }
        for key in [
            "any string",
            "0",
            "01234567-1234-1234-aAAg-123456789012a",
            "z1234567-1234-1234-aAAa-123456789012",
            "22charsValidShort-uuid",
            "f:g1234567-1234-1234-aAAa-123456789012:dsadsada",
            "g:a1234567-1234-1234-aAAa-123456789012:dsadsada",
            "f:a1234567-1234-1234-aAAa-123456789012",
            "f:short-Id:Invalid-Ch@rs:dsadsada",
        ] {
            assert!(!super::is_valid_key(key), "{key}");
        }
    }

    use super::*;
    use serde_json::json;

    /// on PostgreSQL only another task's model write excuses a difference; the checking task's own write
    /// does not, nor does one past the window, nor does an empty registry (quiescent).
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn only_another_tasks_recent_model_write_is_in_flight() {
        let own = tokio::spawn(async { tokio::task::id() }).await.unwrap();
        let other = tokio::spawn(async { tokio::task::id() }).await.unwrap();
        let window = std::time::Duration::from_secs(10);
        let now = std::time::Instant::now();
        let entry = |seq, task, at| PendingModelWrite { seq, task, at };
        assert!(!others_in_flight(&[], Some(own), window));
        assert!(!others_in_flight(
            &[entry(0, Some(own), now)],
            Some(own),
            window
        ));
        assert!(others_in_flight(
            &[entry(0, Some(other), now)],
            Some(own),
            window
        ));
        assert!(others_in_flight(&[entry(0, None, now)], Some(own), window));
        let old = now - std::time::Duration::from_secs(11);
        assert!(!others_in_flight(
            &[entry(0, Some(other), old)],
            Some(own),
            window
        ));
    }

    /// `select_many` answers each `(table, key)` in order, as the same selects one after another would: a missing key
    /// column or table is an empty answer, not a failure of the others.
    #[tokio::test]
    async fn select_many_answers_each_query_in_order() {
        let b = Backend::Memory(Mutex::new(Tables::default()));
        b.execute(&[
            Write::Insert {
                table: "user_attribute",
                values: vec![("user_id", json!("u1")), ("name", json!("a"))],
            },
            Write::Insert {
                table: "user_attribute",
                values: vec![("user_id", json!("u2")), ("name", json!("b"))],
            },
            Write::Insert {
                table: "credential",
                values: vec![("user_id", json!("u1")), ("id", json!("c1"))],
            },
        ])
        .await
        .unwrap();
        let (k1, k2, none) = (
            [("user_id", json!("u1"))],
            [("user_id", json!("u2"))],
            [("user_id", json!("nobody"))],
        );
        let answers = b
            .select_many(&[
                ("credential", &k1[..]),
                ("user_attribute", &k2[..]),
                ("user_attribute", &none[..]),
                ("no_such_table", &k1[..]),
            ])
            .await
            .unwrap();
        let counts: Vec<usize> = answers.iter().map(|r| r.0.rows.len()).collect();
        assert_eq!(counts, [1, 1, 0, 0]);
        assert_eq!(answers[0].first().unwrap().str("id"), "c1");
        assert_eq!(answers[1].first().unwrap().str("name"), "b");
    }

    #[tokio::test]
    async fn memory_backend_selects_inserts_updates_and_deletes() {
        let b = Backend::Memory(Mutex::new(Tables::default()));
        b.execute(&[Write::Insert {
            table: "offline_user_session",
            values: vec![
                ("user_session_id", json!("s1")),
                ("offline_flag", json!("0")),
                ("version", json!(0)),
            ],
        }])
        .await
        .unwrap();
        let rows = b
            .select("offline_user_session", &[("user_session_id", json!("s1"))])
            .await
            .unwrap();
        assert_eq!(rows.first().unwrap().get("version"), &json!(0));
        b.execute(&[Write::Update {
            table: "offline_user_session",
            key: vec![("user_session_id", json!("s1"))],
            set: vec![("version", json!(1))],
        }])
        .await
        .unwrap();
        let rows = b.select("offline_user_session", &[]).await.unwrap();
        assert_eq!(rows.first().unwrap().get("version"), &json!(1));
        b.execute(&[Write::Delete {
            table: "offline_user_session",
            key: vec![("offline_flag", json!("0"))],
        }])
        .await
        .unwrap();
        assert!(
            b.select("offline_user_session", &[])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(b.select("nope", &[]).await.unwrap().is_empty());
        let insert = |id: &str| Write::Insert {
            table: "realm_attribute",
            values: vec![("realm_id", json!(id)), ("name", json!("n"))],
        };
        b.execute(&[insert("a"), insert("b"), insert("c")])
            .await
            .unwrap();
        b.execute(&[
            Write::DeleteIn {
                table: "realm_attribute",
                column: "realm_id",
                values: vec!["a".into(), "c".into()],
            },
            Write::DeleteIn {
                table: "realm_attribute",
                column: "realm_id",
                values: Vec::new(),
            },
        ])
        .await
        .unwrap();
        let left = b.select("realm_attribute", &[]).await.unwrap();
        assert_eq!(
            left.iter()
                .map(|r| r.str("realm_id").to_owned())
                .collect::<Vec<_>>(),
            ["b"]
        );
    }
}
