//! The Oracle adapter of the database-read store (`store::Database::Oracle`), as `storage::mssql::store` is for
//! SQL Server: every read is a query, every request's writes commit in one transaction, the realm models are reloaded from the
//! model tables.
//!
//! The dialect lives here only: `:n` bind parameters, no trailing `;`, upper-case identifiers (the Liquibase-created schema,
//! double-quoted so their case is exact), native `BOOLEAN` on 23ai and `NUMBER(1)` before it, `RAW`/`BLOB` bytes,
//! `NUMBER` integers and `INSERT ALL` for many rows in one round trip. Values cross to the read model as PostgreSQL's
//! `json_agg` types them (booleans, numbers, text, `\x<hex>` for bytes, ISO timestamps): the server converts every column to
//! text by its type, so one decoding serves all of them. `oracledb` is blocking: each call runs on a `spawn_blocking` thread,
//! on its own session: a pooled one per request, the boot connection while the boot transaction is open (its reads see
//! its writes).
//!
//! Empty strings and LOBs: Oracle stores `''` as `NULL`, so a value written empty is read back as `NULL` exactly
//! as Keycloak's entities see it (the recorded answers equal the oracle's, `tests/oracle_clob.rs`). A `CLOB`/`BLOB` is read
//! with its first `CLOB_HEAD`/`BLOB_HEAD` units in the bulk `SELECT` (a SQL `VARCHAR2` or `RAW` result is 4000 bytes) and, when
//! its `GETLENGTH` is longer, again whole by the row's `ROWID` (the driver fetches a LOB column as one string or byte
//! vector); writes bind the whole text.
//!
//! Order and scope: `GET /admin/realms` lists the rows of `select realm.id from RealmEntity realm` (no
//! `ORDER BY`) in the order Oracle answers it, so `load` places the realm rows in the order of the same statement
//! (`realm_scan`); `load_realms` reads the touched realms' rows only, through the owner columns (`scope`); `sort_order`
//! sorts keys in the database under the session's `NLS_SORT` (`BINARY` by default: case- and accent-sensitive,
//! `NVARCHAR2` in UTF-16 code unit order), as Keycloak's `ORDER BY` does. `first`/`max` page in memory over that order.

use std::collections::HashMap;
use std::sync::Arc;

use oracledb::{Connection, ToDbValue};
use serde_json::Value;

use super::url::Datasource;
use crate::realm::{Table, Tables};
use crate::storage::postgres::Failure;
use crate::store::Write;

/// How a column's values cross between the database and the read model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Native `BOOLEAN` (23ai).
    Bool,
    /// `NUMBER(1)`: Keycloak's boolean where the type does not exist.
    Flag,
    Int,
    Decimal,
    Bytes,
    Blob,
    Clob,
    DateTime,
    Text,
}

/// Oracle types by name, with the `NUMBER` precision and scale.
fn kind(data_type: &str, precision: Option<i64>, scale: Option<i64>) -> Kind {
    let t = data_type.to_ascii_uppercase();
    match t.as_str() {
        "BOOLEAN" => Kind::Bool,
        "NUMBER" | "INTEGER" | "SMALLINT" if precision == Some(1) && scale.unwrap_or(0) == 0 => {
            Kind::Flag
        }
        "NUMBER" | "INTEGER" | "SMALLINT" if scale.unwrap_or(0) == 0 => Kind::Int,
        "NUMBER" | "FLOAT" | "BINARY_FLOAT" | "BINARY_DOUBLE" => Kind::Decimal,
        "RAW" | "LONG RAW" => Kind::Bytes,
        "BLOB" => Kind::Blob,
        "CLOB" | "NCLOB" | "LONG" => Kind::Clob,
        _ if t.starts_with("TIMESTAMP") || t == "DATE" => Kind::DateTime,
        _ => Kind::Text,
    }
}

/// How much of a LOB one `SELECT` carries: a SQL `VARCHAR2`/`RAW` result holds 4000 bytes (2000 for the hex of a `RAW`), a
/// character at most 4 of them. A longer value is read whole by a second query ([`Session::whole_lob`]) of its row.
const CLOB_HEAD: usize = 1000;
const BLOB_HEAD: usize = 2000;

/// The expression that reads `column` as text of its kind.
fn select_expression(column: &Column) -> String {
    let name = quoted(&column.name);
    match column.kind {
        Kind::Bool => {
            format!("CASE WHEN {name} IS NULL THEN NULL WHEN {name} THEN '1' ELSE '0' END")
        }
        Kind::Bytes => format!("LOWER(RAWTOHEX({name}))"),
        Kind::Blob => format!("LOWER(RAWTOHEX(DBMS_LOB.SUBSTR({name}, {BLOB_HEAD}, 1)))"),
        Kind::Clob => format!("DBMS_LOB.SUBSTR({name}, {CLOB_HEAD}, 1)"),
        Kind::DateTime => format!("TO_CHAR({name}, 'YYYY-MM-DD\"T\"HH24:MI:SS.FF6')"),
        Kind::Int | Kind::Flag | Kind::Decimal => format!("TO_CHAR({name})"),
        Kind::Text => name,
    }
}

#[derive(Debug, Clone)]
struct Column {
    name: String,
    kind: Kind,
}

#[derive(Debug, Clone)]
struct TableInfo {
    name: String,
    columns: Vec<Column>,
}

/// The statements of one request on one session (a pooled one, or the boot connection).
struct Session<'a> {
    conn: &'a Connection,
    /// By lower-case table name.
    tables: &'a HashMap<String, TableInfo>,
    /// A new install's boot transaction is open: writes run as savepoints inside it.
    boot: bool,
}

/// The connection that carries a new install's boot transaction, which is also the connection of every request until
/// the pool is installed.
struct Boot {
    held: super::pool::Held,
    /// The boot transaction is open: every request runs on `held`, as its reads must see its writes.
    active: bool,
}

/// The Oracle database of a `start`: each request takes a session from the pool (`pool::get`, as Hibernate
/// takes a connection from Agroal), so concurrent requests run on several sessions; a new install's boot transaction stays
/// on the one connection it was opened on, and so do all requests while it is open. The table descriptions are read once
/// and shared by the sessions.
pub struct Store {
    ds: Datasource,
    /// By lower-case table name.
    tables: Arc<HashMap<String, TableInfo>>,
    boot: tokio::sync::Mutex<Boot>,
}

/// What a request runs on.
enum Lease<'a> {
    Boot(tokio::sync::MutexGuard<'a, Boot>),
    Pooled(super::pool::Connection),
}

impl Lease<'_> {
    /// The session to run on, and whether the boot transaction is open on it.
    fn held(&mut self) -> (&mut super::pool::Held, bool) {
        match self {
            Lease::Boot(b) => {
                let active = b.active;
                (&mut b.held, active)
            }
            Lease::Pooled(c) => (&mut **c, false),
        }
    }

    /// A session whose request failed is closed rather than returned to the pool: the failure may have been the
    /// connection's (the server restarted, the socket dropped).
    fn finish<T>(self, result: &Result<T, String>) {
        if let (Lease::Pooled(c), Err(_)) = (self, result) {
            let _ = super::pool::Connection::take(c);
        }
    }
}

fn sql_error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A statement's parameter, typed by its column's kind (a NULL needs its type).
#[derive(Debug, Clone, PartialEq)]
enum Param {
    Null(Kind),
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
}

/// Runs `sql` with `params`, as the driver takes them.
fn with_params<T>(params: &[Param], f: impl FnOnce(&[&dyn ToDbValue]) -> T) -> T {
    let boxed: Vec<Box<dyn ToDbValue>> = params
        .iter()
        .map(|p| -> Box<dyn ToDbValue> {
            match p {
                Param::Null(Kind::Bool) => Box::new(Option::<bool>::None),
                Param::Null(Kind::Int | Kind::Flag) => Box::new(Option::<i64>::None),
                Param::Null(Kind::Decimal) => Box::new(Option::<f64>::None),
                Param::Null(Kind::Bytes | Kind::Blob) => Box::new(Option::<Vec<u8>>::None),
                Param::Null(_) => Box::new(Option::<String>::None),
                Param::Bool(b) => Box::new(*b),
                Param::Int(i) => Box::new(*i),
                Param::Bytes(b) => Box::new(b.clone()),
                Param::Text(t) => Box::new(t.clone()),
            }
        })
        .collect();
    let refs: Vec<&dyn ToDbValue> = boxed.iter().map(|b| b.as_ref()).collect();
    f(&refs)
}

impl Store {
    /// Connects to `ds` and reads the schema's columns (the schema exists: `oracle::bootstrap` ran first).
    pub(crate) async fn open(ds: &Datasource) -> Result<Store, Failure> {
        let ds = ds.clone();
        let kept = ds.clone();
        tokio::task::spawn_blocking(move || {
            let conn = super::connect::open_blocking(&ds)?;
            let failed = |e: oracledb::Error| super::init::sql_failure(&e);
            let cursor = conn
                .query(
                    "SELECT table_name, column_name, data_type, data_precision, data_scale FROM user_tab_cols \
                     WHERE hidden_column = 'NO' AND table_name IN (SELECT table_name FROM user_tables WHERE dropped = 'NO') \
                     ORDER BY table_name, column_id",
                    &[],
                )
                .map_err(failed)?;
            let mut tables: HashMap<String, TableInfo> = HashMap::new();
            for row in cursor {
                let row = row.map_err(failed)?;
                let (table, column, data_type): (String, String, String) = (
                    row.get(0).map_err(failed)?,
                    row.get(1).map_err(failed)?,
                    row.get(2).map_err(failed)?,
                );
                let precision: Option<i64> = row.get(3).map_err(failed)?;
                let scale: Option<i64> = row.get(4).map_err(failed)?;
                tables
                    .entry(table.to_ascii_lowercase())
                    .or_insert_with(|| TableInfo {
                        name: table.clone(),
                        columns: Vec::new(),
                    })
                    .columns
                    .push(Column {
                        name: column,
                        kind: kind(&data_type, precision, scale),
                    });
            }
            Ok(Store {
                ds: kept,
                tables: Arc::new(tables),
                boot: tokio::sync::Mutex::new(Boot {
                    held: super::pool::Held::new(conn),
                    active: false,
                }),
            })
        })
        .await
        .map_err(|e| Failure(vec![e.to_string()]))?
    }

    /// The session for one request: the boot connection while the boot transaction is open (or no pool is installed),
    /// else one from the pool.
    async fn lease(&self) -> Result<Lease<'_>, String> {
        let boot = self.boot.lock().await;
        if boot.active {
            return Ok(Lease::Boot(boot));
        }
        match super::pool::installed() {
            Some(pool) => {
                drop(boot);
                super::pool::get(pool).await.map(Lease::Pooled)
            }
            None => Ok(Lease::Boot(boot)),
        }
    }

    /// Runs `job` on a blocking thread with a session of its own for the request.
    async fn with<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Session<'_>) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let mut lease = self.lease().await?;
        let tables = self.tables.clone();
        let (held, boot) = lease.held();
        let out = held
            .run(move |conn| {
                job(&mut Session {
                    conn,
                    tables: &tables,
                    boot,
                })
            })
            .await;
        let result = out.unwrap_or_else(|| Err("the session was lost".to_owned()));
        lease.finish(&result);
        result
    }

    /// The schema (the connected user, upper case) that Oracle's messages qualify tables and constraints with.
    pub(crate) fn schema(&self) -> String {
        super::init::schema_of(&self.ds)
    }

    /// `dbLock.waitForLock(KEYCLOAK_BOOT)` (`KeycloakApplication.java:83-91`): the lock row on a connection of its own,
    /// released by committing ([`super::init::Lock::release_async`]).
    pub(crate) async fn boot_lock(&self) -> Result<super::init::Lock, Failure> {
        let ds = self.ds.clone();
        tokio::task::spawn_blocking(move || {
            super::init::Lock::acquire_namespace(&ds, crate::storage::postgres::KEYCLOAK_BOOT_LOCK)
        })
        .await
        .map_err(|e| Failure(vec![e.to_string()]))?
    }

    // The public methods box their bodies: the callers (`store::Backend::select` and the model reads) are awaited from
    // hundreds of call sites whose debug frames add up, and a Pin<Box<..>> costs them a pointer (1329, 1344).
    pub(crate) async fn realm_exists(&self, name: &str) -> Result<bool, String> {
        Box::pin(self.realm_exists_inner(name)).await
    }

    pub(crate) async fn select(&self, table: &str, key: &[(&str, Value)]) -> Result<Table, String> {
        Box::pin(self.select_inner(table, key)).await
    }

    pub(crate) async fn load(&self, names: &[&str]) -> Result<Tables, String> {
        Box::pin(self.load_inner(names)).await
    }

    pub(crate) async fn sort_order(&self, keys: &[Vec<&str>]) -> Result<Vec<usize>, String> {
        Box::pin(self.sort_order_inner(keys)).await
    }

    pub(crate) async fn load_realms(
        &self,
        ids: &[&str],
        master: bool,
    ) -> Result<(Vec<String>, Tables), String> {
        Box::pin(self.load_realms_inner(ids, master)).await
    }

    pub(crate) async fn execute(
        &self,
        tables: Option<&Tables>,
        writes: &[Write],
    ) -> Result<(), String> {
        Box::pin(self.execute_inner(tables, writes)).await
    }

    /// Whether a realm named `name` exists.
    async fn realm_exists_inner(&self, name: &str) -> Result<bool, String> {
        let name = name.to_owned();
        self.with(move |s| {
            let params = [Param::Text(name)];
            let sql = "SELECT ID FROM REALM WHERE NAME = :1";
            crate::logging::sql_statement(|| sql.to_owned());
            let cursor = with_params(&params, |p| s.conn.query(sql, p)).map_err(sql_error)?;
            let mut found = false;
            for row in cursor {
                row.map_err(sql_error)?;
                found = true;
            }
            Ok(found)
        })
        .await
    }

    /// The rows of `table` whose columns equal `key`, in the order the table's scan returns them, typed for the read model; no
    /// columns and no rows for a table the database lacks.
    async fn select_inner(&self, table: &str, key: &[(&str, Value)]) -> Result<Table, String> {
        let table = table.to_owned();
        let key: Vec<(String, Value)> = key
            .iter()
            .map(|(c, v)| ((*c).to_owned(), v.clone()))
            .collect();
        self.with(move |s| {
            let Some(info) = s.tables.get(&table.to_ascii_lowercase()).cloned() else {
                return Ok(empty(&table));
            };
            let mut params = Vec::new();
            let condition = s.condition(&table, &key, &mut params)?;
            s.read(&table, &info, condition, params)
        })
        .await
    }

    /// The tables `names`, whole, values typed for the read model, rows in `ROWID` order ([`PHYSICAL_ORDER`]).
    async fn load_inner(&self, names: &[&str]) -> Result<Tables, String> {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        self.with(move |s| {
            let mut out = Vec::with_capacity(names.len());
            for name in &names {
                let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                    out.push(empty(name));
                    continue;
                };
                let mut table = s.read(name, &info, PHYSICAL_ORDER.to_owned(), Vec::new())?;
                if table.name == "realm" {
                    let scan = s.realm_scan()?;
                    order_by_scan(&mut table, &scan);
                }
                out.push(table);
            }
            Ok(Tables(out))
        })
        .await
    }

    /// The rows the models of the realms `ids` (and master's with `master`) are built from, plus every realm's id in the
    /// order of `select realm.id from RealmEntity realm` (see [`Session::realm_scan`]): the scoped counterpart of
    /// [`Self::load`], as `storage::mssql::store::Store::load_realms`. Each table is read through the owner
    /// columns of its rows (`scope`); the rows are in `ROWID` order, as `load` returns them.
    async fn load_realms_inner(
        &self,
        ids: &[&str],
        master: bool,
    ) -> Result<(Vec<String>, Tables), String> {
        let wanted: Vec<String> = ids.iter().map(|i| (*i).to_owned()).collect();
        let loaded = self
            .with(move |s| {
                let order = s.realm_scan()?;
                let mut wanted = wanted;
                if master
                    && let Some(id) = s.master_realm_id()?
                    && !wanted.contains(&id)
                {
                    wanted.push(id);
                }
                // Nothing to restrict by, more ids than an `IN` list takes, or an id that is no plain identifier: the whole
                // tables (the ids are inlined as literals, so only a safe alphabet is).
                if wanted.is_empty()
                    || wanted.len() > MAX_SCOPED_REALMS
                    || !wanted.iter().all(|i| safe_id(i))
                {
                    return Ok((order, None));
                }
                let list = wanted
                    .iter()
                    .map(|i| format!("'{i}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut out = Vec::with_capacity(crate::realm::MODEL_TABLES.len());
                for name in crate::realm::MODEL_TABLES {
                    let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                        out.push(empty(name));
                        continue;
                    };
                    let (prefix, predicate) = scope(name, &list);
                    let mut table = s.read_with(
                        &prefix,
                        name,
                        &info,
                        format!(" WHERE {predicate}{PHYSICAL_ORDER}"),
                        Vec::new(),
                    )?;
                    if table.name == "realm" {
                        order_by_scan(&mut table, &order);
                    }
                    out.push(table);
                }
                Ok((order, Some(Tables(out))))
            })
            .await?;
        match loaded {
            (order, Some(tables)) => Ok((order, tables)),
            (order, None) => Ok((order, self.load(&crate::realm::MODEL_TABLES).await?)),
        }
    }

    /// Commits `tables` (whole tables of rows) and then `writes` as one unit. Inside the boot transaction the unit is a
    /// savepoint.
    async fn execute_inner(&self, tables: Option<&Tables>, writes: &[Write]) -> Result<(), String> {
        let tables = tables.cloned();
        let writes = writes.to_vec();
        self.with(move |s| {
            if s.boot {
                s.run("SAVEPOINT keyclaw_write".to_owned(), Vec::new())?;
            }
            let done = (|| {
                if let Some(tables) = &tables {
                    s.insert_rows(tables)?;
                }
                for w in &writes {
                    s.apply(w)?;
                }
                Ok::<(), String>(())
            })();
            // The outer error is the session's (its commit or rollback failed: the pool closes it), the inner one the
            // request's own, after a clean rollback.
            match (done, s.boot) {
                (Ok(()), false) => s.conn.commit().map(|()| Ok(())).map_err(sql_error),
                (Ok(()), true) => Ok(Ok(())),
                (Err(e), false) => match s.conn.rollback() {
                    Ok(()) => Ok(Err(e)),
                    Err(_) => Err(e),
                },
                (Err(e), true) => {
                    let _ = s.run("ROLLBACK TO SAVEPOINT keyclaw_write".to_owned(), Vec::new());
                    Ok(Err(e))
                }
            }
        })
        .await
        .and_then(|done| done)
    }

    /// The positions of `keys` (each one or more texts) sorted ascending as `ORDER BY a, b` sorts them in the database
    /// (`NLS_SORT`/`NLS_COMP` of the session, `BINARY` unless the server says otherwise), equal keys keeping their order.
    /// The keys travel as one JSON array read by `JSON_TABLE` as `NVARCHAR2`, the type of Keycloak's string columns.
    async fn sort_order_inner(&self, keys: &[Vec<&str>]) -> Result<Vec<usize>, String> {
        let width = keys.first().map_or(0, Vec::len);
        if keys.len() < 2 || width == 0 {
            return Ok((0..keys.len()).collect());
        }
        let sql = sort_sql(width);
        let json = serde_json::to_string(keys).map_err(|e| e.to_string())?;
        self.with(move |s| {
            crate::logging::sql_statement(|| sql.clone());
            let params = [Param::Text(json)];
            let cursor = with_params(&params, |p| s.conn.query(&sql, p)).map_err(sql_error)?;
            let mut order = Vec::new();
            for row in cursor {
                let i: i64 = row.map_err(sql_error)?.get(0).map_err(sql_error)?;
                order.push(i as usize - 1);
            }
            Ok(order)
        })
        .await
    }

    /// Opens a new install's boot transaction (see `storage::h2::Store::begin_boot`): Oracle's transaction begins with
    /// the first statement, so this only marks it.
    pub(crate) async fn begin_boot(&self) -> Result<(), String> {
        self.boot.lock().await.active = true;
        Ok(())
    }

    /// Ends the boot transaction with `end` (`COMMIT` or `ROLLBACK`); nothing when none is open.
    pub(crate) async fn end_boot(&self, end: &str) -> Result<(), String> {
        let commit = end.eq_ignore_ascii_case("COMMIT");
        let mut boot = self.boot.lock().await;
        if !std::mem::take(&mut boot.active) {
            return Ok(());
        }
        boot.held
            .run(move |conn| {
                if commit {
                    conn.commit().map_err(sql_error)
                } else {
                    conn.rollback().map_err(sql_error)
                }
            })
            .await
            .unwrap_or_else(|| Err("the session was lost".to_owned()))
    }
}

fn empty(table: &str) -> Table {
    Table {
        name: table.to_owned(),
        columns: Vec::new(),
        rows: Vec::new(),
    }
}

impl Session<'_> {
    fn column(&self, table: &str, column: &str) -> Result<(&TableInfo, &Column), String> {
        let t = self
            .tables
            .get(&table.to_ascii_lowercase())
            .ok_or_else(|| format!("ORA-00942: table or view \"{table}\" does not exist"))?;
        let c = t
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(column))
            .ok_or_else(|| format!("ORA-00904: \"{column}\": invalid identifier"))?;
        Ok((t, c))
    }

    fn table_name(&self, table: &str) -> Result<String, String> {
        self.tables
            .get(&table.to_ascii_lowercase())
            .map(|t| quoted(&t.name))
            .ok_or_else(|| format!("ORA-00942: table or view \"{table}\" does not exist"))
    }

    /// `column = :n` terms for `key`, their parameters appended to `params`.
    fn condition(
        &self,
        table: &str,
        key: &[(String, Value)],
        params: &mut Vec<Param>,
    ) -> Result<String, String> {
        let mut sql = String::new();
        for (i, (c, v)) in key.iter().enumerate() {
            let (_, col) = self.column(table, c)?;
            sql.push_str(if i == 0 { " WHERE " } else { " AND " });
            if col.kind == Kind::Clob {
                // A LOB cannot be a comparison key (ORA-22848), and Oracle stores an empty string as NULL
                // (`DELETE FROM CLIENT_ATTRIBUTES WHERE.. AND VALUE = :3` of an attribute removal).
                if matches!(v, Value::Null) || matches!(v, Value::String(s) if s.is_empty()) {
                    sql.push_str(&format!("{} IS NULL", quoted(&col.name)));
                } else {
                    params.push(bind(col.kind, v)?);
                    sql.push_str(&format!(
                        "DBMS_LOB.COMPARE({}, :{}) = 0",
                        quoted(&col.name),
                        params.len()
                    ));
                }
                continue;
            }
            params.push(bind(col.kind, v)?);
            sql.push_str(&format!(
                "{} = {}",
                quoted(&col.name),
                placeholder(col.kind, params.len())
            ));
        }
        Ok(sql)
    }

    /// `table`'s rows matching `condition`, typed for the read model under lower-case column names.
    fn read(
        &mut self,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<Param>,
    ) -> Result<Table, String> {
        self.read_with("", table, info, condition, params)
    }

    /// [`Self::read`] behind a `WITH` clause `prefix` (empty when none).
    fn read_with(
        &mut self,
        prefix: &str,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<Param>,
    ) -> Result<Table, String> {
        let mut select: Vec<String> = info.columns.iter().map(select_expression).collect();
        // The row's address and the lengths of its LOBs: the cells longer than the head are read again whole.
        let lobs: Vec<usize> = (0..info.columns.len())
            .filter(|&i| matches!(info.columns[i].kind, Kind::Clob | Kind::Blob))
            .collect();
        let width = info.columns.len();
        if !lobs.is_empty() {
            select.push("ROWIDTOCHAR(ROWID)".to_owned());
            for &i in &lobs {
                select.push(format!(
                    "DBMS_LOB.GETLENGTH({})",
                    quoted(&info.columns[i].name)
                ));
            }
        }
        let sql = format!(
            "{prefix}SELECT {} FROM {}{condition}",
            select.join(", "),
            quoted(&info.name)
        );
        crate::logging::sql_statement(|| sql.clone());
        let cursor = with_params(&params, |p| self.conn.query(&sql, p)).map_err(sql_error)?;
        let mut rows = Vec::new();
        let mut long: Vec<(usize, usize, String)> = Vec::new();
        for row in cursor {
            let row = row.map_err(sql_error)?;
            let mut values = Vec::with_capacity(width);
            for (i, c) in info.columns.iter().enumerate() {
                let v: Option<String> = row.get(i).map_err(sql_error)?;
                values.push(typed(v.as_deref(), c.kind));
            }
            for (n, &i) in lobs.iter().enumerate() {
                let length: Option<i64> = row.get(width + 1 + n).map_err(sql_error)?;
                let head = if info.columns[i].kind == Kind::Clob {
                    CLOB_HEAD
                } else {
                    BLOB_HEAD
                };
                if length.is_some_and(|l| l as usize > head) {
                    let rowid: String = row.get(width).map_err(sql_error)?;
                    long.push((rows.len(), i, rowid));
                }
            }
            rows.push(values);
        }
        for (r, i, rowid) in long {
            let c = &info.columns[i];
            rows[r][i] = self.whole_lob(&info.name, c, &rowid)?;
        }
        Ok(Table {
            name: table.to_ascii_lowercase(),
            columns: info
                .columns
                .iter()
                .map(|c| c.name.to_ascii_lowercase())
                .collect(),
            rows,
        })
    }

    /// The whole value of a LOB cell: the driver fetches a `CLOB` as text and a `BLOB` as bytes in one piece.
    fn whole_lob(&mut self, table: &str, column: &Column, rowid: &str) -> Result<Value, String> {
        let sql = format!(
            "SELECT {} FROM {} WHERE ROWID = CHARTOROWID(:1)",
            quoted(&column.name),
            quoted(table)
        );
        crate::logging::sql_statement(|| sql.clone());
        let params = [Param::Text(rowid.to_owned())];
        let cursor = with_params(&params, |p| self.conn.query(&sql, p)).map_err(sql_error)?;
        if let Some(row) = cursor.into_iter().next() {
            let row = row.map_err(sql_error)?;
            return Ok(if column.kind == Kind::Clob {
                row.get::<Option<String>>(0)
                    .map_err(sql_error)?
                    .map_or(Value::Null, Value::String)
            } else {
                row.get::<Option<Vec<u8>>>(0)
                    .map_err(sql_error)?
                    .map_or(Value::Null, |b| {
                        Value::String(format!("\\x{}", hex::encode(b)))
                    })
            });
        }
        Ok(Value::Null)
    }

    /// The realm ids in the order `select realm.id from RealmEntity realm` returns them (`getRealmsStream`, no `ORDER BY`,
    /// the order of `GET /admin/realms`): the order is the database's plan, so the same statement is asked here
    /// (`tests/oracle/order.golden.json`).
    fn realm_scan(&mut self) -> Result<Vec<String>, String> {
        self.texts("SELECT ID FROM REALM")
    }

    /// The id of the realm named `master`, when it exists.
    fn master_realm_id(&mut self) -> Result<Option<String>, String> {
        Ok(self
            .texts("SELECT ID FROM REALM WHERE NAME = 'master'")?
            .into_iter()
            .next())
    }

    fn texts(&mut self, sql: &str) -> Result<Vec<String>, String> {
        crate::logging::sql_statement(|| sql.to_owned());
        let cursor = self.conn.query(sql, &[]).map_err(sql_error)?;
        let mut out = Vec::new();
        for row in cursor {
            let v: Option<String> = row.map_err(sql_error)?.get(0).map_err(sql_error)?;
            out.extend(v);
        }
        Ok(out)
    }

    fn run(&mut self, sql: String, params: Vec<Param>) -> Result<(), String> {
        crate::logging::sql_statement(|| sql.clone());
        with_params(&params, |p| self.conn.execute(&sql, p))
            .map(|_| ())
            .map_err(sql_error)
    }

    fn insert(&mut self, table: &str, values: &[(&str, &Value)]) -> Result<(), String> {
        let mut columns = Vec::with_capacity(values.len());
        let mut params = Vec::with_capacity(values.len());
        let mut marks = Vec::with_capacity(values.len());
        for (c, v) in values {
            let (_, col) = self.column(table, c)?;
            columns.push(quoted(&col.name));
            params.push(bind(col.kind, v)?);
            marks.push(placeholder(col.kind, params.len()));
        }
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            self.table_name(table)?,
            columns.join(", "),
            marks.join(", ")
        );
        self.run(sql, params)
    }

    /// The rows of whole tables, several to a statement (`INSERT ALL`, at most 500 rows and 1000 parameters): one round trip
    /// carries many rows, which the master realm's thousand rows need on a remote server.
    fn insert_rows(&mut self, tables: &Tables) -> Result<(), String> {
        for t in &tables.0 {
            let Some(first) = t.rows.first() else {
                continue;
            };
            let width = first.len().max(1);
            let mut columns = Vec::with_capacity(t.columns.len());
            let mut kinds = Vec::with_capacity(t.columns.len());
            for c in &t.columns {
                let (_, col) = self.column(&t.name, c)?;
                columns.push(quoted(&col.name));
                kinds.push(col.kind);
            }
            let per_statement = (1000 / width).clamp(1, 500);
            let table = self.table_name(&t.name)?;
            let columns = columns.join(", ");
            for chunk in t.rows.chunks(per_statement) {
                let mut params = Vec::with_capacity(chunk.len() * width);
                let mut groups = Vec::with_capacity(chunk.len());
                for row in chunk {
                    let mut marks = Vec::with_capacity(width);
                    for (kind, v) in kinds.iter().zip(row) {
                        params.push(bind(*kind, v)?);
                        marks.push(placeholder(*kind, params.len()));
                    }
                    groups.push(format!(
                        "INTO {table} ({columns}) VALUES ({})",
                        marks.join(", ")
                    ));
                }
                let sql = if groups.len() == 1 {
                    groups[0].replacen("INTO", "INSERT INTO", 1)
                } else {
                    format!("INSERT ALL {} SELECT 1 FROM DUAL", groups.join(" "))
                };
                self.run(sql, params)?;
            }
        }
        Ok(())
    }

    fn apply(&mut self, w: &Write) -> Result<(), String> {
        match w {
            Write::Insert { table, values } => {
                let values: Vec<(&str, &Value)> = values.iter().map(|(c, v)| (*c, v)).collect();
                self.insert(table, &values)
            }
            Write::Update { table, key, set } => {
                let mut params = Vec::new();
                let mut assignments = Vec::new();
                for (c, v) in set {
                    let (_, col) = self.column(table, c)?;
                    params.push(bind(col.kind, v)?);
                    assignments.push(format!(
                        "{} = {}",
                        quoted(&col.name),
                        placeholder(col.kind, params.len())
                    ));
                }
                let key: Vec<(String, Value)> = key
                    .iter()
                    .map(|(c, v)| ((*c).to_owned(), v.clone()))
                    .collect();
                let condition = self.condition(table, &key, &mut params)?;
                let sql = format!(
                    "UPDATE {} SET {}{condition}",
                    self.table_name(table)?,
                    assignments.join(", ")
                );
                self.run(sql, params)
            }
            Write::Delete { table, key } => {
                let mut params = Vec::new();
                let key: Vec<(String, Value)> = key
                    .iter()
                    .map(|(c, v)| ((*c).to_owned(), v.clone()))
                    .collect();
                let condition = self.condition(table, &key, &mut params)?;
                let sql = format!("DELETE FROM {}{condition}", self.table_name(table)?);
                self.run(sql, params)
            }
            Write::DeleteIn {
                table,
                column,
                values,
            } => {
                let (_, col) = self.column(table, column)?;
                let (name, kind) = (quoted(&col.name), col.kind);
                let table = self.table_name(table)?;
                // At most 1000 expressions in an IN list.
                for chunk in values.chunks(1000) {
                    let params = chunk
                        .iter()
                        .map(|v| bind(kind, &Value::String(v.clone())))
                        .collect::<Result<Vec<_>, _>>()?;
                    let marks: Vec<String> = (1..=chunk.len()).map(|i| format!(":{i}")).collect();
                    let sql = format!("DELETE FROM {table} WHERE {name} IN ({})", marks.join(", "));
                    self.run(sql, params)?;
                }
                Ok(())
            }
        }
    }
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The bind variable of parameter `n` for a column of `kind`.
fn placeholder(kind: Kind, n: usize) -> String {
    match kind {
        Kind::DateTime => format!("TO_TIMESTAMP(:{n}, 'YYYY-MM-DD\"T\"HH24:MI:SS.FF')"),
        _ => format!(":{n}"),
    }
}

/// A cell as the read model takes it (the server printed it as text by its kind, see [`select_expression`]).
fn typed(v: Option<&str>, kind: Kind) -> Value {
    let Some(v) = v else {
        return Value::Null;
    };
    match kind {
        Kind::Bytes | Kind::Blob => Value::String(format!("\\x{v}")),
        Kind::Bool | Kind::Flag => Value::Bool(matches!(v, "1") || v.eq_ignore_ascii_case("true")),
        Kind::Int => v
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(v.to_owned())),
        Kind::Decimal => v
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(v.to_owned())),
        Kind::DateTime | Kind::Text | Kind::Clob => Value::String(v.to_owned()),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// A read-model value as a parameter of a column of `kind` (`json_populate_record`'s conversions).
fn bind(kind: Kind, v: &Value) -> Result<Param, String> {
    let truth = |v: &Value| match v {
        Value::Bool(b) => *b,
        other => matches!(text(other).as_str(), "true" | "t" | "1"),
    };
    Ok(match (kind, v) {
        (_, Value::Null) => Param::Null(kind),
        (Kind::Bool, v) => Param::Bool(truth(v)),
        (Kind::Flag, v) => Param::Int(i64::from(truth(v))),
        (Kind::Int, Value::Number(n)) if n.as_i64().is_some() => Param::Int(n.as_i64().unwrap()),
        (Kind::Int, Value::String(s)) if s.parse::<i64>().is_ok() => Param::Int(s.parse().unwrap()),
        (Kind::Bytes | Kind::Blob, Value::String(s)) => Param::Bytes(
            s.strip_prefix("\\x")
                .and_then(|h| hex::decode(h).ok())
                .ok_or("not a binary value")?,
        ),
        (_, other) => Param::Text(text(other)),
    })
}

/// More realms than this are loaded from the whole tables (an `IN` list takes 1000 expressions at most).
const MAX_SCOPED_REALMS: usize = 1000;

/// The order of the model loads' rows, whole ([`Store::load`]) and scoped ([`Store::load_realms`]): the rows' addresses,
/// as PostgreSQL's `ORDER BY ctid` (`storage::postgres::model`). Without it each read answers in the order of its plan: a
/// realm's `CLIENT` rows came back by client id (an index) on the reload that created the realm and in insertion order (a
/// scan) on the next one, so the clients kept from the first build differed from the second build's and the debug check in
/// `realm::patch` failed. A full scan of a heap table reads its blocks in address order within each extent,
/// so `ROWID` order is the scan order of a table that one extent or ascending extents hold.
const PHYSICAL_ORDER: &str = " ORDER BY ROWID";

/// Realm ids are inlined into the scoped statements: only a plain identifier alphabet is (UUIDs and the ids the admin API
/// accepts), anything else reads the whole tables.
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The `WITH` clause (empty when none) and the `WHERE` predicate selecting the rows of model table `table` that the
/// models of the realms in `r` (a list of literals) are built from: every table is keyed by an owner, directly or through
/// the ids of its parents (`realm::Realm::build` reads nothing else), as `storage::mssql::store::scope`. The groups are the
/// default groups and their ancestors (a recursive `WITH`, which Oracle takes without `RECURSIVE`, naming its columns).
fn scope(table: &str, r: &str) -> (String, String) {
    let realm = format!("REALM_ID IN ({r})");
    let clients = format!("(SELECT ID FROM CLIENT WHERE {realm})");
    let scopes = format!("(SELECT ID FROM CLIENT_SCOPE WHERE {realm})");
    let components = format!("(SELECT ID FROM COMPONENT WHERE {realm})");
    let mappers = format!(
        "(SELECT ID FROM PROTOCOL_MAPPER WHERE CLIENT_ID IN {clients} OR CLIENT_SCOPE_ID IN {scopes})"
    );
    let roles = format!(
        "(SELECT ID FROM KEYCLOAK_ROLE WHERE CLIENT IN {clients} OR (CLIENT IS NULL AND {realm}))"
    );
    let flows = format!("(SELECT ID FROM AUTHENTICATION_FLOW WHERE {realm})");
    let providers = format!("(SELECT INTERNAL_ID FROM IDENTITY_PROVIDER WHERE {realm})");
    let idp_mappers = format!("(SELECT ID FROM IDENTITY_PROVIDER_MAPPER WHERE {realm})");
    let none = String::new();
    match table {
        "realm" => (none, format!("ID IN ({r})")),
        "realm_attribute"
        | "component"
        | "client_scope"
        | "client"
        | "required_action_provider"
        | "authentication_flow"
        | "realm_events_listeners"
        | "realm_enabled_event_types"
        | "realm_required_credential"
        | "realm_smtp_config"
        | "realm_supported_locales"
        | "realm_default_groups"
        | "identity_provider"
        | "identity_provider_mapper" => (none, realm),
        "component_config" => (none, format!("COMPONENT_ID IN {components}")),
        "client_scope_attributes" | "client_scope_role_mapping" => {
            (none, format!("SCOPE_ID IN {scopes}"))
        }
        "client_attributes"
        | "client_auth_flow_bindings"
        | "web_origins"
        | "redirect_uris"
        | "client_scope_client"
        | "scope_mapping" => (none, format!("CLIENT_ID IN {clients}")),
        "protocol_mapper" => (
            none,
            format!("CLIENT_ID IN {clients} OR CLIENT_SCOPE_ID IN {scopes}"),
        ),
        "protocol_mapper_config" => (none, format!("PROTOCOL_MAPPER_ID IN {mappers}")),
        "keycloak_role" => (
            none,
            format!("CLIENT IN {clients} OR (CLIENT IS NULL AND {realm})"),
        ),
        "composite_role" => (none, format!("COMPOSITE IN {roles}")),
        "authentication_execution" => (none, format!("FLOW_ID IN {flows}")),
        "keycloak_group" => (
            format!(
                "WITH grs (ID, PARENT_GROUP) AS (SELECT ID, PARENT_GROUP FROM KEYCLOAK_GROUP WHERE ID IN \
                 (SELECT GROUP_ID FROM REALM_DEFAULT_GROUPS WHERE {realm}) \
                 UNION ALL SELECT g.ID, g.PARENT_GROUP FROM KEYCLOAK_GROUP g JOIN grs ON g.ID = grs.PARENT_GROUP) "
            ),
            "ID IN (SELECT ID FROM grs)".to_owned(),
        ),
        "identity_provider_config" => (none, format!("IDENTITY_PROVIDER_ID IN {providers}")),
        "idp_mapper_config" => (none, format!("IDP_MAPPER_ID IN {idp_mappers}")),
        other => panic!("model table {other} has no realm scope"),
    }
}

/// Puts the rows of the `realm` table in the order of `scan` (their ids); a row the scan does not name (created in
/// between) keeps its place after the others.
fn order_by_scan(table: &mut Table, scan: &[String]) {
    let id = table.column("id");
    let position: HashMap<&str, usize> = scan
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_str(), i))
        .collect();
    table.rows.sort_by_key(|r| {
        r[id]
            .as_str()
            .and_then(|i| position.get(i).copied())
            .unwrap_or(usize::MAX)
    });
}

/// The statement ordering a JSON array of `width`-text keys (bound as `:1`): the 1-based positions in `ORDER BY` order.
fn sort_sql(width: usize) -> String {
    let columns: Vec<String> = (0..width)
        .map(|i| format!("k{i} NVARCHAR2(1000) PATH '$[{i}]'"))
        .collect();
    let order: Vec<String> = (0..width).map(|i| format!("k{i}")).collect();
    format!(
        "SELECT i FROM JSON_TABLE(:1, '$[*]' COLUMNS (i FOR ORDINALITY, {})) ORDER BY {}, i",
        columns.join(", "),
        order.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_by_oracle_name() {
        assert_eq!(kind("BOOLEAN", None, None), Kind::Bool);
        assert_eq!(kind("NUMBER", Some(1), Some(0)), Kind::Flag);
        assert_eq!(kind("NUMBER", Some(38), Some(0)), Kind::Int);
        assert_eq!(kind("NUMBER", None, Some(0)), Kind::Int);
        assert_eq!(kind("NUMBER", None, None), Kind::Int);
        assert_eq!(kind("NUMBER", Some(10), Some(2)), Kind::Decimal);
        assert_eq!(kind("RAW", None, None), Kind::Bytes);
        assert_eq!(kind("NCLOB", None, None), Kind::Clob);
        assert_eq!(kind("TIMESTAMP(6)", None, None), Kind::DateTime);
        assert_eq!(kind("NVARCHAR2", None, None), Kind::Text);
    }

    #[test]
    fn values_cross_as_the_read_model_types_them() {
        assert_eq!(typed(Some("1"), Kind::Bool), Value::Bool(true));
        assert_eq!(typed(Some("0"), Kind::Flag), Value::Bool(false));
        assert_eq!(typed(Some("42"), Kind::Int), Value::from(42));
        assert_eq!(typed(Some("ab01"), Kind::Bytes), Value::from("\\xab01"));
        assert_eq!(typed(None, Kind::Text), Value::Null);
        assert_eq!(
            bind(Kind::Bool, &Value::Bool(true)).unwrap(),
            Param::Bool(true)
        );
        assert_eq!(bind(Kind::Flag, &Value::Bool(true)).unwrap(), Param::Int(1));
        assert_eq!(bind(Kind::Int, &Value::from("7")).unwrap(), Param::Int(7));
        assert_eq!(
            bind(Kind::Bytes, &Value::from("\\xab01")).unwrap(),
            Param::Bytes(vec![0xab, 0x01])
        );
        assert_eq!(
            bind(Kind::Bytes, &Value::Null).unwrap(),
            Param::Null(Kind::Bytes)
        );
        assert!(bind(Kind::Bytes, &Value::from("plain")).is_err());
    }

    #[test]
    fn lobs_are_read_in_heads_that_fit_a_sql_result() {
        let clob = Column {
            name: "VALUE".into(),
            kind: Kind::Clob,
        };
        assert_eq!(
            select_expression(&clob),
            "DBMS_LOB.SUBSTR(\"VALUE\", 1000, 1)"
        );
        // 1000 characters of 4 bytes, and 2000 bytes as 4000 hex digits: both inside the 4000 bytes of a SQL result
        assert!(CLOB_HEAD * 4 <= 4000);
        assert!(BLOB_HEAD * 2 <= 4000);
        // a LOB's cells past the head are the whole value as the driver returns it
        assert_eq!(typed(Some("é"), Kind::Clob), Value::from("é"));
    }

    #[test]
    fn names_are_double_quoted() {
        assert_eq!(quoted("REALM"), "\"REALM\"");
        assert_eq!(quoted("a\"b"), "\"a\"\"b\"");
        assert_eq!(placeholder(Kind::Text, 3), ":3");
    }

    #[test]
    fn realm_rows_follow_the_scan_of_the_id_select() {
        let mut table = Table {
            name: "realm".into(),
            columns: vec!["id".into(), "name".into()],
            rows: ["a", "b", "c", "d"]
                .iter()
                .map(|i| vec![Value::from(*i), Value::from(i.to_uppercase())])
                .collect(),
        };
        // `d` is not in the scan (created in between): it comes last.
        order_by_scan(&mut table, &["c".into(), "a".into(), "b".into()]);
        let ids: Vec<&str> = table.rows.iter().map(|r| r[0].as_str().unwrap()).collect();
        assert_eq!(ids, ["c", "a", "b", "d"]);
    }

    #[test]
    fn every_model_table_has_a_realm_scope() {
        for t in crate::realm::MODEL_TABLES {
            let (_, predicate) = scope(t, "'r'");
            assert!(
                predicate.contains("'r'") || t == "keycloak_group",
                "{t}: {predicate}"
            );
        }
    }

    #[test]
    fn only_plain_ids_are_inlined() {
        assert!(safe_id("ffffffff-ffff-4fff-bfff-000000000001"));
        assert!(safe_id("my_realm.1"));
        assert!(!safe_id("o'brien"));
        assert!(!safe_id(""));
    }

    #[test]
    fn keys_sort_in_the_database_by_every_column() {
        let sql = sort_sql(2);
        assert!(sql.contains("k0 NVARCHAR2(1000) PATH '$[0]'"), "{sql}");
        assert!(sql.ends_with("ORDER BY k0, k1, i"), "{sql}");
    }
}
