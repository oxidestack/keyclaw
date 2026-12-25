//! The MariaDB/MySQL adapter of the database-read store (`store::Database::MySql`): every read is a query, every request's writes commit in one transaction, the realm models are
//! reloaded from the model tables, as on PostgreSQL. Two nodes on one database read each other's rows.
//!
//! The dialect lives here only: backtick-quoted upper-case names, `?` parameters, `tinyint` booleans, `binary` and
//! `tinyblob` bytes. Values are given to and taken from the read model as PostgreSQL's `json_agg` types them
//! (booleans, numbers, text, `\x<hex>` for bytes, ISO timestamps), the contract `storage::h2` honours too.

use std::collections::HashMap;

use mysql_async::prelude::Queryable;
use serde_json::Value;

use super::url::Datasource;
use crate::realm::{Table, Tables};
use crate::storage::postgres::Failure;
use crate::store::Write;

/// How a column's values cross between the database and the read model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Bool,
    Int,
    Decimal,
    Bytes,
    DateTime,
    Text,
}

/// The `tinyint` columns of Keycloak's schema that hold numbers, not booleans (Liquibase `TINYINT`,
/// `jpa-changelog-21.1.0.xml` `21.1.0-19404`): on MySQL 8.4 both print as `tinyint`, so the type alone cannot tell.
const TINYINT_NUMBERS: [(&str, &str); 4] = [
    ("RESOURCE_SERVER", "POLICY_ENFORCE_MODE"),
    ("RESOURCE_SERVER", "DECISION_STRATEGY"),
    ("RESOURCE_SERVER_POLICY", "DECISION_STRATEGY"),
    ("RESOURCE_SERVER_POLICY", "LOGIC"),
];

fn kind(table: &str, column: &str, data_type: &str) -> Kind {
    match data_type.to_ascii_lowercase().as_str() {
        "tinyint"
            if TINYINT_NUMBERS
                .iter()
                .any(|(t, c)| t.eq_ignore_ascii_case(table) && c.eq_ignore_ascii_case(column)) =>
        {
            Kind::Int
        }
        "tinyint" | "bit" | "boolean" => Kind::Bool,
        "smallint" | "mediumint" | "int" | "integer" | "bigint" => Kind::Int,
        "decimal" | "numeric" | "double" | "float" | "real" => Kind::Decimal,
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" => Kind::Bytes,
        "datetime" | "timestamp" => Kind::DateTime,
        _ => Kind::Text,
    }
}

/// One column: its name as the database spells it, and its kind.
#[derive(Debug, Clone)]
struct Column {
    name: String,
    kind: Kind,
}

/// One table: its name as the database spells it, and its columns in ordinal order.
#[derive(Debug, Clone)]
struct TableInfo {
    name: String,
    columns: Vec<Column>,
    /// The primary key's columns in key order (empty: the table has none), the order InnoDB's scan answers in.
    key: Vec<String>,
}

/// The statements of one request on one connection (a pooled one, or the boot connection).
struct Session<'a> {
    conn: &'a mut mysql_async::Conn,
    /// By lower-case table name.
    tables: &'a HashMap<String, TableInfo>,
    /// A new install's boot transaction is open: writes run as savepoints inside it.
    boot: bool,
}

/// The connection that carries a new install's boot transaction, which is also the connection of every request until
/// the pool is installed.
struct Boot {
    /// `None` once the pool serves every request and no boot transaction is open: the session is closed, so the server
    /// sees the pool's connections only, as it sees Agroal's.
    conn: Option<mysql_async::Conn>,
    /// The boot transaction is open: every request runs on `conn`, as its reads must see its writes.
    active: bool,
}

/// What a request runs on.
enum Lease<'a> {
    Boot(tokio::sync::MutexGuard<'a, Boot>),
    Pooled(super::pool::Connection),
}

impl Lease<'_> {
    fn session<'s>(&'s mut self, tables: &'s HashMap<String, TableInfo>) -> Session<'s> {
        match self {
            Lease::Boot(b) => {
                let boot = b.active;
                Session {
                    conn: b.conn.as_mut().expect("lease opens the boot connection"),
                    tables,
                    boot,
                }
            }
            Lease::Pooled(c) => Session {
                conn: &mut *c,
                tables,
                boot: false,
            },
        }
    }

    /// A connection whose request failed is closed rather than returned to the pool: the failure may have been the
    /// connection's (the server restarted, the socket dropped).
    fn finish<T>(self, result: &Result<T, String>) {
        if let (Lease::Pooled(c), Err(_)) = (self, result) {
            let _ = super::pool::Connection::take(c);
        }
    }
}

/// The MariaDB/MySQL database of a `start`: each request takes a connection from the pool
/// (`pool::get`, as Hibernate takes one from Agroal), so concurrent requests run on several connections; a new
/// install's boot transaction stays on the one connection it was opened on, and so do all requests while it is open.
/// The table descriptions are read once and shared by the connections.
pub struct Store {
    /// By lower-case table name.
    tables: HashMap<String, TableInfo>,
    boot: tokio::sync::Mutex<Boot>,
    /// The database's character set and collation (`@@character_set_database`, `@@collation_database`): what
    /// Keycloak's tables, created without either, compare and order text in.
    collation: (String, String),
    /// The datasource, for the `KEYCLOAK_BOOT` lock's connection of its own.
    ds: Datasource,
    /// The id (`CONNECTION_ID()`) of the connection the last request ran on, which MariaDB's driver prefixes its
    /// messages with.
    connection_id: std::sync::atomic::AtomicU32,
}

fn sql_error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Store {
    /// Connects to `ds` and reads the schema's columns (the schema exists: `mysql::bootstrap` ran first).
    pub(crate) async fn open(ds: &Datasource) -> Result<Store, Failure> {
        let mut conn = super::connect::open(ds).await?;
        let connection_id = conn.id();
        let failed = |e: mysql_async::Error| {
            Failure(vec!["Failed to update database.".into(), e.to_string()])
        };
        // Keycloak's datasource runs READ COMMITTED (`QuarkusJpaConnectionProviderFactory`'s isolation default).
        conn.query_drop("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(failed)?;
        let rows: Vec<(String, String, String)> = conn
            .query(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION",
            )
            .await
            .map_err(failed)?;
        let collation: Option<(String, String)> = conn
            .query_first("SELECT @@character_set_database, @@collation_database")
            .await
            .map_err(failed)?;
        let collation = collation
            .filter(|(c, k)| identifier(c) && identifier(k))
            .unwrap_or_else(|| ("utf8mb4".to_owned(), "utf8mb4_general_ci".to_owned()));
        let mut tables: HashMap<String, TableInfo> = HashMap::new();
        for (table, column, data_type) in rows {
            let kind = kind(&table, &column, &data_type);
            tables
                .entry(table.to_ascii_lowercase())
                .or_insert_with(|| TableInfo {
                    name: table.clone(),
                    columns: Vec::new(),
                    key: Vec::new(),
                })
                .columns
                .push(Column { name: column, kind });
        }
        let keys: Vec<(String, String)> = conn
            .query(
                "SELECT TABLE_NAME, COLUMN_NAME FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE \
                 WHERE TABLE_SCHEMA = DATABASE() AND CONSTRAINT_NAME = 'PRIMARY' \
                 ORDER BY TABLE_NAME, ORDINAL_POSITION",
            )
            .await
            .map_err(failed)?;
        for (table, column) in keys {
            if let Some(t) = tables.get_mut(&table.to_ascii_lowercase()) {
                t.key.push(column);
            }
        }
        Ok(Store {
            tables,
            boot: tokio::sync::Mutex::new(Boot {
                conn: Some(conn),
                active: false,
            }),
            collation,
            ds: ds.clone(),
            connection_id: std::sync::atomic::AtomicU32::new(connection_id),
        })
    }

    /// The connection for one request: the boot connection while the boot transaction is open (or no pool is
    /// installed), else one from the pool.
    async fn lease(&self) -> Result<Lease<'_>, String> {
        let mut boot = self.boot.lock().await;
        if boot.active {
            return Ok(Lease::Boot(boot));
        }
        match super::pool::installed() {
            Some(pool) => {
                drop(boot);
                let c = super::pool::get(pool).await?;
                self.connection_id
                    .store(c.id(), std::sync::atomic::Ordering::Relaxed);
                Ok(Lease::Pooled(c))
            }
            None => {
                if boot.conn.is_none() {
                    boot.conn = Some(self.open_boot().await?);
                }
                Ok(Lease::Boot(boot))
            }
        }
    }

    async fn open_boot(&self) -> Result<mysql_async::Conn, String> {
        let mut conn = super::connect::open(&self.ds)
            .await
            .map_err(|f| f.0.join("\n"))?;
        conn.query_drop("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(sql_error)?;
        Ok(conn)
    }

    /// The driver's text for a unique key refusal of `key` in `index` of `table`, as `Caused by:` prints the batch
    /// exception: MariaDB's driver prefixes the connection (`(conn=<id>)`) and names the key alone; MySQL's names it
    /// `<table>.<key>`.
    pub(crate) fn duplicate_cause(&self, table: &str, index: &str, key: &str) -> String {
        if self.ds.vendor == "mariadb" {
            format!(
                "java.sql.BatchUpdateException: (conn={}) Duplicate entry '{key}' for key '{index}'",
                self.connection_id
                    .load(std::sync::atomic::Ordering::Relaxed)
            )
        } else {
            format!(
                "java.sql.BatchUpdateException: Duplicate entry '{key}' for key '{table}.{index}'"
            )
        }
    }

    /// `dbLock.waitForLock(KEYCLOAK_BOOT)` (`KeycloakApplication.java:83-91`): the lock row on a connection of its own,
    /// released by committing.
    pub(crate) async fn boot_lock(&self) -> Result<super::init::Lock, Failure> {
        super::init::Lock::acquire_namespace(&self.ds, crate::storage::postgres::KEYCLOAK_BOOT_LOCK)
            .await
    }

    /// Whether a realm named `name` exists.
    pub(crate) async fn realm_exists(&self, name: &str) -> Result<bool, String> {
        let mut lease = self.lease().await?;
        let result = async {
            let s = lease.session(&self.tables);
            let id: Option<String> = s
                .conn
                .exec_first("SELECT ID FROM REALM WHERE NAME = ?", (name,))
                .await
                .map_err(sql_error)?;
            Ok(id.is_some())
        }
        .await;
        lease.finish(&result);
        result
    }

    /// The rows of `table` whose columns equal `key` (`=` in the columns' collation, as Keycloak's queries compare on
    /// these vendors), in the order the table's scan returns them, typed for the read model; no columns and no rows
    /// for a table the database lacks.
    pub(crate) async fn select(&self, table: &str, key: &[(&str, Value)]) -> Result<Table, String> {
        let Some(info) = self.tables.get(&table.to_ascii_lowercase()).cloned() else {
            return Ok(Table {
                name: table.to_owned(),
                columns: Vec::new(),
                rows: Vec::new(),
            });
        };
        let mut lease = self.lease().await?;
        let result = async {
            let mut s = lease.session(&self.tables);
            let mut params = Vec::new();
            let condition = s.condition(table, key, &mut params)?;
            s.read(table, &info, condition, params).await
        }
        .await;
        lease.finish(&result);
        result
    }

    /// The tables `names`, whole, values typed for the read model, rows in scan order but the realms, which come in the
    /// order of `select realm.id from RealmEntity realm` (a table the database lacks comes back without columns or rows).
    pub(crate) async fn load(&self, names: &[&str]) -> Result<Tables, String> {
        let mut lease = self.lease().await?;
        let result = async {
            let mut s = lease.session(&self.tables);
            let mut out = Vec::with_capacity(names.len());
            for name in names {
                let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                    out.push(Table {
                        name: (*name).to_owned(),
                        columns: Vec::new(),
                        rows: Vec::new(),
                    });
                    continue;
                };
                let mut table = s.read(name, &info, String::new(), Vec::new()).await?;
                if table.name == "realm" {
                    // The realms in the order the oracle lists them in (`Session::realm_scan`).
                    let scan = s.realm_scan().await?;
                    order_by_scan(&mut table, &scan);
                }
                out.push(table);
            }
            Ok(Tables(out))
        }
        .await;
        lease.finish(&result);
        result
    }

    /// The rows the models of the realms `ids` (and master's with `master`) are built from, plus every realm's id in the
    /// order of `select realm.id from RealmEntity realm` (see [`Session::realm_scan`]; the oracle answers realm lists in
    /// it): the scoped counterpart of [`Self::load`], as PostgreSQL's `model::load_realms`. Each table is read through
    /// the owner columns of its rows (`scope`), in the order `load` returns them in (the clustered key: a seek on a
    /// secondary index answers in that index's order, so a table without a primary key is read whole).
    pub(crate) async fn load_realms(
        &self,
        ids: &[&str],
        master: bool,
    ) -> Result<(Vec<String>, Tables), String> {
        let mut lease = self.lease().await?;
        let scoped = async {
            let mut s = lease.session(&self.tables);
            let order = s.realm_scan().await?;
            let mut wanted: Vec<String> = ids.iter().map(|i| (*i).to_owned()).collect();
            if master
                && let Some(id) = s.master_realm_id().await?
                && !wanted.contains(&id)
            {
                wanted.push(id);
            }
            // Nothing to restrict by, or more ids than a statement takes parameters for: the whole tables.
            if wanted.is_empty() || wanted.len() > MAX_SCOPED_REALMS {
                return Ok::<_, String>(Err(order));
            }
            let list = vec!["?"; wanted.len()].join(", ");
            let mut out = Vec::with_capacity(crate::realm::MODEL_TABLES.len());
            for name in crate::realm::MODEL_TABLES {
                let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                    out.push(Table {
                        name: (*name).to_owned(),
                        columns: Vec::new(),
                        rows: Vec::new(),
                    });
                    continue;
                };
                let (prefix, predicate) = scope(name, &list);
                let mut table = if info.key.is_empty() {
                    s.read(name, &info, String::new(), Vec::new()).await?
                } else {
                    // The parameters, once for each `list` the predicate holds.
                    let times = (prefix.matches('?').count() + predicate.matches('?').count())
                        / wanted.len();
                    let params: Vec<mysql_async::Value> = (0..times)
                        .flat_map(|_| wanted.iter().map(|i| mysql_async::Value::from(i.as_str())))
                        .collect();
                    let order_by = info
                        .key
                        .iter()
                        .map(|c| quoted(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    s.read_with(
                        &prefix,
                        name,
                        &info,
                        format!(" WHERE {predicate} ORDER BY {order_by}"),
                        params,
                    )
                    .await?
                };
                if table.name == "realm" {
                    order_by_scan(&mut table, &order);
                }
                out.push(table);
            }
            Ok(Ok((order, Tables(out))))
        }
        .await;
        lease.finish(&scoped);
        match scoped? {
            Ok(loaded) => Ok(loaded),
            Err(order) => {
                let tables = self.load(&crate::realm::MODEL_TABLES).await?;
                Ok((order, tables))
            }
        }
    }

    /// Commits `tables` (whole tables of rows) and then `writes` as one unit. Inside the boot transaction the unit is
    /// a savepoint.
    pub(crate) async fn execute(
        &self,
        tables: Option<&Tables>,
        writes: &[Write],
    ) -> Result<(), String> {
        let mut lease = self.lease().await?;
        let mut s = lease.session(&self.tables);
        let (begin, ok, undo) = if s.boot {
            (
                "SAVEPOINT keyclaw_write",
                "RELEASE SAVEPOINT keyclaw_write",
                "ROLLBACK TO SAVEPOINT keyclaw_write",
            )
        } else {
            ("START TRANSACTION", "COMMIT", "ROLLBACK")
        };
        s.conn.query_drop(begin).await.map_err(sql_error)?;
        let mut done = async {
            if let Some(tables) = tables {
                s.insert_rows(tables).await?;
            }
            for w in writes {
                s.apply(w).await?;
            }
            Ok::<(), String>(())
        }
        .await;
        if done.is_ok() {
            done = s.conn.query_drop(ok).await.map_err(sql_error);
        }
        if done.is_err() {
            let _ = s.conn.query_drop(undo).await;
        }
        lease.finish(&done);
        done
    }

    /// The positions of `keys` (each one or more texts) sorted ascending as `ORDER BY a, b` sorts them in the
    /// database's collation, equal keys keeping their order (`storage::collation`).
    pub(crate) async fn sort_order(&self, keys: &[Vec<&str>]) -> Result<Vec<usize>, String> {
        let width = keys.first().map_or(0, Vec::len);
        if keys.len() < 2 || width == 0 {
            return Ok((0..keys.len()).collect());
        }
        let (charset, collation) = &self.collation;
        let columns: Vec<String> = (0..width)
            .map(|i| format!("k{i} VARCHAR(4000) PATH '$[{i}]'"))
            .collect();
        let order: Vec<String> = (0..width)
            .map(|i| format!("CONVERT(t.k{i} USING {charset}) COLLATE {collation}"))
            .collect();
        let sql = format!(
            "SELECT t.i FROM JSON_TABLE(?, '$[*]' COLUMNS (i FOR ORDINALITY, {})) AS t ORDER BY {}, t.i",
            columns.join(", "),
            order.join(", ")
        );
        let json = serde_json::to_string(keys).map_err(|e| e.to_string())?;
        let mut lease = self.lease().await?;
        crate::logging::sql_statement(|| sql.clone());
        let result = async {
            let s = lease.session(&self.tables);
            let found: Vec<u64> = s.conn.exec(sql, (json,)).await.map_err(sql_error)?;
            Ok(found.into_iter().map(|i| i as usize - 1).collect())
        }
        .await;
        lease.finish(&result);
        result
    }

    /// Closes the connection `open` made once the pool serves every request, so the server sees the pool's connections
    /// only, as it sees Agroal's (`tests/mysql/pool_sizes-*.golden.json`: `min-size 7` shows 7 sessions).
    pub(crate) async fn release_boot(&self) {
        let mut boot = self.boot.lock().await;
        if !boot.active
            && super::pool::installed().is_some()
            && let Some(conn) = boot.conn.take()
        {
            let _ = conn.disconnect().await;
        }
    }

    /// Opens a new install's boot transaction (see `storage::h2::Store::begin_boot`).
    pub(crate) async fn begin_boot(&self) -> Result<(), String> {
        let mut boot = self.boot.lock().await;
        if boot.conn.is_none() {
            boot.conn = Some(self.open_boot().await?);
        }
        boot.conn
            .as_mut()
            .expect("opened above")
            .query_drop("START TRANSACTION")
            .await
            .map_err(sql_error)?;
        boot.active = true;
        Ok(())
    }

    /// Ends the boot transaction with `end` (`COMMIT` or `ROLLBACK`); nothing when none is open.
    pub(crate) async fn end_boot(&self, end: &str) -> Result<(), String> {
        let mut boot = self.boot.lock().await;
        if !std::mem::take(&mut boot.active) {
            return Ok(());
        }
        let result = match boot.conn.as_mut() {
            Some(conn) => conn.query_drop(end).await.map_err(sql_error),
            None => Ok(()),
        };
        // The pool serves every request from here on: the boot session is closed, so the server sees the pool's
        // connections only.
        if super::pool::installed().is_some()
            && let Some(conn) = boot.conn.take()
        {
            let _ = conn.disconnect().await;
        }
        result
    }
}

impl Session<'_> {
    fn column(&self, table: &str, column: &str) -> Result<(&TableInfo, &Column), String> {
        let t = self
            .tables
            .get(&table.to_ascii_lowercase())
            .ok_or_else(|| format!("Table '{table}' doesn't exist"))?;
        let c = t
            .columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(column))
            .ok_or_else(|| format!("Unknown column '{column}' in '{}'", t.name))?;
        Ok((t, c))
    }

    fn table_name(&self, table: &str) -> Result<String, String> {
        self.tables
            .get(&table.to_ascii_lowercase())
            .map(|t| quoted(&t.name))
            .ok_or_else(|| format!("Table '{table}' doesn't exist"))
    }

    /// `column = ?` terms for `key`, their parameters appended to `params`.
    fn condition(
        &self,
        table: &str,
        key: &[(&str, Value)],
        params: &mut Vec<mysql_async::Value>,
    ) -> Result<String, String> {
        let mut sql = String::new();
        for (i, (c, v)) in key.iter().enumerate() {
            let (_, col) = self.column(table, c)?;
            sql.push_str(if i == 0 { " WHERE " } else { " AND " });
            sql.push_str(&format!("{} = ?", quoted(&col.name)));
            params.push(bind(col.kind, v)?);
        }
        Ok(sql)
    }

    /// `table`'s rows matching `condition` (a `WHERE` clause or empty, its parameters `params`), typed for the read
    /// model under lower-case column names.
    async fn read(
        &mut self,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<mysql_async::Value>,
    ) -> Result<Table, String> {
        self.read_with("", table, info, condition, params).await
    }

    /// [`Self::read`] under a `WITH` clause `prefix` (empty for none).
    async fn read_with(
        &mut self,
        prefix: &str,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<mysql_async::Value>,
    ) -> Result<Table, String> {
        let select: Vec<String> = info.columns.iter().map(|c| quoted(&c.name)).collect();
        let sql = format!(
            "{prefix}SELECT {} FROM {}{condition}",
            select.join(", "),
            quoted(&info.name)
        );
        crate::logging::sql_statement(|| sql.clone());
        let rows: Vec<mysql_async::Row> = if params.is_empty() {
            self.conn.query(sql).await
        } else {
            self.conn
                .exec(sql, mysql_async::Params::Positional(params))
                .await
        }
        .map_err(sql_error)?;
        let rows = rows
            .into_iter()
            .map(|r| {
                r.unwrap()
                    .into_iter()
                    .zip(&info.columns)
                    .map(|(v, c)| typed(raw(v), c.kind))
                    .collect()
            })
            .collect();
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

    /// Every realm's id in the order of `select realm.id from RealmEntity realm`, which has no `ORDER BY`: the
    /// database answers from the narrowest index that holds `ID`, `IDX_REALM_MASTER_ADM_CLI` on both vendors, so the
    /// realms come in the order of their `MASTER_ADMIN_CLIENT`.
    async fn realm_scan(&mut self) -> Result<Vec<String>, String> {
        let sql = "SELECT ID FROM REALM".to_owned();
        crate::logging::sql_statement(|| sql.clone());
        self.conn.query(sql).await.map_err(sql_error)
    }

    /// The id of the realm named `master`, when it exists.
    async fn master_realm_id(&mut self) -> Result<Option<String>, String> {
        let sql = "SELECT ID FROM REALM WHERE NAME = 'master'".to_owned();
        crate::logging::sql_statement(|| sql.clone());
        self.conn.query_first(sql).await.map_err(sql_error)
    }

    async fn run(&mut self, sql: String, params: Vec<mysql_async::Value>) -> Result<(), String> {
        crate::logging::sql_statement(|| sql.clone());
        self.conn
            .exec_drop(sql, mysql_async::Params::Positional(params))
            .await
            .map_err(sql_error)
    }

    async fn insert(&mut self, table: &str, values: &[(&str, &Value)]) -> Result<(), String> {
        let mut columns = Vec::with_capacity(values.len());
        let mut params = Vec::with_capacity(values.len());
        for (c, v) in values {
            let (_, col) = self.column(table, c)?;
            columns.push(quoted(&col.name));
            params.push(bind(col.kind, v)?);
        }
        let marks = vec!["?"; values.len()].join(", ");
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({marks})",
            self.table_name(table)?,
            columns.join(", ")
        );
        self.run(sql, params).await
    }

    /// The rows of whole tables, several to a statement (`INSERT .. VALUES (..), (..)`, at most 200 rows and 60000
    /// parameters): one round trip carries many rows, which a realm's hundreds of rows need on a remote server
    /// (one statement per row took minutes per realm through a tunnel).
    async fn insert_rows(&mut self, tables: &Tables) -> Result<(), String> {
        for t in &tables.0 {
            if t.rows.is_empty() {
                continue;
            }
            let width = t.columns.len().max(1);
            let mut columns = Vec::with_capacity(t.columns.len());
            let mut kinds = Vec::with_capacity(t.columns.len());
            for c in &t.columns {
                let (_, col) = self.column(&t.name, c)?;
                columns.push(quoted(&col.name));
                kinds.push(col.kind);
            }
            let per_statement = (60000 / width).clamp(1, 200);
            let table = self.table_name(&t.name)?;
            let group = format!("({})", vec!["?"; width].join(", "));
            for chunk in t.rows.chunks(per_statement) {
                let mut params = Vec::with_capacity(chunk.len() * width);
                for row in chunk {
                    for (kind, v) in kinds.iter().zip(row) {
                        params.push(bind(*kind, v)?);
                    }
                }
                let sql = format!(
                    "INSERT INTO {table} ({}) VALUES {}",
                    columns.join(", "),
                    vec![group.as_str(); chunk.len()].join(", ")
                );
                self.run(sql, params).await?;
            }
        }
        Ok(())
    }

    async fn apply(&mut self, w: &Write) -> Result<(), String> {
        match w {
            Write::Insert { table, values } => {
                let values: Vec<(&str, &Value)> = values.iter().map(|(c, v)| (*c, v)).collect();
                self.insert(table, &values).await
            }
            Write::Update { table, key, set } => {
                let mut params = Vec::new();
                let mut assignments = Vec::new();
                for (c, v) in set {
                    let (_, col) = self.column(table, c)?;
                    assignments.push(format!("{} = ?", quoted(&col.name)));
                    params.push(bind(col.kind, v)?);
                }
                let condition = self.condition(table, key, &mut params)?;
                let sql = format!(
                    "UPDATE {} SET {}{condition}",
                    self.table_name(table)?,
                    assignments.join(", ")
                );
                self.run(sql, params).await
            }
            Write::Delete { table, key } => {
                let mut params = Vec::new();
                let condition = self.condition(table, key, &mut params)?;
                let sql = format!("DELETE FROM {}{condition}", self.table_name(table)?);
                self.run(sql, params).await
            }
            Write::DeleteIn {
                table,
                column,
                values,
            } => {
                if values.is_empty() {
                    return Ok(());
                }
                let (_, col) = self.column(table, column)?;
                let (name, kind) = (quoted(&col.name), col.kind);
                let params = values
                    .iter()
                    .map(|v| bind(kind, &Value::String(v.clone())))
                    .collect::<Result<Vec<_>, _>>()?;
                let marks = vec!["?"; values.len()].join(", ");
                let sql = format!(
                    "DELETE FROM {} WHERE {name} IN ({marks})",
                    self.table_name(table)?
                );
                self.run(sql, params).await
            }
        }
    }
}

/// A character set or collation name the server reported, safe to put in a statement.
fn identifier(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn quoted(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// A text-protocol cell's bytes; `None` for SQL NULL.
fn raw(v: mysql_async::Value) -> Option<Vec<u8>> {
    match v {
        mysql_async::Value::NULL => None,
        mysql_async::Value::Bytes(b) => Some(b),
        mysql_async::Value::Int(i) => Some(i.to_string().into_bytes()),
        mysql_async::Value::UInt(i) => Some(i.to_string().into_bytes()),
        mysql_async::Value::Float(f) => Some(f.to_string().into_bytes()),
        mysql_async::Value::Double(f) => Some(f.to_string().into_bytes()),
        // The binary protocol's DATETIME, printed as the text protocol prints it.
        mysql_async::Value::Date(y, mo, d, h, mi, s, us) => {
            let mut text = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}");
            if us != 0 {
                text.push_str(&format!(".{us:06}"));
            }
            Some(text.into_bytes())
        }
        other => Some(other.as_sql(true).trim_matches('\'').as_bytes().to_vec()),
    }
}

/// A cell as the read model takes it.
fn typed(v: Option<Vec<u8>>, kind: Kind) -> Value {
    let Some(v) = v else {
        return Value::Null;
    };
    if kind == Kind::Bytes {
        return Value::String(format!("\\x{}", hex::encode(v)));
    }
    let v = String::from_utf8_lossy(&v).into_owned();
    match kind {
        Kind::Bool => {
            Value::Bool(matches!(v.as_str(), "1" | "\u{1}") || v.eq_ignore_ascii_case("true"))
        }
        Kind::Int => v
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or(Value::String(v)),
        Kind::Decimal => v
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::String(v)),
        Kind::DateTime => Value::String(v.replacen(' ', "T", 1)),
        Kind::Bytes | Kind::Text => Value::String(v),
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
fn bind(kind: Kind, v: &Value) -> Result<mysql_async::Value, String> {
    use mysql_async::Value as M;
    Ok(match (kind, v) {
        (_, Value::Null) => M::NULL,
        (Kind::Bool, Value::Bool(b)) => M::Int(*b as i64),
        (Kind::Bool, other) => M::Int(matches!(text(other).as_str(), "true" | "t" | "1") as i64),
        (Kind::Int, Value::Number(n)) if n.as_i64().is_some() => M::Int(n.as_i64().unwrap()),
        (Kind::Int, Value::String(s)) if s.parse::<i64>().is_ok() => M::Int(s.parse().unwrap()),
        (Kind::Bytes, Value::String(s)) => M::Bytes(
            s.strip_prefix("\\x")
                .and_then(|h| hex::decode(h).ok())
                .ok_or("not a binary value")?,
        ),
        (_, other) => M::Bytes(text(other).into_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tinyint_is_a_boolean_except_the_authorization_numbers() {
        assert_eq!(kind("CLIENT", "ENABLED", "tinyint"), Kind::Bool);
        assert_eq!(
            kind("RESOURCE_SERVER_POLICY", "LOGIC", "tinyint"),
            Kind::Int
        );
        assert_eq!(kind("CREDENTIAL", "SALT", "tinyblob"), Kind::Bytes);
        assert_eq!(kind("REALM", "NAME", "varchar"), Kind::Text);
    }

    #[test]
    fn values_cross_as_the_read_model_types_them() {
        assert_eq!(typed(Some(b"1".to_vec()), Kind::Bool), Value::Bool(true));
        assert_eq!(typed(Some(b"0".to_vec()), Kind::Bool), Value::Bool(false));
        assert_eq!(typed(Some(b"42".to_vec()), Kind::Int), Value::from(42));
        assert_eq!(
            typed(Some(vec![0xab, 0x01]), Kind::Bytes),
            Value::from("\\xab01")
        );
        assert_eq!(
            typed(Some(b"2026-11-20 10:00:00".to_vec()), Kind::DateTime),
            Value::from("2026-11-20T10:00:00")
        );
        assert_eq!(typed(None, Kind::Text), Value::Null);
        assert_eq!(
            bind(Kind::Bool, &Value::Bool(true)).unwrap(),
            mysql_async::Value::Int(1)
        );
        assert_eq!(
            bind(Kind::Int, &Value::from("7")).unwrap(),
            mysql_async::Value::Int(7)
        );
        assert_eq!(
            bind(Kind::Bytes, &Value::from("\\xab01")).unwrap(),
            mysql_async::Value::Bytes(vec![0xab, 0x01])
        );
        assert!(bind(Kind::Bytes, &Value::from("plain")).is_err());
        assert_eq!(
            typed(
                raw(mysql_async::Value::Date(2026, 11, 20, 10, 0, 0, 0)),
                Kind::DateTime
            ),
            Value::from("2026-11-20T10:00:00")
        );
    }

    #[test]
    fn only_plain_names_are_put_in_a_statement() {
        assert!(identifier("utf8mb4_0900_ai_ci"));
        assert!(!identifier("utf8mb4; DROP TABLE REALM"));
        assert!(!identifier(""));
    }
}

/// Most realms a scoped read names (the statements' parameter limit is far above it).
const MAX_SCOPED_REALMS: usize = 1000;

/// The `WITH` clause (empty when none) and the `WHERE` predicate selecting the rows of model table `table` that the
/// models of the realms in `r` (a list of `?`) are built from: every table is keyed by an owner, directly or through
/// the ids of its parents (`realm::Realm::build` reads nothing else), as `storage::postgres::model::scope`.
/// `KEYCLOAK_ROLE` has no index on `REALM_ID`, so the realms' roles are their clients' roles plus the realm roles
/// (`CLIENT IS NULL`); the groups are the default groups and their ancestors.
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
                "WITH RECURSIVE grs AS (SELECT ID, PARENT_GROUP FROM KEYCLOAK_GROUP WHERE ID IN \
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
