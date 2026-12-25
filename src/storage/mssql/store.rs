//! The SQL Server adapter of the database-read store (`store::Database::MsSql`), as
//! `storage::mysql::store` is for MariaDB/MySQL: every read is a query, every request's writes commit in one
//! transaction, the realm models are reloaded from the model tables.
//!
//! The dialect lives here only: bracket-quoted names, `@P1` parameters, `bit` booleans, `varbinary` bytes, `datetime2`
//! timestamps and `N'..'` text. Values cross to the read model as PostgreSQL's `json_agg` types them (booleans,
//! numbers, text, `\x<hex>` for bytes, ISO timestamps): the server converts every column to text by its type, so one
//! decoding serves all of them.
//!
//! Text keys compare in the column's collation (`=`), as Keycloak's queries do: the database default,
//! `SQL_Latin1_General_CP1_CI_AS`, is case-insensitive (`docs/divergences.md`).

use std::collections::HashMap;

use serde_json::Value;

use super::connect::Client;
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

/// SQL Server types by name: Keycloak's `boolean` is `bit` and its `TINYINT` columns are `tinyint`, so the type tells.
fn kind(data_type: &str) -> Kind {
    match data_type.to_ascii_lowercase().as_str() {
        "bit" => Kind::Bool,
        "tinyint" | "smallint" | "int" | "bigint" => Kind::Int,
        "decimal" | "numeric" | "float" | "real" | "money" | "smallmoney" => Kind::Decimal,
        "binary" | "varbinary" | "image" | "timestamp" | "rowversion" => Kind::Bytes,
        "datetime" | "datetime2" | "smalldatetime" | "datetimeoffset" => Kind::DateTime,
        _ => Kind::Text,
    }
}

/// The expression that reads `column` as text of its kind.
fn select_expression(column: &Column) -> String {
    let name = quoted(&column.name);
    match column.kind {
        Kind::Bytes => format!("LOWER(CONVERT(VARCHAR(MAX), CONVERT(VARBINARY(MAX), {name}), 2))"),
        Kind::DateTime => format!("CONVERT(NVARCHAR(40), {name}, 126)"),
        _ => format!("CAST({name} AS NVARCHAR(MAX))"),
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
    /// ` ORDER BY...` of the model loads: the clustered key, or `%%physloc%%` for a heap.
    order: String,
}

/// The statements of one request on one connection (a pooled one, or the boot connection).
struct Session<'a> {
    client: &'a mut Client,
    /// By lower-case table name.
    tables: &'a HashMap<String, TableInfo>,
    /// A new install's boot transaction is open: writes run as savepoints inside it.
    boot: bool,
}

/// The connection that carries a new install's boot transaction, which is also the connection of every request until
/// the pool is installed.
struct Boot {
    /// `None` once the pool serves every request and no boot transaction is open: the session is closed, so the server
    /// sees the pool's connections only, as Agroal's.
    client: Option<Client>,
    /// The boot transaction is open: every request runs on `client`, as its reads must see its writes.
    active: bool,
}

/// The SQL Server database of a `start`: each request takes a connection from the pool
/// (`pool::get`, as Hibernate takes one from Agroal), so concurrent requests run on several connections; a new
/// install's boot transaction stays on the one connection it was opened on, and so do all requests while it is open.
/// The table descriptions are read once and shared by the connections.
pub struct Store {
    ds: Datasource,
    /// By lower-case table name.
    tables: HashMap<String, TableInfo>,
    boot: tokio::sync::Mutex<Boot>,
}

impl Store {
    /// `databaseName` of the connection, as the driver prints it in `table 'db.dbo.T'` of a NOT NULL refusal.
    pub(crate) fn database_name(&self) -> Option<&str> {
        self.ds.database.as_deref()
    }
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
                    client: b.client.as_mut().expect("lease opens the boot connection"),
                    tables,
                    boot,
                }
            }
            Lease::Pooled(c) => Session {
                client: &mut *c,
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

fn sql_error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A statement's parameter, typed by its column's kind (a NULL needs its type: SQL Server refuses an implicit
/// `nvarchar` to `varbinary` conversion).
#[derive(Debug, Clone, PartialEq)]
enum Param {
    Null(Kind),
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
}

fn query<'a>(sql: &'a str, params: &'a [Param]) -> tiberius::Query<'a> {
    let mut q = tiberius::Query::new(sql);
    for p in params {
        match p {
            Param::Null(Kind::Bool) => q.bind(Option::<bool>::None),
            Param::Null(Kind::Int) => q.bind(Option::<i64>::None),
            Param::Null(Kind::Decimal) => q.bind(Option::<f64>::None),
            Param::Null(Kind::Bytes) => q.bind(Option::<&[u8]>::None),
            Param::Null(_) => q.bind(Option::<&str>::None),
            Param::Bool(b) => q.bind(*b),
            Param::Int(i) => q.bind(*i),
            Param::Bytes(b) => q.bind(b.as_slice()),
            Param::Text(t) => q.bind(t.as_str()),
        }
    }
    q
}

impl Store {
    /// Connects to `ds` and reads the schema's columns (the schema exists: `mssql::bootstrap` ran first).
    pub(crate) async fn open(ds: &Datasource) -> Result<Store, Failure> {
        let mut client = super::connect::open(ds).await?;
        let failed = |e: tiberius::error::Error| super::init::sql_failure(&e);
        let rows = client
            .simple_query(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = SCHEMA_NAME() ORDER BY TABLE_NAME, ORDINAL_POSITION",
            )
            .await
            .map_err(failed)?
            .into_first_result()
            .await
            .map_err(failed)?;
        let mut tables: HashMap<String, TableInfo> = HashMap::new();
        for row in rows {
            let (Some(table), Some(column), Some(data_type)) = (
                row.get::<&str, _>(0),
                row.get::<&str, _>(1),
                row.get::<&str, _>(2),
            ) else {
                continue;
            };
            tables
                .entry(table.to_ascii_lowercase())
                .or_insert_with(|| TableInfo {
                    name: table.to_owned(),
                    columns: Vec::new(),
                    order: " ORDER BY %%physloc%%".to_owned(),
                })
                .columns
                .push(Column {
                    name: column.to_owned(),
                    kind: kind(data_type),
                });
        }
        // The clustered key of each table: a clustered table's scan answers in key order, so ordering the whole and the
        // scoped model loads by it keeps the whole load's order and gives a seek on a nonclustered index (the scoped
        // read of a realm's rows) the same order. A table without a clustered index is a heap: its physical location.
        let keys = client
            .simple_query(
                "SELECT t.name, c.name FROM sys.indexes i \
                 JOIN sys.tables t ON t.object_id = i.object_id \
                 JOIN sys.index_columns ic ON ic.object_id = i.object_id AND ic.index_id = i.index_id \
                 AND ic.is_included_column = 0 \
                 JOIN sys.columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id \
                 WHERE i.type = 1 AND t.schema_id = SCHEMA_ID() ORDER BY t.name, ic.key_ordinal",
            )
            .await
            .map_err(failed)?
            .into_first_result()
            .await
            .map_err(failed)?;
        let mut clustered: HashMap<String, Vec<String>> = HashMap::new();
        for row in keys {
            if let (Some(table), Some(column)) = (row.get::<&str, _>(0), row.get::<&str, _>(1)) {
                clustered
                    .entry(table.to_ascii_lowercase())
                    .or_default()
                    .push(quoted(column));
            }
        }
        for (name, columns) in clustered {
            if let Some(info) = tables.get_mut(&name) {
                info.order = format!(" ORDER BY {}", columns.join(", "));
            }
        }
        Ok(Store {
            ds: ds.clone(),
            tables,
            boot: tokio::sync::Mutex::new(Boot {
                client: Some(client),
                active: false,
            }),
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
                super::pool::get(pool).await.map(Lease::Pooled)
            }
            None => {
                if boot.client.is_none() {
                    let client = super::connect::open(&self.ds)
                        .await
                        .map_err(|f| f.0.join("\n"))?;
                    boot.client = Some(client);
                }
                Ok(Lease::Boot(boot))
            }
        }
    }

    /// `dbLock.waitForLock(KEYCLOAK_BOOT)` (`KeycloakApplication.java:83-91`): the lock row on a connection of its own,
    /// released by committing.
    pub(crate) async fn boot_lock(&self) -> Result<super::init::Lock, Failure> {
        super::init::Lock::acquire_namespace(&self.ds, crate::storage::postgres::KEYCLOAK_BOOT_LOCK)
            .await
    }

    // The public methods box their bodies: the callers (`store::Backend::select` and the model reads) are awaited from
    // hundreds of call sites whose debug frames add up, and a Pin<Box<..>> costs them a pointer (see
    // `workflows::run_on_server::boxed`).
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
        let mut lease = self.lease().await?;
        let params = [Param::Text(name.to_owned())];
        let sql = "SELECT ID FROM REALM WHERE NAME = @P1";
        let result = async {
            let s = lease.session(&self.tables);
            let rows = query(sql, &params)
                .query(s.client)
                .await
                .map_err(sql_error)?
                .into_first_result()
                .await
                .map_err(sql_error)?;
            Ok(!rows.is_empty())
        }
        .await;
        lease.finish(&result);
        result
    }

    /// The rows of `table` whose columns equal `key` (`=` in the columns' collation), in the order the table's scan
    /// returns them, typed for the read model; no columns and no rows for a table the database lacks.
    async fn select_inner(&self, table: &str, key: &[(&str, Value)]) -> Result<Table, String> {
        let Some(info) = self.tables.get(&table.to_ascii_lowercase()).cloned() else {
            return Ok(empty(table));
        };
        let mut params = Vec::new();
        let condition = condition_of(&self.tables, table, key, &mut params)?;
        let mut lease = self.lease().await?;
        let result = lease
            .session(&self.tables)
            .read(table, &info, condition, params)
            .await;
        lease.finish(&result);
        result
    }

    /// The tables `names`, whole, values typed for the read model, rows in the table's physical order (its clustered
    /// key, see [`TableInfo::order`]; a table the database lacks comes back without columns or rows).
    async fn load_inner(&self, names: &[&str]) -> Result<Tables, String> {
        let mut lease = self.lease().await?;
        let result = async {
            let mut s = lease.session(&self.tables);
            let mut out = Vec::with_capacity(names.len());
            for name in names {
                let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                    out.push(empty(name));
                    continue;
                };
                let mut table = s
                    .read_with("", name, &info, String::new(), Vec::new(), &info.order)
                    .await?;
                if table.name == "realm" {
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
    /// order of `select realm.id from RealmEntity realm` (see [`Session::realm_scan`]): the scoped counterpart of
    /// [`Self::load`], as PostgreSQL's `model::load_realms`. Each table is read through the owner
    /// columns of its rows (`scope`); the rows are in the physical order `load` returns them in
    /// (a seek on a nonclustered index would answer in that index's order).
    async fn load_realms_inner(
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
            let list = (1..=wanted.len())
                .map(|i| format!("@P{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut out = Vec::with_capacity(crate::realm::MODEL_TABLES.len());
            for name in crate::realm::MODEL_TABLES {
                let Some(info) = s.tables.get(&name.to_ascii_lowercase()).cloned() else {
                    out.push(empty(name));
                    continue;
                };
                let (prefix, predicate) = scope(name, &list);
                let params: Vec<Param> = wanted.iter().map(|i| Param::Text(i.clone())).collect();
                let mut table = s
                    .read_with(
                        &prefix,
                        name,
                        &info,
                        format!(" WHERE {predicate}"),
                        params,
                        &info.order,
                    )
                    .await?;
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
    /// a savepoint (`SAVE TRANSACTION`; SQL Server has no release).
    async fn execute_inner(&self, tables: Option<&Tables>, writes: &[Write]) -> Result<(), String> {
        let mut lease = self.lease().await?;
        let mut s = lease.session(&self.tables);
        let (begin, ok, undo) = if s.boot {
            (
                "SAVE TRANSACTION keyclaw_write",
                "",
                "ROLLBACK TRANSACTION keyclaw_write",
            )
        } else {
            ("BEGIN TRANSACTION", "COMMIT", "ROLLBACK")
        };
        if let Err(e) = s.batch(begin).await {
            lease.finish(&Err::<(), _>(e.clone()));
            return Err(e);
        }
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
        if done.is_ok() && !ok.is_empty() {
            done = s.batch(ok).await;
        }
        let mut broken = false;
        if done.is_err() {
            broken = s.batch(undo).await.is_err();
        }
        // Rolled back, the connection is as it was; one that could not roll back is closed.
        if broken {
            lease.finish(&done);
        }
        done
    }

    /// The positions of `keys` (each one or more texts) sorted ascending as `ORDER BY a, b` sorts them in the
    /// database's collation, equal keys keeping their order (`storage::collation`).
    async fn sort_order_inner(&self, keys: &[Vec<&str>]) -> Result<Vec<usize>, String> {
        let width = keys.first().map_or(0, Vec::len);
        if keys.len() < 2 || width == 0 {
            return Ok((0..keys.len()).collect());
        }
        let columns: Vec<String> = (0..width)
            .map(|i| format!("JSON_VALUE(o.value, '$[{i}]') AS k{i}"))
            .collect();
        let order: Vec<String> = (0..width).map(|i| format!("t.k{i}")).collect();
        let sql = format!(
            "SELECT t.i FROM OPENJSON(@P1) AS o CROSS APPLY (SELECT CAST(o.[key] AS INT) AS i, {}) AS t ORDER BY {}, t.i",
            columns.join(", "),
            order.join(", ")
        );
        let json = serde_json::to_string(keys).map_err(|e| e.to_string())?;
        let params = [Param::Text(json)];
        let mut lease = self.lease().await?;
        crate::logging::sql_statement(|| sql.clone());
        let result = async {
            let s = lease.session(&self.tables);
            let rows = query(&sql, &params)
                .query(s.client)
                .await
                .map_err(sql_error)?
                .into_first_result()
                .await
                .map_err(sql_error)?;
            Ok(rows
                .iter()
                .filter_map(|r| r.get::<i32, _>(0))
                .map(|i| i as usize)
                .collect())
        }
        .await;
        lease.finish(&result);
        result
    }

    /// Opens a new install's boot transaction (see `storage::h2::Store::begin_boot`).
    pub(crate) async fn begin_boot(&self) -> Result<(), String> {
        let mut b = self.boot.lock().await;
        if b.client.is_none() {
            let client = super::connect::open(&self.ds)
                .await
                .map_err(|f| f.0.join("\n"))?;
            b.client = Some(client);
        }
        let mut s = Session {
            client: b.client.as_mut().expect("opened above"),
            tables: &self.tables,
            boot: false,
        };
        s.batch("BEGIN TRANSACTION").await?;
        b.active = true;
        Ok(())
    }

    /// Closes the boot connection once the pool serves every request and no boot transaction is open.
    pub(crate) async fn release_boot_connection(&self) {
        let mut b = self.boot.lock().await;
        if !b.active && super::pool::installed().is_some() {
            if let Some(client) = b.client.take() {
                let _ = client.close().await;
            }
        }
    }

    /// Ends the boot transaction with `end` (`COMMIT` or `ROLLBACK`); nothing when none is open.
    pub(crate) async fn end_boot(&self, end: &str) -> Result<(), String> {
        let mut b = self.boot.lock().await;
        if !std::mem::take(&mut b.active) {
            return Ok(());
        }
        let Some(client) = b.client.as_mut() else {
            return Ok(());
        };
        let mut s = Session {
            client,
            tables: &self.tables,
            boot: false,
        };
        let result = s.batch(end).await;
        drop(b);
        self.release_boot_connection().await;
        result
    }
}

/// More realms than this are loaded from the whole tables (a statement takes 2100 parameters at most).
const MAX_SCOPED_REALMS: usize = 1000;

/// The `WITH` clause (empty when none) and the `WHERE` predicate selecting the rows of model table `table` that the
/// models of the realms in `r` (a list of parameters) are built from: every table is keyed by an owner, directly or
/// through the ids of its parents (`realm::Realm::build` reads nothing else), as `storage::postgres::model::scope`.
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
                "WITH grs AS (SELECT ID, PARENT_GROUP FROM KEYCLOAK_GROUP WHERE ID IN \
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

fn empty(table: &str) -> Table {
    Table {
        name: table.to_owned(),
        columns: Vec::new(),
        rows: Vec::new(),
    }
}

impl Session<'_> {
    async fn batch(&mut self, sql: &str) -> Result<(), String> {
        self.client
            .simple_query(sql)
            .await
            .map_err(sql_error)?
            .into_results()
            .await
            .map_err(sql_error)?;
        Ok(())
    }

    fn column(&self, table: &str, column: &str) -> Result<(&TableInfo, &Column), String> {
        column_of(self.tables, table, column)
    }

    fn table_name(&self, table: &str) -> Result<String, String> {
        self.tables
            .get(&table.to_ascii_lowercase())
            .map(|t| quoted(&t.name))
            .ok_or_else(|| format!("Invalid object name '{table}'."))
    }

    /// `column = @Pn` terms for `key`, their parameters appended to `params` (numbered after those already there).
    fn condition(
        &self,
        table: &str,
        key: &[(&str, Value)],
        params: &mut Vec<Param>,
    ) -> Result<String, String> {
        condition_of(self.tables, table, key, params)
    }

    /// `table`'s rows matching `condition` (a `WHERE` clause or empty, its parameters `params`), typed for the read
    /// model under lower-case column names.
    async fn read(
        &mut self,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<Param>,
    ) -> Result<Table, String> {
        self.read_with("", table, info, condition, params, "").await
    }

    /// [`Self::read`] with `prefix` (a `WITH` clause) before the `SELECT`.
    async fn read_with(
        &mut self,
        prefix: &str,
        table: &str,
        info: &TableInfo,
        condition: String,
        params: Vec<Param>,
        order: &str,
    ) -> Result<Table, String> {
        let select: Vec<String> = info.columns.iter().map(select_expression).collect();
        let sql = format!(
            "{prefix}SELECT {} FROM {}{condition}{order}",
            select.join(", "),
            quoted(&info.name)
        );
        crate::logging::sql_statement(|| sql.clone());
        let rows = query(&sql, &params)
            .query(&mut *self.client)
            .await
            .map_err(sql_error)?
            .into_first_result()
            .await
            .map_err(sql_error)?;
        let rows = rows
            .iter()
            .map(|r| {
                info.columns
                    .iter()
                    .enumerate()
                    .map(|(i, c)| typed(r.get::<&str, _>(i), c.kind))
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

    /// The realm ids in the order `select realm.id from RealmEntity realm` returns them (`getRealmsStream`, no
    /// `ORDER BY`, the order of `GET /admin/realms`): the engine answers it from the narrowest index holding the id,
    /// the nonclustered one on `MASTER_ADMIN_CLIENT` (a random id per realm), not the clustered key or the unique
    /// name index; so the same statement is asked here (`tests/mssql/order.golden.json`).
    async fn realm_scan(&mut self) -> Result<Vec<String>, String> {
        let sql = "SELECT ID FROM REALM";
        crate::logging::sql_statement(|| sql.to_owned());
        let rows = query(sql, &[])
            .query(&mut *self.client)
            .await
            .map_err(sql_error)?
            .into_first_result()
            .await
            .map_err(sql_error)?;
        Ok(rows
            .iter()
            .filter_map(|r| r.get::<&str, _>(0).map(str::to_owned))
            .collect())
    }

    /// The id of the realm named `master`, when it exists.
    async fn master_realm_id(&mut self) -> Result<Option<String>, String> {
        let sql = "SELECT ID FROM REALM WHERE NAME = 'master'";
        crate::logging::sql_statement(|| sql.to_owned());
        let rows = query(sql, &[])
            .query(&mut *self.client)
            .await
            .map_err(sql_error)?
            .into_first_result()
            .await
            .map_err(sql_error)?;
        Ok(rows
            .first()
            .and_then(|r| r.get::<&str, _>(0))
            .map(str::to_owned))
    }

    async fn run(&mut self, sql: String, params: Vec<Param>) -> Result<(), String> {
        crate::logging::sql_statement(|| sql.clone());
        query(&sql, &params)
            .execute(&mut *self.client)
            .await
            .map_err(sql_error)?;
        Ok(())
    }

    async fn insert(&mut self, table: &str, values: &[(&str, &Value)]) -> Result<(), String> {
        let mut columns = Vec::with_capacity(values.len());
        let mut params = Vec::with_capacity(values.len());
        for (c, v) in values {
            let (_, col) = self.column(table, c)?;
            columns.push(quoted(&col.name));
            params.push(bind(col.kind, v)?);
        }
        let marks: Vec<String> = (1..=values.len()).map(|i| format!("@P{i}")).collect();
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            self.table_name(table)?,
            columns.join(", "),
            marks.join(", ")
        );
        self.run(sql, params).await
    }

    /// The rows of whole tables, several to a statement (`INSERT .. VALUES (..), (..)`, at most 1000 rows and 2000
    /// parameters): one round trip carries many rows, which the master realm's thousand rows need on a remote server.
    async fn insert_rows(&mut self, tables: &Tables) -> Result<(), String> {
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
            let per_statement = (2000 / width).clamp(1, 1000);
            let table = self.table_name(&t.name)?;
            for chunk in t.rows.chunks(per_statement) {
                let mut params = Vec::with_capacity(chunk.len() * width);
                let mut groups = Vec::with_capacity(chunk.len());
                for row in chunk {
                    let mut marks = Vec::with_capacity(width);
                    for (kind, v) in kinds.iter().zip(row) {
                        params.push(bind(*kind, v)?);
                        marks.push(format!("@P{}", params.len()));
                    }
                    groups.push(format!("({})", marks.join(", ")));
                }
                let sql = format!(
                    "INSERT INTO {table} ({}) VALUES {}",
                    columns.join(", "),
                    groups.join(", ")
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
                    params.push(bind(col.kind, v)?);
                    assignments.push(format!("{} = @P{}", quoted(&col.name), params.len()));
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
                let (_, col) = self.column(table, column)?;
                let (name, kind) = (quoted(&col.name), col.kind);
                let table = self.table_name(table)?;
                // At most 2100 parameters per request.
                for chunk in values.chunks(2000) {
                    let params = chunk
                        .iter()
                        .map(|v| bind(kind, &Value::String(v.clone())))
                        .collect::<Result<Vec<_>, _>>()?;
                    let marks: Vec<String> = (1..=chunk.len()).map(|i| format!("@P{i}")).collect();
                    let sql = format!("DELETE FROM {table} WHERE {name} IN ({})", marks.join(", "));
                    self.run(sql, params).await?;
                }
                Ok(())
            }
        }
    }
}

fn column_of<'t>(
    tables: &'t HashMap<String, TableInfo>,
    table: &str,
    column: &str,
) -> Result<(&'t TableInfo, &'t Column), String> {
    let t = tables
        .get(&table.to_ascii_lowercase())
        .ok_or_else(|| format!("Invalid object name '{table}'."))?;
    let c = t
        .columns
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(column))
        .ok_or_else(|| format!("Invalid column name '{column}'."))?;
    Ok((t, c))
}

/// `column = @Pn` terms for `key`, their parameters appended to `params` (numbered after those already there).
fn condition_of(
    tables: &HashMap<String, TableInfo>,
    table: &str,
    key: &[(&str, Value)],
    params: &mut Vec<Param>,
) -> Result<String, String> {
    let mut sql = String::new();
    for (i, (c, v)) in key.iter().enumerate() {
        let (_, col) = column_of(tables, table, c)?;
        sql.push_str(if i == 0 { " WHERE " } else { " AND " });
        params.push(bind(col.kind, v)?);
        sql.push_str(&format!("{} = @P{}", quoted(&col.name), params.len()));
    }
    Ok(sql)
}

fn quoted(name: &str) -> String {
    format!("[{}]", name.replace(']', "]]"))
}

/// A cell as the read model takes it (the server printed it as text by its kind, see [`select_expression`]).
fn typed(v: Option<&str>, kind: Kind) -> Value {
    let Some(v) = v else {
        return Value::Null;
    };
    match kind {
        Kind::Bytes => Value::String(format!("\\x{v}")),
        Kind::Bool => Value::Bool(matches!(v, "1") || v.eq_ignore_ascii_case("true")),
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
        Kind::DateTime | Kind::Text => Value::String(v.to_owned()),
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
    Ok(match (kind, v) {
        (_, Value::Null) => Param::Null(kind),
        (Kind::Bool, Value::Bool(b)) => Param::Bool(*b),
        (Kind::Bool, other) => Param::Bool(matches!(text(other).as_str(), "true" | "t" | "1")),
        (Kind::Int, Value::Number(n)) if n.as_i64().is_some() => Param::Int(n.as_i64().unwrap()),
        (Kind::Int, Value::String(s)) if s.parse::<i64>().is_ok() => Param::Int(s.parse().unwrap()),
        (Kind::Bytes, Value::String(s)) => Param::Bytes(
            s.strip_prefix("\\x")
                .and_then(|h| hex::decode(h).ok())
                .ok_or("not a binary value")?,
        ),
        (_, other) => Param::Text(text(other)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let (_, predicate) = scope(t, "@P1");
            assert!(
                predicate.contains("@P1") || t == "keycloak_group",
                "{t}: {predicate}"
            );
        }
    }

    #[test]
    fn types_by_sql_server_name() {
        assert_eq!(kind("bit"), Kind::Bool);
        assert_eq!(kind("tinyint"), Kind::Int);
        assert_eq!(kind("varbinary"), Kind::Bytes);
        assert_eq!(kind("datetime2"), Kind::DateTime);
        assert_eq!(kind("nvarchar"), Kind::Text);
    }

    #[test]
    fn values_cross_as_the_read_model_types_them() {
        assert_eq!(typed(Some("1"), Kind::Bool), Value::Bool(true));
        assert_eq!(typed(Some("0"), Kind::Bool), Value::Bool(false));
        assert_eq!(typed(Some("42"), Kind::Int), Value::from(42));
        assert_eq!(typed(Some("ab01"), Kind::Bytes), Value::from("\\xab01"));
        assert_eq!(typed(None, Kind::Text), Value::Null);
        assert_eq!(
            bind(Kind::Bool, &Value::Bool(true)).unwrap(),
            Param::Bool(true)
        );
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
    fn names_are_bracket_quoted() {
        assert_eq!(quoted("REALM"), "[REALM]");
        assert_eq!(quoted("a]b"), "[a]]b]");
    }
}
