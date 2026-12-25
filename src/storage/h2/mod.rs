//! The dev-file store: Keycloak's H2 database in `data/h2/keycloakdb.mv.db`, read and written with h2-rs
//! (`crates/h2-rs`), so a directory written by Keycloak 26.5.3 serves keyclaw unchanged and the other way round.
//!
//! What Keycloak does with it at startup is what it does with PostgreSQL (`QuarkusJpaConnectionProviderFactory`,
//! `src/storage/postgres/mod.rs`): read the newest `MIGRATION_MODEL` row, judge the changelog, run Liquibase on an
//! empty database, add the model migration row, create the master realm when there is none. Liquibase is replaced by
//! its own JDBC program, recorded from the oracle (`golden/liquibase.java`, `tests/h2.rs`) and replayed by h2-rs's
//! `ConvertTraceFile` replayer: the objects get the names and ids H2 gave them under the oracle.
//!
//! h2-rs values are `!Send` (a connection holds its session in an `Rc`, open databases sit in a thread-local
//! registry), so one OS thread owns the database: [`Store`] sends it jobs through a channel. One session at a time,
//! as h2-rs requires (a write meeting another open transaction fails at once instead of waiting).
//!
//! The server reads from the in-memory tables of `store::Backend::Memory`, loaded from the database at startup; every
//! write is first committed here (`store.rs`), so the file always holds what the server answered from.

use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};

use h2database::jdbc::{JdbcConnection, JdbcPreparedStatement, JdbcResultSet};
use serde_json::Value;

use crate::config::Config;
use crate::logging;
use crate::realm::{Table, Tables};
use crate::storage::postgres::{self, Failure, ModelVersion, VERSION};
use crate::store::Write;

mod export;

/// Liquibase's JDBC program on an empty database, as the oracle ran it.
const PROGRAM: &str = include_str!("golden/liquibase.java");
/// The connection URL the recorded program opens (`tests/h2.rs`).
const RECORDED_URL: &str = "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0";
const DEPLOYMENT_ID: &str = "{{deployment-id}}";

/// The JDBC URL of the default datasource of `dev-file` / `dev-mem`: `Database.Vendor.H2`'s default URL
/// (`Database.java:105-122`), `db-url-properties` appended and `DatabasePropertyMappers.amendH2` (`:161-186`); an
/// explicit `db-url` as given.
pub fn url(config: &Config) -> String {
    if let Some(url) = config.value("db-url") {
        return url;
    }
    let mut url = if config.value("db").as_deref() == Some("dev-mem") {
        "jdbc:h2:mem:keycloakdb".to_owned()
    } else {
        let home = config.value("db-url-path").unwrap_or_else(|| config.home());
        let data = config
            .system_properties
            .get("kc.data.dir")
            .cloned()
            .unwrap_or_else(|| "data".into());
        format!("jdbc:h2:file:{home}/{data}/h2/keycloakdb")
    };
    if let Some(properties) = config.value("db-url-properties") {
        url.push_str(&properties);
    }
    if !url.contains("NON_KEYWORDS=") {
        url.push_str(";NON_KEYWORDS=VALUE");
    }
    if !url.contains("DB_CLOSE_ON_EXIT=") {
        url.push_str(";DB_CLOSE_ON_EXIT=FALSE");
    }
    if !url.contains("DB_CLOSE_DELAY=") {
        url.push_str(";DB_CLOSE_DELAY=0");
    }
    // `db-schema`: Hibernate's and Liquibase's default schema, H2's `SCHEMA` setting here ([`Settings`]).
    if let Some(schema) = config.value("db-schema").filter(|s| !s.is_empty()) {
        url.push_str(";SCHEMA=");
        url.push_str(&schema_identifier(&schema));
    }
    url
}

/// The schema as Liquibase writes it into H2 statements: an identifier of word characters is unquoted (H2 folds it to
/// upper case, as it did the `INIT=CREATE SCHEMA IF NOT EXISTS keycloak` that made it), any other name is quoted and
/// keeps its case (`keycloak-t`; oracle, `PreserveSchemaCaseLiquibaseTest`'s and `CaseSensitiveSchemaTest`'s options).
fn schema_identifier(schema: &str) -> String {
    let word = schema
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !schema.starts_with(|c: char| c.is_ascii_digit());
    if word {
        schema.to_ascii_uppercase()
    } else {
        format!("\"{}\"", schema.replace('"', "\"\""))
    }
}

/// The name an identifier has in `INFORMATION_SCHEMA` (quotes removed; unquoted names are upper case already).
fn schema_name(identifier: &str) -> String {
    match identifier
        .strip_prefix('"')
        .and_then(|i| i.strip_suffix('"'))
    {
        Some(quoted) => quoted.replace("\"\"", "\""),
        None => identifier.to_owned(),
    }
}

/// A URL's settings that h2-rs does not take, split off: `INIT=<statements>` (H2 runs them on every connection,
/// `\;` separating statements) and `SCHEMA=<identifier>` (the default schema, which must exist by then). The `base`
/// is the URL without them.
#[derive(Debug, Default, PartialEq)]
struct Settings {
    base: String,
    init: Vec<String>,
    schema: Option<String>,
}

impl Settings {
    fn of(url: &str) -> Settings {
        let mut out = Settings::default();
        let mut parts: Vec<String> = Vec::new();
        // Settings end at an unescaped `;`.
        let mut current = String::new();
        let mut chars = url.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && chars.peek() == Some(&';') {
                current.push_str("\\;");
                chars.next();
            } else if c == ';' {
                parts.push(std::mem::take(&mut current));
            } else {
                current.push(c);
            }
        }
        parts.push(current);
        let mut parts = parts.into_iter();
        out.base = parts.next().unwrap_or_default();
        for setting in parts {
            let (name, value) = setting.split_once('=').unwrap_or((&setting, ""));
            match name.to_ascii_uppercase().as_str() {
                "INIT" => out.init.extend(
                    value
                        .split("\\;")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                ),
                "SCHEMA" => out.schema = Some(value.to_owned()),
                _ => {
                    out.base.push(';');
                    out.base.push_str(&setting);
                }
            }
        }
        out
    }
}

/// The database file's directory and name of a `jdbc:h2:file:` URL (`None` for other URLs).
fn file_location(url: &str) -> Option<(String, String)> {
    let path = url.strip_prefix("jdbc:h2:file:")?;
    let path = path.split(';').next().unwrap_or(path);
    let (dir, name) = path.rsplit_once('/')?;
    Some((dir.to_owned(), name.to_owned()))
}

/// Liquibase's program for the database at `url`, with a fresh deployment id; it closes its connections at the end.
fn program(url: &str, deployment_id: &str) -> String {
    let settings = Settings::of(url);
    let mut program = adapt(
        &PROGRAM
            .replace(RECORDED_URL, &settings.base)
            .replace(DEPLOYMENT_ID, deployment_id),
        &settings,
    );
    program.push_str("conn0.close();\nconn1.close();\n");
    program
}

/// Liquibase's recorded program (qualified with `PUBLIC.`) for the database `settings` describe: the schema's name
/// in place of `PUBLIC` (the oracle's statements with `db-schema` differ in nothing else, tests/h2.rs), and the URL's
/// `INIT` statements run on each connection as H2 does when it connects, before the program's own calls.
fn adapt(text: &str, settings: &Settings) -> String {
    let text = match &settings.schema {
        Some(schema) => text.replace("PUBLIC.", &format!("{}.", schema.replace('"', "\\\""))),
        None => text.to_owned(),
    };
    if settings.init.is_empty() {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        out.push_str(line);
        out.push('\n');
        if let Some(rest) = line.strip_prefix("Connection conn")
            && let Some((n, _)) = rest.split_once(' ')
        {
            out.push_str(&format!(
                "Statement initStat{n} = conn{n}.createStatement();\n"
            ));
            for sql in &settings.init {
                let sql = sql.replace('\\', "\\\\").replace('"', "\\\"");
                out.push_str(&format!("initStat{n}.execute(\"{sql}\");\n"));
            }
        }
    }
    out
}

/// The example JPA entity provider's part of Liquibase's program (`ExampleJpaEntityProvider` of the old suite's JAR), recorded from the oracle (`tests/h2.rs`): it runs on the master program's connection right before
/// that program's lock release ([`release_anchor`]).
const EXAMPLE_PROGRAM: &str = include_str!("golden/example-changelog.java");
const EXAMPLE_DEPLOYMENT_ID: &str = "{{example-deployment-id}}";

/// The index of the master program's lock release among its `lines`: the last run of calls on the lock connection
/// (`conn1`), which `CustomLockService.releaseLock` commits after the last changelog ran.
pub fn release_anchor(lines: &[&str]) -> usize {
    let last = lines
        .iter()
        .rposition(|l| l.starts_with("conn1."))
        .expect("the lock connection's release");
    let mut i = last;
    while i > 0 && lines[i - 1].starts_with("conn1.") {
        i -= 1;
    }
    i
}

/// The example changelog's calls with a fresh deployment id.
fn example_program(deployment_id: &str) -> String {
    EXAMPLE_PROGRAM.replace(EXAMPLE_DEPLOYMENT_ID, deployment_id)
}

/// Where the replay of Liquibase's program goes: the database file's directory, or `mem:`.
fn replay_dir(url: &str) -> Result<String, String> {
    match file_location(url) {
        Some((dir, _)) => Ok(dir),
        None if url.starts_with("jdbc:h2:mem:") => Ok("mem:".to_owned()),
        None => Err(format!("keyclaw cannot create the dev store at {url}")),
    }
}

/// Runs `text` on `replayer`; the first error of this part is the result.
fn run_part(
    replayer: &mut h2database::tools::trace_replay::Replayer,
    text: &str,
) -> Result<(), String> {
    let before = replayer.records().len();
    replayer.run(&h2database::tools::trace_replay::parse_program(text));
    match replayer.records()[before..].iter().find(|r| r.kind == "E") {
        Some(e) => Err(format!(
            "Liquibase's program failed at line {}: {}",
            e.line,
            e.fields.join(" ")
        )),
        None => Ok(()),
    }
}

/// Runs Liquibase's recorded program on the (empty) database at `url`, on the calling thread. The first error is the
/// result; the program stops at nothing (a failed call is recorded and the next one runs, as the replayer does).
/// With `example`, the example changelog runs before the lock release; `between` is called just before it
/// (`QuarkusJpaUpdaterProvider.update`'s records between the two changelogs).
fn replay_with(url: &str, example: bool, between: impl FnOnce()) -> Result<(), String> {
    replay_over(url, &[], example, between)
}

/// The tables of Liquibase's own a database can hold while its changelog has not run: `DATABASECHANGELOG` and
/// `DATABASECHANGELOGLOCK`, which a `migration-strategy=manual` export leaves.
const CHANGELOG_TABLES: [&str; 2] = ["DATABASECHANGELOG", "DATABASECHANGELOGLOCK"];

/// `program` without the creation of the changelog tables in `existing` (and, for the lock table, its rows):
/// Liquibase creates them only when they are missing (`StandardChangeLogHistoryService.init`, `CustomLockService.init`).
fn without_existing(program: &str, existing: &[String]) -> String {
    if existing.is_empty() {
        return program.to_owned();
    }
    let drop = |line: &str| {
        existing.iter().any(|table| {
            let created =
                line.contains("execute(\"CREATE TABLE ") && line.contains(&format!(".{table} ("));
            let rows = table == "DATABASECHANGELOGLOCK"
                && line.contains(&format!(".{table} (ID, LOCKED) VALUES"));
            created || rows
        })
    };
    program.split_inclusive('\n').filter(|l| !drop(l)).collect()
}

/// [`replay_with`] on a database that already holds the changelog tables in `existing`.
fn replay_over(
    url: &str,
    existing: &[String],
    example: bool,
    between: impl FnOnce(),
) -> Result<(), String> {
    let dir = replay_dir(url)?;
    let text = without_existing(&program(url, &postgres::deployment_id()), existing);
    let mut replayer = h2database::tools::trace_replay::Replayer::new(&dir);
    if !example {
        return run_part(&mut replayer, &text);
    }
    let lines: Vec<&str> = text.lines().collect();
    // The appended closes are not the release; the anchor is found on the recorded program.
    let anchor = release_anchor(&lines[..lines.len() - 2]);
    let master = lines[..anchor].join("\n") + "\n";
    let release = lines[anchor..].join("\n") + "\n";
    run_part(&mut replayer, &master)?;
    between();
    let example = adapt(
        &example_program(&postgres::deployment_id()),
        &Settings::of(url),
    );
    run_part(&mut replayer, &example)?;
    run_part(&mut replayer, &release)
}

fn replay(url: &str) -> Result<(), String> {
    replay_with(url, false, || {})
}

/// The example changelog alone, on a database whose master changelog has run (the JAR added to an existing
/// database): on its own connection, committed at the end.
fn replay_example(url: &str) -> Result<(), String> {
    let dir = replay_dir(url)?;
    let settings = Settings::of(url);
    let text = adapt(
        &format!(
            "Connection conn0 = DriverManager.getConnection(\"{}\", \"\", \"\");\nconn0.setAutoCommit(false);\n{}\
             conn0.setAutoCommit(true);\nconn0.commit();\nconn0.close();\n",
            settings.base,
            example_program(&postgres::deployment_id())
        ),
        &settings,
    );
    let mut replayer = h2database::tools::trace_replay::Replayer::new(&dir);
    run_part(&mut replayer, &text)
}

/// Creates the schema of an empty database at `url` as Liquibase does (`tests/h2.rs` compares it with the oracle's).
pub fn initialize(url: &str) -> Result<(), String> {
    if let Some((dir, _)) = file_location(url) {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    }
    replay(url)
}

/// [`initialize`] with the old suite's JAR in `providers/`: the example JPA entity provider's changelog too.
pub fn initialize_with_example(url: &str) -> Result<(), String> {
    if let Some((dir, _)) = file_location(url) {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    }
    replay_with(url, true, || {})
}

// ---------------------------------------------------------------------------------------------------------------
// The store thread

/// The database's open connection, on its own thread.
pub struct Session {
    conn: Option<JdbcConnection>,
    url: String,
    /// Each table's columns and their INFORMATION_SCHEMA data types, upper case, in ordinal order.
    columns: HashMap<String, Vec<(String, String)>>,
    /// A new install's boot transaction is open ([`Store::begin_boot`]): every write joins it, nothing commits until
    /// [`Store::commit_boot`].
    boot: bool,
}

type Job = Box<dyn FnOnce(&mut Session) + Send>;

/// What runs after a write's commit, on the store's thread, before the writer is answered (the in-memory apply).
pub type AfterCommit = Box<dyn FnOnce(Option<&Tables>, &[Write]) + Send>;

/// One request's writes: whole tables of rows (realm creation), then `writes`, as one unit that commits or fails alone.
struct WriteJob {
    tables: Option<Tables>,
    writes: Vec<Write>,
    after: AfterCommit,
    reply: tokio::sync::oneshot::Sender<Result<(), String>>,
}

impl WriteJob {
    fn statements(&self, s: &mut Session) -> Result<(), String> {
        if let Some(tables) = &self.tables {
            s.insert_rows(tables)?;
        }
        s.apply_all(&self.writes)
    }

    fn answer(self, r: Result<(), String>) {
        if r.is_ok() {
            (self.after)(self.tables.as_ref(), &self.writes);
        }
        let _ = self.reply.send(r);
    }
}

enum Task {
    Call(Job),
    Write(WriteJob),
}

/// Runs the tasks in arrival order. Write jobs queued together commit together (group commit): each runs under its own
/// savepoint, so a failing one is rolled back alone, then one commit makes the whole group durable, and only then is
/// each applied in memory and answered, in order. A group of one is a plain transaction, as before.
fn run_tasks(session: &mut Session, inbox: mpsc::Receiver<Task>) {
    let mut next = inbox.recv().ok();
    while let Some(task) = next.take() {
        let job = match task {
            Task::Call(job) => {
                job(session);
                next = inbox.recv().ok();
                continue;
            }
            Task::Write(job) => job,
        };
        let mut group = vec![job];
        loop {
            match inbox.try_recv() {
                Ok(Task::Write(job)) => group.push(job),
                Ok(call) => {
                    next = Some(call);
                    break;
                }
                Err(_) => break,
            }
        }
        commit_group(session, group);
        if next.is_none() {
            next = inbox.recv().ok();
        }
    }
}

fn commit_group(s: &mut Session, group: Vec<WriteJob>) {
    if s.boot || group.len() == 1 {
        // Inside the boot transaction each job is a savepoint of it already ([`Session::transaction`]).
        for job in group {
            let r = s.transaction(|s| job.statements(s));
            job.answer(r);
        }
        return;
    }
    let mut results = Vec::with_capacity(group.len());
    for job in &group {
        let r = s
            .conn()
            .and_then(|c| c.set_savepoint().map_err(message))
            .and_then(|sp| {
                job.statements(s).inspect_err(|_| {
                    let _ = s.conn().map(|c| c.rollback_to_savepoint(&sp));
                })
            });
        results.push(r);
    }
    let committed = s.conn().and_then(|c| c.commit().map_err(message));
    if let Err(e) = committed {
        let _ = s.conn().map(|c| c.rollback());
        for (job, r) in group.into_iter().zip(results) {
            job.answer(r.and(Err(e.clone())));
        }
        return;
    }
    for (job, r) in group.into_iter().zip(results) {
        job.answer(r);
    }
}

/// The H2 database of the dev-file store: jobs run in order on the thread that owns the connection.
pub struct Store {
    jobs: Mutex<Option<mpsc::Sender<Task>>>,
    /// Writers share it ([`Order::share`]); a reload of the whole read model from the file takes it alone
    /// ([`Order::lock`]), so no write's in-memory apply lands between that load and its install.
    pub order: Order,
}

/// See [`Store::order`].
pub struct Order(tokio::sync::RwLock<()>);

impl Default for Order {
    fn default() -> Self {
        Self::new()
    }
}

impl Order {
    /// A new, free order (one per durable mirror, `storage::mirror`).
    pub fn new() -> Order {
        Order(tokio::sync::RwLock::new(()))
    }

    /// Excludes every writer until the guard drops.
    pub async fn lock(&self) -> tokio::sync::RwLockWriteGuard<'_, ()> {
        self.0.write().await
    }

    /// Held by a writer from submitting its writes until their in-memory apply; writers do not exclude each other.
    pub async fn share(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.0.read().await
    }
}

static STORE: OnceLock<Store> = OnceLock::new();

/// The dev-file store, once startup installed it.
pub fn store() -> Option<&'static Store> {
    STORE.get()
}

/// Closes the database (H2's clean shutdown) before the process exits; nothing without a dev-file store.
pub fn close() {
    if let Some(store) = STORE.get() {
        let _ = store.call_blocking(|s| {
            if let Some(mut conn) = s.conn.take() {
                let _ = conn.close();
            }
        });
        store.jobs.lock().unwrap().take();
    }
}

impl Store {
    /// Opens the database at `url` (creating the directory of a file database) on a new thread.
    pub fn open(url: &str) -> Result<Store, String> {
        if let Some((dir, _)) = file_location(url) {
            std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
        }
        let (jobs, inbox) = mpsc::channel::<Task>();
        let (ready, opened) = mpsc::channel::<Result<(), String>>();
        let url = url.to_owned();
        let settings = Settings::of(&url);
        std::thread::Builder::new()
            .name("h2".into())
            .spawn(move || {
                let mut conn = match JdbcConnection::connect(&settings.base, "", "") {
                    Ok(conn) => conn,
                    Err(e) => {
                        let _ = ready.send(Err(e.message()));
                        return;
                    }
                };
                // H2 connects, runs `INIT`, then sets the `SCHEMA`.
                let mut setup: Vec<String> = settings.init.clone();
                if let Some(schema) = &settings.schema {
                    setup.push(format!("SET SCHEMA {schema}"));
                    SCHEMA.with(|s| *s.borrow_mut() = (schema.clone(), schema_name(schema)));
                }
                for sql in &setup {
                    if let Err(e) = conn.create_statement().execute_update(sql) {
                        let _ = ready.send(Err(e.message()));
                        return;
                    }
                }
                if let Err(e) = conn.set_auto_commit(false) {
                    let _ = ready.send(Err(e.message()));
                    return;
                }
                let _ = ready.send(Ok(()));
                let mut session = Session {
                    conn: Some(conn),
                    url,
                    columns: HashMap::new(),
                    boot: false,
                };
                run_tasks(&mut session, inbox);
                if let Some(mut conn) = session.conn.take() {
                    let _ = conn.close();
                }
            })
            .map_err(|e| e.to_string())?;
        opened.recv().map_err(|e| e.to_string())??;
        Ok(Store {
            jobs: Mutex::new(Some(jobs)),
            order: Order(tokio::sync::RwLock::new(())),
        })
    }

    fn send(&self, job: Job) -> Result<(), String> {
        self.send_task(Task::Call(job))
    }

    fn send_task(&self, job: Task) -> Result<(), String> {
        self.jobs
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| "the dev-file store is closed".to_owned())?
            .send(job)
            .map_err(|_| "the dev-file store's thread has stopped".to_owned())
    }

    /// Runs `f` on the store's thread and waits for it, blocking the caller (startup).
    pub fn call_blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Session) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = mpsc::channel();
        self.send(Box::new(move |s| {
            let _ = tx.send(f(s));
        }))?;
        rx.recv()
            .map_err(|_| "the dev-file store's thread has stopped".to_owned())
    }

    /// Runs `f` on the store's thread.
    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Session) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.send(Box::new(move |s| {
            let _ = tx.send(f(s));
        }))?;
        rx.await
            .map_err(|_| "the dev-file store's thread has stopped".to_owned())
    }

    /// Commits `tables` (whole tables of rows, realm creation) and then `writes` as one unit, runs `after` on the
    /// store's thread once that commit is done, and only then answers. Writers that queue meanwhile share one commit
    /// (see [`run_tasks`]); `after` runs in commit order, so the in-memory model sees writes in the database's order
    /// without a lock held across the round trip.
    pub async fn write(
        &self,
        tables: Option<Tables>,
        writes: Vec<Write>,
        after: AfterCommit,
    ) -> Result<(), String> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        self.send_task(Task::Write(WriteJob {
            tables,
            writes,
            after,
            reply,
        }))?;
        answer
            .await
            .map_err(|_| "the dev-file store's thread has stopped".to_owned())?
    }

    /// Opens a new install's boot transaction (`KeycloakApplication.bootstrap`'s `runJobInTransaction`,
    /// KeycloakApplication.java:139-152): until [`Store::commit_boot`] or [`Store::roll_back_boot`], every
    /// [`Session::transaction`] is a savepoint inside it, so `createMasterRealm`, the startup import and
    /// `createTemporaryAdmin` commit once. A process that ends before the commit leaves none of them in the file.
    pub fn begin_boot(&self) -> Result<(), String> {
        self.call_blocking(|s| s.boot = true)
    }

    /// Commits the boot transaction; nothing when none is open.
    pub async fn commit_boot(&self) -> Result<(), String> {
        self.call(|s| {
            if !std::mem::take(&mut s.boot) {
                return Ok(());
            }
            s.conn()?.commit().map_err(message)
        })
        .await?
    }

    /// Rolls the boot transaction back; nothing when none is open.
    pub async fn roll_back_boot(&self) -> Result<(), String> {
        self.call(|s| {
            if !std::mem::take(&mut s.boot) {
                return Ok(());
            }
            s.conn()?.rollback().map_err(message)
        })
        .await?
    }
}

fn message(e: h2database::message::DbException) -> String {
    e.message()
}

/// Whether a dev-file store error is H2's unique index or primary key violation (`DUPLICATE_KEY_1`, SQLState 23505):
/// the store's errors are [`message`]s, which H2 always ends with `[<error code>-<build>]`. Admin commits answer it as
/// PostgreSQL's `duplicate key` (Hibernate's `ConstraintViolationException`, a `ModelDuplicateException` to Keycloak).
pub fn is_unique_violation(message: &str) -> bool {
    message.contains(&format!("[{}-", h2database::message::DUPLICATE_KEY_1))
}

/// Hibernate's statements whose flush meets a unique index on a duplicate admin write, as the oracle's H2 trace
/// prints them (`insert`: the entity's columns, the id last; `update`: every updatable column, then the id).
pub mod statements {
    pub const CLIENT_INSERT: &str = "insert into CLIENT (ALWAYS_DISPLAY_IN_CONSOLE,BASE_URL,BEARER_ONLY,CLIENT_AUTHENTICATOR_TYPE,CLIENT_ID,CONSENT_REQUIRED,DESCRIPTION,DIRECT_ACCESS_GRANTS_ENABLED,ENABLED,FRONTCHANNEL_LOGOUT,FULL_SCOPE_ALLOWED,IMPLICIT_FLOW_ENABLED,MANAGEMENT_URL,NAME,NODE_REREG_TIMEOUT,NOT_BEFORE,PROTOCOL,PUBLIC_CLIENT,REALM_ID,REGISTRATION_TOKEN,ROOT_URL,SECRET,SERVICE_ACCOUNTS_ENABLED,STANDARD_FLOW_ENABLED,SURROGATE_AUTH_REQUIRED,ID) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    pub const CLIENT_UPDATE: &str = "update CLIENT set ALWAYS_DISPLAY_IN_CONSOLE=?,BASE_URL=?,BEARER_ONLY=?,CLIENT_AUTHENTICATOR_TYPE=?,CLIENT_ID=?,CONSENT_REQUIRED=?,DESCRIPTION=?,DIRECT_ACCESS_GRANTS_ENABLED=?,ENABLED=?,FRONTCHANNEL_LOGOUT=?,FULL_SCOPE_ALLOWED=?,IMPLICIT_FLOW_ENABLED=?,MANAGEMENT_URL=?,NAME=?,NODE_REREG_TIMEOUT=?,NOT_BEFORE=?,PROTOCOL=?,PUBLIC_CLIENT=?,REALM_ID=?,REGISTRATION_TOKEN=?,ROOT_URL=?,SECRET=?,SERVICE_ACCOUNTS_ENABLED=?,STANDARD_FLOW_ENABLED=?,SURROGATE_AUTH_REQUIRED=? where ID=?";
    pub const GROUP_INSERT: &str = "insert into KEYCLOAK_GROUP (DESCRIPTION,NAME,PARENT_GROUP,REALM_ID,TYPE,ID) values (?,?,?,?,?,?)";
    pub const CLIENT_SCOPE_INSERT: &str =
        "insert into CLIENT_SCOPE (DESCRIPTION,NAME,PROTOCOL,REALM_ID,ID) values (?,?,?,?,?)";
    pub const CLIENT_SCOPE_UPDATE: &str =
        "update CLIENT_SCOPE set DESCRIPTION=?,NAME=?,PROTOCOL=?,REALM_ID=? where ID=?";
    pub const ROLE_UPDATE: &str = "update KEYCLOAK_ROLE set CLIENT=?,CLIENT_REALM_CONSTRAINT=?,CLIENT_ROLE=?,DESCRIPTION=?,NAME=?,REALM_ID=? where ID=?";
    pub const IDENTITY_PROVIDER_INSERT: &str = "insert into IDENTITY_PROVIDER (ADD_TOKEN_ROLE,PROVIDER_ALIAS,AUTHENTICATE_BY_DEFAULT,PROVIDER_DISPLAY_NAME,ENABLED,FIRST_BROKER_LOGIN_FLOW_ID,HIDE_ON_LOGIN,LINK_ONLY,ORGANIZATION_ID,POST_BROKER_LOGIN_FLOW_ID,PROVIDER_ID,REALM_ID,STORE_TOKEN,TRUST_EMAIL,INTERNAL_ID) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    pub const IDENTITY_PROVIDER_UPDATE: &str = "update IDENTITY_PROVIDER set ADD_TOKEN_ROLE=?,PROVIDER_ALIAS=?,AUTHENTICATE_BY_DEFAULT=?,PROVIDER_DISPLAY_NAME=?,ENABLED=?,FIRST_BROKER_LOGIN_FLOW_ID=?,HIDE_ON_LOGIN=?,LINK_ONLY=?,ORGANIZATION_ID=?,POST_BROKER_LOGIN_FLOW_ID=?,PROVIDER_ID=?,REALM_ID=?,STORE_TOKEN=?,TRUST_EMAIL=? where INTERNAL_ID=?";
}

/// The table and the parameter columns, in order, of one of [`statements`].
fn statement_shape(sql: &str) -> Option<(&str, Vec<&str>)> {
    if let Some(rest) = sql.strip_prefix("insert into ") {
        let (table, rest) = rest.split_once(" (")?;
        let (columns, _) = rest.split_once(')')?;
        return Some((table, columns.split(',').collect()));
    }
    let rest = sql.strip_prefix("update ")?;
    let (table, rest) = rest.split_once(" set ")?;
    let (set, id) = rest.split_once(" where ")?;
    let mut columns: Vec<&str> = set
        .split(',')
        .filter_map(|a| a.strip_suffix("=?"))
        .collect();
    columns.push(id.strip_suffix("=?")?);
    Some((table, columns))
}

/// A duplicate admin write on the dev-file store as Keycloak's flush meets it: Hibernate runs `sql` (one of
/// [`statements`]) and H2 refuses it with `DUPLICATE_KEY_1`, which `SqlExceptionHelper.logExceptions` logs before the
/// transaction rolls back. keyclaw refuses the write before writing, so here the statement runs for real against
/// the row `source` selects (an `insert` copies it under a fresh id; `set` overrides columns, as an `update` of it
/// does) and is rolled back, so H2 itself reports the index, the existing row's key and values and consumes the row
/// key the oracle's failed insert consumes. Logs nothing: the oracle's `HHH100503`, `HHH000247` and H2 records are
/// JVM-library output. Nothing without a dev-file store.
pub async fn flush_violation(
    sql: &'static str,
    source: Vec<(&'static str, Value)>,
    set: Vec<(&'static str, Value)>,
) {
    let Some(store) = store() else {
        return;
    };
    // The statement's run is what consumes the row key; the Hibernate and H2 records it would log are JVM-library
    // output, which keyclaw does not print.
    let _ = store
        .call(move |s| s.undone(|s| s.violation(sql, &source, &set)))
        .await;
}

thread_local! {
    /// The store thread's default schema: its identifier as a statement writes it and its `INFORMATION_SCHEMA` name.
    static SCHEMA: std::cell::RefCell<(String, String)> =
        const { std::cell::RefCell::new((String::new(), String::new())) };
}

/// The identifier of the store thread's schema (`PUBLIC` unless the URL has a `SCHEMA`).
fn schema_ref() -> String {
    SCHEMA.with(|s| match s.borrow().0.as_str() {
        "" => "\"PUBLIC\"".to_owned(),
        id => id.to_owned(),
    })
}

/// The store thread's schema as `INFORMATION_SCHEMA.COLUMNS.TABLE_SCHEMA` has it.
fn schema_literal() -> String {
    SCHEMA.with(|s| match s.borrow().1.as_str() {
        "" => "PUBLIC".to_owned(),
        name => name.to_owned(),
    })
}

/// `<schema>."<TABLE>"` for a keyclaw (lower case) table name.
fn table_ref(table: &str) -> String {
    format!("{}.\"{}\"", schema_ref(), table.to_ascii_uppercase())
}

fn column_ref(column: &str) -> String {
    format!("\"{}\"", column.to_ascii_uppercase())
}

/// The bytes of PostgreSQL's `bytea` hex text (`\x<hex>`; the prefix may be missing); `None` when it is not hex.
fn bytea(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("\\x").unwrap_or(s)).ok()
}

/// A value as text, as the memory backend compares and PostgreSQL's `::text` prints it.
fn text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

impl Session {
    fn conn(&mut self) -> Result<&mut JdbcConnection, String> {
        self.conn
            .as_mut()
            .ok_or_else(|| "the dev-file store is closed".to_owned())
    }

    /// Runs `f` and commits, or rolls back what it did and returns its error. Inside a boot transaction `f` runs under
    /// a savepoint instead: its writes join the boot transaction, or are rolled back to the savepoint on error.
    pub fn transaction<T>(
        &mut self,
        f: impl FnOnce(&mut Session) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.boot {
            let savepoint = self.conn()?.set_savepoint().map_err(message)?;
            return match f(self) {
                Ok(v) => Ok(v),
                Err(e) => {
                    let _ = self.conn()?.rollback_to_savepoint(&savepoint);
                    Err(e)
                }
            };
        }
        match f(self) {
            Ok(v) => {
                self.conn()?.commit().map_err(message)?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn()?.rollback();
                Err(e)
            }
        }
    }

    /// Runs `f` and undoes whatever it wrote: a rollback, or back to a savepoint inside a boot transaction.
    fn undone<T>(&mut self, f: impl FnOnce(&mut Session) -> T) -> T {
        if !self.boot {
            let v = f(self);
            let _ = self.conn().map(|c| c.rollback());
            return v;
        }
        let savepoint = self.conn().and_then(|c| c.set_savepoint().map_err(message));
        let v = f(self);
        if let Ok(sp) = &savepoint {
            let _ = self.conn().map(|c| c.rollback_to_savepoint(sp));
        }
        v
    }

    /// Rows of a query, each value as `ResultSet.getString` reads it; the statement is logged under
    /// `org.hibernate.SQL` ([`crate::logging::sql_statement`]).
    pub fn query(
        &mut self,
        sql: &str,
        params: &[Option<String>],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        crate::logging::sql_statement(|| sql.to_owned());
        self.query_quiet(sql, params)
    }

    /// [`Session::query`] without the log record: for what Keycloak runs through plain JDBC or Liquibase, which the
    /// oracle never prints under `org.hibernate.SQL` (schema metadata, the migration-model probe, the changelog
    /// check; `dist_logging_levels` invocation 4 prints no statement record before `bootstrap`).
    pub fn query_quiet(
        &mut self,
        sql: &str,
        params: &[Option<String>],
    ) -> Result<Vec<Vec<Option<String>>>, String> {
        let conn = self.conn()?;
        let mut st = conn.prepare_statement(sql).map_err(message)?;
        for (i, p) in params.iter().enumerate() {
            st.set_string(i as i32 + 1, p.clone()).map_err(message)?;
        }
        let rs = st.execute_query().map_err(message)?;
        Ok((0..rs.row_count())
            .map(|r| (0..rs.columns().len()).map(|c| cell(&rs, r, c)).collect())
            .collect())
    }

    /// Runs one statement without parameters.
    pub fn update(&mut self, sql: &str) -> Result<i64, String> {
        crate::logging::sql_statement(|| sql.to_owned());
        let conn = self.conn()?;
        conn.create_statement().execute_update(sql).map_err(message)
    }

    fn load_columns(&mut self) -> Result<(), String> {
        if !self.columns.is_empty() {
            return Ok(());
        }
        let rows = self.query_quiet(
            &format!(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = '{}' ORDER BY TABLE_NAME, ORDINAL_POSITION",
                schema_literal().replace('\'', "''")
            ),
            &[],
        )?;
        for r in rows {
            let [Some(table), Some(column), Some(ty)] = [&r[0], &r[1], &r[2]] else {
                continue;
            };
            self.columns
                .entry(table.clone())
                .or_default()
                .push((column.clone(), ty.clone()));
        }
        Ok(())
    }

    fn column_type(&mut self, table: &str, column: &str) -> Result<String, String> {
        self.load_columns()?;
        let (t, c) = (table.to_ascii_uppercase(), column.to_ascii_uppercase());
        self.columns
            .get(&t)
            .and_then(|cols| cols.iter().find(|(name, _)| *name == c))
            .map(|(_, ty)| ty.clone())
            .ok_or_else(|| {
                format!("Column \"{c}\" of table \"{t}\" not found in the dev-file store")
            })
    }

    /// Binds `v` to parameter `i` as PostgreSQL's `json_populate_record` converts JSON for the column's type.
    fn bind(st: &mut JdbcPreparedStatement, i: i32, ty: &str, v: &Value) -> Result<(), String> {
        let r = match (ty, v) {
            (_, Value::Null) => st.set_null(i, 0),
            ("BOOLEAN", Value::Bool(b)) => st.set_boolean(i, *b),
            ("BOOLEAN", other) => match text(other).as_deref() {
                Some("true" | "t" | "1") => st.set_boolean(i, true),
                _ => st.set_boolean(i, false),
            },
            ("INTEGER" | "BIGINT" | "SMALLINT" | "TINYINT", Value::Number(n))
                if n.as_i64().is_some() =>
            {
                st.set_long(i, n.as_i64().unwrap())
            }
            (t, Value::String(s)) if t.starts_with("BINARY") => {
                let bytes = bytea(s).ok_or("not a binary value")?;
                st.set_bytes(i, Some(bytes))
            }
            (_, other) => st.set_string(i, text(other)),
        };
        r.map_err(message)
    }

    fn run(&mut self, sql: &str, binds: &[(String, Value)]) -> Result<(), String> {
        crate::logging::sql_statement(|| sql.to_owned());
        let conn = self.conn()?;
        let mut st = conn.prepare_statement(sql).map_err(message)?;
        for (i, (ty, v)) in binds.iter().enumerate() {
            Self::bind(&mut st, i as i32 + 1, ty, v)?;
        }
        st.execute_update().map_err(message)?;
        Ok(())
    }

    /// The SQL operand for `v` in `column`: a parameter, bound into `binds` with the column's type (a binary column's
    /// JSON form is PostgreSQL's `bytea` text, `\x<hex>`, checked here and bound with `setBytes`).
    fn operand(
        &mut self,
        table: &str,
        column: &str,
        v: &Value,
        binds: &mut Vec<(String, Value)>,
    ) -> Result<String, String> {
        let ty = self.column_type(table, column)?;
        if ty.starts_with("BINARY")
            && let Value::String(s) = v
            && bytea(s).is_none()
        {
            return Err(format!("not a binary value for {table}.{column}"));
        }
        binds.push((ty, v.clone()));
        Ok("?".into())
    }

    fn insert(&mut self, table: &str, values: &[(&str, &Value)]) -> Result<(), String> {
        let mut binds = Vec::with_capacity(values.len());
        let mut operands = Vec::with_capacity(values.len());
        for (c, v) in values {
            operands.push(self.operand(table, c, v, &mut binds)?);
        }
        let columns: Vec<String> = values.iter().map(|(c, _)| column_ref(c)).collect();
        let marks = operands.join(", ");
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({marks})",
            table_ref(table),
            columns.join(", ")
        );
        self.run(&sql, &binds)
    }

    fn condition(
        &mut self,
        table: &str,
        key: &[(&'static str, Value)],
        sql: &mut String,
        binds: &mut Vec<(String, Value)>,
    ) -> Result<(), String> {
        for (i, (c, v)) in key.iter().enumerate() {
            sql.push_str(if i == 0 { " WHERE " } else { " AND " });
            let operand = self.operand(table, c, v, binds)?;
            if table == "offline_client_session" && *c == "client_id" {
                // The row is named by its whole primary key, but the engine's planner costs the index on
                // `(client_id, offline_flag)` as equal to the primary key and takes the first it meets: a range
                // over every session of the client, which grows with the table (30 ms for 5 000 sessions per
                // refresh). An expression over the column cannot use that index, so the primary key's
                // `user_session_id` prefix does.
                sql.push_str(&format!("CONCAT({}, '') = {operand}", column_ref(c)));
            } else {
                sql.push_str(&format!("{} = {operand}", column_ref(c)));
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
                let mut binds = Vec::new();
                let mut assignments = Vec::new();
                for (c, v) in set {
                    let operand = self.operand(table, c, v, &mut binds)?;
                    assignments.push(format!("{} = {operand}", column_ref(c)));
                }
                let mut sql = format!("UPDATE {} SET {}", table_ref(table), assignments.join(", "));
                self.condition(table, key, &mut sql, &mut binds)?;
                self.run(&sql, &binds)
            }
            Write::Delete { table, key } => {
                let mut binds = Vec::new();
                let mut sql = format!("DELETE FROM {}", table_ref(table));
                self.condition(table, key, &mut sql, &mut binds)?;
                self.run(&sql, &binds)
            }
            Write::DeleteIn {
                table,
                column,
                values,
            } => {
                if values.is_empty() {
                    return Ok(());
                }
                let ty = self.column_type(table, column)?;
                let marks = vec!["?"; values.len()].join(", ");
                let sql = format!(
                    "DELETE FROM {} WHERE {} IN ({marks})",
                    table_ref(table),
                    column_ref(column)
                );
                let binds: Vec<(String, Value)> = values
                    .iter()
                    .map(|v| (ty.clone(), Value::String(v.clone())))
                    .collect();
                self.run(&sql, &binds)
            }
        }
    }

    fn apply_all(&mut self, writes: &[Write]) -> Result<(), String> {
        writes.iter().try_for_each(|w| self.apply(w))
    }

    /// Inserts every row of `tables`, table by table.
    pub fn insert_rows(&mut self, tables: &Tables) -> Result<(), String> {
        for t in &tables.0 {
            for row in &t.rows {
                let values: Vec<(&str, &Value)> =
                    t.columns.iter().map(String::as_str).zip(row).collect();
                self.insert(&t.name, &values)?;
            }
        }
        Ok(())
    }

    /// Every table of the database, lower-cased names, values typed as PostgreSQL's `json_agg` types them (booleans,
    /// numbers, text), rows in the order H2 scans them.
    pub fn load_all(&mut self) -> Result<Tables, String> {
        self.load_columns()?;
        let mut names: Vec<String> = self.columns.keys().cloned().collect();
        names.sort();
        let mut tables = Vec::with_capacity(names.len());
        for name in names {
            let columns = self.columns[&name].clone();
            let select: Vec<String> = columns.iter().map(|(c, _)| format!("\"{c}\"")).collect();
            let rows = self.query(
                &format!(
                    "SELECT {} FROM {}.\"{name}\"",
                    select.join(", "),
                    schema_ref()
                ),
                &[],
            )?;
            let rows = rows
                .into_iter()
                .map(|r| {
                    r.into_iter()
                        .zip(&columns)
                        .map(|(v, (_, ty))| typed(v, ty))
                        .collect()
                })
                .collect();
            tables.push(Table {
                name: name.to_ascii_lowercase(),
                columns: columns
                    .iter()
                    .map(|(c, _)| c.to_ascii_lowercase())
                    .collect(),
                rows,
            });
        }
        Ok(Tables(tables))
    }

    /// Every column's `DEFAULT` (INFORMATION_SCHEMA.COLUMNS.COLUMN_DEFAULT), typed as [`Session::load_all`] types
    /// the values H2 reads back: what H2 stores for a column an insert leaves out.
    pub fn column_defaults(&mut self) -> Result<crate::store::Defaults, String> {
        let rows = self.query_quiet(
            &format!(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE, COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = '{}' AND COLUMN_DEFAULT IS NOT NULL",
                schema_literal().replace('\'', "''")
            ),
            &[],
        )?;
        // No rollback after the read: inside a new install's boot transaction it would undo the master realm.
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let [Some(table), Some(column), Some(ty), Some(default)] =
                    [&r[0], &r[1], &r[2], &r[3]]
                else {
                    return None;
                };
                let key = (table.to_ascii_lowercase(), column.to_ascii_lowercase());
                Some((key, typed(default_literal(default), ty)))
            })
            .collect())
    }

    /// The newest `MIGRATION_MODEL` row (id, version); `None` when the table is missing or empty.
    fn latest_migration(&mut self) -> Option<(String, String)> {
        let rows = self
            .query_quiet(
                "SELECT ID, VERSION FROM MIGRATION_MODEL ORDER BY UPDATE_TIME DESC",
                &[],
            )
            .ok()?;
        let _ = self.conn().map(|c| c.rollback());
        rows.into_iter()
            .find_map(|r| Some((r[0].clone()?, r[1].clone()?)))
    }

    /// Whether the example changelog's one changeset is recorded in its own changelog table (missing: not run).
    fn example_ran(&mut self) -> bool {
        use crate::providers::example_entity::{CHANGELOG_TABLE, CHANGESET};
        let rows = self
            .query_quiet(
                &format!("SELECT ID, AUTHOR, FILENAME FROM {CHANGELOG_TABLE}"),
                &[],
            )
            .unwrap_or_default();
        let _ = self.conn().map(|c| c.rollback());
        rows.iter().any(|r| {
            let file = r[2].as_deref().unwrap_or_default();
            (
                r[0].as_deref(),
                r[1].as_deref(),
                file.strip_prefix("classpath:").unwrap_or(file),
            ) == (Some(CHANGESET.0), Some(CHANGESET.1), CHANGESET.2)
        })
    }

    /// Liquibase's `listUnrunChangeSets` against the recorded `(ID, AUTHOR, FILENAME)` triples.
    fn judge(&mut self) -> postgres::Status {
        let ran: std::collections::HashSet<(String, String, String)> = self
            .query_quiet("SELECT ID, AUTHOR, FILENAME FROM DATABASECHANGELOG", &[])
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|r| {
                        let file = r[2].clone()?;
                        let file = file.strip_prefix("classpath:").unwrap_or(&file).to_owned();
                        Some((r[0].clone()?, r[1].clone()?, file))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let _ = self.conn().map(|c| c.rollback());
        postgres::judge_recorded(&ran)
    }

    /// Which of [`CHANGELOG_TABLES`] the store's schema holds.
    fn changelog_tables(&mut self) -> Vec<String> {
        let rows = self
            .query_quiet(
                &format!(
                    "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = '{}'",
                    schema_literal().replace('\'', "''")
                ),
                &[],
            )
            .unwrap_or_default();
        let _ = self.conn().map(|c| c.rollback());
        rows.into_iter()
            .filter_map(|r| r[0].clone())
            .filter(|t| CHANGELOG_TABLES.contains(&t.as_str()))
            .collect()
    }

    /// `MigrationModelAdapter.setStoredVersion`: a fresh tag, unique in the table, and the time in seconds.
    fn store_version(&mut self) -> Result<String, String> {
        let mut tag = postgres::random_tag();
        while !self
            .query_quiet(
                "SELECT 1 FROM MIGRATION_MODEL WHERE ID = ?",
                &[Some(tag.clone())],
            )?
            .is_empty()
        {
            tag = postgres::random_tag();
        }
        let now = (postgres::now_millis() / 1000) as i64;
        crate::logging::sql_statement(|| {
            "insert into MIGRATION_MODEL (UPDATE_TIME,VERSION,ID) values (?,?,?)".to_owned()
        });
        let conn = self.conn()?;
        let mut st = conn
            .prepare_statement(
                "insert into MIGRATION_MODEL (UPDATE_TIME,VERSION,ID) values (?,?,?)",
            )
            .map_err(message)?;
        st.set_long(1, now).map_err(message)?;
        st.set_string(2, Some(VERSION.to_owned()))
            .map_err(message)?;
        st.set_string(3, Some(tag.clone())).map_err(message)?;
        st.execute_update().map_err(message)?;
        Ok(tag)
    }

    /// `DefaultMigrationManager.migrate` for what keyclaw can carry out; returns the resource tag.
    fn migrate_model(&mut self) -> Result<String, Failure> {
        let latest = self.latest_migration();
        let stored = latest.as_ref().and_then(|(_, v)| ModelVersion::parse(v));
        let current = ModelVersion::parse(VERSION).unwrap();
        match stored {
            None => {
                let realms = self
                    .query_quiet("SELECT COUNT(*) FROM REALM", &[])
                    .map_err(failed)?;
                if realms.first().and_then(|r| r[0].as_deref()) != Some("0") {
                    return Err(postgres::unsupported_model_migration("none"));
                }
            }
            Some(v) if v < postgres::LATEST_MIGRATOR => {
                return Err(postgres::unsupported_model_migration(&latest.unwrap().1));
            }
            Some(v) if current < v => postgres::newer_model(&latest.as_ref().unwrap().1)?,
            Some(_) => {}
        }
        if stored.is_none_or(|v| v < current) {
            self.transaction(|s| s.store_version()).map_err(failed)
        } else {
            Ok(latest.map(|(id, _)| id).unwrap_or_default())
        }
    }

    /// The id of the realm named `name`.
    pub fn realm_exists(&mut self, name: &str) -> Result<bool, String> {
        let rows = self.query(
            "SELECT ID FROM REALM WHERE NAME = ?",
            &[Some(name.to_owned())],
        )?;
        let _ = self.conn()?.rollback();
        Ok(!rows.is_empty())
    }

    /// Runs `sql` (one of [`statements`]) on the row `source` selects, `set` applied (an `insert` also gets a fresh
    /// id, its last column), without committing; the error code and message of a `DUPLICATE_KEY_1` refusal.
    fn violation(
        &mut self,
        sql: &str,
        source: &[(&'static str, Value)],
        set: &[(&'static str, Value)],
    ) -> Option<(i32, String)> {
        let (table, columns) = statement_shape(sql)?;
        let table = table.to_ascii_lowercase();
        let mut binds = Vec::new();
        let mut select = format!("SELECT * FROM {}", table_ref(&table));
        self.condition(&table, source, &mut select, &mut binds)
            .ok()?;
        let row = {
            let conn = self.conn().ok()?;
            let mut st = conn.prepare_statement(&select).ok()?;
            for (i, (ty, v)) in binds.iter().enumerate() {
                Self::bind(&mut st, i as i32 + 1, ty, v).ok()?;
            }
            let rs = st.execute_query().ok()?;
            if rs.row_count() == 0 {
                return None;
            }
            let names: Vec<String> = rs
                .columns()
                .iter()
                .map(|(c, _)| c.to_ascii_uppercase())
                .collect();
            names
                .into_iter()
                .enumerate()
                .map(|(c, name)| (name, cell(&rs, 0, c)))
                .collect::<HashMap<String, Option<String>>>()
        };
        let mut values: Vec<(String, Value)> = Vec::with_capacity(columns.len());
        for column in &columns {
            let ty = self.column_type(&table, column).ok()?;
            let v = typed(row.get(*column).cloned().flatten(), &ty);
            values.push((ty, v));
        }
        for (c, v) in set {
            let i = columns.iter().position(|col| col.eq_ignore_ascii_case(c))?;
            values[i].1 = v.clone();
        }
        if sql.starts_with("insert ") {
            values.last_mut()?.1 = Value::String(crate::crypto::uuid_v4());
        }
        let conn = self.conn().ok()?;
        let mut st = conn.prepare_statement(sql).ok()?;
        for (i, (ty, v)) in values.iter().enumerate() {
            Self::bind(&mut st, i as i32 + 1, ty, v).ok()?;
        }
        match st.execute_update() {
            Err(e) if e.error_code == h2database::message::DUPLICATE_KEY_1 => {
                Some((e.error_code, e.message()))
            }
            _ => None,
        }
    }
}

/// The value of a column's `DEFAULT` as INFORMATION_SCHEMA prints it, as `getString` would read the stored value: a
/// literal (`FALSE`, `0`, `'basic-flow'`, `'1'` for a `TINYINT`, quotes doubled inside), `NULL` none. The defaults of
/// Keycloak's schema are all literals; an expression is kept as written.
fn default_literal(default: &str) -> Option<String> {
    let default = default.trim();
    if default.eq_ignore_ascii_case("NULL") {
        return None;
    }
    match default
        .strip_prefix('\'')
        .and_then(|d| d.strip_suffix('\''))
    {
        Some(quoted) => Some(quoted.replace("''", "'")),
        None => Some(default.to_owned()),
    }
}

/// A cell as the read model takes it: `getString`, except a byte-string column (BINARY, BINARY VARYING, BLOB), read
/// with `getBytes` and given as lower-case hex, the digits of PostgreSQL's `bytea` text (H2's `getString` of those is
/// the bytes as UTF-8 text, which loses them).
fn cell(rs: &JdbcResultSet, row: usize, col: usize) -> Option<String> {
    use h2database::value::type_info::vt;
    match rs.type_info(col).value_type {
        vt::BINARY | vt::VARBINARY | vt::BLOB | vt::JAVA_OBJECT => {
            rs.get_bytes(row, col).map(hex::encode)
        }
        _ => rs.get_string(row, col),
    }
}

/// A value read with [`cell`], typed for the read model.
fn typed(v: Option<String>, ty: &str) -> Value {
    let Some(v) = v else {
        return Value::Null;
    };
    match ty {
        "BOOLEAN" => Value::Bool(v.eq_ignore_ascii_case("true")),
        "INTEGER" | "BIGINT" | "SMALLINT" | "TINYINT" => v
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or(Value::String(v)),
        "NUMERIC" | "DECIMAL" | "DOUBLE PRECISION" | "REAL" | "DECFLOAT" => v
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::String(v)),
        // `json_agg` prints timestamps in ISO form and `bytea` as `\x<hex>`; [`cell`] gives a binary value's hex.
        "TIMESTAMP" => Value::String(v.replacen(' ', "T", 1)),
        t if t.starts_with("BINARY") => Value::String(format!("\\x{v}")),
        _ => Value::String(v),
    }
}

/// A failure of a statement while starting, in `ExecutionExceptionHandler`'s words.
fn failed(e: String) -> Failure {
    Failure(vec!["Failed to update database.".into(), e])
}

/// Brings the dev-file database to the state Keycloak 26.5.3 leaves at the end of `postInit`; returns the open store
/// and the resource tag (`Version.RESOURCES_VERSION`, the newest `MIGRATION_MODEL.ID`).
pub fn bootstrap(config: &Config) -> Result<(Store, String), Failure> {
    let url = url(config);
    let store = Store::open(&url)
        .map_err(|e| Failure(vec!["Failed to obtain JDBC connection".into(), e]))?;
    let stopped = |e: String| Failure(vec![e]);
    // `QuarkusJpaConnectionProviderFactory.migration` (`:235-277`), as on PostgreSQL.
    let strategy = postgres::strategy(config);
    let initialize_empty = postgres::initialize_empty(config);
    let config = config.clone();
    let example = crate::providers::example_entity::enabled();
    let tag = store
        .call_blocking(move |s| -> Result<String, Failure> {
            let latest = s.latest_migration();
            s.log_operational_info();
            debug(UPDATER, "Validating if database is updated");
            // `requiresMigration`: only then does `validate` judge the master changelog; otherwise it is VALID. A
            // custom changelog is judged either way (`QuarkusJpaUpdaterProvider.validate`, :232-265).
            let requires_migration = !matches!(&latest, Some((_, version)) if version == VERSION);
            let master = if requires_migration {
                s.judge()
            } else {
                postgres::Status::Valid
            };
            match master {
                postgres::Status::Valid => {
                    if requires_migration {
                        debug(
                            UPDATER,
                            &format!("Validation passed. Database is up-to-date for changelog {CHANGELOG}"),
                        );
                    }
                    if example && !s.example_ran() {
                        // A custom changelog that is not VALID makes the database OUTDATED; `update` runs only it.
                        match strategy {
                            postgres::Strategy::Update => {}
                            postgres::Strategy::Validate => {
                                return Err(postgres::not_up_to_date(strategy, "", 0));
                            }
                            postgres::Strategy::Manual => return Err(postgres::custom_not_exported()),
                        }
                        debug(UPDATER, "Starting database update");
                        if requires_migration {
                            debug(
                                UPDATER,
                                &format!("Database is up to date for changelog {CHANGELOG}"),
                            );
                        }
                        log_example_initializing();
                        replay_example(&s.url).map_err(failed)?;
                        s.columns.clear();
                        super::log_update_summary(postgres::snapshot::example_changesets().len(), 0);
                                            debug(
                            UPDATER,
                            &format!("Completed database update for changelog {EXAMPLE_CHANGELOG}"),
                        );
                    } else {
                        if example {
                            debug(
                                UPDATER,
                                &format!(
                                    "Validation passed. Database is up-to-date for changelog {EXAMPLE_CHANGELOG}"
                                ),
                            );
                        }
                        debug(JPA, "Database is up-to-date");
                    }
                    if let Some((id, _)) = latest.as_ref().filter(|_| !requires_migration) {
                        return Ok(id.clone());
                    }
                }
                // `MANUAL` writes the update script and stops; with a provider's custom changelog Keycloak appends
                // its export too, which keyclaw does not render yet.
                postgres::Status::Empty
                    if !initialize_empty && strategy == postgres::Strategy::Manual && !example =>
                {
                    return Err(export::export_empty(&config, s));
                }
                postgres::Status::Empty
                    if !initialize_empty && strategy != postgres::Strategy::Update =>
                {
                    return Err(postgres::not_initialized(strategy));
                }
                postgres::Status::Empty => {
                    // `QuarkusJpaConnectionProviderFactory.update`'s `waitForLock(DATABASE)`, then
                    // `QuarkusJpaUpdaterProvider.update`, :91-193.
                    let existing = s.changelog_tables();
                    log_lock_table_init(&existing);
                    debug(UPDATER, "Starting database update");
                    logging::info(
                        UPDATER,
                        "main",
                        &format!("Initializing database schema. Using changelog {CHANGELOG}"),
                    );
                    // Liquibase's connections join the database this thread holds open; the custom changelog runs
                    // before the lock release.
                    replay_over(&s.url, &existing, example, || {
                        super::log_update_summary(postgres::snapshot::changesets().len(), 0);
                        debug(
                            UPDATER,
                            &format!("Completed database update for changelog {CHANGELOG}"),
                        );
                        log_example_initializing();
                    })
                    .map_err(failed)?;
                    s.columns.clear();
                    // With the example changelog the callback above logged the master changelog's summary.
                    if example {
                        super::log_update_summary(postgres::snapshot::example_changesets().len(), 0);
                    } else {
                        super::log_update_summary(postgres::snapshot::changesets().len(), 0);
                    }
                    debug(
                        UPDATER,
                        &format!(
                            "Completed database update for changelog {}",
                            if example { EXAMPLE_CHANGELOG } else { CHANGELOG }
                        ),
                    );
                }
                postgres::Status::Outdated { first_unrun, unrun } => {
                    debug(
                        UPDATER,
                        &format!("Validation failed. Database is not up-to-date for changelog {CHANGELOG}"),
                    );
                    return Err(postgres::not_up_to_date(strategy, &first_unrun, unrun));
                }
            }
            // `runJobInTransaction(factory, this::initSchema)` (`QuarkusJpaConnectionProviderFactory.java:126-128`,
            // `:195-198`).
            let transaction = super::transaction::begin(super::transaction::Context::Task, "main");
            debug(JPA, "Calling migrateModel");
            // Its session is the first to start the cache container.
            if let Err(lines) = super::cluster_health_init(&config) {
                transaction.rollback();
                return Err(Failure(lines));
            }
            let tag = s.migrate_model();
            match tag {
                Ok(_) => transaction.commit(),
                Err(_) => transaction.rollback(),
            }
            tag
        })
        .map_err(stopped)??;
    Ok((store, tag))
}

/// `QuarkusJpaConnectionProviderFactory`'s logger.
const JPA: &str =
    "org.keycloak.quarkus.runtime.storage.database.jpa.QuarkusJpaConnectionProviderFactory";
/// `QuarkusJpaUpdaterProvider`'s logger.
const UPDATER: &str =
    "org.keycloak.quarkus.runtime.storage.database.liquibase.QuarkusJpaUpdaterProvider";
/// `QuarkusJpaUpdaterProvider`'s master changelog.
const CHANGELOG: &str = "META-INF/jpa-changelog-master.xml";
use crate::providers::example_entity::CHANGELOG as EXAMPLE_CHANGELOG;

/// `QuarkusJpaUpdaterProvider.updateChangeSet`'s INFO line for the example changelog on its empty table.
fn log_example_initializing() {
    logging::info(
        UPDATER,
        "main",
        &format!("Initializing database schema. Using changelog {EXAMPLE_CHANGELOG}"),
    );
}

/// `CustomLockService`'s logger.
const LOCK_SERVICE: &str = "org.keycloak.connections.jpa.updater.liquibase.lock.CustomLockService";

/// `CustomLockService.init`'s records (`CustomLockService.java:97-144`) as `waitForLock(DATABASE)` runs them before an
/// update or export, given the changelog tables the database holds (`existing`). Without `DATABASECHANGELOGLOCK` the
/// replay of Liquibase's program that follows creates it and inserts its `DATABASE` and `KEYCLOAK_BOOT` rows (the
/// recorded program's own statements), so the four records are logged with no locks present; with it, its
/// rows came with it (`without_existing`) and nothing is logged, as on Keycloak's later starts
/// (`LiquibaseDistTest#dbLockMultipleExecution`). The dev-file store takes no row lock (one connection,
/// H2's file lock), so `Trying to lock database` and its siblings stay a `docs/divergences.md` row.
fn log_lock_table_init(existing: &[String]) {
    if existing.iter().any(|t| t == "DATABASECHANGELOGLOCK") {
        return;
    }
    let trace = |message: &str| {
        logging::log_lazy(logging::Level::Trace, LOCK_SERVICE, "main", 1, || {
            message.to_owned()
        })
    };
    trace("Create Database Lock Table");
    logging::log_lazy(logging::Level::Debug, LOCK_SERVICE, "main", 1, || {
        // Liquibase's `H2Database.escapeTableName`: the schema, then the table, unquoted.
        format!(
            "Created database lock table with name: {}.DATABASECHANGELOGLOCK",
            schema_literal()
        )
    });
    // `currentIdsInDatabaseChangeLogLockTable` of the new table: a Java `Set`'s `toString`.
    trace("Initialize Database Lock Table, current locks []");
    debug(
        LOCK_SERVICE,
        "Initialized record in the database lock table",
    );
}

/// A DEBUG record of the JPA startup.
fn debug(category: &str, message: &str) {
    logging::log_lazy(logging::Level::Debug, category, "main", 1, || {
        message.to_owned()
    });
}

impl Session {
    /// `QuarkusJpaConnectionProviderFactory.createOperationalInfo` (`:221-233`): the connection's JDBC metadata as a
    /// `LinkedHashMap`'s `toString`. A metadata call that fails logs nothing, as upstream's `SQLException` path warns
    /// only for a JDBC failure h2-rs's metadata getters do not have.
    fn log_operational_info(&mut self) {
        if !logging::enabled(logging::Level::Debug, JPA) {
            return;
        }
        let Ok(conn) = self.conn() else { return };
        let meta = conn.get_meta_data();
        let get = |method: &str| -> Option<String> {
            meta.scalar(method)
                .ok()
                .map(|v| v.unwrap_or_else(|| "null".into()))
        };
        let (
            Some(url),
            Some(user),
            Some(product),
            Some(product_version),
            Some(driver),
            Some(driver_version),
        ) = (
            get("getURL"),
            get("getUserName"),
            get("getDatabaseProductName"),
            get("getDatabaseProductVersion"),
            get("getDriverName"),
            get("getDriverVersion"),
        )
        else {
            return;
        };
        debug(
            JPA,
            &format!(
                "Database info: {{databaseUrl={url}, databaseUser={user}, databaseProduct={product} {product_version}, databaseDriver={driver} {driver_version}}}"
            ),
        );
    }
}

/// Installs the opened store as the dev-file store the memory backend writes through to.
pub fn install(store: Store) {
    let _ = STORE.set(store);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unique_index_violation_is_recognised_and_nothing_else_is() {
        let c = JdbcConnection::connect("jdbc:h2:mem:unique_violation", "", "").unwrap();
        let mut st = c.create_statement();
        st.execute_update(
            "CREATE TABLE USER_ENTITY (ID VARCHAR(36) PRIMARY KEY, REALM_ID VARCHAR(36), USERNAME VARCHAR(255), \
             CONSTRAINT UK_RU8TT6T700S9V50BU18WS5HA6 UNIQUE (REALM_ID, USERNAME))",
        )
        .unwrap();
        st.execute_update("INSERT INTO USER_ENTITY VALUES ('a', 'r', 'dup')")
            .unwrap();
        let duplicate = message(
            st.execute_update("INSERT INTO USER_ENTITY VALUES ('b', 'r', 'dup')")
                .unwrap_err(),
        );
        assert!(is_unique_violation(&duplicate), "{duplicate}");
        let same_id = message(
            st.execute_update("INSERT INTO USER_ENTITY VALUES ('a', 'r', 'other')")
                .unwrap_err(),
        );
        assert!(is_unique_violation(&same_id), "{same_id}");
        let other = message(
            st.execute_update("INSERT INTO NO_SUCH_TABLE VALUES (1)")
                .unwrap_err(),
        );
        assert!(!is_unique_violation(&other), "{other}");
        assert!(!is_unique_violation(
            "ERROR: duplicate key value violates unique constraint \"uk\""
        ));
    }

    fn config(pairs: &[(&str, &str)]) -> Config {
        Config {
            cli: pairs
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), (*v).to_owned()))
                .collect(),
            ..Config::default()
        }
    }

    #[test]
    fn schema_settings_are_split_off_the_url() {
        let given = "jdbc:h2:file:/x/h2/keycloakdb;INIT=CREATE SCHEMA IF NOT EXISTS keycloak\\;SET X 1;NON_KEYWORDS=VALUE;SCHEMA=KEYCLOAK";
        let settings = Settings::of(given);
        assert_eq!(
            settings.base,
            "jdbc:h2:file:/x/h2/keycloakdb;NON_KEYWORDS=VALUE"
        );
        assert_eq!(
            settings.init,
            ["CREATE SCHEMA IF NOT EXISTS keycloak", "SET X 1"]
        );
        assert_eq!(settings.schema.as_deref(), Some("KEYCLOAK"));
        assert_eq!(Settings::of("jdbc:h2:mem:a;DB_CLOSE_DELAY=0").schema, None);
        assert_eq!(schema_identifier("keycloak"), "KEYCLOAK");
        assert_eq!(schema_identifier("keycloak-t"), "\"keycloak-t\"");
        assert_eq!(schema_name("\"keycloak-t\""), "keycloak-t");
        assert_eq!(schema_name("KEYCLOAK"), "KEYCLOAK");
        assert_eq!(
            url(&config(&[("db-schema", "keycloak-t")])),
            "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0;SCHEMA=\"keycloak-t\""
        );
    }

    #[test]
    fn the_program_follows_the_schema_and_init() {
        let url =
            "jdbc:h2:mem:p;INIT=CREATE SCHEMA IF NOT EXISTS \"keycloak-t\";SCHEMA=\"keycloak-t\"";
        let text = program(url, "1234567890");
        assert!(text.contains("CREATE TABLE \\\"keycloak-t\\\".DATABASECHANGELOG"));
        assert!(!text.contains("PUBLIC."));
        assert!(
            text.contains("initStat0.execute(\"CREATE SCHEMA IF NOT EXISTS \\\"keycloak-t\\\"\");")
        );
        assert!(text.contains("initStat1.execute("));
        let plain = program("jdbc:h2:mem:p", "1234567890");
        assert!(plain.contains("PUBLIC.DATABASECHANGELOG") && !plain.contains("initStat"));
    }

    /// `db-schema` with an `INIT` that makes the schema (oracle: `CaseSensitiveSchemaTest`, `PreserveSchemaCaseLiquibaseTest`):
    /// the schema's tables exist in the schema, and the store reads them there.
    #[test]
    fn a_database_schema_holds_the_tables() {
        let dir = std::env::temp_dir().join(format!("keyclaw-h2-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (schema, init) in [
            ("KEYCLOAK", "CREATE SCHEMA IF NOT EXISTS keycloak"),
            (
                "\"keycloak-t\"",
                "CREATE SCHEMA IF NOT EXISTS \"keycloak-t\"",
            ),
        ] {
            let url = format!(
                "jdbc:h2:file:{}/{}/keycloakdb;INIT={init};NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0;SCHEMA={schema}",
                dir.display(),
                schema.trim_matches('"')
            );
            initialize(&url).unwrap();
            let store = Store::open(&url).unwrap();
            let (tables, count) = store
                .call_blocking(|s| {
                    s.load_columns().unwrap();
                    let n = s
                        .query("SELECT COUNT(*) FROM DATABASECHANGELOG", &[])
                        .unwrap();
                    (s.columns.len(), n[0][0].clone())
                })
                .unwrap();
            assert!(tables >= 90, "{schema}: {tables} tables");
            assert!(count.unwrap().parse::<i64>().unwrap() > 100);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn urls_are_keycloaks() {
        assert_eq!(
            url(&config(&[])),
            "jdbc:h2:file:/opt/keycloak/bin/../data/h2/keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0"
        );
        assert_eq!(
            url(&config(&[("db", "dev-mem")])),
            "jdbc:h2:mem:keycloakdb;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0"
        );
        assert_eq!(
            url(&config(&[
                ("db-url-path", "/tmp/x"),
                ("db-url-properties", ";TRACE_LEVEL_FILE=3")
            ])),
            "jdbc:h2:file:/tmp/x/data/h2/keycloakdb;TRACE_LEVEL_FILE=3;NON_KEYWORDS=VALUE;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=0"
        );
        assert_eq!(
            file_location(&url(&config(&[("db-url-path", "/tmp/x")]))),
            Some(("/tmp/x/data/h2".into(), "keycloakdb".into()))
        );
    }

    /// Binary columns take PostgreSQL's `bytea` text (`\x<hex>`) and are bound with `setBytes`, in values and keys.
    #[test]
    fn binary_columns_are_bound_as_bytes() {
        let store = Store::open("jdbc:h2:mem:binary-binds").unwrap();
        let rows = store
            .call_blocking(|s| -> Result<_, String> {
                s.update("CREATE TABLE T(ID INT PRIMARY KEY, H BINARY(4), V VARBINARY(8))")?;
                let hex = |h: &str| Value::String(h.into());
                for (id, h, v) in [(1, "\\xabcd", "\\x00ff"), (2, "\\x01020304", "\\x")] {
                    s.apply(&Write::Insert {
                        table: "t",
                        values: vec![("id", Value::from(id)), ("h", hex(h)), ("v", hex(v))],
                    })?;
                }
                s.apply(&Write::Update {
                    table: "t",
                    key: vec![("h", hex("\\x01020304"))],
                    set: vec![("v", hex("\\xDEADBEEF"))],
                })?;
                s.apply(&Write::Delete {
                    table: "t",
                    key: vec![("v", hex("\\x00ff"))],
                })?;
                let e = s
                    .apply(&Write::Insert {
                        table: "t",
                        values: vec![("id", Value::from(3)), ("h", hex("\\xabc"))],
                    })
                    .unwrap_err();
                assert_eq!(e, "not a binary value for t.h");
                s.query(
                    "SELECT ID, RAWTOHEX(H), RAWTOHEX(V) FROM T ORDER BY ID",
                    &[],
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            rows,
            vec![vec![
                Some("2".into()),
                Some("01020304".into()),
                Some("deadbeef".into())
            ]]
        );
    }

    /// Byte-string columns read back as PostgreSQL's `bytea` text from their bytes (`getBytes`), not from H2's
    /// `getString`, which is their UTF-8 text: the bytes below are not valid UTF-8.
    #[test]
    fn binary_columns_read_as_bytea_text() {
        let store = Store::open("jdbc:h2:mem:binary-reads").unwrap();
        let (tables, raw) = store
            .call_blocking(|s| -> Result<_, String> {
                s.update("CREATE TABLE T(ID INT PRIMARY KEY, H BINARY(4), V VARBINARY(8), L BLOB)")?;
                s.update("INSERT INTO T VALUES (1, X'deadbeef', X'00ff', X'c3a9e2'), (2, NULL, X'', NULL)")?;
                let raw = s.query("SELECT H, V, L FROM T ORDER BY ID", &[])?;
                s.columns.clear();
                Ok((s.load_all()?, raw))
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            raw,
            vec![
                vec![
                    Some("deadbeef".into()),
                    Some("00ff".into()),
                    Some("c3a9e2".into())
                ],
                vec![None, Some(String::new()), None],
            ]
        );
        let t = tables.0.iter().find(|t| t.name == "t").unwrap();
        assert_eq!(t.columns, ["id", "h", "v", "l"]);
        assert_eq!(
            t.rows,
            vec![
                vec![
                    Value::from(1),
                    Value::String("\\xdeadbeef".into()),
                    Value::String("\\x00ff".into()),
                    Value::String("\\xc3a9e2".into())
                ],
                vec![
                    Value::from(2),
                    Value::Null,
                    Value::String("\\x".into()),
                    Value::Null
                ],
            ]
        );
    }

    /// An insert that leaves columns out reads in the in-memory copy as H2 stored it: the schema's `DEFAULT`s
    /// (booleans, integers, a `TINYINT` default written as text, strings), null where the column has none.
    #[test]
    fn the_in_memory_copy_takes_the_schemas_column_defaults() {
        let store = Store::open("jdbc:h2:mem:column-defaults;NON_KEYWORDS=VALUE").unwrap();
        let (mut memory, defaults, stored) = store
            .call_blocking(|s| -> Result<_, String> {
                replay(&s.url)?;
                s.columns.clear();
                let memory = s.load_all()?;
                let defaults = s.column_defaults()?;
                let writes = [
                    Write::Insert {
                        table: "user_entity",
                        values: vec![
                            ("id", Value::from("u1")),
                            ("realm_id", Value::from("r1")),
                            ("username", Value::from("alice")),
                        ],
                    },
                    Write::Insert {
                        table: "authentication_flow",
                        values: vec![("id", Value::from("f1")), ("alias", Value::from("browser"))],
                    },
                    Write::Insert {
                        table: "keycloak_group",
                        values: vec![
                            ("id", Value::from("g1")),
                            ("parent_group", Value::from(" ")),
                        ],
                    },
                    Write::Insert {
                        table: "resource_server",
                        values: vec![
                            ("id", Value::from("rs1")),
                            ("policy_enforce_mode", Value::from(0)),
                        ],
                    },
                    Write::Insert {
                        table: "credential",
                        values: vec![("id", Value::from("c1"))],
                    },
                ];
                s.transaction(|s| s.apply_all(&writes))?;
                s.columns.clear();
                Ok((memory, defaults, (writes, s.load_all()?)))
            })
            .unwrap()
            .unwrap();
        let (writes, stored) = stored;
        for w in &writes {
            crate::store::apply_with(&mut memory, w, Some(&defaults));
        }
        for table in [
            "user_entity",
            "authentication_flow",
            "keycloak_group",
            "resource_server",
            "credential",
        ] {
            assert_eq!(memory.table(table), stored.table(table), "{table}");
        }
        let user = stored.table("user_entity").unwrap();
        assert_eq!(user.rows[0][user.column("not_before")], Value::from(0));
        assert_eq!(user.rows[0][user.column("enabled")], Value::Bool(false));
    }

    #[test]
    fn existing_changelog_tables_are_not_created_again() {
        let text = program("jdbc:h2:file:/x/keycloakdb", "1");
        let both = without_existing(&text, &CHANGELOG_TABLES.map(str::to_owned));
        assert_eq!(without_existing(&text, &[]), text);
        assert!(!both.contains("CREATE TABLE PUBLIC.DATABASECHANGELOG ("));
        assert!(!both.contains("CREATE TABLE PUBLIC.DATABASECHANGELOGLOCK ("));
        assert!(!both.contains("INSERT INTO PUBLIC.DATABASECHANGELOGLOCK (ID, LOCKED)"));
        assert!(both.contains("CREATE TABLE PUBLIC.REALM ("));
        assert!(both.contains("INSERT INTO PUBLIC.DATABASECHANGELOG (ID, AUTHOR"));
        assert_eq!(text.lines().count() - both.lines().count(), 4);
    }

    #[test]
    fn the_recorded_program_opens_the_recorded_url() {
        assert!(PROGRAM.contains(RECORDED_URL));
        assert!(PROGRAM.contains(DEPLOYMENT_ID));
    }
}
