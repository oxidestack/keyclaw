//! Updating an outdated SQL Server schema, against a SQL Server 2022 on a dc-pool stand (`mssql/server` has
//! no arm64 image; reached through `ssh -L`). The fixtures `tests/mssql/old-<version>.bak` are compressed backups of
//! databases Keycloak 23.0.7, 24.0.5, 25.0.6, 26.0.8 and 26.2.5 initialised on SQL Server; the goldens
//! `tests/mssql/upgrade-<version>.golden.txt` are what the oracle (`quay.io/keycloak/keycloak:26.5.3`, default `update`
//! strategy) leaves of them, dumped as `src/storage/mssql/golden/record.sh` does plus a `-- data` section of the rows
//! the `MigrateTo*` migrators touch (all by `tests/mssql/record-upgrade.sh`). keyclaw's start on a restored fixture ends
//! with the same schema, changelog rows (order, checksums), model versions and migrated data; a second start changes nothing.
//!
//! Opt-in: `KEYCLOAK_RS_MSSQL=1`, `KEYCLOAK_RS_MSSQL_PORT` (as `mssql_schema`) and the fixtures as the server sees them:
//! `KEYCLOAK_RS_MSSQL_FIXTURES=<dir on the server>` (default `/fixtures`; copy `tests/mssql/*.bak` there, e.g. rsync to the
//! stand and mount the directory into the container). Without them `cargo test` returns at once.

mod postgres_support;

use postgres_support::*;
use std::sync::atomic::{AtomicU32, Ordering};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncWriteCompatExt;

const SA: &str = "Kc_Passw0rd!x";
static COUNTER: AtomicU32 = AtomicU32::new(0);

fn port() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_MSSQL")?;
    std::env::var("KEYCLOAK_RS_MSSQL_PORT").ok()?.parse().ok()
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

async fn connect(
    port: u16,
    database: Option<&str>,
) -> Client<tokio_util::compat::Compat<TcpStream>> {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.authentication(AuthMethod::sql_server("sa", SA));
    config.encryption(EncryptionLevel::Off);
    config.trust_cert();
    if let Some(d) = database {
        config.database(d);
    }
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    Client::connect(config, tcp.compat_write()).await.unwrap()
}

/// A throwaway database, dropped with the value (unless it is kept for the oracle, see [`initialise_for_the_oracle`]).
struct Db {
    port: u16,
    name: String,
    keep: bool,
}

impl Db {
    fn new(port: u16) -> Db {
        Db::named(port, None)
    }

    fn named(port: u16, keep: Option<String>) -> Db {
        let name = keep.clone().unwrap_or_else(|| {
            format!(
                "kc1269_{}_{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            )
        });
        block_on(async {
            let mut c = connect(port, None).await;
            c.simple_query(format!("CREATE DATABASE {name}"))
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
        });
        Db {
            port,
            name,
            keep: keep.is_some(),
        }
    }

    fn args(&self) -> Vec<String> {
        vec![
            "--db=mssql".into(),
            format!(
                "--db-url=jdbc:sqlserver://127.0.0.1:{};databaseName={};encrypt=false",
                self.port, self.name
            ),
            "--db-username=sa".into(),
            format!("--db-password={SA}"),
        ]
    }

    fn run(&self, extra: &[&str]) -> Run {
        let mut args = self.args();
        args.extend(extra.iter().map(|s| s.to_string()));
        run_rs(&args)
    }

    /// Rows of `sql` as `|`-joined text, the way `sqlcmd -h -1 -W -s '|'` printed them.
    fn rows(&self, sql: &str) -> Vec<String> {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            let rows = c
                .simple_query(sql)
                .await
                .unwrap()
                .into_first_result()
                .await
                .unwrap();
            rows.into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|v| match v {
                            tiberius::ColumnData::String(s) => {
                                s.map_or("NULL".into(), |s| s.trim_end().to_owned())
                            }
                            tiberius::ColumnData::U8(n) => {
                                n.map_or("NULL".into(), |n| n.to_string())
                            }
                            tiberius::ColumnData::I16(n) => {
                                n.map_or("NULL".into(), |n| n.to_string())
                            }
                            tiberius::ColumnData::I32(n) => {
                                n.map_or("NULL".into(), |n| n.to_string())
                            }
                            tiberius::ColumnData::I64(n) => {
                                n.map_or("NULL".into(), |n| n.to_string())
                            }
                            tiberius::ColumnData::Bit(n) => {
                                n.map_or("NULL".into(), |n| u8::from(n).to_string())
                            }
                            other => format!("{other:?}"),
                        })
                        .collect::<Vec<_>>()
                        .join("|")
                })
                .collect()
        })
    }

    fn exec(&self, sql: &str) {
        block_on(async {
            let mut c = connect(self.port, Some(&self.name)).await;
            c.simple_query(sql)
                .await
                .unwrap()
                .into_results()
                .await
                .unwrap();
        });
    }

    /// The canonical text of the database, as `record.sh` dumped it.
    fn dump(&self) -> String {
        let mut out = String::new();
        let mut section = |title: &str, sql: &str| {
            out.push_str(&format!("-- {title}\n"));
            for r in self.rows(sql) {
                out.push_str(&r);
                out.push('\n');
            }
        };
        section(
            "columns",
            "SELECT t.name, c.column_id, c.name, ty.name, c.max_length, c.precision, c.scale, c.is_nullable, c.is_identity, ISNULL(c.collation_name,'NULL'), ISNULL(dc.definition,'NULL') FROM sys.tables t JOIN sys.columns c ON c.object_id=t.object_id JOIN sys.types ty ON ty.user_type_id=c.user_type_id LEFT JOIN sys.default_constraints dc ON dc.parent_object_id=c.object_id AND dc.parent_column_id=c.column_id ORDER BY t.name COLLATE Latin1_General_BIN, c.column_id",
        );
        section(
            "indexes",
            "SELECT t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, ISNULL(i.filter_definition,'NULL'), STRING_AGG(CONCAT(col.name, CASE WHEN ic.is_descending_key=1 THEN ' DESC' ELSE '' END, CASE WHEN ic.is_included_column=1 THEN ' INCLUDE' ELSE '' END), ',') WITHIN GROUP (ORDER BY ic.is_included_column, ic.key_ordinal, ic.index_column_id) FROM sys.tables t JOIN sys.indexes i ON i.object_id=t.object_id JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns col ON col.object_id=ic.object_id AND col.column_id=ic.column_id WHERE i.type>0 GROUP BY t.name, i.name, i.type_desc, i.is_unique, i.is_primary_key, i.filter_definition ORDER BY t.name COLLATE Latin1_General_BIN, i.name COLLATE Latin1_General_BIN",
        );
        section(
            "foreign keys",
            "SELECT OBJECT_NAME(fk.parent_object_id) AS tn, fk.name AS fn, OBJECT_NAME(fk.referenced_object_id) AS rn, fk.delete_referential_action_desc, fk.update_referential_action_desc FROM sys.foreign_keys fk ORDER BY 1, 2",
        );
        section(
            "check and unique constraints",
            "SELECT OBJECT_NAME(parent_object_id) AS tn, name AS cn, type_desc FROM sys.objects WHERE type IN ('C','UQ') ORDER BY 1, 2",
        );
        section(
            "DATABASECHANGELOG",
            "SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,ISNULL(CONTEXTS,'NULL'),ISNULL(LABELS,'NULL'),LIQUIBASE,ISNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED",
        );
        section(
            "DATABASECHANGELOGLOCK",
            "SELECT ID,LOCKED,ISNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID",
        );
        out.push_str("-- MIGRATION_MODEL\n");
        // The tag is random per run; the golden carries the oracle's.
        for r in self.rows("SELECT VERSION FROM MIGRATION_MODEL") {
            out.push_str(&format!("TAG|{r}\n"));
        }
        out.push_str("-- database\n");
        for r in self.rows("SELECT 'DB', collation_name, compatibility_level FROM sys.databases WHERE name=DB_NAME()") {
            out.push_str(&format!("{r}\n"));
        }
        out.push_str("-- data\n");
        for q in DATA_QUERIES {
            for r in self.rows(q) {
                out.push_str(&r);
                out.push('\n');
            }
        }
        out
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let (port, name) = (self.port, self.name.clone());
        let _ = std::panic::catch_unwind(|| {
            block_on(async move {
                let mut c = connect(port, None).await;
                let _ = c
                    .simple_query(format!(
                        "ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name}"
                    ))
                    .await;
            })
        });
    }
}

/// The rows of the migrators' data, as `record-upgrade.sh` selects them.
const DATA_QUERIES: [&str; 6] = [
    "SELECT 'realms', COUNT(*) FROM REALM",
    "SELECT 'required_actions', ALIAS, COUNT(*) FROM REQUIRED_ACTION_PROVIDER GROUP BY ALIAS ORDER BY ALIAS",
    "SELECT 'scopes', NAME, COUNT(*) FROM CLIENT_SCOPE GROUP BY NAME ORDER BY NAME",
    "SELECT 'client_attributes', NAME, VALUE, COUNT(*) FROM CLIENT_ATTRIBUTES GROUP BY NAME, VALUE ORDER BY NAME, VALUE",
    "SELECT 'components', PROVIDER_TYPE, ISNULL(NAME,'NULL'), COUNT(*) FROM COMPONENT GROUP BY PROVIDER_TYPE, NAME ORDER BY PROVIDER_TYPE, NAME",
    "SELECT 'realm_attributes', NAME, VALUE, COUNT(*) FROM REALM_ATTRIBUTE GROUP BY NAME, VALUE ORDER BY NAME, VALUE",
];
/// SQL Server names a primary key declared without a name `PK__<table>__<16 hex digits>`; the digits are random.
fn mask_generated_names(text: &str) -> String {
    regex::Regex::new(r"__[0-9A-F]{16}\b")
        .unwrap()
        .replace_all(text, "__{{hash}}")
        .into_owned()
}

fn first_difference(a: &str, b: &str) -> String {
    for (n, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}:\n  keyclaw: {x}\n  oracle:  {y}", n + 1);
        }
    }
    format!(
        "lengths {} vs {} lines",
        a.lines().count(),
        b.lines().count()
    )
}

fn fixtures_dir() -> String {
    std::env::var("KEYCLOAK_RS_MSSQL_FIXTURES").unwrap_or_else(|_| "/fixtures".into())
}

impl Db {
    /// Replaces the (new, empty) database with the fixture backup, restored on the server.
    fn restore(&self, fixture: &str) {
        let file = format!("{}/{fixture}", fixtures_dir());
        let (port, name) = (self.port, self.name.clone());
        block_on(async {
            let mut c = connect(port, None).await;
            let files = c
                .simple_query(format!("RESTORE FILELISTONLY FROM DISK='{file}'"))
                .await
                .unwrap()
                .into_first_result()
                .await
                .unwrap();
            let logical: Vec<String> = files
                .iter()
                .map(|r| r.get::<&str, _>(0).unwrap().to_owned())
                .collect();
            let moves: Vec<String> = logical
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let ext = if i == 0 { "mdf" } else { "ldf" };
                    format!("MOVE '{l}' TO '/var/opt/mssql/data/{name}_{i}.{ext}'")
                })
                .collect();
            c.simple_query(format!(
                "ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; RESTORE DATABASE {name} FROM DISK='{file}' WITH {}, REPLACE; ALTER DATABASE {name} SET MULTI_USER",
                moves.join(", ")
            ))
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap();
        });
    }
}

/// A golden of `record-upgrade.sh`: the model tags dropped (the versions kept, sorted), the database name masked.
fn golden(file: &str) -> String {
    let text = std::fs::read_to_string(manifest_dir().join("tests/mssql").join(file))
        .unwrap()
        .replace("\r\n", "\n");
    let (head, tail) = text.split_once("-- MIGRATION_MODEL\n").unwrap();
    let (model, rest) = tail.split_once("-- database\n").unwrap();
    let (db, data) = rest.split_once("-- data\n").unwrap();
    let mut versions: Vec<&str> = model.lines().filter_map(|l| l.rsplit('|').next()).collect();
    versions.sort();
    let collation: Vec<&str> = db.trim_end().split('|').collect();
    let versions: String = versions.iter().map(|v| format!("TAG|{v}\n")).collect();
    format!(
        "{head}-- MIGRATION_MODEL\n{versions}-- database\nDB|{}|{}\n-- data\n{data}",
        collation[1], collation[2]
    )
}

/// The dump of the database with its model rows sorted by version.
fn dump_sorted(db: &Db) -> String {
    let text = db.dump();
    let (head, tail) = text.split_once("-- MIGRATION_MODEL\n").unwrap();
    let (model, rest) = tail.split_once("-- database\n").unwrap();
    let mut rows: Vec<&str> = model.lines().collect();
    rows.sort();
    let rows: String = rows.iter().map(|r| format!("{r}\n")).collect();
    format!("{head}-- MIGRATION_MODEL\n{rows}-- database\n{rest}")
}

fn upgrade(old: &str) {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    db.restore(&format!("old-{old}.bak"));
    let started = db.run(&[]);
    assert!(started.started, "{started:?}");
    let after = mask_generated_names(&dump_sorted(&db));
    let want = mask_generated_names(&golden(&format!("upgrade-{old}.golden.txt")));
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("upgrade-{old}.actual.txt")),
            &after,
        );
    }
    assert!(
        after == want,
        "from {old}: the database differs: {}",
        first_difference(&after, &want)
    );
    let second = db.run(&[]);
    assert!(second.started, "{second:?}");
    assert!(
        mask_generated_names(&dump_sorted(&db)) == want,
        "from {old}: a second start changed the database"
    );
}

#[test]
fn from_23_0_7_equals_the_oracles() {
    upgrade("23.0.7");
}

#[test]
fn from_24_0_5_equals_the_oracles() {
    upgrade("24.0.5");
}

#[test]
fn from_25_0_6_equals_the_oracles() {
    upgrade("25.0.6");
}

#[test]
fn from_26_0_8_equals_the_oracles() {
    upgrade("26.0.8");
}

#[test]
fn from_26_2_5_equals_the_oracles() {
    upgrade("26.2.5");
}

/// The script with what differs per run masked: `Ran at`, `Against`, the database name and the deployment ids.
fn normalise(script: &str) -> String {
    let deployment = regex::Regex::new(r"'\d{10}'\)\r?\n").unwrap();
    let mut out = String::new();
    for line in script.replace("\r\n", "\n").lines() {
        if line.starts_with("-- Ran at: ") || line.starts_with("-- Against: ") {
            continue;
        }
        let line = if line.starts_with("USE ") {
            "USE {{db}};".to_owned()
        } else {
            line.to_owned()
        };
        out.push_str(&deployment.replace(&format!("{line}\n"), "'{{deployment}}')\n"));
    }
    out
}

/// `migration-strategy=manual` on the restored fixture writes the oracle's incremental script, refuses to start, and
/// runs none of it.
fn manual(old: &str) {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    db.restore(&format!("old-{old}.bak"));
    let before = db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG");
    let file = std::env::temp_dir().join(format!(
        "kc1269-export-{}-{}.sql",
        std::process::id(),
        db.name
    ));
    let _ = std::fs::remove_file(&file);
    let run = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=manual",
        &format!(
            "--spi-connections-jpa-quarkus-migration-export={}",
            file.display()
        ),
    ]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l.ends_with(&format!(
            "ERROR: Database not up-to-date, please migrate database with {}",
            file.display()
        ))),
        "{run:?}"
    );
    let got = std::fs::read(&file).unwrap_or_else(|e| panic!("no export: {e}\n{run:?}"));
    let _ = std::fs::remove_file(&file);
    let got = String::from_utf8(got).unwrap();
    let want = std::fs::read_to_string(
        manifest_dir().join(format!("tests/mssql/manual-{old}.golden.sql")),
    )
    .unwrap();
    let (got, want) = (normalise(&got), normalise(&want));
    assert!(
        got == want,
        "from {old}: script differs: {}",
        first_difference(&got, &want)
    );
    assert_eq!(db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG"), before);
}

#[test]
fn manual_from_23_0_7_equals_the_oracles_script() {
    manual("23.0.7");
}

#[test]
fn manual_from_24_0_5_equals_the_oracles_script() {
    manual("24.0.5");
}

#[test]
fn manual_from_25_0_6_equals_the_oracles_script() {
    manual("25.0.6");
}

#[test]
fn manual_from_26_0_8_equals_the_oracles_script() {
    manual("26.0.8");
}

#[test]
fn manual_from_26_2_5_equals_the_oracles_script() {
    manual("26.2.5");
}
