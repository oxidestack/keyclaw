//! The schema `start` leaves on an empty SQL Server database, compared with the oracle's goldens
//! (`src/storage/mssql/golden/schema-mssql.txt` and `update-script-mssql.sql`, recorded by `record.sh` from
//! quay.io/keycloak/keycloak:26.5.3 against SQL Server 2022): columns with defaults and collation, indexes, foreign
//! keys, constraints, the `DATABASECHANGELOG` rows (`MD5SUM` included), the lock rows and the model version; and
//! `migration-strategy=manual`'s `updateSQL` export.
//!
//! - an empty database with the default strategy is initialised, and a second start leaves it unchanged;
//! - `manual` on an empty database writes the script and refuses; `validate` refuses, then starts on the initialised one.
//!
//! Line endings: the oracle's script has CRLF after the two lines of each drop-default-constraint batch and LF
//! elsewhere (the golden is `-text` in `.gitattributes`, so a commit keeps them); the export is compared
//! line-ending-insensitively here, and keyclaw writes the bytes it was built with (`init::script`).
//!
//! Opt-in: `KEYCLOAK_RS_MSSQL=1` and `KEYCLOAK_RS_MSSQL_PORT` (a SQL Server 2022 with `sa` / `Kc_Passw0rd!x` on
//! 127.0.0.1, reached through `ssh -L` from a dc-pool stand: `mssql/server` has no arm64 image). Without them
//! `cargo test` returns at once.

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
                "kc1268_{}_{}",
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

fn golden() -> String {
    let text =
        std::fs::read_to_string(manifest_dir().join("src/storage/mssql/golden/schema-mssql.txt"))
            .unwrap()
            .replace("\r\n", "\n");
    let text: String = text
        .lines()
        .filter(|l| !l.starts_with("-- image: "))
        .map(|l| format!("{l}\n"))
        .collect();
    let (head, tail) = text.split_once("-- MIGRATION_MODEL\n").unwrap();
    let (model, db) = tail.split_once("-- database\n").unwrap();
    let version = model.trim_end().rsplit('|').next().unwrap();
    let collation: Vec<&str> = db.trim_end().split('|').collect();
    format!(
        "{head}-- MIGRATION_MODEL\nTAG|{version}\n-- database\nDB|{}|{}\n",
        collation[1], collation[2]
    )
}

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

#[test]
fn schema_equals_the_oracles() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let first = db.run(&[]);
    assert!(first.started, "{first:?}");
    let after_first = mask_generated_names(&db.dump());
    let want = mask_generated_names(&golden());
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join("schema-mssql.actual.txt"),
            &after_first,
        );
    }
    assert!(
        after_first == want,
        "schema differs: {}",
        first_difference(&after_first, &want)
    );
    let second = db.run(&[]);
    assert!(second.started, "{second:?}");
    assert!(
        mask_generated_names(&db.dump()) == want,
        "a second start changed the database"
    );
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

#[test]
fn manual_export_equals_the_oracles_script() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let file = std::env::temp_dir().join(format!(
        "kc1268-export-{}-{}.sql",
        std::process::id(),
        db.name
    ));
    let _ = std::fs::remove_file(&file);
    let run = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=manual",
        "--spi-connections-jpa-quarkus-initialize-empty=false",
        &format!(
            "--spi-connections-jpa-quarkus-migration-export={}",
            file.display()
        ),
    ]);
    assert!(!run.started, "{run:?}");
    assert_eq!(run.exit, Some(1), "{run:?}");
    assert!(
        run.lines().iter().any(|l| l.ends_with(&format!(
            "ERROR: Database not initialized, please initialize database with {}",
            file.display()
        ))),
        "{run:?}"
    );
    let got = std::fs::read(&file).unwrap();
    let _ = std::fs::remove_file(&file);
    let got = String::from_utf8(got).unwrap();
    let want = std::fs::read_to_string(
        manifest_dir().join("src/storage/mssql/golden/update-script-mssql.sql"),
    )
    .unwrap();
    let (got, want) = (normalise(&got), normalise(&want));
    assert!(
        got == want,
        "script differs: {}",
        first_difference(&got, &want)
    );
    // The export left the lock and changelog tables, empty, as Liquibase does; nothing else.
    assert_eq!(db.rows("SELECT COUNT(*) FROM DATABASECHANGELOG"), ["0"]);
    assert_eq!(
        db.rows("SELECT CONCAT(ID,'|',LOCKED) FROM DATABASECHANGELOGLOCK ORDER BY ID"),
        ["1|0", "1000|0"]
    );
}

#[test]
fn validate_strategy() {
    let Some(port) = port() else { return };
    let db = Db::new(port);
    let empty = db.run(&[
        "--spi-connections-jpa-quarkus-migration-strategy=validate",
        "--spi-connections-jpa-quarkus-initialize-empty=false",
    ]);
    assert!(!empty.started, "{empty:?}");
    assert_eq!(empty.exit, Some(1), "{empty:?}");
    assert!(
        empty.lines().iter().any(|l| l
            .ends_with("ERROR: Database not initialized, please enable database initialization")),
        "{empty:?}"
    );
    assert!(db.run(&[]).started);
    let valid = db.run(&["--spi-connections-jpa-quarkus-migration-strategy=validate"]);
    assert!(valid.started, "{valid:?}");
    db.exec("DELETE FROM DATABASECHANGELOG WHERE ID = '26.6.0-45009-broker-link-identity-provider'; DELETE FROM MIGRATION_MODEL");
    let outdated = db.run(&["--spi-connections-jpa-quarkus-migration-strategy=validate"]);
    assert!(!outdated.started, "{outdated:?}");
    assert!(
        outdated.lines().iter().any(
            |l| l.ends_with("ERROR: Database not up-to-date, please enable database migration")
        ),
        "{outdated:?}"
    );
}

/// Acceptance: real Keycloak 26.5.3 started on a database keyclaw initialised passes validation. This test only
/// initialises the database `KEYCLOAK_RS_MSSQL_KEEP=<name>` and leaves it (dropping any of that name first); the
/// oracle is then started on the stand against it with `migration-strategy=validate` (RESULT.md).
#[test]
fn initialise_for_the_oracle() {
    let (Some(port), Ok(name)) = (port(), std::env::var("KEYCLOAK_RS_MSSQL_KEEP")) else {
        return;
    };
    block_on(async {
        let mut c = connect(port, None).await;
        let _ = c
            .simple_query(format!(
                "IF DB_ID('{name}') IS NOT NULL BEGIN ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name} END"
            ))
            .await
            .unwrap()
            .into_results()
            .await;
    });
    let db = Db::named(port, Some(name));
    let run = db.run(&[]);
    assert!(run.started, "{run:?}");
}
