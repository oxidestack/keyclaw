//! Shared by the Oracle suites (`oracle_schema.rs`, `oracle_upgrade.rs`): a throwaway user on the stand's Oracle Database, the
//! schema dump in `record.sh`'s format and the masks for what Oracle names itself.

#![allow(dead_code)]

use crate::postgres_support::*;
use oracledb::{Config, Connection};
use std::sync::atomic::{AtomicU32, Ordering};

pub const SYSTEM_PASSWORD: &str = "Kc_Passw0rd1";
pub const USER_PASSWORD: &str = "kc";
pub static COUNTER: AtomicU32 = AtomicU32::new(0);

pub fn port() -> Option<u16> {
    std::env::var_os("KEYCLOAK_RS_ORACLE")?;
    std::env::var("KEYCLOAK_RS_ORACLE_PORT").ok()?.parse().ok()
}

pub fn connect(port: u16, user: &str, password: &str) -> Connection {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = Config::default()
        .set_credentials(user, password)
        .set_connect_string(&format!("127.0.0.1:{port}/FREEPDB1"))
        .unwrap();
    oracledb::connect(config).unwrap()
}

/// A JAR in `providers/` holding `oracle.jdbc.driver.OracleDriver`, which keyclaw's `checkJdbcDriver` looks for (see
/// `oracle_failures.rs`).
pub fn stub_driver_jar() -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for class in [
        "oracle/jdbc/driver/OracleDriver.class",
        "oracle/jdbc/xa/client/OracleXADataSource.class",
    ] {
        zip.start_file(class, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"\xca\xfe\xba\xbe").unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// A throwaway user (schema), dropped with the value unless it is kept for the oracle ([`initialise_for_the_oracle`]).
pub struct Db {
    pub port: u16,
    pub name: String,
    pub keep: bool,
}

impl Db {
    pub fn new(port: u16) -> Db {
        Db::named(port, None)
    }

    pub fn named(port: u16, keep: Option<String>) -> Db {
        let name = keep.clone().unwrap_or_else(|| {
            format!(
                "KC1275_{}_{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            )
        });
        let sys = connect(port, "system", SYSTEM_PASSWORD);
        let _ = sys.execute(&format!("DROP USER {name} CASCADE"), &[]);
        sys.execute(
            &format!("CREATE USER {name} IDENTIFIED BY {USER_PASSWORD}"),
            &[],
        )
        .unwrap();
        sys.execute(
            &format!("GRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO {name}"),
            &[],
        )
        .unwrap();
        Db {
            port,
            name,
            keep: keep.is_some(),
        }
    }

    pub fn args(&self) -> Vec<String> {
        vec![
            "--db=oracle".into(),
            "--http-enabled=true".into(),
            "--hostname-strict=false".into(),
            format!(
                "--db-url=jdbc:oracle:thin:@//127.0.0.1:{}/FREEPDB1",
                self.port
            ),
            format!("--db-username={}", self.name),
            format!("--db-password={USER_PASSWORD}"),
        ]
    }

    pub fn run(&self, extra: &[&str]) -> Run {
        let mut args = self.args();
        args.extend(extra.iter().map(|s| s.to_string()));
        let jar = stub_driver_jar();
        run_rs_in_bytes(&args, &[], &[("providers/ojdbc17.jar", &jar)], &mut |_| {})
    }

    pub fn conn(&self) -> Connection {
        connect(self.port, &self.name, USER_PASSWORD)
    }

    /// The first column of each row of `sql` (a query that builds its line as `record.sh` does).
    pub fn rows(&self, sql: &str) -> Vec<String> {
        let conn = self.conn();
        conn.query(sql, &[])
            .unwrap()
            .map(|r| {
                r.unwrap()
                    .get::<Option<String>>(0)
                    .unwrap()
                    .unwrap_or_else(|| "NULL".into())
            })
            .collect()
    }

    pub fn exec(&self, sql: &str) {
        let conn = self.conn();
        conn.execute(sql, &[]).unwrap();
        conn.commit().unwrap();
    }

    /// The canonical text of the schema, as `record.sh` dumped it (its queries, `user_*` views).
    pub fn dump(&self) -> String {
        let mut out = String::new();
        out.push_str("-- columns\n");
        {
            let conn = self.conn();
            let rows = conn
                .query(
                    "SELECT table_name, column_id, column_name, data_type, data_length, char_length, char_used, data_precision, data_scale, nullable, data_default FROM user_tab_columns WHERE table_name IN (SELECT table_name FROM user_tables) ORDER BY table_name, column_id",
                    &[],
                )
                .unwrap();
            for r in rows {
                let r = r.unwrap();
                let s = |i: usize| r.get::<Option<String>>(i).unwrap();
                let n = |i: usize| {
                    r.get::<Option<i64>>(i)
                        .unwrap()
                        .map_or("NULL".to_owned(), |v| v.to_string())
                };
                // `NVL(TRIM(data_default), 'NULL')`: the default's text without surrounding blanks.
                let default = s(10)
                    .map(|d| d.trim().to_owned())
                    .filter(|d| !d.is_empty())
                    .unwrap_or_else(|| "NULL".into());
                out.push_str(&format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                    s(0).unwrap(),
                    n(1),
                    s(2).unwrap(),
                    s(3).unwrap(),
                    n(4),
                    n(5),
                    s(6).unwrap_or_default(),
                    n(7),
                    n(8),
                    s(9).unwrap(),
                    default
                ));
            }
        }
        let section = |out: &mut String, title: &str, sql: &str| {
            out.push_str(&format!("-- {title}\n"));
            for r in self.rows(sql) {
                out.push_str(&r);
                out.push('\n');
            }
        };
        section(
            &mut out,
            "indexes",
            "SELECT i.table_name||'|'||i.index_name||'|'||i.index_type||'|'||i.uniqueness||'|'||(SELECT LISTAGG(c.column_name || ' ' || c.descend, ',') WITHIN GROUP (ORDER BY c.column_position) FROM user_ind_columns c WHERE c.index_name=i.index_name) FROM user_indexes i ORDER BY i.table_name, i.index_name",
        );
        section(
            &mut out,
            "constraints",
            "SELECT c.table_name||'|'||c.constraint_name||'|'||c.constraint_type||'|'||NVL(c.r_constraint_name,'NULL')||'|'||NVL(c.delete_rule,'NULL')||'|'||(SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position) FROM user_cons_columns cc WHERE cc.constraint_name=c.constraint_name) FROM user_constraints c WHERE c.constraint_type IN ('P','U','R') ORDER BY c.table_name, c.constraint_name",
        );
        section(
            &mut out,
            "DATABASECHANGELOG",
            "SELECT ID||'|'||AUTHOR||'|'||FILENAME||'|'||ORDEREXECUTED||'|'||MD5SUM||'|'||DESCRIPTION||'|'||COMMENTS||'|'||EXECTYPE||'|'||NVL(CONTEXTS,'NULL')||'|'||NVL(LABELS,'NULL')||'|'||LIQUIBASE||'|'||NVL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED",
        );
        section(
            &mut out,
            "DATABASECHANGELOGLOCK",
            "SELECT ID||'|'||LOCKED||'|'||NVL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID",
        );
        out.push_str("-- MIGRATION_MODEL\n");
        // The tag is random per run; the golden carries the oracle's.
        for r in self.rows("SELECT VERSION FROM MIGRATION_MODEL") {
            out.push_str(&format!("TAG|{r}\n"));
        }
        section(
            &mut out,
            "database",
            "SELECT parameter||'|'||value FROM nls_database_parameters WHERE parameter IN ('NLS_CHARACTERSET','NLS_NCHAR_CHARACTERSET','NLS_LENGTH_SEMANTICS','NLS_SORT','NLS_COMP') ORDER BY parameter",
        );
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
            let sys = connect(port, "system", SYSTEM_PASSWORD);
            let _ = sys.execute(&format!("DROP USER {name} CASCADE"), &[]);
        });
    }
}

/// Oracle names what the script leaves unnamed (LOB indexes `SYS_IL<object id>C<column>$$`, a unique index `SYS_C<n>`) and the
/// recycle bin's entries for the dropped tables (`BIN$<random>$0`) after object ids, which differ per run; those names are
/// masked, and the rows of the two sections they sort within are compared as sets.
pub fn mask_generated_names(text: &str) -> String {
    let names = regex::Regex::new(r"SYS_IL\d+C\d+\$\$|SYS_C\d+|BIN\$[^|]*\$0").unwrap();
    let mut out = String::new();
    let mut section = Vec::new();
    let mut sorted = false;
    let flush = |out: &mut String, section: &mut Vec<String>| {
        section.sort();
        for l in section.drain(..) {
            out.push_str(&l);
            out.push('\n');
        }
    };
    for line in text.lines() {
        if line.starts_with("-- ") {
            flush(&mut out, &mut section);
            sorted = line == "-- indexes" || line == "-- constraints";
            out.push_str(line);
            out.push('\n');
        } else {
            let line = names.replace_all(line, "{{generated}}").into_owned();
            if sorted {
                section.push(line);
            } else {
                out.push_str(&line);
                out.push('\n');
            }
        }
    }
    flush(&mut out, &mut section);
    out
}

pub fn first_difference(a: &str, b: &str) -> String {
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
