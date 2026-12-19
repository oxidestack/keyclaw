//! The master realm's rows on MariaDB and MySQL, the counterpart of `tests/mssql_store.rs`'s
//! `start_serves_the_master_realm_from_the_database` and of `tests/postgres.rs`'s master-realm rows: keyclaw's first
//! start on an empty database writes the rows (realm, attributes, clients, roles, flows and executions, components,
//! default-role rows, scopes, mappers) the oracle writes on its own first start, ids, secrets, keys and timestamps
//! masked (`tests/mysql/master-rows-<vendor>.golden.txt`, recorded from Keycloak 26.5.3 on the same server version).
//!
//! The servers and the oracle run on a dc-pool amd64 stand (never emulated on the Mac); keyclaw runs here against the
//! database through `ssh -L`. Variables: see `tests/mysql/harness.rs`. `KEYCLOAK_RS_MYSQL_RECORD=1` makes
//! `record_master_rows_*` start the oracle on an empty database and write the golden. Without the variables
//! `cargo test` returns at once; run with `--test-threads=1`.

#[path = "mysql/harness.rs"]
mod harness;
mod postgres_support;

use harness::*;
use postgres_support::*;

/// The tables of the master realm's rows (as `tests/mssql_store.rs`).
const TABLES: [&str; 14] = [
    "REALM",
    "REALM_ATTRIBUTE",
    "CLIENT",
    "CLIENT_ATTRIBUTES",
    "KEYCLOAK_ROLE",
    "COMPOSITE_ROLE",
    "AUTHENTICATION_FLOW",
    "AUTHENTICATION_EXECUTION",
    "AUTHENTICATOR_CONFIG",
    "COMPONENT",
    "COMPONENT_CONFIG",
    "REQUIRED_ACTION_PROVIDER",
    "CLIENT_SCOPE",
    "PROTOCOL_MAPPER",
];

/// Columns whose values are random or secret per run.
const SECRET_COLUMNS: [&str; 3] = ["SECRET", "CREATED_TIMESTAMP", "NOT_BEFORE"];

const ADMIN: [(&str, &str); 2] = [
    ("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
    ("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin"),
];

/// The master realm's rows of `TABLES`, one line per row, values masked, rows sorted.
fn master_rows(db: &Db) -> String {
    let uuid = regex::Regex::new(
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    )
    .unwrap();
    let time = regex::Regex::new(r"\b\d{12,}\b").unwrap();
    let mut out = String::new();
    for table in TABLES {
        let columns = db.texts(&format!(
            "SELECT CONCAT(column_name, '|', data_type) FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND UPPER(table_name) = '{table}' ORDER BY ordinal_position"
        ));
        assert!(!columns.is_empty(), "table {table} is missing");
        let names: Vec<&str> = columns
            .iter()
            .map(|c| c.split_once('|').unwrap().0)
            .collect();
        let parts: Vec<String> = columns
            .iter()
            .map(|c| {
                let (name, ty) = c.split_once('|').unwrap();
                let value = match ty {
                    "bit" => format!("CAST(`{name}` + 0 AS CHAR)"),
                    t if t.contains("binary") || t.contains("blob") => format!("HEX(`{name}`)"),
                    _ => format!("CAST(`{name}` AS CHAR)"),
                };
                format!("IFNULL({value}, 'NULL')")
            })
            .collect();
        let real = db.texts(&format!(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND UPPER(table_name) = '{table}'"
        ));
        out.push_str(&format!("-- {table}: {}\n", names.join(",")));
        let rows = db.texts(&format!(
            "SELECT CONCAT_WS(CHAR(31), {}) FROM `{}`",
            parts.join(", "),
            real[0]
        ));
        let mut lines: Vec<String> = rows
            .iter()
            .map(|row| {
                let cells: Vec<String> = row
                    .split('\u{1f}')
                    .enumerate()
                    .map(|(i, v)| {
                        let name = names.get(i).copied().unwrap_or("").to_uppercase();
                        if SECRET_COLUMNS.contains(&name.as_str()) || v.len() > 200 {
                            return "<masked>".to_owned();
                        }
                        let v = uuid.replace_all(v, "<id>");
                        time.replace_all(&v, "<time>").into_owned()
                    })
                    .collect();
                // Key material and secrets of the components are random per run.
                if table == "COMPONENT_CONFIG"
                    && cells.len() == 4
                    && ["secret", "privateKey", "publicKey", "certificate", "kid"]
                        .contains(&cells[2].as_str())
                {
                    return format!("{}|{}|{}|<masked>", cells[0], cells[1], cells[2]);
                }
                cells.join("|")
            })
            .collect();
        lines.sort();
        for l in lines {
            out.push_str(&l);
            out.push('\n');
        }
    }
    out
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

fn golden_path(vendor: &str) -> std::path::PathBuf {
    manifest_dir().join(format!("tests/mysql/master-rows-{vendor}.golden.txt"))
}

fn token(port: u16) -> u16 {
    slow_http(
        port,
        "POST",
        "/realms/master/protocol/openid-connect/token",
        &[(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        Some("grant_type=password&client_id=admin-cli&username=admin&password=admin"),
    )
    .0
}

/// Writes the golden from the oracle's own first start (`KEYCLOAK_RS_MYSQL_RECORD=1`).
fn record(vendor: &'static str) {
    let Some(target) = port(vendor) else { return };
    if std::env::var_os("KEYCLOAK_RS_MYSQL_RECORD").is_none()
        || std::env::var_os("KEYCLOAK_RS_MYSQL_ORACLE_SSH").is_none()
    {
        return;
    }
    let db = Db::new(target);
    oracle(&db, &mut |p| {
        assert_eq!(token(p), 200, "oracle admin token")
    });
    std::fs::write(golden_path(vendor), master_rows(&db)).unwrap();
}

/// keyclaw's first start on an empty database writes the master realm's rows the oracle writes.
fn start_writes_the_oracles_master_rows(vendor: &'static str) {
    let Some(target) = port(vendor) else { return };
    let db = Db::schema_only(target);
    let mut served = None;
    rs(&db, &ADMIN, &mut |p| {
        let t = token(p);
        let (wk, _) = slow_http(
            p,
            "GET",
            "/realms/master/.well-known/openid-configuration",
            &[],
            None,
        );
        served = Some((t, wk));
    });
    assert_eq!(served, Some((200, 200)));
    assert_eq!(db.texts("SELECT NAME FROM REALM"), ["master"]);
    let want = std::fs::read_to_string(golden_path(vendor)).unwrap_or_else(|e| {
        panic!("master-rows-{vendor}.golden.txt (KEYCLOAK_RS_MYSQL_RECORD=1): {e}")
    });
    let got = master_rows(&db);
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        let _ = std::fs::write(
            std::path::Path::new(&dir).join(format!("master-rows-{vendor}.actual.txt")),
            &got,
        );
    }
    assert!(
        got == want,
        "master rows differ: {}",
        first_difference(&got, &want)
    );
}

#[test]
fn record_master_rows_mariadb() {
    record("mariadb")
}

#[test]
fn record_master_rows_mysql() {
    record("mysql")
}

#[test]
fn start_writes_the_oracles_master_rows_on_mariadb() {
    start_writes_the_oracles_master_rows("mariadb")
}

#[test]
fn start_writes_the_oracles_master_rows_on_mysql() {
    start_writes_the_oracles_master_rows("mysql")
}
