//! `partialImport` store errors on SQL Server against the oracle, the counterpart of
//! `tests/postgres_partial_import.rs`: a resource created twice in one body, and a client protocol mapper missing a
//! required column. The oracle logs the failing flush with the store's own driver exception (`Caused by:` the
//! SQL Server driver's `BatchUpdateException`: `Violation of UNIQUE KEY constraint`, `Cannot insert the value NULL`);
//! keyclaw prints the same on a SQL Server store. The flow, the masking and the rendering are the PostgreSQL suite's
//! (`tests/swap/partial_import_flow.rs`).
//!
//! SQL Server and the oracle run on a dc-pool amd64 stand and the suite runs ON it (`ci/mssql-suites.sh`; the variables
//! are in `tests/mssql/admin_harness.rs`); opt-in with `KEYCLOAK_RS_SWAP=1`. With `KEYCLOAK_RS_DUMP=<dir>` the oracle's
//! and keyclaw's masked answers and log records are written there as `oracle.txt` and `rs.txt`.

#[path = "swap/partial_import_flow.rs"]
mod flow_shared;
#[path = "mssql/admin_harness.rs"]
mod harness;
mod postgres_support;

use flow_shared::{flow, render};
use harness::*;
use postgres_support::run_rs_in;

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

/// The throwaway database's name, which SQL Server's NOT NULL message qualifies the table with (`db.dbo.T`).
fn mask_database(text: &str) -> String {
    regex::Regex::new(r"kc1299_\d+_\d+")
        .unwrap()
        .replace_all(text, "{{database}}")
        .into_owned()
}

#[test]
fn swap_partial_import_store_errors_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let Some(port) = port() else {
        eprintln!(
            "skipped: set KEYCLOAK_RS_MSSQL=1 and KEYCLOAK_RS_MSSQL_PORT (see tests/mssql_swap.rs)"
        );
        return;
    };
    let db = Db::new(port);
    let mut answers = Vec::new();
    let mut log = Vec::new();
    oracle(&db, &mut |p| {
        answers = flow(p);
        log = oracle_log_lines();
    });
    let oracle_text = mask_database(&render(&answers, &log));

    let db = Db::new(port);
    let mut args = db.args();
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let mut answers = Vec::new();
    let run = run_rs_in(&args, &[], &[], &mut |p| answers = flow(p));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs_text = mask_database(&render(&answers, &run.lines()));
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("oracle.txt"), &oracle_text).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("rs.txt"), &rs_text).unwrap();
    }
    assert!(
        oracle_text.contains("Violation of UNIQUE KEY constraint")
            && oracle_text.contains("column does not allow nulls"),
        "the oracle's SQL Server driver text is missing, the probe proves nothing:\n{oracle_text}"
    );
    assert_eq!(
        oracle_text, rs_text,
        "keyclaw's answers and store-failure records differ from the oracle's"
    );
}
