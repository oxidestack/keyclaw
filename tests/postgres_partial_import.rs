//! `partialImport` store errors on PostgreSQL against the oracle: a resource created twice in one
//! body, and a client protocol mapper missing a required column. The oracle logs the failing flush with the store's
//! own driver exception (`Caused by:` the PostgreSQL driver's `BatchUpdateException` / `PSQLException`); keyclaw
//! prints the same on a PostgreSQL store (on the dev-file store the text is H2's, `admin_partial_import_*` process
//! scenarios).
//!
//! Opt-in like the swap harness: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_partial_import`. With
//! `KEYCLOAK_RS_DUMP=<dir>` the oracle's and keyclaw's masked answers and log records are written there as
//! `oracle.txt` and `rs.txt`.

#[path = "swap/partial_import_flow.rs"]
mod flow_shared;
mod postgres_support;

use flow_shared::{flow, render};
use postgres_support::*;

const ADMIN: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

#[test]
fn swap_partial_import_store_errors_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        return;
    }
    let pg = Pg::start("swap-partial-import");
    pg.create_database("rs");
    let mut args = vec![
        format!("--db-url-host={}", pg.name),
        format!("--db-url-database={DB_NAME}"),
        format!("--db-username={DB_USER}"),
        format!("--db-password={DB_PASSWORD}"),
    ];
    args.extend(ADMIN.iter().map(|s| s.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut oracle = Vec::new();
    let run = run_oracle_with(&pg, &args, &mut |port| oracle = flow(port));
    assert!(run.started, "the oracle did not start:\n{}", run.stdout);
    let oracle = render(&oracle, &run.lines());
    let mut rs = Vec::new();
    let mut rs_args = rs_db_args(&pg, "rs");
    rs_args.extend(ADMIN.iter().map(|s| s.to_string()));
    let run = run_rs_with(&rs_args, &mut |port| rs = flow(port));
    assert!(
        run.started,
        "keyclaw did not start:\n{}\n{}",
        run.stdout, run.stderr
    );
    let rs = render(&rs, &run.lines());
    if let Some(dir) = std::env::var_os("KEYCLOAK_RS_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("oracle.txt"), &oracle).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("rs.txt"), &rs).unwrap();
    }
    assert!(
        oracle.contains("PSQLException") || oracle.contains("org.postgresql"),
        "the oracle's PostgreSQL driver text is missing, the probe proves nothing:\n{oracle}"
    );
    assert_eq!(
        oracle, rs,
        "keyclaw's answers and store-failure records differ from the oracle's"
    );
}
