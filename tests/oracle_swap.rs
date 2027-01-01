//! The swap harness on Oracle Database, the counterpart of `tests/postgres_swap.rs`: a scripted flow runs on one
//! implementation against a throwaway Oracle user (schema), the other implementation is then started on the same
//! schema, and the answers and table contents are compared, in both directions (the oracle writes and keyclaw reads,
//! keyclaw writes and the oracle reads). The flows are the PostgreSQL set's, unchanged: `tests/swap/*.json` (table
//! flows), `tests/swap/migrations/*.json` and `tests/swap/admin/*.json` (step flows, engine in `swap/migrations.rs`);
//! their fields are described in `tests/postgres_swap.rs` and `tests/swap/migrations.rs`.
//!
//! Oracle Database and the oracle (`start-dev`, `KC_DB=oracle`, `ojdbc17` and `orai18n` in `providers/`) run on an
//! amd64 machine, never emulated; the suite runs on that machine. Variables: `tests/oracle/admin_harness.rs`;
//! `KEYCLOAK_RS_SWAP=1` as for the PostgreSQL harness (without it, and without `KEYCLOAK_RS_ORACLE`, every test
//! returns at once); `KEYCLOAK_RS_SCENARIO=<substring>` narrows the flows. Run with `--test-threads=1`:
//! `ci/oracle-suites.sh` does it all.
//!
//! The oracle's log is not read back, so "the oracle ran no changeset on keyclaw's database" is checked through the
//! tables (`databasechangelog` is compared by `empty-start`); keyclaw's own log is checked for schema work.

#[path = "common/canonical.rs"]
mod canonical;
#[path = "oracle/admin_harness.rs"]
mod harness;
#[path = "swap/migrations.rs"]
mod migrations;
mod oracle_support;
mod postgres_support;

use harness::*;
use postgres_support::run_rs_in_bytes;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Implementation {
    Oracle,
    Rs,
}

const BOOTSTRAP: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

fn enabled() -> Option<u16> {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        eprintln!(
            "swap harness skipped: set KEYCLOAK_RS_SWAP=1 (needs an amd64 machine: see tests/oracle_swap.rs)"
        );
        return None;
    }
    let port = port();
    if port.is_none() {
        eprintln!("swap harness skipped: set KEYCLOAK_RS_ORACLE=1 and KEYCLOAK_RS_ORACLE_PORT");
    }
    port
}

/// Starts `which` on `db`, calls `during` with its HTTP port, stops it; returns keyclaw's log lines (the oracle's are
/// not read). `admin`: with the bootstrap admin `admin`/`admin`; `build`: build-time options (`--features=...`).
fn run(
    which: Implementation,
    db: &Db,
    admin: bool,
    build: &[String],
    during: &mut dyn FnMut(u16),
) -> Vec<String> {
    NO_BOOTSTRAP.store(!admin, Ordering::SeqCst);
    match which {
        Implementation::Oracle => {
            let extra: Vec<&str> = build.iter().map(String::as_str).collect();
            oracle_with(db, &extra, during);
            Vec::new()
        }
        Implementation::Rs => {
            let mut args = db.args();
            if admin {
                args.extend(BOOTSTRAP.iter().map(|s| s.to_string()));
            }
            args.extend(build.iter().cloned());
            // keyclaw looks for the driver's JAR in `providers/`, as Keycloak needs it there.
            let jar = oracle_support::stub_driver_jar();
            let run = run_rs_in_bytes(&args, &[], &[("providers/ojdbc17.jar", &jar)], during);
            assert!(
                run.started,
                "keyclaw did not start:\n{}\n{}",
                run.stdout, run.stderr
            );
            run.lines()
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// tests/swap/*.json: table flows

struct Outcome {
    written: BTreeMap<String, Vec<Value>>,
    statuses: Vec<u16>,
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn send_steps(port: u16, steps: &[Value]) -> Vec<(u16, String)> {
    steps
        .iter()
        .map(|step| {
            let headers: Vec<(String, String)> = step["headers"]
                .as_object()
                .map(|h| {
                    h.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                        .collect()
                })
                .unwrap_or_default();
            let (status, body) = postgres_support::http(
                port,
                step["method"].as_str().unwrap_or("GET"),
                step["path"].as_str().expect("step.path"),
                &headers,
                step["body"].as_str(),
            );
            let body = migrations::mask_port(&body, port);
            (status, canonical::text_in(&body, "postgres_swap"))
        })
        .collect()
}

/// Every table of the schema, lower-case.
fn all_tables(db: &Db) -> Vec<String> {
    db.texts("SELECT table_name FROM user_tables")
        .into_iter()
        .map(|t| t.to_lowercase())
        .collect()
}

/// The tables' rows, each table's sorted by JSON text, `table.column` values in `mask` replaced.
fn masked(db: &Db, tables: &[String], mask: &[String]) -> BTreeMap<String, Vec<Value>> {
    tables
        .iter()
        .map(|table| {
            let mut rows: Vec<Value> = db
                .rows(&table.to_uppercase())
                .into_iter()
                .map(|mut row| {
                    for m in mask {
                        if let Some((t, column)) = m.split_once('.')
                            && t == table
                            && let Some(v) = row.get_mut(column)
                            && !v.is_null()
                        {
                            *v = Value::String(format!("{{{{{m}}}}}"));
                        }
                    }
                    row
                })
                .collect();
            rows.sort_by_key(|r| r.to_string());
            (table.clone(), rows)
        })
        .collect()
}

fn swap(
    name: &str,
    flow: &Value,
    first: Implementation,
    second: Implementation,
    port: u16,
) -> Outcome {
    // The same schema name in both directions: the two first writers' rows are compared with each other.
    let db = Db::named(port, "KC_SWAP");
    let mask = strings(&flow["mask"]);
    let wanted = strings(&flow["tables"]);
    let steps = flow["steps"].as_array().cloned().unwrap_or_default();
    let replay = flow["replay"].as_bool().unwrap_or(false);
    let build = strings(&flow["build_options"]);
    let mut first_answers = Vec::new();
    run(first, &db, false, &build, &mut |p| {
        first_answers = send_steps(p, &steps)
    });
    let tables = if wanted == ["*"] {
        all_tables(&db)
    } else {
        wanted
    };
    let written = masked(&db, &tables, &mask);
    let statuses: Vec<u16> = first_answers.iter().map(|(s, _)| *s).collect();
    let mut second_answers = Vec::new();
    let lines = run(second, &db, false, &build, &mut |p| {
        if replay {
            second_answers = send_steps(p, &steps);
        }
    });
    for line in &lines {
        assert!(
            !line.contains("Initializing database schema") && !line.contains("Updating database"),
            "{name}: {second:?} ran changesets on the database {first:?} left: {line}"
        );
    }
    if replay {
        assert_eq!(
            second_answers.len(),
            first_answers.len(),
            "{name}: replayed steps"
        );
        for (i, (want, got)) in first_answers.iter().zip(&second_answers).enumerate() {
            assert_eq!(
                got, want,
                "{name}: step {i} as {second:?} answers it on the database {first:?} left"
            );
        }
    }
    let after = masked(&db, &tables, &mask);
    for table in &tables {
        assert_eq!(
            after[table], written[table],
            "{name}: {second:?} changed {table} on the database {first:?} left"
        );
    }
    let written = if flow["canonical_ids"].as_bool().unwrap_or(false) {
        let order: Vec<&str> = tables.iter().map(String::as_str).collect();
        postgres_support::canonical_ids(&written, &order)
    } else {
        written
    };
    Outcome { written, statuses }
}

#[test]
fn flows_survive_a_swap_in_both_directions() {
    let Some(port) = enabled() else { return };
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").ok();
    let dir = postgres_support::manifest_dir().join("tests/swap");
    let mut flows: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    flows.sort();
    assert!(!flows.is_empty());
    for path in flows {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        let flow: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let oracle_first = swap(
            &name,
            &flow,
            Implementation::Oracle,
            Implementation::Rs,
            port,
        );
        let rs_first = swap(
            &name,
            &flow,
            Implementation::Rs,
            Implementation::Oracle,
            port,
        );
        assert_eq!(
            rs_first.statuses, oracle_first.statuses,
            "{name}: step statuses"
        );
        for (table, rows) in &oracle_first.written {
            assert_eq!(
                &rs_first.written[table], rows,
                "{name}: {table} as keyclaw leaves it differs from the oracle's"
            );
        }
        eprintln!("{name}: both directions equal");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// tests/swap/migrations/*.json and tests/swap/admin/*.json: step flows

fn direction(
    flow: &migrations::Flow,
    first: Implementation,
    second: Implementation,
    port: u16,
) -> Vec<u16> {
    let db = Db::new(port);
    let mut written = Vec::new();
    run(first, &db, true, &flow.options, &mut |p| {
        written = migrations::send(flow, p, true)
    });
    let mut read = Vec::new();
    let lines = run(second, &db, false, &flow.options, &mut |p| {
        read = migrations::send(flow, p, false)
    });
    if second == Implementation::Rs {
        migrations::assert_no_bootstrap(&lines.join("\n"), "keyclaw");
    }
    migrations::check(
        flow,
        &written,
        &read,
        &format!("{first:?} wrote, {second:?} read, Oracle"),
    )
}

fn step_flows(dir: &str) {
    let Some(port) = enabled() else { return };
    for flow in migrations::flows_in(dir) {
        let oracle_first = direction(&flow, Implementation::Oracle, Implementation::Rs, port);
        let rs_first = direction(&flow, Implementation::Rs, Implementation::Oracle, port);
        assert_eq!(rs_first, oracle_first, "{}: write statuses", flow.name);
    }
}

#[test]
fn realms_imported_from_old_representations_survive_a_swap() {
    step_flows("migrations");
}

#[test]
fn admin_flows_survive_a_swap() {
    step_flows("admin");
}
