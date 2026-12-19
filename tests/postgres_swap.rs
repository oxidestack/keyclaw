//! The swap harness: a scripted flow runs on one implementation against a throwaway PostgreSQL database,
//! the other implementation is then started on the same database, and table contents are diffed after normalisation.
//!
//! Each `tests/swap/<name>.json` flow runs in both directions (oracle then keyclaw, keyclaw then oracle):
//!
//! - `steps`: HTTP steps (`method`, `path`, `headers`, `body`) sent to the first implementation once it has started;
//!   their statuses must agree between the two implementations.
//! - `tables`: the tables compared, or `["*"]` for every table; `mask`: `table.column` values replaced before
//!   comparing (per-run ids and times).
//! - `replay`: the steps are sent to the second implementation too, and its answers (status and body, the port
//!   replaced by `{{port}}`) must equal the first's: what one wrote, the other serves identically, bodies compared in
//!   canonical form (`canonical::text_in`: member order and declared sets' order are not compared).
//! - `canonical_ids`: random UUIDs are replaced by structural labels (`canonical_ids`, in `tables` order) before the
//!   two implementations' first-writer results are compared.
//!
//! Checked per flow: the second implementation starts, runs no changeset (`Initializing database schema` /
//! `Updating database` never appear), and leaves the compared tables as the first one left them; and what the two
//! implementations leave behind as first writer is equal after masking.
//!
//! The migration flows (`tests/swap/migrations/*.json`) have their own engine (`swap/migrations.rs`): the
//! first implementation imports a scenario's old realm representations as the bootstrap admin, the second serves the
//! scenario's reads on that database identically.
//!
//! The admin flows (`tests/swap/admin/*.json`) run on the same engine with their own steps and the
//! build-time options they declare (`build_options`, e.g. `--features=admin-fine-grained-authz:v1`); a flow here
//! may declare `build_options` too. Either way the oracle then starts without `--optimized` (`migrations::pg_oracle`).
//!
//! The oracle runs live, so the harness is opt-in: `KEYCLOAK_RS_SWAP=1 cargo test --test postgres_swap`
//! (`KEYCLOAK_RS_SCENARIO=<substring>` narrows the flows).

#[path = "common/canonical.rs"]
mod canonical;
#[path = "swap/migrations.rs"]
mod migrations;
mod postgres_support;

use postgres_support::*;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Implementation {
    Oracle,
    Rs,
}

struct Outcome {
    /// Masked contents after the first implementation stopped.
    written: BTreeMap<String, Vec<Value>>,
    statuses: Vec<u16>,
}

/// Sends the flow's steps; returns each answer's status and body, the port replaced by `{{port}}` and the body in
/// canonical form.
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
            let (status, body) = http(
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

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn masked(contents: BTreeMap<String, Vec<Value>>, mask: &[String]) -> BTreeMap<String, Vec<Value>> {
    contents
        .into_iter()
        .map(|(table, rows)| {
            let mut rows: Vec<Value> = rows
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
            (table, rows)
        })
        .collect()
}

fn run(which: Implementation, pg: &Pg, build: &[String], during: &mut dyn FnMut(u16)) -> Run {
    match which {
        Implementation::Oracle => migrations::pg_oracle(
            pg,
            &[
                &format!("--db-url-host={}", pg.name),
                &format!("--db-url-database={DB_NAME}"),
                &format!("--db-username={DB_USER}"),
                &format!("--db-password={DB_PASSWORD}"),
            ],
            build,
            during,
        ),
        Implementation::Rs => {
            let mut args = rs_db_args(pg, DB_NAME);
            args.extend(build.iter().cloned());
            run_rs_with(&args, during)
        }
    }
}

fn swap(name: &str, flow: &Value, first: Implementation, second: Implementation) -> Outcome {
    let pg = Pg::start("swap");
    let mask = strings(&flow["mask"]);
    let wanted = strings(&flow["tables"]);
    let steps = flow["steps"].as_array().cloned().unwrap_or_default();
    let replay = flow["replay"].as_bool().unwrap_or(false);
    let build = strings(&flow["build_options"]);
    let mut first_answers = Vec::new();
    let mut during = |port: u16| first_answers = send_steps(port, &steps);
    let written_run = run(first, &pg, &build, &mut during);
    assert!(
        written_run.started,
        "{name}: {first:?} did not start:\n{}",
        written_run.stdout
    );
    let tables = if wanted == ["*"] {
        pg.tables(DB_NAME)
    } else {
        wanted
    };
    let written = masked(contents(&pg, DB_NAME, &tables), &mask);

    let statuses: Vec<u16> = first_answers.iter().map(|(s, _)| *s).collect();
    let mut second_answers = Vec::new();
    let read_run = run(second, &pg, &build, &mut |port| {
        if replay {
            second_answers = send_steps(port, &steps);
        }
    });
    assert!(
        read_run.started,
        "{name}: {second:?} did not start on the database {first:?} left:\n{}\n{}",
        read_run.stdout, read_run.stderr
    );
    for line in read_run.lines() {
        assert!(
            !line.contains("Initializing database schema") && !line.contains("Updating database"),
            "{name}: {second:?} ran changesets on the database {first:?} left: {line}"
        );
    }
    if replay {
        for (i, (want, got)) in first_answers.iter().zip(&second_answers).enumerate() {
            assert_eq!(
                got, want,
                "{name}: step {i} as {second:?} answers it on the database {first:?} left"
            );
        }
        assert_eq!(
            second_answers.len(),
            first_answers.len(),
            "{name}: replayed steps"
        );
    }
    let after = masked(contents(&pg, DB_NAME, &tables), &mask);
    for table in &tables {
        assert_eq!(
            after[table], written[table],
            "{name}: {second:?} changed {table} on the database {first:?} left"
        );
    }
    let written = if flow["canonical_ids"].as_bool().unwrap_or(false) {
        let order: Vec<&str> = tables.iter().map(String::as_str).collect();
        canonical_ids(&written, &order)
    } else {
        written
    };
    Outcome { written, statuses }
}

#[test]
fn flows_survive_a_swap_in_both_directions() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        eprintln!(
            "swap harness skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)"
        );
        return;
    }
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").ok();
    let dir = manifest_dir().join("tests/swap");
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
        let oracle_first = swap(&name, &flow, Implementation::Oracle, Implementation::Rs);
        let rs_first = swap(&name, &flow, Implementation::Rs, Implementation::Oracle);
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
    }
}

#[test]
fn realms_imported_from_old_representations_survive_a_swap() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        eprintln!(
            "swap harness skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)"
        );
        return;
    }
    migrations::postgres();
}

#[test]
fn admin_flows_survive_a_swap() {
    if std::env::var_os("KEYCLOAK_RS_SWAP").is_none() {
        eprintln!(
            "swap harness skipped: set KEYCLOAK_RS_SWAP=1 (needs docker and the oracle image)"
        );
        return;
    }
    migrations::postgres_in("admin");
}
