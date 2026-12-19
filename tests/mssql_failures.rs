//! SQL Server connection failures and the start-time check: `start` with `db=mssql` against a server that
//! cannot be reached, that refuses the login or the database, whose certificate cannot be verified, a `db-url` the
//! driver does not accept, and the `READ_COMMITTED_SNAPSHOT` warning of `checkMSSQLIsolationLevel`, compared with the
//! oracle's `ExecutionExceptionHandler` lines and warnings (`tests/mssql/failures.golden.json`, recorded from
//! quay.io/keycloak/keycloak:26.5.3 built with `--db=mssql` against SQL Server 2022 by `tests/mssql/record-failures.py`
//! on a dc-pool stand: `mssql/server` has no arm64 image, so no server runs on this Mac). The cases are
//! `tests/mssql/failure-cases.json`.
//!
//! Opt-in: `KEYCLOAK_RS_MSSQL=1` and the two servers `record-failures.py --servers` leaves running on a stand, reached
//! through `ssh -L`: `KEYCLOAK_RS_MSSQL_PORT` (the plain one, 11433 there) and `KEYCLOAK_RS_MSSQL_FE_PORT`
//! (`forceencryption = 1`, 11434), both on 127.0.0.1. Without them `cargo test` returns at once.
//! `KEYCLOAK_RS_MSSQL_CASE=<substring>` runs the matching cases only.
//!
//! The server's host and ports, and the driver's random `ClientConnectionId`, are masked as in the recorder.
//!
//! The cases that get past the connection end, for the oracle and for keyclaw, at `Database not
//! initialized, please enable database initialization`: their whole output is compared like the others'.

mod postgres_support;

use postgres_support::*;
use serde_json::Value;

const SA: &str = "Kc_Passw0rd!x";

fn env_port(name: &str) -> Option<u16> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn mask(line: &str, host: &str, port: u16, unused: u16) -> String {
    let id = regex::Regex::new(r"ClientConnectionId:[0-9a-fA-F-]+").unwrap();
    let line = id
        .replace_all(line, "ClientConnectionId:{{id}}")
        .into_owned();
    line.replace(&format!("the host {host},"), "the host {{host}},")
        .replace(&unused.to_string(), "{{unused}}")
        .replace(&format!("port {port} has"), "port {{port}} has")
}

#[test]
fn failures_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_MSSQL").is_none() {
        return;
    }
    let plain = env_port("KEYCLOAK_RS_MSSQL_PORT").expect("KEYCLOAK_RS_MSSQL_PORT");
    let forced = env_port("KEYCLOAK_RS_MSSQL_FE_PORT").expect("KEYCLOAK_RS_MSSQL_FE_PORT");
    let only = std::env::var("KEYCLOAK_RS_MSSQL_CASE").ok();
    let cases: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/failure-cases.json")).unwrap(),
    )
    .unwrap();
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/mssql/failures.golden.json")).unwrap(),
    )
    .unwrap();
    let handler = regex::Regex::new(r"^(ERROR|WARN|INFO|DEBUG|TRACE)\s+\[").unwrap();
    const PREFIX: &str =
        "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) ";
    let unused: u16 = 14999;
    let host = "127.0.0.1";
    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        if only.as_deref().is_some_and(|o| !name.contains(o)) {
            continue;
        }
        let port = if case["server"] == "force_encryption" {
            forced
        } else {
            plain
        };
        let url = case["url"]
            .as_str()
            .unwrap()
            .replace("{host}", host)
            .replace("{port}", &port.to_string())
            .replace("{unused}", &unused.to_string());
        let args = vec![
            "--db=mssql".to_owned(),
            "--http-enabled=true".into(),
            "--hostname-strict=false".into(),
            format!("--db-url={url}"),
            format!("--db-username={}", case["user"].as_str().unwrap()),
            format!(
                "--db-password={}",
                case["password"].as_str().unwrap().replace("{sa}", SA)
            ),
            "--spi-connections-jpa--quarkus--migration-strategy=validate".into(),
            "--spi-connections-jpa--quarkus--initialize-empty=false".into(),
        ];
        let run = run_rs(&args);
        let mut errors: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut inside = false;
        for line in run.lines() {
            if let Some(text) = line.strip_prefix(PREFIX) {
                errors.push(mask(text, host, port, unused));
                inside = true;
            } else if handler.is_match(&line) {
                inside = false;
                if line.starts_with("WARN") && line.contains("isolation level") {
                    warnings.push(line.split_once(") ").unwrap().1.to_owned());
                }
            } else if inside && let Some(last) = errors.last_mut() {
                last.push('\n');
                last.push_str(&mask(&line, host, port, unused));
            }
        }
        let want = &golden[name];
        let want_errors: Vec<String> = want["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_owned())
            .collect();
        let want_warnings: Vec<String> = want["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_owned())
            .collect();
        let ok = errors == want_errors
            && warnings == want_warnings
            && run.exit == Some(want["exit"].as_i64().unwrap() as i32);
        eprintln!(
            "mssql-failures case {name}: {}",
            if ok { "equal" } else { "DIFFERS" }
        );
        if !ok {
            failures.push(format!(
                "{name}:\n  want {want_errors:?} {want_warnings:?} exit {}\n  got  {errors:?} {warnings:?} exit {:?}",
                want["exit"], run.exit
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
