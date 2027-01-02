//! Oracle connection failures: `start` with `db=oracle` against a listener that cannot be reached, that
//! refuses the login or the service, a TLS connect to a plain listener, a `db-url` the driver does not accept, and an
//! initialised-or-not database under `validate`, compared with the oracle's `ExecutionExceptionHandler` lines
//! (`tests/oracle/failures.golden.json`, recorded from quay.io/keycloak/keycloak:26.5.3 built with `--db=oracle` and
//! `ojdbc17` 23.26.4.0.0 against gvenzl/oracle-free:23-slim by `tests/oracle/record-failures.py` on a dc-pool stand). The
//! cases are `tests/oracle/failure-cases.json`.
//!
//! Opt-in: `KEYCLOAK_RS_ORACLE=1` and the Oracle Database `record-failures.py --servers` leaves running on a stand,
//! reached through `ssh -L`: `KEYCLOAK_RS_ORACLE_PORT` (11521 there) on 127.0.0.1. Without them `cargo test` returns at
//! once. `KEYCLOAK_RS_ORACLE_CASE=<substring>` runs the matching cases only.
//!
//! The `tcps_*` cases need the TLS endpoints `tests/oracle/tls-setup.sh` adds on the stand (certificate
//! self-signed 2484, CA-signed 2485, expired 2486, other name 2487; see its header) and its client trust material:
//! `KEYCLOAK_RS_ORACLE_TLS_PORT` is the local port forwarded to 2484 (the next three follow: `ssh -L 12484:<db ip>:2484
//! ...`) and `KEYCLOAK_RS_ORACLE_TLS_DIR` a copy of the stand's `/tmp/kc1290-tls` (the `trust-*.p12` and `wallet-*`; never
//! the keys), which the URLs name as `/tls/...`. Without them those cases are skipped. A case with `java_opts` sets JVM
//! system properties, which keyclaw has no JVM to read (JVM settings are not contract): skipped too.
//!
//! The host and ports, the driver's random `CONNECTION_ID` and its connect timings are masked on both sides.

mod postgres_support;

use postgres_support::*;
use serde_json::Value;

/// The driver's random `CONNECTION_ID` and its connect timings.
fn mask_noise(line: &str) -> String {
    let id = regex::Regex::new(r"CONNECTION_ID=[^)]*\)").unwrap();
    let lapse = regex::Regex::new(r"(connect|Authentication) lapse \d+ ms").unwrap();
    let line = id.replace_all(line, "CONNECTION_ID={{id}})").into_owned();
    lapse.replace_all(&line, "$1 lapse {{n}} ms").into_owned()
}

fn mask(line: &str, host: &str, port: u16, unused: u16) -> String {
    let line = mask_noise(line);
    let line = match (tls_base(), tls_dir()) {
        (Some(base), Some(dir)) => {
            let line = line.replace(&dir, "/tls");
            ["ss", "ca", "exp", "mm"]
                .iter()
                .enumerate()
                .fold(line, |l, (i, k)| {
                    regex::Regex::new(&format!(r"\b{}\b", base + i as u16))
                        .unwrap()
                        .replace_all(&l, format!("{{{{port-{k}}}}}").as_str())
                        .into_owned()
                })
        }
        _ => line,
    };
    let line = line
        // the certificates of tls-setup.sh are issued to `CN=oracledb`, the oracle side's host alias
        .replace("CN=oracledb", "CN={{host}}")
        .replace(&format!("host {host} "), "host {{host}} ")
        .replace(&format!("//{host}:"), "//{{host}}:")
        .replace(&format!("\"{host}\""), "\"{{host}}\"")
        .replace(&unused.to_string(), "{{unused}}");
    regex::Regex::new(&format!(r"\b{port}\b"))
        .unwrap()
        .replace_all(&line, "{{port}}")
        .into_owned()
}

fn tls_base() -> Option<u16> {
    std::env::var("KEYCLOAK_RS_ORACLE_TLS_PORT")
        .ok()?
        .parse()
        .ok()
}

fn tls_dir() -> Option<String> {
    std::env::var("KEYCLOAK_RS_ORACLE_TLS_DIR")
        .ok()
        .map(|d| d.trim_end_matches('/').to_owned())
}

/// A JAR in `providers/` that holds `oracle.jdbc.driver.OracleDriver`: keyclaw's `checkJdbcDriver` looks for the class
/// (`src/commands.rs` `missing_jdbc_driver`) though it never loads it (`providers/` is not consulted for
/// Oracle: a recorded divergence). The oracle's runs had the real `ojdbc17`.
fn stub_driver_jar() -> Vec<u8> {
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

#[test]
fn failures_equal_the_oracles() {
    if std::env::var_os("KEYCLOAK_RS_ORACLE").is_none() {
        return;
    }
    let port: u16 = std::env::var("KEYCLOAK_RS_ORACLE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .expect("KEYCLOAK_RS_ORACLE_PORT");
    let only = std::env::var("KEYCLOAK_RS_ORACLE_CASE").ok();
    let cases: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/oracle/failure-cases.json")).unwrap(),
    )
    .unwrap();
    let golden: Value = serde_json::from_str(
        &std::fs::read_to_string(manifest_dir().join("tests/oracle/failures.golden.json")).unwrap(),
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
        let tls = case["url"].as_str().unwrap().contains("{port-");
        if tls && (tls_base().is_none() || tls_dir().is_none()) || case.get("java_opts").is_some() {
            eprintln!("oracle-failures case {name}: skipped");
            continue;
        }
        let mut url = case["url"]
            .as_str()
            .unwrap()
            .replace("{host}", host)
            .replace("{port}", &port.to_string())
            .replace("{unused}", &unused.to_string());
        if let (Some(base), Some(dir)) = (tls_base(), tls_dir()) {
            for (i, k) in ["ss", "ca", "exp", "mm"].iter().enumerate() {
                url = url.replace(&format!("{{port-{k}}}"), &(base + i as u16).to_string());
            }
            url = url.replace("/tls/", &format!("{dir}/"));
        }
        let args = vec![
            "--db=oracle".to_owned(),
            "--http-enabled=true".into(),
            "--hostname-strict=false".into(),
            format!("--db-url={url}"),
            format!("--db-username={}", case["user"].as_str().unwrap()),
            format!("--db-password={}", case["password"].as_str().unwrap()),
            "--spi-connections-jpa--quarkus--migration-strategy=validate".into(),
            "--spi-connections-jpa--quarkus--initialize-empty=false".into(),
        ];
        let jar = stub_driver_jar();
        let run = run_rs_in_bytes(&args, &[], &[("providers/ojdbc17.jar", &jar)], &mut |_| {});
        let mut errors: Vec<String> = Vec::new();
        let mut inside = false;
        for line in run.lines() {
            if let Some(text) = line.strip_prefix(PREFIX) {
                errors.push(mask(text, host, port, unused));
                inside = true;
            } else if handler.is_match(&line) {
                inside = false;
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
            .map(|e| mask_noise(&e))
            .collect();
        let errors: Vec<String> = errors.iter().map(|e| e.trim_end().to_owned()).collect();
        let want_errors: Vec<String> = want_errors
            .iter()
            .map(|e| e.trim_end().to_owned())
            .collect();
        let ok = errors == want_errors && run.exit == Some(want["exit"].as_i64().unwrap() as i32);
        eprintln!(
            "oracle-failures case {name}: {}",
            if ok { "equal" } else { "DIFFERS" }
        );
        if !ok {
            failures.push(format!(
                "{name}:\n  want {want_errors:#?} exit {}\n  got  {errors:#?} exit {:?}",
                want["exit"], run.exit
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
