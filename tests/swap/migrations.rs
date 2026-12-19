//! Swap flows for realms imported from old representations: `tests/swap/migrations/<name>.json`.
//!
//! A flow names an oracle scenario (`tests/scenarios/<scenario>.json`, a `realm_import_migrations_*` one) whose
//! steps log the bootstrap admin in, import realms with `POST /admin/realms` and read them back through the admin
//! API. In each direction:
//!
//! 1. the first implementation starts on an empty database with a bootstrap admin `admin`/`admin` and is sent every
//!    step of the scenario (its `sleep_ms` steps skipped, `capture`s applied as in `tests/oracle.rs`);
//! 2. the second implementation starts on the database the first left, without a bootstrap admin, and is sent every
//!    step but the imports (`POST /admin/realms`): the admin logs in with the stored password and the realms are read;
//! 3. every step both were sent must get the same status and the same body (after the flow's `mask` regexes, the
//!    target's own port replaced by `{{port}}`, and the canonical form `canonical::text_in` applies to the scenario
//!    the steps come from). What one implementation wrote, the other serves identically.
//!
//! The imports' statuses must also agree between the two directions. `skip_paths` lists step paths (exact) left out
//! of both runs, for answers that are not about the stored data (`/admin/serverinfo`).
//!
//! The same engine runs the admin flows (`tests/swap/admin/<name>.json`), which carry their own steps:
//!
//! - `steps`: the flow's steps inline (as a scenario's, `capture` included) instead of a scenario's; `scenario` then
//!   only names the canonical context (`canonical::text_in`), and may be left out (the flow's name is used).
//! - a step with `"write": true` is, like an import, sent to the first implementation only and must succeed (2xx);
//!   every other step is a read both are sent, so a read step captures what later reads need.
//! - a read step's `"status"` (e.g. `401`) is the status both implementations must answer it with, 200 when absent:
//!   an error answer (`invalid_client`) is then compared like any other, status and body, and a read that should fail
//!   but succeeds fails the flow as surely as one that should succeed but fails.
//! - `build_options`: build-time options (`--features=...`) both implementations start with, every start of both
//!   directions. The PostgreSQL oracle then starts `start` without `--optimized`, re-augmenting the cached
//!   `build --db=postgres` image for these options (a minute per start); a flow without them keeps the
//!   `--optimized` start. `start-dev` (H2) takes them as given.

#![allow(dead_code)] // each harness uses one runner

#[path = "../common/canonical.rs"]
mod canonical;

use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One flow: its name, the scenario's steps and the masks.
pub struct Flow {
    pub name: String,
    scenario: String,
    steps: Vec<Value>,
    mask: Vec<regex::Regex>,
    /// Build-time options both implementations start with (`build_options`).
    pub options: Vec<String>,
}

/// What one step got: its index in the scenario, status and normalised body.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub step: usize,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub body: String,
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The flows under `tests/swap/migrations`, narrowed by `KEYCLOAK_RS_SCENARIO` (a substring of the flow's name).
pub fn flows() -> Vec<Flow> {
    flows_in("migrations")
}

/// The flows under `tests/swap/<dir>`, narrowed by `KEYCLOAK_RS_SCENARIO` (a substring of the flow's name).
pub fn flows_in(dir: &str) -> Vec<Flow> {
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").ok();
    let dir = manifest_dir().join("tests/swap").join(dir);
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no flows in {}", dir.display());
    paths
        .iter()
        .map(|p| load(p))
        .filter(|f| filter.as_deref().is_none_or(|s| f.name.contains(s)))
        .collect()
}

fn load(path: &Path) -> Flow {
    let name = path.file_stem().unwrap().to_string_lossy().into_owned();
    let flow: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = flow["scenario"].as_str().unwrap_or(&name).to_owned();
    let s: Value = if flow.get("steps").is_some() {
        flow.clone()
    } else {
        let scenario_path = manifest_dir().join(format!("tests/scenarios/{scenario}.json"));
        serde_json::from_str(&std::fs::read_to_string(&scenario_path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", scenario_path.display()))
    };
    let skip: Vec<&str> = flow["skip_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let steps = s["steps"]
        .as_array()
        .expect("scenario steps")
        .iter()
        .filter(|st| st.get("sleep_ms").is_none())
        .filter(|st| !st["path"].as_str().is_some_and(|p| skip.contains(&p)))
        .cloned()
        .collect();
    let mask = flow["mask"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|m| regex::Regex::new(m).expect("mask regex"))
        .collect();
    let options = strings(&flow["build_options"]);
    Flow {
        name,
        scenario,
        steps,
        mask,
        options,
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn is_import(step: &Value) -> bool {
    step["method"].as_str() == Some("POST") && step["path"].as_str() == Some("/admin/realms")
}

/// Sent to the first implementation only: an import, or a step the flow marks `"write": true`.
fn is_write(step: &Value) -> bool {
    is_import(step) || step["write"].as_bool() == Some(true)
}

fn fill(s: &str, vars: &HashMap<String, String>) -> String {
    let mut s = s.to_owned();
    for (k, v) in vars {
        s = s.replace(&format!("{{{{{k}}}}}"), v);
    }
    s
}

/// Sends the flow's steps (the imports only when `imports`) to `port`; returns what each got.
pub fn send(flow: &Flow, port: u16, imports: bool) -> Vec<Answer> {
    let mut vars = HashMap::new();
    let mut answers = Vec::new();
    for (i, step) in flow.steps.iter().enumerate() {
        if !imports && is_write(step) {
            continue;
        }
        let method = step["method"].as_str().unwrap_or("GET").to_owned();
        let path = fill(step["path"].as_str().expect("step.path"), &vars);
        let headers: Vec<(String, String)> = step["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), fill(v.as_str().unwrap_or_default(), &vars)))
            .collect();
        let body = step["body"].as_str().map(|b| fill(b, &vars));
        let (status, raw) = http(port, &method, &path, &headers, body.as_deref());
        for (name, re) in step["capture"].as_object().into_iter().flatten() {
            let re = regex::Regex::new(re.as_str().expect("body capture")).unwrap();
            if let Some(c) = re.captures(&raw) {
                vars.insert(name.clone(), c[1].to_owned());
            }
        }
        let mut text = mask_port(&raw, port);
        for m in &flow.mask {
            text = m.replace_all(&text, "<masked>").into_owned();
        }
        answers.push(Answer {
            step: i,
            method,
            path: step["path"].as_str().unwrap_or_default().to_owned(),
            status,
            body: canonical::text_in(&text, &flow.scenario),
        });
    }
    answers
}

/// `raw` with the target's own port, written `:<port>` and not followed by a digit, replaced by `:{{port}}`; a number
/// that only starts with the port's digits (`"offlineSessionMaxLifespan":5184000` on port 51840) is left alone.
pub fn mask_port(raw: &str, port: u16) -> String {
    let re = regex::Regex::new(&format!(":{port}([^0-9]|$)")).unwrap();
    re.replace_all(raw, |c: &regex::Captures| format!(":{{{{port}}}}{}", &c[1]))
        .into_owned()
}

/// The second implementation's answers must equal the first's on every step both were sent; returns the first's
/// write statuses, imports included (for the comparison between directions).
pub fn check(flow: &Flow, first: &[Answer], second: &[Answer], direction: &str) -> Vec<u16> {
    let imports: Vec<u16> = first
        .iter()
        .filter(|a| is_import(&flow.steps[a.step]))
        .map(|a| a.status)
        .collect();
    let writes: Vec<u16> = first
        .iter()
        .filter(|a| is_write(&flow.steps[a.step]))
        .map(|a| a.status)
        .collect();
    if let Some(bad) = first
        .iter()
        .find(|a| is_write(&flow.steps[a.step]) && !(200..300).contains(&a.status))
    {
        panic!(
            "{} ({direction}): write step {} {} {} answered {} {}",
            flow.name, bad.step, bad.method, bad.path, bad.status, bad.body
        );
    }
    let mut wanted = first.iter().filter(|a| !is_write(&flow.steps[a.step]));
    let mut failures = Vec::new();
    for got in second {
        let want = wanted.next().expect("as many reads as the first run sent");
        assert_eq!(got.step, want.step, "{}: step order", flow.name);
        if got != want {
            failures.push(format!(
                "step {} {} {}\n  first:  {} {}\n  second: {} {}",
                got.step, got.method, got.path, want.status, want.body, got.status, got.body
            ));
        }
    }
    assert!(
        wanted.next().is_none(),
        "{}: second run sent fewer reads",
        flow.name
    );
    assert!(
        failures.is_empty(),
        "{} ({direction}): {} of {} reads differ on the database the first wrote:\n{}",
        flow.name,
        failures.len(),
        second.len(),
        failures.join("\n")
    );
    // As the scenario's golden: every import created, every read answered as the flow declares it (200 unless the
    // step names its status): a pair of equal undeclared errors proves nothing.
    assert!(
        imports.iter().all(|s| *s == 201),
        "{} ({direction}): import statuses {imports:?}",
        flow.name
    );
    for got in second {
        let declared = expected_status(&flow.steps[got.step]);
        if got.status != declared {
            panic!(
                "{} ({direction}): step {} {} {} answered {} {} (declared {declared})",
                flow.name, got.step, got.method, got.path, got.status, got.body
            );
        }
    }
    eprintln!(
        "{} ({direction}): {} writes ({} imports), {} reads equal",
        flow.name,
        writes.len(),
        imports.len(),
        second.len()
    );
    writes
}

/// The status a read step must be answered with: its `status`, else 200.
fn expected_status(step: &Value) -> u16 {
    step["status"]
        .as_u64()
        .map_or(200, |s| u16::try_from(s).expect("step.status"))
}

/// The started log of the second run must not show schema work or a master realm being created.
pub fn assert_no_bootstrap(log: &str, who: &str) {
    for line in log.lines() {
        assert!(
            !line.contains("Initializing database schema")
                && !line.contains("Updating database")
                && !line.contains("KC-SERVICES0050"),
            "{who} bootstrapped a database the other implementation wrote: {line}"
        );
    }
}

/// A minimal HTTP/1.1 exchange (`Connection: close`, whole answer read, a chunked body decoded): status and body.
pub fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let rest = raw.get(split + 4..).unwrap_or_default();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let chunked = head.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = if chunked {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&rest[..eol]);
        let size =
            usize::from_str_radix(size_line.split(';').next().unwrap().trim(), 16).unwrap_or(0);
        rest = &rest[eol + 2..];
        if size == 0 || rest.len() < size {
            out.extend_from_slice(&rest[..size.min(rest.len())]);
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// PostgreSQL (tests/postgres_swap.rs)

#[derive(Clone, Copy, Debug)]
enum Implementation {
    Oracle,
    Rs,
}

const BOOTSTRAP: [&str; 2] = [
    "--bootstrap-admin-username=admin",
    "--bootstrap-admin-password=admin",
];

fn pg_run(
    which: Implementation,
    pg: &super::postgres_support::Pg,
    admin: bool,
    build: &[String],
    during: &mut dyn FnMut(u16),
) -> super::postgres_support::Run {
    use super::postgres_support::*;
    match which {
        Implementation::Oracle => {
            let host = format!("--db-url-host={}", pg.name);
            let database = format!("--db-url-database={DB_NAME}");
            let user = format!("--db-username={DB_USER}");
            let password = format!("--db-password={DB_PASSWORD}");
            let mut args: Vec<&str> = vec![&host, &database, &user, &password];
            if admin {
                args.extend(BOOTSTRAP);
            }
            pg_oracle(pg, &args, build, during)
        }
        Implementation::Rs => {
            let mut args = rs_db_args(pg, DB_NAME);
            if admin {
                args.extend(BOOTSTRAP.iter().map(|s| s.to_string()));
            }
            args.extend(build.iter().cloned());
            run_rs_with(&args, during)
        }
    }
}

/// The oracle on `pg`'s network with `args`: `start --optimized` on the cached `build --db=postgres` image
/// (`run_oracle_with`) when `build` is empty; otherwise `start` with `build` added, which re-augments that image for
/// the build-time options (an `--optimized` start exits when they differ from the build). Calls `during` with the
/// HTTP port once the oracle has started, then stops it.
pub fn pg_oracle(
    pg: &super::postgres_support::Pg,
    args: &[&str],
    build: &[String],
    during: &mut dyn FnMut(u16),
) -> super::postgres_support::Run {
    use super::postgres_support::*;
    use std::time::Instant;
    if build.is_empty() {
        return run_oracle_with(pg, args, during);
    }
    let docker_ok = |args: &[&str]| -> String {
        let out = docker(args);
        assert!(
            out.status.success(),
            "docker {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let image = oracle_image();
    // Removed on every exit, a panic included: a running oracle would also keep `pg`'s network alive.
    let oracle = Container::named(unique("oracle"));
    let name = &oracle.name;
    let mut cmd: Vec<&str> = vec![
        "run",
        "-d",
        "--name",
        name,
        "--network",
        &pg.network,
        "-p",
        "127.0.0.1::8080",
        &image,
        "start",
        "--db=postgres",
        "--http-enabled=true",
        "--hostname-strict=false",
    ];
    cmd.extend(build.iter().map(String::as_str));
    cmd.extend_from_slice(args);
    docker_ok(&cmd);
    let deadline = Instant::now() + startup_timeout();
    let started = loop {
        let logs = docker(&["logs", name]);
        if String::from_utf8_lossy(&logs.stdout).contains(" started in ") {
            break true;
        }
        let running = docker(&["inspect", "-f", "{{.State.Running}}", name]);
        if String::from_utf8_lossy(&running.stdout).trim() != "true" {
            break false;
        }
        assert!(
            Instant::now() < deadline,
            "the oracle did not start in time"
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    if started {
        let port = docker_ok(&["port", name, "8080/tcp"])
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("mapped HTTP port");
        during(port);
        let _ = docker(&["stop", "-t", "30", name]);
    }
    let exit = docker_ok(&["wait", name]).trim().parse().ok();
    let logs = docker(&["logs", name]);
    drop(oracle);
    Run {
        started,
        exit,
        stdout: String::from_utf8_lossy(&logs.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&logs.stderr).into_owned(),
    }
}

fn pg_direction(flow: &Flow, first: Implementation, second: Implementation) -> Vec<u16> {
    let pg = super::postgres_support::Pg::start("swap-mig");
    let mut written = Vec::new();
    let run = pg_run(first, &pg, true, &flow.options, &mut |port| {
        written = send(flow, port, true)
    });
    assert!(
        run.started,
        "{}: {first:?} did not start:\n{}",
        flow.name, run.stdout
    );
    let mut read = Vec::new();
    let run = pg_run(second, &pg, false, &flow.options, &mut |port| {
        read = send(flow, port, false)
    });
    assert!(
        run.started,
        "{}: {second:?} did not start on the database {first:?} left:\n{}\n{}",
        flow.name, run.stdout, run.stderr
    );
    assert_no_bootstrap(&run.lines().join("\n"), &format!("{second:?}"));
    check(
        flow,
        &written,
        &read,
        &format!("{first:?} wrote, {second:?} read, PostgreSQL"),
    )
}

/// Every migration flow on PostgreSQL in both directions.
pub fn postgres() {
    postgres_in("migrations");
}

/// Every flow under `tests/swap/<dir>` on PostgreSQL in both directions.
pub fn postgres_in(dir: &str) {
    for flow in flows_in(dir) {
        let oracle_first = pg_direction(&flow, Implementation::Oracle, Implementation::Rs);
        let rs_first = pg_direction(&flow, Implementation::Rs, Implementation::Oracle);
        assert_eq!(rs_first, oracle_first, "{}: write statuses", flow.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_port_leaves_numbers_that_start_with_the_port() {
        // keyclaw listened on 51840 and the realm's 5184000 became `{{port}}00`, which is no JSON, so
        // `canonical::text_in` compared that body raw and its client scopes in keyclaw's order.
        let body =
            r#"{"offlineSessionMaxLifespan":5184000,"url":"http://localhost:51840/realms/a"}"#;
        assert_eq!(
            mask_port(body, 51840),
            r#"{"offlineSessionMaxLifespan":5184000,"url":"http://localhost:{{port}}/realms/a"}"#
        );
        assert_eq!(mask_port("localhost:51840", 51840), "localhost:{{port}}");
        assert_eq!(mask_port("a:51840:b", 51840), "a:{{port}}:b");
    }

    /// A write, a read declaring `"status": 401`, a read declaring nothing.
    fn declared_flow() -> Flow {
        Flow {
            name: "declared".into(),
            scenario: "declared".into(),
            steps: vec![
                serde_json::json!({"method": "POST", "path": "/admin/realms/a/x", "write": true}),
                serde_json::json!({"method": "POST", "path": "/realms/a/protocol/openid-connect/token", "status": 401}),
                serde_json::json!({"method": "GET", "path": "/admin/realms/a/events"}),
            ],
            mask: Vec::new(),
            options: Vec::new(),
        }
    }

    fn answer(step: usize, status: u16, body: &str) -> Answer {
        Answer {
            step,
            method: "GET".into(),
            path: "/".into(),
            status,
            body: body.into(),
        }
    }

    #[test]
    fn a_read_declaring_its_error_status_passes_when_both_answer_it() {
        let flow = declared_flow();
        let unauthorized = r#"{"error":"invalid_client"}"#;
        let first = [
            answer(0, 204, ""),
            answer(1, 401, unauthorized),
            answer(2, 200, "[]"),
        ];
        let second = [answer(1, 401, unauthorized), answer(2, 200, "[]")];
        assert_eq!(check(&flow, &first, &second, "test"), vec![204]);
    }

    #[test]
    #[should_panic(expected = "declared 401")]
    fn a_read_declaring_its_error_status_fails_when_both_answer_200() {
        let flow = declared_flow();
        let first = [
            answer(0, 204, ""),
            answer(1, 200, "{}"),
            answer(2, 200, "[]"),
        ];
        let second = [answer(1, 200, "{}"), answer(2, 200, "[]")];
        check(&flow, &first, &second, "test");
    }

    #[test]
    #[should_panic(expected = "reads differ")]
    fn a_read_declaring_its_error_status_fails_when_the_bodies_differ() {
        let flow = declared_flow();
        let first = [
            answer(0, 204, ""),
            answer(1, 401, r#"{"error":"invalid_client"}"#),
            answer(2, 200, "[]"),
        ];
        let second = [
            answer(1, 401, r#"{"error":"unauthorized_client"}"#),
            answer(2, 200, "[]"),
        ];
        check(&flow, &first, &second, "test");
    }

    #[test]
    #[should_panic(expected = "declared 200")]
    fn a_read_declaring_nothing_must_answer_200() {
        let flow = declared_flow();
        let first = [
            answer(0, 204, ""),
            answer(1, 401, "{}"),
            answer(2, 404, "{}"),
        ];
        let second = [answer(1, 401, "{}"), answer(2, 404, "{}")];
        check(&flow, &first, &second, "test");
    }
}
