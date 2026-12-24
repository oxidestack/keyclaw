//! Terminal scenarios: `kc.sh` invocations whose stdin and stdout are terminals, which `tests/process.rs` (pipes) cannot
//! show. `tests/tty/<name>.json` lists cases (`args`, `env`); `<name>.golden.json` holds what the real Keycloak 26.5.3
//! image printed for each on a terminal (`docker run -t`): the exit code and the output, escape sequences kept, one
//! string per line.
//!
//! Compared: the lines the CLI itself writes (help, `WARNING:`/`INFO:` lines, the development banner, error
//! messages) byte for byte. Log records (Quarkus and keyclaw lines that start with a timestamp) are dropped from both
//! sides: their colours (`log-console-color`) are a separate behaviour, and their text is `tests/process.rs`'s; a
//! colour reset such a record leaves at the start of the next line is cut.
//! keyclaw runs in a pseudo-terminal; the golden's line ends are the terminal's `\r\n`, read back as `\n`.
//!
//! A case may name `only`: the output then keeps the lines that contain that text.
//!
//! - `cargo test --test tty` replays every scenario against keyclaw (no Docker).
//! - `KEYCLOAK_RS_RECORD=1 cargo test --test tty` (or `make record-tty`) writes the goldens from the oracle.
//! - `KEYCLOAK_RS_SCENARIO=<substring>` narrows the run.

use regex::Regex;
use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "common/keyclaw_home.rs"]
mod keyclaw_home;

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tty")
}

fn scenarios() -> Vec<(String, Value)> {
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").unwrap_or_default();
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir()).expect("tests/tty") {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        if !file.ends_with(".json") || file.ends_with(".golden.json") {
            continue;
        }
        let name = file.trim_end_matches(".json").to_owned();
        if name.contains(&filter) {
            found.push((
                name,
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap(),
            ));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn env_of(case: &Value) -> Vec<(String, String)> {
    case["env"]
        .as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

/// The terminal's output as lines: `\r\n` read as `\n`, log records dropped.
fn lines_of(raw: &[u8], only: Option<&str>) -> Vec<String> {
    let text = String::from_utf8_lossy(raw).replace("\r\n", "\n");
    let escapes = Regex::new("\x1b\\[[0-9;]*m").unwrap();
    let record = Regex::new(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d").unwrap();
    text.lines()
        .filter(|line| !record.is_match(&escapes.replace_all(line, "")))
        // A dropped record's colour reset (`log-console-color`) leads the next line the oracle writes.
        .filter(|line| only.is_none_or(|text| escapes.replace_all(line, "").contains(text)))
        .map(|line| line.strip_prefix("\x1b[39m").unwrap_or(line).to_owned())
        .collect()
}

/// One case on the oracle: `docker run -t`, the terminal Docker allocates.
fn oracle_case(image: &str, name: &str, case: &Value) -> Value {
    let mut command = Command::new("docker");
    command.args(["run", "--rm", "-t", "--name", name]);
    for (k, v) in env_of(case) {
        command.args(["-e", &format!("{k}={v}")]);
    }
    command.arg(image).args(strings(&case["args"]));
    let out = command.output().expect("docker");
    json!({
        "name": case["name"],
        "exit": out.status.code().unwrap_or(-1),
        "output": lines_of(&out.stdout, case["only"].as_str()),
    })
}

/// A pseudo-terminal pair: the master to read, the slave for the child's three standard streams.
fn pty() -> (std::fs::File, std::os::fd::OwnedFd) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
    grantpt(&master).expect("grantpt");
    unlockpt(&master).expect("unlockpt");
    let path = ptsname(&master, Vec::new()).expect("ptsname");
    let slave = rustix::fs::open(
        path.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY,
        Mode::empty(),
    )
    .expect("open the slave");
    (std::fs::File::from(master), slave)
}

/// One case on keyclaw, in a pseudo-terminal, in a fresh home.
fn keyclaw_case(name: &str, index: usize, case: &Value) -> Value {
    let home = std::env::temp_dir().join(format!(
        "keycloak-rs-tty-{name}-{index}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&home);
    for sub in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(sub)).unwrap();
    }
    keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
    std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
    let home_str = home.to_string_lossy().into_owned();

    let (mut master, slave) = pty();
    let stdio = |fd: &std::os::fd::OwnedFd| Stdio::from(fd.try_clone().unwrap());
    let mut command = Command::new(home.join("bin/kc.sh"));
    command
        .args(
            strings(&case["args"])
                .iter()
                .map(|a| a.replace("/opt/keycloak", &home_str)),
        )
        .env_clear()
        .env("KC_RUN_IN_CONTAINER", "true")
        .env("TERM", "xterm")
        .envs(env_of(case))
        .stdin(stdio(&slave))
        .stdout(stdio(&slave))
        .stderr(stdio(&slave));
    let mut child = keyclaw_home::spawn_retrying(&mut command).expect("spawn keyclaw");
    drop(command);
    drop(slave);
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut chunk = [0u8; 4096];
        // EOF on macOS, EIO on Linux, once the child closed the slave.
        while let Ok(n) = master.read(&mut chunk) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&chunk[..n]);
        }
        all
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{name} case {index} did not finish in 120 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let raw = reader.join().unwrap();
    let _ = std::fs::remove_dir_all(&home);
    json!({
        "name": case["name"],
        "exit": status.code().unwrap_or(-1),
        "output": lines_of(&raw, case["only"].as_str()),
    })
}

#[test]
fn terminal_output_matches_the_oracle() {
    let record = std::env::var_os("KEYCLOAK_RS_RECORD").is_some();
    let image =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.to_owned());
    let mut failures = Vec::new();
    for (name, scenario) in scenarios() {
        let cases = scenario["cases"].as_array().expect("cases");
        let golden_path = dir().join(format!("{name}.golden.json"));
        if record {
            let results: Vec<Value> = cases
                .iter()
                .enumerate()
                .map(|(i, case)| {
                    oracle_case(
                        &image,
                        &format!("keycloak-rs-tty-{name}-{i}-{}", std::process::id()),
                        case,
                    )
                })
                .collect();
            let text = serde_json::to_string_pretty(&json!({ "cases": results })).unwrap();
            std::fs::write(&golden_path, text + "\n").unwrap();
            continue;
        }
        let golden: Value = match std::fs::read(&golden_path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
            Err(_) => {
                failures.push(format!(
                    "{name}: no golden (record it with KEYCLOAK_RS_RECORD=1)"
                ));
                continue;
            }
        };
        for (i, case) in cases.iter().enumerate() {
            let actual = keyclaw_case(&name, i, case);
            if actual != golden["cases"][i] {
                failures.push(format!(
                    "{name} / {}:\n  oracle:  {}\n  keyclaw: {}",
                    case["name"], golden["cases"][i], actual
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
