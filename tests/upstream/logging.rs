//! Ports of `LoggingDistTest` asserts that read a library's records ("Log categories and libraries
//! keycloak-rs does not have"): Liquibase's `FINE` records and `UPDATE SUMMARY` become keyclaw's migration target
//! `keyclaw.storage.migration` at `DEBUG`.
//!
//! `quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/LoggingDistTest.java`:
//!
//! ```java
//! 107  void testLogLevelSettingsAppliedWhenJsonEnabled(KeycloakDistribution dist) throws IOException {
//! 110    CLIResult cliResult = dist.run("start-dev", "--log-level=off,org.keycloak:debug,liquibase:debug", "--log-console-output=json");
//! 111    assertFalse(cliResult.getOutput().contains("\"loggerName\":\"io.quarkus\",\"level\":\"INFO\")"));
//! 112    assertTrue(cliResult.getOutput().contains("\"loggerName\":\"org.keycloak.services.resources.KeycloakApplication\",\"level\":\"DEBUG\""));
//! 113    assertTrue(cliResult.getOutput().contains("\"loggerName\":\"liquibase.servicelocator\",\"level\":\"FINE\""));
//! 114    assertTrue(cliResult.getOutput().contains("UPDATE SUMMARY"));
//! ```
//!
//! Telemetry logs, `LoggingDistTest.java:313-314`:
//!
//! ```java
//! 310  @Launch({"start-dev", "--feature-opentelemetry-logs=enabled", "--telemetry-logs-enabled=true", "--log-level=io.opentelemetry:fine"})
//! 311  void telemetryLogsEnabled(CLIResult cliResult) {
//! 313    cliResult.assertMessage("service.name=\"keycloak\"");
//! 314    cliResult.assertMessage("Failed to export LogsRequestMarshaler.");
//! ```
//!
//! `:314` is read from the server's output with the exporter pointed at a closed port (the oracle's default endpoint,
//! `localhost:4317`, has no collector on the test host either). `:313` is the OpenTelemetry Java SDK's
//! `Global OpenTelemetry set to...` FINE record (not reproduced); the resource it prints is read from the
//! logs a stand-in collector receives instead.
//!
//! The test deletes `data/h2` first, so every run starts on a fresh database: each port starts `start-dev` on an empty
//! home.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// keyclaw's migration target: where the Liquibase records of Keycloak (`liquibase.*`) have their counterpart.
const MIGRATION: &str = "keyclaw.storage.migration";

/// A fresh home with `bin/kc.sh` as keycloak-rs's binary, as the process scenarios lay it out.
fn home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!(
        "keycloak-rs-upstream-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&home);
    for dir in ["bin", "conf", "data", "lib/quarkus", "providers", "themes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    crate::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("upstream/keycloak/quarkus/dist/src/main/content/conf/keycloak.conf");
    std::fs::copy(shipped, home.join("conf/keycloak.conf")).unwrap();
    std::fs::canonicalize(home).unwrap()
}

/// `dist.run(args)` of the distribution tests for a server: stdout and stderr once it logged its started line and was
/// stopped with SIGTERM.
fn run_dev(name: &str, args: &[&str]) -> String {
    run_dev_lingering(name, args, Duration::from_millis(500))
}

/// [`run_dev`], the server left running for `linger` after it started (a batch exporter's first export, say).
///
/// Started again, on a fresh home and other ports, while another process listens on a port keyclaw bound
/// (`port_guard`).
fn run_dev_lingering(name: &str, args: &[&str], linger: Duration) -> String {
    for attempt in 1..=crate::port_guard::ATTEMPTS {
        match run_dev_once(name, args, linger) {
            Ok(output) => return output,
            Err(strangers) if attempt < crate::port_guard::ATTEMPTS => eprintln!(
                "harness: another process listens on keyclaw's port for {name} (attempt {attempt}): {strangers}"
            ),
            Err(strangers) => crate::port_guard::fail(name, &strangers),
        }
    }
    unreachable!()
}

fn run_dev_once(name: &str, args: &[&str], linger: Duration) -> Result<String, String> {
    let home = home(name);
    let ports = home.with_extension("ports");
    let mut cmd = Command::new(home.join("bin/kc.sh"));
    cmd.args(args)
        .env_clear()
        .env("KC_RUN_IN_CONTAINER", "true")
        .env("KEYCLOAK_RS_BIND_PORTS", "8080:0,9000:0,8443:0")
        .env("KEYCLOAK_RS_PORTS_FILE", &ports)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = crate::keyclaw_home::spawn_retrying(&mut cmd).expect("spawn keyclaw");
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let reader = |stream: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut text = String::new();
            for line in std::io::BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
            {
                text.push_str(&line);
                text.push('\n');
            }
            text
        })
    };
    let out = reader(Box::new(out));
    let err = reader(Box::new(err));
    let deadline = Instant::now() + Duration::from_secs(120);
    // The ports file is written before the started line; the started record follows within moments.
    while !ports.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "keyclaw exited before it started"
        );
        assert!(Instant::now() < deadline, "keyclaw did not start in time");
        std::thread::sleep(Duration::from_millis(50));
    }
    if let Err(strangers) = crate::port_guard::check(&mut child, &ports) {
        let _ = (out.join(), err.join());
        let _ = std::fs::remove_file(&ports);
        let _ = std::fs::remove_dir_all(&home);
        return Err(strangers);
    }
    std::thread::sleep(linger);
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_file(&ports);
    let _ = std::fs::remove_dir_all(&home);
    Ok(format!("{}{}", out.join().unwrap(), err.join().unwrap()))
}

/// `testLogLevelSettingsAppliedWhenJsonEnabled`, `:111`: with `off` as the root level no record of an `io.quarkus`
/// category at `INFO` appears.
#[test]
fn log_level_settings_applied_when_json_enabled_no_quarkus_info_111() {
    let output = run_dev(
        "json-111",
        &[
            "start-dev",
            &format!("--log-level=off,org.keycloak:debug,{MIGRATION}:debug"),
            "--log-console-output=json",
        ],
    );
    assert!(
        !output.contains("\"loggerName\":\"io.quarkus\",\"level\":\"INFO\")"),
        "{output}"
    );
}

/// `:112`: `org.keycloak:debug` turns on the `DEBUG` records of `org.keycloak.services.resources.KeycloakApplication`.
#[test]
fn log_level_settings_applied_when_json_enabled_keycloak_application_debug_112() {
    let output = run_dev(
        "json-112",
        &[
            "start-dev",
            &format!("--log-level=off,org.keycloak:debug,{MIGRATION}:debug"),
            "--log-console-output=json",
        ],
    );
    assert!(
        output.contains("\"loggerName\":\"org.keycloak.services.resources.KeycloakApplication\",\"level\":\"DEBUG\""),
        "{output}"
    );
}

/// `:113`: the migration target at `debug` shows its records in JSON as `"loggerName":"<target>","level":"DEBUG"`
/// (Liquibase's `liquibase.servicelocator` at `FINE` on Keycloak).
#[test]
fn log_level_settings_applied_when_json_enabled_migration_target_debug_113() {
    let output = run_dev(
        "json-113",
        &[
            "start-dev",
            &format!("--log-level=off,org.keycloak:debug,{MIGRATION}:debug"),
            "--log-console-output=json",
        ],
    );
    assert!(
        output.contains(&format!(
            "\"loggerName\":\"{MIGRATION}\",\"level\":\"DEBUG\""
        )),
        "{output}"
    );
}

/// `:114`: the migration summary, `UPDATE SUMMARY`, is logged at `debug` on the migration target.
#[test]
fn log_level_settings_applied_when_json_enabled_update_summary_114() {
    let output = run_dev(
        "json-114",
        &[
            "start-dev",
            &format!("--log-level=off,org.keycloak:debug,{MIGRATION}:debug"),
            "--log-console-output=json",
        ],
    );
    assert!(output.contains("UPDATE SUMMARY"), "{output}");
    // Liquibase's summary lines, in its order, as the oracle prints them.
    let at = |needle: &str| {
        output
            .find(needle)
            .unwrap_or_else(|| panic!("no {needle:?} in {output}"))
    };
    let order = [
        "UPDATE SUMMARY",
        "Run:",
        "Previously run:",
        "Filtered out:",
        "Total change sets:",
        "Update summary generated",
    ];
    assert!(order.windows(2).all(|w| at(w[0]) < at(w[1])), "{output}");
}

/// `testJsonFormatApplied`, `:103`: `UPDATE SUMMARY` stays off stdout in a normal start (#34818).
#[test]
fn json_format_applied_no_update_summary_103() {
    let output = run_dev("json-101", &["start-dev", "--log-console-output=json"]);
    assert!(!output.contains("UPDATE SUMMARY"), "{output}");
}

// Telemetry logs.

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use prost::Message as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// A port nothing listens on.
fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `:310-314`: logs exported to an endpoint nobody answers log the failure, `Failed to export LogsRequestMarshaler.`
/// (and `opentelemetry`, `:312`, appears in the category of that record).
#[test]
fn telemetry_logs_enabled_failed_export_314() {
    let endpoint = format!(
        "--telemetry-logs-endpoint=http://127.0.0.1:{}",
        closed_port()
    );
    let output = run_dev_lingering(
        "otel-logs-314",
        &[
            "start-dev",
            "--feature-opentelemetry-logs=enabled",
            "--telemetry-logs-enabled=true",
            &endpoint,
            "--log-level=io.opentelemetry:fine",
        ],
        Duration::from_secs(4),
    );
    assert!(output.contains("opentelemetry"), "{output}");
    assert!(
        output.contains("Failed to export LogsRequestMarshaler."),
        "{output}"
    );
}

/// A stand-in OTLP/HTTP logs collector: answers every export with an empty success and keeps the decoded requests.
struct Collector {
    port: u16,
    requests: Arc<Mutex<Vec<ExportLogsServiceRequest>>>,
}

impl Collector {
    fn start() -> Collector {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let kept = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let kept = kept.clone();
                std::thread::spawn(move || serve(stream, kept));
            }
        });
        Collector { port, requests }
    }
}

fn serve(mut stream: TcpStream, kept: Arc<Mutex<Vec<ExportLogsServiceRequest>>>) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    continue;
                }
            }
        };
        let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .expect("the exporter sends a Content-Length body");
        // The oracle POSTs to `<endpoint>/v1/logs`.
        assert!(head.starts_with("post /v1/logs "), "{head}");
        while buffer.len() < end + 4 + length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        if let Ok(request) = ExportLogsServiceRequest::decode(&buffer[end + 4..end + 4 + length]) {
            kept.lock().unwrap().push(request);
        }
        buffer.drain(..end + 4 + length);
        let reply =
            "HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n";
        if stream.write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

/// `:313` with a collector: the resource of the exported logs says `service.name="keycloak"`, and the records are the
/// server's own (the `KC-SERVICES0050` line, severity text `INFO`, the message as the body).
#[test]
fn telemetry_logs_enabled_service_name_keycloak_313() {
    let collector = Collector::start();
    let endpoint = format!(
        "--telemetry-logs-endpoint=http://127.0.0.1:{}",
        collector.port
    );
    let _output = run_dev_lingering(
        "otel-logs-313",
        &[
            "start-dev",
            "--feature-opentelemetry-logs=enabled",
            "--telemetry-logs-enabled=true",
            "--telemetry-logs-protocol=http/protobuf",
            &endpoint,
        ],
        Duration::from_secs(3),
    );
    let until = Instant::now() + Duration::from_secs(5);
    while collector.requests.lock().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let requests = collector.requests.lock().unwrap();
    let attributes: Vec<(String, String)> = requests
        .iter()
        .flat_map(|r| &r.resource_logs)
        .filter_map(|l| l.resource.as_ref())
        .flat_map(|r| &r.attributes)
        .filter_map(|kv| match kv.value.as_ref()?.value.as_ref()? {
            Value::StringValue(s) => Some((kv.key.clone(), s.clone())),
            _ => None,
        })
        .collect();
    let has = |k: &str, v: &str| attributes.iter().any(|(a, b)| a == k && b == v);
    assert!(has("service.name", "keycloak"), "{attributes:?}");
    assert!(has("service.version", "26.5.3"), "{attributes:?}");
    assert!(has("webengine.name", "Quarkus"), "{attributes:?}");
    // The SDK identification of the oracle's logs (26.5.3), as on its spans.
    assert!(has("telemetry.sdk.language", "java"), "{attributes:?}");
    assert!(has("telemetry.sdk.name", "opentelemetry"), "{attributes:?}");
    assert!(has("telemetry.sdk.version", "1.44.1"), "{attributes:?}");
    // The scope every record is exported under.
    let scopes: Vec<&str> = requests
        .iter()
        .flat_map(|r| &r.resource_logs)
        .flat_map(|l| &l.scope_logs)
        .filter_map(|s| s.scope.as_ref())
        .map(|s| s.name.as_str())
        .collect();
    assert!(
        !scopes.is_empty() && scopes.iter().all(|s| *s == "io.quarkus.opentelemetry"),
        "{scopes:?}"
    );
    let records: Vec<(String, String)> = requests
        .iter()
        .flat_map(|r| &r.resource_logs)
        .flat_map(|l| &l.scope_logs)
        .flat_map(|s| &s.log_records)
        .map(|r| {
            let body = match r.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(Value::StringValue(s)) => s.clone(),
                _ => String::new(),
            };
            (r.severity_text.clone(), body)
        })
        .collect();
    assert!(
        records
            .iter()
            .any(|(sev, body)| sev == "INFO" && body.starts_with("KC-SERVICES0050")),
        "{records:?}"
    );
}

/// The attributes of the oracle's records (26.5.3), on its `KC-SERVICES0050: Initializing master realm`
/// record: `bridge.name` is the logger's category, `thread.name` and `thread.id` the logging thread, and
/// `log.logger.namespace` the logging facade class. Its `code.namespace`, `code.function` and `code.lineno` name the
/// Java class, method and line that logged; keyclaw has none (the log-semantics rule does not reproduce Java class names), so they
/// are absent by decision and the test pins that. Severity number and text follow the OpenTelemetry severity of the
/// level (`INFO` is 9).
#[test]
fn telemetry_logs_record_attributes_as_the_oracle_313() {
    use opentelemetry_proto::tonic::common::v1::KeyValue;
    let collector = Collector::start();
    let endpoint = format!(
        "--telemetry-logs-endpoint=http://127.0.0.1:{}",
        collector.port
    );
    let _output = run_dev_lingering(
        "otel-logs-attrs",
        &[
            "start-dev",
            "--feature-opentelemetry-logs=enabled",
            "--telemetry-logs-enabled=true",
            "--telemetry-logs-protocol=http/protobuf",
            &endpoint,
        ],
        Duration::from_secs(3),
    );
    let until = Instant::now() + Duration::from_secs(5);
    while collector.requests.lock().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let requests = collector.requests.lock().unwrap();
    let record = requests
        .iter()
        .flat_map(|r| &r.resource_logs)
        .flat_map(|l| &l.scope_logs)
        .flat_map(|s| &s.log_records)
        .find(|r| {
            matches!(r.body.as_ref().and_then(|b| b.value.as_ref()),
                Some(Value::StringValue(s)) if s.starts_with("KC-SERVICES0050"))
        })
        .expect("the KC-SERVICES0050 record is exported");
    assert_eq!(record.severity_text, "INFO");
    assert_eq!(record.severity_number, 9);
    assert!(record.time_unix_nano > 0);
    let attribute = |key: &str| -> Option<&Value> {
        record
            .attributes
            .iter()
            .find(|kv: &&KeyValue| kv.key == key)?
            .value
            .as_ref()?
            .value
            .as_ref()
    };
    assert!(
        matches!(attribute("bridge.name"), Some(Value::StringValue(s)) if s == "org.keycloak.services"),
        "{:?}",
        record.attributes
    );
    assert!(
        matches!(attribute("thread.name"), Some(Value::StringValue(s)) if !s.is_empty()),
        "{:?}",
        record.attributes
    );
    assert!(
        matches!(attribute("thread.id"), Some(Value::IntValue(_))),
        "{:?}",
        record.attributes
    );
    assert!(
        matches!(attribute("log.logger.namespace"), Some(Value::StringValue(s)) if !s.is_empty()),
        "{:?}",
        record.attributes
    );
    // keyclaw's own handler fields are not record attributes.
    for key in ["level", "logger_class", "thread", "thread_id"] {
        assert!(attribute(key).is_none(), "{key}: {:?}", record.attributes);
    }
    for key in ["code.namespace", "code.function", "code.lineno"] {
        assert!(attribute(key).is_none(), "{key}: {:?}", record.attributes);
    }
}

/// The oracle's exporter logs a failed export as a `WARN` five times, then `Too many log messages detected. Will only
/// log once per minute from now on.` before the sixth (26.5.3, a closed endpoint, batches about every 1.8 s),
/// and one a minute after that.
#[test]
fn telemetry_logs_failed_exports_are_rate_limited() {
    let endpoint = format!(
        "--telemetry-logs-endpoint=http://127.0.0.1:{}",
        closed_port()
    );
    let output = run_dev_lingering(
        "otel-logs-throttle",
        &[
            "start-dev",
            "--feature-opentelemetry-logs=enabled",
            "--telemetry-logs-enabled=true",
            "--telemetry-logs-protocol=http/protobuf",
            &endpoint,
            "--log-level=io.opentelemetry:fine",
        ],
        Duration::from_secs(14),
    );
    let failed = "Failed to export LogsRequestMarshaler.";
    let notice = "Too many log messages detected. Will only log once per minute from now on.";
    let lines: Vec<&str> = output.lines().collect();
    let notice_at = lines
        .iter()
        .position(|l| l.contains(notice))
        .unwrap_or_else(|| panic!("no rate-limit notice in {output}"));
    assert_eq!(
        lines[..notice_at]
            .iter()
            .filter(|l| l.contains(failed))
            .count(),
        5,
        "{output}"
    );
    assert!(lines[notice_at + 1].contains(failed), "{output}");
    // Throttled: nothing further within the run.
    assert_eq!(
        lines.iter().filter(|l| l.contains(failed)).count(),
        6,
        "{output}"
    );
}

/// The records the oracle exports in its first OTLP batches are the ones its console prints (26.5.3: the
/// first batch has the JPA, Infinispan and `Profile` start-up records, ahead of the handlers being set up). keyclaw
/// exports every record its console prints, in the console's order, from the first one (`Preview features enabled`
/// is raised before the handlers start and is held for the replay); the oracle's two extra first-batch records come
/// from JVM libraries (`HHH100501`, `Virtual threads support enabled`) that the log-semantics rule does not reproduce.
#[test]
fn telemetry_logs_export_every_start_up_record_in_console_order_976() {
    let collector = Collector::start();
    let endpoint = format!(
        "--telemetry-logs-endpoint=http://127.0.0.1:{}",
        collector.port
    );
    let output = run_dev_lingering(
        "otel-logs-early",
        &[
            "start-dev",
            "--feature-opentelemetry-logs=enabled",
            "--telemetry-logs-enabled=true",
            "--telemetry-logs-protocol=http/protobuf",
            &endpoint,
        ],
        Duration::from_secs(3),
    );
    let until = Instant::now() + Duration::from_secs(5);
    while collector.requests.lock().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let requests = collector.requests.lock().unwrap();
    let exported: Vec<String> = requests
        .iter()
        .flat_map(|r| &r.resource_logs)
        .flat_map(|l| &l.scope_logs)
        .flat_map(|s| &s.log_records)
        .filter_map(|r| match r.body.as_ref()?.value.as_ref()? {
            Value::StringValue(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    // The console's records up to the started line: the text after the `(thread) ` of each line.
    let console: Vec<&str> = output
        .lines()
        .filter(|l| l.contains(" INFO  ["))
        .filter_map(|l| l.split_once(") ").map(|(_, m)| m))
        // The build's augmentation line precedes the server's records.
        .skip_while(|m| !m.starts_with("Preview features enabled"))
        .take_while(|m| !m.starts_with("Keycloak 26.5.3"))
        .collect();
    assert!(
        console
            .first()
            .is_some_and(|m| m.starts_with("Preview features enabled")),
        "{output}"
    );
    assert!(console.len() >= 3, "{output}");
    let first: Vec<&str> = exported
        .iter()
        .map(String::as_str)
        .take(console.len())
        .collect();
    assert_eq!(first, console, "{exported:?}");
}
