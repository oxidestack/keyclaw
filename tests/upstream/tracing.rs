//! Ports of `TracingDistTest` asserts that read the OpenTelemetry Java SDK's `Global OpenTelemetry set to ...` record
//! ("Records of those libraries are not reproduced"): keycloak-rs has no such record, so the
//! property they check, the resource attributes of the telemetry a server exports, is read from the spans it exports.
//!
//! `quarkus/tests/integration/src/test/java/org/keycloak/it/cli/dist/TracingDistTest.java`:
//!
//! ```java
//!  36  static void assertTracingEnabled(CLIResult result) {
//!  37    result.assertMessage("opentelemetry");
//!  38    result.assertMessage("service.name=\"keycloak\"");
//! 188  @Launch({"start", ..., "--tracing-service-name=my-service"}) void differentServiceName
//! 193    cliResult.assertMessage("service.name=\"my-service\"");
//! 205  @Launch({"start", ..., "--tracing-resource-attributes=service.name=new-service"}) void serviceNameResourceAttributes
//! 216  @Launch({"start", ..., "--tracing-resource-attributes=some.key1=some.val1,some.key2=some.val2"}) void resourceAttributes
//! 216    cliResult.assertMessage("some.key1=\"some.val1\"");
//! 217    cliResult.assertMessage("some.key2=\"some.val2\"");
//! 110  @Launch({"start", ..., "--tracing-sampler-ratio=0.0", "--log-level=io.opentelemetry:fine"}) void samplingDisabledViaRatioZero
//! 115    assertTracingEnabled(cliResult);
//! 116    assertSamplingDisabled(cliResult);  // no "Failed to export spans.", no "Connection refused: localhost/127.0.0.1:4317"
//! 223  @Launch({"start", ..., "--tracing-header-Authorization=\"Bearer asdlkfjadsflkj\"", "--tracing-header-Host=localhost:8080"})
//! 225  void headers: assertTracingEnabled(cliResult); cliResult.assertStarted();
//! ```
//!
//! Each test starts `start-dev --tracing-enabled=true` exporting over `http/protobuf` to a stand-in collector in this
//! process, answers one request so a span exists, stops the server with SIGTERM (which flushes the batch) and decodes
//! what the collector received. The other asserts of those tests (the deprecation warnings, `assertStarted`) are
//! already contract and are checked beside the resource attributes.
//!
//! `LoggingDistTest.java:313-314` (`telemetryLogsEnabled`), which reads the same attributes and `Failed to export
//! LogsRequestMarshaler.` from the log pipeline, is ported beside the other logging asserts:
//! `tests/upstream/logging.rs::telemetry_logs_enabled_service_name_keycloak_313` and `..._failed_export_314`, over the
//! OpenTelemetry logs exporter `src/telemetry_logs.rs`.

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use prost::Message as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// A collector for OTLP over HTTP/1.1: answers every export with an empty success and keeps the decoded requests.
struct Collector {
    port: u16,
    requests: Arc<Mutex<Vec<Received>>>,
}

/// One export as the collector received it: the request head (request line and headers, as sent) and its body.
struct Received {
    head: String,
    request: ExportTraceServiceRequest,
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

    /// The attributes of every resource received, as `(key, value)` of the string-valued ones.
    fn resource_attributes(&self) -> Vec<(String, String)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|r| &r.request.resource_spans)
            .filter_map(|s| s.resource.as_ref())
            .flat_map(|r| &r.attributes)
            .filter_map(|kv| match kv.value.as_ref()?.value.as_ref()? {
                Value::StringValue(s) => Some((kv.key.clone(), s.clone())),
                _ => None,
            })
            .collect()
    }

    /// The values of the request header `name` (any case) over every export received.
    fn header_values(&self, name: &str) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|r| r.head.lines().skip(1))
            .filter_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_owned())
            })
            .collect()
    }

    /// The number of spans received.
    fn spans(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|r| &r.request.resource_spans)
            .flat_map(|s| &s.scope_spans)
            .map(|s| s.spans.len())
            .sum()
    }
}

/// One connection: requests with a `Content-Length` body, each answered with `200` and an empty body.
fn serve(mut stream: TcpStream, kept: Arc<Mutex<Vec<Received>>>) {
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
        let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
        let length = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .expect("the exporter sends a Content-Length body");
        while buffer.len() < end + 4 + length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        let body = &buffer[end + 4..end + 4 + length];
        if let Ok(request) = ExportTraceServiceRequest::decode(body) {
            kept.lock().unwrap().push(Received { head, request });
        }
        buffer.drain(..end + 4 + length);
        let reply =
            "HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n";
        if stream.write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

/// `dist.run("start-dev", "--tracing-enabled=true", ..)` of the distribution tests, exporting to a collector: the
/// server's stdout and stderr, and the resource attributes the collector received. A request is answered once the
/// server started so that a span exists; SIGTERM makes the server flush its batch.
fn run_exporting(name: &str, extra: &[&str]) -> (String, Vec<(String, String)>) {
    let (output, collector) = run_collected(name, extra, true);
    let attributes = collector.resource_attributes();
    (output, attributes)
}

/// [`run_exporting`] returning the collector itself; with `expect_export` false it does not wait for a late export.
///
/// Started again, on a fresh home and collector, while another process listens on a port keyclaw bound (`port_guard`).
fn run_collected(name: &str, extra: &[&str], expect_export: bool) -> (String, Collector) {
    for attempt in 1..=crate::port_guard::ATTEMPTS {
        match run_collected_once(name, extra, expect_export) {
            Ok(run) => return run,
            Err(strangers) if attempt < crate::port_guard::ATTEMPTS => eprintln!(
                "harness: another process listens on keyclaw's port for {name} (attempt {attempt}): {strangers}"
            ),
            Err(strangers) => crate::port_guard::fail(name, &strangers),
        }
    }
    unreachable!()
}

fn run_collected_once(
    name: &str,
    extra: &[&str],
    expect_export: bool,
) -> Result<(String, Collector), String> {
    let collector = Collector::start();
    let home = home(name);
    let ports = home.with_extension("ports");
    let mut cmd = Command::new(home.join("bin/kc.sh"));
    cmd.arg("start-dev")
        .arg("--tracing-enabled=true")
        .arg("--tracing-protocol=http/protobuf")
        .arg(format!(
            "--tracing-endpoint=http://127.0.0.1:{}",
            collector.port
        ))
        .args(extra)
        .env_clear()
        .env("KC_RUN_IN_CONTAINER", "true")
        .env("KEYCLOAK_RS_BIND_PORTS", "8080:0,9000:0,8443:0")
        .env("KEYCLOAK_RS_PORTS_FILE", &ports)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = crate::keyclaw_home::spawn_retrying(&mut cmd).expect("spawn keyclaw");
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let reader = |stream: Box<dyn Read + Send>| {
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
    let bound = std::fs::read_to_string(&ports).unwrap();
    let http: u16 = bound
        .split(',')
        .find_map(|p| p.strip_prefix("http="))
        .and_then(|p| p.trim().parse().ok())
        .expect("the http port");
    let mut request = TcpStream::connect(("127.0.0.1", http)).unwrap();
    request
        .write_all(b"GET /realms/master/.well-known/openid-configuration HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    let _ = request.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_file(&ports);
    let _ = std::fs::remove_dir_all(&home);
    let output = format!("{}{}", out.join().unwrap(), err.join().unwrap());
    // The flush at shutdown is answered before the process exits; allow the collector's thread the last read.
    let until = Instant::now() + Duration::from_secs(5);
    while expect_export && collector.requests.lock().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok((output, collector))
}

fn has(attributes: &[(String, String)], key: &str, value: &str) -> bool {
    attributes.iter().any(|(k, v)| k == key && v == value)
}

/// `assertTracingEnabled`, `:38` (reached by `enabled`, `protocolHttpProtobuf`, ...): the exported resource's
/// `service.name` is `keycloak`.
#[test]
fn tracing_enabled_service_name_keycloak_38() {
    let (output, attributes) = run_exporting("trace-38", &[]);
    assert!(
        has(&attributes, "service.name", "keycloak"),
        "{attributes:?}\n{output}"
    );
    // The rest of the Keycloak resource (oracle 26.5.3).
    assert!(
        has(&attributes, "service.version", "26.5.3"),
        "{attributes:?}"
    );
    assert!(
        has(&attributes, "webengine.name", "Quarkus"),
        "{attributes:?}"
    );
    assert!(
        attributes
            .iter()
            .any(|(k, v)| k == "host.name" && !v.is_empty()),
        "{attributes:?}"
    );
    // The SDK identification as the oracle sends it (26.5.3: its resource says the Java SDK 1.44.1 produced
    // the spans, the wire is identical).
    assert!(
        has(&attributes, "telemetry.sdk.language", "java"),
        "{attributes:?}"
    );
    assert!(
        has(&attributes, "telemetry.sdk.name", "opentelemetry"),
        "{attributes:?}"
    );
    assert!(
        has(&attributes, "telemetry.sdk.version", "1.44.1"),
        "{attributes:?}"
    );
}

/// `differentServiceName`, `:193`: `--tracing-service-name=my-service` names the exported service (and the
/// deprecation warning is printed, `:190`).
#[test]
fn different_service_name_193() {
    let (output, attributes) = run_exporting("trace-193", &["--tracing-service-name=my-service"]);
    assert!(
        output.contains("- tracing-service-name: Service name is not directly related to Tracing and you should use the Telemetry option which takes precedence. Use telemetry-service-name."),
        "{output}"
    );
    assert!(
        has(&attributes, "service.name", "my-service"),
        "{attributes:?}"
    );
    assert!(
        !has(&attributes, "service.name", "keycloak"),
        "{attributes:?}"
    );
}

/// `serviceNameResourceAttributes`, `:205` through `assertTracingEnabled` `:38`: a `service.name` among the resource
/// attributes is ignored, the default is used.
#[test]
fn service_name_resource_attributes_38() {
    let (output, attributes) = run_exporting(
        "trace-38-attrs",
        &["--tracing-resource-attributes=service.name=new-service"],
    );
    assert!(
        has(&attributes, "service.name", "keycloak"),
        "{attributes:?}\n{output}"
    );
    assert!(
        !has(&attributes, "service.name", "new-service"),
        "{attributes:?}"
    );
}

/// `resourceAttributes`, `:216-217` (and the deprecation warning, `:215`): both attributes are on the exported resource,
/// beside `service.name` (`:38`).
#[test]
fn resource_attributes_216_217() {
    let (output, attributes) = run_exporting(
        "trace-216",
        &["--tracing-resource-attributes=some.key1=some.val1,some.key2=some.val2"],
    );
    assert!(
        has(&attributes, "service.name", "keycloak"),
        "{attributes:?}\n{output}"
    );
    assert!(
        output.contains("- tracing-resource-attributes: Resource attributes are not directly related to Tracing and you should use the Telemetry option which takes precedence. Use telemetry-resource-attributes."),
        "{output}"
    );
    assert!(has(&attributes, "some.key1", "some.val1"), "{attributes:?}");
    assert!(has(&attributes, "some.key2", "some.val2"), "{attributes:?}");
}

/// `headers`, `:223-228` through `assertTracingEnabled` `:38`: with `--tracing-header-Authorization="Bearer ..."` and
/// `--tracing-header-Host=localhost:8080` the server starts and exports a `keycloak` resource (oracle 2026-11-13), the headers sent with each export (oracle 2026-11-03).
#[test]
fn headers_225() {
    let (output, collector) = run_collected(
        "trace-225",
        &[
            "--tracing-header-Authorization=\"Bearer asdlkfjadsflkj\"",
            "--tracing-header-Host=localhost:8080",
        ],
        true,
    );
    let attributes = collector.resource_attributes();
    assert!(
        has(&attributes, "service.name", "keycloak"),
        "{attributes:?}\n{output}"
    );
    let authorization = collector.header_values("authorization");
    assert!(
        !authorization.is_empty()
            && authorization
                .iter()
                .all(|v| v.contains("Bearer asdlkfjadsflkj")),
        "{authorization:?}"
    );
    assert!(!output.contains("Failed to export"), "{output}");
}

/// `samplingDisabledViaRatioZero`, `:110-116`: with `--tracing-sampler-ratio=0.0` tracing is enabled and nothing is
/// sampled, so nothing is exported and no export fails (`assertSamplingDisabled`, `:48-49`). The resource `:38` reads
/// from the SDK's record is never on the wire at ratio 0 (oracle 2026-11-13: 0 spans received, no export failure; the
/// resource of an exporting server is `tracing_enabled_service_name_keycloak_38`'s).
#[test]
fn sampling_disabled_via_ratio_zero_116() {
    let (output, collector) = run_collected("trace-116", &["--tracing-sampler-ratio=0.0"], false);
    // A late export would have been flushed by SIGTERM before the process exited; give the collector the same grace.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        collector.spans(),
        0,
        "{:?}",
        collector.resource_attributes()
    );
    assert!(!output.contains("Failed to export"), "{output}");
    assert!(!output.contains("Connection refused"), "{output}");
}
