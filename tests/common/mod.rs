//! What both scenario harnesses share: the raw HTTP/1.1 client that keeps header names, casing and order, and helpers.

pub mod canonical;
pub mod capture;
pub mod freeze;
pub mod http2;
pub mod http_capture;
pub mod http_files;
pub mod infinispan;
pub mod keyclaw_home;
pub mod ldap;
pub mod otlp;
pub mod port_guard;
pub mod saml;
pub mod server_dump;
pub mod smtp;
pub mod webauthn;

use serde_json::{Map, Value, json};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// POST steps wait longer: the oracle takes several seconds to create a realm on a loaded host, and a timed-out create
/// that is still running makes the next step record a spurious conflict.
pub const POST_STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// Steps that write to the server's store get [`POST_STEP_TIMEOUT`]: a `POST` creates, and a `PUT` of a realm commits a
/// large transaction. On a CI runner whose disk is flush-bound the store's single writer thread waited
/// in `ext4_da_map_blocks` and `PUT /admin/realms/bf` of `brute_force_browser_login` got no answer in 10 s while
/// every other thread idled (pipeline 01a284e7). The wait is longer, what is compared is unchanged.
pub fn writes_slowly(step: &Value) -> bool {
    matches!(step["method"].as_str(), Some("POST" | "PUT"))
}

static STEP_SCALE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// Multiplies [`STEP_TIMEOUT`] and [`POST_STEP_TIMEOUT`] by `factor` for this test process. The process harness sets it:
/// its servers run on CI runners at load ~60, where a CPU-bound first request (a password grant's hash) took longer than
/// 30 s (`dev_file_liquibase_lock`'s first token POST, "no response within the step timeout").
#[allow(dead_code)] // the process harness and the oracle harness's directory-sidecar scenarios scale
pub fn set_step_scale(factor: u32) {
    STEP_SCALE.store(factor.max(1), std::sync::atomic::Ordering::Relaxed);
}

/// `base` times the factor of [`set_step_scale`].
pub fn scaled(base: Duration) -> Duration {
    base * STEP_SCALE.load(std::sync::atomic::Ordering::Relaxed)
}

/// The host's load averages as `1m 5m 15m`, for a timeout's message: a budget that expires on a loaded runner says so
/// (`/proc/loadavg`, else `sysctl vm.loadavg`).
#[allow(dead_code)]
pub fn load_note() -> String {
    if let Ok(text) = std::fs::read_to_string("/proc/loadavg") {
        return text
            .split_whitespace()
            .take(3)
            .collect::<Vec<_>>()
            .join(" ");
    }
    std::process::Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|_| "unknown".into())
}

/// `KEYCLOAK_RS_BIND_PORTS` for a harness-started keyclaw: every default port binds port 0, so the kernel picks
/// a free port at the server's own bind and no other process can take it in between. The bound ports
/// come back through [`BoundPorts`].
#[allow(dead_code)] // not every harness uses every helper
pub const BIND_EPHEMERAL: &str = "8080:0,9000:0,8443:0";

/// The ports a keyclaw started with `KEYCLOAK_RS_PORTS_FILE` reports having bound, by role (`http`, `https`,
/// `management`). A role the server did not bind gets a port free at the time of reading, so a step against it is
/// refused as against the oracle's unpublished listener. (A bound socket that never listens would hold the port, but
/// macOS drops connections to one instead of refusing them.) A process taking that port later shows as a step
/// difference, never as a start failure.
#[allow(dead_code)]
pub struct BoundPorts {
    pub http: u16,
    pub https: u16,
    pub management: u16,
    /// The ports picked for roles the server did not bind (nothing may answer on them); see [`check_unbound`].
    pub unbound: Vec<u16>,
}

#[allow(dead_code)]
impl BoundPorts {
    /// The ports file for a server whose home is `home`: a sibling of the home, so nothing inside the home changes.
    pub fn file(home: &std::path::Path) -> std::path::PathBuf {
        let mut name = home.as_os_str().to_owned();
        name.push(".ports");
        name.into()
    }

    /// Reads the file the server wrote before its started line; `None` until it exists.
    pub fn read(file: &std::path::Path) -> Option<BoundPorts> {
        let text = std::fs::read_to_string(file).ok()?;
        let mut ports = BoundPorts {
            http: 0,
            https: 0,
            management: 0,
            unbound: Vec::new(),
        };
        for pair in text.split(',').filter(|p| !p.is_empty()) {
            let (role, port) = pair.split_once('=').expect("role=port");
            let port = port.parse().expect("port");
            match role {
                "http" => ports.http = port,
                "https" => ports.https = port,
                "management" => ports.management = port,
                other => panic!("unknown role {other:?} in {}", file.display()),
            }
        }
        for port in [&mut ports.http, &mut ports.https, &mut ports.management] {
            if *port == 0 {
                *port = std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                ports.unbound.push(*port);
            }
        }
        Some(ports)
    }
}

/// A step's `headers`: none when absent or null, else the JSON object of `name: value` it must be. Any other shape
/// (an array of `[name, value]` pairs, a string) panics rather than sending the request without those headers
/// ; [`malformed_step_headers`] names the offending scenario and step before a run.
pub fn step_headers(step: &Value) -> Option<&Map<String, Value>> {
    match step.get("headers") {
        None | Some(Value::Null) => None,
        Some(Value::Object(headers)) => Some(headers),
        Some(other) => panic!(
            "step headers must be a JSON object of name: value, got {other} in step {}",
            step["path"]
        ),
    }
}

/// Every request step under `scenario` (an element of a `steps` array at any depth) whose `headers` is present and not
/// a JSON object, as `<json pointer>: <headers>`.
pub fn malformed_step_headers(scenario: &Value) -> Vec<String> {
    fn walk(v: &Value, pointer: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, x) in map {
                    let here = format!("{pointer}/{k}");
                    if k == "steps"
                        && let Value::Array(steps) = x
                    {
                        for (i, step) in steps.iter().enumerate() {
                            match step.get("headers") {
                                None | Some(Value::Null) | Some(Value::Object(_)) => {}
                                Some(other) => out.push(format!("{here}/{i}: headers {other}")),
                            }
                        }
                    }
                    walk(x, &here, out);
                }
            }
            Value::Array(items) => {
                for (i, x) in items.iter().enumerate() {
                    walk(x, &format!("{pointer}/{i}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(scenario, "", &mut out);
    out
}

/// A step's `version`: the request line's `HTTP/1.0` or `HTTP/1.1` (the default); any other value is a
/// malformed step and panics.
pub fn step_version(step: &Value) -> &'static str {
    match step.get("version") {
        None | Some(Value::Null) => "HTTP/1.1",
        Some(Value::String(v)) if v == "HTTP/1.1" => "HTTP/1.1",
        Some(Value::String(v)) if v == "HTTP/1.0" => "HTTP/1.0",
        Some(other) => panic!("step version must be \"HTTP/1.0\" or \"HTTP/1.1\", got {other}"),
    }
}

pub fn raw_request(step: &Value, port: u16) -> Vec<u8> {
    let method = step["method"].as_str().unwrap_or("GET");
    let path = step["path"].as_str().expect("step.path");
    let version = step_version(step);
    let mut head = format!("{method} {path} {version}\r\n");
    // A step's own `Host` header replaces the default one, in the step's header order.
    // A `Host` header that is JSON `null` sends no `Host` at all.
    let own_host =
        step_headers(step).is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("host")));
    if !own_host {
        head.push_str(&format!("Host: localhost:{port}\r\n"));
    }
    if let Some(headers) = step_headers(step) {
        for (k, v) in headers {
            if v.is_null() && k.eq_ignore_ascii_case("host") {
                continue;
            }
            // An array value sends the header once per element, in order (Apache HttpClient's default
            // cookie spec sends one `Cookie` header per cookie).
            let values: Vec<&Value> = match v {
                Value::Array(items) => items.iter().collect(),
                one => vec![one],
            };
            for v in values {
                head.push_str(&format!(
                    "{k}: {}\r\n",
                    v.as_str().expect("header values are strings")
                ));
            }
        }
    }
    let body = body_bytes(step);
    if let Some(body) = &body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    if let Some(body) = &body {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// A step's `body` as the bytes sent, `None` without one. A string is its UTF-8 (every scenario so far);
/// `{"base64": "..."}` its decoded bytes; `{"jser_fill": {"base64", "text"}}` a serialized stream with `text` in
/// place of its `@@0@@` string (`{"base64", "texts": [...]}`: `@@0@@`, `@@1@@`,... in order), as base64 text; `{"json_merge": {"base", "patch"}}` a captured JSON text with a merge patch applied; `{"base64_text": {"text", "form"}}` a text as base64;
/// `{"fixture": "<path under tests/fixtures/>"}` that file's bytes; an array
/// of such pieces their concatenation, so a multipart body can carry a binary file part between text pieces
/// (key store uploads). Any other value is a malformed step and panics.
pub fn body_bytes(step: &Value) -> Option<Vec<u8>> {
    fn piece(v: &Value, out: &mut Vec<u8>) {
        use base64::Engine;
        match v {
            Value::String(s) => out.extend_from_slice(s.as_bytes()),
            Value::Object(o) if o.len() == 1 && o.get("base64").is_some_and(Value::is_string) => {
                let b64 = o["base64"].as_str().unwrap_or_default();
                out.extend(
                    base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .unwrap_or_else(|e| panic!("step body: bad base64 {b64:?}: {e}")),
                );
            }
            Value::Object(o) if o.len() == 1 && o.get("fixture").is_some_and(Value::is_string) => {
                let fixture = o["fixture"].as_str().unwrap_or_default();
                let relative = std::path::Path::new(fixture);
                assert!(
                    relative
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                    "step body: fixture {fixture} must be a plain path under tests/fixtures/"
                );
                let local = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures")
                    .join(relative);
                out.extend(
                    std::fs::read(&local)
                        .unwrap_or_else(|e| panic!("step body: {}: {e}", local.display())),
                );
            }
            // A serialized Java object with one string re-encoded: the stream's length prefixes make a
            // templated string (`{{ldap-host}}:{{ldap-port}}` in a captured connection URL) impossible to splice into
            // base64 text. `base64` is a stream written with `@@0@@` where the string goes (`jser::fill`), `text` is
            // the string (its `{{vars}}` are substituted with the rest of the step before this runs); the piece is
            // the filled stream as base64 text, what `testing-run-on-server` takes as a body.
            Value::Object(o)
                if o.len() == 1 && o.get("jser_fill").is_some_and(Value::is_object) =>
            {
                use base64::Engine;
                let f = &o["jser_fill"];
                // `texts` fills `@@0@@`, `@@1@@`,... of a lambda capturing several strings; `text` is
                // `texts` of one.
                let texts: Option<Vec<&str>> = match (f["text"].as_str(), f["texts"].as_array()) {
                    (Some(t), None) => Some(vec![t]),
                    (None, Some(a)) => a.iter().map(Value::as_str).collect(),
                    _ => None,
                };
                let (Some(template), Some(texts)) = (f["base64"].as_str(), texts) else {
                    panic!(
                        "step body: jser_fill is {{\"base64\": \"<stream>\", \"text\": \"<string>\"}} or {{\"base64\": \"<stream>\", \"texts\": [\"<string>\", ...]}}, not {f}"
                    );
                };
                let template = base64::engine::general_purpose::STANDARD
                    .decode(template)
                    .unwrap_or_else(|e| panic!("step body: jser_fill: bad base64: {e}"));
                let filled = keyclaw::java::jser::fill_all(&template, &texts);
                out.extend(
                    base64::engine::general_purpose::STANDARD
                        .encode(filled)
                        .into_bytes(),
                );
            }
            // A fixture with one literal replaced at send time: an imported realm file that names its LDAP
            // server (`ldap://localhost:10389`) must name the scenario sidecar instead, and the file itself stays
            // verbatim. `from` must occur exactly once, so a changed fixture fails loudly. The step's
            // `{{vars}}` are substituted in `to` before this runs. (`json_merge` cannot do it: a merge patch replaces an
            // array wholesale and the provider sits in `userFederationProviders`.)
            Value::Object(o)
                if o.len() == 1 && o.get("fixture_replace").is_some_and(Value::is_object) =>
            {
                let f = &o["fixture_replace"];
                let (Some(fixture), Some(from), Some(to)) =
                    (f["fixture"].as_str(), f["from"].as_str(), f["to"].as_str())
                else {
                    panic!(
                        "step body: fixture_replace is {{\"fixture\": \"<path>\", \"from\": \"<text>\", \"to\": \"<text>\"}}, not {f}"
                    );
                };
                let mut bytes = Vec::new();
                piece(&serde_json::json!({ "fixture": fixture }), &mut bytes);
                let text = String::from_utf8(bytes).unwrap_or_else(|e| {
                    panic!("step body: fixture_replace: {fixture} is not UTF-8: {e}")
                });
                assert_eq!(
                    text.matches(from).count(),
                    1,
                    "step body: fixture_replace: {from:?} must occur exactly once in {fixture}"
                );
                out.extend(text.replacen(from, to, 1).into_bytes());
            }
            // A text as base64: a SAMLResponse the scenario writes by hand cannot hold the server's own
            // address (`Destination`, `Audience`) in a `{"base64"}` piece, so the XML stays text, its `{{vars}}` are
            // substituted with the rest of the step before this runs, and the piece is that text as base64 text;
            // `"form": true` percent-encodes it for an `application/x-www-form-urlencoded` value.
            Value::Object(o)
                if o.len() == 1 && o.get("base64_text").is_some_and(Value::is_object) =>
            {
                use base64::Engine;
                let f = &o["base64_text"];
                let Some(text) = f["text"].as_str() else {
                    panic!(
                        "step body: base64_text is {{\"text\": \"<text>\", \"form\": <bool>}}, not {f}"
                    );
                };
                let b64 = base64::engine::general_purpose::STANDARD.encode(text);
                if f["form"].as_bool().unwrap_or(false) {
                    for c in b64.chars() {
                        match c {
                            '+' => out.extend_from_slice(b"%2B"),
                            '/' => out.extend_from_slice(b"%2F"),
                            '=' => out.extend_from_slice(b"%3D"),
                            c => out.push(c as u8),
                        }
                    }
                } else {
                    out.extend(b64.into_bytes());
                }
            }
            // A captured JSON document with a merge patch applied: `base` is JSON text (a `{{name}}` of
            // a `{"json": ...}` capture), `patch` an RFC 7386 merge patch; the piece is the compact result.
            Value::Object(o)
                if o.len() == 1 && o.get("json_merge").is_some_and(Value::is_object) =>
            {
                let m = &o["json_merge"];
                let Some(base) = m["base"].as_str() else {
                    panic!(
                        "step body: json_merge is {{\"base\": \"<JSON text>\", \"patch\": <JSON>}}, not {m}"
                    );
                };
                let mut doc: Value = serde_json::from_str(base).unwrap_or_else(|e| {
                    panic!("step body: json_merge: base is not JSON ({e}): {base}")
                });
                capture::merge_patch(&mut doc, &m["patch"]);
                out.extend(doc.to_string().into_bytes());
            }
            other => panic!(
                "step body: a string, {{\"base64\": ...}}, {{\"fixture\": ...}}, {{\"jser_fill\": ...}}, {{\"json_merge\": ...}}, {{\"fixture_replace\": ...}}, {{\"base64_text\": ...}} or an array of them, not {other}"
            ),
        }
    }
    match &step["body"] {
        Value::Null => None,
        Value::Array(pieces) => {
            let mut out = Vec::new();
            for p in pieces {
                assert!(!p.is_array(), "step body: pieces do not nest");
                piece(p, &mut out);
            }
            Some(out)
        }
        v => {
            let mut out = Vec::new();
            piece(v, &mut out);
            Some(out)
        }
    }
}

/// a step sent to a port the server did not bind (picked free, then released, so the kernel may hand it
/// to another process: an `ssh -L` forward answered 42 steps with its greeting under load, 1162) must be refused.
/// Any other answer means a foreign listener took the port: a harness error naming it, never a behaviour diff.
#[allow(dead_code)]
pub fn check_unbound(port: u16, unbound: &[u16], result: &Value) {
    if unbound.contains(&port) && *result != json!({ "error": "connection refused" }) {
        panic!(
            "harness error: port {port} was picked free for a listener the server does not bind, but something else \
             answers on it (another process took the port; not a behaviour difference): {result}"
        );
    }
}

pub async fn send(port: u16, step: &Value) -> Value {
    let mut stream = match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return json!({ "error": "connection refused" });
        }
        Err(e) => panic!("connect to {port}: {e}"),
    };
    stream.write_all(&raw_request(step, port)).await.unwrap();
    let timeout = if writes_slowly(step) {
        scaled(POST_STEP_TIMEOUT)
    } else {
        scaled(STEP_TIMEOUT)
    };
    match tokio::time::timeout(timeout, read_response(&mut stream, step)).await {
        Ok(result) => result,
        Err(_) => {
            eprintln!(
                "step {} {} had no response within {} s (host load {})",
                step["method"].as_str().unwrap_or("GET"),
                step["path"].as_str().unwrap_or(""),
                timeout.as_secs(),
                load_note()
            );
            json!({ "error": "no response within the step timeout" })
        }
    }
}

/// A step with `"scheme": "https"`: the same request over TLS (SNI `localhost`, no ALPN, any server certificate
/// accepted). `"client_certificate": "<PEM under tests/fixtures/>"` (a private key and the certificate chain, end entity
/// first) is presented when the server asks for one. A failed handshake is recorded as `{"error": "tls"}`, and so is a
/// TLS failure on the first read: under TLS 1.3 the server judges the client's certificate after the client's side of
/// the handshake is done, so a refused certificate arrives as an alert (or a close) in place of the answer.
#[allow(dead_code)]
pub async fn send_tls(port: u16, step: &Value) -> Value {
    let stream = match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return json!({ "error": "connection refused" });
        }
        Err(e) => panic!("connect to {port}: {e}"),
    };
    let config = tls_client_config(step);
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut stream =
        match tokio::time::timeout(scaled(STEP_TIMEOUT), connector.connect(name, stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => return json!({ "error": "tls" }),
            Err(_) => return json!({ "error": "no response within the step timeout" }),
        };
    if stream.write_all(&raw_request(step, port)).await.is_err() {
        return json!({ "error": "tls" });
    }
    let timeout = if writes_slowly(step) {
        scaled(POST_STEP_TIMEOUT)
    } else {
        scaled(STEP_TIMEOUT)
    };
    let mut stream = ReadFailure {
        inner: stream,
        failed: false,
    };
    match tokio::time::timeout(timeout, read_response(&mut stream, step)).await {
        Ok(result) if stream.failed && result == json!({ "error": "closed", "received": "" }) => {
            json!({ "error": "tls" })
        }
        Ok(result) => result,
        Err(_) => json!({ "error": "no response within the step timeout" }),
    }
}

/// A fixture's chain and key as one identity. Unlike rustls's `with_single_cert` and `with_client_auth_cert`, it does
/// not parse the certificate, so an X.509 version 1 fixture can be presented.
pub fn fixture_identity(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    fixture: &str,
) -> std::sync::Arc<rustls::sign::SingleCertAndKey> {
    let key = rustls::crypto::ring::sign::any_supported_type(&key)
        .unwrap_or_else(|e| panic!("{fixture}: {e}"));
    std::sync::Arc::new(rustls::sign::CertifiedKey::new(chain, key).into())
}

/// The TLS client side of an HTTPS step: any server certificate accepted, and the step's `client_certificate` presented
/// when the server asks for one.
#[allow(dead_code)]
pub fn tls_client_config(step: &Value) -> rustls::ClientConfig {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AnyCertificate(provider)));
    match step["client_certificate"].as_str() {
        None => builder.with_no_client_auth(),
        Some(fixture) => {
            use rustls::pki_types::pem::PemObject;
            assert!(
                std::path::Path::new(fixture)
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_))),
                "client_certificate {fixture} must be a plain path under tests/fixtures/"
            );
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(fixture);
            let pem = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("client_certificate {}: {e}", path.display()));
            let chain = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap_or_else(|e| panic!("client_certificate {fixture}: {e}"));
            let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem)
                .unwrap_or_else(|e| panic!("client_certificate {fixture}: {e}"));
            builder.with_client_cert_resolver(fixture_identity(chain, key, fixture))
        }
    }
}

/// A stream that remembers whether a read failed (a TLS alert or a close without `close_notify`), which
/// [`read_response`] cannot tell from a plain end of stream.
#[allow(dead_code)]
struct ReadFailure<S> {
    inner: S,
    failed: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadFailure<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Err(_)) = &poll {
            self.failed = true;
        }
        poll
    }
}

/// Accepts every server certificate (the scenarios' certificates are self-signed); signatures are still checked.
#[derive(Debug)]
struct AnyCertificate(std::sync::Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub async fn read_response<S: AsyncRead + Unpin>(stream: &mut S, step: &Value) -> Value {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_len = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            // The peer closed without a full answer (TCP connections to a port nothing serves, for instance, or a
            // proxy that answers with a reset); a recorded `closed` keeps that observable.
            return json!({ "error": "closed", "received": String::from_utf8_lossy(&buf) });
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    response
        .parse(&buf[..head_len])
        .expect("parse response head");
    let status = response.code.unwrap();
    let reason = response.reason.unwrap_or("").to_owned();
    let http10 = response.version == Some(0);
    let header_list: Vec<(String, String)> = response
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();
    let find = |name: &str| {
        header_list
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let mut body = buf[head_len..].to_vec();
    let no_body =
        step["method"].as_str() == Some("HEAD") || status == 204 || status == 304 || status < 200;
    if !no_body {
        if let Some(len) = find("content-length") {
            let len: usize = len.trim().parse().expect("content-length");
            while body.len() < len {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
        } else if find("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            while !body.ends_with(b"0\r\n\r\n") {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body = dechunk(&body);
        } else if let Some(idle_ms) = step.get("read_idle_ms").and_then(Value::as_u64) {
            // An unframed answer that the server never closes (HTTP/1.0 keep-alive): the body is what
            // arrives until the connection stays silent for `read_idle_ms` (scaled by the host load).
            let idle = scaled(std::time::Duration::from_millis(idle_ms));
            while let Ok(Ok(n)) = tokio::time::timeout(idle, stream.read(&mut chunk)).await {
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
        } else {
            let _ = stream.read_to_end(&mut body).await;
        }
    }
    let headers: Vec<Value> = header_list
        .into_iter()
        .map(|(k, v)| json!([k, v]))
        .collect();
    let mut result = json!({ "status": status, "reason": reason, "headers": headers, "body": String::from_utf8_lossy(&body) });
    if http10 {
        // The status line's version, recorded only when it is not the usual `HTTP/1.1`.
        result["version"] = json!("HTTP/1.0");
    }
    result
}

pub fn dechunk(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = raw.windows(2).position(|w| w == b"\r\n") else {
            return out;
        };
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&raw[..eol])
                .split(';')
                .next()
                .unwrap()
                .trim(),
            16,
        )
        .unwrap_or(0);
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&raw[eol + 2..eol + 2 + size]);
        raw = &raw[eol + 2 + size + 2..];
    }
}

/// Writes a scenario's `files` into a created (not yet started) container's `/opt/keycloak` with one `docker cp` of a
/// tar stream, so missing parent directories (`data/import`, `themes/<name>/login`) are created. The entries belong to the image's `keycloak` user
/// (1000:0) with the image's modes (directories 775, files 664): a plain `docker cp` of a directory would hand
/// existing directories such as `data` to root, and the server could no longer write there. Only the tree's
/// top-level entries are archived, so `/opt/keycloak` itself keeps its owner and mode.
#[allow(dead_code)] // the image harness copies no files
pub async fn copy_files(container: &str, tag: &str, files: Vec<(String, Vec<u8>)>) {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use tokio::process::Command;
    fn set_modes(path: &Path) {
        let mode = if path.is_dir() { 0o775 } else { 0o664 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                set_modes(&entry.unwrap().path());
            }
        }
    }
    if files.is_empty() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("{tag}-files"));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, content) in files {
        let local = dir.join(&path);
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(&local, content).unwrap();
    }
    let mut top: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    for name in &top {
        set_modes(&dir.join(name));
    }
    let archive = dir.with_extension("tar");
    let tar = Command::new("tar")
        // macOS's bsdtar would otherwise archive extended attributes (`com.apple.provenance`, which Docker refuses)
        // and AppleDouble `._` entries.
        .env("COPYFILE_DISABLE", "1")
        .args(["-c", "--no-xattrs", "--owner=1000", "--group=0", "-f"])
        .arg(&archive)
        .arg("-C")
        .arg(&dir)
        .args(&top)
        .output()
        .await
        .expect("tar");
    assert!(
        tar.status.success(),
        "tar: {}",
        String::from_utf8_lossy(&tar.stderr)
    );
    let out = Command::new("docker")
        .args(["cp", "-", &format!("{container}:/opt/keycloak/")])
        .stdin(std::fs::File::open(&archive).unwrap())
        .output()
        .await
        .expect("docker");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&archive);
    assert!(
        out.status.success(),
        "docker cp: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `put_file` step, oracle side: `content` at the absolute `path` inside the running container (parent
/// directories created as root), readable by the server's user.
#[allow(dead_code)]
pub async fn put_file_in_container(container: &str, path: &str, content: &[u8]) {
    use tokio::process::Command;
    let dir = path
        .rsplit_once('/')
        .map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
    let mkdir = Command::new("docker")
        .args(["exec", "-u", "0", container, "mkdir", "-p", dir])
        .output()
        .await
        .expect("docker exec");
    assert!(
        mkdir.status.success(),
        "mkdir {dir}: {}",
        String::from_utf8_lossy(&mkdir.stderr)
    );
    let local = std::env::temp_dir().join(format!("{container}-put-file"));
    std::fs::write(&local, content).unwrap();
    let cp = Command::new("docker")
        .args([
            "cp",
            &local.to_string_lossy(),
            &format!("{container}:{path}"),
        ])
        .output()
        .await
        .expect("docker cp");
    let _ = std::fs::remove_file(&local);
    assert!(
        cp.status.success(),
        "docker cp {path}: {}",
        String::from_utf8_lossy(&cp.stderr)
    );
    let chmod = Command::new("docker")
        .args(["exec", "-u", "0", container, "chmod", "644", path])
        .output()
        .await
        .expect("docker exec");
    assert!(
        chmod.status.success(),
        "chmod {path}: {}",
        String::from_utf8_lossy(&chmod.stderr)
    );
}

/// Replaces `:<port>` with `to` where the port is not the start of a longer number. A plain `replace` also hit
/// JSON numbers that merely begin with the port digits (`"offlineSessionMaxLifespan":5184000` when the target's
/// ephemeral port was 51840), a failure that depended on which port the run drew.
pub fn replace_port(s: &str, port: &str, to: &str) -> String {
    let needle = format!(":{port}");
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(&needle) {
        let end = i + needle.len();
        out.push_str(&rest[..i]);
        if rest[end..].starts_with(|c: char| c.is_ascii_digit()) {
            out.push_str(&needle);
        } else {
            out.push_str(to);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

pub fn walk_strings(v: &mut Value, f: &dyn Fn(&str) -> String) {
    match v {
        Value::String(s) => *s = f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| walk_strings(x, f)),
        Value::Object(o) => o.values_mut().for_each(|x| walk_strings(x, f)),
        _ => {}
    }
}

/// Recording: the target ports (`http`, `management`, `https`) that had request steps in `owner["steps"]` (a
/// scenario's or a process invocation's) and refused every one of them, or closed every one with nothing received
/// (what a broken host port forward can also look like, see [`closed_or_refused`]). `sleep_ms`, `totp`, `hotp`
/// and `mail` steps are not requests.
#[allow(dead_code)]
pub fn all_refused_ports(owner: &Value, results: &[Value]) -> Vec<&'static str> {
    let steps = owner["steps"].as_array().map_or(&[][..], Vec::as_slice);
    let requests: Vec<(&str, &Value)> = steps
        .iter()
        .zip(results)
        .filter(|(s, _)| {
            [
                "sleep_ms",
                "totp",
                "hotp",
                "mail",
                "webauthn",
                "put_file",
                "files_requests",
            ]
            .iter()
            .all(|k| s.get(k).is_none())
        })
        .map(|(s, r)| (s["port"].as_str().unwrap_or("http"), r))
        .collect();
    ["http", "management", "https"]
        .into_iter()
        .filter(|port| {
            let mut on_port = requests.iter().filter(|(p, _)| p == port).peekable();
            on_port.peek().is_some()
                && on_port.all(|(_, r)| {
                    r["error"].as_str() == Some("connection refused") || is_closed_empty(r)
                })
        })
        .collect()
}

/// Recording: the ports [`all_refused_ports`] names on which the oracle in `container` listens inside the container
/// all the same, so the refusals came from a broken host port forward, not from the oracle. A port that refuses on
/// purpose has nothing listening there and is not named. Call it before the container stops.
#[allow(dead_code)]
pub async fn refused_by_forwarding(
    container: &str,
    owner: &Value,
    results: &[Value],
) -> Vec<&'static str> {
    let mut broken = Vec::new();
    for port in all_refused_ports(owner, results) {
        if listens_inside(container, inner_port(port)).await {
            broken.push(port);
        }
    }
    broken
}

/// The container port behind a step's `port` (`http`, `management`, `https`).
#[allow(dead_code)]
pub fn inner_port(port: &str) -> u16 {
    match port {
        "http" => 8080,
        "management" => 9000,
        _ => 8443,
    }
}

/// Whether something accepts connections on `127.0.0.1:<inner>` inside `container`.
#[allow(dead_code)]
pub async fn listens_inside(container: &str, inner: u16) -> bool {
    tokio::process::Command::new("docker")
        .args(["exec", container, "bash", "-c"])
        .arg(format!("exec 3<>/dev/tcp/127.0.0.1/{inner}"))
        .output()
        .await
        .expect("docker exec")
        .status
        .success()
}

/// A result that is a close with nothing received.
#[allow(dead_code)]
pub fn is_closed_empty(result: &Value) -> bool {
    *result == json!({ "error": "closed", "received": "" })
}

/// Recording: what a step against a container answered by a close with nothing received (`result`) is recorded as.
/// Docker's port proxy accepts the connection and closes it when nothing listens inside the container, where a direct
/// connection is refused, so such a close is `connection refused` unless both hold: the server listens on `inner`
/// inside `container`, and a fresh idle connection to the published `host` port stays open for
/// [`IDLE_PROBE`] (the forward reaches that listener). Then the server itself closed, as Netty does on a malformed
/// chunked body, and the close is kept. Any other result is returned unchanged.
#[allow(dead_code)]
pub async fn closed_or_refused(container: &str, inner: u16, host: u16, result: Value) -> Value {
    if !is_closed_empty(&result) {
        return result;
    }
    if listens_inside(container, inner).await && idle_connection_stays_open(host).await {
        result
    } else {
        json!({ "error": "connection refused" })
    }
}

/// How long [`closed_or_refused`]'s idle host connection must stay open.
#[allow(dead_code)]
pub const IDLE_PROBE: Duration = Duration::from_millis(1500);

/// Connects to `127.0.0.1:<port>`, sends nothing, and reports whether the peer neither refused nor closed (nor reset)
/// within [`IDLE_PROBE`].
#[allow(dead_code)]
async fn idle_connection_stays_open(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let mut byte = [0u8; 1];
    // Data arriving unasked is not a close either; only an end of stream or an error within the window counts.
    !matches!(
        tokio::time::timeout(IDLE_PROBE, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[cfg(test)]
mod unbound_port_tests {
    use super::*;

    #[tokio::test]
    #[should_panic(expected = "harness error: port")]
    async fn a_listener_squatting_on_an_unbound_port_is_a_harness_error() {
        let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = squatter.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::Write;
            if let Ok((mut s, _)) = squatter.accept() {
                let _ = s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
            }
        });
        let result = send(port, &json!({ "method": "GET", "path": "/" })).await;
        check_unbound(port, &[port], &result);
    }

    #[test]
    fn a_refused_unbound_port_and_any_bound_port_pass() {
        check_unbound(1, &[1], &json!({ "error": "connection refused" }));
        check_unbound(2, &[1], &json!({ "status": 200 }));
    }
}
