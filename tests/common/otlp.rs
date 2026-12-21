//! The OTLP capture seam: an in-process OpenTelemetry collector a scenario starts, so the spans a server
//! exports with `tracing-enabled` can be compared between the oracle and keyclaw.
//!
//! The sink speaks OTLP/gRPC (`opentelemetry.proto.collector.trace.v1.TraceService/Export`, the `tracing-protocol`
//! default) over HTTP/2 with prior knowledge, or OTLP/HTTP with protobuf bodies (`http/protobuf`) over
//! HTTP/1.1, in clear text or over TLS with a certificate from `tests/fixtures/`; it answers every export
//! with an empty success and keeps every received span and the export request's method, path and headers.
//! Gzip-compressed messages (`tracing-compression=gzip`) are inflated.
//!
//! The sink keeps each span once per (trace id, span id): the oracle's exporter (Quarkus `VertxGrpcSender`/
//! `VertxHttpSender`, `quarkus-opentelemetry` 3.27.2) closes its connection after a read idle time equal to the export
//! timeout (10 s) and retries a failed export (100 ms backoff), so an export sent as the idle connection closes reaches
//! the sink, loses its answer and comes again on a new connection: the same batch, the same span ids and times. A span that arrives again with other content is kept, so a server that
//! reuses a span id is still caught; a span a server emits twice has two span ids and stays twice.
//!
//! Span ids, trace ids and times are not contract (they are random or clocks): [`Sink::take`] answers with the spans
//! as trees, each span's children nested under it in a canonical order and its parent link kept as that nesting, so
//! names, kinds, scopes, attributes, events, status and parent links are compared and nothing else.
#![allow(dead_code)] // the process and image harnesses include `common` without using the sink

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message as _;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

/// How long [`Sink::take`] waits for the spans it was asked for: the batch span processors of both servers export
/// every 5 s (`otel.bsp.schedule.delay`, the Rust SDK's `OTEL_BSP_SCHEDULE_DELAY`), so a few rounds of that.
const WAIT: Duration = Duration::from_secs(30);

/// After the spans asked for have arrived, how long the sink waits for no more to come before answering, so a span
/// exported in a later batch than its siblings is not cut off.
const QUIET: Duration = Duration::from_secs(6);

/// One received span, with the scope that exported it.
#[derive(Clone)]
struct Received {
    scope: String,
    span: Span,
}

/// A running sink on all interfaces (the oracle's container reaches it through Docker's host gateway, as the SMTP
/// sink: on a native Linux engine that address is the docker0 bridge's, not loopback); dropped with the
/// scenario.
pub struct Sink {
    pub port: u16,
    seen: Arc<Mutex<HashMap<(Vec<u8>, Vec<u8>), Vec<(String, Vec<u8>)>>>>,
    spans: Arc<Mutex<Vec<Received>>>,
    /// Every export request as `{method, path, headers}` (header names lowercase), in arrival order.
    requests: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

/// What the sink received: the spans and the export requests that carried them.
#[derive(Clone, Default)]
struct Shared {
    spans: Arc<Mutex<Vec<Received>>>,
    requests: Arc<Mutex<Vec<Value>>>,
    /// Every span received over the sink's life, by (trace id, span id), as its scope and encoded message: what tells
    /// a re-sent batch (see the module docs) from a new span, across `take`s.
    seen: Arc<Mutex<HashMap<(Vec<u8>, Vec<u8>), Vec<(String, Vec<u8>)>>>>,
}

impl Shared {
    fn request(&self, method: &str, path: &str, headers: &http::HeaderMap) {
        let headers: Map<String, Value> = headers
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    json!(String::from_utf8_lossy(v.as_bytes())),
                )
            })
            .collect();
        self.requests
            .lock()
            .unwrap()
            .push(json!({ "method": method, "path": path, "headers": headers }));
    }

    /// Keeps the spans of one `ExportTraceServiceRequest`.
    fn export(&self, message: &[u8]) {
        let Ok(export) = ExportTraceServiceRequest::decode(message) else {
            return;
        };
        let mut spans = self.spans.lock().unwrap();
        let mut seen = self.seen.lock().unwrap();
        for resource in export.resource_spans {
            for scope in resource.scope_spans {
                let name = scope.scope.map(|s| s.name).unwrap_or_default();
                for span in scope.spans {
                    if first_time(&mut seen, &name, &span) {
                        spans.push(Received {
                            scope: name.clone(),
                            span,
                        });
                    }
                }
            }
        }
    }
}

/// Whether `span` (of scope `scope`) is new to `seen`, recording it: false only for a span received before with the
/// same trace id, span id, scope and content (a re-sent batch).
fn first_time(
    seen: &mut HashMap<(Vec<u8>, Vec<u8>), Vec<(String, Vec<u8>)>>,
    scope: &str,
    span: &Span,
) -> bool {
    let received = (scope.to_owned(), span.encode_to_vec());
    let same_id = seen
        .entry((span.trace_id.clone(), span.span_id.clone()))
        .or_default();
    if same_id.contains(&received) {
        return false;
    }
    same_id.push(received);
    true
}

/// The sink's TLS server: the certificate chain and private key of a PEM under `tests/fixtures/`, ALPN `h2` for gRPC
/// and `http/1.1` for OTLP/HTTP.
fn tls_acceptor(fixture: &str, http1: bool) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let pem = std::fs::read(&path).unwrap_or_else(|e| panic!("otlp.tls {}: {e}", path.display()));
    let chain = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|e| panic!("otlp.tls {fixture}: {e}"));
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem)
        .unwrap_or_else(|e| panic!("otlp.tls {fixture}: {e}"));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap_or_else(|e| panic!("otlp.tls {fixture}: {e}"));
    config.alpn_protocols = vec![if http1 {
        b"http/1.1".to_vec()
    } else {
        b"h2".to_vec()
    }];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Sink {
    /// A sink as the scenario's `otlp` field describes it: `true` (OTLP/gRPC in clear text) or `{"protocol": "grpc" |
    /// "http/protobuf", "tls": "<PEM under tests/fixtures/: certificate chain and private key>"}`.
    pub async fn start(options: &Value) -> Sink {
        let http1 = match options["protocol"].as_str() {
            None | Some("grpc") => false,
            Some("http/protobuf") => true,
            Some(other) => panic!("otlp.protocol {other:?}: use \"grpc\" or \"http/protobuf\""),
        };
        let tls = options["tls"].as_str().map(|f| tls_acceptor(f, http1));
        // Not 127.0.0.1: on a native Linux Docker engine `host.docker.internal` is the docker0 gateway, which a
        // loopback listener does not answer (Docker Desktop and other macOS Docker VMs forward it to the host's loopback). The SMTP and
        // HTTP-file sinks bind the same way.
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .expect("bind OTLP sink");
        let port = listener.local_addr().unwrap().port();
        let shared = Shared::default();
        let (spans, requests, seen) = (
            shared.spans.clone(),
            shared.requests.clone(),
            shared.seen.clone(),
        );
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = shared.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, shared, http1).await;
                            }
                        }
                        None => serve(stream, shared, http1).await,
                    }
                });
            }
        });
        Sink {
            port,
            seen,
            spans,
            requests,
            task,
        }
    }

    /// Every distinct span the sink received over its life, of any scope, taken or not: zero after a recording means
    /// the server never reached the sink.
    pub fn total_received(&self) -> usize {
        self.seen.lock().unwrap().values().map(Vec::len).sum()
    }

    /// The distinct export requests since the previous `take` as `{method, path, headers}`, `headers` only the named
    /// ones (lowercase), in a canonical order.
    fn requests(&self, names: &[&str]) -> Value {
        let taken = std::mem::take(&mut *self.requests.lock().unwrap());
        let mut out: Vec<Value> = taken
            .into_iter()
            .map(|mut r| {
                let headers = r["headers"].take();
                let kept: Map<String, Value> = names
                    .iter()
                    .filter_map(|n| headers.get(*n).map(|v| ((*n).to_owned(), v.clone())))
                    .collect();
                r["headers"] = Value::Object(kept);
                r
            })
            .collect();
        out.sort_by_cached_key(|r| r.to_string());
        out.dedup();
        Value::Array(out)
    }

    /// How many spans wait for the next `take` (what [`Sink::discard_login`] takes as its mark).
    pub fn pending(&self) -> usize {
        self.spans.lock().unwrap().len()
    }

    /// drops the spans of the harness's own repeated login (the 1469 token refresh), which the oracle's
    /// recording never had: the traces whose server root span is `POST <path>`, among the spans that arrived after the
    /// first `mark` ones. Waits for such a root span (up to [`WAIT`]) and then for no new span ([`QUIET`]), so the
    /// login's later batches are dropped with it; every other trace stays for the next `take`.
    pub async fn discard_login(&self, mark: usize, path: &str) {
        let login_traces = |spans: &[Received]| -> Vec<Vec<u8>> {
            spans
                .iter()
                .skip(mark)
                .filter(|r| {
                    let a = attributes(&r.span.attributes);
                    a["http.request.method"] == "POST"
                        && a["url.path"].as_str().is_some_and(|p| p.ends_with(path))
                })
                .map(|r| r.span.trace_id.clone())
                .collect()
        };
        let deadline = Instant::now() + WAIT;
        while login_traces(&self.spans.lock().unwrap()).is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut seen = self.spans.lock().unwrap().len();
        let mut quiet_since = Instant::now();
        while quiet_since.elapsed() < QUIET && Instant::now() < deadline + QUIET {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let now = self.spans.lock().unwrap().len();
            if now != seen {
                seen = now;
                quiet_since = Instant::now();
            }
        }
        let mut spans = self.spans.lock().unwrap();
        let traces = login_traces(&spans);
        spans.retain(|r| !traces.contains(&r.span.trace_id));
    }

    /// Waits until at least `count` spans of `step`'s selection arrived since the previous `take` (and then until
    /// none arrived for [`QUIET`]), and answers with them as span trees (see the module docs). Fewer than `count`
    /// within [`WAIT`] answers with what came. Every span received so far is consumed, selected or not.
    ///
    /// The selection: `scopes`, a list of instrumentation scope names, keeps only their spans (all without it), a
    /// dropped span's kept descendants nesting under its nearest kept ancestor; `mask_attributes`, attribute keys
    /// whose values read `<masked>` (a peer address, a port the target picked).
    pub async fn take(&self, count: usize, step: &Value) -> Value {
        let scopes: Option<Vec<String>> = step["scopes"].as_array().map(|a| {
            a.iter()
                .map(|s| s.as_str().expect("`scopes` are scope names").to_owned())
                .collect()
        });
        let selected = |spans: &[Received]| select(spans, scopes.as_deref());
        let deadline = Instant::now() + WAIT;
        while selected(&self.spans.lock().unwrap()).len() < count && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut seen = self.spans.lock().unwrap().len();
        let mut quiet_since = Instant::now();
        while quiet_since.elapsed() < QUIET && Instant::now() < deadline + QUIET {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let now = self.spans.lock().unwrap().len();
            if now != seen {
                seen = now;
                quiet_since = Instant::now();
            }
        }
        let taken = std::mem::take(&mut *self.spans.lock().unwrap());
        let mut spans = Value::Array(trees(&selected(&taken)));
        if let Some(keys) = step["mask_attributes"].as_array() {
            let keys: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
            mask_attributes(&mut spans, &keys);
        }
        let mut result = json!({ "spans": spans });
        if let Some(names) = step["requests"].as_array() {
            let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
            result["requests"] = self.requests(&names);
        }
        result
    }
}

/// The spans of `scopes` (all without), each kept span's parent link moved up past dropped spans to its nearest kept
/// ancestor; a chain that leaves the received spans keeps the last link it had.
fn select(spans: &[Received], scopes: Option<&[String]>) -> Vec<Received> {
    let Some(scopes) = scopes else {
        return spans.to_vec();
    };
    let kept = |r: &Received| scopes.iter().any(|s| *s == r.scope);
    let find = |r: &Received, id: &[u8]| {
        spans
            .iter()
            .find(|p| p.span.span_id == id && p.span.trace_id == r.span.trace_id)
    };
    spans
        .iter()
        .filter(|r| kept(r))
        .map(|r| {
            let mut r = r.clone();
            let mut seen = 0;
            while let Some(parent) = find(&r, &r.span.parent_span_id) {
                if kept(parent) || seen > spans.len() {
                    break;
                }
                r.span.parent_span_id = parent.span.parent_span_id.clone();
                seen += 1;
            }
            r
        })
        .collect()
}

/// Every `attributes` member named in `keys` reads `<masked>`, at any depth.
fn mask_attributes(v: &mut Value, keys: &[&str]) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(|x| mask_attributes(x, keys)),
        Value::Object(o) => {
            if let Some(Value::Object(attributes)) = o.get_mut("attributes") {
                for (k, value) in attributes.iter_mut() {
                    if keys.contains(&k.as_str()) {
                        *value = json!("<masked>");
                    }
                }
            }
            o.values_mut().for_each(|x| mask_attributes(x, keys));
        }
        _ => {}
    }
}

/// Serves one connection: OTLP/HTTP over HTTP/1.1 (`http1`), else OTLP/gRPC over HTTP/2.
async fn serve<S>(stream: S, shared: Shared, http1: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if http1 {
        let service = hyper::service::service_fn(move |request| {
            let shared = shared.clone();
            async move { Ok::<_, std::convert::Infallible>(http_export(request, &shared).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await;
    } else {
        let _ = serve_grpc(stream, shared).await;
    }
}

/// One OTLP/HTTP export: a protobuf `ExportTraceServiceRequest` body, gzip-inflated for `Content-Encoding: gzip`,
/// answered `200` with an empty `ExportTraceServiceResponse`.
async fn http_export(
    request: hyper::Request<hyper::body::Incoming>,
    shared: &Shared,
) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
    use http_body_util::BodyExt as _;
    shared.request(
        request.method().as_str(),
        request.uri().path(),
        request.headers(),
    );
    let gzip = request
        .headers()
        .get("content-encoding")
        .is_some_and(|e| e.as_bytes() == b"gzip");
    let body = match request.into_body().collect().await {
        Ok(b) => b.to_bytes().to_vec(),
        Err(_) => Vec::new(),
    };
    shared.export(&if gzip {
        inflate(&body).unwrap_or_default()
    } else {
        body
    });
    hyper::Response::builder()
        .status(200)
        .header("content-type", "application/x-protobuf")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap()
}

fn inflate(bytes: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut inflated = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut inflated)
        .ok()?;
    Some(inflated)
}

/// Serves one HTTP/2 connection: every request is taken as an OTLP trace export.
async fn serve_grpc<S>(stream: S, shared: Shared) -> Result<(), h2::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = h2::server::handshake(stream).await?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        let shared = shared.clone();
        tokio::spawn(async move {
            shared.request(
                request.method().as_str(),
                request.uri().path(),
                request.headers(),
            );
            let gzip = request
                .headers()
                .get("grpc-encoding")
                .is_some_and(|e| e.as_bytes() == b"gzip");
            let mut body = request.into_body();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else { return };
                let _ = body.flow_control().release_capacity(chunk.len());
                bytes.extend_from_slice(&chunk);
            }
            for message in grpc_messages(&bytes, gzip) {
                shared.export(&message);
            }
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            // An empty `ExportTraceServiceResponse`: an uncompressed message of length 0.
            let _ = send.send_data(bytes::Bytes::from_static(&[0, 0, 0, 0, 0]), false);
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send.send_trailers(trailers);
        });
    }
    Ok(())
}

/// The messages of a gRPC body: each a compressed-flag byte, a big-endian length and the bytes, inflated when the
/// flag is set and the request declared `grpc-encoding: gzip`.
fn grpc_messages(mut bytes: &[u8], gzip: bool) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    while bytes.len() >= 5 {
        let compressed = bytes[0] == 1;
        let length = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        let Some(message) = bytes.get(5..5 + length) else {
            break;
        };
        if compressed && gzip {
            if let Some(inflated) = inflate(message) {
                messages.push(inflated);
            }
        } else {
            messages.push(message.to_vec());
        }
        bytes = &bytes[5 + length..];
    }
    messages
}

/// An attribute value as a string, so scenario `mask`s apply to every value alike: a string as itself, any other
/// type as `<type> <value>` (`int 200`, `bool true`), so the type stays compared.
fn value(v: &Option<AnyValue>) -> Value {
    let Some(v) = v.as_ref().and_then(|v| v.value.as_ref()) else {
        return Value::Null;
    };
    match v {
        any_value::Value::StringValue(s) => json!(s),
        any_value::Value::BoolValue(b) => json!(format!("bool {b}")),
        any_value::Value::IntValue(i) => json!(format!("int {i}")),
        any_value::Value::DoubleValue(d) => json!(format!("double {d}")),
        any_value::Value::ArrayValue(a) => {
            Value::Array(a.values.iter().map(|v| value(&Some(v.clone()))).collect())
        }
        any_value::Value::KvlistValue(l) => attributes(&l.values),
        any_value::Value::BytesValue(b) => json!(format!("bytes {}", hex(b))),
        any_value::Value::StringValueStrindex(i) => json!(format!("strindex {i}")),
    }
}

fn attributes(kvs: &[KeyValue]) -> Value {
    Value::Object(
        kvs.iter()
            .map(|kv| (kv.key.clone(), value(&kv.value)))
            .collect::<Map<String, Value>>(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const KINDS: [&str; 6] = [
    "UNSPECIFIED",
    "INTERNAL",
    "SERVER",
    "CLIENT",
    "PRODUCER",
    "CONSUMER",
];

const STATUS: [&str; 3] = ["UNSET", "OK", "ERROR"];

/// One span without its ids and times, its children nested.
fn node(r: &Received, all: &[Received]) -> Value {
    let span = &r.span;
    let mut children: Vec<Value> = all
        .iter()
        .filter(|c| {
            !c.span.parent_span_id.is_empty()
                && c.span.parent_span_id == span.span_id
                && c.span.trace_id == span.trace_id
        })
        .map(|c| node(c, all))
        .collect();
    children.sort_by_cached_key(|c| c.to_string());
    let mut out = Map::new();
    out.insert("name".into(), json!(span.name));
    out.insert(
        "kind".into(),
        json!(KINDS.get(span.kind as usize).copied().unwrap_or("?")),
    );
    out.insert("scope".into(), json!(r.scope));
    out.insert("attributes".into(), attributes(&span.attributes));
    if let Some(status) = &span.status
        && (status.code != 0 || !status.message.is_empty())
    {
        out.insert(
            "status".into(),
            json!({
                "code": STATUS.get(status.code as usize).copied().unwrap_or("?"),
                "message": status.message,
            }),
        );
    }
    if !span.events.is_empty() {
        out.insert(
            "events".into(),
            Value::Array(
                span.events
                    .iter()
                    .map(|e| json!({ "name": e.name, "attributes": attributes(&e.attributes) }))
                    .collect(),
            ),
        );
    }
    if !span.links.is_empty() {
        out.insert("links".into(), json!(span.links.len()));
    }
    if !children.is_empty() {
        out.insert("children".into(), Value::Array(children));
    }
    Value::Object(out)
}

/// The spans as trees: a span whose parent is not among them (none, or a remote one) is a root; roots in a canonical
/// order.
fn trees(spans: &[Received]) -> Vec<Value> {
    let mut roots: Vec<Value> = spans
        .iter()
        .filter(|r| {
            r.span.parent_span_id.is_empty()
                || !spans.iter().any(|p| {
                    p.span.span_id == r.span.parent_span_id && p.span.trace_id == r.span.trace_id
                })
        })
        .map(|r| {
            let mut n = node(r, spans);
            if !r.span.parent_span_id.is_empty() && r.span.parent_span_id.iter().any(|b| *b != 0) {
                n["parent"] = json!("<not received>");
            }
            n
        })
        .collect();
    roots.sort_by_cached_key(|c| c.to_string());
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(name: &str, id: u8, parent: Option<u8>) -> Received {
        Received {
            scope: "s".into(),
            span: Span {
                trace_id: vec![1; 16],
                span_id: vec![id; 8],
                parent_span_id: parent.map(|p| vec![p; 8]).unwrap_or_default(),
                name: name.into(),
                kind: 2,
                ..Span::default()
            },
        }
    }

    #[test]
    fn spans_nest_under_their_parents_in_canonical_order() {
        let spans = [
            span("child-b", 3, Some(1)),
            span("root", 1, None),
            span("child-a", 2, Some(1)),
        ];
        let t = trees(&spans);
        assert_eq!(t.len(), 1);
        let mut dropped = span("between", 4, Some(1));
        dropped.scope = "other".into();
        let kept = [span("root", 1, None), dropped, span("leaf", 5, Some(4))];
        let t2 = trees(&select(&kept, Some(&["s".to_owned()])));
        assert_eq!(t2.len(), 1);
        assert_eq!(t2[0]["children"][0]["name"], "leaf");
        assert_eq!(t[0]["name"], "root");
        assert_eq!(t[0]["children"][0]["name"], "child-a");
        assert_eq!(t[0]["children"][1]["name"], "child-b");
    }

    fn export(spans: &[Span]) -> Vec<u8> {
        use opentelemetry_proto::tonic::common::v1::InstrumentationScope;
        use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans};
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "s".into(),
                        ..InstrumentationScope::default()
                    }),
                    spans: spans.to_vec(),
                    ..ScopeSpans::default()
                }],
                ..ResourceSpans::default()
            }],
        }
        .encode_to_vec()
    }

    #[test]
    fn a_re_sent_batch_is_kept_once_and_other_spans_are_not() {
        let shared = Shared::default();
        let a = span("a", 1, None).span;
        let b = span("b", 2, Some(1)).span;
        shared.export(&export(&[a.clone(), b.clone()]));
        // The exporter's retry of the same batch, here after a `take` consumed the first copy.
        let first = std::mem::take(&mut *shared.spans.lock().unwrap());
        assert_eq!(first.len(), 2);
        shared.export(&export(&[a.clone(), b.clone()]));
        assert!(shared.spans.lock().unwrap().is_empty());
        // A span emitted twice has its own span id each time: both kept.
        let a_again = Span {
            span_id: vec![3; 8],
            ..a.clone()
        };
        // A reused span id with other content is kept too, so the comparison still sees it.
        let a_changed = Span {
            end_time_unix_nano: 7,
            ..a.clone()
        };
        shared.export(&export(&[a_again, a_changed, a]));
        let names: Vec<_> = shared
            .spans
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.span.name.clone())
            .collect();
        assert_eq!(names, ["a", "a"]);
    }

    #[test]
    fn grpc_messages_are_split_by_their_length_prefix() {
        let body = [0, 0, 0, 0, 2, 7, 8, 0, 0, 0, 0, 1, 9];
        assert_eq!(grpc_messages(&body, false), vec![vec![7, 8], vec![9]]);
    }
}
