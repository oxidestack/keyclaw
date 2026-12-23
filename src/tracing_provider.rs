//! Keycloak's `TracingProvider` (`server-spi-private/.../tracing/TracingProvider.java`) as `tracing-enabled` turns it
//! on: `OTelTracingProvider` (`quarkus/runtime/.../tracing/OTelTracingProvider.java`) over
//! OpenTelemetry's Rust API and SDK, the same model the Java SDK gives Keycloak (tracers by instrumentation scope,
//! sampled spans with parents, status and exception events). Logging stays on the Rust stack; only spans
//! go through OpenTelemetry.
//!
//! A [`Session`] is one `KeycloakSession`'s provider: Keycloak keeps the opened spans as a stack of scopes on the
//! thread's OpenTelemetry context, keyclaw keeps them in the session itself (requests hop threads), so the current
//! span is the top of that stack, else the resource method's span (`KeycloakTracingCustomizer`), which a request's
//! session starts with.
//!
//! The provider is `OTelTracingProvider` when `OTelTracingProviderFactory.isSupported` holds: the `opentelemetry`
//! feature is on and `tracing-enabled` is true; otherwise Keycloak's `NoopTracingProvider`, whose spans are invalid.

use std::sync::OnceLock;

use opentelemetry::trace::{
    Span as _, SpanBuilder, SpanContext, SpanId, Status, TraceContextExt as _, Tracer as _,
    TracerProvider as _,
};
use opentelemetry::{Context, InstrumentationScope, KeyValue};
use opentelemetry_sdk::trace::{Sampler, SdkTracer, SdkTracerProvider, Span, SpanData};

use crate::config::Config;
use crate::logging::Level;

mod otlp;

/// `Version.VERSION`: the scope version of `getTracer(name)`.
pub const VERSION: &str = "26.5.3";

/// The log category of `OTelTracingProvider`'s records.
const CATEGORY: &str = "org.keycloak.quarkus.runtime.tracing.OTelTracingProvider";

/// `KeycloakTracingCustomizer.StartHandler`'s tracer (`getTracer(this.getClass().getName(), Version.VERSION)`).
const CUSTOMIZER_TRACER: &str =
    "org.keycloak.quarkus.runtime.integration.resteasy.KeycloakTracingCustomizer$StartHandler";

/// `OTelTracingProviderFactory.isSupported`: the `opentelemetry` feature and `tracing-enabled`.
pub fn supported(config: &Config, opentelemetry_feature: bool) -> bool {
    opentelemetry_feature && config.flag("tracing-enabled")
}

/// Whether the running server's `TracingProvider` is `OTelTracingProvider`.
pub fn enabled() -> bool {
    supported(
        crate::providers::server_options::get(),
        crate::realm::features::enabled("opentelemetry"),
    )
}

/// `session.getProvider(TracingProvider.class).getClass().getSimpleName()`.
pub fn provider_class() -> &'static str {
    if enabled() {
        "OTelTracingProvider"
    } else {
        "NoopTracingProvider"
    }
}

/// The sampler `tracing-sampler-type` and `tracing-sampler-ratio` name (`quarkus.otel.traces.sampler` and its `.arg`).
pub fn sampler(config: &Config) -> Sampler {
    let ratio = config
        .value("tracing-sampler-ratio")
        .and_then(|r| r.trim().parse::<f64>().ok())
        .unwrap_or(1.0);
    let kind = config
        .value("tracing-sampler-type")
        .unwrap_or_else(|| "traceidratio".into());
    match kind.as_str() {
        "always_on" => Sampler::AlwaysOn,
        "always_off" => Sampler::AlwaysOff,
        "parentbased_always_on" => Sampler::ParentBased(Box::new(Sampler::AlwaysOn)),
        "parentbased_always_off" => Sampler::ParentBased(Box::new(Sampler::AlwaysOff)),
        "parentbased_traceidratio" => {
            Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(ratio)))
        }
        _ => Sampler::TraceIdRatioBased(ratio),
    }
}

/// The service name of the exported resource: `telemetry-service-name`, else the deprecated `tracing-service-name`,
/// else `keycloak`.
pub fn service_name(config: &Config) -> String {
    let set = |option: &str| {
        config
            .get(option)
            .ok()
            .flatten()
            .filter(|r| r.source != crate::config::Source::Default && !r.value.is_empty())
            .map(|r| r.value)
    };
    set("telemetry-service-name")
        .or_else(|| set("tracing-service-name"))
        .unwrap_or_else(|| "keycloak".into())
}

/// The attributes of the exported resource, as Keycloak 26.5.3 sets them (oracle): `host.name`,
/// `service.name` ([`service_name`]), `service.version`, `webengine.name` and `webengine.version` (Quarkus's), then the
/// `telemetry-resource-attributes` (`key=value` pairs separated by commas), else the deprecated
/// `tracing-resource-attributes`; the one set is used whole, never merged with the other. A `service.name` among them
/// is ignored (the service name option decides it). `telemetry.sdk.*` are the Java SDK's values, as the oracle sends
/// them, not the Rust SDK's detector's.
pub fn resource_attributes(config: &Config) -> Vec<(String, String)> {
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".into());
    let mut attributes = vec![
        ("host.name".to_owned(), host),
        ("service.name".to_owned(), service_name(config)),
        ("service.version".to_owned(), VERSION.to_owned()),
        // The SDK identification of the oracle's resource (26.5.3): the Java SDK 1.44.1. The wire is
        // identical; a collector grouping producers by SDK sees what it sees for Keycloak.
        ("telemetry.sdk.language".to_owned(), "java".to_owned()),
        ("telemetry.sdk.name".to_owned(), "opentelemetry".to_owned()),
        ("telemetry.sdk.version".to_owned(), "1.44.1".to_owned()),
        ("webengine.name".to_owned(), "Quarkus".to_owned()),
        ("webengine.version".to_owned(), "3.27.2".to_owned()),
    ];
    let set = |option: &str| config.value(option).filter(|v| !v.is_empty());
    let given = set("telemetry-resource-attributes").or_else(|| set("tracing-resource-attributes"));
    for pair in given.iter().flat_map(|v| v.split(',')) {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.is_empty() || key == "service.name" {
            continue;
        }
        attributes.retain(|(k, _)| k != key);
        attributes.push((key.to_owned(), value.to_owned()));
    }
    attributes
}

/// The exported resource ([`resource_attributes`]), the one spans and logs carry.
pub(crate) fn resource(config: &Config) -> opentelemetry_sdk::Resource {
    opentelemetry_sdk::Resource::builder_empty()
        .with_attributes(
            resource_attributes(config)
                .into_iter()
                .map(|(k, v)| KeyValue::new(k, v)),
        )
        .build()
}

/// The server's tracer provider (the `OpenTelemetry` bean), built once from its options.
fn sdk() -> &'static SdkTracerProvider {
    SDK.get_or_init(|| build(crate::providers::server_options::get()))
}

/// What the OpenTelemetry bean's creation can fail with at startup, as the `ERROR:` lines the oracle prints between
/// `Failed to start server in (<mode>) mode` and the `--verbose` hint (26.5.3 recorded in
/// `tests/process/validators_edge_runtime.json`): the OTLP exporter's endpoint (`tracing-endpoint` with
/// `tracing-enabled`) and OpenTelemetry's duration parser on `telemetry-metrics-interval` (with the metrics
/// pipeline on). Forms the option validators accept but these reject; `Ok` when the bean would be created.
pub fn startup_failure(config: &Config) -> Result<(), Vec<String>> {
    // Quarkus's names for the synthetic bean of the OpenTelemetry SDK and for the exporter's own bean.
    const SDK_BEAN: &str = "8sUBW77j05ZkJQ-41BlGlCO8EKA";
    const EXPORTER_BEAN: &str = "yO-d-viTw72ykf40ZXQ84yG-LZw";
    let wrapped = |class: &str, message: &str| {
        vec![
            format!(
                "ERROR: Error creating synthetic bean [{SDK_BEAN}]: jakarta.enterprise.inject.CreationException: Error creating synthetic bean [{EXPORTER_BEAN}]: {class}: {message}"
            ),
            format!("ERROR: Error creating synthetic bean [{EXPORTER_BEAN}]: {class}: {message}"),
            format!("ERROR: {message}"),
        ]
    };
    if config.flag("tracing-enabled") {
        let endpoint = config
            .value("tracing-endpoint")
            .unwrap_or_else(|| "http://localhost:4317".into());
        match otlp_endpoint_failure(&endpoint) {
            Some(EndpointFailure::Scheme) => {
                return Err(vec![format!(
                    "ERROR: Invalid endpoint, must start with http:// or https://: {endpoint}"
                )]);
            }
            Some(EndpointFailure::Host) => {
                return Err(wrapped(
                    "java.lang.NullPointerException",
                    "Cannot invoke \"String.length()\" because \"ip\" is null",
                ));
            }
            Some(EndpointFailure::Port) => {
                let mut lines = wrapped(
                    "java.lang.IllegalStateException",
                    "Unable to install OTLP Exporter",
                );
                lines.push("ERROR: port p must be in range 0 <= p <= 65535".into());
                return Err(lines);
            }
            None => {}
        }
    }
    let interval_on =
        crate::config::enabled_when("telemetry-metrics-interval").is_none_or(|(_, on)| on(config));
    if interval_on
        && let Some(interval) = config.value("telemetry-metrics-interval")
        && let Some((message, cause)) =
            otel_duration_failure("otel.metric.export.interval", &interval)
    {
        let mut lines = vec![
            format!(
                "ERROR: Error creating synthetic bean [{SDK_BEAN}]: io.opentelemetry.sdk.autoconfigure.spi.ConfigurationException: {message}"
            ),
            format!("ERROR: {message}"),
        ];
        lines.extend(cause.map(|c| format!("ERROR: {c}")));
        return Err(lines);
    }
    Ok(())
}

/// Why the OTLP exporter refuses an endpoint, in the order it checks.
#[derive(Debug, PartialEq)]
enum EndpointFailure {
    /// The URI's scheme is not exactly `http` or `https` (`Invalid endpoint, must start with ...`).
    Scheme,
    /// `URI.getHost()` is null: no authority, or one that is not server-based (empty or illegal host, bad port).
    Host,
    /// The port is above 65535.
    Port,
}

/// The exporter's endpoint check (`java.net.URI` on the raw string, scheme compared case-sensitively).
fn otlp_endpoint_failure(endpoint: &str) -> Option<EndpointFailure> {
    // The oracle accepts surrounding blanks: the value reaches the exporter trimmed.
    let endpoint = endpoint.trim_matches(|c: char| c <= ' ');
    let (scheme, rest) = endpoint.split_once(':')?;
    if scheme != "http" && scheme != "https" {
        return Some(EndpointFailure::Scheme);
    }
    let Some(authority) = rest.strip_prefix("//") else {
        return Some(EndpointFailure::Host);
    };
    let authority = &authority[..authority.find(['/', '?', '#']).unwrap_or(authority.len())];
    match server_authority_port(authority) {
        None => Some(EndpointFailure::Host),
        Some(port) if port.is_some_and(|p| p > 65535) => Some(EndpointFailure::Port),
        Some(_) => None,
    }
}

/// `URI.Parser.parseServer`: `[userinfo@]host[:port]` with a host (IPv6 literal, IPv4 address or RFC 2396 host name)
/// gives the port (`Some(None)` when absent); anything else is a registry-based authority, host null (`None`).
fn server_authority_port(authority: &str) -> Option<Option<u32>> {
    let hostport = match authority.rsplit_once('@') {
        Some((user, hostport)) => {
            let user_ok = user.chars().all(|c| {
                c.is_ascii_alphanumeric() || "-_.!~*'();:&=+$,%".contains(c) || (c as u32) > 0x7f
            });
            if !user_ok {
                return None;
            }
            hostport
        }
        None => authority,
    };
    let (host, port) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let rest = &hostport[end + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => p,
            None if rest.is_empty() => "",
            None => return None,
        };
        (&hostport[..=end], port)
    } else {
        hostport.split_once(':').unwrap_or((hostport, ""))
    };
    // `Integer.parseInt` on digits: beyond `int` the parse fails and the authority is registry-based.
    let port = if port.is_empty() {
        None
    } else if port.bytes().all(|b| b.is_ascii_digit()) {
        Some(port.parse::<i32>().ok()? as u32)
    } else {
        return None;
    };
    if host.starts_with('[') {
        return Some(port);
    }
    let labels: Vec<&str> = host.strip_suffix('.').unwrap_or(host).split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let ipv4 = labels.len() == 4
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.bytes().all(|b| b.is_ascii_digit())
                && l.parse::<u32>().is_ok_and(|n| n <= 255)
        });
    let name = !host.is_empty()
        && labels.iter().all(label_ok)
        && labels
            .last()
            .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_alphabetic()));
    (ipv4 || name).then_some(port)
}

/// `DefaultConfigProperties.getDuration` of OpenTelemetry's autoconfigure: the number is everything up to the last
/// digit, the unit the rest (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`, or none for milliseconds). The ConfigurationException's
/// message, and the `NumberFormatException`'s message when that is its cause.
fn otel_duration_failure(name: &str, value: &str) -> Option<(String, Option<String>)> {
    let split = value
        .rfind(|c: char| c.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let (number, unit) = (&value[..split], value[split..].trim());
    let digits = number.strip_prefix(['+', '-']).unwrap_or(number);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || number.parse::<i64>().is_err()
    {
        return Some((
            format!("Invalid duration property {name}={value}. Expected number, found: {number}"),
            Some(format!("For input string: \"{number}\"")),
        ));
    }
    if !matches!(unit, "" | "ns" | "us" | "ms" | "s" | "m" | "h" | "d") {
        return Some((
            format!(
                "Invalid duration property {name}={value}. Invalid duration string, found: {unit}"
            ),
            None,
        ));
    }
    None
}

static SDK: OnceLock<SdkTracerProvider> = OnceLock::new();

/// The server is stopping: the spans still queued in the batch span processor are exported and the provider shut
/// down, as Quarkus's `OpenTelemetry` bean is closed on shutdown (oracle, 2026-11-03: a request answered right before
/// `docker stop` reaches the collector during the stop, well before the 5 s schedule). Nothing to do when no span
/// was ever started.
pub async fn shutdown() {
    // The telemetry logs' batch goes out first: the records the shutdown itself logs are still queued.
    let _ = tokio::task::spawn_blocking(crate::telemetry_logs::shutdown).await;
    let Some(sdk) = SDK.get() else {
        return;
    };
    let sdk = sdk.clone();
    // The batch processor's flush blocks until its exporter thread answers, so off the runtime's workers.
    let _ = tokio::task::spawn_blocking(move || sdk.shutdown()).await;
}

/// A tracer provider for `config`: with `tracing-enabled`, its spans go in batches to the OTLP exporter of
/// [`exporter`] (built on the running Tokio runtime, which the gRPC client needs; none outside one).
pub fn build(config: &Config) -> SdkTracerProvider {
    let resource = resource(config);
    let builder = SdkTracerProvider::builder()
        .with_sampler(sampler(config))
        .with_id_generator(PresetIds::default())
        .with_resource(resource);
    let exporting = config.flag("tracing-enabled") && tokio::runtime::Handle::try_current().is_ok();
    match exporting.then(|| exporter(config)).flatten() {
        Some(e) => builder.with_batch_exporter(e).build(),
        None => builder.build(),
    }
}

/// The provider's ids: random, as the SDK's default, except the span id a span built inside [`with_span_id`] gets.
///
/// keyclaw builds the spans Keycloak opens inside a request when the request ends ([`RequestTrace::export`]), but a
/// record logged while the request runs names the span Keycloak has current at that point: the record
/// draws that span's id ([`draw_span_id`]) and the export builds the span with it.
#[derive(Debug, Default)]
struct PresetIds(opentelemetry_sdk::trace::RandomIdGenerator);

std::thread_local! {
    /// The span id the next span built on this thread takes ([`with_span_id`]).
    static NEXT_SPAN_ID: std::cell::Cell<Option<SpanId>> = const { std::cell::Cell::new(None) };
}

impl opentelemetry_sdk::trace::IdGenerator for PresetIds {
    fn new_trace_id(&self) -> opentelemetry::trace::TraceId {
        self.0.new_trace_id()
    }

    fn new_span_id(&self) -> SpanId {
        NEXT_SPAN_ID.take().unwrap_or_else(|| self.0.new_span_id())
    }
}

/// Builds a span with `id` as its span id when the provider's generator is [`PresetIds`] (`build` asks it once).
fn with_span_id(id: Option<SpanId>, build: impl FnOnce() -> Span) -> Span {
    NEXT_SPAN_ID.set(id);
    let span = build();
    NEXT_SPAN_ID.set(None);
    span
}

/// A fresh random span id, for a span built later ([`with_span_id`]).
fn draw_span_id() -> SpanId {
    use opentelemetry_sdk::trace::IdGenerator as _;
    opentelemetry_sdk::trace::RandomIdGenerator::default().new_span_id()
}

/// The log category of a failed export.
pub(crate) const EXPORT_CATEGORY: &str = "opentelemetry_otlp";

/// The `tracing-header-<header>` options set, as `(header, value)`.
pub fn headers(config: &Config) -> Vec<(String, String)> {
    let mut names: Vec<String> = config
        .cli
        .keys()
        .chain(config.file.iter().flat_map(|(_, f)| f.keys()))
        .chain(config.keystore.keys())
        .filter_map(|k| k.strip_prefix("kc.tracing-header-"))
        .map(str::to_owned)
        .chain(
            config
                .env
                .keys()
                .filter_map(|k| k.strip_prefix("KC_TRACING_HEADER_"))
                .map(|h| h.to_ascii_lowercase().replace('_', "-")),
        )
        .collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter_map(|h| {
            let v = config.value(&format!("tracing-header-{h}"))?;
            Some((h, v))
        })
        .collect()
}

/// The OTLP span exporter `tracing-protocol`, `tracing-endpoint`, `tracing-compression` and `tracing-header-*`
/// describe, its failures logged ([`Reported`]). `grpc` sends to the endpoint as given, `http/protobuf` POSTs to its
/// path plus `/v1/traces` (Quarkus's `VertxHttpSender`, checked on the oracle 2026-11-03: `http://h:p/collector/x`
/// answers `POST /collector/x/v1/traces`, `Content-Type: application/x-protobuf`, `Content-Encoding: gzip` with
/// `tracing-compression=gzip`, each `tracing-header-*` as a request header). An `https` endpoint is verified against
/// the outgoing trust store ([`tls`]).
fn exporter(config: &Config) -> Option<Reported<otlp::SpanExporter>> {
    let protocol = config
        .value("tracing-protocol")
        .unwrap_or_else(|| "grpc".into());
    let endpoint = config
        .value("tracing-endpoint")
        .unwrap_or_else(|| "http://localhost:4317".into());
    let gzip = config.value("tracing-compression").as_deref() == Some("gzip");
    let built = tokio::runtime::Handle::try_current()
        .map_err(|e| e.to_string())
        .and_then(|runtime| {
            let _entered = runtime.enter();
            let transport = match protocol.as_str() {
                "grpc" => grpc_transport(&endpoint, headers(config), gzip),
                "http/protobuf" => http_transport(&endpoint, headers(config), gzip),
                other => Err(format!(
                    "tracing-protocol '{other}' is not supported, only 'grpc' and 'http/protobuf'"
                )),
            }?;
            Ok(otlp::SpanExporter::new(transport, runtime.clone()))
        });
    match built {
        Ok(e) => Some(Reported(e, Throttle::default())),
        Err(e) => {
            warn_export(&format!("Spans are not exported: {e}"));
            None
        }
    }
}

/// How long one export may take (`quarkus.otel.exporter.otlp.traces.timeout`'s default).
pub(crate) const EXPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// OTLP/gRPC: a lazily connected channel, over clear text as tonic connects, over rustls with the outgoing trust store
/// for `https`; gzip both ways with `tracing-compression=gzip`; each `tracing-header-*` as request metadata.
fn grpc_transport(
    endpoint: &str,
    headers: Vec<(String, String)>,
    gzip: bool,
) -> Result<otlp::Transport, String> {
    let mut map = http::HeaderMap::new();
    for (h, v) in headers {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(h.as_bytes()),
            http::HeaderValue::from_str(&v),
        ) {
            map.append(name, value);
        }
    }
    let channel = tonic::transport::Endpoint::from_shared(endpoint.to_owned())
        .map_err(|e| e.to_string())?
        .user_agent(otlp::USER_AGENT)
        .map_err(|e| e.to_string())?
        .timeout(EXPORT_TIMEOUT);
    let channel = if is_https(endpoint) {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls()?)
            .https_or_http()
            .enable_http2()
            .build();
        channel.connect_with_connector_lazy(connector)
    } else {
        channel.connect_lazy()
    };
    let mut client =
        opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient::new(
            channel,
        );
    if gzip {
        client = client
            .send_compressed(tonic::codec::CompressionEncoding::Gzip)
            .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    }
    Ok(otlp::Transport::Grpc {
        client,
        metadata: tonic::metadata::MetadataMap::from_headers(map),
    })
}

/// OTLP/HTTP (`http/protobuf`): protobuf bodies POSTed to [`http_traces_url`] with hyper over hyper-rustls (the
/// outgoing trust store for `https`).
fn http_transport(
    endpoint: &str,
    headers: Vec<(String, String)>,
    gzip: bool,
) -> Result<otlp::Transport, String> {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls()?)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(otlp::Transport::Http {
        client: std::sync::Arc::new(opentelemetry_http::hyper::HyperClient::new(
            connector,
            EXPORT_TIMEOUT,
            None,
        )),
        url: http_traces_url(endpoint),
        headers,
        gzip,
    })
}

/// The URL `http/protobuf` POSTs spans to: the endpoint's path (one trailing `/` dropped) plus `/v1/traces`.
pub fn http_traces_url(endpoint: &str) -> String {
    format!(
        "{}/v1/traces",
        endpoint.strip_suffix('/').unwrap_or(endpoint)
    )
}

pub(crate) fn is_https(endpoint: &str) -> bool {
    endpoint
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

/// The TLS client configuration of the exporters: the outgoing trust store (the default trust store plus
/// `truststore-paths` and `conf/truststores`, which Keycloak makes the JVM's own and so the exporter's), the host name
/// always verified (`tls-hostname-verifier` is the Keycloak HTTP client's setting, not the exporter's).
pub(crate) fn tls() -> Result<rustls::ClientConfig, String> {
    let trust = crate::outgoing::Trust {
        certificates: crate::outgoing::trust().certificates.clone(),
        any_hostname: false,
        policy: Default::default(),
    };
    Ok((*trust.client_config()?).clone())
}

/// An HTTP client whose requests run on the server's Tokio runtime: hyper's client needs one, while the batch span
/// processor exports from a thread of its own.
#[derive(Debug, Clone)]
pub(crate) struct OnRuntime<C: opentelemetry_http::HttpClient + 'static> {
    pub(crate) runtime: tokio::runtime::Handle,
    pub(crate) inner: std::sync::Arc<C>,
}

#[async_trait::async_trait]
impl<C: opentelemetry_http::HttpClient + 'static> opentelemetry_http::HttpClient for OnRuntime<C> {
    async fn send_bytes(
        &self,
        request: http::Request<bytes::Bytes>,
    ) -> Result<http::Response<bytes::Bytes>, opentelemetry_http::HttpError> {
        let inner = self.inner.clone();
        self.runtime
            .spawn(async move { inner.send_bytes(request).await })
            .await?
    }
}

pub(crate) fn warn_export(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: Level::Warn,
        category: EXPORT_CATEGORY,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// The OpenTelemetry SDK's `ThrottlingLogger` of an exporter (oracle 26.5.3, a closed endpoint): the first
/// five failures of a minute are logged, the sixth is preceded by `Too many log messages detected. Will only log once
/// per minute from now on.`, and after that one failure a minute is.
#[derive(Debug, Default)]
pub(crate) struct Throttle(std::sync::Mutex<ThrottleState>);

#[derive(Debug, Default)]
struct ThrottleState {
    window: Option<std::time::Instant>,
    logged: u32,
    throttled: bool,
}

impl Throttle {
    /// Logs `message` as a failed export's `WARN` when the throttle lets it through.
    pub(crate) fn warn(&self, message: &str) {
        self.warn_at(std::time::Instant::now(), message);
    }

    fn warn_at(&self, now: std::time::Instant, message: &str) {
        const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
        let notice = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let started = *state.window.get_or_insert(now);
            if now.duration_since(started) >= WINDOW {
                state.window = Some(now);
                state.logged = 0;
                state.throttled = false;
            }
            if state.throttled {
                return;
            }
            state.logged += 1;
            state.throttled = state.logged > 5;
            state.throttled
        };
        if notice {
            warn_export(
                "Too many log messages detected. Will only log once per minute from now on.",
            );
        }
        warn_export(message);
    }
}

/// A span exporter whose failed exports are logged as a WARN with the exporter's own error (Keycloak's OTLP sender
/// logs `Failed to export...` the same way: the level and the meaning, not Quarkus's text).
#[derive(Debug)]
pub struct Reported<E>(pub E, pub(crate) Throttle);

impl<E: opentelemetry_sdk::trace::SpanExporter> opentelemetry_sdk::trace::SpanExporter
    for Reported<E>
{
    async fn export(&self, batch: Vec<SpanData>) -> opentelemetry_sdk::error::OTelSdkResult {
        let count = batch.len();
        let result = self.0.export(batch).await;
        if let Err(e) = &result {
            self.1.warn(&format!(
                "Failed to export {count} spans. The request could not be executed. Full error message: {e}"
            ));
        }
        result
    }

    fn shutdown_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        self.0.force_flush()
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        self.0.set_resource(resource);
    }
}

/// `OpenTelemetry.getTracer(name, version)`: tracers are equal when their instrumentation scopes are, as the Java
/// SDK hands out one instance per name and version.
#[derive(Clone, Debug)]
pub struct Tracer {
    scope: InstrumentationScope,
    inner: SdkTracer,
}

impl PartialEq for Tracer {
    fn eq(&self, other: &Tracer) -> bool {
        self.scope == other.scope
    }
}

impl Tracer {
    pub fn name(&self) -> &str {
        self.scope.name()
    }

    pub fn version(&self) -> Option<&str> {
        self.scope.version()
    }
}

fn tracer(provider: &SdkTracerProvider, name: &str, version: &str) -> Tracer {
    let scope = InstrumentationScope::builder(name.to_owned())
        .with_version(version.to_owned())
        .build();
    Tracer {
        inner: provider.tracer_with_scope(scope.clone()),
        scope,
    }
}

/// The scope of the HTTP server spans Quarkus's Vert.x instrumentation opens (`io.quarkus.opentelemetry`).
const SERVER_TRACER: &str = "io.quarkus.opentelemetry";

/// `TracingAttributes`: the `kc.*` keys Keycloak's code writes to the current span.
pub mod attributes {
    pub const REALM_ID: &str = "kc.realmId";
    pub const REALM_NAME: &str = "kc.realmName";
    pub const CLIENT_ID: &str = "kc.clientId";
    pub const USER_ID: &str = "kc.userId";
    pub const SESSION_ID: &str = "kc.sessionId";
    pub const AUTH_SESSION_ID: &str = "kc.authenticationSessionId";
    pub const AUTH_TAB_ID: &str = "kc.authenticationTabId";
    pub const EVENT_ID: &str = "kc.eventId";
    pub const EVENT_ERROR: &str = "kc.eventError";
    pub const TOKEN_ISSUER: &str = "kc.token.issuer";
    pub const TOKEN_SID: &str = "kc.token.sid";
    pub const TOKEN_ID: &str = "kc.token.id";
    /// `KC_PREFIX + "details." + key`: an event's details.
    pub const DETAILS_PREFIX: &str = "kc.details.";
}

/// What the request's code wrote to its current span while it ran: `DefaultKeycloakContext.trace(...)` (realm, client,
/// user session, authentication session), `TokenManager.initToken` (`kc.token.*`) and `EventBuilder.traceEvent`.
/// Keycloak writes to `getCurrentSpan()`, the span of the JAX-RS method or locator running; keyclaw's handlers do not
/// run inside the spans (they are built from the route once the answer is known, [`RequestTrace::export`]), so a
/// write names the resource class whose span was current, or none for the resource method that answered (the last
/// one that ran).
#[derive(Debug)]
struct Report {
    /// The simple name of the resource class whose span the write goes to (its first span in the route), `None` for
    /// the last span of the route.
    at: Option<&'static str>,
    what: Write,
}

#[derive(Debug)]
enum Write {
    /// `span.setAttribute(key, value)`: a later write of the same key replaces it.
    Attribute(KeyValue),
    /// A transient user session's `kc.sessionId` ([`trace_transient_session_at`]): written as an attribute, but not the
    /// admin's session `RealmsAdminResource` sees again.
    TransientSession(KeyValue),
    /// `DefaultKeycloakContext.setUserSession`'s `kc.sessionId` from wherever a user session became the context's
    /// ([`trace_context_session`]): on the current span, unless the caller also reported the same write on a
    /// locator's span ([`trace_attribute_at`]), which then claims it.
    ContextSession(KeyValue),
    /// `span.addEvent(name, attributes, time)`, and for an `*_ERROR` event `span.setStatus(StatusCode.ERROR)`.
    Event {
        name: String,
        time: std::time::SystemTime,
        attributes: Vec<KeyValue>,
        error: bool,
    },
    /// The request's session created a provider that enlists transactions ([`enlist`]).
    Enlist(Enlisting),
    /// The request's code ran a job in a session of its own ([`Job`]).
    Job(Job),
    /// A resource method built an `EventBuilder` of the realm named here itself ([`trace_event_builder`]).
    EventBuilder(String),
    /// `TracingProvider.trace(Class, method, ...)` around work the request's code did ([`trace_span`]).
    Span(Traced),
    /// The ids a success record of the request session's `jboss-logging` listener drew ([`session_event_log_mdc`]).
    SessionLog(CommitIds),
    /// The ids an admin event record of the request's `AdminEventBuilder`'s `jboss-logging` drew
    /// ([`admin_event_log_mdc`]).
    AdminLog(CommitIds),
}

/// The ids of the spans a `jboss-logging` event record is logged in, drawn when it is logged and given to the spans at
/// export ([`with_span_id`]): `JBossLoggingEventListenerProvider` logs from its `EventListenerTransaction`'s commit
/// (`EventListenerTransaction.commitImpl`), the current span then being that `EventListenerTransaction.commit`
/// (`listener`) under its session's `DefaultKeycloakTransactionManager.commit` (`manager`) (oracle, 2026-11-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommitIds {
    manager: SpanId,
    listener: SpanId,
}

impl CommitIds {
    fn draw() -> CommitIds {
        CommitIds {
            manager: draw_span_id(),
            listener: draw_span_id(),
        }
    }

    /// The MDC of a record logged in `listener`, in the request whose trace entries are `live` ([`mdc_of`]): its
    /// `spanId`, and `parentId` the manager's when the span is recorded (sampled).
    fn mdc(&self, live: &[(&'static str, String)]) -> Vec<(&'static str, String)> {
        let sampled = live.iter().any(|(k, v)| *k == "sampled" && v == "true");
        let mut out: Vec<(&'static str, String)> = live
            .iter()
            .filter(|(k, _)| *k == "sampled" || *k == "traceId")
            .cloned()
            .collect();
        out.push(("spanId", format!("{:016x}", self.listener)));
        if sampled {
            out.push(("parentId", format!("{:016x}", self.manager)));
        }
        out.sort_by_key(|(k, _)| *k);
        out
    }
}

/// The builder whose listeners a group of `EventListenerTransaction`s of the request session belongs to: each builder
/// creates its listeners afresh (`EventBuilder.getEventListeners`, `AdminEventBuilder.addListeners`), so each enlists
/// its own transactions and logs its own records from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Builder {
    Event,
    Admin,
}

/// The position of `jboss-logging`'s `EventListenerTransaction` of the first `kind` group that has one among the
/// session's listener `groups`, counting the transactions of every group enlisted before it ([`jboss_logging_nth`]).
fn jboss_logging_nth_of(groups: &[(Builder, Vec<String>)], kind: Builder) -> Option<usize> {
    let mut before = 0;
    for (k, group) in groups {
        if *k == kind
            && let Some(i) = jboss_logging_nth([group.as_slice()])
        {
            return Some(before + i);
        }
        before += listener_transactions(group).count();
    }
    None
}

/// Where a [`CommitIds`] goes in a commit: the `nth` `EventListenerTransaction` of the session is `jboss-logging`'s.
#[derive(Debug, Clone, Copy)]
struct Logged {
    ids: CommitIds,
    nth: usize,
}

/// The position of `jboss-logging`'s `EventListenerTransaction` among those the listener `groups` enlist one after the
/// other ([`listener_transactions`]); `None` when no group has it.
fn jboss_logging_nth<'a>(groups: impl IntoIterator<Item = &'a [String]>) -> Option<usize> {
    let mut before = 0;
    for group in groups {
        let enlisting: Vec<&String> = group
            .iter()
            .filter(|l| ENLISTING_LISTENERS.contains(&l.as_str()))
            .collect();
        if let Some(i) = enlisting.iter().position(|l| l.as_str() == "jboss-logging") {
            return Some(before + i);
        }
        before += enlisting.len();
    }
    None
}

/// A span Keycloak's code opens around a piece of work with `TracingProvider.trace(Class, method, ...)`: tracer and
/// name after the simple class name (`<SimpleName>.<method>`, Keycloak's version), a child of the span current when
/// the work ran, with the spans the work traced in turn as its children.
///
/// `startSpan(Class, suffix)` (the LDAP sites) differs only in the tracer: the class's full name
/// (`tracerClass.getName()`), the span still `<SimpleName>.<suffix>`.
#[derive(Debug)]
struct Traced {
    /// The tracer (instrumentation scope) name.
    tracer: &'static str,
    class: &'static str,
    method: &'static str,
    /// `span.setAttribute(key, value)` while the work ran.
    attributes: Vec<KeyValue>,
    error: Failed,
    children: Vec<Traced>,
    /// The span's id, drawn when the work started: the records logged while it ran name it ([`open_span`]).
    id: SpanId,
}

/// How a [`Traced`] span's work failed.
#[derive(Debug)]
enum Failed {
    No,
    /// `span.setStatus(StatusCode.ERROR)` with no description.
    Status,
    /// `tracing.error(exception)`: the `exception` event and ERROR status with the exception's message.
    Thrown(Throwable),
}

tokio::task_local! {
    /// The writes of the request [`traced`] runs; outside one (tracing disabled, a task of its own) writes are dropped,
    /// as Keycloak's go to a non-recording span.
    static REPORTED: std::cell::RefCell<Vec<Report>>;
}

fn report(at: Option<&'static str>, what: Write) {
    let _ = REPORTED.try_with(|r| r.borrow_mut().push(Report { at, what }));
}

/// `span.setAttribute(key, value)` on the current span: the span of the resource method that answers.
pub fn trace_attribute(key: &'static str, value: &str) {
    report(None, Write::Attribute(KeyValue::new(key, value.to_owned())));
}

/// [`trace_attribute`] while the resource class `class` (simple name, e.g. `AdminRoot`) has the current span: a
/// locator that authenticates before the resource method runs.
pub fn trace_attribute_at(class: &'static str, key: &'static str, value: &str) {
    report(
        Some(class),
        Write::Attribute(KeyValue::new(key, value.to_owned())),
    );
}

/// `UserSessionUtil.createTransientSessionForClient` while the resource class `class` has the current span: a bearer
/// token without `sid` gets a transient user session for the request with an authentication session attached
/// (`attachAuthenticationSession`: `kc.authenticationSessionId`, `kc.authenticationTabId`), which becomes the
/// context's (`UserSessionValidationResult.validSession`: `kc.sessionId`). Unlike a stored session's id,
/// `RealmsAdminResource`'s spans do not carry it again (oracle, 2026-11-04, `tracing_admin_bearer`).
pub fn trace_transient_session_at(
    class: &'static str,
    root_id: &str,
    tab_id: &str,
    session_id: &str,
) {
    trace_attribute_at(class, attributes::AUTH_SESSION_ID, root_id);
    trace_attribute_at(class, attributes::AUTH_TAB_ID, tab_id);
    report(
        Some(class),
        Write::TransientSession(KeyValue::new(attributes::SESSION_ID, session_id.to_owned())),
    );
}

/// `DefaultKeycloakContext.setUserSession` (`trace(UserSessionModel)`: `kc.sessionId`) from
/// `StoredSession::set_context`, wherever a validated user session becomes the context's (an identity cookie, a
/// bearer token's `UserSessionValidationResult.validSession`). The write goes to the resource method's span; a handler
/// that knows the locator whose span was current reports the same write there with [`trace_attribute_at`]
/// (`AccountLoader`), and that write claims this one.
pub fn trace_context_session(session_id: &str) {
    report(
        None,
        Write::ContextSession(KeyValue::new(attributes::SESSION_ID, session_id.to_owned())),
    );
}

/// `TokenManager.initToken`: the access token's issuer, session id (when it has one) and id.
pub fn trace_token(issuer: Option<&str>, sid: Option<&str>, id: Option<&str>) {
    for (key, value) in [
        (attributes::TOKEN_ISSUER, issuer),
        (attributes::TOKEN_SID, sid),
        (attributes::TOKEN_ID, id),
    ] {
        if let Some(v) = value {
            trace_attribute(key, v);
        }
    }
}

/// `EventBuilder.traceEvent`: a span event named after the event type at the event's time (epoch milliseconds) with
/// the given attributes (null values left out), and ERROR status for an `*_ERROR` type.
pub fn trace_event(event_type: &str, time_millis: i64, attributes: Vec<(String, String)>) {
    let time = std::time::UNIX_EPOCH
        + std::time::Duration::from_millis(u64::try_from(time_millis).unwrap_or_default());
    report(
        None,
        Write::Event {
            name: event_type.to_owned(),
            time,
            attributes: attributes
                .into_iter()
                .map(|(k, v)| KeyValue::new(k, v))
                .collect(),
            error: event_type.ends_with("_ERROR"),
        },
    );
}

/// `TracingProvider.trace(class, method, span -> work())`, with ERROR status when `failed` holds for the result: the
/// spans `work` traces become the new span's children (oracle, 2026-11-03, `tracing_password_spans`:
/// `PasswordCredentialProvider.isValid` around `Argon2PasswordHashProvider.encode`). Synchronous work only
/// ([`trace_span_async`] for a future); outside a traced request it just runs `work`.
pub fn trace_span<T>(
    class: &'static str,
    method: &'static str,
    work: impl FnOnce() -> T,
    failed: impl FnOnce(&T) -> bool,
) -> T {
    let opened = open_span();
    let out = match &opened {
        Some(o) => crate::logging::with_span_mdc(o.mdc.clone(), work),
        None => work(),
    };
    let error = if failed(&out) {
        Failed::Status
    } else {
        Failed::No
    };
    close_span(opened, class, class, method, Vec::new(), error);
    out
}

/// [`trace_span`] around a future (keyclaw's LDAP code is async: `LDAPStorageProvider.isValid` from
/// `UserCredentialManager`). The future must run in the request's task, as everything that reports does.
///
/// `work` starts the future, which is built on the heap and the answer is boxed: a debug build's request chain of
/// inline futures overflows the worker's stack otherwise.
pub fn trace_span_async<'a, T: Send + 'a, F: std::future::Future<Output = T> + Send + 'a>(
    class: &'static str,
    method: &'static str,
    work: impl FnOnce() -> F + Send + 'a,
    failed: impl FnOnce(&T) -> bool + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(async move {
        let opened = open_span();
        let out = within_span(opened.as_ref(), work()).await;
        let error = if failed(&out) {
            Failed::Status
        } else {
            Failed::No
        };
        close_span(opened, class, class, method, Vec::new(), error);
        out
    })
}

/// `tracing.startSpan(tracerClass, suffix)` ... `tracing.error(e)` ... `tracing.endSpan()` around a future, the shape
/// of the LDAP sites (`LDAPContextManager.createLdapContext`, `LDAPOperationManager.execute` and `.authenticate`): the tracer is `class_name` (the class's full name), the span `<SimpleName>.<method>` with
/// `attributes`, and `thrown` names the exception the work threw, if any, which is recorded on the span
/// (`OTelTracingProvider.error`: the `exception` event and ERROR status with its message).
/// `work` starts the future, boxed as for [`trace_span_async`].
pub fn start_span_async<'a, T: Send + 'a, F: std::future::Future<Output = T> + Send + 'a>(
    class_name: &'static str,
    method: &'static str,
    attributes: Vec<(&'static str, String)>,
    work: impl FnOnce() -> F + Send + 'a,
    thrown: impl FnOnce(&T) -> Option<Throwable> + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(async move {
        let opened = open_span();
        let out = within_span(opened.as_ref(), work()).await;
        let error = thrown(&out).map_or(Failed::No, Failed::Thrown);
        let simple = class_name.rsplit('.').next().unwrap_or(class_name);
        let attributes = attributes
            .into_iter()
            .map(|(k, v)| KeyValue::new(k, v))
            .collect();
        close_span(opened, class_name, simple, method, attributes, error);
        out
    })
}

/// A [`Traced`] span opened while a traced request runs: `start` writes reported before it, its `id`, and `mdc`, the
/// trace context of the records logged while it is current.
struct OpenSpan {
    start: usize,
    id: SpanId,
    mdc: Vec<(&'static str, String)>,
}

/// Opens a [`Traced`] span inside a traced request (`None` outside one). Keycloak's `OTelTracingProvider.startSpan`
/// makes the span current (`makeCurrent`), so a record logged inside it names it, `parentId` the span current before
/// (oracle, 2026-11-12: "Failed password validation for user admin"
/// names `PasswordCredentialProvider.isValid` under `TokenEndpoint.processGrantRequest`). keyclaw builds the span
/// after the request ([`export_traced`]), so its id is drawn now and given to it then ([`with_span_id`]).
fn open_span() -> Option<OpenSpan> {
    let start = REPORTED.try_with(|r| r.borrow().len()).ok()?;
    let id = draw_span_id();
    Some(OpenSpan {
        start,
        id,
        mdc: child_mdc(&crate::logging::trace_mdc(), id),
    })
}

/// The trace context of a record logged in a span with id `id` opened while the records carried `current`: the same
/// trace and sampling decision, `spanId` the new span's, and `parentId` the span current before when it is recorded
/// (sampled), as [`answering_mdc`] for the resource method. Empty when `current` is (tracing off).
fn child_mdc(current: &[(&'static str, String)], id: SpanId) -> Vec<(&'static str, String)> {
    let get = |key: &str| {
        current
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.clone())
    };
    let (Some(parent), Some(sampled), Some(trace)) =
        (get("spanId"), get("sampled"), get("traceId"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if sampled == "true" {
        out.push(("parentId", parent));
    }
    out.push(("sampled", sampled));
    out.push(("spanId", format!("{id:016x}")));
    out.push(("traceId", trace));
    out
}

/// Runs `work` with the records it logs naming the span `opened` ([`open_span`]); as is outside a traced request.
async fn within_span<F: std::future::Future>(opened: Option<&OpenSpan>, work: F) -> F::Output {
    match opened.filter(|o| !o.mdc.is_empty()) {
        Some(o) => crate::logging::with_trace_mdc(o.mdc.clone(), work).await,
        None => work.await,
    }
}

/// Ends a [`Write::Span`] opened as `opened`: the spans reported since become its children, the other reports stay
/// with the request. Nothing outside a traced request (`opened` is `None`).
fn close_span(
    opened: Option<OpenSpan>,
    tracer: &'static str,
    class: &'static str,
    method: &'static str,
    attributes: Vec<KeyValue>,
    error: Failed,
) {
    let Some(OpenSpan { start, id, .. }) = opened else {
        return;
    };
    let _ = REPORTED.try_with(|r| {
        let mut r = r.borrow_mut();
        let start = start.min(r.len());
        let mut children = Vec::new();
        let mut rest = Vec::new();
        for report in r.drain(start..) {
            match report.what {
                Write::Span(t) => children.push(t),
                _ => rest.push(report),
            }
        }
        r.extend(rest);
        r.push(Report {
            at: None,
            what: Write::Span(Traced {
                tracer,
                class,
                method,
                attributes,
                error,
                children,
                id,
            }),
        });
    });
}

/// The [`Write::Span`]s among `writes` as children of `parent`, recursively.
fn export_traced(
    provider: &SdkTracerProvider,
    parent: &Context,
    writes: &[&Write],
    at: std::time::SystemTime,
) {
    fn one(provider: &SdkTracerProvider, parent: &Context, t: &Traced, at: std::time::SystemTime) {
        let tracer = tracer(provider, t.tracer, VERSION);
        // The id the records logged inside the span named ([`open_span`]).
        let mut span = with_span_id(Some(t.id), || {
            tracer.inner.build_with_context(
                SpanBuilder::from_name(format!("{}.{}", t.class, t.method))
                    .with_start_time(at)
                    .with_attributes(t.attributes.clone()),
                parent,
            )
        });
        match &t.error {
            Failed::No => {}
            Failed::Status => span.set_status(Status::error("")),
            Failed::Thrown(e) => {
                span.add_event_with_timestamp(
                    "exception",
                    at,
                    vec![
                        KeyValue::new("exception.escaped", true),
                        KeyValue::new("exception.message", e.message.clone()),
                        KeyValue::new("exception.type", e.class.clone()),
                        KeyValue::new("exception.stacktrace", e.stack_trace.clone()),
                    ],
                );
                span.set_status(Status::error(e.message.clone()));
            }
        }
        let within = Context::new().with_remote_span_context(span.span_context().clone());
        for c in &t.children {
            one(provider, &within, c, at);
        }
        span.end_with_timestamp(at);
    }
    for w in writes {
        if let Write::Span(t) = w {
            one(provider, parent, t, at);
        }
    }
}

/// Runs a request's handling with `trace` collecting what the handling reports ([`trace_attribute`],
/// [`trace_event`]), the trace context of its answering resource method span in the MDC of
/// the records the handling logs ([`answering_mdc`]).
pub async fn traced<F: std::future::Future>(
    mut trace: RequestTrace,
    handling: F,
) -> (F::Output, RequestTrace) {
    // The router's future is large (debug builds especially): kept on the heap, so wrapping it does not move it
    // around the worker's stack.
    let handling = Box::pin(handling);
    let live = trace
        .server
        .as_ref()
        .map(|s| s.span_context().clone())
        .unwrap_or_else(SpanContext::empty_context);
    // A request no resource method answers exports no route span: its records keep the server span's context.
    trace.answering = trace.routed().then(draw_span_id);
    let (output, reported) = crate::logging::with_trace_mdc(
        match trace.answering {
            Some(answering) => answering_mdc(&live, answering),
            None => mdc_of(&live),
        },
        REPORTED.scope(std::cell::RefCell::new(Vec::new()), async {
            let output = handling.await;
            (output, REPORTED.with(|r| r.take()))
        }),
    )
    .await;
    trace.reported = reported;
    (output, trace)
}

/// The Vert.x server span of a request arriving at `started`, named after its method until the route is known.
fn open_server_span(
    provider: &SdkTracerProvider,
    method: &str,
    started: std::time::SystemTime,
) -> Span {
    tracer(provider, SERVER_TRACER, "")
        .inner
        .build_with_context(
            SpanBuilder::from_name(method.to_owned())
                .with_kind(opentelemetry::trace::SpanKind::Server)
                .with_start_time(started),
            &Context::new(),
        )
}

/// The trace context Quarkus's OpenTelemetry integration puts into the MDC of a record logged while `context` is the
/// current span (`OpenTelemetryUtil.setMDCData`): `traceId`, `spanId` and `sampled` (`true`/`false`), and `parentId` for
/// a recorded span with a parent; nothing for an invalid context. A non-sampled request's span has its ids all the same
/// and no `parentId` (oracle, 2026-11-11, `tests/process/log_trace_context.json`: `always_off`).
///
/// A record logged while a request is handled carries [`answering_mdc`]'s entries instead.
fn mdc_of(context: &SpanContext) -> Vec<(&'static str, String)> {
    if !context.is_valid() {
        return Vec::new();
    }
    vec![
        ("sampled", context.is_sampled().to_string()),
        ("spanId", format!("{:016x}", context.span_id())),
        ("traceId", format!("{:032x}", context.trace_id())),
    ]
}

/// The trace context of a record logged while the resource method that answers runs, under the server span `server`:
/// a resource method's own line or an authenticator's names that method's span, `parentId` the server span (the
/// locators' spans are its siblings; oracle, 2026-11-11). keyclaw builds
/// that span after the request ([`RequestTrace::export`]), so its id `answering` is drawn when the handling starts and
/// given to the route's last span at export ([`with_span_id`]). Records Keycloak logs in a deeper span (an event
/// listener's commit, [`CommitIds`]) override this one ([`crate::logging::with_span_mdc`]).
fn answering_mdc(server: &SpanContext, answering: SpanId) -> Vec<(&'static str, String)> {
    let mut out = mdc_of(server);
    if out.is_empty() {
        return out;
    }
    for (k, v) in &mut out {
        if *k == "spanId" {
            *v = format!("{answering:016x}");
        }
    }
    if server.is_sampled() {
        out.push(("parentId", format!("{:016x}", server.span_id())));
    }
    out.sort_by_key(|(k, _)| *k);
    out
}

/// The trace context of the traced request being served, as its records carry it ([`answering_mdc`],
/// [`crate::logging::trace_mdc`]); empty outside one.
pub fn live_mdc() -> Vec<(&'static str, String)> {
    crate::logging::trace_mdc()
}

/// The `kc.*` attributes the route itself implies on a method span, where Keycloak's resources set the context from
/// their path parameters or from what an earlier locator authenticated (oracle, 2026-11-03, `tracing_route_spans`,
/// `tracing_context_events`):
///
/// - a `RealmsResource` method or locator with a `{realm}` parameter resolves it (`resolveRealmAndUpdateSession`):
///   `kc.realmName` when the realm exists;
/// - `RealmsAdminResource`'s methods see the admin's user session again (`kc.sessionId`, the one `AdminRoot`
///   authenticated), and `getRealmAdmin` sets the realm it administers.
///
/// What the handlers report ([`Report`]) comes on top.
fn route_attributes(
    invoked: &crate::metrics::Invoked,
    realm: Option<&str>,
    admin_session: Option<&KeyValue>,
) -> Vec<KeyValue> {
    let mut out = Vec::new();
    let simple = invoked.class.rsplit('.').next().unwrap_or(invoked.class);
    match simple {
        "RealmsResource" if invoked.path.contains("{realm}") => {
            if let Some(realm) = realm {
                out.push(KeyValue::new(attributes::REALM_NAME, realm.to_owned()));
            }
        }
        "RealmsAdminResource" => {
            if invoked.method == "getRealmAdmin"
                && let Some(realm) = realm
            {
                out.push(KeyValue::new(attributes::REALM_NAME, realm.to_owned()));
            }
            out.extend(admin_session.cloned());
        }
        _ => {}
    }
    out
}

/// `span.setAttribute`: `attribute` replaces one of the same key.
fn set_attribute(attributes: &mut Vec<KeyValue>, attribute: KeyValue) {
    match attributes.iter_mut().find(|a| a.key == attribute.key) {
        Some(a) => *a = attribute,
        None => attributes.push(attribute),
    }
}

/// Where a transaction is enlisted in `DefaultKeycloakTransactionManager` (`enlistPrepare`, `enlist`,
/// `enlistAfterCompletion`): a commit runs all three lists, a rollback only the last two
/// (`DefaultKeycloakTransactionManager.java:121-214`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Prepare,
    Main,
    AfterCompletion,
}

/// How the request's session ended: the resources answered (`commit`), or an exception left them and the session's
/// transaction is rolled back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Commit,
    Rollback,
}

/// The event listener providers that enlist an `EventListenerTransaction` when an `EventBuilder` creates them:
/// `JBossLoggingEventListenerProvider` (`services/.../events/log/JBossLoggingEventListenerProvider.java:50`, `:62`) and
/// `EmailEventListenerProvider` (`services/.../events/email/EmailEventListenerProvider.java:53`, `:60`), and the global
/// `MicrometerUserEventMetricsEventListenerProvider` when it is supported ([`with_global_listeners`]).
const ENLISTING_LISTENERS: [&str; 3] = ["jboss-logging", "email", USER_EVENT_METRICS_LISTENER];

/// The `RealmsResource` locators that build an `EventBuilder` for the realm they resolved
/// (`services/.../resources/RealmsResource.java:119`, `:166`, `:173`, `:180`, `:200`); `getProtocol` only after it
/// found the protocol (`:116`).
const EVENT_BUILDING_LOCATORS: [&str; 5] = [
    "getProtocol",
    "getLoginActionsService",
    "getClientsService",
    "getClientsManagementService",
    "getAccountService",
];

/// A provider of the request's `KeycloakSession` whose creation enlists transactions in the session's transaction
/// manager. Keycloak creates each once per session, the first time the request's code asks for it; keyclaw's handlers
/// report the point where they do what the provider would ([`enlist`]: a user read, a user session read or write, an
/// authentication session read or creation), so the session's transaction spans follow what the request did rather
/// than its route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enlisting {
    /// `session.realms()`: `RealmCacheSession$1` (`enlistPrepare`) and `RealmCacheSession$2`
    /// (`enlistAfterCompletion`), `model/infinispan/.../cache/infinispan/RealmCacheSession.java:180-181`.
    RealmCache,
    /// `session.users()`: `UserCacheSession$1` (`enlistAfterCompletion`),
    /// `model/infinispan/.../cache/infinispan/UserCacheSession.java:114`.
    UserCache,
    /// `session.sessions()`: the session's `DefaultInfinispanTransactionProvider` (`enlistAfterCompletion` once per
    /// session, `DefaultInfinispanTransactionProviderFactory.java:31`) and the provider's own
    /// `SessionEventsSenderTransaction` (`PersistentUserSessionProvider.java:129`).
    UserSessions,
    /// `session.authenticationSessions()`: as [`Enlisting::UserSessions`], with its own
    /// `SessionEventsSenderTransaction` (`InfinispanAuthenticationSessionProvider.java:66`).
    AuthSessions,
    /// `session.loginFailures()`: as [`Enlisting::UserSessions`], with its own `SessionEventsSenderTransaction`
    /// (`InfinispanUserLoginFailureProvider.java:64-65`).
    LoginFailures,
    /// `DefaultBlockingBruteForceProtector.tryEnlistBlockingTransactionOrSameThread`: a brute-force check of a login
    /// with an authentication session marks the user's login in progress, cleared after completion by
    /// `DefaultBlockingBruteForceProtector$2` (`DefaultBlockingBruteForceProtector.java:88-101`).
    LoginInProgress,
    /// `AuthorizationProvider.getStoreFactory()`: the session's `CachedStoreFactoryProvider`, whose
    /// `StoreFactoryCacheSession` enlists `$1` (`enlistPrepare`) and `$2` (`enlistAfterCompletion`)
    /// (`model/infinispan/.../cache/infinispan/authorization/StoreFactoryCacheSession.java:122-123`). An admin
    /// request asks for it when its `MgmtPermissions` (with an `AuthorizationProvider` whenever admin fine-grained
    /// authz v1 or v2 is on, `MgmtPermissions.java:76-80`) builds `UserPermissions`, `ClientPermissions`,
    /// `GroupPermissions`, `RolePermissions` or `IdentityProviderPermissions`, whose constructors call it.
    AuthzStoreCache,
}

impl Enlisting {
    /// The transactions the provider's creation enlists, by simple class name and phase.
    fn transactions(self) -> &'static [(&'static str, Phase)] {
        match self {
            Enlisting::RealmCache => &[
                ("RealmCacheSession$1", Phase::Prepare),
                ("RealmCacheSession$2", Phase::AfterCompletion),
            ],
            Enlisting::UserCache => &[("UserCacheSession$1", Phase::AfterCompletion)],
            Enlisting::UserSessions | Enlisting::AuthSessions | Enlisting::LoginFailures => &[
                (INFINISPAN_TRANSACTION, Phase::AfterCompletion),
                ("SessionEventsSenderTransaction", Phase::AfterCompletion),
            ],
            Enlisting::AuthzStoreCache => &[
                ("StoreFactoryCacheSession$1", Phase::Prepare),
                ("StoreFactoryCacheSession$2", Phase::AfterCompletion),
            ],
            Enlisting::LoginInProgress => &[(
                "DefaultBlockingBruteForceProtector$2",
                Phase::AfterCompletion,
            )],
        }
    }
}

/// The session's `InfinispanTransactionProvider`, shared by the session providers that use it.
const INFINISPAN_TRANSACTION: &str = "DefaultInfinispanTransactionProvider";

/// A `KeycloakModelUtils.runJobInTransaction` session the request's code runs: a session of its own (its own
/// `JtaTransactionWrapper`, realm cache and listeners), committed where the job runs.
#[derive(Debug)]
enum Job {
    /// `EventBuilder.send` of an error event, stored and sent at once in a session that clones the request's context
    /// (`server-spi-private/.../events/EventBuilder.java:236`, `:250`): the job's `EventBuilder` creates the realm's
    /// listeners again, so it enlists their transactions too. It commits under the span current when the error was
    /// sent.
    ErrorEvent {
        realm: String,
        /// The ids its `jboss-logging` record drew ([`trace_error_event_job`]).
        ids: Option<CommitIds>,
    },
    /// `DefaultInfinispanTransactionProvider.commitDatabaseUpdates`: the persistent user sessions' database writes, in
    /// one job at the provider's commit (`DefaultInfinispanTransactionProvider.java:84-95`), whose
    /// `JpaChangesPerformer` sets the session's realm on the job's context (`JpaChangesPerformer.java:173`): the
    /// provider's commit span carries `kc.realmName` (`None`: the request's realm). An update or a client session's
    /// insert resolves the realm through the job's realm cache; a removal does not (oracle, 2026-11-03,
    /// `tracing_session_updates`), nor does a user session's insert alone (oracle, 2026-11-04, `tracing_user_logout`'s
    /// impersonation).
    SessionWrites {
        realm: Option<String>,
        resolves_realm: bool,
    },
    /// `DefaultBruteForceProtector.processLogin`'s `runJobInTransactionWithResult` that looks up the `bruteforce`
    /// executor (`DefaultBruteForceProtector.java:207-210`): a session that enlists nothing but its
    /// `JtaTransactionWrapper`, committed under the span current when the login was processed.
    Executor,
}

/// Reports that the request's session created `provider` ([`Enlisting`]); a provider is created once per session, so
/// a repeated report changes nothing (and is not kept: a listing asks a permission check per row).
pub fn enlist(provider: Enlisting) {
    let _ = REPORTED.try_with(|r| {
        let mut r = r.borrow_mut();
        if !r
            .iter()
            .any(|x| matches!(x.what, Write::Enlist(p) if p == provider))
        {
            r.push(Report {
                at: None,
                what: Write::Enlist(provider),
            });
        }
    });
}

/// A resource method built `new EventBuilder(realm, session, ..)` of realm `realm_name` itself, besides the builders
/// its locators made (`UserResource.impersonate`, `UserResource.java:410`): the builder creates the
/// realm's listeners afresh (`EventBuilder.getEventListeners`), so the session enlists their transactions once more.
pub fn trace_event_builder(realm_name: &str) {
    report(None, Write::EventBuilder(realm_name.to_owned()));
}

/// `EventBuilder.error(...)` sent an event of realm `realm_name` at once, in a job of its own ([`Job::ErrorEvent`]).
/// Answers the MDC trace entries of the event's `jboss-logging` record, logged from the job's
/// `EventListenerTransaction.commit` ([`CommitIds`]); outside a traced request, the live ones ([`live_mdc`]).
pub fn trace_error_event_job(realm_name: &str) -> Vec<(&'static str, String)> {
    let live = live_mdc();
    let ids = (!live.is_empty() && REPORTED.try_with(|_| ()).is_ok()).then(CommitIds::draw);
    report(
        None,
        Write::Job(Job::ErrorEvent {
            realm: realm_name.to_owned(),
            ids,
        }),
    );
    match ids {
        Some(ids) => ids.mdc(&live),
        None => live,
    }
}

/// The MDC trace entries of a success record the request session's `jboss-logging` listener logs, from its
/// `EventListenerTransaction.commit` in the session's commit ([`CommitIds`], drawn once per request); outside a traced
/// request, the live ones ([`live_mdc`]).
pub fn session_event_log_mdc() -> Vec<(&'static str, String)> {
    session_commit_log_mdc(Builder::Event)
}

/// The MDC trace entries of an admin event record the `AdminEventBuilder`'s `jboss-logging` logs, from its
/// `EventListenerTransaction.commit` in the request session's commit (oracle, 2026-11-11), drawn once per request; outside a traced request, the live ones.
pub fn admin_event_log_mdc() -> Vec<(&'static str, String)> {
    session_commit_log_mdc(Builder::Admin)
}

/// The [`CommitIds`] of the request session's `kind` builder's `jboss-logging` records as MDC entries, drawn on first
/// use; the session commits once, so a builder drawing after another takes the other's manager span.
fn session_commit_log_mdc(kind: Builder) -> Vec<(&'static str, String)> {
    let live = live_mdc();
    if live.is_empty() {
        return live;
    }
    REPORTED
        .try_with(|r| {
            let mut r = r.borrow_mut();
            let drawn = |r: &[Report], b: Builder| {
                r.iter().find_map(|x| match (b, &x.what) {
                    (Builder::Event, Write::SessionLog(ids))
                    | (Builder::Admin, Write::AdminLog(ids)) => Some(*ids),
                    _ => None,
                })
            };
            if let Some(ids) = drawn(&r, kind) {
                return ids.mdc(&live);
            }
            let other = match kind {
                Builder::Event => Builder::Admin,
                Builder::Admin => Builder::Event,
            };
            let mut ids = CommitIds::draw();
            if let Some(o) = drawn(&r, other) {
                ids.manager = o.manager;
            }
            r.push(Report {
                at: None,
                what: match kind {
                    Builder::Event => Write::SessionLog(ids),
                    Builder::Admin => Write::AdminLog(ids),
                },
            });
            ids.mdc(&live)
        })
        .unwrap_or(live)
}

/// The request wrote a persistent user session of the realm with id `realm_id` (`None`: the request's realm), resolving
/// the realm in the writer's job when `resolves_realm` (an update, or a client session's insert; not a removal nor a
/// user session's insert, `crate::oidc::session_cache::observe`): through the user session provider
/// ([`Enlisting::UserSessions`]), whose transaction commits the write in a job of its own ([`Job::SessionWrites`]).
pub fn trace_session_write(realm_id: Option<&str>, resolves_realm: bool) {
    enlist(Enlisting::UserSessions);
    let realm = realm_id
        .and_then(crate::realm::realm_by_id)
        .map(|r| r.name.clone());
    report(
        None,
        Write::Job(Job::SessionWrites {
            realm,
            resolves_realm,
        }),
    );
}

/// `DefaultBruteForceProtector.processLogin` of a login of realm `realm_name` (oracle, 2026-11-03,
/// `tracing_session_updates`): the executor lookup's job under the current span ([`Job::Executor`]), and the
/// executor's `runJobInTransaction` off the request's thread as a trace of its own: a root
/// `DefaultKeycloakTransactionManager.commit` (or, when the job threw, its `.rollback` spans) of a session that
/// enlists its `JtaTransactionWrapper`, the realm cache (`s.realms().getRealm`), `DefaultBlockingBruteForceProtector$3`
/// (`enlistRemoval`), the login-failure provider, the realm's listeners when it sent a lockout event (`events`) and the
/// user cache when it disabled the user (`users`).
pub fn trace_brute_force_job(realm_name: &str, events: bool, users: bool, failed: bool) {
    report(None, Write::Job(Job::Executor));
    if !enabled() {
        return;
    }
    let listeners = events
        .then(|| {
            crate::realm::realm(realm_name).map(|r| with_global_listeners(&r.rows.events_listeners))
        })
        .flatten();
    export_brute_force_job(sdk(), listeners.as_deref(), users, failed);
}

fn export_brute_force_job(
    provider: &SdkTracerProvider,
    listeners: Option<&[String]>,
    users: bool,
    failed: bool,
) {
    let at = std::time::SystemTime::now();
    let mut enlisted = job_transactions(listeners);
    enlisted.push((
        "DefaultBlockingBruteForceProtector$3",
        Phase::AfterCompletion,
    ));
    enlisted.extend(Enlisting::LoginFailures.transactions());
    if users {
        enlisted.extend(Enlisting::UserCache.transactions());
    }
    let outcome = if failed {
        Outcome::Rollback
    } else {
        Outcome::Commit
    };
    export_transactions(provider, &Context::new(), &enlisted, outcome, None, &[], at);
}

/// The transactions the request's `KeycloakSession` enlisted, by simple class name and phase, and how it ended
/// (oracle, 2026-11-03, `tracing_transaction_spans`, `tracing_session_transactions`):
///
/// - `JtaTransactionWrapper` (`enlist`), always: the session begins with `JTAPolicy.REQUIRES_NEW`
///   (`DefaultKeycloakTransactionManager.java:96-104`);
/// - the realm cache ([`Enlisting::RealmCache`]) once a `RealmsResource` method or locator looked up its `{realm}`,
///   found or not; the other providers the handling reported (`reported`, [`enlist`]), each once;
/// - one `EventListenerTransaction` (`enlistAfterCompletion`) per enlisting listener of an existing realm
///   ([`ENLISTING_LISTENERS`]) once one of [`EVENT_BUILDING_LOCATORS`] built its `EventBuilder`, and per enlisting
///   listener of the realm `RealmsAdminResource.getRealmAdmin` resolved (`admin_realm_listeners`), whose
///   `AdminEventBuilder` creates them (`RealmsAdminResource.java:221`, `AdminEventBuilder.java:136`).
///
/// The session rolls back when an exception left the resources: no resource matched (JAX-RS `NotFoundException`),
/// the last method that ran is a locator (it threw), or a `RealmsResource` method's realm does not exist
/// (`resolveRealmAndUpdateSession`, `RealmsResource.java:188-193`).
fn session_transactions(
    methods: &[crate::metrics::Invoked],
    realm_listeners: Option<&[String]>,
    admin_realm_listeners: Option<&[String]>,
    reported: &[Enlisting],
) -> (
    Vec<(&'static str, Phase)>,
    Outcome,
    Vec<(Builder, Vec<String>)>,
) {
    let simple = |m: &crate::metrics::Invoked| m.class.rsplit('.').next().unwrap_or(m.class);
    let realm_lookup =
        |m: &&crate::metrics::Invoked| simple(m) == "RealmsResource" && m.path.contains("{realm}");
    let mut providers: Vec<Enlisting> = Vec::new();
    if methods.iter().any(|m| realm_lookup(&m)) {
        providers.push(Enlisting::RealmCache);
    }
    for p in reported {
        if !providers.contains(p) {
            providers.push(*p);
        }
    }
    let mut enlisted = vec![("JtaTransactionWrapper", Phase::Main)];
    for p in &providers {
        for t in p.transactions() {
            // One `InfinispanTransactionProvider` per session, whichever session provider asked first.
            if t.0 == INFINISPAN_TRANSACTION && enlisted.contains(t) {
                continue;
            }
            enlisted.push(*t);
        }
    }
    let last = methods.len().checked_sub(1);
    let builds_event = methods.iter().enumerate().any(|(i, m)| {
        realm_lookup(&m)
            && m.locator
            && EVENT_BUILDING_LOCATORS.contains(&m.method)
            && !(m.method == "getProtocol" && Some(i) == last)
    });
    let builds_admin_event = methods
        .iter()
        .any(|m| simple(m) == "RealmsAdminResource" && m.method == "getRealmAdmin" && m.locator);
    let listening = [
        (Builder::Event, builds_event, realm_listeners),
        (Builder::Admin, builds_admin_event, admin_realm_listeners),
    ];
    let mut groups = Vec::new();
    for (builder, built, listeners) in listening {
        if built && let Some(listeners) = listeners {
            enlisted.extend(listener_transactions(listeners));
            groups.push((builder, listeners.to_vec()));
        }
    }
    let threw = methods.last().is_none_or(|m| m.locator)
        || (realm_listeners.is_none() && methods.iter().any(|m| realm_lookup(&m)));
    let outcome = if threw {
        Outcome::Rollback
    } else {
        Outcome::Commit
    };
    (enlisted, outcome, groups)
}

/// `MicrometerUserEventMetricsEventListenerProviderFactory.ID`: the one global event listener, which enlists an
/// `EventListenerTransaction` in its constructor (`MicrometerUserEventMetricsEventListenerProvider.java:64`).
const USER_EVENT_METRICS_LISTENER: &str = "micrometer-user-event-metrics";

/// Whether the `micrometer-user-event-metrics` factory is supported, as `metrics::configure` decides it: metrics
/// enabled, feature `user-event-metrics` and `event-metrics-user-enabled`.
fn user_event_metrics_listener() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let config = crate::providers::server_options::get();
        config.flag("metrics-enabled")
            && crate::realm::features::configure(config)
                .is_ok_and(|p| p.enabled_version("user-event-metrics").is_some())
            && config.flag("event-metrics-user-enabled")
    })
}

/// The listeners an `EventBuilder` or `AdminEventBuilder` of a realm with event listener ids `realm` creates: the
/// factories the realm names or that are global (`EventBuilder.getEventListeners`, `AdminEventBuilder.addListeners`),
/// each once; a named factory that is not supported is not found.
fn with_global_listeners(realm: &[String]) -> Vec<String> {
    let global = user_event_metrics_listener();
    let mut out: Vec<String> = realm
        .iter()
        .filter(|l| l.as_str() != USER_EVENT_METRICS_LISTENER)
        .cloned()
        .collect();
    if global {
        out.push(USER_EVENT_METRICS_LISTENER.to_owned());
    }
    out
}

/// One `EventListenerTransaction` per enlisting listener among a realm's `listeners`.
fn listener_transactions(listeners: &[String]) -> impl Iterator<Item = (&'static str, Phase)> + '_ {
    listeners
        .iter()
        .filter(|l| ENLISTING_LISTENERS.contains(&l.as_str()))
        .map(|_| ("EventListenerTransaction", Phase::AfterCompletion))
}

/// The transactions of a [`Job`]'s session: its `JtaTransactionWrapper`, the realm cache that resolves the job's realm,
/// and for an error event the realm's listeners (`listeners`, its event listener ids).
fn job_transactions(listeners: Option<&[String]>) -> Vec<(&'static str, Phase)> {
    let mut out = vec![("JtaTransactionWrapper", Phase::Main)];
    out.extend(Enlisting::RealmCache.transactions());
    out.extend(listeners.into_iter().flat_map(listener_transactions));
    out
}

/// `DefaultKeycloakTransactionManager.commit` as a child of `parent`, around one `<SimpleName>.commit` per enlisted
/// transaction in the order of their lists; `nested` is the job a transaction runs from its commit (the
/// persistent-session writer under `DefaultInfinispanTransactionProvider.commit`), with the attribute it sets there.
fn export_commit(
    provider: &SdkTracerProvider,
    parent: &Context,
    enlisted: &[(&'static str, Phase)],
    nested: Option<(&'static str, Option<KeyValue>, &[(&'static str, Phase)])>,
    logged: &[Logged],
    at: std::time::SystemTime,
) {
    let mut ordered = enlisted.to_vec();
    ordered.sort_by_key(|(_, phase)| *phase);
    // Every record of one session drew the same manager span ([`session_commit_log_mdc`]).
    let mut manager = with_span_id(logged.first().map(|l| l.ids.manager), || {
        transaction_span(
            provider,
            "DefaultKeycloakTransactionManager",
            "commit",
            parent,
            at,
        )
    });
    let inner = Context::new().with_remote_span_context(manager.span_context().clone());
    let mut listeners = 0;
    for (class, _) in &ordered {
        // A `jboss-logging` record's span takes the id the record drew ([`CommitIds`]).
        let preset = (*class == "EventListenerTransaction")
            .then(|| {
                listeners += 1;
                logged
                    .iter()
                    .find(|l| l.nth == listeners - 1)
                    .map(|l| l.ids.listener)
            })
            .flatten();
        let mut span = with_span_id(preset, || {
            transaction_span(provider, class, "commit", &inner, at)
        });
        if let Some((runs_it, attribute, job)) = &nested
            && runs_it == class
        {
            if let Some(a) = attribute {
                span.set_attribute(a.clone());
            }
            let within = Context::new().with_remote_span_context(span.span_context().clone());
            export_commit(provider, &within, job, None, &[], at);
        }
        span.end_with_timestamp(at);
    }
    manager.end_with_timestamp(at);
}

/// `TracingProvider.trace(tx.getClass(), suffix, ...)`: tracer and span named after the simple class name, with
/// Keycloak's version (`TracingProvider.trace(Class, ...)`, `getTracer(name)`).
fn transaction_span(
    provider: &SdkTracerProvider,
    class: &str,
    suffix: &str,
    parent: &Context,
    at: std::time::SystemTime,
) -> Span {
    tracer(provider, class, VERSION).inner.build_with_context(
        SpanBuilder::from_name(format!("{class}.{suffix}")).with_start_time(at),
        parent,
    )
}

/// `TracingProvider.trace(tx.getClass(), "commit" | "rollback", ...)` for the session's transactions, as children of
/// `parent` (the server span): on commit one `DefaultKeycloakTransactionManager.commit` around a
/// `<SimpleName>.commit` per enlisted transaction ([`export_commit`], with the persistent-session writer's job
/// `session_writes` under the Infinispan transaction's commit); on rollback a `<SimpleName>.rollback` per transaction
/// not enlisted for prepare, with nothing around them (`rollback()` traces no span of its own) and no job.
fn export_transactions(
    provider: &SdkTracerProvider,
    parent: &Context,
    enlisted: &[(&'static str, Phase)],
    outcome: Outcome,
    session_writes: Option<&(Option<String>, bool)>,
    logged: &[Logged],
    at: std::time::SystemTime,
) {
    match outcome {
        Outcome::Commit => {
            let job = match session_writes {
                Some((_, true)) => job_transactions(None),
                _ => vec![("JtaTransactionWrapper", Phase::Main)],
            };
            let nested = session_writes.map(|(realm, _)| {
                (
                    INFINISPAN_TRANSACTION,
                    realm
                        .as_ref()
                        .map(|r| KeyValue::new(attributes::REALM_NAME, r.clone())),
                    job.as_slice(),
                )
            });
            export_commit(provider, parent, enlisted, nested, logged, at);
        }
        Outcome::Rollback => {
            let mut ordered = enlisted.to_vec();
            ordered.sort_by_key(|(_, phase)| *phase);
            for (class, _) in ordered.iter().filter(|(_, p)| *p != Phase::Prepare) {
                transaction_span(provider, class, "rollback", parent, at).end_with_timestamp(at);
            }
        }
    }
}

/// The [`Job::ErrorEvent`] jobs among `writes` (what the handling reported to one span), each a
/// `DefaultKeycloakTransactionManager.commit` of its own session under `parent`, the span current when the event was
/// sent. A job commits whatever becomes of the request's session.
fn export_error_event_jobs(
    provider: &SdkTracerProvider,
    parent: &Context,
    writes: &[&Write],
    realm_listeners: &dyn Fn(&str) -> Option<Vec<String>>,
    at: std::time::SystemTime,
) {
    for w in writes {
        match w {
            Write::Job(Job::ErrorEvent { realm, ids }) => {
                let listeners = realm_listeners(realm);
                let logged = ids.and_then(|ids| {
                    jboss_logging_nth(listeners.as_deref()).map(|nth| Logged { ids, nth })
                });
                export_commit(
                    provider,
                    parent,
                    &job_transactions(listeners.as_deref()),
                    None,
                    logged.as_slice(),
                    at,
                );
            }
            Write::Job(Job::Executor) => export_commit(
                provider,
                parent,
                &[("JtaTransactionWrapper", Phase::Main)],
                None,
                &[],
                at,
            ),
            _ => {}
        }
    }
}

/// `ScheduledTaskRunner.run`: `tracing.trace("ScheduledTaskRunner", <task>.run, ...)` around the task's
/// `runJobInTransaction`, a root span (the timer thread has no current span) with the job session's
/// `DefaultKeycloakTransactionManager.commit` under it, or on failure ERROR status and the job's `.rollback` spans
/// (`ScheduledTaskRunner.java:56-77`), then `OTelTracingProvider.trace`'s `error(e)` for what the task threw: the
/// `exception` event and ERROR status with its message (`tracing_scheduled_task_failed`). The transactions each task's session enlists, from the oracle (2026-11-03,
/// `tracing_scheduled_tasks`): `JtaTransactionWrapper` always; the realm cache for
/// `ClearExpiredClientInitialAccessTokens` (`session.realms()`); the user and authentication session providers for
/// `ClearExpiredUserSessions`.
pub fn trace_scheduled_task(task: &str, thrown: Option<&Throwable>) {
    if !enabled() {
        return;
    }
    export_scheduled_task(sdk(), task, thrown);
}

fn export_scheduled_task(provider: &SdkTracerProvider, task: &str, thrown: Option<&Throwable>) {
    let at = std::time::SystemTime::now();
    let mut enlisted = vec![("JtaTransactionWrapper", Phase::Main)];
    match task {
        "ClearExpiredClientInitialAccessTokens" => {
            enlisted.extend(Enlisting::RealmCache.transactions());
        }
        "ClearExpiredUserSessions" => {
            enlisted.extend(Enlisting::UserSessions.transactions());
            enlisted.push(("SessionEventsSenderTransaction", Phase::AfterCompletion));
        }
        _ => {}
    }
    let mut span = tracer(provider, "ScheduledTaskRunner", VERSION)
        .inner
        .build_with_context(
            SpanBuilder::from_name(format!("{task}.run")).with_start_time(at),
            &Context::new(),
        );
    let within = Context::new().with_remote_span_context(span.span_context().clone());
    if let Some(e) = thrown {
        export_transactions(
            provider,
            &within,
            &enlisted,
            Outcome::Rollback,
            None,
            &[],
            at,
        );
        record_exception(&mut span, e, at);
    } else {
        export_commit(provider, &within, &enlisted, None, &[], at);
    }
    span.end_with_timestamp(at);
}

/// What one run of a timer task did in its job's session, for [`trace_timer_run`].
#[derive(Debug, Default)]
pub struct TimerRun {
    /// `session.getContext().setRealm(realm)` in the job: `kc.realmName` on the run's span (the job session's current
    /// span), the last write winning.
    pub realm_name: Option<String>,
    /// The providers the job's session created besides its `JtaTransactionWrapper` ([`Enlisting`]).
    pub enlisted: Vec<Enlisting>,
    /// The `runJobInTransaction` sessions the run opened in turn, each with the providers it created besides its
    /// `JtaTransactionWrapper`: one `DefaultKeycloakTransactionManager.commit` each under the run's span.
    pub jobs: Vec<Vec<Enlisting>>,
    /// What the run threw out of its job (`None`: it returned).
    pub thrown: Option<Throwable>,
}

/// `ScheduledTaskRunner.run` of a task keyclaw schedules outside [`crate::scheduled`]'s loop (the user storage sync
/// tasks, the workflow step runner and the scheduled workflows): `tracing.trace("ScheduledTaskRunner", <task>.run,
/// ...)` around `runJobInTransaction`, a root span with `kc.realmName` when the job set its realm, and under it the
/// job session's `DefaultKeycloakTransactionManager.commit` (oracle, 2026-11-04, `tracing_user_storage_sync`,
/// `tracing_workflow_runner`). A run that threw has its job's `.rollback` spans, then `OTelTracingProvider.trace`'s
/// `error(e)`: the `exception` event and ERROR status with the exception's message (`tracing_scheduled_task_failed`).
pub fn trace_timer_run(task: &str, run: &TimerRun) {
    trace_timer_run_with(task, run, &TimerSpans::default());
}

/// The spans the job of a timer run traced itself (`tracing.startSpan` in code the run's job called, such as the
/// `LDAPOperationManager.execute` spans of an LDAP sync), collected by [`collect_timer_spans`].
#[derive(Debug, Default)]
pub struct TimerSpans(Vec<Report>);

/// Runs a timer job's `work` with the spans it traces collected, not dropped as outside a traced request
/// ([`trace_span`], [`start_span_async`]): for [`trace_timer_run_with`].
pub async fn collect_timer_spans<F: std::future::Future>(work: F) -> (F::Output, TimerSpans) {
    let work = Box::pin(work);
    let (out, reported) = REPORTED
        .scope(std::cell::RefCell::new(Vec::new()), async {
            let out = work.await;
            (out, REPORTED.with(|r| r.take()))
        })
        .await;
    (out, TimerSpans(reported))
}

/// [`trace_timer_run`] with the spans the job traced, children of the run's span beside its commits (oracle,
/// 2026-11-20, `tracing_ldap_sync`).
pub fn trace_timer_run_with(task: &str, run: &TimerRun, spans: &TimerSpans) {
    if !enabled() {
        return;
    }
    export_timer_run(sdk(), task, run, spans);
}

fn export_timer_run(provider: &SdkTracerProvider, task: &str, run: &TimerRun, spans: &TimerSpans) {
    let at = std::time::SystemTime::now();
    let session = |providers: &[Enlisting]| {
        let mut enlisted = vec![("JtaTransactionWrapper", Phase::Main)];
        for e in providers {
            for t in e.transactions() {
                if !enlisted.contains(t) {
                    enlisted.push(*t);
                }
            }
        }
        enlisted
    };
    let enlisted = session(&run.enlisted);
    let mut builder = SpanBuilder::from_name(format!("{task}.run")).with_start_time(at);
    if let Some(realm) = &run.realm_name {
        builder =
            builder.with_attributes(vec![KeyValue::new(attributes::REALM_NAME, realm.clone())]);
    }
    let mut span = tracer(provider, "ScheduledTaskRunner", VERSION)
        .inner
        .build_with_context(builder, &Context::new());
    let within = Context::new().with_remote_span_context(span.span_context().clone());
    let traced: Vec<&Write> = spans.0.iter().map(|r| &r.what).collect();
    export_traced(provider, &within, &traced, at);
    for job in &run.jobs {
        export_commit(provider, &within, &session(job), None, &[], at);
    }
    match &run.thrown {
        None => export_commit(provider, &within, &enlisted, None, &[], at),
        Some(e) => {
            export_transactions(
                provider,
                &within,
                &enlisted,
                Outcome::Rollback,
                None,
                &[],
                at,
            );
            record_exception(&mut span, e, at);
        }
    }
    span.end_with_timestamp(at);
}

/// `OTelTracingProvider.error(exception)` on `span`: the `exception` event with the semantic-convention attributes and
/// ERROR status with the exception's message.
fn record_exception(span: &mut Span, e: &Throwable, at: std::time::SystemTime) {
    span.add_event_with_timestamp(
        "exception",
        at,
        vec![
            KeyValue::new("exception.escaped", true),
            KeyValue::new("exception.message", e.message.clone()),
            KeyValue::new("exception.type", e.class.clone()),
            KeyValue::new("exception.stacktrace", e.stack_trace.clone()),
        ],
    );
    span.set_status(Status::error(e.message.clone()));
}

/// `server.address` and `server.port` of a request's `Host` header (a bracketed IPv6 literal keeps its brackets).
fn server_address(host: &str) -> Vec<KeyValue> {
    let (name, port) = match host.rsplit_once(':') {
        Some((n, p)) if !n.ends_with(']') || host.starts_with('[') => {
            (n.to_owned(), p.parse::<i64>().ok())
        }
        _ => (host.to_owned(), None),
    };
    let mut attributes = vec![KeyValue::new("server.address", name)];
    if let Some(port) = port {
        attributes.push(KeyValue::new("server.port", port));
    }
    attributes
}

/// How the management interface's Vert.x router took a request, which decides its server span (oracle
/// 2026-11-13, `tracing_management_requests{,_health}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementSpan {
    /// A non-application route (Prometheus, SmallRye Health): `suppress-non-application-uris` opens no span.
    Suppressed,
    /// A route matched: the span is `<METHOD> <route>` with `http.route` (`/` for the interface's root, `/*` for the
    /// path filter's route that a path no other route takes passes through before the router's 404).
    Route(&'static str),
    /// Answered before any route (the path filter's rejection, or the router's failure without the filter): `<METHOD>`
    /// with no `http.route`.
    Unrouted,
    /// A path Vert.x cannot normalise (a malformed escape), failed before routing: as `Unrouted`, without `url.path`.
    Malformed,
}

/// The span's `url.path`: the request target's path as `java.net.URI` parses it, where a target opening with `//`
/// names an authority, so `//openapi/ui/` has the path `/ui/` and `//openapi` none (oracle
/// `tracing_management_openapi_relative_path`).
pub(crate) fn uri_path(path: &str) -> &str {
    match path.strip_prefix("//") {
        Some(rest) => rest.find('/').map_or("", |at| &rest[at..]),
        None => path,
    }
}

/// A request to the management interface as its Vert.x server span records it: captured when it
/// arrives, exported with its answer unless a non-application route took it. No resource methods run here, and
/// nothing logs inside it, so the span is built at the end.
#[derive(Debug)]
pub struct ManagementTrace {
    started: std::time::SystemTime,
    method: String,
    url_path: String,
    query: Option<String>,
    host: Option<String>,
    peer: Option<String>,
    scheme: &'static str,
}

impl ManagementTrace {
    /// The request's trace when `tracing-enabled`, else `None`; `scheme` is the interface's.
    pub fn capture(
        request: &crate::http1::Request,
        scheme: &'static str,
    ) -> Option<ManagementTrace> {
        if !enabled() {
            return None;
        }
        Some(ManagementTrace {
            started: std::time::SystemTime::now(),
            method: request.method.clone(),
            url_path: uri_path(request.path()).to_owned(),
            query: request.target.split_once('?').map(|(_, q)| q.to_owned()),
            host: request.header("host").map(str::to_owned),
            peer: request.remote_host(),
            scheme,
        })
    }

    /// `DropTargetsSampler.shouldSample` (`suppress-non-application-uris`): the span is dropped when its `url.path`,
    /// with `?` and the query when there is one, is one of `targets`, one trailing `/` aside (oracle
    /// `tracing_management_openapi_relative_path`: `/openapi/` dropped, `/openapi?format=json` traced).
    pub fn dropped(&self, targets: &[&str]) -> bool {
        let target = match &self.query {
            Some(query) => format!("{}?{query}", self.url_path),
            None => self.url_path.clone(),
        };
        !target.is_empty()
            && (targets.contains(&target.as_str())
                || target
                    .strip_suffix('/')
                    .is_some_and(|t| targets.contains(&t)))
    }

    /// Exports the server span for how the router took the request, and hands it, when sampled, to the metrics as
    /// the span current while the Vert.x binder records the request (its exemplars).
    pub fn finish(self, taken: ManagementSpan, response: &crate::http1::Response) {
        let span = self.export(sdk(), taken, response);
        crate::metrics::server_span_finished(
            span.filter(SpanContext::is_sampled)
                .map(|c| (c.trace_id().to_string(), c.span_id().to_string())),
        );
    }

    fn export(
        self,
        provider: &SdkTracerProvider,
        taken: ManagementSpan,
        response: &crate::http1::Response,
    ) -> Option<SpanContext> {
        let route = match taken {
            ManagementSpan::Suppressed => return None,
            ManagementSpan::Route(route) => Some(route),
            ManagementSpan::Unrouted | ManagementSpan::Malformed => None,
        };
        let mut attributes = vec![KeyValue::new("http.request.method", self.method.clone())];
        if let Some(route) = route {
            attributes.push(KeyValue::new("http.route", route));
        }
        if taken != ManagementSpan::Malformed {
            attributes.push(KeyValue::new("url.path", self.url_path.clone()));
        }
        // Decoded as the main interface's (`RequestTrace::export`; oracle: `/openapi?format=json`).
        if let Some(query) = &self.query {
            attributes.push(KeyValue::new(
                "url.query",
                crate::realm::http::percent_decode(query),
            ));
        }
        attributes.push(KeyValue::new("url.scheme", self.scheme));
        attributes.push(KeyValue::new(
            "http.response.status_code",
            i64::from(response.status),
        ));
        if let Some(peer) = &self.peer {
            attributes.push(KeyValue::new("client.address", peer.clone()));
        }
        if let Some(host) = &self.host {
            attributes.extend(server_address(host));
        }
        if let Some(length) = response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok())
        {
            attributes.push(KeyValue::new("http.response.body.size", length));
        }
        // HTTP semantic conventions: a server error's `error.type` is its status code.
        if response.status >= 500 {
            attributes.push(KeyValue::new("error.type", response.status.to_string()));
        }
        let mut span = open_server_span(provider, &self.method, self.started);
        if let Some(route) = route {
            span.update_name(format!("{} {route}", self.method));
        }
        span.set_attributes(attributes);
        if response.status >= 500 {
            span.set_status(Status::error(""));
        }
        let context = span.span_context().clone();
        span.end();
        Some(context)
    }
}

/// A request to the main interface as its server span records it, captured before the router takes the request
/// ([`RequestTrace::capture`]) and finished with its answer ([`RequestTrace::finish`]).
#[derive(Debug)]
pub struct RequestTrace {
    started: std::time::SystemTime,
    method: String,
    /// The path below `http-relative-path`, which the resources match.
    path: String,
    /// The path as sent (`url.path`) and the query (`url.query`).
    url_path: String,
    query: Option<String>,
    host: Option<String>,
    user_agent: Option<String>,
    peer: Option<String>,
    scheme: &'static str,
    /// What the resources' matching depends on besides the path (`AccountLoader`'s content negotiation).
    accept: Option<String>,
    content_type: Option<String>,
    /// `http.request.body.size`, for a request with a body.
    body_size: usize,
    /// What the handling reported to its spans ([`traced`]).
    reported: Vec<Report>,
    /// The server span, opened when the request arrives so that the records the handling logs carry its trace context
    /// ([`live_mdc`]); named and given its attributes when the request ends ([`RequestTrace::finish`]). `None` builds
    /// it at export (tests).
    server: Option<Span>,
    /// The id of the answering resource method's span, which the records logged during the handling name
    /// ([`answering_mdc`]), drawn by [`traced`] when a route will match ([`RequestTrace::routed`]); the route's last
    /// span takes it at export.
    answering: Option<SpanId>,
}

impl RequestTrace {
    /// The request's trace when `tracing-enabled` makes the provider `OTelTracingProvider`, else `None`.
    pub fn capture(request: &crate::http1::Request) -> Option<RequestTrace> {
        if !enabled() {
            return None;
        }
        let path = request.path();
        let below = path
            .strip_prefix(crate::hostname::root_path())
            .unwrap_or(path);
        Some(
            RequestTrace {
                started: std::time::SystemTime::now(),
                method: request.method.clone(),
                path: if below.is_empty() {
                    "/".into()
                } else {
                    below.to_owned()
                },
                url_path: path.to_owned(),
                query: request.target.split_once('?').map(|(_, q)| q.to_owned()),
                host: request.header("host").map(str::to_owned),
                user_agent: request.header("user-agent").map(str::to_owned),
                peer: request.remote_host(),
                scheme: crate::hostname::current_scheme(),
                accept: request.header("accept").map(str::to_owned),
                content_type: request.header("content-type").map(str::to_owned),
                body_size: request.body.len(),
                reported: Vec::new(),
                server: None,
                answering: None,
            }
            .opened(sdk()),
        )
    }

    /// Whether a resource method will answer the request, judged before it is handled: the route of
    /// [`crate::metrics::main_route`] for a provisional `200`. The answer's status and `thrown_by` only end a route
    /// early, at a locator that threw (`uri_template::throws`, the only reader of them and of the realm lookup), so a
    /// route matched here is matched at export too, and the drawn [`RequestTrace::answering`] id is always exported.
    fn routed(&self) -> bool {
        crate::metrics::main_route(
            &self.method,
            &self.path,
            self.accept.as_deref(),
            self.content_type.as_deref(),
            &crate::http1::Response::new(200),
            &|_| true,
        )
        .is_some_and(|r| !r.invoked.is_empty())
    }

    /// The trace with its server span opened on `provider` (kind `SERVER`, started when the request arrived; Vert.x's
    /// span exists before the request is routed, and its sampling decision with it).
    fn opened(mut self, provider: &SdkTracerProvider) -> RequestTrace {
        self.server = Some(open_server_span(provider, &self.method, self.started));
        self
    }

    /// Exports the request's spans on the server's tracer provider: the Vert.x server span and the resource methods'.
    /// The server span, when sampled, is handed to the metrics as the span current while the Vert.x binder records
    /// the request ([`crate::metrics::server_span_finished`], the exemplars).
    pub fn finish(self, response: &crate::http1::Response) {
        crate::metrics::server_span_finished(
            self.server
                .as_ref()
                .map(|s| s.span_context().clone())
                .filter(SpanContext::is_sampled)
                .map(|c| (c.trace_id().to_string(), c.span_id().to_string())),
        );
        self.export(sdk(), response, &|name| {
            crate::realm::realm(name).map(|r| with_global_listeners(&r.rows.events_listeners))
        });
    }

    /// The server span `<METHOD> <http.route>` (kind `SERVER`, Quarkus's HTTP semantic-convention attributes, with the
    /// resource method's `code.function`/`code.namespace`), and as its children one span per JAX-RS method that ran
    /// (`KeycloakTracingCustomizer.StartHandler`): `<SimpleName>.<method>`, `code.function`, `code.namespace`, and the
    /// `kc.*` attributes of [`route_attributes`] and of what the handling reported ([`Report`]: on the first span of
    /// its class, else on the last span, else on the server span when no method ran). The route and the methods are the ones upstream's resources match
    /// (`crate::metrics::main_route`); a request no resource matches is the route `/` with no method spans (oracle,
    /// 2026-11-03: `GET /no/such/resource` exports `GET /`). Under the server span too, the session's transaction spans
    /// ([`session_transactions`]). `realm_listeners` answers a realm's event listener ids, `None` for no such realm.
    fn export(
        mut self,
        provider: &SdkTracerProvider,
        response: &crate::http1::Response,
        realm_listeners: &dyn Fn(&str) -> Option<Vec<String>>,
    ) {
        let realm_exists = &|name: &str| realm_listeners(name).is_some();
        let route = crate::metrics::main_route(
            &self.method,
            &self.path,
            self.accept.as_deref(),
            self.content_type.as_deref(),
            response,
            realm_exists,
        );
        // Quarkus's route is the template with its trailing `/` trimmed (`/realms/{realm}/protocol/{protocol}/token`
        // for the method path `/token/`), else the resources' root route.
        let template = route
            .as_ref()
            .map(|r| r.template.trim_end_matches('/'))
            .filter(|t| !t.is_empty())
            .unwrap_or("/")
            .to_owned();
        let methods = route.map(|r| r.invoked).unwrap_or_default();
        let ended = std::time::SystemTime::now();
        // The `{realm}` path parameter, when such a realm exists: under `/realms/` and `/admin/realms/`.
        let realm = self
            .path
            .strip_prefix("/realms/")
            .or_else(|| self.path.strip_prefix("/admin/realms/"))
            .and_then(|r| r.split('/').next())
            .map(crate::realm::http::percent_decode)
            .filter(|r| realm_exists(r));
        let mut attributes = vec![
            KeyValue::new("http.request.method", self.method.clone()),
            KeyValue::new("http.route", template.clone()),
            KeyValue::new("url.path", self.url_path.clone()),
            KeyValue::new("url.scheme", self.scheme),
            KeyValue::new("http.response.status_code", i64::from(response.status)),
        ];
        // The query decoded as `java.net.URI.getQuery` does (`%XX` escapes, `+` kept; oracle, 2026-11-03,
        // `tracing_context_code_flow`: `redirect_uri=http://127.0.0.1:8500/callback` for `http%3A%2F%2F...`).
        if let Some(q) = &self.query {
            attributes.push(KeyValue::new(
                "url.query",
                crate::realm::http::percent_decode(q),
            ));
        }
        if let Some(peer) = &self.peer {
            attributes.push(KeyValue::new("client.address", peer.clone()));
        }
        if let Some(host) = &self.host {
            attributes.extend(server_address(host));
        }
        if self.body_size > 0 {
            attributes.push(KeyValue::new(
                "http.request.body.size",
                self.body_size as i64,
            ));
        }
        if let Some(ua) = &self.user_agent {
            attributes.push(KeyValue::new("user_agent.original", ua.clone()));
        }
        // The answer's `Content-Length`: `int 0` for a theme resource's bare 404, absent for a 204 without one (oracle,
        // 2026-11-03, `tracing_context_refresh`'s logout).
        if let Some(length) = response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<i64>().ok())
        {
            attributes.push(KeyValue::new("http.response.body.size", length));
        }
        if let Some(last) = methods.last().filter(|m| !m.locator) {
            attributes.push(KeyValue::new("code.function", last.method));
            attributes.push(KeyValue::new("code.namespace", last.class));
        }
        // Each report's span: `None` is the server span (no resource method ran, so the Vert.x span was current).
        let simple = |m: &crate::metrics::Invoked| m.class.rsplit('.').next().unwrap_or(m.class);
        let target = |r: &Report| -> Option<usize> {
            r.at.and_then(|class| methods.iter().position(|m| simple(m) == class))
                .or_else(|| methods.len().checked_sub(1))
        };
        // A context session write that a located write of the same value claims ([`Write::ContextSession`]).
        let claimed = |a: &KeyValue| {
            self.reported.iter().any(|r| {
                r.at.is_some() && matches!(&r.what, Write::Attribute(b) if b.key == a.key && b.value == a.value)
            })
        };
        let mut writes: Vec<Vec<&Write>> = (0..=methods.len()).map(|_| Vec::new()).collect();
        for r in &self.reported {
            if let Write::ContextSession(a) = &r.what
                && claimed(a)
            {
                continue;
            }
            writes[target(r).map_or(methods.len(), |i| i)].push(&r.what);
        }
        let apply = |span: &mut Span, base: Vec<KeyValue>, writes: &[&Write]| {
            let mut attributes = base;
            for w in writes {
                if let Write::Attribute(a) | Write::TransientSession(a) | Write::ContextSession(a) =
                    w
                {
                    set_attribute(&mut attributes, a.clone());
                }
            }
            span.set_attributes(attributes);
            for w in writes {
                if let Write::Event {
                    name,
                    time,
                    attributes,
                    error,
                } = w
                {
                    span.add_event_with_timestamp(name.clone(), *time, attributes.clone());
                    if *error {
                        span.set_status(Status::error(""));
                    }
                }
            }
        };
        let mut server = self
            .server
            .take()
            .unwrap_or_else(|| open_server_span(provider, &self.method, self.started));
        server.update_name(format!("{} {template}", self.method));
        apply(&mut server, attributes, &writes[methods.len()]);
        if response.status >= 500 {
            server.set_status(Status::error(""));
        }
        let parent = Context::new().with_remote_span_context(server.span_context().clone());
        let customizer = tracer(provider, CUSTOMIZER_TRACER, VERSION);
        // The session `AdminRoot` authenticated, which `RealmsAdminResource` sets again.
        let admin_session = methods
            .iter()
            .position(|m| simple(m) == "AdminRoot")
            .and_then(|i| {
                writes[i].iter().rev().find_map(|w| match w {
                    Write::Attribute(a) if a.key.as_str() == attributes::SESSION_ID => {
                        Some(a.clone())
                    }
                    _ => None,
                })
            });
        for (i, m) in methods.iter().enumerate() {
            let mut attributes = vec![
                KeyValue::new("code.function", m.method),
                KeyValue::new("code.namespace", m.class),
            ];
            attributes.extend(route_attributes(
                m,
                realm.as_deref(),
                admin_session.as_ref(),
            ));
            // The last span of the route is the one current while the handling logged ([`answering_mdc`]).
            let preset = self.answering.filter(|_| i + 1 == methods.len());
            let mut span = with_span_id(preset, || {
                customizer.inner.build_with_context(
                    SpanBuilder::from_name(format!("{}.{}", simple(m), m.method))
                        .with_start_time(self.started),
                    &parent,
                )
            });
            apply(&mut span, attributes, &writes[i]);
            // The error events this method sent commit their jobs under its span.
            let within = Context::new().with_remote_span_context(span.span_context().clone());
            export_error_event_jobs(provider, &within, &writes[i], realm_listeners, ended);
            export_traced(provider, &within, &writes[i], ended);
            span.end_with_timestamp(ended);
        }
        export_error_event_jobs(
            provider,
            &parent,
            &writes[methods.len()],
            realm_listeners,
            ended,
        );
        export_traced(provider, &parent, &writes[methods.len()], ended);
        let realm_param = |prefix: &str| {
            self.path
                .strip_prefix(prefix)
                .and_then(|r| r.split('/').next())
                .map(crate::realm::http::percent_decode)
        };
        let listeners = realm_param("/realms/").as_deref().and_then(realm_listeners);
        let admin_listeners = realm_param("/admin/realms/")
            .as_deref()
            .and_then(realm_listeners);
        let reported: Vec<Enlisting> = self
            .reported
            .iter()
            .filter_map(|r| match r.what {
                Write::Enlist(p) => Some(p),
                _ => None,
            })
            .collect();
        // One job commits all of the session's writes: the realm of the first that names one, else the request's;
        // the realm cache once one of them resolves it.
        let session_writes = self
            .reported
            .iter()
            .filter_map(|r| match &r.what {
                Write::Job(Job::SessionWrites {
                    realm,
                    resolves_realm,
                }) => Some((realm, *resolves_realm)),
                _ => None,
            })
            .reduce(|(a, x), (b, y)| (if a.is_some() { a } else { b }, x || y))
            .map(|(realm, resolves)| {
                let realm = realm
                    .clone()
                    .or_else(|| realm_param("/realms/").or_else(|| realm_param("/admin/realms/")));
                (realm, resolves)
            });
        let (mut enlisted, outcome, mut groups) = session_transactions(
            &methods,
            listeners.as_deref(),
            admin_listeners.as_deref(),
            &reported,
        );
        for r in &self.reported {
            if let Write::EventBuilder(name) = &r.what
                && let Some(l) = realm_listeners(name)
            {
                enlisted.extend(listener_transactions(&l));
                groups.push((Builder::Event, l));
            }
        }
        // A user event record's `jboss-logging` transaction is the first event builder's that has one, an admin event
        // record's the admin builder's.
        let logged: Vec<Logged> = self
            .reported
            .iter()
            .filter_map(|r| match r.what {
                Write::SessionLog(ids) => Some((ids, Builder::Event)),
                Write::AdminLog(ids) => Some((ids, Builder::Admin)),
                _ => None,
            })
            .filter_map(|(ids, kind)| {
                jboss_logging_nth_of(&groups, kind).map(|nth| Logged { ids, nth })
            })
            .collect();
        export_transactions(
            provider,
            &parent,
            &enlisted,
            outcome,
            session_writes.as_ref(),
            &logged,
            ended,
        );
        server.end_with_timestamp(ended);
    }
}

/// A `Throwable` recorded on a span: `OTelTracingProvider.error(exception)`.
#[derive(Debug, Clone, PartialEq)]
pub struct Throwable {
    /// `getClass().getCanonicalName()`, e.g. `java.lang.RuntimeException`.
    pub class: String,
    /// `getMessage()`.
    pub message: String,
    /// `ExceptionUtils.getStackTrace(exception)`: the `toString()` line, then the frames keyclaw has (none for a
    /// failure it models rather than throws).
    pub stack_trace: String,
}

impl Throwable {
    pub fn new(class: &str, message: &str) -> Throwable {
        Throwable {
            class: class.to_owned(),
            message: message.to_owned(),
            stack_trace: format!("{class}: {message}\n"),
        }
    }
}

/// One `KeycloakSession`'s `OTelTracingProvider`.
#[derive(Debug)]
pub struct Session {
    provider: SdkTracerProvider,
    /// The resource method's span (`KeycloakTracingCustomizer`), the parent of the first opened span.
    base: Option<Span>,
    /// The spans opened with `startSpan` and not ended yet, innermost last (the provider's `scopes`).
    scopes: Vec<Span>,
}

impl Session {
    /// A session on the server's tracer provider, with no span open.
    pub fn new() -> Session {
        Session::with_provider(sdk().clone())
    }

    pub fn with_provider(provider: SdkTracerProvider) -> Session {
        Session {
            provider,
            base: None,
            scopes: Vec::new(),
        }
    }

    /// `KeycloakTracingCustomizer.StartHandler` for the JAX-RS resource method `method` of the class named
    /// `class_name`: a span `<SimpleName>.<method>` with `code.function` and `code.namespace`, current from then on.
    pub fn resource_method(mut self, class_name: &str, method: &str) -> Session {
        let simple = class_name.rsplit('.').next().unwrap_or(class_name);
        let t = tracer(&self.provider, CUSTOMIZER_TRACER, VERSION);
        let builder = SpanBuilder::from_name(format!("{simple}.{method}")).with_attributes([
            KeyValue::new("code.function", method.to_owned()),
            KeyValue::new("code.namespace", class_name.to_owned()),
        ]);
        self.base = Some(t.inner.build_with_context(builder, &Context::new()));
        self
    }

    /// `KeycloakTracingCustomizer.EndHandler`: the resource method's span ends.
    pub fn finish(mut self) {
        if let Some(mut span) = self.base.take() {
            span.end();
        }
    }

    /// `getTracer(name, scopeVersion)`.
    pub fn tracer(&self, name: &str, version: &str) -> Tracer {
        tracer(&self.provider, name, version)
    }

    /// `getCurrentSpan()`: the innermost open span, else the resource method's; `None` is OpenTelemetry's invalid
    /// span.
    pub fn current_span(&self) -> Option<&Span> {
        self.scopes.last().or(self.base.as_ref())
    }

    fn current_span_mut(&mut self) -> Option<&mut Span> {
        match self.scopes.last_mut() {
            Some(s) => Some(s),
            None => self.base.as_mut(),
        }
    }

    /// The span context of `getCurrentSpan()` (OpenTelemetry's invalid context when there is none).
    pub fn current_context(&self) -> SpanContext {
        self.current_span()
            .map_or_else(SpanContext::empty_context, |s| s.span_context().clone())
    }

    /// `ReadableSpan.toSpanData()` of the open span with this context, `None` once it has ended.
    pub fn span_data(&self, context: &SpanContext) -> Option<SpanData> {
        self.scopes
            .iter()
            .chain(self.base.as_ref())
            .find(|s| s.span_context() == context)
            .and_then(Span::exported_data)
    }

    /// `Span.isRecording()` of the span with this context: open and sampled for recording.
    pub fn is_recording(&self, context: &SpanContext) -> bool {
        self.scopes
            .iter()
            .chain(self.base.as_ref())
            .any(|s| s.span_context() == context && s.is_recording())
    }

    /// `startSpan(tracerName, spanName)`: a child of the current span, current from then on.
    pub fn start_span(&mut self, tracer_name: &str, span_name: &str) -> SpanContext {
        let t = self.tracer(tracer_name, VERSION);
        let parent = Context::new().with_remote_span_context(self.current_context());
        let span = t
            .inner
            .build_with_context(SpanBuilder::from_name(span_name.to_owned()), &parent);
        let context = span.span_context().clone();
        crate::logging::log_lazy(Level::Debug, CATEGORY, "executor-thread-1", 1, || {
            format!("Start span '{span_name}' (spanId: '{}')", context.span_id())
        });
        self.scopes.push(span);
        context
    }

    /// `startSpan(tracerClass, spanSuffix)`: tracer named after the class (`getName()`), span after its simple name.
    pub fn start_span_of_class(&mut self, class_name: &str, suffix: &str) -> SpanContext {
        let simple = class_name.rsplit(['.', '$']).next().unwrap_or(class_name);
        self.start_span(class_name, &format!("{simple}.{suffix}"))
    }

    /// `endSpan()`: the current span ends and its parent is current again.
    pub fn end_span(&mut self) {
        let Some(mut span) = self.scopes.pop() else {
            crate::logging::log_lazy(Level::Info, CATEGORY, "executor-thread-1", 1, || {
                "All spans during tracing already ended. Verify that 'TracingProvider.endSpan()' method was not \
                 executed multiple times in the span hierarchy."
                    .to_owned()
            });
            return;
        };
        crate::logging::log_lazy(Level::Debug, CATEGORY, "executor-thread-1", 1, || {
            let name = span
                .exported_data()
                .map_or_else(|| "unknown".to_owned(), |d| d.name.into_owned());
            format!(
                "End span '{name}' (spanId: '{}')",
                span.span_context().span_id()
            )
        });
        span.end();
    }

    /// `error(exception)`: an `exception` event with the semantic-convention attributes, status `ERROR`.
    pub fn error(&mut self, exception: &Throwable) {
        let Some(span) = self.current_span_mut() else {
            return;
        };
        span.add_event(
            "exception",
            vec![
                KeyValue::new("exception.escaped", true),
                KeyValue::new("exception.message", exception.message.clone()),
                KeyValue::new("exception.type", exception.class.clone()),
                KeyValue::new("exception.stacktrace", exception.stack_trace.clone()),
            ],
        );
        span.set_status(Status::error(exception.message.clone()));
    }

    /// `trace(tracerClass, spanSuffix, execution)`: tracer and span named after the class's simple name; a failure
    /// of `execution` is recorded with [`Session::error`] and passed on, and the span always ends.
    pub fn trace<T, E>(
        &mut self,
        class_name: &str,
        suffix: &str,
        thrown: impl Fn(&E) -> Throwable,
        execution: impl FnOnce(&mut Session, SpanContext) -> Result<T, E>,
    ) -> Result<T, E> {
        let simple = class_name
            .rsplit(['.', '$'])
            .next()
            .unwrap_or(class_name)
            .to_owned();
        self.start_span(&simple, &format!("{simple}.{suffix}"));
        let current = self.current_context();
        let result = execution(self, current);
        if let Err(e) = &result {
            self.error(&thrown(e));
        }
        self.end_span();
        result
    }

    /// `validateAllSpansEnded()`: no span opened with `startSpan` is still open (a WARN otherwise).
    pub fn validate_all_spans_ended(&self) -> bool {
        let all_ended = self.scopes.is_empty();
        if !all_ended {
            crate::logging::log_lazy(Level::Warn, CATEGORY, "executor-thread-1", 1, || {
                "Some spans during tracing were not ended. It may lead to memory leaks and incorrect scoping. Check \
                 the hierarchy of nested spans."
                    .to_owned()
            });
        }
        all_ended
    }
}

impl Default for Session {
    fn default() -> Session {
        Session::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_failures_follow_the_oracle() {
        use EndpointFailure::*;
        for (endpoint, want) in [
            ("http://localhost:4317", None),
            ("https://h.example.com:443/x", None),
            ("http://127.0.0.1:80", None),
            ("http://[::1]:4317", None),
            ("http://u:p@host/", None),
            ("http://host:", None),
            (" http://host ", None),
            ("HTTP://HOST", Some(Scheme)),
            ("file:/x", Some(Scheme)),
            ("jar:http://h/x!/", Some(Scheme)),
            ("http:///x", Some(Host)),
            ("http:host", Some(Host)),
            ("http://exa_mple.com", Some(Host)),
            ("http://host:-1", Some(Host)),
            ("http://a@b@c/", Some(Host)),
            ("http://höst/", Some(Host)),
            ("http://-host-/", Some(Host)),
            ("http://host:99999", Some(Port)),
        ] {
            assert_eq!(otlp_endpoint_failure(endpoint), want, "{endpoint}");
        }
    }

    #[test]
    fn management_url_path_and_drop_targets_follow_the_oracle() {
        assert_eq!(uri_path("/openapi"), "/openapi");
        assert_eq!(uri_path("//openapi/ui/"), "/ui/");
        assert_eq!(uri_path("//openapi"), "");
        assert_eq!(uri_path("///x"), "/x");
        let trace = |path: &str, query: Option<&str>| ManagementTrace {
            started: std::time::SystemTime::now(),
            method: "GET".into(),
            url_path: uri_path(path).into(),
            query: query.map(Into::into),
            host: None,
            peer: None,
            scheme: "http",
        };
        let targets = &["/openapi", "/openapi/ui"];
        for (path, query, dropped) in [
            ("/openapi", None, true),
            ("/openapi/", None, true),
            ("/openapi/ui", None, true),
            ("/openapi/ui/", None, true),
            ("/openapi", Some("format=json"), false),
            ("/openapi", Some(""), false),
            ("/openapi.json", None, false),
            ("/openapi/ui/index.html", None, false),
            ("//openapi", None, false),
            ("//openapi/ui/", None, false),
        ] {
            assert_eq!(
                trace(path, query).dropped(targets),
                dropped,
                "{path} {query:?}"
            );
        }
    }

    #[test]
    fn durations_follow_opentelemetry_s_parser() {
        let msg = |v: &str| otel_duration_failure("n", v).map(|(m, _)| m);
        for ok in ["60s", "5", "100ms", "2m", "1h", "3d", "7ns", "4us"] {
            assert_eq!(msg(ok), None, "{ok}");
        }
        assert_eq!(
            msg("1.5s").as_deref(),
            Some("Invalid duration property n=1.5s. Expected number, found: 1.5")
        );
        assert_eq!(
            msg("1D").as_deref(),
            Some("Invalid duration property n=1D. Invalid duration string, found: D")
        );
        assert!(msg("PT1S").unwrap().ends_with("found: PT1"));
        assert!(msg("1h30m").unwrap().ends_with("found: 1h30"));
    }
    use opentelemetry::trace::{SpanId, TraceFlags};

    #[test]
    fn http_protobuf_posts_to_the_endpoint_path_plus_v1_traces() {
        // Oracle, 2026-11-03: `/collector/` and `/collector/x` answer `/collector/v1/traces`, `/collector/x/v1/traces`.
        assert_eq!(
            http_traces_url("http://h:1/collector/"),
            "http://h:1/collector/v1/traces"
        );
        assert_eq!(
            http_traces_url("http://h:1/collector/x"),
            "http://h:1/collector/x/v1/traces"
        );
        assert_eq!(http_traces_url("http://h:1"), "http://h:1/v1/traces");
        assert!(is_https("HTTPS://h:1") && !is_https("http://h:1"));
    }

    fn session() -> Session {
        Session::with_provider(build(&Config::default())).resource_method(
            "org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProvider",
            "runOnServer",
        )
    }

    fn name(s: &Session) -> String {
        s.span_data(&s.current_context())
            .map(|d| d.name.into_owned())
            .unwrap_or_default()
    }

    fn parent(s: &Session, c: &SpanContext) -> SpanId {
        s.span_data(c).map_or(SpanId::INVALID, |d| d.parent_span_id)
    }

    #[test]
    fn resource_method_span_is_current_with_code_attributes() {
        let s = session();
        let data = s.span_data(&s.current_context()).unwrap();
        assert_eq!(data.name, "RunOnServerRealmResourceProvider.runOnServer");
        let attr = |k: &str| {
            data.attributes
                .iter()
                .find(|kv| kv.key.as_str() == k)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(attr("code.function").as_deref(), Some("runOnServer"));
        assert_eq!(
            attr("code.namespace").as_deref(),
            Some(
                "org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProvider"
            )
        );
        s.finish();
    }

    #[test]
    fn tracers_are_equal_by_name_and_version() {
        let s = session();
        assert_eq!(s.tracer("tracer1", VERSION), s.tracer("tracer1", VERSION));
        assert_ne!(s.tracer("tracer1", VERSION), s.tracer("tracer2", VERSION));
        assert_ne!(s.tracer("tracer1", "25.0.0"), s.tracer("tracer1", "26.0.0"));
    }

    #[test]
    fn started_span_is_current_sampled_and_ends() {
        let mut s = session();
        let base = s.current_context();
        let span = s.start_span("MyTracer", "sameSpan");
        assert_eq!(s.current_context(), span);
        assert_eq!(span.trace_flags(), TraceFlags::SAMPLED);
        assert!(s.is_recording(&span));
        assert_eq!(name(&s), "sameSpan");
        assert_eq!(parent(&s, &span), base.span_id());
        s.end_span();
        assert!(!s.is_recording(&span));
        assert_eq!(s.current_context(), base);
        assert!(s.validate_all_spans_ended());
        s.end_span();
    }

    #[test]
    fn error_records_an_exception_event_and_status() {
        let mut s = session();
        s.start_span("MyTracer", "something");
        s.error(&Throwable::new(
            "java.lang.RuntimeException",
            "something bad happened",
        ));
        let data = s.span_data(&s.current_context()).unwrap();
        assert_eq!(data.status, Status::error("something bad happened"));
        assert_eq!(data.events.len(), 1);
        let event = data.events.iter().next().unwrap();
        assert_eq!(event.name, "exception");
        let attr = |k: &str| {
            event
                .attributes
                .iter()
                .find(|kv| kv.key.as_str() == k)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(attr("exception.escaped").as_deref(), Some("true"));
        assert_eq!(
            attr("exception.type").as_deref(),
            Some("java.lang.RuntimeException")
        );
        assert!(!attr("exception.stacktrace").unwrap_or_default().is_empty());
    }

    #[test]
    fn trace_names_spans_after_the_simple_class_name_and_nests() {
        let mut s = session();
        let r: Result<(), ()> = s.trace(
            "org.keycloak.tests.tracing.TracingProviderTest",
            "test1",
            |_| unreachable!(),
            |s, outer| {
                assert_eq!(name(s), "TracingProviderTest.test1");
                s.trace(
                    "org.keycloak.tests.tracing.TracingProviderTest",
                    "test2",
                    |_| unreachable!(),
                    |s, inner| {
                        assert_eq!(parent(s, &inner), outer.span_id());
                        Ok(())
                    },
                )
            },
        );
        assert!(r.is_ok());
        assert!(s.validate_all_spans_ended());
    }

    #[test]
    fn trace_records_a_failure_and_passes_it_on() {
        let mut s = session();
        let r: Result<(), String> = s.trace(
            "x.TracingProviderTest",
            "errorSpan",
            |e: &String| Throwable::new("java.lang.IllegalStateException", e),
            |_, _| Err("some invalid error".to_owned()),
        );
        assert_eq!(r.unwrap_err(), "some invalid error");
        assert!(s.validate_all_spans_ended());
    }

    #[test]
    fn start_span_of_class_names_the_tracer_after_the_full_name() {
        let mut s = session();
        s.start_span_of_class("org.keycloak.tests.tracing.TracingProviderTest", "test1");
        let data = s.span_data(&s.current_context()).unwrap();
        assert_eq!(data.name, "TracingProviderTest.test1");
        assert_eq!(
            data.instrumentation_scope.name(),
            "org.keycloak.tests.tracing.TracingProviderTest"
        );
        assert!(!s.validate_all_spans_ended());
    }

    #[test]
    fn tracing_headers_are_collected_from_the_options() {
        let config = Config {
            cli: [(
                "kc.tracing-header-Authorization".to_owned(),
                "Bearer x".to_owned(),
            )]
            .into_iter()
            .collect(),
            env: [("KC_TRACING_HEADER_X_TENANT".to_owned(), "t1".to_owned())]
                .into_iter()
                .collect(),
            ..Config::default()
        };
        let h = headers(&config);
        assert!(
            h.contains(&("Authorization".to_owned(), "Bearer x".to_owned())),
            "{h:?}"
        );
    }

    /// An exporter that always fails as a refused connection does.
    #[derive(Debug)]
    struct Refused;

    impl opentelemetry_sdk::trace::SpanExporter for Refused {
        async fn export(&self, _: Vec<SpanData>) -> opentelemetry_sdk::error::OTelSdkResult {
            Err(opentelemetry_sdk::error::OTelSdkError::InternalFailure(
                "Connection refused: localhost/127.0.0.1:4317".into(),
            ))
        }
    }

    #[test]
    fn a_failed_export_is_passed_on() {
        use opentelemetry_sdk::trace::SpanExporter as _;
        let r = block_on(Reported(Refused, Throttle::default()).export(Vec::new()));
        assert!(r.is_err());
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_enabled_provider_exports_to_the_endpoint_without_failing_spans() {
        // Nothing listens on port 1 of localhost: the batch's export fails and is logged, the spans still work.
        let config = Config {
            cli: [
                ("kc.tracing-enabled".to_owned(), "true".to_owned()),
                (
                    "kc.tracing-endpoint".to_owned(),
                    "http://127.0.0.1:1".to_owned(),
                ),
            ]
            .into_iter()
            .collect(),
            ..Config::default()
        };
        let provider = build(&config);
        let mut s = Session::with_provider(provider.clone());
        s.start_span("MyTracer", "exported");
        s.end_span();
        assert!(provider.force_flush().is_err());
    }

    /// An exporter that keeps what it is given.
    #[derive(Debug, Clone, Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<SpanData>>>);

    impl opentelemetry_sdk::trace::SpanExporter for Kept {
        async fn export(&self, batch: Vec<SpanData>) -> opentelemetry_sdk::error::OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }

    fn request_spans(method: &str, target: &str, status: u16, realms: &[&str]) -> Vec<SpanData> {
        request_spans_with(method, target, status, realms, &[], Vec::new())
    }

    fn request_spans_with(
        method: &str,
        target: &str,
        status: u16,
        realms: &[&str],
        headers: &[(&str, &str)],
        reported: Vec<Report>,
    ) -> Vec<SpanData> {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(kept.clone())
            .build();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| *v)
        };
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(p, q)| (p, Some(q.to_owned())));
        let trace = RequestTrace {
            started: std::time::SystemTime::now(),
            method: method.into(),
            path: path.into(),
            url_path: path.into(),
            query,
            host: Some("localhost:8080".into()),
            user_agent: None,
            peer: Some("127.0.0.1".into()),
            scheme: "http",
            accept: header("accept").map(str::to_owned),
            content_type: None,
            body_size: 0,
            reported,
            server: None,
            answering: None,
        };
        let mut response = crate::http1::Response::new(status);
        if status != 204 {
            response.body = b"{}".to_vec();
            response.headers.push(("content-length", "2".into()));
        }
        trace.export(&provider, &response, &|r| {
            realms
                .contains(&r)
                .then(|| vec!["jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        spans
    }

    /// A request's trace as [`RequestTrace::capture`] makes it, its server span opened on `provider`.
    fn opened_trace(provider: &SdkTracerProvider, method: &str, path: &str) -> RequestTrace {
        RequestTrace {
            started: std::time::SystemTime::now(),
            method: method.into(),
            path: path.into(),
            url_path: path.into(),
            query: None,
            host: Some("localhost:8080".into()),
            user_agent: None,
            peer: Some("127.0.0.1".into()),
            scheme: "http",
            accept: None,
            content_type: Some("application/x-www-form-urlencoded".into()),
            body_size: 0,
            reported: Vec::new(),
            server: None,
            answering: None,
        }
        .opened(provider)
    }

    /// a record logged while a sampled request is handled carries the request's trace context, and its
    /// trace id is the exported spans' (oracle, 2026-11-11: the `LOGIN_ERROR` record of a failed password grant names
    /// the trace of `POST /realms/{realm}/protocol/{protocol}/token`); outside the request there is none.
    #[tokio::test]
    async fn a_record_inside_a_traced_request_carries_its_trace_context() {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(kept.clone())
            .build();
        let path = "/realms/master/protocol/openid-connect/token";
        let trace = opened_trace(&provider, "POST", path);
        let (mdc, trace) = traced(trace, async { live_mdc() }).await;
        assert!(live_mdc().is_empty());
        let mut response = crate::http1::Response::new(401);
        response.headers.push(("content-length", "2".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        let server = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .expect("the server span is exported");
        assert_eq!(
            server.name,
            "POST /realms/{realm}/protocol/{protocol}/token"
        );
        let trace_id = format!("{:032x}", server.span_context.trace_id());
        let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["parentId", "sampled", "spanId", "traceId"]);
        assert_eq!(
            entry(&mdc, "parentId"),
            Some(format!("{:016x}", server.span_context.span_id()).as_str())
        );
        assert_eq!(entry(&mdc, "sampled"), Some("true"));
        assert_eq!(entry(&mdc, "traceId"), Some(trace_id.as_str()));
        assert!(spans.len() > 1);
        for s in &spans {
            assert_eq!(format!("{:032x}", s.span_context.trace_id()), trace_id);
        }
    }

    /// a request no resource method answers (an unmatched path, exported as `GET /`) has no route span,
    /// so its records keep naming the server span, as Keycloak's do where the Vert.x span is current; no record names
    /// a span that is never exported.
    #[tokio::test]
    async fn a_record_of_a_request_no_resource_answers_names_the_server_span() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let trace = opened_trace(&provider, "GET", "/no/such/resource");
        let (mdc, trace) = traced(trace, async { live_mdc() }).await;
        trace.export(&provider, &crate::http1::Response::new(404), &|_| None);
        let spans = kept.0.lock().unwrap().clone();
        let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["sampled", "spanId", "traceId"]);
        let (span, _) = span_and_parent(&spans, entry(&mdc, "spanId").unwrap());
        assert_eq!(span.name, "GET /");
        assert_eq!(span.span_kind, opentelemetry::trace::SpanKind::Server);
    }

    /// a record logged while the request's resource method runs (a resource method's own line, an
    /// authenticator's) names the span of the method that answers, `parentId` the server span, as Keycloak's do
    /// (oracle, 2026-11-11: `KC-SERVICES0092` and the browser flow's
    /// `DefaultAuthenticationFlow` lines name `AuthorizationEndpoint.buildGet`, the client authenticators'
    /// `TokenEndpoint.processGrantRequest`; the locators' spans are its siblings).
    /// Every record of the request the same.
    #[tokio::test]
    async fn a_resource_method_record_names_the_answering_method_span() {
        for (method, path, status, answering) in [
            (
                "GET",
                "/realms/master/protocol/openid-connect/auth",
                400,
                "AuthorizationEndpoint.buildGet",
            ),
            (
                "POST",
                "/realms/master/protocol/openid-connect/token",
                401,
                "TokenEndpoint.processGrantRequest",
            ),
        ] {
            let kept = Kept::default();
            let provider = preset_provider(&kept, Sampler::AlwaysOn);
            let trace = opened_trace(&provider, method, path);
            let ((mdc, again), trace) = traced(trace, async { (live_mdc(), live_mdc()) }).await;
            assert_eq!(mdc, again);
            let mut response = crate::http1::Response::new(status);
            response.headers.push(("content-length", "2".into()));
            trace.export(&provider, &response, &|r| {
                (r == "master").then(|| vec!["jboss-logging".to_owned()])
            });
            let spans = kept.0.lock().unwrap().clone();
            let (span, server) = span_and_parent(&spans, entry(&mdc, "spanId").unwrap());
            assert_eq!(span.name, answering, "{path}");
            assert_eq!(
                server,
                format!(
                    "{method} /realms/{{realm}}/protocol/{{protocol}}/{}",
                    path.rsplit('/').next().unwrap()
                )
            );
            assert_eq!(
                Some(format!("{:016x}", span.parent_span_id).as_str()),
                entry(&mdc, "parentId")
            );
            assert_eq!(
                Some(format!("{:032x}", span.span_context.trace_id()).as_str()),
                entry(&mdc, "traceId")
            );
            assert_eq!(entry(&mdc, "sampled"), Some("true"));
            // The locators' spans are the answering method's siblings, with ids of their own.
            let siblings: Vec<&str> = spans
                .iter()
                .filter(|s| s.parent_span_id == span.parent_span_id)
                .map(|s| s.name.as_ref())
                .collect();
            assert!(
                siblings.contains(&"RealmsResource.getProtocol"),
                "{siblings:?}"
            );
        }
    }

    /// an unsampled request's records still carry its ids, with `sampled=false` (oracle, 2026-11-11,
    /// `always_off`: `traceId`, `spanId`, `sampled` and no `parentId`); nothing is exported.
    #[tokio::test]
    async fn an_unsampled_request_s_records_carry_its_ids_with_sampled_false() {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_sampler(Sampler::AlwaysOff)
            .with_simple_exporter(kept.clone())
            .build();
        let trace = opened_trace(&provider, "GET", "/realms/master");
        let (mdc, trace) = traced(trace, async { live_mdc() }).await;
        trace.export(&provider, &crate::http1::Response::new(200), &|_| None);
        assert!(kept.0.lock().unwrap().is_empty());
        let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["sampled", "spanId", "traceId"]);
        assert_eq!(mdc[0].1, "false");
        assert!(mdc[1].1.len() == 16 && mdc[1].1 != "0000000000000000");
        assert!(mdc[2].1.len() == 32 && mdc[2].1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// a record logged inside a `TracingProvider.trace` span names that span, `parentId` the span current
    /// when the trace started, at every depth, and the records after it name the answering method's span again
    /// (oracle, 2026-11-12: "Failed password validation for user
    /// admin" names `PasswordCredentialProvider.isValid` under `TokenEndpoint.processGrantRequest`, and the tracing
    /// provider's "Start span 'Argon2PasswordHashProvider.encode'" line names that span under `isValid`). The LDAP
    /// sites' `startSpan` (async) the same.
    #[tokio::test]
    async fn a_record_inside_a_traced_span_names_that_span() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let path = "/realms/master/protocol/openid-connect/token";
        let trace = opened_trace(&provider, "POST", path);
        let ((outer, inner, ldap, after), trace) = traced(trace, async {
            let (outer, inner) = trace_span(
                "PasswordCredentialProvider",
                "isValid",
                || {
                    let outer = live_mdc();
                    let inner =
                        trace_span("Argon2PasswordHashProvider", "encode", live_mdc, |_| false);
                    (outer, inner)
                },
                |_| true,
            );
            let ldap = trace_span_async(
                "LDAPStorageProvider",
                "isValid",
                || {
                    start_span_async(
                        "org.keycloak.storage.ldap.idm.store.ldap.LDAPOperationManager",
                        "authenticate",
                        Vec::new(),
                        || async { live_mdc() },
                        |_| None,
                    )
                },
                |_| false,
            )
            .await;
            (outer, inner, ldap, live_mdc())
        })
        .await;
        let mut response = crate::http1::Response::new(401);
        response.headers.push(("content-length", "2".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        for (mdc, name, parent) in [
            (
                &outer,
                "PasswordCredentialProvider.isValid",
                "TokenEndpoint.processGrantRequest",
            ),
            (
                &inner,
                "Argon2PasswordHashProvider.encode",
                "PasswordCredentialProvider.isValid",
            ),
            (
                &ldap,
                "LDAPOperationManager.authenticate",
                "LDAPStorageProvider.isValid",
            ),
            (
                &after,
                "TokenEndpoint.processGrantRequest",
                "POST /realms/{realm}/protocol/{protocol}/token",
            ),
        ] {
            let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
            assert_eq!(keys, ["parentId", "sampled", "spanId", "traceId"], "{name}");
            let (span, parent_name) = span_and_parent(&spans, entry(mdc, "spanId").unwrap());
            assert_eq!(span.name, name);
            assert_eq!(parent_name, parent, "{name}");
            assert_eq!(
                Some(format!("{:016x}", span.parent_span_id).as_str()),
                entry(mdc, "parentId"),
                "{name}"
            );
            assert_eq!(
                Some(format!("{:032x}", span.span_context.trace_id()).as_str()),
                entry(mdc, "traceId")
            );
        }
    }

    /// in an unsampled request a traced span's records carry an id of their own, `sampled=false` and no
    /// `parentId`, as the request's do (oracle, 2026-11-11, `always_off`).
    #[tokio::test]
    async fn an_unsampled_traced_span_s_records_carry_their_own_id() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOff);
        let trace = opened_trace(
            &provider,
            "POST",
            "/realms/master/protocol/openid-connect/token",
        );
        let ((request, within), trace) = traced(trace, async {
            let within = trace_span("PasswordCredentialProvider", "isValid", live_mdc, |_| false);
            (live_mdc(), within)
        })
        .await;
        trace.export(&provider, &crate::http1::Response::new(401), &|_| None);
        assert!(kept.0.lock().unwrap().is_empty());
        let keys: Vec<&str> = within.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["sampled", "spanId", "traceId"]);
        assert_eq!(entry(&within, "sampled"), Some("false"));
        assert_eq!(entry(&within, "traceId"), entry(&request, "traceId"));
        assert_ne!(entry(&within, "spanId"), entry(&request, "spanId"));
    }

    /// A provider exporting to `kept` with the server's id generator ([`PresetIds`]).
    fn preset_provider(kept: &Kept, sampler: Sampler) -> SdkTracerProvider {
        SdkTracerProvider::builder()
            .with_sampler(sampler)
            .with_id_generator(PresetIds::default())
            .with_simple_exporter(kept.clone())
            .build()
    }

    /// The MDC entry `key` of `mdc`.
    fn entry<'a>(mdc: &'a [(&'static str, String)], key: &str) -> Option<&'a str> {
        mdc.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
    }

    /// The exported span with id `id` (16 hex digits) and its parent's name.
    fn span_and_parent<'a>(spans: &'a [SpanData], id: &str) -> (&'a SpanData, String) {
        let span = spans
            .iter()
            .find(|s| format!("{:016x}", s.span_context.span_id()) == id)
            .unwrap_or_else(|| panic!("no exported span {id}"));
        let parent = spans
            .iter()
            .find(|p| p.span_context.span_id() == span.parent_span_id)
            .map(|p| p.name.to_string())
            .unwrap_or_default();
        (span, parent)
    }

    /// an error event's `jboss-logging` record names its job's listener span, as Keycloak's
    /// `LOGIN_ERROR` record does (oracle, 2026-11-11: `spanId` the `EventListenerTransaction.commit` of the error's
    /// own job, `parentId` that job's `DefaultKeycloakTransactionManager.commit`, under the resource method); with
    /// `email` before `jboss-logging`, the second listener's transaction.
    #[tokio::test]
    async fn an_error_event_record_names_its_jobs_listener_span() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let path = "/realms/master/protocol/openid-connect/token";
        let trace = opened_trace(&provider, "POST", path);
        let (mdc, trace) = traced(trace, async { trace_error_event_job("master") }).await;
        let mut response = crate::http1::Response::new(401);
        response.headers.push(("content-length", "2".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["email".to_owned(), "jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["parentId", "sampled", "spanId", "traceId"]);
        assert_eq!(entry(&mdc, "sampled"), Some("true"));
        let (listener, parent) = span_and_parent(&spans, entry(&mdc, "spanId").unwrap());
        assert_eq!(listener.name, "EventListenerTransaction.commit");
        assert_eq!(parent, "DefaultKeycloakTransactionManager.commit");
        assert_eq!(
            Some(format!("{:016x}", listener.parent_span_id).as_str()),
            entry(&mdc, "parentId")
        );
        assert_eq!(
            Some(format!("{:032x}", listener.span_context.trace_id()).as_str()),
            entry(&mdc, "traceId")
        );
        let (manager, method) = span_and_parent(&spans, entry(&mdc, "parentId").unwrap());
        assert_eq!(method, "TokenEndpoint.processGrantRequest");
        // `email`'s transaction comes first, then `jboss-logging`'s, the record's (a simple exporter gets the
        // siblings in the order they were built).
        let siblings: Vec<String> = spans
            .iter()
            .filter(|s| s.parent_span_id == manager.span_context.span_id())
            .filter(|s| s.name == "EventListenerTransaction.commit")
            .map(|s| format!("{:016x}", s.span_context.span_id()))
            .collect();
        assert_eq!(siblings.len(), 2);
        assert_eq!(Some(siblings[1].as_str()), entry(&mdc, "spanId"));
    }

    /// a success record names the request session's `jboss-logging` listener span (oracle, 2026-11-11:
    /// the `LOGIN` record's `spanId` is `EventListenerTransaction.commit` under the request session's
    /// `DefaultKeycloakTransactionManager.commit`, under the server span); every record of the request draws the same.
    #[tokio::test]
    async fn a_success_event_record_names_the_sessions_listener_span() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let path = "/realms/master/protocol/openid-connect/token";
        let trace = opened_trace(&provider, "POST", path);
        let ((mdc, again, live), trace) = traced(trace, async {
            (session_event_log_mdc(), session_event_log_mdc(), live_mdc())
        })
        .await;
        assert_eq!(mdc, again);
        let mut response = crate::http1::Response::new(200);
        response.headers.push(("content-length", "2".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        let (listener, parent) = span_and_parent(&spans, entry(&mdc, "spanId").unwrap());
        assert_eq!(listener.name, "EventListenerTransaction.commit");
        assert_eq!(parent, "DefaultKeycloakTransactionManager.commit");
        let (_, server) = span_and_parent(&spans, entry(&mdc, "parentId").unwrap());
        assert_eq!(server, "POST /realms/{realm}/protocol/{protocol}/token");
        assert_eq!(entry(&mdc, "traceId"), entry(&live, "traceId"));
        assert_ne!(entry(&mdc, "spanId"), entry(&live, "spanId"));
    }

    /// an admin event record names the `EventListenerTransaction.commit` of the `AdminEventBuilder`'s
    /// `jboss-logging` in the request session's commit, `parentId` that commit's `DefaultKeycloakTransactionManager`
    /// (oracle, 2026-11-11: `POST /admin/realms/master/users`); with
    /// `email` before `jboss-logging`, the second listener's transaction; every record of the request the same.
    #[tokio::test]
    async fn an_admin_event_record_names_the_sessions_listener_span() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let trace = opened_trace(&provider, "POST", "/admin/realms/master/users");
        let ((mdc, again, live), trace) = traced(trace, async {
            (admin_event_log_mdc(), admin_event_log_mdc(), live_mdc())
        })
        .await;
        assert_eq!(mdc, again);
        let mut response = crate::http1::Response::new(201);
        response.headers.push(("content-length", "0".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["email".to_owned(), "jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        let (listener, parent) = span_and_parent(&spans, entry(&mdc, "spanId").unwrap());
        assert_eq!(listener.name, "EventListenerTransaction.commit");
        assert_eq!(parent, "DefaultKeycloakTransactionManager.commit");
        let (_, server) = span_and_parent(&spans, entry(&mdc, "parentId").unwrap());
        assert_eq!(server, "POST /admin/realms/{realm}/users");
        // `email`'s transaction is the first of the two under the manager.
        let manager = entry(&mdc, "parentId").unwrap();
        let listeners: Vec<String> = spans
            .iter()
            .filter(|s| {
                s.name == "EventListenerTransaction.commit"
                    && format!("{:016x}", s.parent_span_id) == manager
            })
            .map(|s| format!("{:016x}", s.span_context.span_id()))
            .collect();
        assert_eq!(listeners.len(), 2);
        assert_eq!(listeners[1], entry(&mdc, "spanId").unwrap());
        assert_eq!(entry(&mdc, "traceId"), entry(&live, "traceId"));
    }

    /// `UserResource.impersonate` sends its `IMPERSONATE` user event through an `EventBuilder` of its own
    /// and its admin event through the `AdminEventBuilder`: each builder created its own `jboss-logging`, so the user
    /// record names the event builder's transaction and the admin record the admin builder's, both under the one
    /// session commit (`AdminEventBuilder.addListeners`, `EventBuilder.getEventListeners`: `factory.create(session)`).
    #[tokio::test]
    async fn user_and_admin_records_of_one_request_name_their_builders_listener_spans() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOn);
        let path = "/admin/realms/master/users/0d5b5c2c-6f3b-4b1a-9a7e-1c2d3e4f5a6b/impersonation";
        let trace = opened_trace(&provider, "POST", path);
        let ((user, admin), trace) = traced(trace, async {
            trace_event_builder("master");
            (session_event_log_mdc(), admin_event_log_mdc())
        })
        .await;
        let mut response = crate::http1::Response::new(200);
        response.headers.push(("content-length", "2".into()));
        trace.export(&provider, &response, &|r| {
            (r == "master").then(|| vec!["jboss-logging".to_owned()])
        });
        let spans = kept.0.lock().unwrap().clone();
        assert_eq!(entry(&user, "parentId"), entry(&admin, "parentId"));
        let manager = entry(&admin, "parentId").unwrap();
        let listeners: Vec<String> = spans
            .iter()
            .filter(|s| {
                s.name == "EventListenerTransaction.commit"
                    && format!("{:016x}", s.parent_span_id) == manager
            })
            .map(|s| format!("{:016x}", s.span_context.span_id()))
            .collect();
        // The admin builder's group enlists first (`getRealmAdmin`), the resource method's builder after it.
        assert_eq!(
            listeners,
            [
                entry(&admin, "spanId").unwrap(),
                entry(&user, "spanId").unwrap()
            ]
        );
    }

    /// unsampled, the record's span is a fresh one with no `parentId` (oracle, 2026-11-11, `always_off`:
    /// `{spanId, traceId, sampled=false}`); outside a traced request the live entries (none) stay.
    #[tokio::test]
    async fn an_unsampled_event_record_has_no_parent_id() {
        let kept = Kept::default();
        let provider = preset_provider(&kept, Sampler::AlwaysOff);
        let trace = opened_trace(
            &provider,
            "POST",
            "/realms/master/protocol/openid-connect/token",
        );
        let ((error, success, admin, live), _) = traced(trace, async {
            (
                trace_error_event_job("master"),
                session_event_log_mdc(),
                admin_event_log_mdc(),
                live_mdc(),
            )
        })
        .await;
        for mdc in [&error, &success, &admin] {
            let keys: Vec<&str> = mdc.iter().map(|(k, _)| *k).collect();
            assert_eq!(keys, ["sampled", "spanId", "traceId"]);
            assert_eq!(entry(mdc, "sampled"), Some("false"));
            assert_eq!(entry(mdc, "traceId"), entry(&live, "traceId"));
            assert_ne!(entry(mdc, "spanId"), entry(&live, "spanId"));
        }
        assert!(session_event_log_mdc().is_empty());
        assert!(admin_event_log_mdc().is_empty());
        assert!(trace_error_event_job("master").is_empty());
    }

    fn attr(data: &SpanData, k: &str) -> Option<String> {
        data.attributes
            .iter()
            .find(|kv| kv.key.as_str() == k)
            .map(|kv| kv.value.to_string())
    }

    #[test]
    fn the_server_span_decodes_the_query_and_takes_the_answers_content_length() {
        let spans = request_spans(
            "POST",
            "/realms/master/protocol/openid-connect/logout?r=http%3A%2F%2Fa%2Fb+c",
            204,
            &["master"],
        );
        let server = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .unwrap();
        assert_eq!(attr(server, "url.query").as_deref(), Some("r=http://a/b+c"));
        assert_eq!(attr(server, "http.response.body.size"), None);
        let spans = request_spans(
            "GET",
            "/realms/master/protocol/openid-connect/certs",
            200,
            &["master"],
        );
        let server = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .unwrap();
        assert_eq!(
            attr(server, "http.response.body.size").as_deref(),
            Some("2")
        );
    }

    #[test]
    fn a_traced_request_exports_its_server_span_and_resource_methods() {
        let spans = request_spans(
            "GET",
            "/realms/master/protocol/openid-connect/certs?x=1",
            200,
            &["master"],
        );
        let server = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .unwrap();
        assert_eq!(server.name, "GET /realms/{realm}/protocol/{protocol}/certs");
        assert_eq!(attr(server, "code.function").as_deref(), Some("certs"));
        assert_eq!(attr(server, "url.query").as_deref(), Some("x=1"));
        assert_eq!(attr(server, "server.port").as_deref(), Some("8080"));
        let children: Vec<_> = spans
            .iter()
            .filter(|s| {
                s.parent_span_id == server.span_context.span_id()
                    && s.instrumentation_scope.name() == CUSTOMIZER_TRACER
            })
            .collect();
        assert_eq!(children.len(), 2);
        let locator = children
            .iter()
            .find(|s| s.name == "RealmsResource.getProtocol")
            .unwrap();
        assert_eq!(attr(locator, "kc.realmName").as_deref(), Some("master"));
        assert!(
            children
                .iter()
                .any(|s| s.name == "OIDCLoginProtocolService.certs")
        );
    }

    #[test]
    fn a_locator_that_throws_leaves_its_template_and_no_code_attributes() {
        let spans = request_spans(
            "GET",
            "/realms/nope/protocol/openid-connect/certs",
            404,
            &["master"],
        );
        let server = spans
            .iter()
            .find(|s| s.span_kind == opentelemetry::trace::SpanKind::Server)
            .unwrap();
        assert_eq!(server.name, "GET /realms/{realm}/protocol/{protocol}");
        assert_eq!(attr(server, "code.function"), None);
        let locator = spans
            .iter()
            .find(|s| s.name == "RealmsResource.getProtocol")
            .unwrap();
        assert_eq!(attr(locator, "kc.realmName"), None);
    }

    /// A path no resource matches is the resources' root route, with no method spans (`tracing_route_spans`).
    #[test]
    fn an_unmatched_path_is_the_root_route() {
        let spans = request_spans("GET", "/no/such/resource", 404, &["master"]);
        let names: Vec<_> = spans.iter().map(|s| s.name.as_ref()).collect();
        assert_eq!(names, ["JtaTransactionWrapper.rollback", "GET /"]);
        let server = &spans[1];
        assert_eq!(attr(server, "http.route").as_deref(), Some("/"));
        assert_eq!(attr(server, "code.function"), None);
    }

    fn at(class: &'static str, key: &'static str, value: &str) -> Report {
        Report {
            at: Some(class),
            what: Write::Attribute(KeyValue::new(key, value.to_owned())),
        }
    }

    /// The admin API's locator carries the realm, client and session its authentication reported;
    /// `RealmsAdminResource` the session again; a refused request only what was reported before the refusal.
    #[test]
    fn the_admin_api_carries_what_its_authentication_reported() {
        let reported = || {
            vec![
                at("AdminRoot", attributes::REALM_NAME, "master"),
                at("AdminRoot", attributes::CLIENT_ID, "admin-cli"),
                at("AdminRoot", attributes::SESSION_ID, "s-1"),
            ]
        };
        let spans = request_spans_with("GET", "/admin/realms", 200, &["master"], &[], reported());
        let span = |name: &str| spans.iter().find(|s| s.name == name).unwrap();
        let root = span("AdminRoot.getRealmsAdmin");
        assert_eq!(attr(root, "kc.clientId").as_deref(), Some("admin-cli"));
        assert_eq!(attr(root, "kc.realmName").as_deref(), Some("master"));
        assert_eq!(attr(root, "kc.sessionId").as_deref(), Some("s-1"));
        let realms = span("RealmsAdminResource.getRealms");
        assert_eq!(attr(realms, "kc.sessionId").as_deref(), Some("s-1"));
        assert_eq!(attr(realms, "kc.clientId"), None);
        let refused = request_spans_with(
            "GET",
            "/admin/realms",
            401,
            &["master"],
            &[],
            vec![at("AdminRoot", attributes::REALM_NAME, "master")],
        );
        assert_eq!(
            refused.len(),
            3,
            "server, AdminRoot, JtaTransactionWrapper.rollback"
        );
        assert!(refused.iter().all(|s| attr(s, "kc.sessionId").is_none()));
    }

    /// A `sid`-less bearer token's transient session is on `AdminRoot` only, not seen again by `RealmsAdminResource`
    /// (oracle, `tracing_admin_bearer`).
    #[test]
    fn a_transient_admin_session_stays_on_admin_root() {
        let reported = vec![
            at("AdminRoot", attributes::REALM_NAME, "master"),
            at("AdminRoot", attributes::AUTH_SESSION_ID, "root"),
            Report {
                at: Some("AdminRoot"),
                what: Write::TransientSession(KeyValue::new(attributes::SESSION_ID, "t-1")),
            },
            at("AdminRoot", attributes::CLIENT_ID, "sa"),
        ];
        let spans = request_spans_with("GET", "/admin/realms", 200, &["master"], &[], reported);
        let span = |name: &str| spans.iter().find(|s| s.name == name).unwrap();
        let root = span("AdminRoot.getRealmsAdmin");
        assert_eq!(attr(root, "kc.sessionId").as_deref(), Some("t-1"));
        assert_eq!(
            attr(root, "kc.authenticationSessionId").as_deref(),
            Some("root")
        );
        assert_eq!(
            attr(span("RealmsAdminResource.getRealms"), "kc.sessionId"),
            None
        );
    }

    /// A context session write lands on the resource method, unless the same write was reported on a locator, which
    /// claims it (the account API's `AccountLoader`, `tracing_context_events`).
    #[test]
    fn a_located_write_claims_the_context_session() {
        let context = |id: &str| Report {
            at: None,
            what: Write::ContextSession(KeyValue::new(attributes::SESSION_ID, id.to_owned())),
        };
        let spans = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/revoke",
            200,
            &["master"],
            &[],
            vec![context("s-1")],
        );
        let revoke = spans
            .iter()
            .find(|s| s.name == "TokenRevocationEndpoint.revoke")
            .unwrap();
        assert_eq!(attr(revoke, "kc.sessionId").as_deref(), Some("s-1"));
        let spans = request_spans_with(
            "GET",
            "/realms/master/account",
            200,
            &["master"],
            &[("Accept", "application/json")],
            vec![
                context("s-1"),
                at("AccountLoader", attributes::SESSION_ID, "s-1"),
            ],
        );
        let span = |name: &str| spans.iter().find(|s| s.name == name).unwrap();
        assert_eq!(
            attr(span("AccountLoader.getAccountService"), "kc.sessionId").as_deref(),
            Some("s-1")
        );
        assert_eq!(
            attr(span("AccountRestService.account"), "kc.sessionId"),
            None
        );
    }

    /// An unnamed write and an event go to the resource method that answered; an `*_ERROR` event sets ERROR status;
    /// a later write of a key replaces the earlier one.
    #[test]
    fn reported_writes_and_events_land_on_the_resource_method() {
        let reported = vec![
            Report {
                at: None,
                what: Write::Attribute(KeyValue::new(attributes::CLIENT_ID, "a")),
            },
            Report {
                at: None,
                what: Write::Attribute(KeyValue::new(attributes::CLIENT_ID, "admin-cli")),
            },
            Report {
                at: None,
                what: Write::Event {
                    name: "LOGIN_ERROR".into(),
                    time: std::time::SystemTime::now(),
                    attributes: vec![KeyValue::new(
                        attributes::EVENT_ERROR,
                        "invalid_user_credentials",
                    )],
                    error: true,
                },
            },
        ];
        let spans = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            401,
            &["master"],
            &[],
            reported,
        );
        let grant = spans
            .iter()
            .find(|s| s.name == "TokenEndpoint.processGrantRequest")
            .unwrap();
        assert_eq!(attr(grant, "kc.clientId").as_deref(), Some("admin-cli"));
        assert_eq!(grant.status, Status::error(""));
        let event = grant.events.iter().next().unwrap();
        assert_eq!(event.name, "LOGIN_ERROR");
        assert!(
            spans
                .iter()
                .filter(|s| s.name != "TokenEndpoint.processGrantRequest")
                .all(|s| s.events.is_empty() && attr(s, "kc.clientId").is_none())
        );
    }

    /// A scheduled task's run (`tracing_scheduled_tasks`): a root span with its job's commit, or ERROR and rollbacks.
    #[test]
    fn a_scheduled_task_run_is_a_root_span_around_its_job() {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(kept.clone())
            .build();
        export_scheduled_task(&provider, "ClearExpiredClientInitialAccessTokens", None);
        let spans = kept.0.lock().unwrap().clone();
        let run = spans
            .iter()
            .find(|s| s.name == "ClearExpiredClientInitialAccessTokens.run")
            .unwrap();
        assert_eq!(run.parent_span_id, SpanId::INVALID);
        assert_eq!(run.instrumentation_scope.name(), "ScheduledTaskRunner");
        let commit = spans
            .iter()
            .find(|s| s.name == "DefaultKeycloakTransactionManager.commit")
            .unwrap();
        assert_eq!(commit.parent_span_id, run.span_context.span_id());
        assert_eq!(spans.len(), 5);
        kept.0.lock().unwrap().clear();
        let thrown = Throwable::new("java.lang.RuntimeException", "boom");
        export_scheduled_task(&provider, "ClearExpiredEvents", Some(&thrown));
        let spans = kept.0.lock().unwrap().clone();
        let names: Vec<&str> = spans.iter().map(|s| s.name.as_ref()).collect();
        assert_eq!(
            names,
            ["JtaTransactionWrapper.rollback", "ClearExpiredEvents.run"]
        );
        assert_eq!(spans[1].status, Status::error("boom"));
        let event = spans[1].events.iter().next().unwrap();
        assert_eq!(event.name, "exception");
        assert!(event.attributes.contains(&KeyValue::new(
            "exception.type",
            "java.lang.RuntimeException"
        )));
    }

    /// A timer's run outside the scheduled tasks' loop (`tracing_workflow_runner`, recorded from 26.5.3): a root
    /// `<task>.run` with `kc.realmName`, one commit per nested job and the run's own; a run that threw has its
    /// rollbacks and the exception event instead of its own commit (`tracing_scheduled_task_failed`).
    #[test]
    fn a_timer_run_is_a_root_span_around_its_jobs() {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(kept.clone())
            .build();
        let run = TimerRun {
            realm_name: Some("master".into()),
            enlisted: vec![Enlisting::RealmCache],
            jobs: vec![vec![Enlisting::RealmCache]],
            thrown: None,
        };
        export_timer_run(
            &provider,
            "workflow-runner-task",
            &run,
            &TimerSpans::default(),
        );
        let spans = kept.0.lock().unwrap().clone();
        let root = spans
            .iter()
            .find(|s| s.name == "workflow-runner-task.run")
            .unwrap();
        assert_eq!(root.parent_span_id, SpanId::INVALID);
        assert_eq!(root.instrumentation_scope.name(), "ScheduledTaskRunner");
        assert!(
            root.attributes
                .contains(&KeyValue::new(attributes::REALM_NAME, "master"))
        );
        let commits = spans
            .iter()
            .filter(|s| s.name == "DefaultKeycloakTransactionManager.commit")
            .filter(|s| s.parent_span_id == root.span_context.span_id())
            .count();
        assert_eq!(commits, 2);
        assert_eq!(spans.len(), 9);
        kept.0.lock().unwrap().clear();
        let run = TimerRun {
            thrown: Some(Throwable::new(
                "java.lang.IllegalStateException",
                "Scheduled workflow not found: w",
            )),
            ..run
        };
        export_timer_run(&provider, "workflow-w", &run, &TimerSpans::default());
        let spans = kept.0.lock().unwrap().clone();
        let root = spans.iter().find(|s| s.name == "workflow-w.run").unwrap();
        assert_eq!(
            root.status,
            Status::error("Scheduled workflow not found: w")
        );
        assert_eq!(root.events.iter().next().unwrap().name, "exception");
        let rollbacks: Vec<&str> = spans
            .iter()
            .filter(|s| s.name.ends_with(".rollback"))
            .map(|s| s.name.as_ref())
            .collect();
        assert_eq!(
            rollbacks,
            [
                "JtaTransactionWrapper.rollback",
                "RealmCacheSession$2.rollback"
            ]
        );
    }

    /// The brute-force executor's off-thread job (`tracing_session_updates`, recorded from 26.5.3): a root commit of
    /// its own session with the realm cache, `$3` and the login-failure provider.
    #[test]
    fn a_brute_force_failure_commits_off_the_request_as_a_root() {
        let kept = Kept::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(kept.clone())
            .build();
        export_brute_force_job(&provider, None, false, false);
        let spans = kept.0.lock().unwrap().clone();
        let root = spans
            .iter()
            .find(|s| s.name == "DefaultKeycloakTransactionManager.commit")
            .unwrap();
        assert_eq!(root.parent_span_id, SpanId::INVALID);
        let mut children: Vec<&str> = spans
            .iter()
            .filter(|s| s.parent_span_id == root.span_context.span_id())
            .map(|s| s.name.as_ref())
            .collect();
        children.sort();
        assert_eq!(
            children,
            [
                "DefaultBlockingBruteForceProtector$3.commit",
                "DefaultInfinispanTransactionProvider.commit",
                "JtaTransactionWrapper.commit",
                "RealmCacheSession$1.commit",
                "RealmCacheSession$2.commit",
                "SessionEventsSenderTransaction.commit",
            ]
        );
    }

    /// `trace_span` (`tracing_password_spans`): a span the work traced nests under the span around it, an ERROR status
    /// follows the result, and what else the work reported stays with the request.
    #[test]
    fn traced_work_nests_its_spans_under_the_resource_method() {
        let reported = REPORTED.sync_scope(std::cell::RefCell::new(Vec::new()), || {
            let valid = trace_span(
                "PasswordCredentialProvider",
                "isValid",
                || {
                    enlist(Enlisting::UserCache);
                    trace_span("Argon2PasswordHashProvider", "encode", || (), |_| false);
                    false
                },
                |valid| !valid,
            );
            assert!(!valid);
            REPORTED.with(|r| r.take())
        });
        assert!(matches!(
            reported[0].what,
            Write::Enlist(Enlisting::UserCache)
        ));
        let spans = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            401,
            &["master"],
            &[],
            reported,
        );
        let by_name = |n: &str| spans.iter().find(|s| s.name == n).unwrap();
        let grant = by_name("TokenEndpoint.processGrantRequest");
        let check = by_name("PasswordCredentialProvider.isValid");
        let hash = by_name("Argon2PasswordHashProvider.encode");
        assert_eq!(check.parent_span_id, grant.span_context.span_id());
        assert_eq!(hash.parent_span_id, check.span_context.span_id());
        assert_eq!(check.status, Status::error(""));
        assert_eq!(hash.status, Status::Unset);
        assert_eq!(
            check.instrumentation_scope.name(),
            "PasswordCredentialProvider"
        );
        assert_eq!(check.instrumentation_scope.version(), Some(VERSION));
        assert!(spans.iter().any(|s| s.name == "UserCacheSession$1.commit"));
    }

    /// The async forms (`tracing_ldap_spans`): `startSpan(Class,...)` spans take the class's full name
    /// as tracer and carry their attributes; a thrown failure is an `exception` event with its message as status;
    /// they nest under the `trace(Class, ...)` span around them.
    #[tokio::test]
    async fn async_ldap_spans_nest_with_attributes_and_exceptions() {
        const MANAGER: &str = "org.keycloak.storage.ldap.idm.store.ldap.LDAPOperationManager";
        let reported = REPORTED
            .scope(std::cell::RefCell::new(Vec::new()), async {
                let valid = trace_span_async(
                    "LDAPStorageProvider",
                    "isValid",
                    || async {
                        start_span_async(
                            MANAGER,
                            "execute",
                            vec![("operation", "LdapOperation: lookupById".to_owned())],
                            || async {},
                            |_| None,
                        )
                        .await;
                        start_span_async(
                            MANAGER,
                            "authenticate",
                            Vec::new(),
                            || async { false },
                            |_| {
                                Some(Throwable::new(
                                    "javax.naming.AuthenticationException",
                                    "[LDAP: error code 49 - x]",
                                ))
                            },
                        )
                        .await
                    },
                    |valid| !valid,
                )
                .await;
                assert!(!valid);
                REPORTED.with(|r| r.take())
            })
            .await;
        let spans = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            401,
            &["master"],
            &[],
            reported,
        );
        let by_name = |n: &str| spans.iter().find(|s| s.name == n).unwrap();
        let check = by_name("LDAPStorageProvider.isValid");
        let execute = by_name("LDAPOperationManager.execute");
        let bind = by_name("LDAPOperationManager.authenticate");
        assert_eq!(
            check.parent_span_id,
            by_name("TokenEndpoint.processGrantRequest")
                .span_context
                .span_id()
        );
        assert_eq!(execute.parent_span_id, check.span_context.span_id());
        assert_eq!(bind.parent_span_id, check.span_context.span_id());
        assert_eq!(check.status, Status::error(""));
        assert_eq!(bind.status, Status::error("[LDAP: error code 49 - x]"));
        assert_eq!(bind.events.events[0].name, "exception");
        assert_eq!(execute.instrumentation_scope.name(), MANAGER);
        assert_eq!(
            execute.attributes,
            [KeyValue::new("operation", "LdapOperation: lookupById")]
        );
    }

    /// The session's transaction spans (`tracing_transaction_spans`): a commit nests one span per enlisted
    /// transaction under `DefaultKeycloakTransactionManager.commit`; a rollback leaves the prepare transaction out and
    /// has no manager span.
    #[test]
    fn the_session_transactions_commit_or_roll_back_under_the_server_span() {
        let tree = |spans: &[SpanData]| -> Vec<(String, String, String)> {
            let name_of = |id| {
                spans
                    .iter()
                    .find(|s| s.span_context.span_id() == id)
                    .map_or(String::new(), |s| s.name.to_string())
            };
            let mut out: Vec<_> = spans
                .iter()
                .filter(|s| s.instrumentation_scope.name() != CUSTOMIZER_TRACER)
                .map(|s| {
                    (
                        s.name.to_string(),
                        s.instrumentation_scope.name().to_string(),
                        name_of(s.parent_span_id),
                    )
                })
                .collect();
            out.sort();
            out
        };
        let t = |n: &str, scope: &str, parent: &str| {
            (n.to_owned(), scope.to_owned(), parent.to_owned())
        };
        let certs = request_spans(
            "GET",
            "/realms/master/protocol/openid-connect/certs",
            200,
            &["master"],
        );
        let commit = "DefaultKeycloakTransactionManager.commit";
        assert_eq!(
            tree(&certs),
            [
                t(
                    commit,
                    "DefaultKeycloakTransactionManager",
                    "GET /realms/{realm}/protocol/{protocol}/certs"
                ),
                t(
                    "EventListenerTransaction.commit",
                    "EventListenerTransaction",
                    commit
                ),
                t(
                    "GET /realms/{realm}/protocol/{protocol}/certs",
                    SERVER_TRACER,
                    ""
                ),
                t(
                    "JtaTransactionWrapper.commit",
                    "JtaTransactionWrapper",
                    commit
                ),
                t("RealmCacheSession$1.commit", "RealmCacheSession$1", commit),
                t("RealmCacheSession$2.commit", "RealmCacheSession$2", commit),
            ]
        );
        let missing = request_spans(
            "GET",
            "/realms/nope/.well-known/openid-configuration",
            404,
            &["master"],
        );
        let route = "GET /realms/{realm}/.well-known/{alias}";
        assert_eq!(
            tree(&missing),
            [
                t(route, SERVER_TRACER, ""),
                t(
                    "JtaTransactionWrapper.rollback",
                    "JtaTransactionWrapper",
                    route
                ),
                t("RealmCacheSession$2.rollback", "RealmCacheSession$2", route),
            ]
        );
        let theme = request_spans(
            "GET",
            "/resources/x/login/keycloak.v2/none.css",
            404,
            &["master"],
        );
        assert_eq!(
            tree(&theme)
                .iter()
                .map(|(n, _, _)| n.as_str())
                .collect::<Vec<_>>(),
            [
                commit,
                "GET /resources/{version}/{themeType}/{themeName}/{path:.*}",
                "JtaTransactionWrapper.commit"
            ]
        );
    }

    /// What the handling reported enlists on top of the route (`tracing_session_transactions`, recorded from 26.5.3):
    /// the password grant's session providers, the persistent-session writer's job under the Infinispan transaction's
    /// commit, and an error event's job under the span that sent it.
    #[test]
    fn an_admin_permission_check_enlists_the_authorization_store_cache_once() {
        // Oracle, 2026-11-04, `tracing_authz_store_cache`: `GET /admin/realms/master/groups` commits both
        // `StoreFactoryCacheSession` transactions under the manager, once however many checks asked.
        let report = |what| Report { at: None, what };
        let spans = request_spans_with(
            "GET",
            "/admin/realms/master/groups",
            200,
            &["master"],
            &[],
            vec![
                report(Write::Enlist(Enlisting::AuthzStoreCache)),
                report(Write::Enlist(Enlisting::AuthzStoreCache)),
            ],
        );
        let mut names: Vec<String> = spans
            .iter()
            .map(|s| s.name.to_string())
            .filter(|n| n.starts_with("StoreFactoryCacheSession"))
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "StoreFactoryCacheSession$1.commit",
                "StoreFactoryCacheSession$2.commit"
            ]
        );
    }

    #[test]
    fn reported_providers_and_jobs_join_the_session_transactions() {
        let report = |what| Report { at: None, what };
        // (name, parent name, `kc.realmName`), sorted.
        let tree = |spans: &[SpanData]| -> Vec<(String, String, Option<String>)> {
            let name_of = |id| {
                spans
                    .iter()
                    .find(|s| s.span_context.span_id() == id)
                    .map_or(String::new(), |s| s.name.to_string())
            };
            let mut out: Vec<_> = spans
                .iter()
                .filter(|s| s.name.ends_with(".commit"))
                .map(|s| {
                    (
                        s.name.to_string(),
                        name_of(s.parent_span_id),
                        attr(s, attributes::REALM_NAME),
                    )
                })
                .collect();
            out.sort();
            out
        };
        let t = |n: &str, parent: &str, realm: Option<&str>| {
            (n.to_owned(), parent.to_owned(), realm.map(str::to_owned))
        };
        let manager = "DefaultKeycloakTransactionManager.commit";
        let infinispan = "DefaultInfinispanTransactionProvider.commit";
        let login = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            200,
            &["master"],
            &[],
            vec![
                report(Write::Enlist(Enlisting::AuthSessions)),
                report(Write::Enlist(Enlisting::UserCache)),
                report(Write::Enlist(Enlisting::UserSessions)),
                report(Write::Job(Job::SessionWrites {
                    realm: Some("master".into()),
                    resolves_realm: true,
                })),
                report(Write::Enlist(Enlisting::UserCache)),
            ],
        );
        let server = "POST /realms/{realm}/protocol/{protocol}/token";
        assert_eq!(
            tree(&login),
            [
                t(infinispan, manager, Some("master")),
                t(manager, infinispan, None),
                t(manager, server, None),
                t("EventListenerTransaction.commit", manager, None),
                t("JtaTransactionWrapper.commit", manager, None),
                t("JtaTransactionWrapper.commit", manager, None),
                t("RealmCacheSession$1.commit", manager, None),
                t("RealmCacheSession$1.commit", manager, None),
                t("RealmCacheSession$2.commit", manager, None),
                t("RealmCacheSession$2.commit", manager, None),
                t("SessionEventsSenderTransaction.commit", manager, None),
                t("SessionEventsSenderTransaction.commit", manager, None),
                t("UserCacheSession$1.commit", manager, None),
            ]
        );
        let failed = request_spans_with(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            401,
            &["master"],
            &[],
            vec![
                report(Write::Enlist(Enlisting::AuthSessions)),
                report(Write::Enlist(Enlisting::UserCache)),
                report(Write::Job(Job::ErrorEvent {
                    realm: "master".into(),
                    ids: None,
                })),
            ],
        );
        let names = |parent: &str| {
            let mut v: Vec<String> = tree(&failed)
                .into_iter()
                .filter(|(_, p, _)| p == parent)
                .map(|(n, _, _)| n)
                .collect();
            v.dedup();
            v
        };
        assert_eq!(names("TokenEndpoint.processGrantRequest"), [manager]);
        assert_eq!(names(server), [manager]);
        assert_eq!(
            tree(&failed)
                .iter()
                .filter(|(n, _, _)| n == infinispan)
                .count(),
            1
        );
        assert_eq!(
            tree(&failed)
                .iter()
                .filter(|(n, _, _)| n == "EventListenerTransaction.commit")
                .count(),
            2
        );
    }

    #[test]
    fn sampler_follows_the_options() {
        let config = |k: &str, v: &str| Config {
            cli: [(format!("kc.{k}"), v.to_owned())].into_iter().collect(),
            ..Config::default()
        };
        assert!(matches!(sampler(&Config::default()), Sampler::TraceIdRatioBased(r) if r == 1.0));
        assert!(matches!(
            sampler(&config("tracing-sampler-type", "always_off")),
            Sampler::AlwaysOff
        ));
        assert!(
            matches!(sampler(&config("tracing-sampler-ratio", "0.5")), Sampler::TraceIdRatioBased(r) if r == 0.5)
        );
        assert_eq!(service_name(&Config::default()), "keycloak");
        assert_eq!(service_name(&config("tracing-service-name", "kc")), "kc");
    }

    #[test]
    fn resource_attributes_are_the_ones_keycloak_sets() {
        // Oracle 26.5.3 (`start-dev --tracing-enabled=true --log-level=io.opentelemetry:fine`): host.name,
        // service.name, service.version, webengine.name and webengine.version, then the telemetry-resource-attributes.
        let config = |pairs: &[(&str, &str)]| Config {
            cli: pairs
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), (*v).to_owned()))
                .collect(),
            ..Config::default()
        };
        let get = |attrs: &[(String, String)], key: &str| {
            attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
        };
        let plain = resource_attributes(&config(&[]));
        assert_eq!(get(&plain, "service.name").as_deref(), Some("keycloak"));
        assert_eq!(get(&plain, "service.version").as_deref(), Some("26.5.3"));
        assert_eq!(get(&plain, "webengine.name").as_deref(), Some("Quarkus"));
        assert_eq!(get(&plain, "webengine.version").as_deref(), Some("3.27.2"));
        // The Java SDK's identification, as the oracle sends it.
        assert_eq!(
            get(&plain, "telemetry.sdk.language").as_deref(),
            Some("java")
        );
        assert_eq!(
            get(&plain, "telemetry.sdk.name").as_deref(),
            Some("opentelemetry")
        );
        assert_eq!(
            get(&plain, "telemetry.sdk.version").as_deref(),
            Some("1.44.1")
        );
        assert!(get(&plain, "host.name").is_some_and(|h| !h.is_empty()));
        // The deprecated option sets the same attributes; `service.name` among them is ignored (the service name
        // option wins: TracingDistTest.java:193's `my-service`, `serviceNameResourceAttributes`' default).
        let set = resource_attributes(&config(&[
            ("tracing-service-name", "my-service"),
            (
                "tracing-resource-attributes",
                "some.key1=some.val1,service.name=new-service,some.key2=v2",
            ),
        ]));
        assert_eq!(get(&set, "service.name").as_deref(), Some("my-service"));
        assert_eq!(get(&set, "some.key1").as_deref(), Some("some.val1"));
        assert_eq!(get(&set, "some.key2").as_deref(), Some("v2"));
        let ignored = resource_attributes(&config(&[(
            "tracing-resource-attributes",
            "service.name=new-service",
        )]));
        assert_eq!(get(&ignored, "service.name").as_deref(), Some("keycloak"));
        // `telemetry-resource-attributes` takes precedence as a whole, `telemetry-service-name` over the deprecated one.
        let both = resource_attributes(&config(&[
            ("telemetry-resource-attributes", "a.k=av"),
            ("tracing-resource-attributes", "b.k=bv"),
            ("telemetry-service-name", "tsvc"),
            ("tracing-service-name", "old"),
        ]));
        assert_eq!(get(&both, "a.k").as_deref(), Some("av"));
        assert_eq!(get(&both, "b.k"), None);
        assert_eq!(get(&both, "service.name").as_deref(), Some("tsvc"));
    }
}
