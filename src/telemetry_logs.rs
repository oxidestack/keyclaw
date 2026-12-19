//! The OpenTelemetry logs exporter (`telemetry-logs-*`, feature `opentelemetry-logs`).
//!
//! With `telemetry-logs-enabled` the log records that pass the category levels and `telemetry-logs-level` go in batches
//! to an OTLP collector, as Quarkus's OpenTelemetry log handler sends them (oracle 26.5.3, 2026-11-09, a collector on
//! the host): the endpoint is `telemetry-logs-endpoint`, else `telemetry-endpoint`; the protocol is
//! `telemetry-logs-protocol`, else `telemetry-protocol` (`grpc`); `http/protobuf` POSTs to the endpoint's path plus
//! `/v1/logs`; the resource is the one the spans carry ([`crate::tracing_provider::resource_attributes`]); each record is
//! its severity text, its message as the body, and the handlers' fields as attributes. A failed export is a `WARN`
//! `Failed to export LogsRequestMarshaler. The request could not be executed. Full error message: <cause>` (read by
//! `LoggingDistTest.testTelemetryLogsEnabled`, `:314`), repeated for every batch.
//!
//! The layer is attached to the handlers' dispatcher ([`crate::logging`]'s `handlers::init`), which runs before the
//! server's runtime is entered, so the exporter has a Tokio runtime of its own (one worker) to send on.

use std::sync::OnceLock;

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::{InstrumentationScope, Key};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogBatch, LogExporter, SdkLogger, SdkLoggerProvider};

use crate::config::Config;
use crate::tracing_provider::{
    EXPORT_CATEGORY, EXPORT_TIMEOUT, OnRuntime, Throttle, is_https, resource, tls,
};

/// The exporter's own runtime and the provider, kept for [`shutdown`].
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static PROVIDER: OnceLock<SdkLoggerProvider> = OnceLock::new();

/// The `tracing` layer that exports records, when `telemetry-logs-enabled` is set (a second call yields none).
pub fn layer(config: &Config) -> Option<RecordLayer> {
    if !config.flag("telemetry-logs-enabled") || PROVIDER.get().is_some() {
        return None;
    }
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("keycloak-otel-logs")
            .enable_all()
            .build()
            .expect("tokio runtime")
    });
    let _entered = runtime.enter();
    let resource = resource(config);
    let builder = SdkLoggerProvider::builder().with_resource(resource);
    let provider = match exporter(config, runtime.handle()) {
        Ok(e) => builder
            .with_batch_exporter(Reported(e, std::sync::Arc::default()))
            .build(),
        Err(e) => {
            crate::tracing_provider::warn_export(&format!("Logs are not exported: {e}"));
            return None;
        }
    };
    let layer = RecordLayer {
        logger: provider.logger_with_scope(InstrumentationScope::builder(SCOPE).build()),
    };
    PROVIDER.set(provider).ok()?;
    Some(layer)
}

/// The instrumentation scope every record is exported under: Quarkus's log handler's.
const SCOPE: &str = "io.quarkus.opentelemetry";

/// Turns the handlers' events ([`crate::logging`]'s `raise`) into OTLP log records the way Quarkus's handler does
/// (oracle 26.5.3): the severity text and number of the level's OpenTelemetry severity, the message as the
/// body, and the attributes `bridge.name` (the logger's category), `log.logger.namespace` (the logging facade class),
/// `thread.name` and `thread.id`. The oracle's `code.namespace`, `code.function` and `code.lineno` name the Java class,
/// method and line that logged; keyclaw has none to name, and the log-semantics rule does not reproduce Java class names, so a record
/// carries no `code.*` attributes.
pub struct RecordLayer {
    logger: SdkLogger,
}

/// The fields of one handler event.
#[derive(Default)]
struct Fields {
    level: String,
    logger_class: String,
    thread: String,
    thread_id: u64,
    message: String,
}

impl tracing::field::Visit for Fields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "level" => self.level = value.to_owned(),
            "logger_class" => self.logger_class = value.to_owned(),
            "thread" => self.thread = value.to_owned(),
            "message" => self.message = value.to_owned(),
            _ => {}
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "thread_id" {
            self.thread_id = value;
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
}

/// The OpenTelemetry severity of a level name (`INFO`, `WARNING`, `FINE`, ...), as Quarkus's handler maps JBoss levels.
fn severity(level: &str) -> (Severity, &'static str) {
    match level.to_ascii_uppercase().as_str() {
        "FATAL" => (Severity::Fatal, "FATAL"),
        "ERROR" | "SEVERE" => (Severity::Error, "ERROR"),
        "WARN" | "WARNING" => (Severity::Warn, "WARN"),
        "INFO" | "CONFIG" => (Severity::Info, "INFO"),
        "DEBUG" | "FINE" => (Severity::Debug, "DEBUG"),
        _ => (Severity::Trace, "TRACE"),
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RecordLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let (number, text) = severity(&fields.level);
        let now = std::time::SystemTime::now();
        let mut record = self.logger.create_log_record();
        record.set_timestamp(now);
        record.set_observed_timestamp(now);
        record.set_severity_number(number);
        record.set_severity_text(text);
        record.set_body(AnyValue::String(fields.message.into()));
        record.add_attribute(Key::new("bridge.name"), event.metadata().target());
        record.add_attribute(Key::new("log.logger.namespace"), fields.logger_class);
        record.add_attribute(
            Key::new("thread.id"),
            i64::try_from(fields.thread_id).unwrap_or(i64::MAX),
        );
        record.add_attribute(Key::new("thread.name"), fields.thread);
        self.logger.emit(record);
    }
}

/// Whether a record of this target is exported: every one is, the exporter's own failure records too. The oracle
/// (26.5.3) exports them: its failed export logs a `WARN`, that record is the next batch, and so a closed
/// endpoint is retried about every 1.8 s until [`Throttle`] stops the records after the sixth; nothing queued means no
/// export is attempted until a record is logged again.
pub fn exports(_target: &str) -> bool {
    true
}

/// The server is stopping: the records still queued are exported and the provider shut down.
pub fn shutdown() {
    if let Some(provider) = PROVIDER.get() {
        let _ = provider.shutdown();
    }
}

/// `telemetry-logs-endpoint`, else `telemetry-endpoint`.
fn endpoint(config: &Config) -> String {
    config
        .value("telemetry-logs-endpoint")
        .filter(|v| !v.is_empty())
        .or_else(|| config.value("telemetry-endpoint"))
        .unwrap_or_else(|| "http://localhost:4317".into())
}

/// The URL `http/protobuf` POSTs logs to: the endpoint's path (one trailing `/` dropped) plus `/v1/logs`.
pub fn http_logs_url(endpoint: &str) -> String {
    format!("{}/v1/logs", endpoint.strip_suffix('/').unwrap_or(endpoint))
}

fn exporter(
    config: &Config,
    runtime: &tokio::runtime::Handle,
) -> Result<opentelemetry_otlp::LogExporter, String> {
    let protocol = config
        .value("telemetry-logs-protocol")
        .filter(|v| !v.is_empty())
        .or_else(|| config.value("telemetry-protocol"))
        .unwrap_or_else(|| "grpc".into());
    let endpoint = endpoint(config);
    match protocol.as_str() {
        "grpc" => grpc_exporter(&endpoint),
        "http/protobuf" => http_exporter(&endpoint, runtime),
        other => Err(format!(
            "telemetry-logs-protocol '{other}' is not supported, only 'grpc' and 'http/protobuf'"
        )),
    }
}

/// OTLP/gRPC, as the span exporter's ([`crate::tracing_provider`]): clear text as tonic connects, rustls for `https`.
fn grpc_exporter(endpoint: &str) -> Result<opentelemetry_otlp::LogExporter, String> {
    use opentelemetry_otlp::{WithExportConfig as _, WithTonicConfig as _};
    let builder = opentelemetry_otlp::LogExporter::builder().with_tonic();
    let builder = if is_https(endpoint) {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls()?)
            .https_or_http()
            .enable_http2()
            .build();
        let channel = tonic::transport::Endpoint::from_shared(endpoint.to_owned())
            .map_err(|e| e.to_string())?
            .timeout(EXPORT_TIMEOUT)
            .connect_with_connector_lazy(connector);
        builder.with_channel(channel)
    } else {
        builder.with_endpoint(endpoint)
    };
    builder.build().map_err(|e| e.to_string())
}

/// OTLP/HTTP (`http/protobuf`) to [`http_logs_url`], on the exporter's runtime.
fn http_exporter(
    endpoint: &str,
    runtime: &tokio::runtime::Handle,
) -> Result<opentelemetry_otlp::LogExporter, String> {
    use opentelemetry_otlp::{Protocol, WithExportConfig as _, WithHttpConfig as _};
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls()?)
        .https_or_http()
        .enable_http1()
        .build();
    let client = OnRuntime {
        runtime: runtime.clone(),
        inner: std::sync::Arc::new(opentelemetry_http::hyper::HyperClient::new(
            connector,
            EXPORT_TIMEOUT,
            None,
        )),
    };
    opentelemetry_otlp::LogExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(http_logs_url(endpoint))
        .with_timeout(EXPORT_TIMEOUT)
        .with_http_client(client)
        .build()
        .map_err(|e| e.to_string())
}

/// A log exporter whose failed exports are logged as a `WARN` with the exporter's own error, Quarkus's
/// `VertxGrpcSender` text (`LoggingDistTest.java:314` reads it).
#[derive(Debug)]
struct Reported<E>(E, std::sync::Arc<Throttle>);

impl<E: LogExporter> LogExporter for Reported<E> {
    async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
        let result = self.0.export(batch).await;
        if let Err(e) = &result {
            // The batch processor runs an export with telemetry suppressed, which drops any record logged inside it: the
            // failure is logged from the exporter's runtime instead, so that it is itself a record to export (the oracle's
            // loop, see [`exports`]).
            let message = format!(
                "Failed to export LogsRequestMarshaler. The request could not be executed. Full error message: {e}"
            );
            let throttle = self.1.clone();
            match RUNTIME.get() {
                Some(runtime) => {
                    runtime.spawn(async move { throttle.warn(&message) });
                }
                None => throttle.warn(&message),
            }
        }
        result
    }

    fn shutdown_with_timeout(&self, timeout: std::time::Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        self.0.set_resource(resource);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_url_appends_the_logs_path() {
        assert_eq!(http_logs_url("http://h:4318"), "http://h:4318/v1/logs");
        assert_eq!(http_logs_url("http://h:4318/c/"), "http://h:4318/c/v1/logs");
    }

    #[test]
    fn export_failures_are_exported_as_the_oracle_does() {
        assert!(exports(EXPORT_CATEGORY));
        assert!(exports("org.keycloak.services"));
    }
}
