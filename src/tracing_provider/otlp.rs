//! The OTLP span exporter of `tracing-enabled`: the export request built as opentelemetry-otlp builds it
//! (opentelemetry-proto's `group_spans_by_resource_and_scope`), then written as the oracle's OTLP marshaler writes it,
//! and sent over gRPC or `http/protobuf`.
//!
//! The one difference in the bytes is the empty string. The Java marshaler (opentelemetry-exporter-otlp-common 1.44.1
//! in the 26.5.3 image, `StringAnyValueMarshaler.writeTo` and `Serializer.serializeStringWithContext`, javap) writes
//! no `string_value` for `""`, while it always writes the `KeyValue`'s `value` message and every bool, int and double
//! value, `false`, `0` and `0.0` included. So an empty string attribute is an `AnyValue` without a value on the wire
//! (oracle: `url.path` of a management `GET //openapi` span), where opentelemetry-proto encodes `StringValue("")`.
//! [`java_strings`] makes that change on the request, for both protocols, since Quarkus's gRPC and HTTP senders send
//! the same marshaled request.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::trace::SpanData;

use super::EXPORT_TIMEOUT;

/// The `User-Agent` of the exports, as opentelemetry-otlp 0.33.1 (the exporter keyclaw used earlier) sent it.
pub(crate) const USER_AGENT: &str = "OTel-OTLP-Exporter-Rust/0.33.1";

/// opentelemetry-otlp's recommended retry policy (`RetryPolicy::recommended`, kept from the earlier exporter): a retryable failure is tried again up to 3 times, 100 ms apart doubling up to 1.6 s, within the timeout.
const RETRIES: u32 = 3;
const FIRST_DELAY: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_millis(1600);

/// Where and how the spans go.
#[derive(Debug, Clone)]
pub(crate) enum Transport {
    /// OTLP/gRPC: `TraceService/Export` on the channel, with the `tracing-header-*` metadata.
    Grpc {
        client: TraceServiceClient<tonic::transport::Channel>,
        metadata: tonic::metadata::MetadataMap,
    },
    /// OTLP/HTTP with a protobuf body POSTed to `url`, gzip-compressed when `gzip`.
    Http {
        client: std::sync::Arc<
            opentelemetry_http::hyper::HyperClient<
                hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
            >,
        >,
        url: String,
        headers: Vec<(String, String)>,
        gzip: bool,
    },
}

/// The span exporter: each batch is one export request on the server's Tokio runtime (the batch span processor
/// exports from a thread of its own, the clients need the runtime).
#[derive(Debug)]
pub(crate) struct SpanExporter {
    transport: Transport,
    runtime: tokio::runtime::Handle,
    resource: ResourceAttributesWithSchema,
    shut: Mutex<bool>,
}

impl SpanExporter {
    pub(crate) fn new(transport: Transport, runtime: tokio::runtime::Handle) -> Self {
        SpanExporter {
            transport,
            runtime,
            resource: ResourceAttributesWithSchema::default(),
            shut: Mutex::new(false),
        }
    }
}

impl opentelemetry_sdk::trace::SpanExporter for SpanExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if *self.shut.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(OTelSdkError::AlreadyShutdown);
        }
        let request = request(batch, &self.resource);
        let transport = self.transport.clone();
        self.runtime
            .spawn(async move { send(&transport, &request).await })
            .await
            .map_err(|e| OTelSdkError::InternalFailure(e.to_string()))?
            .map_err(OTelSdkError::InternalFailure)
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        let mut shut = self.shut.lock().unwrap_or_else(|e| e.into_inner());
        if std::mem::replace(&mut *shut, true) {
            return Err(OTelSdkError::AlreadyShutdown);
        }
        Ok(())
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        self.resource = resource.into();
    }
}

/// The export request of a batch, written as the Java marshaler writes it ([`java_strings`]).
pub(crate) fn request(
    batch: Vec<SpanData>,
    resource: &ResourceAttributesWithSchema,
) -> ExportTraceServiceRequest {
    let mut request = ExportTraceServiceRequest {
        resource_spans: group_spans_by_resource_and_scope(batch, resource),
    };
    java_strings(&mut request);
    request
}

/// Every empty string value in the request (resource, scope, span, event and link attributes, array and key-value
/// list elements) becomes an `AnyValue` without a value: the bytes `StringAnyValueMarshaler` writes for `""`.
pub(crate) fn java_strings(request: &mut ExportTraceServiceRequest) {
    for resource_spans in &mut request.resource_spans {
        if let Some(resource) = &mut resource_spans.resource {
            attributes(&mut resource.attributes);
        }
        for scope_spans in &mut resource_spans.scope_spans {
            if let Some(scope) = &mut scope_spans.scope {
                attributes(&mut scope.attributes);
            }
            for span in &mut scope_spans.spans {
                attributes(&mut span.attributes);
                for event in &mut span.events {
                    attributes(&mut event.attributes);
                }
                for link in &mut span.links {
                    attributes(&mut link.attributes);
                }
            }
        }
    }
}

fn attributes(kvs: &mut [KeyValue]) {
    for kv in kvs {
        if let Some(v) = &mut kv.value {
            value(v);
        }
    }
}

fn value(v: &mut AnyValue) {
    match &mut v.value {
        Some(any_value::Value::StringValue(s)) if s.is_empty() => v.value = None,
        Some(any_value::Value::ArrayValue(a)) => a.values.iter_mut().for_each(value),
        Some(any_value::Value::KvlistValue(l)) => attributes(&mut l.values),
        _ => {}
    }
}

/// One export, retried as [`RETRIES`] says, within [`EXPORT_TIMEOUT`].
async fn send(transport: &Transport, request: &ExportTraceServiceRequest) -> Result<(), String> {
    let start = Instant::now();
    let mut delay = FIRST_DELAY;
    let mut attempt = 0;
    loop {
        let (error, retryable) =
            match tokio::time::timeout(EXPORT_TIMEOUT, once(transport, request)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(failure)) => failure,
                Err(_) => ("the export timed out".to_owned(), false),
            };
        if !retryable || attempt >= RETRIES || start.elapsed() + delay >= EXPORT_TIMEOUT {
            return Err(error);
        }
        attempt += 1;
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(MAX_DELAY);
    }
}

/// One attempt: the error and whether it may be retried (opentelemetry-otlp's classification: a transport failure,
/// gRPC `UNAVAILABLE`, `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`, `OUT_OF_RANGE`, `DATA_LOSS`, HTTP 429, 502, 503,
/// 504).
async fn once(
    transport: &Transport,
    request: &ExportTraceServiceRequest,
) -> Result<(), (String, bool)> {
    match transport {
        Transport::Grpc { client, metadata } => {
            let call = tonic::Request::from_parts(
                metadata.clone(),
                tonic::Extensions::default(),
                request.clone(),
            );
            client
                .clone()
                .export(call)
                .await
                .map(drop)
                .map_err(|status| {
                    use tonic::Code;
                    let retryable = matches!(
                        status.code(),
                        Code::Unavailable
                            | Code::Cancelled
                            | Code::DeadlineExceeded
                            | Code::Aborted
                            | Code::OutOfRange
                            | Code::DataLoss
                    );
                    let mut message = format!("export failed with gRPC code {:?}", status.code());
                    let mut source = std::error::Error::source(&status);
                    while let Some(e) = source {
                        message.push_str(&format!(": {e}"));
                        source = e.source();
                    }
                    (message, retryable)
                })
        }
        Transport::Http {
            client,
            url,
            headers,
            gzip,
        } => {
            use opentelemetry_http::HttpClient as _;
            use prost::Message as _;
            let mut body = request.encode_to_vec();
            if *gzip {
                use std::io::Write as _;
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder
                    .write_all(&body)
                    .map_err(|e| (e.to_string(), false))?;
                body = encoder.finish().map_err(|e| (e.to_string(), false))?;
            }
            let mut builder = http::Request::post(url.as_str())
                .header(http::header::CONTENT_TYPE, "application/x-protobuf")
                .header(http::header::USER_AGENT, USER_AGENT);
            if *gzip {
                builder = builder.header(http::header::CONTENT_ENCODING, "gzip");
            }
            for (name, value) in headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let call = builder
                .body(bytes::Bytes::from(body))
                .map_err(|e| (e.to_string(), false))?;
            let response = client
                .send_bytes(call)
                .await
                .map_err(|e| (format!("export to {url} failed: {e}"), true))?;
            let status = response.status();
            if status.is_success() {
                return Ok(());
            }
            let retryable = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            Err((
                format!("export to {url} failed with HTTP status {status}"),
                retryable,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::common::v1::ArrayValue;
    use prost::Message as _;

    fn kv(key: &str, value: Option<any_value::Value>) -> KeyValue {
        KeyValue {
            key: key.into(),
            value: Some(AnyValue { value }),
            ..Default::default()
        }
    }

    /// `url.path` `""` on the wire as the 26.5.3 image's marshaler writes it: key, then a zero-length `value` message
    /// (`0a 08 "url.path" 12 00`), not `StringValue("")` (`12 02 0a 00`); other values unchanged.
    #[test]
    fn empty_strings_are_written_as_the_java_marshaler_writes_them() {
        use opentelemetry::trace::{SpanContext, SpanKind, Status, TraceFlags, TraceState};
        let span = SpanData {
            span_context: SpanContext::new(
                opentelemetry::trace::TraceId::from(1),
                opentelemetry::trace::SpanId::from(2),
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            ),
            parent_span_id: opentelemetry::trace::SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Server,
            name: "GET /openapi".into(),
            start_time: std::time::SystemTime::UNIX_EPOCH,
            end_time: std::time::SystemTime::UNIX_EPOCH,
            attributes: vec![
                opentelemetry::KeyValue::new("url.path", ""),
                opentelemetry::KeyValue::new("url.scheme", "http"),
                opentelemetry::KeyValue::new("flag", false),
                opentelemetry::KeyValue::new("zero", 0_i64),
                opentelemetry::KeyValue::new(
                    "list",
                    opentelemetry::Value::Array(
                        vec![opentelemetry::StringValue::from(""), "a".into()].into(),
                    ),
                ),
            ],
            dropped_attributes_count: 0,
            events: Default::default(),
            links: Default::default(),
            status: Status::Unset,
            instrumentation_scope: opentelemetry::InstrumentationScope::builder(
                "io.quarkus.opentelemetry",
            )
            .build(),
        };
        let request = request(vec![span], &ResourceAttributesWithSchema::default());
        let attributes = &request.resource_spans[0].scope_spans[0].spans[0].attributes;
        assert_eq!(attributes[0], kv("url.path", None));
        assert_eq!(
            attributes[1],
            kv(
                "url.scheme",
                Some(any_value::Value::StringValue("http".into()))
            )
        );
        assert_eq!(
            attributes[2],
            kv("flag", Some(any_value::Value::BoolValue(false)))
        );
        assert_eq!(
            attributes[3],
            kv("zero", Some(any_value::Value::IntValue(0)))
        );
        assert_eq!(
            attributes[4],
            kv(
                "list",
                Some(any_value::Value::ArrayValue(ArrayValue {
                    values: vec![
                        AnyValue { value: None },
                        AnyValue {
                            value: Some(any_value::Value::StringValue("a".into()))
                        },
                    ],
                }))
            )
        );
        let bytes = attributes[0].encode_to_vec();
        assert_eq!(bytes, b"\x0a\x08url.path\x12\x00");
    }

    /// Nested key-value lists and the resource are covered too.
    #[test]
    fn empty_strings_in_resource_and_kvlists() {
        use opentelemetry_proto::tonic::common::v1::KeyValueList;
        use opentelemetry_proto::tonic::resource::v1::Resource;
        use opentelemetry_proto::tonic::trace::v1::ResourceSpans;
        let mut request = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![kv(
                        "nested",
                        Some(any_value::Value::KvlistValue(KeyValueList {
                            values: vec![kv(
                                "empty",
                                Some(any_value::Value::StringValue(String::new())),
                            )],
                        })),
                    )],
                    ..Default::default()
                }),
                ..Default::default()
            }],
        };
        java_strings(&mut request);
        assert_eq!(
            request.resource_spans[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes[0],
            kv(
                "nested",
                Some(any_value::Value::KvlistValue(KeyValueList {
                    values: vec![kv("empty", None)],
                }))
            )
        );
    }
}
