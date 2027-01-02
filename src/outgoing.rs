//! The one outgoing HTTP client: every request keyclaw makes on a realm's behalf goes through
//! it, as every such request on Keycloak's server goes through the `HttpClientProvider`'s Apache HttpClient 4.5.14
//! (`DefaultHttpClientFactory`, `HttpClientBuilder`): identity provider keys and metadata (`SimpleHttp` GETs),
//! the pairwise sector identifier URI, backchannel logout (`post_form`) and admin pushes to management URLs
//! (`post_text`).
//!
//! On the wire a request is Apache's (captured from the oracle): the caller's
//! headers, then `Content-Length` and `Content-Type` of an entity, `Host` as the URL writes the authority,
//! `Connection: Keep-Alive` (`Proxy-Connection` through a plain proxy), `User-Agent: Apache-HttpClient/4.5.14
//! (Java/21.0.10)` and `Accept-Encoding: gzip,deflate`, in that order and casing, a caller's header name spelled as
//! the caller spells it; `gzip`/`deflate` answers are decoded
//! (`ResponseContentEncoding`). Connections are pooled and kept alive. GETs follow redirects
//! (`DefaultRedirectStrategy`, at most 50).
//!
//! The `spi-connections-http-client-default-*` options act as in `DefaultHttpClientFactory.lazyInit`, read once at
//! startup ([`install`]) and applied when the first request builds the client: the socket timeout bounds each read
//! (5 s by default; a peer that keeps sending slowly is not cut off), connecting has no limit unless
//! `establish-connection-timeout-millis` sets one, `proxy-mappings` (else `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`) picks
//! a proxy per host name, `disable-trust-manager` trusts any server, `client-keystore` presents a client
//! certificate, `reuse-connections`, `max-pooled-per-route` and `max-connection-idle-time-millis` shape the pool,
//! `max-retries` and its backoff retry failed requests, `max-consumed-response-size` bounds what a `SimpleHttp`
//! read consumes, `expect-continue-enabled` sends `Expect: 100-continue` and holds the entity back until a
//! `100 Continue` (or 3 s), and `disable-cookies=false` keeps the client's cookie store.
//!
//! HTTPS trusts what `TruststoreProvider` trusts on Keycloak's server: the default trust store (the JRE's `cacerts`,
//! which the oracle image's OS fills from the same CA bundle read here, or `javax.net.ssl.trustStore`) merged with
//! `conf/truststores` and `truststore-paths` (`KeycloakRecorder.configureTruststore`, `TruststoreBuilder`), or the
//! deprecated `spi-truststore-file-file` store, and checks host names as `tls-hostname-verifier`
//! says (`ANY` skips only the name check; a value set only under `spi-truststore-file-hostname-verification-policy`
//! has no effect, as on the oracle).
//!
//! Failures are Apache's and the JDK's exceptions as the oracle prints them (`java.net.UnknownHostException: <host>:
//! <reason>`, `org.apache.http.conn.HttpHostConnectException: Connect to <host>:<port> [<host>/<ip>] failed:
//! Connection refused`, `java.net.SocketTimeoutException: Read timed out`, ...). Requests run on a small runtime of
//! their own; callers on the async runtime still go through [`blocking`] so their worker is not held.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http_body_util::BodyExt;
use hyper_util::client::legacy::Client as Pool;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::Config;
use crate::trust_anchors::TrustAnchors;
use crate::x509_v1::Version1;

/// `RequestUserAgent` of the oracle's Apache client: `VersionInfo` of httpclient 4.5.14 and the JRE's `java.version`.
pub const USER_AGENT: &str = "Apache-HttpClient/4.5.14 (Java/21.0.10)";

/// The category `DefaultHttpClientFactory` logs under.
const FACTORY_CATEGORY: &str = "org.keycloak.connections.httpclient.DefaultHttpClientFactory";

/// An answer: status, header fields as received (names in lower case), and the body after transfer and content
/// decoding.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// The status line's reason phrase as received (the status code's canonical one when hyper keeps none).
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// The first value of a header field, by case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A failed request as the Java exception the oracle's client throws: `class` and `getMessage()`, and the
/// `toString()` of each cause; `Display` is `toString()`, [`JavaError::trace`] adds the `Caused by:` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaError {
    pub class: String,
    pub message: Option<String>,
    pub causes: Vec<String>,
}

impl JavaError {
    fn new(class: &str, message: impl Into<String>) -> JavaError {
        JavaError {
            class: class.to_owned(),
            message: Some(message.into()),
            causes: Vec::new(),
        }
    }

    fn caused_by(mut self, cause: impl Into<String>) -> JavaError {
        self.causes.push(cause.into());
        self
    }

    /// `toString()`, then a `Caused by: <cause>` line for each cause, as the log prints the exception without its
    /// frames.
    pub fn trace(&self) -> String {
        let mut text = self.to_string();
        for cause in &self.causes {
            text.push_str("\nCaused by: ");
            text.push_str(cause);
        }
        text
    }

    /// `SocketTimeoutException` from a read past the socket timeout.
    fn read_timed_out() -> JavaError {
        JavaError::new("java.net.SocketTimeoutException", "Read timed out")
    }

    /// `getMessage()`, `null` as Java prints it.
    pub fn message(&self) -> &str {
        self.message.as_deref().unwrap_or("null")
    }

    /// Whether `DefaultHttpRequestRetryHandler` gives up on it at once (`InterruptedIOException`,
    /// `UnknownHostException`, `ConnectException`, `SSLException` and their subclasses).
    fn not_retriable(&self) -> bool {
        matches!(
            self.class.as_str(),
            "java.net.SocketTimeoutException"
                | "org.apache.http.conn.ConnectTimeoutException"
                | "org.apache.http.conn.ConnectionPoolTimeoutException"
                | "java.net.UnknownHostException"
                | "org.apache.http.conn.HttpHostConnectException"
                | "java.net.ConnectException"
                | "java.net.NoRouteToHostException"
                // An `HttpException`, not an `IOException`: `RetryExec` lets it through (the oracle, 2026-12-24).
                | "org.apache.http.impl.execchain.TunnelRefusedException"
        ) || self.class.starts_with("javax.net.ssl.")
    }
}

impl std::fmt::Display for JavaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.message {
            Some(m) => write!(f, "{}: {m}", self.class),
            None => f.write_str(&self.class),
        }
    }
}

impl std::error::Error for JavaError {}

/// `SimpleHttp.doGet(url)` with the given request headers, then `asResponse()`; the body read under
/// `max-consumed-response-size`.
pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<Response, String> {
    let request = Outgoing::new("GET", url, headers, None).simple_http();
    request.run().map_err(|e| e.trace())
}

/// `HttpClientProvider.getString(uri)` (`DefaultHttpClientFactory`): an `HttpGet` on the shared client read by
/// `SafeBasicResponseHandler` (`max-consumed-response-size`); a status of 300 or more is Apache's
/// `HttpResponseException` (`status code: <n>, reason phrase: <reason>`). `Err` is the exception's `toString()`.
pub fn get_string(url: &str) -> Result<String, String> {
    let answer = Outgoing::new("GET", url, &[], None)
        .simple_http()
        .run()
        .map_err(|e| e.trace())?;
    if answer.status >= 300 {
        let reason = http::StatusCode::from_u16(answer.status)
            .ok()
            .and_then(|s| s.canonical_reason());
        let message = match reason {
            Some(r) => format!("status code: {}, reason phrase: {r}", answer.status),
            None => format!("status code: {}", answer.status),
        };
        return Err(
            JavaError::new("org.apache.http.client.HttpResponseException", message).trace(),
        );
    }
    Ok(String::from_utf8_lossy(&answer.body).into_owned())
}

/// An `HttpPost` with a `UrlEncodedFormEntity` of `form` on the shared client
/// (`ResourceAdminManager.sendBackChannelLogoutRequestToClientUri`): `Content-Type:
/// application/x-www-form-urlencoded` without a charset, as the oracle sends it (captured 2026-10-04).
pub fn post_form(url: &str, form: &[(&str, &str)]) -> Result<Response, String> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let entity = ("application/x-www-form-urlencoded", body.into_bytes());
    Outgoing::new("POST", url, &[], Some(entity))
        .run()
        .map_err(|e| e.trace())
}

/// An `HttpPost` of a `ByteArrayEntity` with the caller's `Content-Type` header on the shared client
/// (`OCSPProvider.getEncodedOCSPResponse`: an `OCSPReq` as `application/ocsp-request`). `Err` is the
/// exception's trace.
pub fn post_bytes(url: &str, content_type: &str, body: Vec<u8>) -> Result<Response, String> {
    Outgoing::new("POST", url, &[], Some((content_type, body)))
        .run()
        .map_err(|e| e.trace())
}

/// [`post_bytes`] handing back the exception itself, for a caller that reports its `getMessage()` (the SAML artifact
/// resolution's `ArtifactResolutionRunnable`).
pub fn post_bytes_raw(url: &str, content_type: &str, body: Vec<u8>) -> Result<Response, JavaError> {
    Outgoing::new("POST", url, &[], Some((content_type, body))).run()
}

/// `Soap.SoapMessageBuilder.call(url, session)` (`SamlProtocol.backchannelLogout`): an `HttpPost` of the SOAP 1.1
/// envelope as `text/xml; charset=utf-8` with the `SOAPAction` header on the shared client. `Err` is the exception's
/// trace.
pub fn post_soap(url: &str, soap_action: &str, envelope: &str) -> Result<Response, String> {
    let headers = [("SOAPAction", soap_action)];
    let entity = ("text/xml; charset=utf-8", envelope.as_bytes().to_vec());
    Outgoing::new("POST", url, &headers, Some(entity))
        .run()
        .map_err(|e| e.trace())
}

/// `HttpClientProvider.postText(uri, text)` (`DefaultHttpClientFactory`): an `HttpPost` of a `text/plain` entity on the
/// shared client, answering the status. The oracle sends `Content-Type: text/plain; charset=ISO-8859-1` (captured
/// 2026-10-04, dispatch item 102-2); `text` is encoded as ISO-8859-1 too (the callers post compact JWS, ASCII).
/// A failure is logged as `postText` logs it (`logger.warn(t.getMessage(), t)`: WARN on `DefaultHttpClientFactory`,
/// the message then the exception) and handed back.
pub fn post_text(url: &str, text: &str) -> Result<u16, String> {
    // `StringEntity` with ISO-8859-1: characters outside it become `?`.
    let body: Vec<u8> = text
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    let entity = ("text/plain; charset=ISO-8859-1", body);
    match Outgoing::new("POST", url, &[], Some(entity)).run() {
        Ok(r) => Ok(r.status),
        Err(e) => {
            log(
                crate::logging::Level::Warn,
                FACTORY_CATEGORY,
                &format!("{}: {}", e.message(), e.trace()),
            );
            Err(e.trace())
        }
    }
}

/// An `HttpPost` of `new StringEntity(json)` with the caller's header `Content-type: application/json; charset=utf-8`
/// on the shared client (`RegistrationRecaptchaEnterprise.buildAssessmentRequest`): the entity's own `text/plain;
/// charset=ISO-8859-1` type is not sent because the request already carries a content type (`RequestContent`), and
/// the text is encoded as ISO-8859-1 (characters outside it become `?`). The header goes out spelled `Content-type`,
/// as Apache writes a caller's header name ([`header_case`]).
pub fn post_json(url: &str, json: &str) -> Result<Response, String> {
    let body: Vec<u8> = json
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect();
    let headers = [("Content-type", "application/json; charset=utf-8")];
    let entity = ("text/plain; charset=ISO-8859-1", body);
    Outgoing::new("POST", url, &headers, Some(entity))
        .run()
        .map_err(|e| e.trace())
}

/// `SimpleHttp.doPost(url).header(CONTENT_TYPE, "application/json").json(body).auth(token)`: a JSON entity (UTF-8) with a
/// bearer token, on the shared client (CIBA's `HttpAuthenticationChannelProvider` and the client
/// notification).
pub fn post_json_bearer(url: &str, json: &str, token: &str) -> Result<Response, String> {
    let authorization = format!("Bearer {token}");
    let headers = [
        ("Content-Type", "application/json"),
        ("Authorization", authorization.as_str()),
    ];
    let entity = ("application/json; charset=UTF-8", json.as_bytes().to_vec());
    Outgoing::new("POST", url, &headers, Some(entity))
        .simple_http()
        .run()
        .map_err(|e| e.trace())
}

/// `SimpleHttp.doPost(url).header(..).param(..)...asResponse()` (`AbstractOAuth2IdentityProvider.generateTokenRequest`): the caller's headers, then a `UrlEncodedFormEntity` of `form` in the order given (parameter order is not contract), `Content-Type: application/x-www-form-urlencoded; charset=UTF-8` as the oracle sends
/// it (captured 2026-11-09).
pub fn post_form_simple_http(
    url: &str,
    headers: &[(&str, &str)],
    form: &[(&str, &str)],
) -> Result<Response, String> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let entity = (
        "application/x-www-form-urlencoded; charset=UTF-8",
        body.into_bytes(),
    );
    Outgoing::new("POST", url, headers, Some(entity))
        .simple_http()
        .run()
        .map_err(|e| e.trace())
}

/// `URLEncodedUtils.format` (UTF-8 here; the parameters Keycloak posts are ASCII): unreserved characters as they are,
/// space as `+`, everything else percent-encoded in upper case.
pub(crate) fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `SimpleHttp.doGet(url).asJson()`: the body parsed as JSON whatever the status; `accept` as `acceptJson()` or
/// `header("Accept", …)` sets it.
pub fn get_json(
    url: &str,
    accept: Option<&str>,
    headers: &[(&str, &str)],
) -> Result<Value, String> {
    let mut all: Vec<(&str, &str)> = Vec::new();
    if let Some(a) = accept {
        all.push(("Accept", a));
    }
    all.extend_from_slice(headers);
    let answer = get(url, &all)?;
    serde_json::from_slice(&answer.body).map_err(|e| format!("{url}: {e}"))
}

/// Runs blocking I/O off the async workers when on the multi-thread runtime.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

fn log(level: crate::logging::Level, category: &str, message: &str) {
    log_on("executor-thread-1", level, category, message);
}

/// [`log`] from a named thread (`main` at startup).
fn log_on(thread: &str, level: crate::logging::Level, category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread,
        thread_id: 0,
        message,
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------------------------------------------

/// `DefaultHttpClientFactory`'s options, read from the `default` scope (`OTelHttpClientFactory` reads it too).
#[derive(Clone, Debug)]
pub struct Options {
    /// `socket-timeout-millis` (5000; 0 or less: no limit), per read.
    pub socket_timeout: Option<Duration>,
    /// `establish-connection-timeout-millis` (-1: no limit), per address tried.
    pub connect_timeout: Option<Duration>,
    /// `max-pooled-per-route` (64): connections, leased and idle, of one route (a value of 0 or less is the pooling
    /// manager's own default, 2: `HttpClientBuilder.build` applies it only when positive).
    pub max_pooled_per_route: usize,
    /// `connection-pool-size` (128): connections of all routes (a value of 0 or less: the manager's default, 20).
    pub connection_pool_size: usize,
    /// `connection-request-timeout-millis` (5000; 0 or less: no limit): the wait for a free connection of the pool.
    pub connection_request_timeout: Option<Duration>,
    /// `connection-ttl-millis` (-1: none): a connection older than this is closed at the next lease of its route.
    pub connection_ttl: Option<Duration>,
    /// `max-connection-idle-time-millis` (900000; 0 or less: never evicted).
    pub max_connection_idle: Option<Duration>,
    /// `reuse-connections` (true).
    pub reuse_connections: bool,
    /// `expect-continue-enabled` (false): `Expect: 100-continue` on requests with a non-empty entity.
    pub expect_continue: bool,
    /// `disable-cookies` (true); `false` keeps a cookie store for every request of the client.
    pub disable_cookies: bool,
    /// `disable-trust-manager` (false).
    pub disable_trust_manager: bool,
    /// `client-keystore`, `client-keystore-password`, `client-key-password`.
    pub client_keystore: Option<(String, Option<String>, Option<String>)>,
    /// `proxy-mappings`, else the proxy environment variables; `Err` is the mapping `ProxyMappings.valueOf` throws on.
    pub proxies: Result<Arc<ProxyMappings>, String>,
    /// `max-consumed-response-size` (10000000).
    pub max_consumed_response_size: u64,
    /// `max-retries` (0: Apache's default handler, three retries of idempotent requests) and its backoff.
    pub retries: Retries,
}

/// `DefaultHttpClientFactory.configureRetries`.
#[derive(Clone, Debug, PartialEq)]
pub struct Retries {
    pub max_retries: u32,
    pub initial_backoff_millis: u64,
    pub backoff_multiplier: f64,
    pub use_jitter: bool,
    pub jitter_factor: f64,
}

impl Default for Options {
    fn default() -> Options {
        Options::from_lookup(|_| None)
    }
}

fn java_long(value: Option<String>, default: i64) -> i64 {
    value.and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

/// `n` when positive, else `default` (`HttpClientBuilder.build` sets a pool bound only when it is positive).
fn positive_or(n: i64, default: usize) -> usize {
    usize::try_from(n)
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(default)
}

fn positive_millis(ms: i64) -> Option<Duration> {
    u64::try_from(ms)
        .ok()
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis)
}

impl Options {
    /// `DefaultHttpClientFactory.lazyInit` over `spi-connections-http-client-default-*`.
    pub fn from_config(config: &Config) -> Options {
        Options::from_lookup(|property| {
            if let Some(name) = property.strip_prefix("sysprop:") {
                return config.system_properties.get(name).cloned();
            }
            crate::providers::server_options::scope_get(
                config,
                "connections-http-client",
                "default",
                property,
            )
            .or_else(|| {
                // `getBooleanConfigWithSysPropFallback`.
                matches!(property, "reuse-connections" | "expect-continue-enabled")
                    .then(|| {
                        config
                            .system_properties
                            .get(&format!(
                                "keycloak.connectionsHttpClient.default.{property}"
                            ))
                            .cloned()
                    })
                    .flatten()
            })
        })
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Options {
        let boolean = |name: &str, default: bool| {
            get(name).map_or(default, |v| v.trim().eq_ignore_ascii_case("true"))
        };
        let int = |name: &str, default: i64| java_long(get(name), default);
        let proxies = match get("proxy-mappings").filter(|v| !v.is_empty()) {
            Some(list) => {
                ProxyMappings::parse(&list.split(',').map(str::to_owned).collect::<Vec<_>>())
                    .map(Arc::new)
            }
            None => {
                let http_proxy = env("HTTPS_PROXY").or_else(|| env("HTTP_PROXY"));
                ProxyMappings::fixed(http_proxy.as_deref(), env("NO_PROXY").as_deref())
                    .map(Arc::new)
            }
        };
        Options {
            socket_timeout: positive_millis(int("socket-timeout-millis", 5000)),
            connect_timeout: positive_millis(int("establish-connection-timeout-millis", -1)),
            max_pooled_per_route: positive_or(int("max-pooled-per-route", 64), 2),
            connection_pool_size: positive_or(int("connection-pool-size", 128), 20),
            connection_request_timeout: positive_millis(int(
                "connection-request-timeout-millis",
                5000,
            )),
            connection_ttl: positive_millis(int("connection-ttl-millis", -1)),
            max_connection_idle: positive_millis(int("max-connection-idle-time-millis", 900_000)),
            reuse_connections: boolean("reuse-connections", true),
            expect_continue: boolean("expect-continue-enabled", false),
            disable_cookies: boolean("disable-cookies", true),
            disable_trust_manager: boolean("disable-trust-manager", false),
            client_keystore: get("client-keystore").map(|path| {
                (
                    env_util_replace(&path, &get),
                    get("client-keystore-password"),
                    get("client-key-password"),
                )
            }),
            proxies,
            max_consumed_response_size: u64::try_from(int(
                "max-consumed-response-size",
                10_000_000,
            ))
            .unwrap_or(0),
            retries: Retries {
                max_retries: u32::try_from(int("max-retries", 0)).unwrap_or(0),
                initial_backoff_millis: u64::try_from(int("initial-backoff-millis", 1000))
                    .unwrap_or(0),
                backoff_multiplier: get("backoff-multiplier")
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(2.0),
                use_jitter: boolean("use-jitter", true),
                jitter_factor: get("jitter-factor")
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0.5),
            },
        }
    }
}

/// `EnvUtil.replace`: each `${name}` becomes the system property `name` (`NOT-SPECIFIED` when unset); `get` answers
/// `sysprop:<name>`.
fn env_util_replace(value: &str, get: &impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        let Some(len) = rest[start + 2..].find('}').filter(|l| *l > 0) else {
            break;
        };
        out.push_str(&rest[..start]);
        let name = &rest[start + 2..start + 2 + len];
        out.push_str(
            &get(&format!("sysprop:{name}")).unwrap_or_else(|| "NOT-SPECIFIED".to_owned()),
        );
        rest = &rest[start + 3 + len..];
    }
    out.push_str(rest);
    out
}

/// `DefaultHttpClientFactory.getEnvVarValue`: the lower-case variable first.
fn env(name: &str) -> Option<String> {
    std::env::var(name.to_ascii_lowercase())
        .ok()
        .or_else(|| std::env::var(name).ok())
        .filter(|v| !v.trim().is_empty())
}

/// A proxy: `HttpHost(uri.getHost(), uri.getPort(), uri.getScheme())`, the port resolved by scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyHost {
    pub host: String,
    pub port: u16,
    /// The proxy URI's user info, `user:password` split at the first colon (`ProxyMapping.getProxyCredentials`);
    /// none when it has no colon past the first character.
    pub credentials: Option<(String, String)>,
    /// An `https` proxy URI: TLS is spoken to the proxy itself (`SSLConnectionSocketFactory` of the proxy host's
    /// scheme, the oracle, 2026-12-23).
    pub secure: bool,
}

/// `ProxyMappings`: the first entry whose host name pattern matches the whole host name decides; a `NO_PROXY` entry
/// (or none) connects directly.
#[derive(Debug, Default)]
pub struct ProxyMappings {
    entries: Vec<(fancy_regex::Regex, Option<ProxyHost>)>,
    /// The user infos of proxy URIs that are no `user:password` (`ProxyMapping.valueOf` warns about each when the
    /// client is built).
    invalid_credentials: Vec<String>,
}

impl ProxyMappings {
    /// `ProxyMappings.valueOf(list)`: each `hostnamePattern;proxyUri`, `proxyUri` an URI or `NO_PROXY`.
    pub fn parse(mappings: &[String]) -> Result<ProxyMappings, String> {
        let mut entries = Vec::new();
        let mut invalid_credentials = Vec::new();
        for mapping in mappings {
            let mut tokens = mapping.split(';');
            let pattern = tokens.next().unwrap_or_default();
            let Some(proxy) = tokens.next() else {
                return Err(format!(
                    "java.lang.ArrayIndexOutOfBoundsException: Index 1 out of bounds for length 1"
                ));
            };
            let regex = full_match(pattern)?;
            entries.push((
                regex,
                (proxy != "NO_PROXY")
                    .then(|| proxy_host(proxy, &mut invalid_credentials))
                    .flatten(),
            ));
        }
        Ok(ProxyMappings {
            entries,
            invalid_credentials,
        })
    }

    /// `ProxyMappings.withFixedProxyMapping(httpProxy, noProxy)`.
    pub fn fixed(
        http_proxy: Option<&str>,
        no_proxy: Option<&str>,
    ) -> Result<ProxyMappings, String> {
        let mut entries = Vec::new();
        let mut invalid_credentials = Vec::new();
        let Some(http_proxy) = http_proxy.filter(|p| !p.trim().is_empty()) else {
            return Ok(ProxyMappings::default());
        };
        if let Some(no_proxy) = no_proxy.filter(|n| !n.trim().is_empty()) {
            for host in no_proxy.split(',') {
                let quoted = fancy_regex::escape(host);
                entries.push((full_match(&format!("(?:.+\\.)?{quoted}"))?, None));
            }
        }
        entries.push((
            full_match(".*")?,
            proxy_host(http_proxy, &mut invalid_credentials),
        ));
        Ok(ProxyMappings {
            entries,
            invalid_credentials,
        })
    }

    /// `getProxyFor(hostname).getProxyHost()`.
    pub fn proxy_for(&self, hostname: &str) -> Option<ProxyHost> {
        self.entries
            .iter()
            .find(|(pattern, _)| pattern.is_match(hostname).unwrap_or(false))
            .and_then(|(_, proxy)| proxy.clone())
    }
}

/// `Pattern.compile(p).matcher(s).matches()`.
fn full_match(pattern: &str) -> Result<fancy_regex::Regex, String> {
    fancy_regex::Regex::new(&format!("^(?:{pattern})$"))
        .map_err(|e| format!("java.util.regex.PatternSyntaxException: {e}"))
}

/// The host and port of a proxy URI (`http://host:port`), the port defaulted by scheme.
fn proxy_host(uri: &str, invalid_credentials: &mut Vec<String>) -> Option<ProxyHost> {
    let (scheme, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (user_info, authority) = match authority.rsplit_once('@') {
        Some((u, a)) => (Some(percent_decode(u)), a),
        None => (None, authority),
    };
    let credentials = match user_info {
        Some(u) if u.find(':').is_some_and(|i| i > 0) => u
            .split_once(':')
            .map(|(user, password)| (user.to_owned(), password.to_owned())),
        Some(u) => {
            invalid_credentials.push(u);
            None
        }
        None => None,
    };
    let (host, port) = split_authority(authority);
    let secure = scheme.eq_ignore_ascii_case("https");
    let port = port.unwrap_or(if secure { 443 } else { 80 });
    (!host.is_empty()).then(|| ProxyHost {
        host,
        port,
        credentials,
        secure,
    })
}

/// `URI.getUserInfo`: the user info with its `%XX` escapes decoded (UTF-8).
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|b| hex(*b)),
                bytes.get(i + 2).and_then(|b| hex(*b)),
            )
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a proxy's `407` challenge is answered with.
#[derive(Debug, PartialEq, Eq)]
enum ProxyAnswer {
    /// The `Proxy-Authorization` header value.
    Header(String),
    /// The request goes out again as it was: the scheme the proxy asked for (`NTLM`, `Negotiate`) needs more than
    /// a user name and password, and Apache sends the request again without a header (the oracle, 2026-12-23).
    Resend,
}

/// The answer to the challenges of a `407` (`ProxyAuthenticationStrategy`, `HttpAuthenticator.handleAuthChallenge`):
/// the offered schemes in Apache's order (`Negotiate`, `Kerberos`, `NTLM`, `Digest`, `Basic`), the first that yields a
/// header answers, one that cannot (`Negotiate`, `NTLM`, a `Digest` challenge it cannot answer) is skipped and, when
/// nothing else answers, the request goes out again without a header. Needs the proxy URI's credentials. `method`
/// and `uri` are the request line's (`CONNECT` and `host:port` for a tunnel); `entity` is the request body, which a
/// `qop=auth-int` answer hashes.
fn proxy_answer(
    credentials: &Option<(String, String)>,
    challenges: &[&str],
    method: &str,
    uri: &str,
    entity: Option<&[u8]>,
) -> Option<ProxyAnswer> {
    let (user, password) = credentials.as_ref()?;
    let offered = |scheme: &str| {
        challenges.iter().copied().find(|c| {
            c.trim()
                .split([' ', ','])
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case(scheme))
        })
    };
    let cnonce = format!("{:016x}", rand::random::<u64>());
    let mut tried = false;
    for scheme in ["negotiate", "kerberos"] {
        tried |= offered(scheme).is_some();
    }
    // `NTLM` followed by a token is a message of the handshake, out of sequence for a first challenge: Apache drops
    // it as malformed and does not send the request again (the oracle, 2026-12-24).
    tried |= offered("ntlm").is_some_and(|c| {
        c.trim()
            .split_once(' ')
            .is_none_or(|(_, t)| t.trim().is_empty())
    });
    if let Some(challenge) = offered("digest") {
        if let Some(header) = digest_header(user, password, challenge, method, uri, &cnonce, entity)
        {
            return Some(ProxyAnswer::Header(header));
        }
        tried = true;
    }
    if offered("basic").is_some() {
        use base64::Engine as _;
        let latin1: Vec<u8> = format!("{user}:{password}")
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
            .collect();
        return Some(ProxyAnswer::Header(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(latin1)
        )));
    }
    tried.then_some(ProxyAnswer::Resend)
}

/// Whether a `407` carries a `Digest` challenge flagged `stale=true`: the nonce expired, the credentials were not
/// refused, and Apache answers again with the new nonce for as long as the proxy says so (the oracle, 2026-12-24).
fn digest_stale(challenges: &[&str]) -> bool {
    challenges.iter().any(|c| {
        let c = c.trim();
        c.split([' ', ','])
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("digest"))
            && challenge_fields(c.split_once(' ').map_or("", |(_, f)| f))
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("stale") && v.eq_ignore_ascii_case("true"))
    })
}

/// The hex digest of `bytes` under a `MessageDigest` name as the oracle's JVM knows it (the JDK's and Bouncy
/// Castle's: `MD4`, `MD5`, `SHA`/`SHA1`/`SHA-1`, `SHA-224`..`SHA-512` also without the dash, `SHA-512/224`,
/// `SHA-512/256`, `SHA3-*`), case blind. `None` for a name the JVM has no digest for.
fn digest_hex(algorithm: &str, bytes: &[u8]) -> Option<String> {
    let name = algorithm.to_ascii_uppercase();
    Some(match name.as_str() {
        "MD4" => {
            use md4::Digest as _;
            hex::encode(md4::Md4::digest(bytes))
        }
        "MD5" => {
            use md5::Digest as _;
            hex::encode(md5::Md5::digest(bytes))
        }
        "SHA" | "SHA1" | "SHA-1" => {
            use sha1::Digest as _;
            hex::encode(sha1::Sha1::digest(bytes))
        }
        "SHA-224" | "SHA224" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha224::digest(bytes))
        }
        "SHA-256" | "SHA256" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha256::digest(bytes))
        }
        "SHA-384" | "SHA384" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha384::digest(bytes))
        }
        "SHA-512" | "SHA512" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha512::digest(bytes))
        }
        "SHA-512/224" | "SHA512/224" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha512_224::digest(bytes))
        }
        "SHA-512/256" | "SHA512/256" => {
            use sha2::Digest as _;
            hex::encode(sha2::Sha512_256::digest(bytes))
        }
        "SHA3-224" => {
            use sha3::Digest as _;
            hex::encode(sha3::Sha3_224::digest(bytes))
        }
        "SHA3-256" => {
            use sha3::Digest as _;
            hex::encode(sha3::Sha3_256::digest(bytes))
        }
        "SHA3-384" => {
            use sha3::Digest as _;
            hex::encode(sha3::Sha3_384::digest(bytes))
        }
        "SHA3-512" => {
            use sha3::Digest as _;
            hex::encode(sha3::Sha3_512::digest(bytes))
        }
        _ => return None,
    })
}

/// `DigestScheme.authenticate`: `qop=auth-int` for a request with an entity when offered, else `auth` when offered
/// (or no `qop`); `MD5-sess` or any digest `digest_hex` knows; the header's fields in Apache's order, the algorithm
/// as the challenge spells it (quoted when it holds a separator, `SHA-512/256`). `None` for a challenge it cannot
/// answer (no realm or nonce, a `qop` with neither method, an algorithm the JVM has no digest for).
fn digest_header(
    user: &str,
    password: &str,
    challenge: &str,
    method: &str,
    uri: &str,
    cnonce: &str,
    entity: Option<&[u8]>,
) -> Option<String> {
    let fields = challenge_fields(challenge.trim().split_once(' ').map_or("", |(_, f)| f));
    let field = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let realm = field("realm")?;
    let nonce = field("nonce")?;
    let algorithm = field("algorithm").unwrap_or("MD5");
    let qop = match field("qop") {
        None => None,
        Some(list) => {
            let offered = list.split(',').map(str::trim).collect::<Vec<_>>();
            if entity.is_some() && offered.contains(&"auth-int") {
                Some("auth-int")
            } else if offered.contains(&"auth") {
                Some("auth")
            } else {
                return None;
            }
        }
    };
    let sess = algorithm.eq_ignore_ascii_case("MD5-sess");
    let digest = if sess { "MD5" } else { algorithm };
    let hash = |text: &[u8]| digest_hex(digest, text);
    let mut ha1 = hash(format!("{user}:{realm}:{password}").as_bytes())?;
    if sess {
        ha1 = hash(format!("{ha1}:{nonce}:{cnonce}").as_bytes())?;
    }
    let ha2 = match (qop, entity) {
        (Some("auth-int"), Some(body)) => {
            hash(format!("{method}:{uri}:{}", hash(body)?).as_bytes())?
        }
        _ => hash(format!("{method}:{uri}").as_bytes())?,
    };
    let response = match qop {
        Some(qop) => hash(format!("{ha1}:{nonce}:00000001:{cnonce}:{qop}:{ha2}").as_bytes())?,
        None => hash(format!("{ha1}:{nonce}:{ha2}").as_bytes())?,
    };
    let mut header = format!(
        "Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{response}\""
    );
    if let Some(qop) = qop {
        header.push_str(&format!(", qop={qop}, nc=00000001, cnonce=\"{cnonce}\""));
    }
    // `BasicHeaderValueFormatter` quotes a value holding a separator.
    if algorithm.contains([
        ' ', ';', ',', ':', '@', '(', ')', '<', '>', '\\', '"', '/', '[', ']', '?', '=', '{', '}',
        '\t',
    ]) {
        header.push_str(&format!(
            ", algorithm=\"{}\"",
            algorithm.replace('\\', "\\\\").replace('"', "\\\"")
        ));
    } else {
        header.push_str(&format!(", algorithm={algorithm}"));
    }
    if let Some(opaque) = field("opaque") {
        header.push_str(&format!(", opaque=\"{opaque}\""));
    }
    Some(header)
}

/// The `name=value` fields of a challenge (values quoted or bare).
fn challenge_fields(text: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let mut rest = text.trim();
    while let Some((name, tail)) = rest.split_once('=') {
        let name = name.trim().trim_start_matches(',').trim().to_owned();
        let tail = tail.trim_start();
        let (value, after) = if let Some(quoted) = tail.strip_prefix('"') {
            match quoted.split_once('"') {
                Some((v, a)) => (v.to_owned(), a),
                None => (quoted.to_owned(), ""),
            }
        } else {
            match tail.split_once(',') {
                Some((v, a)) => (v.trim().to_owned(), a),
                None => (tail.trim().to_owned(), ""),
            }
        };
        fields.push((name, value));
        rest = after.trim_start().trim_start_matches(',').trim_start();
    }
    fields
}

/// `host[:port]` of an authority, an IPv6 literal kept in brackets.
fn split_authority(authority: &str) -> (String, Option<u16>) {
    if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']')) {
        let host = &authority[..end + 2];
        let port = authority[end + 2..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok());
        return (host.to_owned(), port);
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().ok()),
        None => (authority.to_owned(), None),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------------------------

static OPTIONS: OnceLock<Options> = OnceLock::new();
static ENGINE: OnceLock<Result<Arc<Engine>, JavaError>> = OnceLock::new();

struct Engine {
    pool: Pool<Connector, Entity>,
    leases: Leases,
    /// The client's `BasicCookieStore` unless `disable-cookies`.
    cookies: Option<CookieStore>,
    options: Options,
    proxies: Arc<ProxyMappings>,
}

/// The requests' runtime: a client's pooled connections live on one runtime, whichever caller's thread asks.
fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("outgoing-http")
            .enable_all()
            .build()
            .expect("outgoing HTTP runtime")
    })
}

/// Runs `f` on the requests' runtime and waits for it on this thread.
fn run<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    runtime().spawn(async move {
        let _ = tx.send(f.await);
    });
    rx.recv().expect("outgoing HTTP request task")
}

/// `lazyInit`: the client of the installed options and trust, built by the first request.
fn engine() -> Result<Arc<Engine>, JavaError> {
    ENGINE
        .get_or_init(|| {
            let options = OPTIONS.get_or_init(Options::default).clone();
            Engine::build(trust(), options).map(Arc::new)
        })
        .clone()
}

impl Engine {
    fn build(trust: &Trust, options: Options) -> Result<Engine, JavaError> {
        let proxies = options
            .proxies
            .clone()
            .map_err(|e| JavaError::new("java.lang.RuntimeException", e))?;
        for user_info in &proxies.invalid_credentials {
            log(
                crate::logging::Level::Warn,
                "org.keycloak.connections.httpclient.ProxyMappings",
                &format!("Invalid proxy credentials: {user_info}"),
            );
        }
        if options.disable_trust_manager {
            log(
                crate::logging::Level::Warn,
                FACTORY_CATEGORY,
                "TrustManager is disabled",
            );
        }
        let identity = match &options.client_keystore {
            Some((path, password, key_password)) => Some(
                client_identity(path, password.as_deref(), key_password.as_deref()).map_err(
                    |e| {
                        JavaError::new("java.lang.RuntimeException", "Failed to load keystore")
                            .caused_by(e)
                    },
                )?,
            ),
            None => None,
        };
        let tls = trust
            .client_config_with(options.disable_trust_manager, identity)
            .map_err(|e| JavaError::new("java.lang.RuntimeException", e))?;
        let leases = Leases::new(&options);
        let connector = Connector {
            tls,
            proxies: proxies.clone(),
            connect_timeout: options.connect_timeout,
            socket_timeout: options.socket_timeout,
            conns: leases.conns.clone(),
        };
        let mut builder = Pool::builder(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .http1_title_case_headers(true)
            .set_host(false)
            .pool_idle_timeout(options.max_connection_idle)
            .pool_max_idle_per_host(if options.reuse_connections {
                options.max_pooled_per_route
            } else {
                0
            });
        Ok(Engine {
            pool: builder.build(connector),
            leases,
            cookies: (!options.disable_cookies).then(CookieStore::default),
            options,
            proxies,
        })
    }
}

/// One request as a caller describes it.
struct Outgoing {
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    /// Content type and bytes of the entity.
    entity: Option<(String, Vec<u8>)>,
    /// A `SimpleHttp` read: `max-consumed-response-size` applies.
    simple_http: bool,
}

impl Outgoing {
    fn new(
        method: &'static str,
        url: &str,
        headers: &[(&str, &str)],
        entity: Option<(&str, Vec<u8>)>,
    ) -> Outgoing {
        Outgoing {
            method,
            url: url.to_owned(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            entity: entity.map(|(t, b)| (t.to_owned(), b)),
            simple_http: false,
        }
    }

    fn simple_http(mut self) -> Outgoing {
        self.simple_http = true;
        self
    }

    fn run(self) -> Result<Response, JavaError> {
        let engine = engine()?;
        run(async move { self.execute(&engine).await })
    }

    /// `RedirectExec` over `RetryExec` over `MainClientExec`.
    async fn execute(mut self, engine: &Engine) -> Result<Response, JavaError> {
        let mut redirects = 0;
        loop {
            let answer = self.with_retries(engine).await?;
            let location = answer.header("location").map(str::to_owned);
            let redirect = match answer.status {
                301 | 302 | 307 | 308 => self.method == "GET" && location.is_some(),
                303 => location.is_some(),
                _ => false,
            };
            if !redirect {
                if self.simple_http
                    && answer.body.len() as u64 > engine.options.max_consumed_response_size
                {
                    // `SafeInputStream.checkConsumedBytes`, as `SimpleHttpResponse` reads the entity.
                    return Err(JavaError::new(
                        "java.io.IOException",
                        format!(
                            "Response is at least {} bytes in size, with max bytes to be consumed being {}",
                            answer.body.len(),
                            engine.options.max_consumed_response_size
                        ),
                    ));
                }
                return Ok(answer);
            }
            redirects += 1;
            if redirects > 50 {
                return Err(JavaError::new(
                    "org.apache.http.client.ClientProtocolException",
                    "org.apache.http.client.RedirectException: Maximum redirects (50) exceeded",
                ));
            }
            self.url = resolve(&self.url, location.as_deref().unwrap_or_default());
            if answer.status == 303 && self.method != "GET" {
                self.method = "GET";
                self.entity = None;
            }
        }
    }

    /// `RetryExec` with `DefaultHttpRequestRetryHandler`: Apache's default (three retries, idempotent requests only)
    /// unless `max-retries` configures Keycloak's own (any request, with backoff).
    async fn with_retries(&self, engine: &Engine) -> Result<Response, JavaError> {
        let retries = &engine.options.retries;
        let (limit, any_method) = if retries.max_retries > 0 {
            (retries.max_retries, true)
        } else {
            (3, false)
        };
        let mut count = 0u32;
        loop {
            match self.send(engine).await {
                Err(e)
                    if count < limit
                        && !e.not_retriable()
                        && (any_method || self.entity.is_none()) =>
                {
                    count += 1;
                    let route = self.route_text(engine);
                    log(
                        crate::logging::Level::Info,
                        "org.apache.http.impl.execchain.RetryExec",
                        &format!(
                            "I/O exception ({}) caught when processing request to {route}: {}",
                            e.class,
                            e.message()
                        ),
                    );
                    if retries.max_retries > 0 {
                        let base = retries.initial_backoff_millis as f64
                            * retries
                                .backoff_multiplier
                                .powi(i32::try_from(count - 1).unwrap_or(i32::MAX));
                        let delay = if retries.use_jitter {
                            let jitter = 1.0 - retries.jitter_factor
                                + rand::random::<f64>() * retries.jitter_factor * 2.0;
                            base * jitter
                        } else {
                            base
                        };
                        tokio::time::sleep(Duration::from_millis(delay.max(0.0) as u64)).await;
                    }
                    log(
                        crate::logging::Level::Info,
                        "org.apache.http.impl.execchain.RetryExec",
                        &format!("Retrying request to {route}"),
                    );
                }
                Err(e) if e.class == "org.apache.http.NoHttpResponseException" => {
                    // `RetryExec` rewrites the message once it gives up.
                    let target = Target::parse(&self.url)?;
                    return Err(JavaError::new(
                        "org.apache.http.NoHttpResponseException",
                        format!("{}:{} failed to respond", target.host, target.port),
                    ));
                }
                other => return other,
            }
        }
    }

    /// `HttpRoute.toString()`: `{}->http://host:port`, `{}->http://proxy:port->http://host:port` through a proxy,
    /// `{s}` for TLS and `{t}` tunnelled.
    fn route_text(&self, engine: &Engine) -> String {
        let Ok(target) = Target::parse(&self.url) else {
            return self.url.clone();
        };
        let host = format!("{}://{}:{}", target.scheme, target.host, target.port);
        match engine.proxies.proxy_for(&target.host) {
            None if target.https => format!("{{s}}->{host}"),
            None => format!("{{}}->{host}"),
            Some(p) => {
                let scheme = if p.secure { "https" } else { "http" };
                let tunnel = if target.https { "{tls}" } else { "{}" };
                format!("{tunnel}->{scheme}://{}:{}->{host}", p.host, p.port)
            }
        }
    }

    /// One exchange, then a second when a plain proxy answers `407` with a challenge the proxy URI's credentials
    /// answer (`ProxyAuthenticationStrategy`: the request goes out without them first, the `Proxy-Authorization`
    /// header follows on the same connection; the oracle, 2026-12-22). A `Digest` answer refused with `stale=true`
    /// is answered again with the new nonce, as often as the proxy says so; any other second `407` is the answer.
    async fn send(&self, engine: &Engine) -> Result<Response, JavaError> {
        let mut response = self.exchange(engine, None).await?;
        if response.status != 407 {
            return Ok(response);
        }
        let target = Target::parse(&self.url)?;
        if target.https {
            return Ok(response);
        }
        let Some(proxy) = engine.proxies.proxy_for(&target.host) else {
            return Ok(response);
        };
        let uri = self.url.split('#').next().unwrap_or_default();
        let entity = self.entity.as_ref().map(|(_, bytes)| &bytes[..]);
        let mut answered = false;
        loop {
            let challenges: Vec<&str> = response
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("proxy-authenticate"))
                .map(|(_, v)| v.as_str())
                .collect();
            if answered && !digest_stale(&challenges) {
                return Ok(response);
            }
            match proxy_answer(&proxy.credentials, &challenges, &self.method, uri, entity) {
                Some(ProxyAnswer::Header(answer)) => {
                    answered = answer.starts_with("Digest ");
                    let next = self.exchange(engine, Some(answer)).await?;
                    if next.status != 407 {
                        return Ok(next);
                    }
                    response = next;
                    if !answered {
                        return Ok(response);
                    }
                }
                Some(ProxyAnswer::Resend) if !answered => {
                    return self.exchange(engine, None).await;
                }
                _ => return Ok(response),
            }
        }
    }

    /// One exchange: the request with Apache's headers, then the answer read under the socket timeout and decoded.
    async fn exchange(
        &self,
        engine: &Engine,
        proxy_authorization: Option<String>,
    ) -> Result<Response, JavaError> {
        let target = Target::parse(&self.url)?;
        let via_proxy = !target.https && engine.proxies.proxy_for(&target.host).is_some();
        let uri: http::Uri = self.url.parse().map_err(|_| illegal_uri(&self.url))?;
        let mut headers = HeaderMap::new();
        // Each header's name as Apache writes it: as the caller or the interceptor spells it (`BasicLineFormatter`).
        let mut spelled: Vec<String> = Vec::new();
        let mut put = |headers: &mut HeaderMap, name: &str, value: &str| -> Result<(), JavaError> {
            let key = HeaderName::from_bytes(name.as_bytes()).map_err(|_| illegal_header(name))?;
            let value = HeaderValue::from_str(value).map_err(|_| illegal_header(value))?;
            headers.insert(key, value);
            match spelled.iter_mut().find(|n| n.eq_ignore_ascii_case(name)) {
                Some(n) => *n = name.to_owned(),
                None => spelled.push(name.to_owned()),
            }
            Ok(())
        };
        // `SimpleHttpRequest` sets its headers on the request; the protocol interceptors then add theirs, each
        // only when the request does not carry it (`RequestContent`, `RequestTargetHost`, `RequestClientConnControl`,
        // `RequestUserAgent`, `RequestAcceptEncoding`).
        for (name, value) in &self.headers {
            put(&mut headers, name, value)?;
        }
        let present = |headers: &HeaderMap, name: &str| headers.contains_key(name);
        let body = match &self.entity {
            Some((content_type, bytes)) => {
                put(&mut headers, "Content-Length", &bytes.len().to_string())?;
                if !present(&headers, "content-type") {
                    put(&mut headers, "Content-Type", content_type)?;
                }
                Bytes::from(bytes.clone())
            }
            None => Bytes::new(),
        };
        // `RequestAddCookies`, after `RequestExpectContinue`.
        let origin = CookieOrigin {
            host: target.host.to_lowercase(),
            path: match uri.path() {
                "" => "/".to_owned(),
                path => path.to_owned(),
            },
            secure: target.https,
        };
        let cookie = engine
            .cookies
            .as_ref()
            .and_then(|store| store.header(&origin, unix_now()));
        // `RequestExpectContinue`, after `RequestUserAgent` and before `RequestAcceptEncoding`.
        let expect_continue = engine.options.expect_continue
            && self.entity.is_some()
            && !body.is_empty()
            && !present(&headers, "expect");
        for (name, value, wanted) in [
            ("Host", target.authority.as_str(), true),
            (
                if via_proxy {
                    "Proxy-Connection"
                } else {
                    "Connection"
                },
                "Keep-Alive",
                true,
            ),
            ("User-Agent", USER_AGENT, true),
            ("Expect", "100-continue", expect_continue),
            (
                "Cookie",
                cookie.as_deref().unwrap_or_default(),
                cookie.is_some(),
            ),
            ("Accept-Encoding", "gzip,deflate", true),
            (
                "Proxy-Authorization",
                proxy_authorization.as_deref().unwrap_or_default(),
                proxy_authorization.is_some(),
            ),
        ] {
            if wanted && !present(&headers, name) {
                put(&mut headers, name, value)?;
            }
        }
        let (entity, gate) = if expect_continue {
            Entity::after_continue(body)
        } else {
            (Entity::now(body), None)
        };
        let route = route_key(&uri);
        let mut request = http::Request::builder()
            .method(self.method)
            .uri(uri)
            .body(entity)
            .map_err(|_| illegal_uri(&self.url))?;
        *request.headers_mut() = headers;
        request.extensions_mut().extend(header_case(spelled).await);
        let withheld = gate.as_ref().map(|g| (g.withheld.clone(), g.open.clone()));
        if let Some(gate) = gate {
            // `HttpRequestExecutor.doSendRequest`: the entity follows a `100 Continue`, or the wait for one
            // (`http.protocol.wait-for-continue`, 3 s) running out.
            hyper::ext::on_informational(&mut request, move |answer| {
                if answer.status() == http::StatusCode::CONTINUE {
                    gate.open.notify_one();
                }
            });
        }

        let socket_timeout = engine.options.socket_timeout;
        let mut lease = engine.leases.lease(&route).await?;
        let answer = within(socket_timeout, engine.pool.request(request))
            .await?
            .map_err(|e| client_error(&e, &target))?;
        lease.serving(answer.extensions().get::<Arc<ConnState>>().cloned());
        if let Some((withheld, open)) = withheld {
            // A final status while the entity waits for `100 Continue`: `HttpRequestExecutor.doSendRequest`
            // never sends it (the oracle, 2026-12-22: a `417` is the last the listener sees of the request).
            withheld.store(true, std::sync::atomic::Ordering::Release);
            open.notify_one();
        }
        let status = answer.status().as_u16();
        let reason = answer
            .extensions()
            .get::<hyper::ext::ReasonPhrase>()
            .map(|r| String::from_utf8_lossy(r.as_bytes()).into_owned())
            .or_else(|| answer.status().canonical_reason().map(str::to_owned))
            .unwrap_or_default();
        if let Some(store) = &engine.cookies {
            // `ResponseProcessCookies`.
            for value in answer.headers().get_all(http::header::SET_COOKIE) {
                store.process(
                    &String::from_utf8_lossy(value.as_bytes()),
                    &origin,
                    unix_now(),
                );
            }
        }
        let mut response_headers: Vec<(String, String)> = answer
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = answer.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = within(socket_timeout, body.frame()).await? {
            let frame = frame.map_err(|e| body_error(&e))?;
            if let Ok(data) = frame.into_data() {
                bytes.extend_from_slice(&data);
            }
        }
        let bytes = decode(&mut response_headers, bytes)?;
        Ok(Response {
            status,
            reason,
            headers: response_headers,
            body: bytes,
        })
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// `CookieOrigin`: the host in lower case, the request path, whether the route is secure.
struct CookieOrigin {
    host: String,
    path: String,
    secure: bool,
}

/// A version 0 cookie as `NetscapeDraftSpec` parses it.
#[derive(Clone, Debug, PartialEq)]
struct Cookie {
    name: String,
    /// `None` for a bare `name`.
    value: Option<String>,
    domain: String,
    /// Whether `Domain` was given (`ClientCookie.DOMAIN_ATTR`).
    domain_attribute: bool,
    path: String,
    secure: bool,
    /// Seconds since the epoch.
    expires: Option<i64>,
}

impl Cookie {
    /// `CookieIdentityComparator`: name, then domain (ignoring case, `.local` added to a name without a dot), then
    /// path.
    fn identity(&self) -> (String, String, String) {
        let domain = if self.domain.contains('.') {
            self.domain.to_lowercase()
        } else {
            format!("{}.local", self.domain.to_lowercase())
        };
        (self.name.clone(), domain, self.path.clone())
    }

    /// `ResponseProcessCookies.formatCooke`.
    fn describe(&self) -> String {
        let mut value = self.value.clone().unwrap_or_default();
        if value.chars().count() > 100 {
            value = format!("{}...", value.chars().take(100).collect::<String>());
        }
        let expiry = self.expires.map_or("null".to_owned(), java_date);
        format!(
            "{}=\"{value}\", version:0, domain:{}, path:{}, expiry:{expiry}",
            self.name, self.domain, self.path
        )
    }
}

/// The client's `BasicCookieStore` under `DefaultCookieSpec`, whose `Set-Cookie` headers without a `Version` are
/// `NetscapeDraftSpec`'s (checked on the oracle 2026-10-11): the default
/// path is the request path's directory, `Max-Age` is ignored, `Expires` is `EEE, dd-MMM-yy HH:mm:ss z`, a cookie
/// is sent when its domain, path and `Secure` match, in identity order, as `name=value; ...`.
#[derive(Default)]
struct CookieStore(std::sync::Mutex<Vec<Cookie>>);

const COOKIES_CATEGORY: &str = "org.apache.http.client.protocol.ResponseProcessCookies";

impl CookieStore {
    /// `RequestAddCookies`: the `Cookie` header for a request, `None` when no cookie matches.
    fn header(&self, origin: &CookieOrigin, now: i64) -> Option<String> {
        let mut cookies = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // `BasicCookieStore.clearExpired` happens as `RequestAddCookies` meets them.
        cookies.retain(|c| c.expires.is_none_or(|e| e > now));
        let matched: Vec<String> = cookies
            .iter()
            .filter(|c| cookie_matches(c, origin))
            .map(|c| match &c.value {
                Some(v) => format!("{}={v}", c.name),
                None => c.name.clone(),
            })
            .collect();
        (!matched.is_empty()).then(|| matched.join("; "))
    }

    /// `ResponseProcessCookies` for one `Set-Cookie` value: parsed, validated and stored, or Apache's WARN.
    fn process(&self, header: &str, origin: &CookieOrigin, now: i64) {
        let cookie = match parse_cookie(header, origin) {
            Ok(Some(c)) => c,
            Ok(None) => return,
            Err(message) => {
                log(
                    crate::logging::Level::Warn,
                    COOKIES_CATEGORY,
                    &format!("Invalid cookie header: \"Set-Cookie: {header}\". {message}"),
                );
                return;
            }
        };
        // `BasicDomainHandler.validate`.
        if origin.host != cookie.domain && !domain_match(&cookie.domain, &origin.host) {
            log(
                crate::logging::Level::Warn,
                COOKIES_CATEGORY,
                &format!(
                    "Cookie rejected [{}] Illegal 'domain' attribute \"{}\". Domain of origin: \"{}\"",
                    cookie.describe(),
                    cookie.domain,
                    origin.host
                ),
            );
            return;
        }
        // `BasicCookieStore.addCookie`: replaces the cookie of the same identity; an expired one only removes it.
        let mut cookies = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let identity = cookie.identity();
        cookies.retain(|c| c.identity() != identity);
        if cookie.expires.is_none_or(|e| e > now) {
            let at = cookies.partition_point(|c| c.identity() < identity);
            cookies.insert(at, cookie);
        }
    }
}

/// `NetscapeDraftHeaderParser` and `CookieSpecBase.parse`: `Ok(None)` for a header Apache drops without a word (an
/// empty name).
fn parse_cookie(header: &str, origin: &CookieOrigin) -> Result<Option<Cookie>, String> {
    let mut parts = header.split(';');
    let first = parts.next().unwrap_or_default();
    let (name, value) = match first.split_once('=') {
        Some((n, v)) => (n.trim(), Some(v.trim().to_owned())),
        None => (first.trim(), None),
    };
    if name.is_empty() {
        return Ok(None);
    }
    // `CookieSpecBase.getDefaultPath`.
    let default_path = match origin.path.rfind('/') {
        Some(0) => "/".to_owned(),
        Some(i) => origin.path[..i].to_owned(),
        None => origin.path.clone(),
    };
    let mut cookie = Cookie {
        name: name.to_owned(),
        value,
        domain: origin.host.clone(),
        domain_attribute: false,
        path: default_path,
        secure: false,
        expires: None,
    };
    for attribute in parts {
        let (key, value) = match attribute.split_once('=') {
            Some((k, v)) => (k.trim().to_lowercase(), Some(v.trim())),
            None => (attribute.trim().to_lowercase(), None),
        };
        match key.as_str() {
            "path" => {
                cookie.path = value
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or("/")
                    .to_owned();
            }
            "domain" => {
                let Some(value) = value.filter(|v| !v.trim().is_empty()) else {
                    return Err("Blank or null value for domain attribute".to_owned());
                };
                if !value.ends_with('.') {
                    cookie.domain = value.trim_start_matches('.').to_lowercase();
                    cookie.domain_attribute = true;
                }
            }
            "secure" => cookie.secure = true,
            "expires" => {
                let Some(value) = value else {
                    return Err("Missing value for 'expires' attribute".to_owned());
                };
                cookie.expires = Some(
                    netscape_expires(value)
                        .ok_or_else(|| format!("Invalid 'expires' attribute: {value}"))?,
                );
            }
            _ => {}
        }
    }
    Ok(Some(cookie))
}

/// `BasicDomainHandler.domainMatch`.
fn domain_match(domain: &str, host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    match host.strip_suffix(domain) {
        Some("") => true,
        Some(prefix) => prefix.len() > 1 && prefix.ends_with('.'),
        None => false,
    }
}

/// `BasicDomainHandler.match`, `BasicPathHandler.match`, `BasicSecureHandler.match`.
fn cookie_matches(cookie: &Cookie, origin: &CookieOrigin) -> bool {
    let domain = cookie.domain.trim_start_matches('.').to_lowercase();
    let domain_ok =
        origin.host == domain || (cookie.domain_attribute && domain_match(&domain, &origin.host));
    let mut path = cookie.path.as_str();
    if path.len() > 1 && path.ends_with('/') {
        path = &path[..path.len() - 1];
    }
    let path_ok = origin.path.starts_with(path)
        && (path == "/"
            || origin.path.len() == path.len()
            || origin.path.as_bytes()[path.len()] == b'/');
    domain_ok && path_ok && (!cookie.secure || origin.secure)
}

/// `DateUtils.parseDate(value, {"EEE, dd-MMM-yy HH:mm:ss z"})`: a two-digit year counts from 2000; the zone is `GMT`,
/// `UTC`, `UT`, `GMT±hh[:mm]` or `±hhmm`. Seconds since the epoch.
fn netscape_expires(value: &str) -> Option<i64> {
    let (_, rest) = value.split_once(',')?;
    let rest = rest.trim_start();
    let (date, rest) = rest.split_once(' ')?;
    let mut date = date.split('-');
    let day: u32 = date.next()?.parse().ok()?;
    let month = date.next()?.to_lowercase();
    let year_text = date.next()?;
    let mut year: i64 = year_text.parse().ok()?;
    if year_text.len() <= 2 {
        year += 2000;
    }
    let month = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|m| month.starts_with(m))? as u32
        + 1;
    let rest = rest.trim_start();
    let (time, zone) = rest.split_once(' ')?;
    let mut time = time.split(':');
    let (h, m, s): (i64, i64, i64) = (
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
        time.next()?.parse().ok()?,
    );
    let zone = zone.trim();
    let zone = zone.split_whitespace().next()?;
    let offset = match zone.to_ascii_uppercase().as_str() {
        "GMT" | "UTC" | "UT" | "Z" => 0,
        z => {
            let signed = z.strip_prefix("GMT").unwrap_or(z);
            let (sign, digits) = match signed.split_at_checked(1)? {
                ("+", d) => (1, d),
                ("-", d) => (-1, d),
                _ => return None,
            };
            let (hh, mm) = match digits.split_once(':') {
                Some((hh, mm)) => (hh.parse::<i64>().ok()?, mm.parse::<i64>().ok()?),
                None if digits.len() == 4 => (digits[..2].parse().ok()?, digits[2..].parse().ok()?),
                None => (digits.parse().ok()?, 0),
            };
            sign * (hh * 3600 + mm * 60)
        }
    };
    if !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + s - offset)
}

/// Days since the epoch of a proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `Date.toString()` in UTC (the oracle image's zone): `Wed Oct 21 07:28:00 UTC 2035`.
fn java_date(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    // Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{} {} {day:02} {:02}:{:02}:{:02} UTC {year}",
        DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)],
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// How long `HttpRequestExecutor` waits for a `100 Continue` before it sends the entity anyway.
const WAIT_FOR_CONTINUE: Duration = Duration::from_secs(3);

/// A request entity, sent at once or held back until a `100 Continue` arrives or [`WAIT_FOR_CONTINUE`] passes.
struct Entity {
    data: Option<Bytes>,
    gate: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    /// Set when a final answer came before the gate opened: the entity is never sent.
    withheld: Arc<std::sync::atomic::AtomicBool>,
}

/// What lets a held entity go, and what keeps it back.
struct Gate {
    open: Arc<tokio::sync::Notify>,
    withheld: Arc<std::sync::atomic::AtomicBool>,
}

impl Entity {
    fn now(data: Bytes) -> Entity {
        Entity {
            data: (!data.is_empty()).then_some(data),
            gate: None,
            withheld: Arc::default(),
        }
    }

    /// The entity and what opens its gate.
    fn after_continue(data: Bytes) -> (Entity, Option<Gate>) {
        let notify = Arc::new(tokio::sync::Notify::new());
        let opened = notify.clone();
        let withheld = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = async move {
            tokio::select! {
                () = opened.notified() => {}
                () = tokio::time::sleep(WAIT_FOR_CONTINUE) => {}
            }
        };
        (
            Entity {
                data: Some(data),
                gate: Some(Box::pin(gate)),
                withheld: withheld.clone(),
            },
            Some(Gate {
                open: notify,
                withheld,
            }),
        )
    }
}

impl hyper::body::Body for Entity {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        if let Some(gate) = self.gate.as_mut() {
            if gate.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.gate = None;
        }
        if self.data.is_some() && self.withheld.load(std::sync::atomic::Ordering::Acquire) {
            self.data = None;
            return Poll::Ready(Some(Err(std::io::Error::other("entity withheld"))));
        }
        Poll::Ready(self.data.take().map(|d| Ok(hyper::body::Frame::data(d))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.data.as_ref().map_or(0, |d| d.len() as u64))
    }
}

/// `f` bounded by the socket timeout: `Read timed out` when it passes.
async fn within<T>(timeout: Option<Duration>, f: impl Future<Output = T>) -> Result<T, JavaError> {
    match timeout {
        Some(t) => tokio::time::timeout(t, f)
            .await
            .map_err(|_| JavaError::read_timed_out()),
        None => Ok(f.await),
    }
}

/// `ResponseContentEncoding`: `gzip`/`x-gzip` and `deflate` (zlib, else raw) decoded, `Content-Length`,
/// `Content-Encoding` and `Content-MD5` dropped; other codings are left as they are.
fn decode(headers: &mut Vec<(String, String)>, body: Vec<u8>) -> Result<Vec<u8>, JavaError> {
    use std::io::Read;
    let Some(coding) = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
    else {
        return Ok(body);
    };
    if body.is_empty() {
        return Ok(body);
    }
    let mut out = Vec::new();
    match coding.as_str() {
        "gzip" | "x-gzip" => {
            flate2::read::MultiGzDecoder::new(body.as_slice())
                .read_to_end(&mut out)
                .map_err(|_| JavaError::new("java.util.zip.ZipException", "Not in GZIP format"))?;
        }
        "deflate" => {
            if flate2::read::ZlibDecoder::new(body.as_slice())
                .read_to_end(&mut out)
                .is_err()
            {
                out.clear();
                flate2::read::DeflateDecoder::new(body.as_slice())
                    .read_to_end(&mut out)
                    .map_err(|e| JavaError::new("java.util.zip.ZipException", e.to_string()))?;
            }
        }
        _ => return Ok(body),
    }
    headers.retain(|(n, _)| {
        !["content-length", "content-encoding", "content-md5"]
            .iter()
            .any(|h| n.eq_ignore_ascii_case(h))
    });
    Ok(out)
}

/// A relative `Location` against the request's URL (`URIUtils.resolve`).
fn resolve(base: &str, location: &str) -> String {
    if location.contains("://") {
        return location.to_owned();
    }
    let Ok(target) = Target::parse(base) else {
        return location.to_owned();
    };
    let origin = format!("{}://{}", target.scheme, target.authority);
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{}://{rest}", target.scheme);
    }
    if location.starts_with('/') {
        return format!("{origin}{location}");
    }
    let path = base[base.find("://").map_or(0, |i| i + 3)..]
        .find('/')
        .map(|i| &base[base.find("://").map_or(0, |i| i + 3) + i..])
        .unwrap_or("/");
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    format!("{origin}{dir}{location}")
}

/// The target of a URL as Apache's `URIUtils.extractHost` sees it.
struct Target {
    scheme: String,
    https: bool,
    /// The authority as written, without user info: the `Host` header.
    authority: String,
    /// The host name as written (an IPv6 literal in brackets).
    host: String,
    /// The port, defaulted by scheme.
    port: u16,
}

impl Target {
    fn parse(url: &str) -> Result<Target, JavaError> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| {
            JavaError::new(
                "org.apache.http.client.ClientProtocolException",
                format!("URI does not specify a valid host name: {url}"),
            )
        })?;
        let scheme = scheme.to_ascii_lowercase();
        let https = match scheme.as_str() {
            "https" => true,
            "http" => false,
            other => {
                return Err(JavaError::new(
                    "org.apache.http.conn.UnsupportedSchemeException",
                    format!("{other} protocol is not supported"),
                ));
            }
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, a)| a)
            .to_owned();
        let (host, port) = split_authority(&authority);
        if host.is_empty() {
            return Err(JavaError::new(
                "org.apache.http.client.ClientProtocolException",
                format!("URI does not specify a valid host name: {url}"),
            ));
        }
        Ok(Target {
            port: port.unwrap_or(if https { 443 } else { 80 }),
            scheme,
            https,
            authority,
            host,
        })
    }
}

fn illegal_uri(url: &str) -> JavaError {
    JavaError::new(
        "java.lang.IllegalArgumentException",
        format!("Illegal character in URI: {url}"),
    )
}

fn illegal_header(text: &str) -> JavaError {
    JavaError::new(
        "java.lang.IllegalArgumentException",
        format!("Invalid header: {text}"),
    )
}

/// Extensions that make hyper write each of `names` as spelled here rather than title-cased.
///
/// hyper 1.x writes a request's header names from the header-case map in its extensions (`HeaderCaseMap`, whatever
/// the connection's builder flags say), but the map's type is private: the one documented way to get one is a
/// connection with `preserve_header_case`, which records the spellings of what it reads, for forwarding "in a
/// proxy-like fashion". So hyper reads an answer naming these headers from an in-memory pipe, and that answer's
/// extensions go onto the request. Cached per name list (a handful of shapes); `Default` if hyper cannot read it,
/// which leaves the names title-cased.
async fn header_case(names: Vec<String>) -> http::Extensions {
    static CACHE: OnceLock<
        std::sync::Mutex<std::collections::HashMap<Vec<String>, http::Extensions>>,
    > = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(found) = cache.lock().ok().and_then(|c| c.get(&names).cloned()) {
        return found;
    }
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake::<_, http_body_util::Empty<Bytes>>(TokioIo::new(near))
        .await
    else {
        return http::Extensions::default();
    };
    // `204` carries no body whatever the headers say; `0` is a valid value for each of them (`Content-Length`).
    let mut head = b"HTTP/1.1 204 No Content\r\n".to_vec();
    for name in &names {
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": 0\r\n");
    }
    head.extend_from_slice(b"\r\n");
    // The answer goes out once the request is read: an idle client connection refuses unsolicited bytes.
    let answer = async move {
        let mut seen = Vec::new();
        let mut buf = [0u8; 512];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            match far.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        let _ = far.write_all(&head).await;
        // Held open until the head is read.
        std::future::pending::<()>().await;
    };
    let request = http::Request::new(http_body_util::Empty::<Bytes>::new());
    let read = async move {
        tokio::select! {
            r = sender.send_request(request) => r.ok(),
            () = answer => None,
        }
    };
    tokio::pin!(conn);
    let response = tokio::select! {
        r = read => r,
        _ = &mut conn => None,
    };
    let Some(mut response) = response else {
        return http::Extensions::default();
    };
    let extensions = std::mem::take(response.extensions_mut());
    if let Ok(mut c) = cache.lock() {
        c.insert(names, extensions.clone());
    }
    extensions
}

/// The exception behind a failed exchange: the connector's own, or what Apache's connection throws for hyper's.
fn client_error(e: &hyper_util::client::legacy::Error, target: &Target) -> JavaError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if let Some(java) = s.downcast_ref::<JavaError>() {
            return java.clone();
        }
        if let Some(h) = s.downcast_ref::<hyper::Error>() {
            if h.is_incomplete_message() || h.is_canceled() || h.is_closed() {
                return JavaError::new(
                    "org.apache.http.NoHttpResponseException",
                    "The target server failed to respond",
                );
            }
        }
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return io_error(io);
        }
        source = s.source();
    }
    JavaError::new(
        "org.apache.http.client.ClientProtocolException",
        format!("{}:{}: {e}", target.host, target.port),
    )
}

fn body_error(e: &hyper::Error) -> JavaError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return io_error(io);
        }
        source = s.source();
    }
    JavaError::new(
        "org.apache.http.ConnectionClosedException",
        "Premature end of Content-Length delimited message body",
    )
}

fn io_error(e: &std::io::Error) -> JavaError {
    match e.kind() {
        std::io::ErrorKind::ConnectionReset => {
            JavaError::new("java.net.SocketException", "Connection reset")
        }
        std::io::ErrorKind::BrokenPipe => JavaError::new("java.net.SocketException", "Broken pipe"),
        std::io::ErrorKind::UnexpectedEof => JavaError::new(
            "org.apache.http.ConnectionClosedException",
            "Premature end of Content-Length delimited message body",
        ),
        _ => JavaError::new("java.io.IOException", strip_os_error(&e.to_string())),
    }
}

/// `"Connection refused (os error 111)"` without the code.
fn strip_os_error(text: &str) -> String {
    text.split(" (os error").next().unwrap_or(text).to_owned()
}

// ---------------------------------------------------------------------------------------------------------------
// The connector
// ---------------------------------------------------------------------------------------------------------------

/// `DefaultHttpClientConnectionOperator` and `MainClientExec.establishRoute`: a TCP connection to the target or its
/// proxy, a `CONNECT` tunnel for HTTPS through a proxy, then TLS for HTTPS.
#[derive(Clone)]
struct Connector {
    conns: Conns,
    tls: Arc<rustls::ClientConfig>,
    proxies: Arc<ProxyMappings>,
    connect_timeout: Option<Duration>,
    socket_timeout: Option<Duration>,
}

impl tower_service::Service<http::Uri> for Connector {
    type Response = Conn;
    type Error = JavaError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, JavaError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), JavaError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: http::Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { this.connect(dst).await })
    }
}

impl Connector {
    async fn connect(&self, dst: http::Uri) -> Result<Conn, JavaError> {
        let https = dst.scheme_str() == Some("https");
        let host = dst.host().unwrap_or_default().to_owned();
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = dst.port_u16().unwrap_or(if https { 443 } else { 80 });
        let proxy = self.proxies.proxy_for(&host);
        let tcp = match &proxy {
            None => tcp_connect(&bare, port, self.connect_timeout).await?,
            Some(proxy) => {
                let proxy_bare = proxy
                    .host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                tcp_connect(&proxy_bare, proxy.port, self.connect_timeout).await?
            }
        };
        let state = self.conns.register(&dst);
        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        let handshake = |name: &str| {
            ServerName::try_from(name.to_owned()).map_err(|_| {
                JavaError::new(
                    "javax.net.ssl.SSLHandshakeException",
                    format!("No name matching {name} found"),
                )
            })
        };
        // The target's `Host` as the caller wrote it, a tunnel's too (a default port is left out by Apache).
        let authority = dst
            .authority()
            .map(|a| a.as_str().rsplit('@').next().unwrap_or_default().to_owned())
            .unwrap_or_default();
        match proxy {
            None if !https => Ok(Conn::new(Stream::Plain(tcp), false, state)),
            None => {
                let tls = within(
                    self.socket_timeout,
                    connector.connect(handshake(&bare)?, tcp),
                )
                .await?
                .map_err(|e| ssl_error(&e, &bare))?;
                Ok(Conn::new(Stream::Tls(Box::new(tls)), false, state))
            }
            Some(proxy) if !proxy.secure => {
                if !https {
                    return Ok(Conn::new(Stream::Plain(tcp), true, state));
                }
                let mut tcp = tcp;
                within(
                    self.socket_timeout,
                    tunnel(&mut tcp, &host, port, &authority, &proxy.credentials),
                )
                .await??;
                let tls = within(
                    self.socket_timeout,
                    connector.connect(handshake(&bare)?, tcp),
                )
                .await?
                .map_err(|e| ssl_error(&e, &bare))?;
                Ok(Conn::new(Stream::Tls(Box::new(tls)), false, state))
            }
            Some(proxy) => {
                // TLS to the proxy, verified like a target's, then the request or a `CONNECT` inside it.
                let proxy_bare = proxy
                    .host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                let mut outer = within(
                    self.socket_timeout,
                    connector.connect(handshake(&proxy_bare)?, tcp),
                )
                .await?
                .map_err(|e| ssl_error(&e, &proxy_bare))?;
                if !https {
                    return Ok(Conn::new(Stream::Tls(Box::new(outer)), true, state));
                }
                within(
                    self.socket_timeout,
                    tunnel(&mut outer, &host, port, &authority, &proxy.credentials),
                )
                .await??;
                let inner = within(
                    self.socket_timeout,
                    connector.connect(handshake(&bare)?, outer),
                )
                .await?
                .map_err(|e| ssl_error(&e, &bare))?;
                Ok(Conn::new(Stream::TlsInTls(Box::new(inner)), false, state))
            }
        }
    }
}

/// `MainClientExec.createTunnelToTarget`: `CONNECT host:port` with `Host` and `User-Agent`; any answer but 2xx refuses.
async fn tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    tcp: &mut S,
    host: &str,
    port: u16,
    authority: &str,
    credentials: &Option<(String, String)>,
) -> Result<(), JavaError> {
    let mut authorization: Option<String> = None;
    // A resend without a header happens once; a `Digest` answer is repeated while the proxy says `stale=true`.
    let mut resent = false;
    loop {
        let mut request = format!(
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {USER_AGENT}\r\n"
        );
        if let Some(authorization) = &authorization {
            request.push_str(&format!("Proxy-Authorization: {authorization}\r\n"));
        }
        request.push_str("\r\n");
        tcp.write_all(request.as_bytes())
            .await
            .map_err(|e| io_error(&e))?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tcp.read(&mut byte).await.map_err(|e| io_error(&e))? == 0 {
                return Err(JavaError::new(
                    "org.apache.http.NoHttpResponseException",
                    "The target server failed to respond",
                ));
            }
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let status_line = text.lines().next().unwrap_or_default().to_owned();
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let digest_sent = authorization
            .as_deref()
            .is_some_and(|a| a.starts_with("Digest "));
        if status == 407 && !resent && (authorization.is_none() || digest_sent) {
            // `MainClientExec.createTunnelToTarget`: the first CONNECT carries no credentials; the 407 challenge is
            // answered on the same connection once, again for a `Digest` challenge flagged `stale=true`, and a
            // challenge nothing answers sends the CONNECT again without a header (the oracle, 2026-12-24).
            let challenges: Vec<&str> = text
                .lines()
                .filter_map(|l| l.split_once(':'))
                .filter(|(n, _)| n.eq_ignore_ascii_case("proxy-authenticate"))
                .map(|(_, v)| v)
                .collect();
            if digest_sent && !digest_stale(&challenges) {
                return tunnel_answer(status, &status_line);
            }
            let answer = proxy_answer(
                credentials,
                &challenges,
                "CONNECT",
                &format!("{host}:{port}"),
                None,
            );
            if answer.is_some() {
                let length = text
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                tcp.read_exact(&mut body).await.map_err(|e| io_error(&e))?;
            }
            match answer {
                Some(ProxyAnswer::Header(answer)) => {
                    authorization = Some(answer);
                    continue;
                }
                Some(ProxyAnswer::Resend) => {
                    resent = true;
                    authorization = None;
                    continue;
                }
                None => {}
            }
        }
        return tunnel_answer(status, &status_line);
    }
}

fn tunnel_answer(status: u16, status_line: &str) -> Result<(), JavaError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(JavaError::new(
            "org.apache.http.impl.execchain.TunnelRefusedException",
            format!("CONNECT refused by proxy: {status_line}"),
        ))
    }
}

/// `InetAddress.toString()`: `host/ip`, `/ip` for a literal; IPv6 in Java's long form.
fn inet_address(host: &str, literal: bool, ip: IpAddr) -> String {
    let ip = java_ip(ip);
    if literal {
        format!("/{ip}")
    } else {
        format!("{host}/{ip}")
    }
}

/// `InetAddress.getAllByName` (IPv4 first), then each address in turn; the last failure is the exception.
async fn tcp_connect(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<TcpStream, JavaError> {
    let literal = host.parse::<IpAddr>().ok();
    let mut addresses: Vec<SocketAddr> = match literal {
        Some(ip) => vec![SocketAddr::new(ip, port)],
        None => {
            if recently_unknown(host) {
                return Err(JavaError::new(
                    "java.net.UnknownHostException",
                    host.to_owned(),
                ));
            }
            if let Some(ips) = recently_resolved(host) {
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            } else {
                match tokio::net::lookup_host((host, port)).await {
                    Ok(found) => {
                        let found: Vec<SocketAddr> = found.collect();
                        remember_resolved(host, &found);
                        found
                    }
                    Err(e) => {
                        remember_unknown(host);
                        return Err(unknown_host(host, &e));
                    }
                }
            }
        }
    };
    addresses.sort_by_key(|a| a.is_ipv6());
    addresses.dedup();
    if addresses.is_empty() {
        return Err(JavaError::new(
            "java.net.UnknownHostException",
            host.to_owned(),
        ));
    }
    let shown = || {
        let list: Vec<String> = addresses
            .iter()
            .map(|a| inet_address(host, literal.is_some(), a.ip()))
            .collect();
        let shown_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        format!(
            "Connect to {shown_host}:{port} [{}] failed",
            list.join(", ")
        )
    };
    let mut last = None;
    for address in &addresses {
        let attempt = TcpStream::connect(address);
        let result = match timeout {
            Some(t) => match tokio::time::timeout(t, attempt).await {
                Ok(r) => r,
                Err(_) => {
                    last = Some(
                        JavaError::new(
                            "org.apache.http.conn.ConnectTimeoutException",
                            format!("{}: Connect timed out", shown()),
                        )
                        .caused_by("java.net.SocketTimeoutException: Connect timed out"),
                    );
                    continue;
                }
            },
            None => attempt.await,
        };
        match result {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => {
                last = Some(match e.kind() {
                    std::io::ErrorKind::HostUnreachable => {
                        JavaError::new("java.net.NoRouteToHostException", "No route to host")
                    }
                    _ => {
                        let reason = match e.kind() {
                            std::io::ErrorKind::ConnectionRefused => {
                                "Connection refused".to_owned()
                            }
                            std::io::ErrorKind::NetworkUnreachable => {
                                "Network is unreachable".to_owned()
                            }
                            _ => strip_os_error(&e.to_string()),
                        };
                        JavaError::new(
                            "org.apache.http.conn.HttpHostConnectException",
                            format!("{}: {reason}", shown()),
                        )
                        .caused_by(format!("java.net.ConnectException: {reason}"))
                    }
                });
            }
        }
    }
    Err(last.expect("at least one address"))
}

/// The JDK's negative lookup cache (`networkaddress.cache.negative.ttl`, 10 s): a name that failed to resolve fails
/// again, with no reason, until the entry expires (checked on the oracle, 2026-12-23: the second of two requests
/// within a second is `UnknownHostException: <host>`, one after 11 s has the reason again).
const NEGATIVE_LOOKUP_TTL: Duration = Duration::from_secs(10);

static UNKNOWN_HOSTS: std::sync::Mutex<Vec<(String, std::time::Instant)>> =
    std::sync::Mutex::new(Vec::new());

/// The JDK's positive lookup cache (`networkaddress.cache.ttl` unset: 30 s): a name resolved within the last 30 s
/// keeps its addresses, even when the name has moved since (the oracle, 2026-12-24: a container alias moved to
/// another container was still connected at the old address 14 s later, `No route to host`).
const POSITIVE_LOOKUP_TTL: Duration = Duration::from_secs(30);

type ResolvedHosts = Vec<(String, std::time::Instant, Vec<IpAddr>)>;
static RESOLVED_HOSTS: std::sync::Mutex<ResolvedHosts> = std::sync::Mutex::new(Vec::new());

fn recently_resolved(host: &str) -> Option<Vec<IpAddr>> {
    let key = host.to_lowercase();
    let mut known = RESOLVED_HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    known.retain(|(_, at, _)| at.elapsed() < POSITIVE_LOOKUP_TTL);
    known
        .iter()
        .find(|(name, _, _)| *name == key)
        .map(|(_, _, ips)| ips.clone())
}

fn remember_resolved(host: &str, addresses: &[SocketAddr]) {
    let key = host.to_lowercase();
    let mut known = RESOLVED_HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    if !known.iter().any(|(name, _, _)| *name == key) {
        known.push((
            key,
            std::time::Instant::now(),
            addresses.iter().map(SocketAddr::ip).collect(),
        ));
    }
}

fn recently_unknown(host: &str) -> bool {
    let key = host.to_lowercase();
    let mut known = UNKNOWN_HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    known.retain(|(_, at)| at.elapsed() < NEGATIVE_LOOKUP_TTL);
    known.iter().any(|(name, _)| *name == key)
}

fn remember_unknown(host: &str) {
    let key = host.to_lowercase();
    let mut known = UNKNOWN_HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    if !known.iter().any(|(name, _)| *name == key) {
        known.push((key, std::time::Instant::now()));
    }
}

/// `UnknownHostException`: `host: <getaddrinfo's reason>` (`System error` where the resolver gives no reason).
fn unknown_host(host: &str, e: &std::io::Error) -> JavaError {
    let text = e.to_string();
    let reason = text
        .strip_prefix("failed to lookup address information: ")
        .map(str::to_owned)
        .unwrap_or_else(|| "System error".to_owned());
    let reason = if reason.contains("os error") {
        "System error".to_owned()
    } else {
        reason
    };
    JavaError::new("java.net.UnknownHostException", format!("{host}: {reason}"))
}

/// What JSSE and Apache's host name verifier throw for a failed handshake.
fn ssl_error(e: &std::io::Error, host: &str) -> JavaError {
    const PKIX: &str = "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    const NO_PATH: &str = "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    let tls = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    match tls {
        // As the oracle logs it (2026-10-11, an `import-config` GET of an untrusted server).
        Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)) => JavaError::new(
            "javax.net.ssl.SSLHandshakeException",
            format!("(certificate_unknown) {PKIX}"),
        )
        .caused_by(format!("sun.security.validator.ValidatorException: {PKIX}"))
        .caused_by(NO_PATH),
        Some(rustls::Error::InvalidCertificate(CertificateError::Other(other)))
            if other.0.downcast_ref::<PeerUnverified>().is_some() =>
        {
            JavaError::new(
                "javax.net.ssl.SSLPeerUnverifiedException",
                other.0.to_string(),
            )
        }
        Some(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )) => JavaError::new(
            "javax.net.ssl.SSLPeerUnverifiedException",
            format!("Certificate for <{host}> doesn't match any of the subject alternative names"),
        ),
        Some(rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => JavaError::new(
            "javax.net.ssl.SSLHandshakeException",
            "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed",
        ),
        Some(other) => JavaError::new("javax.net.ssl.SSLHandshakeException", other.to_string()),
        None if e.kind() == std::io::ErrorKind::UnexpectedEof => JavaError::new(
            "javax.net.ssl.SSLHandshakeException",
            "Remote host terminated the handshake",
        ),
        None => io_error(e),
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    /// An `https` target through the tunnel of an `https` proxy: TLS inside TLS.
    TlsInTls(Box<tokio_rustls::client::TlsStream<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Stream::TlsInTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Stream::TlsInTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Stream::TlsInTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Stream::TlsInTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A connection of the pool; `proxied` asks hyper for the absolute-form request target.
///
/// Nothing is read before the first request bytes are written. Apache's `MainClientExec` sends the request and only
/// then reads the response, so an answer the server writes as soon as it accepts (before reading the request) is still
/// that request's response. hyper polls a fresh pooled connection for reads while it is idle and fails the request it
/// is then handed with `UnexpectedMessage` when bytes are already there.
struct Conn {
    io: TokioIo<Stream>,
    proxied: bool,
    /// Whether a request has started on this connection; until then reads wait.
    written: bool,
    /// The read that waits for the first write.
    reader: Option<std::task::Waker>,
    /// Present with `connection-ttl-millis`: the connection's age and lease state.
    state: Option<Arc<ConnState>>,
}

impl Conn {
    fn new(stream: Stream, proxied: bool, state: Option<Arc<ConnState>>) -> Conn {
        Conn {
            io: TokioIo::new(stream),
            proxied,
            written: false,
            reader: None,
            state,
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            state.gone.notify_one();
        }
    }
}

impl hyper::rt::Read for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(state) = &this.state {
            if state.closing.load(std::sync::atomic::Ordering::Acquire) {
                // Closed at a lease that found it past its time to live: end of stream.
                return Poll::Ready(Ok(()));
            }
            *state.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        }
        if !this.written {
            this.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Some(state) = &this.state {
            state.busy.store(true, std::sync::atomic::Ordering::Release);
        }
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) && !this.written {
            this.written = true;
            if let Some(reader) = this.reader.take() {
                reader.wake();
            }
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        let connected = Connected::new().proxy(self.proxied);
        match &self.state {
            Some(state) => connected.extra(state.clone()),
            None => connected,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The pool's bounds
// ---------------------------------------------------------------------------------------------------------------

/// `PoolingHttpClientConnectionManager`'s bounds: `connection-pool-size` connections in all and
/// `max-pooled-per-route` of one route (leased connections count, so a request waits for a free one), a wait of at
/// most `connection-request-timeout-millis` (`ConnectionPoolTimeoutException`), and `connection-ttl-millis`, checked
/// when a route is leased (the oracle, 2026-12-22: an expired connection is closed by the next request to its route,
/// which opens a new one).
struct Leases {
    total: Arc<tokio::sync::Semaphore>,
    size: usize,
    per_route: usize,
    routes: std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Semaphore>>>,
    timeout: Option<Duration>,
    conns: Conns,
}

/// The connections `connection-ttl-millis` watches.
#[derive(Clone)]
struct Conns {
    ttl: Option<Duration>,
    all: Arc<std::sync::Mutex<Vec<std::sync::Weak<ConnState>>>>,
}

/// A connection's age and whether a lease holds it.
struct ConnState {
    route: String,
    born: std::time::Instant,
    /// From connect (or a request's first write) until the lease that used it ends.
    busy: std::sync::atomic::AtomicBool,
    /// When the lease that used it ended: the connection that has been idle longest is the one closed to make room.
    idle_since: std::sync::Mutex<std::time::Instant>,
    /// Set by a lease that found the connection past its time to live: the next read is the end of the stream.
    closing: std::sync::atomic::AtomicBool,
    reader: std::sync::Mutex<Option<std::task::Waker>>,
    /// Notified when the connection is dropped.
    gone: tokio::sync::Notify,
}

/// The pool key of a request: scheme, host and port.
fn route_key(uri: &http::Uri) -> String {
    let https = uri.scheme_str() == Some("https");
    format!(
        "{}://{}:{}",
        if https { "https" } else { "http" },
        uri.host().unwrap_or_default().to_ascii_lowercase(),
        uri.port_u16().unwrap_or(if https { 443 } else { 80 })
    )
}

impl Conns {
    fn register(&self, dst: &http::Uri) -> Option<Arc<ConnState>> {
        let state = Arc::new(ConnState {
            route: route_key(dst),
            born: std::time::Instant::now(),
            idle_since: std::sync::Mutex::new(std::time::Instant::now()),
            busy: std::sync::atomic::AtomicBool::new(true),
            closing: std::sync::atomic::AtomicBool::new(false),
            reader: std::sync::Mutex::new(None),
            gone: tokio::sync::Notify::new(),
        });
        let mut all = self.all.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&state));
        Some(state)
    }
}

impl Leases {
    fn new(options: &Options) -> Leases {
        Leases {
            total: Arc::new(tokio::sync::Semaphore::new(options.connection_pool_size)),
            size: options.connection_pool_size,
            per_route: options.max_pooled_per_route,
            routes: std::sync::Mutex::default(),
            timeout: options.connection_request_timeout,
            conns: Conns {
                ttl: options.connection_ttl,
                all: Arc::default(),
            },
        }
    }

    /// `leaseConnection`: waits for a free connection of the route and of the pool, then closes the route's idle
    /// connections past their time to live.
    async fn lease(&self, route: &str) -> Result<Lease, JavaError> {
        let route_slots = self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(route.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.per_route)))
            .clone();
        let total = self.total.clone();
        let acquire = async move {
            let by_route = route_slots.acquire_owned().await;
            let by_pool = total.acquire_owned().await;
            (by_route, by_pool)
        };
        let (by_route, by_pool) = match self.timeout {
            Some(limit) => tokio::time::timeout(limit, acquire).await.map_err(|_| {
                JavaError::new(
                    "org.apache.http.conn.ConnectionPoolTimeoutException",
                    "Timeout waiting for connection from pool",
                )
            })?,
            None => acquire.await,
        };
        self.close_expired(route).await;
        self.make_room(route).await;
        Ok(Lease {
            _by_route: by_route.ok(),
            _by_pool: by_pool.ok(),
            serving: None,
        })
    }

    async fn close_expired(&self, route: &str) {
        let Some(ttl) = self.conns.ttl else { return };
        let expired: Vec<Arc<ConnState>> = {
            let mut all = self.conns.all.lock().unwrap_or_else(|e| e.into_inner());
            all.retain(|w| w.strong_count() > 0);
            all.iter()
                .filter_map(std::sync::Weak::upgrade)
                .filter(|c| {
                    c.route == route
                        && !c.busy.load(std::sync::atomic::Ordering::Acquire)
                        && c.born.elapsed() >= ttl
                })
                .collect()
        };
        for conn in expired {
            Self::close(&conn).await;
        }
    }

    /// Closes a connection that is idle: the next read on it is the end of the stream.
    async fn close(conn: &Arc<ConnState>) {
        conn.closing
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(reader) = conn.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
            reader.wake();
        }
        // Until hyper has seen it close, the pool could still hand it out.
        let _ = tokio::time::timeout(Duration::from_secs(1), conn.gone.notified()).await;
    }

    /// Apache's pool counts idle connections against `connection-pool-size`: a request that needs a new connection
    /// while the pool holds that many closes the one idle longest, of any route, to make room (the oracle,
    /// 2026-12-24: size 2, routes A, B, C then A again: C's request closes A's idle connection, A connects anew).
    /// A route with an idle connection reuses it and closes nothing.
    async fn make_room(&self, route: &str) {
        let victim = {
            let mut all = self.conns.all.lock().unwrap_or_else(|e| e.into_inner());
            all.retain(|w| w.strong_count() > 0);
            let live: Vec<Arc<ConnState>> = all
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .filter(|c| !c.closing.load(std::sync::atomic::Ordering::Acquire))
                .collect();
            let idle = |c: &&Arc<ConnState>| !c.busy.load(std::sync::atomic::Ordering::Acquire);
            if live.len() < self.size || live.iter().filter(idle).any(|c| c.route == route) {
                return;
            }
            live.iter()
                .filter(idle)
                .min_by_key(|c| *c.idle_since.lock().unwrap_or_else(|e| e.into_inner()))
                .cloned()
        };
        if let Some(victim) = victim {
            Self::close(&victim).await;
        }
    }
}

/// A leased connection slot; the connection that served the request is idle again once the lease ends.
struct Lease {
    _by_route: Option<tokio::sync::OwnedSemaphorePermit>,
    _by_pool: Option<tokio::sync::OwnedSemaphorePermit>,
    serving: Option<Arc<ConnState>>,
}

impl Lease {
    fn serving(&mut self, conn: Option<Arc<ConnState>>) {
        self.serving = conn;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(conn) = &self.serving {
            *conn.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
            conn.busy.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

/// The key and chain of `client-keystore` (`KeystoreUtil.loadKeyStore(path, password)`, the type by extension): the
/// first private key entry, unlocked with `client-key-password`.
fn client_identity(
    path: &str,
    password: Option<&str>,
    key_password: Option<&str>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let path = path.to_owned();
    let type_name = crate::crypto::keystore::Format::type_name(None, &path, "PKCS12");
    let password = password.unwrap_or("");
    let bytes =
        std::fs::read(&path).map_err(|e| format!("{path} ({})", strip_os_error(&e.to_string())))?;
    let store = crate::crypto::keystore::load(&type_name, &bytes, password)
        .map_err(|e| e.message().to_owned())?;
    for alias in store.aliases() {
        if let Ok(Some(crate::crypto::keystore::Entry::PrivateKey { key, chain })) =
            store.entry(&alias, key_password.unwrap_or(password))
        {
            let chain = chain.into_iter().map(CertificateDer::from).collect();
            return Ok((
                chain,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8)),
            ));
        }
    }
    Err(format!("{path}: no private key entry"))
}

// ---------------------------------------------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------------------------------------------

/// The trust material and host name policy of outgoing HTTPS.
#[derive(Debug, Default)]
pub struct Trust {
    /// Trusted certificates (DER).
    pub certificates: Vec<CertificateDer<'static>>,
    /// `tls-hostname-verifier=ANY`.
    pub any_hostname: bool,
    /// The name rules of every other `tls-hostname-verifier` value.
    pub policy: HostnamePolicy,
}

/// `HostnameVerificationPolicy` but `ANY`: which Apache verifier `HttpClientBuilder.build` picks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostnamePolicy {
    /// `DefaultHostnameVerifier(PublicSuffixMatcherLoader.getDefault())`.
    #[default]
    Default,
    /// `BrowserCompatHostnameVerifier`.
    Wildcard,
    /// `StrictHostnameVerifier`.
    Strict,
}

impl HostnamePolicy {
    fn from_value(value: Option<&str>) -> HostnamePolicy {
        match value {
            Some("WILDCARD") => HostnamePolicy::Wildcard,
            Some("STRICT") => HostnamePolicy::Strict,
            _ => HostnamePolicy::Default,
        }
    }
}

/// Reads the trust store and HTTP client options for every later request; the first call wins. The error is the
/// startup failure `TruststoreBuilder` or `FileTruststoreProviderFactory` raises for a trust store it cannot load.
pub fn install(config: &Config) -> Result<(), String> {
    let (system, discovered) = Trust::merged(config)?;
    if !discovered.is_empty() {
        log_on(
            "main",
            crate::logging::Level::Info,
            "org.keycloak.truststore.TruststoreBuilder",
            &format!(
                "Found the following truststore files under directories specified in the truststore paths [{}]",
                discovered.join(", ")
            ),
        );
    }
    let trust = file_truststore_provider(config, system)?;
    let _ = TRUST.set(trust);
    let _ = OPTIONS.set(Options::from_config(config));
    Ok(())
}

static TRUST: OnceLock<Trust> = OnceLock::new();

/// The installed trust material, for the other outgoing TLS clients (the SMTP sender: `DefaultEmailSender
/// Provider.setupTruststore` uses the same `TruststoreProvider`); the default trust store until [`install`].
pub fn trust() -> &'static Trust {
    TRUST.get_or_init(|| Trust {
        certificates: default_truststore(&std::collections::BTreeMap::new()).unwrap_or_default(),
        any_hostname: false,
        policy: Default::default(),
    })
}

/// The OS CA bundles the JRE's `cacerts` is generated from (RHEL/UBI, Debian/Alpine, older RHEL, macOS and BSD).
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// `includeDefaultTruststore`: `javax.net.ssl.trustStore` when set, else the JRE trust store (here: the OS bundle).
fn default_truststore(
    system_properties: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    if let Some(path) = system_properties.get("javax.net.ssl.trustStore") {
        let type_name = crate::crypto::keystore::Format::type_name(
            system_properties
                .get("javax.net.ssl.trustStoreType")
                .map(String::as_str),
            path,
            "PKCS12",
        );
        let password = system_properties
            .get("javax.net.ssl.trustStorePassword")
            .map(String::as_str);
        return key_store_certificates(path, &type_name, password);
    }
    for bundle in SYSTEM_BUNDLES {
        if let Ok(bytes) = std::fs::read(bundle) {
            return Ok(pem_certificates(&bytes));
        }
    }
    Ok(Vec::new())
}

fn pem_certificates(bytes: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(bytes)
        .filter_map(Result::ok)
        .collect()
}

/// The trusted certificate entries of a key store file: `TruststoreBuilder.loadStore(path, type, password)`, where a
/// `None` password is Java's `null` (no integrity check).
fn key_store_certificates(
    path: &str,
    type_name: &str,
    password: Option<&str>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let fail = |e: &dyn std::fmt::Display| {
        format!("Failed to initialize truststore: {path}, type: {type_name}: {e}")
    };
    let bytes = std::fs::read(path).map_err(|e| fail(&e))?;
    let store = match password {
        Some(password) => crate::crypto::keystore::load(type_name, &bytes, password),
        None => crate::crypto::keystore::load_unprotected(type_name, &bytes),
    }
    .map_err(|e| fail(&e.message()))?;
    let mut out = Vec::new();
    for alias in store.aliases() {
        if let Ok(Some(crate::crypto::keystore::Entry::TrustedCertificate(der))) =
            store.entry(&alias, password.unwrap_or(""))
        {
            out.push(CertificateDer::from(der));
        }
    }
    Ok(out)
}

/// `TruststoreBuilder.mergeFiles`: PKCS12 files by extension, other files as PEM; directories recursively, where a
/// file that is not PEM is skipped rather than refused. Files found under directories that gave certificates are
/// added to `discovered`.
fn merge_files(
    paths: &[String],
    top_level: bool,
    into: &mut Vec<CertificateDer<'static>>,
    discovered: &mut Vec<String>,
) -> Result<(), String> {
    for path in paths {
        let p = std::path::Path::new(path);
        if p.is_dir() {
            let mut children: Vec<String> = std::fs::read_dir(p)
                .map_err(|e| {
                    format!("Failed to initialize truststore, could not merge: {path}: {e}")
                })?
                .filter_map(Result::ok)
                .map(|e| absolute(&e.path().to_string_lossy()))
                .collect();
            children.sort();
            merge_files(&children, false, into, discovered)?;
        } else if crate::crypto::keystore::Format::from_path(path)
            == Some(crate::crypto::keystore::Format::Pkcs12)
        {
            into.extend(key_store_certificates(path, "PKCS12", None)?);
            if !top_level {
                discovered.push(absolute(path));
            }
        } else {
            // The message, then its cause (`FileNotFoundException`'s `path (reason)`) on a line of its own, as
            // startup prints the chain.
            let bytes = std::fs::read(p).map_err(|e| {
                let reason = e.to_string();
                let reason = reason
                    .split(" (os error")
                    .next()
                    .unwrap_or(&reason)
                    .to_owned();
                format!(
                    "Failed to initialize truststore, could not merge: {path}\n{path} ({reason})"
                )
            })?;
            let certificates = pem_certificates(&bytes);
            if certificates.is_empty() && top_level {
                return Err(format!(
                    "Failed to initialize truststore, could not merge: {path}"
                ));
            }
            if !certificates.is_empty() && !top_level {
                discovered.push(absolute(path));
            }
            into.extend(certificates);
        }
    }
    Ok(())
}

/// `TruststoreBuilder.setCertificateEntry`: the merged store keys every certificate by the alias
/// `<subject>_<serial in hex>`, so a certificate met twice (the default trust store and a `truststore-paths` file both
/// carrying a public CA) is one entry, the later copy in the earlier place. The server's client-auth
/// `CertificateRequest` names each entry's subject once: with copies, `TruststoreDistTest`'s 270 CAs exceed the JDK
/// client's 32768-byte handshake message limit. The subject is compared as DER, not as Java's RFC 2253
/// string; a certificate that does not parse is keyed by its own bytes.
fn by_alias(certificates: Vec<CertificateDer<'static>>) -> Vec<CertificateDer<'static>> {
    use x509_cert::der::{Decode, Encode};
    let alias = |der: &CertificateDer<'_>| -> Vec<u8> {
        x509_cert::Certificate::from_der(der)
            .ok()
            .and_then(|c| {
                let tbs = &c.tbs_certificate;
                let mut key = tbs.subject.to_der().ok()?;
                key.extend_from_slice(tbs.serial_number.as_bytes());
                Some(key)
            })
            .unwrap_or_else(|| der.to_vec())
    };
    let mut out: Vec<CertificateDer<'static>> = Vec::with_capacity(certificates.len());
    let mut at = std::collections::HashMap::new();
    for certificate in certificates {
        match at.entry(alias(&certificate)) {
            std::collections::hash_map::Entry::Occupied(e) => out[*e.get()] = certificate,
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(out.len());
                out.push(certificate);
            }
        }
    }
    out
}

/// `File.getAbsolutePath()`.
fn absolute(path: &str) -> String {
    let p = std::path::Path::new(path);
    if p.is_absolute() {
        return path.to_owned();
    }
    std::env::current_dir()
        .map(|d| d.join(p).to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_owned())
}

/// `FileTruststoreProviderFactory.init`: the deprecated `spi-truststore-file-*` options (a WARN when any of `file`,
/// `password`, `type` is set; a store that cannot be loaded fails the start first, and the oracle then prints no WARN,
/// checked 2026-10-11). `file` replaces the merged trust store for outgoing HTTPS and SMTP; the host name
/// policy is `hostname-verification-policy` as the `tls-hostname-verifier` mapper answers it.
fn file_truststore_provider(config: &Config, system: Trust) -> Result<Trust, String> {
    let get =
        |p: &str| crate::providers::server_options::scope_get(config, "truststore", "file", p);
    let (file, password, kind) = (get("file"), get("password"), get("type"));
    let deprecated = file.is_some() || password.is_some() || kind.is_some();
    let certificates = match file {
        Some(path) => {
            let type_name =
                crate::crypto::keystore::Format::type_name(kind.as_deref(), &path, "PKCS12");
            let shown = absolute(&path);
            let fail = |cause: String| {
                format!(
                    "Failed to initialize TruststoreProviderFactory: {shown}, truststore type: {type_name}\n{cause}"
                )
            };
            let bytes = std::fs::read(&path)
                .map_err(|e| fail(format!("{path} ({})", strip_os_error(&e.to_string()))))?;
            let store = crate::crypto::keystore::load(
                &type_name,
                &bytes,
                password.as_deref().unwrap_or(""),
            )
            .map_err(|e| fail(e.message().to_owned()))?;
            let mut out = Vec::new();
            for alias in store.aliases() {
                if let Some(der) = store.certificate(&alias) {
                    out.push(CertificateDer::from(der));
                }
            }
            out
        }
        None => system.certificates,
    };
    // `config.get("hostname-verification-policy")` goes through the `tls-hostname-verifier` mapper
    // (`PropertyMapper.getConfigValue`), whose default `DEFAULT` wins over a value set only under the SPI key
    // (checked on the oracle over TLS, 2026-10-11: `--spi-truststore-file-hostname-verification-policy=ANY` still
    // fails a host name mismatch).
    let policy = config.mapped_value("tls-hostname-verifier");
    let any_hostname = match policy.as_deref() {
        None => false,
        Some("ANY") => true,
        Some("WILDCARD" | "STRICT" | "DEFAULT") => false,
        Some(other) => {
            return Err(format!(
                "Invalid value for 'hostname-verification-policy': {other} (must be one of: ANY, WILDCARD, STRICT, DEFAULT)"
            ));
        }
    };
    if deprecated {
        log_on(
            "main",
            crate::logging::Level::Warn,
            "org.keycloak.truststore.FileTruststoreProviderFactory",
            "Using deprecated 'spi-truststore-file-*' options. Consider using 'truststore-paths' option.",
        );
    }
    Ok(Trust {
        certificates,
        any_hostname,
        policy: HostnamePolicy::from_value(policy.as_deref()),
    })
}

const OVERRIDE_NONE: u8 = 0;
const OVERRIDE_ANY: u8 = 1;
const OVERRIDE_CHECKED: u8 = 2;

/// `disableTruststoreSpi` replaced the truststore provider with none, until [`reenable_hostname_policy`].
static TRUSTSTORE_DISABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `TestingResourceProvider.truststoreProvider` is set: once `disable` or `modify` ran, `reenable` never throws again
/// (the field keeps the original provider, which the resource's factory holds for the server's life).
static PROVIDER_REPLACED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `TestingResourceProvider.disableTruststoreSpi`: no `TruststoreProvider` until [`reenable_hostname_policy`].
pub fn disable_truststore() {
    PROVIDER_REPLACED.store(true, std::sync::atomic::Ordering::Relaxed);
    TRUSTSTORE_DISABLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether [`disable_truststore`] is in effect.
pub fn truststore_disabled() -> bool {
    TRUSTSTORE_DISABLED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The host name policy a test server set over the configured one (`TestingResourceProvider.
/// modifyTruststoreSpiHostnamePolicy` replaces the truststore provider with one of that policy).
static HOSTNAME_POLICY_OVERRIDE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(OVERRIDE_NONE);

/// Replaces the host name policy (`ANY` skips the name check, every other policy keeps it) until
/// [`reenable_hostname_policy`].
pub fn override_hostname_policy(any: bool) {
    PROVIDER_REPLACED.store(true, std::sync::atomic::Ordering::Relaxed);
    let v = if any { OVERRIDE_ANY } else { OVERRIDE_CHECKED };
    HOSTNAME_POLICY_OVERRIDE.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Restores the configured policy; false when none was replaced.
pub fn reenable_hostname_policy() -> bool {
    TRUSTSTORE_DISABLED.store(false, std::sync::atomic::Ordering::Relaxed);
    HOSTNAME_POLICY_OVERRIDE.store(OVERRIDE_NONE, std::sync::atomic::Ordering::Relaxed);
    PROVIDER_REPLACED.load(std::sync::atomic::Ordering::Relaxed)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS 1.3 and 1.2 with `verifier`, presenting `identity` when given.
fn client_config_of(
    provider: Arc<rustls::crypto::CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let config = match identity {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| e.to_string())?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

impl Trust {
    /// `KeycloakRecorder.configureTruststore`: the default trust store merged with `conf/truststores` and
    /// `truststore-paths`. The host name policy is `tls-hostname-verifier`.
    pub fn from_config(config: &Config) -> Result<Trust, String> {
        Trust::merged(config).map(|(trust, _)| trust)
    }

    /// [`Trust::from_config`] and the files found under directories.
    fn merged(config: &Config) -> Result<(Trust, Vec<String>), String> {
        let mut paths: Vec<String> = config
            .value("truststore-paths")
            .map(|v| v.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        let dir = std::path::Path::new(&config.home())
            .join("conf")
            .join("truststores");
        if std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_some()) {
            paths.insert(0, absolute(&dir.to_string_lossy()));
        }
        let mut certificates = default_truststore(&config.system_properties)?;
        let mut discovered = Vec::new();
        merge_files(&paths, true, &mut certificates, &mut discovered)?;
        let trust = Trust {
            certificates: by_alias(certificates),
            any_hostname: config.value("tls-hostname-verifier").as_deref() == Some("ANY"),
            policy: HostnamePolicy::from_value(config.value("tls-hostname-verifier").as_deref()),
        };
        Ok((trust, discovered))
    }

    /// The client configuration: TLS 1.3 and 1.2, servers checked against the certificates ([`TrustAnchors`]).
    pub fn client_config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        self.client_config_with(false, None)
    }

    /// [`Trust::client_config`] for an LDAP directory: JNDI identifies the server itself (`LDAPS` on `ldaps://` and
    /// after StartTLS), so `tls-hostname-verifier=ANY` does not skip the name check there.
    pub fn directory_client_config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        client_config_of(provider(), self.verifier_with(false)?, None)
    }

    /// [`Trust::client_config`], trusting any server for `disable-trust-manager` and presenting a client certificate.
    fn client_config_with(
        &self,
        trust_any: bool,
        identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> Result<Arc<rustls::ClientConfig>, String> {
        let provider = provider();
        let verifier: Arc<dyn ServerCertVerifier> = if trust_any {
            Arc::new(TrustAll(provider.clone()))
        } else {
            self.verifier()?
        };
        client_config_of(provider, verifier, identity)
    }

    /// The certificate verifier: the chain ([`TrustAnchors`]), then the name unless the policy is `ANY` (the configured one,
    /// or the one a test server's `modify-truststore-spi-hostname-policy` set at run time).
    fn verifier(&self) -> Result<Arc<dyn ServerCertVerifier>, String> {
        let any = match HOSTNAME_POLICY_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed) {
            OVERRIDE_ANY => true,
            OVERRIDE_CHECKED => false,
            _ => self.any_hostname,
        };
        self.verifier_with(any)
    }

    /// The chain, then the name unless `any`.
    fn verifier_with(&self, any: bool) -> Result<Arc<dyn ServerCertVerifier>, String> {
        if self.certificates.is_empty() {
            return Err("no trusted certificates for outgoing HTTPS".to_owned());
        }
        let name = if any {
            NameCheck::None
        } else {
            NameCheck::Apache(self.policy)
        };
        Ok(Arc::new(Checked {
            anchors: Arc::new(TrustAnchors::new(self.certificates.clone())),
            name,
            provider: provider(),
        }))
    }
}

/// The client configuration of the JVM's default trust, for a connection that leaves the `TruststoreProvider` out (an
/// LDAP provider whose `useTruststoreSpi` is `never`): the system's trust roots and the name check of the TLS library.
pub fn system_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let verifier = Checked {
        anchors: TrustAnchors::system().clone(),
        name: NameCheck::WebPki,
        provider: provider(),
    };
    client_config_of(provider(), Arc::new(verifier), None)
}

/// Which names a server's certificate must carry once its chain is trusted.
#[derive(Debug)]
enum NameCheck {
    /// `HostnameVerificationPolicy.ANY` (`NoopHostnameVerifier`).
    None,
    /// `DefaultHostnameVerifier` (the `DEFAULT`, `WILDCARD` and `STRICT` policies alike): the common name when the
    /// certificate has no DNS or IP subject alternative name, a wildcard anywhere in the left-most label. A mismatch is
    /// Apache's `SSLPeerUnverifiedException` text (checked on the oracle, 2026-10-11: `Certificate for <tlssrv> doesn't
    /// match any of the subject alternative names: [wrong.example]`).
    Apache(HostnamePolicy),
    WebPki,
}

/// The check of a server's certificate: the chain first, then the name, so a name failure means a trusted chain.
#[derive(Debug)]
struct Checked {
    anchors: Arc<TrustAnchors>,
    name: NameCheck,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

/// The message of an `SSLPeerUnverifiedException` thrown by Apache's host name verifier.
#[derive(Debug)]
pub struct PeerUnverified(String);

impl PeerUnverified {
    /// Whether a rustls verdict is Apache's host name mismatch (carried as an `Other` certificate error).
    pub fn is_in(error: &rustls::Error) -> bool {
        matches!(
            error,
            rustls::Error::InvalidCertificate(CertificateError::Other(other))
                if other.0.downcast_ref::<PeerUnverified>().is_some()
        )
    }
}

impl std::fmt::Display for PeerUnverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PeerUnverified {}

impl ServerCertVerifier for Checked {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match Version1::parse(end_entity) {
            Some(cert) => self.anchors.check_version_1(&cert, now)?,
            None => self.anchors.check_server(end_entity, intermediates, now)?,
        }
        match self.name {
            NameCheck::None => {}
            NameCheck::Apache(policy) => {
                let host = match server_name {
                    ServerName::DnsName(name) => name.as_ref().to_owned(),
                    ServerName::IpAddress(ip) => java_ip(IpAddr::from(*ip)),
                    _ => String::new(),
                };
                default_hostname_verifier(&host, end_entity, policy).map_err(|message| {
                    rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                        Arc::new(PeerUnverified(message)),
                    )))
                })?;
            }
            NameCheck::WebPki => {
                let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
                rustls::client::verify_server_name(&cert, server_name)?;
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `InetAddress.getHostAddress()`: IPv6 as eight uncompressed lower-case hex groups.
fn java_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6
            .segments()
            .iter()
            .map(|s| format!("{s:x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

/// The verifier `HttpClientBuilder.build` picks for the policy, on a certificate: `Err` is the exception's message
/// (the same for every policy, checked on the oracle).
fn default_hostname_verifier(host: &str, der: &[u8], policy: HostnamePolicy) -> Result<(), String> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;

    let certificate = x509_cert::Certificate::from_der(der).map_err(|_| {
        format!("Certificate for <{host}> doesn't match any of the subject alternative names: []")
    })?;
    let tbs = &certificate.tbs_certificate;
    // `getSubjectAltNames`: the DNS (2) and IP (7) entries, in certificate order.
    let mut alts: Vec<(bool, String)> = Vec::new();
    for extension in tbs.extensions.iter().flatten() {
        if extension.extn_id != const_oid_san() {
            continue;
        }
        let Ok(names) = SubjectAltName::from_der(extension.extn_value.as_bytes()) else {
            continue;
        };
        for name in names.0 {
            match name {
                GeneralName::DnsName(dns) => alts.push((false, dns.as_str().to_owned())),
                GeneralName::IpAddress(ip) => {
                    let bytes = ip.as_bytes();
                    let text = match bytes.len() {
                        4 => java_ip(IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap_or_default())),
                        16 => java_ip(IpAddr::from(
                            <[u8; 16]>::try_from(bytes).unwrap_or_default(),
                        )),
                        _ => continue,
                    };
                    alts.push((true, text));
                }
                _ => {}
            }
        }
    }
    let ip_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok();
    if !alts.is_empty() {
        let matched = match ip_host {
            Some(ip) => alts
                .iter()
                .any(|(is_ip, alt)| *is_ip && alt.parse::<IpAddr>().is_ok_and(|a| a == ip)),
            None => {
                let host = host.to_lowercase();
                alts.iter().any(|(is_ip, alt)| {
                    !*is_ip && match_identity(policy, &host, &alt.to_lowercase())
                })
            }
        };
        if matched {
            return Ok(());
        }
        let list = alts
            .iter()
            .map(|(_, alt)| alt.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Certificate for <{host}> doesn't match any of the subject alternative names: [{list}]"
        ));
    }
    // `extractCN`: the left-most CN of the RFC 2253 form, i.e. the last in DER order.
    let cn = tbs
        .subject
        .0
        .iter()
        .rev()
        .flat_map(|rdn| rdn.0.iter())
        .find(|attribute| attribute.oid == const_oid_cn())
        .and_then(|attribute| attribute_text(&attribute.value));
    let Some(cn) = cn else {
        return Err(format!(
            "Certificate subject for <{host}> doesn't contain a common name and does not have alternative names"
        ));
    };
    if match_identity(policy, &host.to_lowercase(), &cn.to_lowercase()) {
        Ok(())
    } else {
        // The oracle words a common name mismatch as a name list without entries (2026-12-23, all three policies).
        Err(format!(
            "Certificate for <{host}> doesn't match any of the subject alternative names: []"
        ))
    }
}

fn const_oid_san() -> x509_cert::der::asn1::ObjectIdentifier {
    x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.17")
}

fn const_oid_cn() -> x509_cert::der::asn1::ObjectIdentifier {
    x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3")
}

/// A directory string attribute value as text.
fn attribute_text(value: &x509_cert::der::Any) -> Option<String> {
    use x509_cert::der::{Decode, Encode};
    use x509_cert::ext::pkix::name::DirectoryString;
    let der = value.to_der().ok()?;
    match DirectoryString::from_der(&der) {
        Ok(DirectoryString::PrintableString(s)) => Some(s.to_string()),
        Ok(DirectoryString::TeletexString(s)) => Some(s.to_string()),
        Ok(DirectoryString::Utf8String(s)) => Some(s),
        Err(_) => x509_cert::der::asn1::Ia5String::from_der(&der)
            .ok()
            .map(|s| s.to_string()),
    }
}

/// One identity of a certificate against the host (both lower case) under the policy.
fn match_identity(policy: HostnamePolicy, host: &str, identity: &str) -> bool {
    match policy {
        HostnamePolicy::Default => match_identity_strict(host, identity),
        HostnamePolicy::Wildcard => match_identity_legacy(host, identity, false),
        HostnamePolicy::Strict => match_identity_legacy(host, identity, true),
    }
}

/// `DefaultHostnameVerifier.matchIdentityStrict` with the public suffix list: the identity's registrable domain must
/// end the host, and a `*` anywhere in the identity stands for the rest of one label.
fn match_identity_strict(host: &str, identity: &str) -> bool {
    if host.contains('.') && !match_domain_root(host, domain_root(identity).as_deref()) {
        return false;
    }
    let Some(star) = identity.find('*') else {
        return host == identity;
    };
    let (prefix, suffix) = (&identity[..star], &identity[star + 1..]);
    host.len() >= prefix.len() + suffix.len()
        && host.starts_with(prefix)
        && host.ends_with(suffix)
        && !host[prefix.len()..host.len() - suffix.len()].contains('.')
}

/// `PublicSuffixMatcher.getDomainRoot`: the public suffix and the label before it (a `*` is a label), none for a
/// suffix itself.
fn domain_root(identity: &str) -> Option<String> {
    if identity.starts_with('.') {
        return None;
    }
    let suffix = psl::suffix(identity.as_bytes())?;
    let suffix = std::str::from_utf8(suffix.as_bytes()).ok()?;
    let before = identity.strip_suffix(suffix)?.strip_suffix('.')?;
    let label = before.rsplit('.').next().filter(|l| !l.is_empty())?;
    Some(format!("{label}.{suffix}"))
}

/// `DefaultHostnameVerifier.matchDomainRoot`.
fn match_domain_root(host: &str, root: Option<&str>) -> bool {
    let Some(root) = root else { return false };
    host.strip_suffix(root)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// `AbstractVerifier.matchIdentity` of the legacy `BrowserCompatHostnameVerifier` (`strict` false) and
/// `StrictHostnameVerifier`: a `*` ending the left-most label of an identity with at least three labels (a strict
/// one is no country wildcard such as `*.co.uk`); the dots of host and identity are as many when strict.
fn match_identity_legacy(host: &str, identity: &str, strict: bool) -> bool {
    const BAD_COUNTRY_2LDS: [&str; 14] = [
        "ac", "co", "com", "ed", "edu", "go", "gouv", "gov", "info", "lg", "ne", "net", "or", "org",
    ];
    let parts: Vec<&str> = identity.trim_end_matches('.').split('.').collect();
    let country_wildcard =
        parts.len() == 3 && parts[2].len() == 2 && BAD_COUNTRY_2LDS.contains(&parts[1]);
    let wildcard = parts.len() >= 3 && parts[0].ends_with('*') && !(strict && country_wildcard);
    if !wildcard {
        return host == identity;
    }
    let first = parts[0];
    let matched = if first.len() > 1 {
        let prefix = &first[..first.len() - 1];
        let suffix = &identity[first.len()..];
        host.starts_with(prefix) && host[prefix.len()..].ends_with(suffix)
    } else {
        host.ends_with(&identity[1..])
    };
    let dots = |text: &str| text.matches('.').count();
    matched && (!strict || dots(host) == dots(identity))
}

/// `disable-trust-manager` (`PassthroughTrustManager` and `NoopHostnameVerifier`): any certificate, any name; the
/// handshake signatures are still checked.
#[derive(Debug)]
struct TrustAll(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for TrustAll {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crate::x509_v1::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use rustls::pki_types::PrivateKeyDer;

    use super::*;

    /// The self-signed `CN=localhost` certificate (SAN `localhost`, `127.0.0.1`) and key of `src/tls.rs`'s tests.
    const CERT: &str = include_str!("tls/test-cert.pem");
    const KEY: &str = include_str!("tls/test-key.pem");

    fn cert() -> CertificateDer<'static> {
        pem_certificates(CERT.as_bytes()).remove(0)
    }

    /// A server on 127.0.0.1 answering `answers.len()` requests, one per connection unless the answers keep it open,
    /// over TLS when `tls`; yields the requests as received.
    fn serve_many(
        tls: bool,
        answers: Vec<&'static [u8]>,
    ) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let mut answers = answers.into_iter().peekable();
            while answers.peek().is_some() {
                let (tcp, _) = listener.accept().unwrap();
                let mut stream: Box<dyn ReadWrite> = if tls {
                    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::ring::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![cert()],
                        PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap(),
                    )
                    .unwrap();
                    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
                    Box::new(rustls::StreamOwned::new(connection, tcp))
                } else {
                    Box::new(tcp)
                };
                // Requests on this connection until an answer closes it.
                while let Some(answer) = answers.next() {
                    let Some(request) = read_request(&mut stream) else {
                        break;
                    };
                    requests.push(request);
                    stream.write_all(answer).unwrap();
                    stream.flush().unwrap();
                    if String::from_utf8_lossy(answer).contains("Connection: close") {
                        break;
                    }
                }
            }
            requests
        });
        (port, handle)
    }

    fn serve(tls: bool, answer: &'static [u8]) -> (u16, std::thread::JoinHandle<String>) {
        let (port, handle) = serve_many(tls, vec![answer]);
        (
            port,
            std::thread::spawn(move || {
                handle
                    .join()
                    .unwrap()
                    .into_iter()
                    .next()
                    .unwrap_or_default()
            }),
        )
    }

    fn read_request(stream: &mut Box<dyn ReadWrite>) -> Option<String> {
        let mut request = Vec::new();
        let mut buf = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return None,
                Ok(_) => request.push(buf[0]),
            }
        }
        // The body, as long as `Content-Length` says.
        let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
        let length: usize = text
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |n| n.trim().parse().unwrap());
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).ok()?;
        request.extend_from_slice(&body);
        Some(String::from_utf8_lossy(&request).into_owned())
    }

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    const JWKS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n";

    fn engine_with(trust: Trust, options: Options) -> Engine {
        Engine::build(&trust, options).unwrap()
    }

    fn local_trust() -> Trust {
        Trust {
            certificates: vec![cert()],
            any_hostname: false,
            policy: Default::default(),
        }
    }

    /// The tests' own options: a socket timeout far past a loaded CI runner's stalls. The product default stays
    /// Keycloak's 5000 ms (`options_read_the_default_scope` pins it).
    fn patient() -> Options {
        Options {
            socket_timeout: Some(Duration::from_secs(60)),
            ..Options::default()
        }
    }

    fn trusting(any_hostname: bool) -> Engine {
        engine_with(
            Trust {
                certificates: vec![cert()],
                any_hostname,
                policy: Default::default(),
            },
            patient(),
        )
    }

    fn exchange(engine: Engine, request: Outgoing) -> Result<Response, JavaError> {
        run(async move { request.execute(&engine).await })
    }

    fn fetch(engine: Engine, url: &str) -> Result<Response, JavaError> {
        exchange(engine, Outgoing::new("GET", url, &[], None).simple_http())
    }

    /// A `SimpleHttp` GET as the oracle sent it (captured 2026-10-11): the caller's headers, then `Host` as written,
    /// `Connection`, `User-Agent` and `Accept-Encoding`, in that casing and order.
    #[test]
    fn fetches_over_http_with_apaches_headers() {
        let (port, server) = serve(false, JWKS);
        let answer = get_json(
            &format!("http://127.0.0.1:{port}/jwks"),
            Some("application/json"),
            &[],
        )
        .unwrap();
        assert_eq!(answer, serde_json::json!({}));
        let request = server.join().unwrap();
        assert_eq!(
            request,
            format!(
                "GET /jwks HTTP/1.1\r\nAccept: application/json\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n"
            )
        );
    }

    /// The backchannel logout request as the oracle sent it (2026-10-04 and 2026-10-11): `Content-Length`, the form
    /// content type without a charset, then Apache's headers; the parameters URL-encoded in the body; the answer's
    /// status is handed back.
    #[test]
    fn posts_a_form() {
        let (port, server) = serve(
            false,
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        );
        let answer = post_form(
            &format!("http://127.0.0.1:{port}/bc?x=1"),
            &[("logout_token", "a.b-c_d"), ("k", "a b&c=é")],
        )
        .unwrap();
        assert_eq!(answer.status, 204);
        let body = "logout_token=a.b-c_d&k=a+b%26c%3D%C3%A9";
        assert_eq!(
            server.join().unwrap(),
            format!(
                "POST /bc?x=1 HTTP/1.1\r\nContent-Length: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n{body}",
                body.len()
            )
        );
    }

    /// `post_json` as `buildAssessmentRequest` sends it: the caller's `Content-type`, spelled as the caller spells it,
    /// before `Content-Length`; no entity content type, the text as ISO-8859-1; the reason phrase as received.
    #[test]
    fn posts_json() {
        let (port, server) = serve(
            false,
            b"HTTP/1.1 403 Nope\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let answer = post_json(
            &format!("http://127.0.0.1:{port}/v1/a?key=k"),
            "{\"event\":{\"token\":\"\u{e9}\u{4e2d}\"}}",
        )
        .unwrap();
        assert_eq!((answer.status, answer.reason.as_str()), (403, "Nope"));
        assert_eq!(answer.body, b"{}");
        assert_eq!(
            server.join().unwrap(),
            format!(
                "POST /v1/a?key=k HTTP/1.1\r\nContent-type: application/json; charset=utf-8\r\nContent-Length: 24\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n{{\"event\":{{\"token\":\"\u{fffd}?\"}}}}"
            )
        );
    }

    /// `expect-continue-enabled` as on the oracle (2026-10-11):
    /// `Expect: 100-continue` after `User-Agent`, the entity held back until `100 Continue` arrives, or 3 s pass.
    #[test]
    fn expect_continue_holds_the_entity_back() {
        let post = |send_continue: bool| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    tcp.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                let start = std::time::Instant::now();
                if send_continue {
                    tcp.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
                }
                let mut body = [0u8; 3];
                tcp.read_exact(&mut body).unwrap();
                let waited = start.elapsed();
                tcp.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
                (String::from_utf8(head).unwrap(), body, waited)
            });
            let options = Options {
                expect_continue: true,
                ..Options::default()
            };
            let answer = exchange(
                engine_with(local_trust(), options),
                Outgoing::new(
                    "POST",
                    &format!("http://127.0.0.1:{port}/bc"),
                    &[],
                    Some(("application/x-www-form-urlencoded", b"a=b".to_vec())),
                ),
            )
            .unwrap();
            assert_eq!(answer.status, 204);
            let (head, body, waited) = server.join().unwrap();
            assert_eq!(
                head,
                format!(
                    "POST /bc HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: application/x-www-form-urlencoded\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nExpect: 100-continue\r\nAccept-Encoding: gzip,deflate\r\n\r\n"
                )
            );
            assert_eq!(&body, b"a=b");
            waited
        };
        assert!(post(true) < Duration::from_secs(1));
        let waited = post(false);
        assert!(waited >= Duration::from_millis(2900), "{waited:?}");
        assert!(
            Options::from_lookup(|p| (p == "expect-continue-enabled").then(|| "true".to_owned()))
                .expect_continue
        );
        assert!(!Options::default().expect_continue);
    }

    /// A final status answering `Expect: 100-continue` (a `417`) and the entity is never sent
    /// (the oracle, 2026-12-22: the listener sees the head, and no body ever).
    #[test]
    fn expect_continue_final_status_withholds_the_entity() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tcp.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            tcp.write_all(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(4500)))
                .unwrap();
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest);
            rest
        });
        let options = Options {
            expect_continue: true,
            ..Options::default()
        };
        let answer = exchange(
            engine_with(local_trust(), options),
            Outgoing::new(
                "POST",
                &format!("http://127.0.0.1:{port}/c417"),
                &[],
                Some(("application/x-www-form-urlencoded", b"a=b".to_vec())),
            ),
        )
        .unwrap();
        assert_eq!(answer.status, 417);
        assert_eq!(server.join().unwrap(), b"");
    }

    /// `disable-cookies=false` replayed from the oracle's capture (2026-10-11): `Set-Cookie` headers of GETs to `cap`,
    /// then the `Cookie` header of the next request.
    #[test]
    fn cookie_store_as_on_the_oracle() {
        let store = CookieStore::default();
        let now = 1_791_736_000;
        let origin = |path: &str| CookieOrigin {
            host: "cap".to_owned(),
            path: path.to_owned(),
            secure: false,
        };
        let set = |path: &str, headers: &[&str]| {
            for h in headers {
                store.process(h, &origin(path), now);
            }
        };
        let sent = |path: &str| store.header(&origin(path), now);
        set("/setcookie", &["a=b; Path=/", "c=d; Path=/other"]);
        assert_eq!(sent("/plain").as_deref(), Some("a=b"));
        assert_eq!(sent("/other/x").as_deref(), Some("a=b; c=d"));
        assert_eq!(sent("/otherx").as_deref(), Some("a=b"));
        set("/sc/domain", &["x=1; Domain=other.example"]);
        set(
            "/sc/badexp",
            &["y=2; Expires=Wed, 21 Oct 2035 07:28:00 GMT"],
        );
        set(
            "/sc/goodexp",
            &[
                "z=3; Expires=Wed, 21-Oct-2035 07:28:00 GMT",
                "s=4; Secure",
                "q=\"quoted\"; Path=/sc",
                "n",
            ],
        );
        assert_eq!(sent("/plain").as_deref(), Some("a=b"));
        set("/sc/empty", &["=v"]);
        set("/sc/expire", &["a=; Expires=Thu, 01-Jan-1970 00:00:00 GMT"]);
        assert_eq!(sent("/plain").as_deref(), Some("a=b"));
        set("/sc/dom2", &["w=5; Domain=.cap", "v=6; Max-Age=0", "A=7"]);
        assert_eq!(
            sent("/sc/y").as_deref(),
            Some("A=7; a=b; n; q=\"quoted\"; v=6; w=5; z=3")
        );
        // `Secure` cookies go over TLS only.
        let secure = CookieOrigin {
            secure: true,
            ..origin("/sc/y")
        };
        assert!(store.header(&secure, now).unwrap().contains("s=4"));
        // An expired cookie of the same identity removes it.
        set("/", &["a=x; Expires=Thu, 01-Jan-1970 00:00:00 GMT"]);
        assert_eq!(sent("/plain"), None);
        // A two-digit year counts from 2000 (`DateUtils`' two-digit year start).
        assert_eq!(
            netscape_expires("Thu, 01-Jan-70 00:00:00 GMT"),
            netscape_expires("Tue, 01-Jan-2070 00:00:00 GMT")
        );
        // Past its expiry a cookie is no longer sent.
        assert!(
            !store
                .header(&origin("/sc/y"), 2_076_564_481)
                .unwrap()
                .contains("z=3")
        );
        assert_eq!(
            netscape_expires("Wed, 21-Oct-2035 07:28:00 GMT"),
            Some(2_076_564_480)
        );
        assert_eq!(java_date(2_076_564_480), "Sun Oct 21 07:28:00 UTC 2035");
        assert_eq!(java_date(0), "Thu Jan 01 00:00:00 UTC 1970");
        assert_eq!(
            parse_cookie("x=1; Domain=other.example", &origin("/sc/domain"))
                .unwrap()
                .unwrap()
                .describe(),
            "x=\"1\", version:0, domain:other.example, path:/sc, expiry:null"
        );
    }

    /// The `Cookie` header follows `User-Agent` (and `Expect`) and precedes `Accept-Encoding`; without
    /// `disable-cookies=false` no cookie is kept.
    #[test]
    fn cookies_travel_between_requests() {
        let exchange_twice = |disable_cookies: bool| {
            let (port, server) = serve_many(
                false,
                vec![
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: a=b; Path=/\r\nContent-Length: 2\r\n\r\n{}",
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                ],
            );
            let engine = engine_with(
                local_trust(),
                Options {
                    disable_cookies,
                    ..Options::default()
                },
            );
            run(async move {
                for path in ["/set", "/next"] {
                    Outgoing::new("GET", &format!("http://127.0.0.1:{port}{path}"), &[], None)
                        .execute(&engine)
                        .await
                        .unwrap();
                }
            });
            (port, server.join().unwrap().pop().unwrap())
        };
        let (port, second) = exchange_twice(false);
        assert_eq!(
            second,
            format!(
                "GET /next HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nCookie: a=b\r\nAccept-Encoding: gzip,deflate\r\n\r\n"
            )
        );
        let (_, second) = exchange_twice(true);
        assert!(!second.contains("Cookie"));
        assert!(Options::default().disable_cookies);
    }

    /// An admin request to a management URL as the oracle sent it (2026-10-11): `text/plain; charset=ISO-8859-1`, the
    /// text as the body; the status is handed back, and a refused connection is Apache's exception.
    #[test]
    fn posts_text() {
        let (port, server) = serve(
            false,
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let status = post_text(
            &format!("http://127.0.0.1:{port}/k_admin/k_test_available?a=b"),
            "a.b.c",
        )
        .unwrap();
        assert_eq!(status, 500);
        assert_eq!(
            server.join().unwrap(),
            format!(
                "POST /k_admin/k_test_available?a=b HTTP/1.1\r\nContent-Length: 5\r\nContent-Type: text/plain; charset=ISO-8859-1\r\nHost: 127.0.0.1:{port}\r\nConnection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\na.b.c"
            )
        );
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(
            post_text(&format!("http://127.0.0.1:{port}/"), "x").unwrap_err(),
            format!(
                "org.apache.http.conn.HttpHostConnectException: Connect to 127.0.0.1:{port} [/127.0.0.1] failed: Connection refused\nCaused by: java.net.ConnectException: Connection refused"
            )
        );
    }

    /// Connections are kept alive and reused, as Apache's pool does (the oracle sent three GETs on one connection).
    #[test]
    fn reuses_connections() {
        let keep = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let (port, server) = serve_many(false, vec![keep, keep]);
        let engine = Arc::new(trusting(false));
        for _ in 0..2 {
            let e = engine.clone();
            let url = format!("http://127.0.0.1:{port}/x");
            let r = run(async move { Outgoing::new("GET", &url, &[], None).execute(&e).await })
                .unwrap();
            assert_eq!(r.body, b"{}");
        }
        assert_eq!(server.join().unwrap().len(), 2);
    }

    /// A server that reads one request per connection and keeps the answer until `release` is dropped or sent to.
    fn hold(
        answer: &'static [u8],
        connections: usize,
    ) -> (
        u16,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let mut streams = Vec::new();
            for _ in 0..connections {
                let (tcp, _) = listener.accept().unwrap();
                let mut tcp: Box<dyn ReadWrite> = Box::new(tcp);
                read_request(&mut tcp).unwrap();
                streams.push(tcp);
            }
            let _ = held.recv();
            for mut tcp in streams {
                tcp.write_all(answer).unwrap();
            }
        });
        (port, release, handle)
    }

    fn bounded(pool: usize, per_route: usize) -> Arc<Engine> {
        Arc::new(engine_with(
            local_trust(),
            Options {
                connection_pool_size: pool,
                max_pooled_per_route: per_route,
                connection_request_timeout: Some(Duration::from_millis(300)),
                ..patient()
            },
        ))
    }

    fn get(engine: &Arc<Engine>, url: String) -> Result<Response, JavaError> {
        let e = engine.clone();
        run(async move { Outgoing::new("GET", &url, &[], None).execute(&e).await })
    }

    /// `connection-pool-size` bounds the leased connections of all routes: the next request waits
    /// `connection-request-timeout-millis` and fails with `ConnectionPoolTimeoutException` (the oracle, 2026-12-22:
    /// pool size 1, request timeout 1500 ms: `Timeout waiting for connection from pool` after 1.52 s).
    #[test]
    fn pool_size_bounds_leased_connections() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (held_port, release, server) = hold(ok, 1);
        let (other_port, other) = serve(false, ok);
        let engine = bounded(1, 64);
        let e = engine.clone();
        let url = format!("http://127.0.0.1:{held_port}/hold");
        let first =
            runtime().spawn(async move { Outgoing::new("GET", &url, &[], None).execute(&e).await });
        std::thread::sleep(Duration::from_millis(100));
        let started = std::time::Instant::now();
        let err = get(&engine, format!("http://127.0.0.1:{other_port}/x")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "org.apache.http.conn.ConnectionPoolTimeoutException: Timeout waiting for connection from pool"
        );
        assert!(started.elapsed() >= Duration::from_millis(300));
        release.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(
            run(async move { first.await.unwrap() }).unwrap().status,
            200
        );
        // The slot is free again.
        let (port, handle) = serve(false, ok);
        assert_eq!(
            get(&engine, format!("http://127.0.0.1:{port}/x"))
                .unwrap()
                .status,
            200
        );
        handle.join().unwrap();
        drop(other);
    }

    /// `max-pooled-per-route` bounds the leased connections of one route and leaves other routes alone (the oracle,
    /// 2026-12-22: a second request to the held host timed out, one to another host was answered).
    #[test]
    fn per_route_bound_is_per_route() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (held_port, release, server) = hold(ok, 1);
        let (other_port, other) = serve(false, ok);
        let engine = bounded(128, 1);
        let e = engine.clone();
        let url = format!("http://127.0.0.1:{held_port}/hold");
        let first =
            runtime().spawn(async move { Outgoing::new("GET", &url, &[], None).execute(&e).await });
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            get(&engine, format!("http://127.0.0.1:{other_port}/x"))
                .unwrap()
                .status,
            200
        );
        other.join().unwrap();
        let err = get(&engine, format!("http://127.0.0.1:{held_port}/again")).unwrap_err();
        assert_eq!(
            err.class,
            "org.apache.http.conn.ConnectionPoolTimeoutException"
        );
        release.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(
            run(async move { first.await.unwrap() }).unwrap().status,
            200
        );
    }

    /// Idle connections count against `connection-pool-size`: a request that needs a new connection with the pool
    /// full closes the connection idle longest (the oracle, 2026-12-24: size 2, routes A, B, C, A: C's request
    /// closed A's idle connection, the second A request closed B's and connected anew; a route with an idle
    /// connection reuses it).
    #[test]
    fn pool_size_counts_idle_connections() {
        let accepted: Arc<std::sync::Mutex<Vec<u16>>> = Arc::default();
        let ports: Vec<u16> = (0..3)
            .map(|_| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let log = accepted.clone();
                std::thread::spawn(move || {
                    for tcp in listener.incoming() {
                        let tcp = tcp.unwrap();
                        log.lock().unwrap().push(port);
                        std::thread::spawn(move || {
                            let mut tcp: Box<dyn ReadWrite> = Box::new(tcp);
                            while read_request(&mut tcp).is_some() {
                                tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                                    .unwrap();
                            }
                        });
                    }
                });
                port
            })
            .collect();
        let engine = bounded(2, 64);
        let (a, b, c) = (ports[0], ports[1], ports[2]);
        for port in [a, b, c, a, c] {
            assert_eq!(
                get(&engine, format!("http://127.0.0.1:{port}/x"))
                    .unwrap()
                    .status,
                200
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(*accepted.lock().unwrap(), [a, b, c, a]);
    }

    /// A resolved name keeps its addresses for 30 s (the JDK's positive lookup cache), looked up lower case.
    #[test]
    fn resolved_names_are_remembered() {
        let host = "Cache-Test.Example";
        assert_eq!(recently_resolved(host), None);
        remember_resolved(host, &["10.1.2.3:80".parse().unwrap()]);
        assert_eq!(
            recently_resolved("cache-test.example"),
            Some(vec!["10.1.2.3".parse().unwrap()])
        );
    }

    /// `connection-ttl-millis`: a connection past its time to live is closed by the next request to its route, which
    /// opens a new one; one within it is reused (the oracle, 2026-12-22: ttl 2000 ms, a request at 0.6 s reused the
    /// connection, one at 3.2 s closed it and opened another).
    #[test]
    fn ttl_closes_old_connections_at_the_next_lease() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let tcp = tcp.unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut tcp: Box<dyn ReadWrite> = Box::new(tcp);
                    while read_request(&mut tcp).is_some() {
                        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                            .unwrap();
                    }
                });
            }
        });
        let engine = Arc::new(engine_with(
            local_trust(),
            Options {
                connection_ttl: Some(Duration::from_millis(400)),
                ..patient()
            },
        ));
        let url = format!("http://127.0.0.1:{port}/x");
        let connections = || accepted.load(std::sync::atomic::Ordering::SeqCst);
        get(&engine, url.clone()).unwrap();
        get(&engine, url.clone()).unwrap();
        assert_eq!(connections(), 1);
        std::thread::sleep(Duration::from_millis(600));
        get(&engine, url).unwrap();
        assert_eq!(connections(), 2);
    }

    /// `gzip` and `deflate` answers come back decoded, without `Content-Encoding` and `Content-Length`.
    #[test]
    fn decodes_gzip_and_deflate() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"a\":1}").unwrap();
        let gz = gz.finish().unwrap();
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("content-encoding".to_owned(), "gzip".to_owned()),
            ("content-length".to_owned(), gz.len().to_string()),
        ];
        assert_eq!(decode(&mut headers, gz).unwrap(), b"{\"a\":1}");
        assert_eq!(
            headers,
            vec![("content-type".to_owned(), "application/json".to_owned())]
        );
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"x").unwrap();
        let mut headers = vec![("content-encoding".to_owned(), "deflate".to_owned())];
        assert_eq!(decode(&mut headers, z.finish().unwrap()).unwrap(), b"x");
        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw.write_all(b"y").unwrap();
        let mut headers = vec![("content-encoding".to_owned(), "deflate".to_owned())];
        assert_eq!(decode(&mut headers, raw.finish().unwrap()).unwrap(), b"y");
        let mut headers = vec![("content-encoding".to_owned(), "br".to_owned())];
        assert_eq!(decode(&mut headers, b"zz".to_vec()).unwrap(), b"zz");
        assert_eq!(headers.len(), 1);
    }

    /// The socket timeout bounds each read: a server that accepts and never answers fails with `Read timed out`.
    #[test]
    fn socket_timeout_is_per_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _hold = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(3));
            drop(tcp);
        });
        let options = Options {
            socket_timeout: Some(Duration::from_millis(300)),
            ..Options::default()
        };
        let started = std::time::Instant::now();
        let error = exchange(
            engine_with(local_trust(), options),
            Outgoing::new(
                "POST",
                &format!("http://127.0.0.1:{port}/hang"),
                &[],
                Some(("text/plain", b"x".to_vec())),
            ),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "java.net.SocketTimeoutException: Read timed out"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// A server that writes its whole answer as soon as it accepts, before reading the request (the scripted SMTP sink
    /// of `admin_smtp_token_auth` acting as a token endpoint): Apache sends the request, then reads that answer as its
    /// response. Several connections, because whether the answer lands before the client's first read is
    /// a matter of timing.
    #[test]
    fn an_answer_written_before_the_request_is_the_response() {
        const ANSWER: &[u8] =
            b"HTTP/1.1 200\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot json";
        const ROUNDS: usize = 20;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _server = std::thread::spawn(move || {
            for _ in 0..ROUNDS {
                let (mut tcp, _) = listener.accept().unwrap();
                tcp.write_all(ANSWER).unwrap();
                tcp.shutdown(std::net::Shutdown::Write).unwrap();
                // Read the request away so the close is a FIN, not a reset.
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let mut rest = [0u8; 4096];
                while matches!(tcp.read(&mut rest), Ok(n) if n > 0) {}
            }
        });
        for round in 0..ROUNDS {
            let answer = exchange(
                engine_with(local_trust(), Options::default()),
                Outgoing::new(
                    "POST",
                    &format!("http://127.0.0.1:{port}/token"),
                    &[],
                    Some((
                        "application/x-www-form-urlencoded; charset=UTF-8",
                        b"grant_type=client_credentials".to_vec(),
                    )),
                )
                .simple_http(),
            )
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
            assert_eq!((answer.status, &answer.body[..]), (200, &b"not json"[..]));
        }
    }

    #[test]
    fn options_read_the_default_scope() {
        let config = Config {
            cli: [
                (
                    "kc.spi-connections-http-client-default-socket-timeout-millis",
                    "2000",
                ),
                (
                    "kc.spi-connections-http-client--default--establish-connection-timeout-millis",
                    "300",
                ),
                (
                    "kc.spi-connections-http-client-default-disable-trust-manager",
                    "TRUE",
                ),
                (
                    "kc.spi-connections-http-client-default-reuse-connections",
                    "false",
                ),
                ("kc.spi-connections-http-client-default-max-retries", "2"),
                (
                    "kc.spi-connections-http-client-default-proxy-mappings",
                    ".*\\.lan;NO_PROXY,.*;http://proxy:3128",
                ),
            ]
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
            ..Config::default()
        };
        let options = Options::from_config(&config);
        assert_eq!(options.socket_timeout, Some(Duration::from_secs(2)));
        assert_eq!(options.connect_timeout, Some(Duration::from_millis(300)));
        assert!(options.disable_trust_manager && !options.reuse_connections);
        assert_eq!(options.retries.max_retries, 2);
        let proxies = options.proxies.unwrap();
        assert_eq!(proxies.proxy_for("a.lan"), None);
        assert_eq!(
            proxies.proxy_for("example.org"),
            Some(ProxyHost {
                host: "proxy".into(),
                port: 3128,
                credentials: None,
                secure: false,
            })
        );
        let defaults = Options::default();
        assert_eq!(defaults.socket_timeout, Some(Duration::from_secs(5)));
        assert_eq!(defaults.connect_timeout, None);
        assert_eq!(defaults.max_connection_idle, Some(Duration::from_secs(900)));
    }

    /// `withFixedProxyMapping`: `NO_PROXY` hosts and their subdomains go direct, everything else through the proxy.
    #[test]
    fn environment_proxy_mapping() {
        let m = ProxyMappings::fixed(Some("http://p:8080"), Some("example.org,10.0.0.1")).unwrap();
        assert_eq!(m.proxy_for("example.org"), None);
        assert_eq!(m.proxy_for("a.example.org"), None);
        assert_eq!(m.proxy_for("10.0.0.1"), None);
        assert_eq!(
            m.proxy_for("example.com"),
            Some(ProxyHost {
                host: "p".into(),
                port: 8080,
                credentials: None,
                secure: false,
            })
        );
        assert_eq!(
            ProxyMappings::fixed(None, Some("x"))
                .unwrap()
                .proxy_for("y"),
            None
        );
    }

    /// Through a plain proxy: the absolute-form request target and `Proxy-Connection`.
    #[test]
    fn requests_through_a_proxy() {
        let (port, server) = serve(
            false,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let options = Options {
            proxies: ProxyMappings::parse(&[format!(".*;http://127.0.0.1:{port}")]).map(Arc::new),
            ..Options::default()
        };
        let answer = fetch(
            engine_with(local_trust(), options),
            "http://upstream.test/x?y",
        )
        .unwrap();
        assert_eq!(answer.body, b"{}");
        assert_eq!(
            server.join().unwrap(),
            "GET http://upstream.test/x?y HTTP/1.1\r\nHost: upstream.test\r\nProxy-Connection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n"
        );
    }

    /// Anchors that signed none of the test server's certificates.
    fn other_trust() -> Trust {
        Trust {
            certificates: pem_certificates(POLICY_CA.as_bytes()),
            ..Trust::default()
        }
    }

    fn tls_server_config() -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert()],
                PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap(),
            )
            .unwrap(),
        )
    }

    /// An `https` proxy URI: TLS to the proxy (verified like a target's), the request inside it as through a plain
    /// proxy (the oracle, 2026-12-23: a TLS handshake with the proxy, then `GET http://target/...` inside it).
    #[test]
    fn an_https_proxy_is_spoken_to_over_tls() {
        let (port, server) = serve(
            true,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let options = Options {
            proxies: ProxyMappings::parse(&[format!(".*;https://localhost:{port}")]).map(Arc::new),
            ..Options::default()
        };
        let answer = fetch(
            engine_with(local_trust(), options),
            "http://upstream.test/x?y",
        )
        .unwrap();
        assert_eq!(answer.body, b"{}");
        assert_eq!(
            server.join().unwrap(),
            "GET http://upstream.test/x?y HTTP/1.1\r\nHost: upstream.test\r\nProxy-Connection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n\r\n"
        );
        // A proxy the trust store does not vouch for is refused at the handshake.
        let (port, _server) = serve(true, b"");
        let options = Options {
            proxies: ProxyMappings::parse(&[format!(".*;https://localhost:{port}")]).map(Arc::new),
            ..Options::default()
        };
        let error =
            fetch(engine_with(other_trust(), options), "http://upstream.test/").unwrap_err();
        assert_eq!(
            error.to_string(),
            "javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target"
        );
    }

    /// An `https` target through an `https` proxy: `CONNECT` inside the proxy's TLS (`Host` as the URL wrote it,
    /// no port for the default one), then the target's TLS inside the tunnel.
    #[test]
    fn tls_inside_the_tls_of_an_https_proxy() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let outer = rustls::ServerConnection::new(tls_server_config()).unwrap();
            let mut outer: Box<dyn ReadWrite> = Box::new(rustls::StreamOwned::new(outer, tcp));
            let connect = read_request(&mut outer).unwrap();
            outer
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
            outer.flush().unwrap();
            let inner = rustls::ServerConnection::new(tls_server_config()).unwrap();
            let mut inner: Box<dyn ReadWrite> = Box::new(rustls::StreamOwned::new(inner, outer));
            let request = read_request(&mut inner).unwrap();
            inner.write_all(JWKS).unwrap();
            inner.flush().unwrap();
            (connect, request)
        });
        let options = Options {
            proxies: ProxyMappings::parse(&[format!(".*;https://localhost:{port}")]).map(Arc::new),
            ..patient()
        };
        let answer = fetch(
            engine_with(local_trust(), options),
            "https://localhost/jwks",
        )
        .unwrap();
        assert_eq!(answer.body, b"{}");
        let (connect, request) = server.join().unwrap();
        assert_eq!(
            connect,
            "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\n\r\n"
        );
        assert!(request.starts_with("GET /jwks HTTP/1.1\r\n"), "{request}");
    }

    const CHALLENGE: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"kcproxy\"\r\nContent-Length: 0\r\n\r\n";

    fn through(port: u16, proxy: &str) -> Options {
        Options {
            proxies: ProxyMappings::parse(&[format!(".*;http://{proxy}127.0.0.1:{port}")])
                .map(Arc::new),
            ..Options::default()
        }
    }

    /// A proxy URI's user info answers the `407` challenge: the request goes out without credentials, then again on
    /// the same connection with `Proxy-Authorization` last (the oracle, 2026-12-22: user `alice`, password `s3cret`,
    /// one challenge per request, `YWxpY2U6czNjcmV0`).
    #[test]
    fn proxy_407_is_answered_with_basic_credentials() {
        let ok: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (port, server) = serve_many(false, vec![CHALLENGE, ok]);
        let answer = fetch(
            engine_with(local_trust(), through(port, "alice:s3cret@")),
            "http://upstream.test/x",
        )
        .unwrap();
        assert_eq!(answer.body, b"{}");
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        let bare = "GET http://upstream.test/x HTTP/1.1\r\nHost: upstream.test\r\nProxy-Connection: Keep-Alive\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nAccept-Encoding: gzip,deflate\r\n";
        assert_eq!(requests[0], format!("{bare}\r\n"));
        assert_eq!(
            requests[1],
            format!("{bare}Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n")
        );
    }

    /// A `Digest` answer refused with `stale=true` is answered again with the new nonce; a refusal without the flag
    /// ends it (the oracle, 2026-12-24: nonces `n1`, `n2` stale, `n3` not: the third answer is the last request).
    #[test]
    fn proxy_407_stale_digest_is_answered_again() {
        const FIRST: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n1\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n";
        const STALE: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n2\", qop=\"auth\", stale=true\r\nContent-Length: 0\r\n\r\n";
        const LAST: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n3\", qop=\"auth\", stale=false\r\nContent-Length: 0\r\n\r\n";
        let (port, server) = serve_many(false, vec![FIRST, STALE, LAST]);
        let answer = fetch(
            engine_with(local_trust(), through(port, "alice:s3cret@")),
            "http://upstream.test/x",
        )
        .unwrap();
        assert_eq!(answer.status, 407);
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(!requests[0].contains("Proxy-Authorization"));
        assert!(requests[1].contains("nonce=\"n1\""), "{}", requests[1]);
        assert!(requests[2].contains("nonce=\"n2\""), "{}", requests[2]);
    }

    /// `NTLM` alone sends the `CONNECT` again without a header, once (the oracle, 2026-12-24: two `CONNECT`s, then
    /// the connection closed).
    #[test]
    fn connect_407_ntlm_is_sent_again_once() {
        const NTLM: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
        let (port, server) = serve_many(false, vec![NTLM, NTLM]);
        let err = fetch(
            engine_with(local_trust(), through(port, "alice:s3cret@")),
            "https://upstream.test/x",
        )
        .unwrap_err();
        assert!(err.to_string().contains("407"), "{err}");
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| !r.contains("Proxy-Authorization")));
    }

    /// Credentials that are refused (a second `407`), no credentials, and a user info without `user:` leave the
    /// `407` as the answer (the oracle: two requests, then `HttpResponseException: status code: 407`).
    #[test]
    fn proxy_407_without_a_taker_is_the_answer() {
        let (port, server) = serve_many(false, vec![CHALLENGE, CHALLENGE]);
        let answer = fetch(
            engine_with(local_trust(), through(port, "alice:wrong@")),
            "http://upstream.test/x",
        )
        .unwrap();
        assert_eq!(answer.status, 407);
        assert_eq!(server.join().unwrap().len(), 2);
        for proxy in ["", ":x@"] {
            let (port, server) = serve_many(false, vec![CHALLENGE]);
            let answer = fetch(
                engine_with(local_trust(), through(port, proxy)),
                "http://upstream.test/x",
            )
            .unwrap();
            assert_eq!(answer.status, 407);
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    /// A tunnel's `CONNECT` goes out with `Host` and `User-Agent` only; a `407` is answered on the same connection
    /// with `Proxy-Authorization` after them (the oracle, 2026-12-22).
    #[test]
    fn connect_407_is_answered_with_basic_credentials() {
        let (port, server) = serve_many(
            false,
            vec![CHALLENGE, b"HTTP/1.1 200 Connection established\r\n\r\n"],
        );
        let _ = fetch(
            engine_with(local_trust(), through(port, "alice:s3cret@")),
            "https://upstream.test:8443/x",
        );
        let requests = server.join().unwrap();
        assert_eq!(
            requests,
            vec![
                "CONNECT upstream.test:8443 HTTP/1.1\r\nHost: upstream.test:8443\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\n\r\n".to_owned(),
                "CONNECT upstream.test:8443 HTTP/1.1\r\nHost: upstream.test:8443\r\nUser-Agent: Apache-HttpClient/4.5.14 (Java/21.0.10)\r\nProxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n".to_owned(),
            ]
        );
    }

    /// `ProxyMappings`: the user info splits at the first colon and is percent-decoded; a user info without a colon
    /// past its first character is no credentials.
    #[test]
    fn proxy_user_info() {
        let credentials = |uri: &str| proxy_host(uri, &mut Vec::new()).unwrap().credentials;
        assert_eq!(
            credentials("http://a%40b:p%3Aw:x@h:3128"),
            Some(("a@b".to_owned(), "p:w:x".to_owned()))
        );
        assert_eq!(credentials("http://alice@h:3128"), None);
        assert_eq!(credentials("http://:x@h:3128"), None);
        assert_eq!(credentials("http://h:3128"), None);
    }

    /// `ProxyMapping.valueOf` warns about a user info that is no `user:password` (the oracle, 2026-12-23: once, when
    /// the client is built, `Invalid proxy credentials: alice`).
    #[test]
    fn invalid_proxy_credentials_are_collected_for_the_warning() {
        let mappings = ProxyMappings::parse(&[
            ".*\\.a;http://alice@h:3128".to_owned(),
            ".*;http://ok:pw@h:3128".to_owned(),
            "x;NO_PROXY".to_owned(),
            "y;http://:q@h:3128".to_owned(),
        ])
        .unwrap();
        assert_eq!(mappings.invalid_credentials, ["alice", ":q"]);
    }

    /// Digest answers captured from the oracle (2026-12-23, user `alice`, password `s3cret`, realm `kcproxy`):
    /// the fields and their order, the cnonce the oracle chose reproducing its response.
    #[test]
    fn digest_answers_as_apache_writes_them() {
        let digest = |challenge: &str, uri: &str, cnonce: &str| {
            digest_header("alice", "s3cret", challenge, "GET", uri, cnonce, None)
        };
        assert_eq!(
            digest(
                r#"Digest realm="kcproxy", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", opaque="5ccc069c403ebaf9f0171e9517f40e41", algorithm=MD5"#,
                "http://t.example:8000/digest",
                "2933666652edeef3"
            )
            .as_deref(),
            Some(
                r#"Digest username="alice", realm="kcproxy", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="http://t.example:8000/digest", response="d46f1f8d20f03fa4e2da3e24a0581ffa", qop=auth, nc=00000001, cnonce="2933666652edeef3", algorithm=MD5, opaque="5ccc069c403ebaf9f0171e9517f40e41""#
            )
        );
        assert_eq!(
            digest(
                r#"Digest realm="kcproxy", nonce="n0qop""#,
                "http://t.example:8000/noqop",
                "unused"
            )
            .as_deref(),
            Some(
                r#"Digest username="alice", realm="kcproxy", nonce="n0qop", uri="http://t.example:8000/noqop", response="eef8d82bf0093ca37f991052e3990261", algorithm=MD5"#
            )
        );
        assert_eq!(
            digest(
                r#"Digest realm="kcproxy", nonce="n0sha", qop="auth", algorithm=SHA-256"#,
                "http://t.example:8000/sha",
                "71e12dd6e69733ed"
            )
            .as_deref(),
            Some(
                r#"Digest username="alice", realm="kcproxy", nonce="n0sha", uri="http://t.example:8000/sha", response="d50cdb4e996c81616b1277bbd33ef54e6b1f48ebb2266e7c1281e73bf6e8d0f1", qop=auth, nc=00000001, cnonce="71e12dd6e69733ed", algorithm=SHA-256"#
            )
        );
        // The oracle sends the request again without a header for each of these.
        for challenge in [
            r#"Digest realm="r", nonce="n", algorithm=SHA-1-sess"#,
            r#"Digest realm="r", nonce="n", algorithm=SHA-256-sess"#,
            r#"Digest realm="r", nonce="n", algorithm=foo"#,
            r#"Digest realm="r", nonce="n", qop="auth-int""#,
            r#"Digest realm="r", nonce="n", qop="foo""#,
            r#"Digest nonce="n", qop="auth""#,
        ] {
            assert_eq!(digest(challenge, "/", "c"), None, "{challenge}");
        }
    }

    /// Algorithms the oracle's JVM (JDK and Bouncy Castle digests) answers, with the cnonce and response it chose
    /// (2026-12-24, realm `r`, nonce `n1`, `qop=auth`, URI `http://t.example:8000/alg_<name>`).
    #[test]
    fn digest_algorithms_of_the_jvm() {
        for (algorithm, cnonce, response) in [
            (
                "SHA",
                "8ebfe6ff1c1d8c18",
                "6ce77ed4e2cede298fbe036dc800f2ed47885605",
            ),
            (
                "SHA1",
                "8b23640384b81565",
                "3b8d6386451e8127593a938bddf451a029556c61",
            ),
            (
                "SHA256",
                "8273b94f4bd992f6",
                "61b4c9c37d1850d7195ffc5595d6715300981d2d371ac8660ab2edca829e0784",
            ),
            (
                "SHA-224",
                "7767d02ae907a41a",
                "99ec0792b41998a90825414edb7f164104a102654daac5097baa7af6",
            ),
            (
                "SHA-512/224",
                "fb1227a71dfafee8",
                "eb1eef3782ad9e4f17603151e813c247f2b078c8f6f7fd3b916260ca",
            ),
            (
                "sha-512/256",
                "be3b38dc0262056a",
                "871af37334779daaae7b4addcad0629b27004315c05dfc4590ecc8417d332967",
            ),
            (
                "SHA512/256",
                "ad21edf412d690a5",
                "8355416544d8206d999221a024076da83fd720422bfc72468b35c7513b559002",
            ),
            (
                "SHA3-256",
                "0cf3e436ea2d26bc",
                "fde5688878e41a53c121a4fcf810a06eef716d0af8f5018fb58ff1cc7b2c3b95",
            ),
            (
                "SHA3-512",
                "fdb8ed69ef232ffa",
                "931f4fb611a81c02546055f35cfe2cd0efa387d36c43bd13b519ae32266f7968a3d05ce9fc1329ec73ddc6ea8b501c09e97f567a322042332445fd2f2b160435",
            ),
            (
                "MD5-SESS",
                "2f49c1c2978aae81",
                "e484ad46e7b19586cef839c30b49f056",
            ),
            (
                "md5-sess",
                "3a0798cd2cd349c4",
                "5949d430dfaad8e84043b9fd9de3567d",
            ),
            (
                "MD4",
                "39b8d4a412457ddf",
                "b4f980e0e8578c82bd8fc8eb858dd78f",
            ),
        ] {
            let uri = format!("http://t.example:8000/alg_{}", algorithm.replace('/', "."));
            let challenge = format!(
                r#"Digest realm="r", nonce="n1", qop="auth", algorithm={}"#,
                algorithm
            );
            let header = digest_header("alice", "s3cret", &challenge, "GET", &uri, cnonce, None)
                .unwrap_or_else(|| panic!("{algorithm}"));
            let quoted = if algorithm.contains('/') {
                format!("\"{algorithm}\"")
            } else {
                algorithm.to_owned()
            };
            assert_eq!(
                header,
                format!(
                    r#"Digest username="alice", realm="r", nonce="n1", uri="{uri}", response="{response}", qop=auth, nc=00000001, cnonce="{cnonce}", algorithm={quoted}"#
                )
            );
        }
    }

    /// A POST answers `qop=auth-int` when offered, hashing its entity (the oracle, 2026-12-24: backchannel logout
    /// POST of `logout_token=...` through a proxy offering `auth-int` alone; a GET never answers it).
    #[test]
    fn digest_auth_int_hashes_the_entity() {
        let body = "logout_token=eyJhbGciOiJSUzI1NiIsInR5cCIgOiAibG9nb3V0K2p3dCIsImtpZCIgOiAiYVJqTVZ0N2JCNW1rMldRVVlZbElWaFdKWFlQd0hjNE02WkNHYTJsU3lMSSJ9.eyJleHAiOjE3OTgwODQ5NzksImlhdCI6MTc5ODA4NDg1OSwianRpIjoiZmJhNGU0M2UtYTk4MC0yYTk3LTAyMWYtNzMwNGU3ZDFiMmZjIiwiaXNzIjoiaHR0cDovLzEyNy4wLjAuMTozODA5NS9yZWFsbXMvbWFzdGVyIiwiYXVkIjoiYzUtYXV0aGludC1vbmx5Iiwic3ViIjoiNzFhNjhhMTMtZGJmNC00MTI1LTgyNzMtYmJhZTkyYTkxNjhiIiwidHlwIjoiTG9nb3V0IiwiZXZlbnRzIjp7Imh0dHA6Ly9zY2hlbWFzLm9wZW5pZC5uZXQvZXZlbnQvYmFja2NoYW5uZWwtbG9nb3V0Ijp7fX19.ikf1wibF5_6kLkMI8QdfXywN2X95wQnF1Yo_F6rLHMS3I5KPv_THyqAneEi0R2chy2jeDeO_7xBRqL6Qz87qFTCH8PQfdG6rDaV0cZ_cAnssLqdV6xjJVB7bVKcX-4zqeL3sOjdiQ7Lp1R2HbX7dplBiut40Qsl_jESlUxHSEatUyT8XU6FNVk82jBMRdLS9MNaL8iJid9u_er4DpzJkYSFVuDJcFV01EbnB62hgIjaT7dZFt3dDTCayhRkwIOUVb_7g0Iq5i9OlBtrZQtB5Hqpiqywe4CsKLdxIJ5oDL-p6wqkc49X9c5eyZx_k_-0od4bX61ThHgUjvU_H9h4aww";
        let uri = "http://t.example:8000/authint-only";
        let answer = |challenge: &str, entity: Option<&[u8]>, method: &str| {
            digest_header(
                "alice",
                "s3cret",
                challenge,
                method,
                uri,
                "faa11042714fb89f",
                entity,
            )
        };
        let only = r#"Digest realm="r", nonce="n1", qop="auth-int""#;
        assert_eq!(
            answer(only, Some(body.as_bytes()), "POST").as_deref(),
            Some(
                r#"Digest username="alice", realm="r", nonce="n1", uri="http://t.example:8000/authint-only", response="f1b51ecd517ed449543a046ff403e404", qop=auth-int, nc=00000001, cnonce="faa11042714fb89f", algorithm=MD5"#
            )
        );
        assert_eq!(answer(only, None, "GET"), None);
        // Both offered: `auth-int` with an entity, `auth` without, in either order.
        let both = r#"Digest realm="r", nonce="n1", qop="auth-int,auth""#;
        assert!(answer(both, Some(b"x"), "POST").is_some_and(|h| h.contains("qop=auth-int,")));
        assert!(answer(both, None, "GET").is_some_and(|h| h.contains("qop=auth,")));
    }

    /// `stale=true` marks a nonce that expired: the oracle answers again for as long as the proxy says so.
    #[test]
    fn stale_digest_challenge_is_recognised() {
        assert!(digest_stale(&[
            r#"Digest realm="r", nonce="n2", qop="auth", stale=true"#
        ]));
        assert!(digest_stale(&[
            r#"Digest realm="r", nonce="n2", stale=TRUE"#
        ]));
        assert!(!digest_stale(&[
            r#"Digest realm="r", nonce="n3", stale=false"#
        ]));
        assert!(!digest_stale(&[r#"Basic realm="r""#]));
    }

    /// Which scheme answers a `407` (the oracle, 2026-12-23): `Digest` over `Basic`, `NTLM` and `Negotiate` alone
    /// send the request again without a header, no credentials no answer.
    #[test]
    fn proxy_challenges_pick_apaches_scheme() {
        let creds = Some(("alice".to_owned(), "s3cret".to_owned()));
        let answer = |c: &[&str]| proxy_answer(&creds, c, "GET", "http://h/", None);
        assert!(matches!(
            answer(&[r#"Basic realm="r""#, r#"Digest realm="r", nonce="n", qop="auth""#]),
            Some(ProxyAnswer::Header(h)) if h.starts_with("Digest username=\"alice\"")
        ));
        assert!(matches!(
            answer(&[r#"Basic realm="r""#]),
            Some(ProxyAnswer::Header(h)) if h == "Basic YWxpY2U6czNjcmV0"
        ));
        assert_eq!(answer(&["NTLM"]), Some(ProxyAnswer::Resend));
        assert_eq!(answer(&["Negotiate"]), Some(ProxyAnswer::Resend));
        assert!(matches!(
            answer(&["NTLM", r#"Basic realm="r""#]),
            Some(ProxyAnswer::Header(_))
        ));
        // A handshake message instead of a bare scheme name is malformed here: nothing is sent again.
        assert_eq!(answer(&["NTLM TlRMTVNTUAACAAAA"]), None);
        // A `Digest` challenge no answer can be built for sends the request again.
        assert_eq!(
            answer(&[r#"Digest realm="r", nonce="n", qop="auth-int""#]),
            Some(ProxyAnswer::Resend)
        );
        assert_eq!(answer(&["Bearer"]), None);
        assert_eq!(proxy_answer(&None, &["NTLM"], "GET", "/", None), None);
    }

    /// GETs follow redirects, a relative `Location` against the request's URL.
    #[test]
    fn follows_redirects() {
        let (port, server) = serve_many(
            false,
            vec![
                b"HTTP/1.1 302 Found\r\nLocation: next\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            ],
        );
        let answer = fetch(trusting(false), &format!("http://127.0.0.1:{port}/a/b")).unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (200, b"ok".as_slice())
        );
        let requests = server.join().unwrap();
        assert!(
            requests[1].starts_with("GET /a/next HTTP/1.1\r\n"),
            "{requests:?}"
        );
    }

    #[test]
    fn unknown_hosts_and_bad_urls_are_javas_exceptions() {
        let e = fetch(trusting(false), "http://no-such-host.invalid/").unwrap_err();
        assert!(
            e.to_string()
                .starts_with("java.net.UnknownHostException: no-such-host.invalid: "),
            "{e}"
        );
        // The negative lookup cache: the repeat has no reason, whatever the case of the name.
        let e = fetch(trusting(false), "http://No-Such-Host.invalid/").unwrap_err();
        assert_eq!(
            e.to_string(),
            "java.net.UnknownHostException: No-Such-Host.invalid"
        );
        let e = fetch(trusting(false), "ftp://x/").unwrap_err();
        assert_eq!(
            e.to_string(),
            "org.apache.http.conn.UnsupportedSchemeException: ftp protocol is not supported"
        );
    }

    #[test]
    fn response_size_is_bounded_for_simple_http() {
        let (port, _server) = serve(
            false,
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
        );
        let options = Options {
            max_consumed_response_size: 4,
            ..Options::default()
        };
        let e = fetch(
            engine_with(local_trust(), options),
            &format!("http://127.0.0.1:{port}/"),
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "java.io.IOException: Response is at least 10 bytes in size, with max bytes to be consumed being 4"
        );
    }

    #[test]
    fn fetches_over_https_from_a_trusted_server() {
        let (port, server) = serve(true, JWKS);
        let answer = fetch(trusting(false), &format!("https://localhost:{port}/jwks")).unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (200, b"{}".as_slice())
        );
        assert!(server.join().unwrap().starts_with("GET /jwks HTTP/1.1\r\n"));
    }

    /// As the server calls it: from an async worker, through [`blocking`].
    #[tokio::test(flavor = "multi_thread")]
    async fn fetches_from_an_async_worker() {
        let (port, _server) = serve(true, JWKS);
        let answer =
            blocking(|| fetch(trusting(false), &format!("https://localhost:{port}/"))).unwrap();
        assert_eq!(answer.body, b"{}");
    }

    /// `disable-trust-manager` takes any certificate, a version 1 one too, and still asks for the proof of its key.
    #[test]
    fn a_version_1_server_without_trust_manager_still_proves_its_key() {
        use crate::x509_v1::tests::{handshake, identity};
        let pinned = include_bytes!("../tests/fixtures/x509-v1/127.0.0.1/pinned.pem");
        let other = include_bytes!("../tests/fixtures/x509-v1/127.0.0.1/by_v1root.pem");
        let client = client_config_of(provider(), Arc::new(TrustAll(provider())), None).unwrap();
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let server = |key: &[u8]| {
                Arc::new(
                    rustls::ServerConfig::builder_with_provider(provider())
                        .with_protocol_versions(&[version])
                        .unwrap()
                        .with_no_client_auth()
                        .with_cert_resolver(identity(pinned, key)),
                )
            };
            handshake(client.clone(), server(pinned), "127.0.0.1").unwrap();
            assert_eq!(
                handshake(client.clone(), server(other), "127.0.0.1"),
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::BadSignature
                ))
            );
        }
    }

    #[test]
    fn refuses_an_untrusted_server_unless_the_trust_manager_is_disabled() {
        // No trust anchors at all: no client.
        assert!(Engine::build(&Trust::default(), Options::default()).is_err());
        // The OS bundle's anchors did not sign the server's certificate (skipped where the host has no bundle).
        let system = default_truststore(&Default::default()).unwrap_or_default();
        if !system.is_empty() {
            let (port, _server) = serve(true, JWKS);
            let other = Trust {
                certificates: system,
                any_hostname: true,
                policy: Default::default(),
            };
            let error = fetch(
                engine_with(other, patient()),
                &format!("https://localhost:{port}/"),
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target"
            );
        }
        // `disable-trust-manager`: no anchors needed, the name (an address here) not checked.
        let (port, _server) = serve(true, JWKS);
        let options = Options {
            disable_trust_manager: true,
            ..patient()
        };
        let answer = fetch(
            engine_with(Trust::default(), options),
            &format!("https://127.0.0.1:{port}/"),
        )
        .unwrap();
        assert_eq!(answer.body, b"{}");
    }

    #[test]
    fn host_names_are_checked_unless_the_policy_is_any() {
        let name = ServerName::try_from("example.org").unwrap();
        let check = |any_hostname| {
            Trust {
                certificates: vec![cert()],
                any_hostname,
                policy: Default::default(),
            }
            .verifier()
            .unwrap()
            .verify_server_cert(&cert(), &[], &name, &[], UnixTime::now())
            .map(|_| ())
        };
        match check(false) {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(other))) => assert_eq!(
                other.0.to_string(),
                "Certificate for <example.org> doesn't match any of the subject alternative names: [localhost, 127.0.0.1]"
            ),
            other => panic!("{other:?}"),
        }
        assert!(check(true).is_ok());
        let localhost = ServerName::try_from("localhost").unwrap();
        assert!(
            Trust {
                certificates: vec![cert()],
                any_hostname: false,
                policy: Default::default(),
            }
            .verifier()
            .unwrap()
            .verify_server_cert(&cert(), &[], &localhost, &[], UnixTime::now())
            .is_ok()
        );
    }

    /// A self-signed certificate without subject alternative names, `O=Test, CN=cn.test`.
    const CN_ONLY: &str = "-----BEGIN CERTIFICATE-----
MIIBljCCATygAwIBAgIUeJ2PR0dE0mx/+tJQG+LOU8ubzQkwCgYIKoZIzj0EAwIw
ITENMAsGA1UECgwEVGVzdDEQMA4GA1UEAwwHY24udGVzdDAgFw0yNjEwMTExNjEz
MTRaGA8yMTI2MDkxNzE2MTMxNFowITENMAsGA1UECgwEVGVzdDEQMA4GA1UEAwwH
Y24udGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLGt1uoEI0OTw6Jz1vKl
NNzG+10ZiDzGqUBVQ9wS1+0Y/kQvA7uq+9qRoj0tQyyZr52zNqIQ0tVvdwvoESlL
/TOjUDBOMB0GA1UdDgQWBBRVXSIdbvu2sFDB1UcIcLgt9vagezAfBgNVHSMEGDAW
gBRVXSIdbvu2sFDB1UcIcLgt9vagezAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMC
A0gAMEUCIDWEEZvcAfoHr3YysloRZV3DWp8y61sTuM9cH4Bbm6HWAiEA+ca5qMe2
fGwhyEpBWJTswn7ykyLm/EgOfrz9dOtTAEI=
-----END CERTIFICATE-----
";

    /// `DefaultHostnameVerifier`: subject alternative names by type, the common name only without them, Apache's
    /// messages.
    #[test]
    fn apache_default_hostname_verifier() {
        let san = cert();
        assert_eq!(
            default_hostname_verifier("LocalHost", &san, HostnamePolicy::Default),
            Ok(())
        );
        assert_eq!(
            default_hostname_verifier("127.0.0.1", &san, HostnamePolicy::Default),
            Ok(())
        );
        assert_eq!(
            default_hostname_verifier("127.0.0.2", &san, HostnamePolicy::Default).unwrap_err(),
            "Certificate for <127.0.0.2> doesn't match any of the subject alternative names: [localhost, 127.0.0.1]"
        );
        let cn = pem_certificates(CN_ONLY.as_bytes()).remove(0);
        assert_eq!(
            default_hostname_verifier("cn.test", &cn, HostnamePolicy::Default),
            Ok(())
        );
        assert_eq!(
            default_hostname_verifier("other.test", &cn, HostnamePolicy::Default).unwrap_err(),
            "Certificate for <other.test> doesn't match any of the subject alternative names: []"
        );
        // The rustls verifier accepts the common name WebPKI ignores, and still checks the chain.
        let verifier = Trust {
            certificates: vec![cn.clone()],
            any_hostname: false,
            policy: Default::default(),
        }
        .verifier()
        .unwrap();
        let name = |n: &str| ServerName::try_from(n.to_owned()).unwrap();
        assert!(
            verifier
                .verify_server_cert(&cn, &[], &name("cn.test"), &[], UnixTime::now())
                .is_ok()
        );
        assert!(matches!(
            Trust {
                certificates: vec![cert()],
                any_hostname: false,
                policy: Default::default(),
            }
            .verifier()
            .unwrap()
            .verify_server_cert(&cn, &[], &name("cn.test"), &[], UnixTime::now()),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        assert!(match_identity_strict("a.example.org", "*.example.org"));
        assert!(match_identity_strict(
            "foo1.example.org",
            "foo*.example.org"
        ));
        assert!(!match_identity_strict("a.b.example.org", "*.example.org"));
        assert!(!match_identity_strict("example.com", "*.com"));
    }

    /// A server is trusted by itself or through a certificate that may issue, whichever names are checked after that.
    #[test]
    fn servers_are_checked_against_the_certificates_that_may_issue() {
        use crate::trust_anchors::tests::certificates;
        let trust = |any_hostname| Trust {
            certificates: certificates("trust.pem"),
            any_hostname,
            policy: Default::default(),
        };
        let system = Checked {
            anchors: Arc::new(TrustAnchors::new(certificates("trust.pem"))),
            name: NameCheck::WebPki,
            provider: provider(),
        };
        let verifiers: [(&str, Arc<dyn ServerCertVerifier>, bool); 3] = [
            ("DEFAULT", trust(false).verifier().unwrap(), true),
            ("ANY", trust(true).verifier().unwrap(), false),
            ("the system's", Arc::new(system), true),
        ];
        for (which, verifier, checks_name) in verifiers {
            let check = |chain: &str, host: &str| {
                let chain = certificates(chain);
                let host = ServerName::try_from(host.to_owned()).unwrap();
                verifier
                    .verify_server_cert(&chain[0], &chain[1..], &host, &[], UnixTime::now())
                    .is_ok()
            };
            for (chain, trusted) in [
                ("by_ca.pem", true),
                ("by_int_sent.pem", true),
                ("by_int_nosign_sent.pem", false),
                ("pinned.pem", true),
                ("by_notca.pem", false),
                ("by_pinned.pem", false),
                ("by_stranger.pem", false),
            ] {
                assert_eq!(check(chain, "localhost"), trusted, "{which}: {chain}");
                assert_eq!(
                    check(chain, "other.test"),
                    trusted && !checks_name,
                    "{which}: {chain}, another host"
                );
            }
        }
    }

    /// A trusted certificate is the server's only with its private key.
    #[test]
    fn a_server_signs_the_handshake_with_the_key_of_its_certificate() {
        use crate::trust_anchors::tests::{TLS12, TLS13, certificates, handshake, server_config};
        for any_hostname in [false, true] {
            let trust = Trust {
                certificates: certificates("trust.pem"),
                any_hostname,
                policy: Default::default(),
            };
            for versions in [TLS12, TLS13] {
                for (key, taken) in [("pinned.pem", true), ("by_ca.pem", false)] {
                    let client = rustls::ClientConfig::builder_with_provider(provider())
                        .with_protocol_versions(versions)
                        .unwrap()
                        .dangerous()
                        .with_custom_certificate_verifier(trust.verifier().unwrap())
                        .with_no_client_auth();
                    let server = server_config("pinned.pem", key, versions);
                    assert_eq!(handshake(client, server), taken, "{versions:?}, {key}");
                }
            }
        }
    }

    /// A CA and two certificates it signed (`*.co.uk` and `*.example.com`), valid from 2026-12-23 for 30 days.
    const POLICY_CA: &str = "-----BEGIN CERTIFICATE-----
MIIDFDCCAfygAwIBAgIUFjOo9G4Au9+4aSEVk0qtlX1m4YowDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIcHJvYmUtY2EwHhcNMjYxMjIzMTEwMTE4WhcNMjcwMTIy
MTEwMTE4WjATMREwDwYDVQQDDAhwcm9iZS1jYTCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBALZPtNQZK+DpA3mzqjlXpESRx/OqbOCMKxcHJlFYAbAdTleV
Miao1zBFtD/d22FCAuBZMVJrgYfvmHluSo8DvQwhm13ijx3eFiGyU+H9m4jPV36L
LOBMN7+Q1i7SOT29PHeDjeqQpZxwt3rk8kXbT/33dToXwMjKXHUqqHNQNcZy2iHi
eGB2p3HTYmPUJne8dXeMhTNoHKFTK88OEcyhc4/YEuzf9wV2SzaAxSWfEpyRaSfc
giHv6d3QLXbRw+8EHBeRYP7g0ruWbpyDgpO8WhgEnrvBYP5SuoazhvAn1tpY8dph
FIwZg7N8Rh0CgEDwySZnd1MUZWWYXKHDaNTVQ8UCAwEAAaNgMF4wHQYDVR0OBBYE
FFCRswg04qkjsSNSywswS5465y+YMB8GA1UdIwQYMBaAFFCRswg04qkjsSNSywsw
S5465y+YMA8GA1UdEwEB/wQFMAMBAf8wCwYDVR0PBAQDAgIEMA0GCSqGSIb3DQEB
CwUAA4IBAQA1ssIPyK4bXx/bbO/IQz4G65b70Xu74JHkrJIsaQZhHGVmRwHLTonP
BOVAE2CBFukOdpcXtQKT6YA57s0WLsxzwLhqkwRxHuy2A++4f8OGrBk/v05Ex0EV
TJo1G9yEbeNv/3SGyAGLxNm79CcHAeuc5I5JcmbKcJdikqaS2Fe7j2haupSg+zAj
C8ojN5LC4/3NWH3U2AYWFzlygatKRYKU0wsGPoysGwCC1pC4lBbSuYc0cmjPSoc9
/kV3/mM/PMAcDyec3zmLtfzlAoErKNDfwCh3OHgnKeino9vvYuEv1tpBifmXkhai
sGQf83KiKkE54ffBlN2yWANhXkicpXLu
-----END CERTIFICATE-----
";
    const POLICY_CO_UK: &str = "-----BEGIN CERTIFICATE-----
MIIDCzCCAfOgAwIBAgIUUvUqf2GhYJaNAuAN7aMei/OlhVkwDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIcHJvYmUtY2EwHhcNMjYxMjIzMTEwMTE4WhcNMjcwMTIy
MTEwMTE4WjAUMRIwEAYDVQQDDAlmb28uY28udWswggEiMA0GCSqGSIb3DQEBAQUA
A4IBDwAwggEKAoIBAQC7g1eOyzOouK3YjELKdzBcb0Mpzf65+F5Fgrnpa++Tky7B
OOGErWTLbihkz52I5Js2Xt3wiLIFgkiaRPTB34igDB32708Xy0BpicmD0Mwtn5TV
bwXw3Z65iehL+qXE/ra7DTvmLY5vebRBHlxPExNWshFVB80Q2DmfQF3D3qo+wOZZ
OXsNHnSw/UJRCxcuu+XYXCqos2HS3ZBKjCOStpgDOlz7+yLrSMCgb3pHeV9XQHkX
SRsOuR/662M/L+WT9EoiAMFBCpzxAGwgP72IYLOy/h+C3M6E5LGTocB2LyUU+1Ld
/A1wOF5YEKmktFyuvOckAcY4ET5yb6tdu6pTbQYNAgMBAAGjVjBUMBIGA1UdEQQL
MAmCByouY28udWswHQYDVR0OBBYEFKsaRU9DVn3m41nykZ+7DWovxZ8tMB8GA1Ud
IwQYMBaAFFCRswg04qkjsSNSywswS5465y+YMA0GCSqGSIb3DQEBCwUAA4IBAQBl
TQk1c+SzVOG4pozFnaa/3CBrL9hEyFtpV2mf7JZUraLiruAAAQQdYWl81jUdhcgj
ucJF+2RL/vVCMsHD3S/sTMACGbVV0VphKDLqYokvW48NZfE3st1sPwXFPQCIPK1m
r0jdE2BlPDMuSELOqtuqGVBa5eMXcy6FWVzXSGs4NNxazh/B+fvLR1FAxpTAh5NB
9QQyNUHNeXykMCYTDSUtZmf6vI3xfoKB/04n/c5o5zI7DckK3wiIIEG5WdtYEpwr
O+4a6gAQT28PJijah+Oi3S32bAOgc8+9X5Hi91biljV7mPLyo05+1tx94CxfaEL4
FM1hXzXfZCdwHH0+Y4u0
-----END CERTIFICATE-----
";
    const POLICY_EXAMPLE: &str = "-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIUUvUqf2GhYJaNAuAN7aMei/OlhVgwDQYJKoZIhvcNAQEL
BQAwEzERMA8GA1UEAwwIcHJvYmUtY2EwHhcNMjYxMjIzMTEwMTE4WhcNMjcwMTIy
MTEwMTE4WjAaMRgwFgYDVQQDDA9hLmIuZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQCayU5QGOZaHk+WXn/9IPc4vBgf7qQsxFROp1mn
m/kzLsfkKYyXuoVKBDugYOgq6dJV8HWITxfT7SecsjTMFDfNReJH2eI7ROSsEI8p
1y8Hl55DyuxfcPNcwB1UfBkYYwyfP5eQlRD1EXEtzxm9jwXrgKMVQ9V8GLMpZADx
VTID+iNC3uq0bvdg6b0aupgIXPYtwYMzimdkPYnKDApeF8ysPYAABpiwdLoGjrP2
SUw3+rSYnVuw9g83a6X6AadHCKQLJHQ+CsqNXb8Op9meYqqFE9iUuYgIwQuo3O+W
65ix+dyR3Nje9/CMs/SFSITUYlWcdu96egCn0ozBLcInzZnlAgMBAAGjXDBaMBgG
A1UdEQQRMA+CDSouZXhhbXBsZS5jb20wHQYDVR0OBBYEFBE5wn++vLTSDSujp04y
jYDYjPdRMB8GA1UdIwQYMBaAFFCRswg04qkjsSNSywswS5465y+YMA0GCSqGSIb3
DQEBCwUAA4IBAQAPpMDAumZBsBvhd7QjZb+okMumhoYDGuPAsNmsrfaOlux4DKtq
oqdCbUq9On+IkAto+eOql5p/WO50B3PGIhvPgmNjeGHgYR4YKshxcTBVuEpEVP65
/5cKPm8CtrDVGS9bJi65U/iX0g8txCqo35WjHibwCmet5rT1ZUU5Ysq3zV6s/A+h
yC1T59POSGK38vMNtgMLNTLptpX9HWBg2hY8djcW+Mq87qWFR7cychgsUvEAZd06
vyjjG9NGNQfd1jrWI8HNkEgvzICOSQJcWCRYfH3FCiUnRaMBEY13Km19Qh98IZpa
yOiw+YWDqMeZQN1rgD96xogxHIf/OdIyXAV3
-----END CERTIFICATE-----
";

    /// The policy reaches the verifier: the certificate chain is the same, the name rules differ (the oracle,
    /// 2026-12-23: `foo.co.uk` for `*.co.uk` and `a.b.example.com` for `*.example.com` pass `WILDCARD` only).
    #[test]
    fn the_hostname_policy_decides_the_name() {
        let ca = pem_certificates(POLICY_CA.as_bytes());
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_798_700_000));
        let verdict = |policy, leaf: &str, host: &str| {
            let leaf = pem_certificates(leaf.as_bytes()).remove(0);
            Trust {
                certificates: ca.clone(),
                policy,
                ..Trust::default()
            }
            .verifier()
            .unwrap()
            .verify_server_cert(
                &leaf,
                &[],
                &ServerName::try_from(host.to_owned()).unwrap(),
                &[],
                now,
            )
            .map(|_| ())
        };
        use HostnamePolicy::{Default as D, Strict as S, Wildcard as W};
        for (leaf, host, accepted) in [
            (POLICY_CO_UK, "foo.co.uk", [false, true, false]),
            (POLICY_EXAMPLE, "a.b.example.com", [false, true, false]),
            (POLICY_EXAMPLE, "a.example.com", [true, true, true]),
        ] {
            for (policy, accepted) in [D, W, S].into_iter().zip(accepted) {
                let verdict = verdict(policy, leaf, host);
                assert_eq!(verdict.is_ok(), accepted, "{policy:?} {host}: {verdict:?}");
                if let Err(rustls::Error::InvalidCertificate(CertificateError::Other(other))) =
                    &verdict
                {
                    assert!(other.0.to_string().starts_with(&format!("Certificate for <{host}> doesn't match any of the subject alternative names: [")));
                }
            }
        }
    }

    /// The three verifiers on the cases checked on the oracle (2026-12-23: `identity` against `host`, an accepted
    /// pair per policy `D`efault, `W`ildcard, `S`trict).
    #[test]
    fn hostname_policies_as_the_oracle_decides() {
        use HostnamePolicy::{Default as D, Strict as S, Wildcard as W};
        let cases: [(&str, &str, [bool; 3]); 14] = [
            ("a.example.com", "*.example.com", [true, true, true]),
            ("a.b.example.com", "*.example.com", [false, true, false]),
            ("foo.co.uk", "*.co.uk", [false, true, false]),
            ("a.example.co.uk", "*.example.co.uk", [true, true, true]),
            ("x.com.au", "*.com.au", [false, true, false]),
            ("foo.com", "*.com", [false, false, false]),
            ("c.example.com", "*", [false, false, false]),
            ("ab.example.com", "a*.example.com", [true, true, true]),
            ("ab.example.com", "*b.example.com", [true, false, false]),
            ("a.q.example.com", "a.*.example.com", [true, false, false]),
            ("m.example.org", "*.example.org", [true, true, true]),
            ("b.example.com", "other.example.com", [false, false, false]),
            ("mixed.example.com", "mixed.example.com", [true, true, true]),
            ("d.e.example.com", "*.example.com", [false, true, false]),
        ];
        for (host, identity, accepted) in cases {
            for (policy, expected) in [D, W, S].into_iter().zip(accepted) {
                assert_eq!(
                    match_identity(policy, host, identity),
                    expected,
                    "{policy:?}: {identity} for {host}"
                );
            }
        }
        assert_eq!(
            HostnamePolicy::from_value(Some("WILDCARD")),
            HostnamePolicy::Wildcard
        );
        assert_eq!(
            HostnamePolicy::from_value(Some("STRICT")),
            HostnamePolicy::Strict
        );
        assert_eq!(HostnamePolicy::from_value(None), HostnamePolicy::Default);
    }

    #[test]
    fn truststore_paths_merge_pem_files_and_directories() {
        let dir =
            std::env::temp_dir().join(format!("keyclaw-outgoing-{}", crate::crypto::uuid_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.pem"), CERT).unwrap();
        std::fs::write(dir.join("sub/notes.txt"), "not a certificate").unwrap();
        std::fs::write(dir.join("b.crt"), CERT).unwrap();
        let mut merged = Vec::new();
        let mut discovered = Vec::new();
        merge_files(
            &[dir.to_string_lossy().into_owned()],
            true,
            &mut merged,
            &mut discovered,
        )
        .unwrap();
        assert_eq!(merged.len(), 2);
        // Files found under the directory that held certificates, for `TruststoreBuilder`'s INFO line.
        assert_eq!(
            discovered,
            vec![
                dir.join("b.crt").to_string_lossy().into_owned(),
                dir.join("sub/a.pem").to_string_lossy().into_owned()
            ]
        );
        // A top-level file that holds no certificate fails, as `TruststoreBuilder.mergePemFile` throws.
        let error = merge_files(
            &[dir.join("sub/notes.txt").to_string_lossy().into_owned()],
            true,
            &mut merged,
            &mut Vec::new(),
        );
        assert!(error.is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `spi-truststore-file-file` that cannot be read fails the start as on the oracle (2026-10-11), before the
    /// host name policy is looked at.
    #[test]
    fn file_truststore_failures() {
        let config = Config {
            cli: [
                ("kc.spi-truststore-file-file", "/nonexistent/missing.p12"),
                (
                    "kc.spi-truststore-file-hostname-verification-policy",
                    "BOGUS",
                ),
            ]
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
            ..Config::default()
        };
        assert_eq!(
            file_truststore_provider(&config, Trust::default()).unwrap_err(),
            "Failed to initialize TruststoreProviderFactory: /nonexistent/missing.p12, truststore type: PKCS12\n/nonexistent/missing.p12 (No such file or directory)"
        );
        // A value set only under the SPI key is never read (the oracle starts with `BOGUS` there, 2026-10-11).
        let config = Config {
            cli: [(
                "kc.spi-truststore-file-hostname-verification-policy",
                "BOGUS",
            )]
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
            ..Config::default()
        };
        assert!(
            !file_truststore_provider(&config, Trust::default())
                .unwrap()
                .any_hostname
        );
    }

    /// The policy is what the `tls-hostname-verifier` mapper answers: a value set only under the SPI key (either
    /// form) leaves its default `DEFAULT` in place, as on the oracle (2026-10-11, over TLS).
    #[test]
    fn hostname_policy_through_the_mapper() {
        let any = |pairs: &[(&str, &str)]| {
            let config = Config {
                cli: pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
                ..Config::default()
            };
            file_truststore_provider(&config, Trust::default())
                .unwrap()
                .any_hostname
        };
        assert!(!any(&[]));
        assert!(!any(&[(
            "kc.spi-truststore-file-hostname-verification-policy",
            "ANY"
        )]));
        assert!(!any(&[(
            "kc.spi-truststore--file--hostname-verification-policy",
            "ANY"
        )]));
        assert!(any(&[("kc.tls-hostname-verifier", "ANY")]));
        assert!(!any(&[
            ("kc.tls-hostname-verifier", "DEFAULT"),
            ("kc.spi-truststore-file-hostname-verification-policy", "ANY")
        ]));
    }

    #[test]
    fn java_inet_address_text() {
        assert_eq!(
            inet_address("cap", false, "172.20.0.3".parse().unwrap()),
            "cap/172.20.0.3"
        );
        assert_eq!(
            inet_address("127.0.0.1", true, "127.0.0.1".parse().unwrap()),
            "/127.0.0.1"
        );
        assert_eq!(
            inet_address("localhost", false, "::1".parse().unwrap()),
            "localhost/0:0:0:0:0:0:0:1"
        );
    }

    #[test]
    fn env_util_replaces_system_properties() {
        let get = |name: &str| (name == "sysprop:home").then(|| "/h".to_owned());
        assert_eq!(env_util_replace("${home}/ks.p12", &get), "/h/ks.p12");
        assert_eq!(env_util_replace("${nope}/x", &get), "NOT-SPECIFIED/x");
    }

    /// `TruststoreDistTest`'s `keycloak-truststore.p12` (MACed under a password the server never has)
    /// merges as `TruststoreBuilder.loadStore(file, PKCS12, null)` loads it, and a certificate merged twice is one entry.
    #[test]
    fn a_pkcs12_truststore_merges_without_its_password_and_copies_are_one_entry() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/truststore/keycloak-truststore.p12")
            .to_string_lossy()
            .into_owned();
        let mut merged = Vec::new();
        merge_files(&[path.clone()], true, &mut merged, &mut Vec::new()).unwrap();
        let once = merged.len();
        assert!(once > 100, "{once}");
        merge_files(&[path], true, &mut merged, &mut Vec::new()).unwrap();
        merged.push(cert());
        let distinct = by_alias(merged);
        assert_eq!(distinct.len(), once + 1);
        assert_eq!(distinct[once], cert());
    }
}
