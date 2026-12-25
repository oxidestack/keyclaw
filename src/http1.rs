//! The HTTP/1.1 codec. Our own, written over `httparse`, because answers must keep the exact header names, casing and
//! order the oracle's Vert.x stack sends, which general-purpose servers normalise.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct Request {
    pub method: String,
    /// The request target as sent, query included.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The peer's address (`ClientConnection.getRemoteAddr`), when known: after proxy headers, only a forwarded value
    /// Vert.x takes for an IP literal.
    pub peer: Option<std::net::IpAddr>,
    /// The forwarded client as written when a proxy header set it (`ClientConnection.getRemoteHost`, Vert.x
    /// `SocketAddress.host()`): brackets, case, leading zeros and non-addresses kept. `None` without one.
    pub forwarded_for: Option<String>,
}

impl Request {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The request's cookies as one `Cookie` header value: every `Cookie` header joined with `; `. Apache HttpClient's
    /// default cookie spec (RFC 2109, `Version=1` cookies) sends one `Cookie` header per cookie, and RESTEasy's
    /// `HttpHeaders.getCookies` reads them all.
    pub fn cookie_header(&self) -> Option<std::borrow::Cow<'_, str>> {
        let mut all = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Cookie"))
            .map(|(_, v)| v.as_str());
        let first = all.next()?;
        let Some(second) = all.next() else {
            return Some(std::borrow::Cow::Borrowed(first));
        };
        let mut joined = format!("{first}; {second}");
        for more in all {
            joined.push_str("; ");
            joined.push_str(more);
        }
        Some(std::borrow::Cow::Owned(joined))
    }

    /// `ClientConnection.getRemoteHost()`: the forwarded text, else the peer's address in `getHostAddress` form.
    pub fn remote_host(&self) -> Option<String> {
        self.forwarded_for
            .clone()
            .or_else(|| self.peer.map(crate::java::ip::java_ip))
    }
}

pub struct Response {
    pub status: u16,
    /// Header names exactly as they go on the wire, in order.
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// A reason phrase other than the status's standard one (Vert.x `setStatusMessage`).
    pub reason: Option<String>,
    /// Hold the connection open and never answer, as the oracle's request thread does on a SAML 1.1 message whose
    /// parser loops forever. Unlike the oracle this costs no CPU and no worker: [`serve`] only waits for
    /// the peer to close. `status`, `headers` and `body` are ignored.
    pub park: bool,
    /// The JAX-RS sub-resource locator (upstream class and locator `@Path`) that threw this answer, for the request
    /// metrics' `uri` template: a locator that throws leaves its own template behind.
    pub thrown_by: Option<(&'static str, &'static str)>,
    /// Vert.x computed `content-length` itself when the answer was written (a template page written through
    /// RESTEasy's output stream), although headers set later follow it: the `connection` header [`serve`] adds goes
    /// before the length rather than after it (see [`set_connection`]).
    pub length_by_vertx: bool,
}

impl Response {
    pub fn new(status: u16) -> Self {
        Response {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            reason: None,
            park: false,
            thrown_by: None,
            length_by_vertx: false,
        }
    }

    /// A response that holds the connection open and never answers.
    pub fn park() -> Self {
        Response {
            park: true,
            ..Response::new(0)
        }
    }

    /// Marks the answer as thrown by the sub-resource locator `path` of upstream's `class`.
    pub fn thrown_by(mut self, class: &'static str, path: &'static str) -> Self {
        self.thrown_by = Some((class, path));
        self
    }

    /// Marks the length as Vert.x's own (see [`Response::length_by_vertx`]).
    pub fn length_by_vertx(mut self) -> Self {
        self.length_by_vertx = true;
        self
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Quarkus `quarkus.http.limits.max-body-size` (10240K) on the main interface, and its management twin
/// `quarkus.management.limits.max-body-size`; Keycloak changes neither.
pub const MAX_BODY_SIZE: u64 = 10 * 1024 * 1024;

/// How an interface treats a request body over [`MAX_BODY_SIZE`] (oracle, 2026-10-09).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyLimit {
    /// The main router (Quarkus `VertxHttpRecorder`): every method; `413` with `connection: close`, then the
    /// connection closes. A `Content-Length` over the limit answers at once, before any body byte; a chunked body
    /// answers when it passes the limit.
    Main,
    /// The management router (Vert.x Web `BodyHandler`): `POST`, `PUT`, `PATCH` and `DELETE` only; `413` with no
    /// `connection` header, the rest of the body discarded and the connection kept for the next request.
    Management,
}

/// The Vert.x/Netty limits of one interface (`HttpServerOptions`).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// `max-initial-line-length`: the request line's bytes without its CRLF; longer answers `414` (status line
    /// `HTTP/1.0`, since the version was never read) and closes.
    pub initial_line: usize,
    /// `max-header-size`: the header lines' bytes together, each without its CRLF; more answers `431` and closes.
    pub header_size: usize,
    pub body: BodyLimit,
}

/// The main interface: Keycloak's `application.properties` sets `quarkus.http.limits.max-initial-line-length=32779`
/// and `max-header-size=65535` ("reverse-engineered from Wildfly").
pub const MAIN: Limits = Limits {
    initial_line: 32779,
    header_size: 65535,
    body: BodyLimit::Main,
};

/// The management interface: Quarkus's `quarkus.management.limits` defaults (4096 and 20K), which Keycloak leaves.
pub const MANAGEMENT: Limits = Limits {
    initial_line: 4096,
    header_size: 20480,
    body: BodyLimit::Management,
};

tokio::task_local! {
    /// The protocol of the request being served, as Quarkus's `RequestProtocolAttribute.getHttpVersionStr` writes
    /// Vert.x's `HttpServerRequest.version`: `HTTP/1.0`, `HTTP/1.1` or `HTTP/2`.
    static PROTOCOL: &'static str;
}

tokio::task_local! {
    /// Set when the request being served is `HTTP/1.0` without a `Host` and a handler needed its base URI.
    static MISSING_HOST: std::sync::Arc<std::sync::atomic::AtomicBool>;
}

/// The message of the uncaught exception Quarkus throws for the base URI of a request without an authority.
pub const NO_AUTHORITY: &str = "java.lang.NullPointerException: Cannot invoke \"io.vertx.core.net.HostAndPort.toString()\" because the return value of \"io.vertx.core.http.HttpServerRequest.authority()\" is null";

/// The ports this process listens on (HTTP, HTTPS, management), noted by the server when it binds them.
static OWN_PORTS: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

/// Records a port this process listens on.
pub fn note_own_port(port: u16) {
    let mut ports = OWN_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    if !ports.contains(&port) {
        ports.push(port);
    }
}

/// Whether `host:port` is this process's own listener: a loopback name or address on a port it listens on.
pub fn is_own_address(host: &str, port: u16) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback());
    loopback
        && OWN_PORTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&port)
}

/// The answer for [`note_missing_host`], registered at startup by the layer that owns the admin API's error answers
/// (`admin::uncaught`), so this transport module does not depend on it.
pub static MISSING_HOST_ANSWER: std::sync::OnceLock<fn() -> Response> = std::sync::OnceLock::new();

/// Called where a handler derives the request's base URI from `Host` (`hostname::request_url`): an `HTTP/1.0` request
/// with no `Host` has no authority in Vert.x, and `UriInfo.getBaseUri` throws a `NullPointerException` that
/// `KeycloakErrorHandler` answers as a 500 ([`serve_limited`] replaces the answer).
pub fn note_missing_host(request: &Request) {
    if current_protocol() == "HTTP/1.0" && request.header("Host").is_none() {
        let _ = MISSING_HOST.try_with(|f| f.store(true, std::sync::atomic::Ordering::Relaxed));
    }
}

/// Body bytes that reach the server after its answer to a request routed from its head ([`answers_before_body`]).
/// The bytes-read metric counts them whenever they arrive, so the request's handler registers a sink with
/// [`on_late_read`] and the transport reports what it drops with [`LateRead::add`].
#[derive(Default)]
pub struct LateRead {
    pending: std::sync::atomic::AtomicU64,
    sink: std::sync::Mutex<Option<std::sync::Arc<dyn Fn(usize) + Send + Sync>>>,
}

impl LateRead {
    /// Reports `n` late bytes: to the sink once there is one, held until then.
    pub fn add(&self, n: usize) {
        let sink = self.sink.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match sink {
            Some(sink) => sink(n),
            None => {
                self.pending
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

tokio::task_local! {
    static LATE_READ: std::sync::Arc<LateRead>;
}

/// Runs `f` with `late` as the current request's late-read channel.
pub async fn with_late_read<F: std::future::Future>(
    late: std::sync::Arc<LateRead>,
    f: F,
) -> F::Output {
    LATE_READ.scope(late, f).await
}

/// Registers `sink` for the bytes of the current request's body that arrive after its answer (a no-op outside a
/// transport that reads bodies late): what was held so far goes to it at once.
pub fn on_late_read(sink: impl Fn(usize) + Send + Sync + 'static) {
    let _ = LATE_READ.try_with(|late| {
        let sink: std::sync::Arc<dyn Fn(usize) + Send + Sync> = std::sync::Arc::new(sink);
        *late.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink.clone());
        let held = late.pending.swap(0, std::sync::atomic::Ordering::Relaxed);
        if held > 0 {
            sink(held as usize);
        }
    });
}

/// Runs `f` with `protocol` as the current request's protocol.
pub async fn with_protocol<F: std::future::Future>(protocol: &'static str, f: F) -> F::Output {
    PROTOCOL.scope(protocol, f).await
}

/// The current request's protocol (`HTTP/1.1` outside a request).
pub fn current_protocol() -> &'static str {
    PROTOCOL.try_with(|p| *p).unwrap_or("HTTP/1.1")
}

/// Serves one connection: reads requests until the peer closes, answering each with `handle`. `scheme` is the
/// connection's (`http` or `https`); each request is adjusted for the proxy headers first (`hostname::adjust`).
/// The main interface's [`Limits`] apply.
pub async fn serve<S, F, Fut>(
    stream: S,
    peer: Option<std::net::IpAddr>,
    scheme: &'static str,
    handle: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    serve_limited(stream, peer, scheme, MAIN, handle).await;
}

/// [`serve`] with an interface's own [`Limits`].
pub async fn serve_limited<S, F, Fut>(
    mut stream: S,
    peer: Option<std::net::IpAddr>,
    scheme: &'static str,
    limits: Limits,
    handle: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    let mut buf = Vec::new();
    loop {
        // Boxed: inline, a debug build keeps copies of the reader's and the handler's futures in this poll frame.
        let read = crate::main_plane::boxed(|| read_request(&mut stream, &mut buf, limits)).await;
        let (mut request, version, unread) = match read {
            Read::Request(request, version, unread) => (request, version, unread),
            Read::Refused(answer) => {
                // Netty's decoder failures and Quarkus's body limit: the answer, then the connection closes.
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.flush().await;
                return;
            }
            Read::Closed => return,
        };
        request.peer = peer;
        let request_scheme = crate::hostname::adjust(&mut request, scheme);
        let lookup = crate::x509_lookup::capture(&request);
        let head = request.method == "HEAD";
        // Vert.x closes the connection once the answer is written unless the request keeps it alive.
        let keep_alive = keep_alive(&request, version);
        let missing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let response = MISSING_HOST
            .scope(
                missing.clone(),
                with_protocol(
                    version,
                    crate::hostname::with_scheme(
                        request_scheme,
                        // Boxed: the task-local scope otherwise grows this frame, and the deep handlers' polls overflow
                        // a worker's stack in a debug-profile build.
                        Box::pin(crate::x509_lookup::with(
                            lookup,
                            crate::main_plane::boxed(|| handle(request)),
                        )),
                    ),
                ),
            )
            .await;
        let missing_host = missing.load(std::sync::atomic::Ordering::Relaxed);
        // The main interface only: the management interface never builds a base URI from the request.
        let response = match MISSING_HOST_ANSWER.get() {
            Some(answer) if missing_host && limits.body == BodyLimit::Main && !response.park => {
                answer()
            }
            _ => response,
        };
        if response.park {
            // The oracle's request thread never returns on this input; reproduce only the wire-visible part -- no
            // answer -- and wait, without CPU or work, for the peer to close (or for a shutdown to drop the task).
            park_until_closed(&mut stream).await;
            return;
        }
        let mut response = response;
        let unframed = unchunk_for_http10(&mut response, version);
        set_connection(&mut response, version, keep_alive);
        if unframed && keep_alive {
            // The oracle sets `connection: keep-alive` first on an answer it sends without framing.
            if let Some(i) = response
                .headers
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case("connection"))
            {
                let connection = response.headers.remove(i);
                response.headers.insert(0, connection);
            }
        }
        let mut out = format!(
            "{version} {} {}\r\n",
            response.status,
            response
                .reason
                .as_deref()
                .unwrap_or_else(|| reason(response.status))
        );
        for (name, value) in &response.headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        if !head {
            bytes.extend_from_slice(&response.body);
        }
        // Flushed before the next request is awaited: a TLS stream (tokio-rustls) keeps what the socket did not take
        // until a flush, so an unflushed answer on a kept-alive connection could stop short of its content-length.
        let sent = stream.write_all(&bytes).await.is_ok() && stream.flush().await.is_ok();
        if !sent || !keep_alive {
            return;
        }
        // The answer went out before the body arrived; what the client sends of it is dropped as it comes, and the
        // next request follows it.
        if !unread.skip(&mut stream, &mut buf).await {
            return;
        }
    }
}

/// Vert.x's `Http1xServerRequest` keep-alive: an `HTTP/1.1` request unless a `Connection` value is `close`, an
/// `HTTP/1.0` one only when a `Connection` value is `keep-alive`. Each value is compared whole, ignoring case
/// (Netty's `HttpHeaders.contains(name, value, true)`), so `keep-alive, close` keeps the connection (oracle,
/// 2026-10-16).
fn keep_alive(request: &Request, version: &str) -> bool {
    let has = |token: &str| {
        request.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case(token)
        })
    };
    if version == "HTTP/1.0" {
        has("keep-alive")
    } else {
        !has("close")
    }
}

/// Vert.x's `Http1xServerResponse.prepareHeaders`: `connection: keep-alive` on a kept `HTTP/1.0` connection,
/// `connection: close` on an `HTTP/1.1` one that closes, set (in place when the answer has one) before Vert.x adds the
/// `content-length` it computes and before the headers RESTEasy adds in its headers-end handler. In the answer's
/// final header order that is: before a framing header that is last or that Vert.x computed
/// ([`Response::length_by_vertx`]: template pages and the non-JSON entities RESTEasy writes without a length of its
/// own, `text/plain`, `text/xml`, `application/xml`, `application/zip` and `application/octet-stream`), right
/// after a framing header the handler set itself (RESTEasy's explicit `content-length` of a JSON entity,
/// `transfer-encoding: chunked`) when others follow it, and last without one (oracle, 2026-10-16; the
/// `connection_close_streamed` scenario).
fn set_connection(response: &mut Response, version: &str, keep_alive: bool) {
    let value = match (version, keep_alive) {
        ("HTTP/1.0", true) => "keep-alive",
        ("HTTP/1.1", false) => "close",
        _ => return,
    };
    let headers = &mut response.headers;
    if let Some((_, v)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        *v = value.to_owned();
        return;
    }
    let framing = headers.iter().position(|(k, _)| {
        k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")
    });
    let at = match framing {
        Some(i) if response.length_by_vertx || i + 1 == headers.len() => i,
        Some(i) => i + 1,
        None => headers.len(),
    };
    headers.insert(at, ("connection", value.to_owned()));
}

/// An `HTTP/1.0` client cannot read `Transfer-Encoding: chunked`: Vert.x sends the body of unknown length as it is,
/// without the header, delimited by the close (on a kept-alive connection the oracle never closes it,
/// `http10_version`). The handlers chunk-encode their bodies themselves, so the encoding is taken off here.
fn unchunk_for_http10(response: &mut Response, version: &str) -> bool {
    if version != "HTTP/1.0" {
        return false;
    }
    let chunked = |k: &str, v: &str| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.trim().eq_ignore_ascii_case("chunked")
    };
    if !response.headers.iter().any(|(k, v)| chunked(k, v)) {
        return false;
    }
    response.headers.retain(|(k, v)| !chunked(k, v));
    let mut raw = response.body.as_slice();
    let mut body = Vec::with_capacity(raw.len());
    while let Some(eol) = raw.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&raw[..eol])
            .ok()
            .and_then(|line| {
                usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).ok()
            })
            .unwrap_or(0);
        if size == 0 || raw.len() < eol + 2 + size {
            break;
        }
        body.extend_from_slice(&raw[eol + 2..eol + 2 + size]);
        raw = raw.get(eol + 2 + size + 2..).unwrap_or(&[]);
    }
    response.body = body;
    true
}

/// Holds a connection open with no answer until the peer closes it or the read fails, at no CPU cost: the task only
/// awaits readability (a parked SAML 1.1 parse). Bytes the peer sends are discarded.
async fn park_until_closed<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut sink = [0u8; 8192];
    loop {
        match stream.read(&mut sink).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// What reading the next request gave.
enum Read {
    /// A request, its request line's version (`HTTP/1.0` or `HTTP/1.1`), and the body still to come that the
    /// router answers without reading ([`answers_before_body`]).
    Request(Request, &'static str, Unread),
    /// An answer Vert.x writes without routing the request (Netty's decoder failures, the main router's body limit);
    /// the connection closes after it.
    Refused(String),
    /// The peer closed, or the body could not be framed (Netty drops such a connection without an answer).
    Closed,
}

/// The bare answers Vert.x writes for a request it refuses below the router: no body, `content-length: 0`.
fn refusal(version: &str, status: u16, close: bool) -> String {
    format!(
        "{version} {status} {}\r\n{}content-length: 0\r\n\r\n",
        reason(status),
        if close { "connection: close\r\n" } else { "" }
    )
}

/// The version a refusal answers with: the request line's, `HTTP/1.0` when the line has none Netty could read.
fn head_version(buf: &[u8]) -> &'static str {
    let line = buf.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.ends_with(b" HTTP/1.1") {
        "HTTP/1.1"
    } else {
        "HTTP/1.0"
    }
}

/// Netty `HttpObjectDecoder`'s line limits over the head bytes read so far: `414` once the request line passes
/// `initial_line`, `431` once the header lines together pass `header_size`. Lengths leave out each line's LF and the
/// CR before it (Netty's `HeaderParser`); control characters and whitespace before the request line are skipped, as
/// Netty does.
fn over_head_limits(buf: &[u8], limits: Limits) -> Option<u16> {
    let start = buf
        .iter()
        .position(|b| !b.is_ascii_whitespace() && !b.is_ascii_control())
        .unwrap_or(buf.len());
    let rest = &buf[start..];
    let line_len = |line: &[u8]| line.len() - usize::from(line.last() == Some(&b'\r'));
    let Some(lf) = rest.iter().position(|&b| b == b'\n') else {
        return (line_len(rest) > limits.initial_line).then_some(414);
    };
    if line_len(&rest[..lf]) > limits.initial_line {
        return Some(414);
    }
    let mut size = 0;
    for line in rest[lf + 1..].split(|&b| b == b'\n') {
        let len = line_len(line);
        if len == 0 {
            break;
        }
        size += len;
        if size > limits.header_size {
            return Some(431);
        }
    }
    None
}

/// Netty's `Content-Length`: one value of decimal digits that fits a Java `long`; several values (headers, or a comma
/// list), a sign, or anything else answers `400`.
fn content_length(headers: &[(String, String)]) -> Result<Option<u64>, ()> {
    let mut values = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.trim());
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    value.parse::<i64>().map(|n| Some(n as u64)).map_err(|_| ())
}

async fn read_more<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk).await {
        Ok(n) if n > 0 => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
        _ => false,
    }
}

async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    limits: Limits,
) -> Read {
    // A management request refused for its body size is answered here, and the next one read.
    loop {
        let (head_len, method, target, version, headers) = loop {
            if let Some(status) = over_head_limits(buf, limits) {
                let version = if status == 414 {
                    "HTTP/1.0"
                } else {
                    head_version(buf)
                };
                return Read::Refused(refusal(version, status, false));
            }
            // Netty has no header count limit; the size limit bounds the slots needed.
            let slots = buf.iter().filter(|&&b| b == b'\n').count().max(16);
            let mut parsed = vec![httparse::EMPTY_HEADER; slots];
            let mut req = httparse::Request::new(&mut parsed);
            match req.parse(buf) {
                Ok(httparse::Status::Complete(len)) => {
                    let (Some(method), Some(target)) = (req.method, req.path) else {
                        return Read::Refused(refusal(head_version(buf), 400, false));
                    };
                    let version = if req.version == Some(0) {
                        "HTTP/1.0"
                    } else {
                        "HTTP/1.1"
                    };
                    let headers = req
                        .headers
                        .iter()
                        .map(|h| {
                            (
                                h.name.to_owned(),
                                String::from_utf8_lossy(h.value).into_owned(),
                            )
                        })
                        .collect::<Vec<_>>();
                    break (len, method.to_owned(), target.to_owned(), version, headers);
                }
                Ok(httparse::Status::Partial) => {}
                Err(_) => return Read::Refused(refusal(head_version(buf), 400, false)),
            }
            if !read_more(stream, buf).await {
                return Read::Closed;
            }
        };
        let chunked = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
            .is_some_and(|(_, v)| v.trim().eq_ignore_ascii_case("chunked"));
        let decoder = chunked.then(|| ChunkedDecoder::new(limits, &buf[..head_len]));
        buf.drain(..head_len);
        let Ok(length) = content_length(&headers) else {
            return Read::Refused(refusal(version, 400, false));
        };
        let limited = match limits.body {
            BodyLimit::Main => true,
            BodyLimit::Management => matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"),
        };
        let mut too_large = refusal(version, 413, limits.body == BodyLimit::Main);
        if method == "HEAD" {
            // Vert.x leaves the length off a HEAD answer (oracle: `connection: close` alone).
            too_large = too_large.replace("content-length: 0\r\n", "");
        }
        let early = answers_before_body(limits.body, &method, &target, &headers);
        let mut unread = Unread::None;
        let body = if let Some(mut decoder) = decoder {
            if early {
                // Routed from the head: the chunks that follow are read and dropped once the answer is written. What
                // arrived with the head is decoded first: a body Netty refuses closes the connection before the
                // answer is written (oracle, `GET` with a chunk longer than its data, in one segment with the head).
                let mut arrived = Vec::new();
                let Ok(used) = decoder.decode(buf, &mut arrived) else {
                    return Read::Closed;
                };
                buf.drain(..used);
                if !decoder.is_done() {
                    unread = Unread::Chunked(decoder);
                }
                Vec::new()
            } else {
                let limit = limited.then_some(MAX_BODY_SIZE);
                let manage = limits.body == BodyLimit::Management;
                match read_chunked_with(stream, buf, &mut decoder, limit, false).await {
                    Chunked::Body(mut body) => {
                        if limits.body == BodyLimit::Main
                            && decoder.had_trailers()
                            && form_read_bytewise(&method, &target, &headers)
                        {
                            body.push(0);
                        }
                        body
                    }
                    Chunked::Broken => return Read::Closed,
                    // Vert.x's `BodyHandler` answers when the data passes the limit, and drops the rest of the body
                    // after it, the connection kept.
                    Chunked::TooLarge if manage => {
                        if stream.write_all(too_large.as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                            || !Unread::Chunked(decoder).skip(stream, buf).await
                        {
                            return Read::Closed;
                        }
                        continue;
                    }
                    Chunked::TooLarge => return Read::Refused(too_large),
                }
            }
        } else {
            let len = length.unwrap_or(0);
            if limited && len > MAX_BODY_SIZE {
                if limits.body == BodyLimit::Main {
                    // Answered from the head alone, before any body byte.
                    return Read::Refused(too_large);
                }
                if stream.write_all(too_large.as_bytes()).await.is_err()
                    || stream.flush().await.is_err()
                    || !Unread::Length(len).skip(stream, buf).await
                {
                    return Read::Closed;
                }
                continue;
            }
            if early && len > buf.len() as u64 {
                // Routed from the head: the rest is read and dropped once the answer is written.
                unread = Unread::Length(len - buf.len() as u64);
                buf.clear();
                Vec::new()
            } else {
                let len = len as usize;
                while buf.len() < len {
                    if !read_more(stream, buf).await {
                        return Read::Closed;
                    }
                }
                buf.drain(..len).collect()
            }
        };
        return Read::Request(
            Request {
                method,
                target,
                headers,
                body,
                peer: None,
                forwarded_for: None,
            },
            version,
            unread,
        );
    }
}

/// Request body bytes that were not read when the request was routed.
enum Unread {
    None,
    /// This many bytes of a `Content-Length` body.
    Length(u64),
    /// The rest of a chunked body.
    Chunked(ChunkedDecoder),
}

impl Unread {
    /// Reads and drops the rest of the body, holding none of it; `false` when the peer closed or the chunks are
    /// not valid (Netty drops the connection).
    async fn skip<S: AsyncRead + Unpin>(self, stream: &mut S, buf: &mut Vec<u8>) -> bool {
        match self {
            Unread::None => true,
            Unread::Length(mut left) => loop {
                let n = (buf.len() as u64).min(left) as usize;
                buf.drain(..n);
                left -= n as u64;
                if left == 0 {
                    return true;
                }
                if !read_more(stream, buf).await {
                    return false;
                }
            },
            Unread::Chunked(mut decoder) => {
                let mut dropped = Vec::new();
                loop {
                    let Ok(used) = decoder.decode(buf, &mut dropped) else {
                        return false;
                    };
                    buf.drain(..used);
                    dropped.clear();
                    if decoder.is_done() {
                        return true;
                    }
                    if !read_more(stream, buf).await {
                        return false;
                    }
                }
            }
        }
    }
}

/// Whether the router answers this request from its head, without waiting for the body (oracle 26.5.3, raw sockets,
/// 2026-12-23): Vert.x routes a request once its head is read, and a resource that never reads the body answers at
/// once; the unread body is dropped afterwards and the connection serves the next request.
///
/// - Management: Vert.x Web's `BodyHandler` is on `POST`, `PUT`, `PATCH` and `DELETE` only; every other method
///   answers at once, whatever its `Content-Length` or `Transfer-Encoding`.
/// - Main: `GET`, `HEAD` and `OPTIONS` have no entity. A `POST`, `PUT`, `PATCH` or `DELETE` is answered at once when
///   its resource takes only a form (`FormBodyHandler` reads it for a `Content-Type` starting with
///   `application/x-www-form-urlencoded`, case kept) and the request has none: the token endpoint and the other
///   resources of [`form_only_resource`], and a method such as `POST /realms/{realm}` that the resource does not
///   have (405). The resources that read a JSON entity (the admin API, client registration) wait for the body.
pub(crate) fn answers_before_body(
    body: BodyLimit,
    method: &str,
    target: &str,
    headers: &[(String, String)],
) -> bool {
    let entity = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    if !entity {
        return match body {
            BodyLimit::Management => true,
            BodyLimit::Main => matches!(method, "GET" | "HEAD" | "OPTIONS"),
        };
    }
    if body == BodyLimit::Management {
        return false;
    }
    let form = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, v)| v.starts_with("application/x-www-form-urlencoded"));
    !form && form_only_resource(target.split('?').next().unwrap_or(""))
}

/// The main interface's paths whose resource methods read no entity but a form: the OpenID Connect endpoints that take
/// form parameters and the `login-actions` (oracle: each answers `POST` without a form type before the body; the
/// CIBA callback, which reads a JSON entity, is not among them), and `/realms/{realm}`, which only answers `GET`.
fn form_only_resource(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    match segments.as_slice() {
        ["realms", _] => true,
        ["realms", _, "login-actions", _] => true,
        ["realms", _, "protocol", "openid-connect", rest @ ..] => matches!(
            rest,
            ["token"]
                | ["token", "introspect"]
                | ["revoke"]
                | ["userinfo"]
                | ["logout"]
                | ["auth"]
                | ["auth", "device"]
                | ["ext", "ciba", "auth"]
                | ["ext", "par", "request"]
        ),
        _ => false,
    }
}

/// Whether Keycloak's `FormBodyHandler` reads this request's body through its byte-wise `CapturingInputStream`, which
/// turns the empty data buffer a trailer-carrying last chunk leaves into a NUL byte at the body's end:
/// a chunked body whose last chunk has any trailer line, kept or dropped, reaches the resource as its bytes and one
/// `0x00`, so a form's last value ends in U+0000 (a password grant ending in `password=…` answers 401).
///
/// The chain, in the versions 26.5.3 ships: Netty 4.1.130 `HttpObjectDecoder.readTrailingHeaders` (`:864-873`) makes a
/// `DefaultLastHttpContent` with an empty buffer for any trailer line; Vert.x 4.5.23 `Http1xServerConnection.onContent`
/// (`:203`) hands that empty buffer to the request as data; RESTEasy Reactive 3.27.2 `VertxInputStream.read()`
/// (`:68`) answers `0` for it (its `read(byte[])` copied nothing), not `-1`; and `FormBodyHandler`'s
/// `CapturingInputStream` (`:92`, `:131`) only overrides `read()`, so `FormEncodedDataParser.parseBlocking` takes that
/// `0` as a byte, and the captured copy the resource reads afterwards has it too.
///
/// Keycloak adds that handler with `alsoSetInputStream` (`KeycloakHandlerChainCustomizer:38,47-51`) to every `POST`,
/// `PUT` and `PATCH` resource method without `@FormParam`; the parser runs for a `Content-Type` that starts with
/// `application/x-www-form-urlencoded`, case kept (`FormEncodedDataDefinition.create`). The `@FormParam` methods get
/// RESTEasy's own handler, which reads with `read(byte[])` and stops at the `0`: the form stays whole (oracle:
/// `invite-existing-user`). JSON bodies and the `Upgrade: h2c` request are not affected (oracle); the management
/// interface serves no resource methods.
fn form_read_bytewise(method: &str, target: &str, headers: &[(String, String)]) -> bool {
    if !matches!(method, "POST" | "PUT" | "PATCH") {
        return false;
    }
    let form = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, v)| v.starts_with("application/x-www-form-urlencoded"));
    form && !form_param_method(target.split('?').next().unwrap_or(""))
}

/// The `POST` resource methods 26.5.3 declares with `@FormParam`: `SamlService.postBinding`, the SAML broker's
/// `SAMLEndpoint.postBinding` and `postBindingIdpInitiated` (OIDC brokers serve no `POST` there),
/// `RealmAdminResource.testSMTPConnection`, `TestLdapConnectionResource.testLDAPConnection` and
/// `OrganizationMemberResource.inviteUser` and `inviteExistingUser`. Paths are matched as sent, one trailing slash
/// allowed.
fn form_param_method(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    matches!(
        segments.as_slice(),
        ["realms", _, "protocol", "saml"]
            | ["realms", _, "broker", _, "endpoint"]
            | ["realms", _, "broker", _, "endpoint", "clients", _]
            | [
                "admin",
                "realms",
                _,
                "testSMTPConnection" | "testLDAPConnection"
            ]
            | [
                "admin",
                "realms",
                _,
                "organizations",
                _,
                "members",
                "invite-user" | "invite-existing-user"
            ]
    )
}

pub(crate) enum Chunked {
    Body(Vec<u8>),
    /// The body passed the limit. Without `drain` the rest is left unread; with it the body was read to its end and
    /// dropped.
    TooLarge,
    /// Not a chunked body (Netty's `invalidChunk`), or the peer closed inside it.
    Broken,
}

/// A chunked body from `buf` and then `stream`, under `limit`, decoded by `decoder`; `buf` keeps what follows it (also
/// the `Upgrade: h2c` path, `tls::h2c`).
pub(crate) async fn read_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    mut decoder: ChunkedDecoder,
    limit: Option<u64>,
    drain: bool,
) -> Chunked {
    read_chunked_with(stream, buf, &mut decoder, limit, drain).await
}

/// [`read_chunked`], leaving `decoder` to be asked about the trailers afterwards.
async fn read_chunked_with<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    decoder: &mut ChunkedDecoder,
    limit: Option<u64>,
    drain: bool,
) -> Chunked {
    let mut body = Vec::new();
    let mut over = false;
    loop {
        let Ok(used) = decoder.decode(buf, &mut body) else {
            return Chunked::Broken;
        };
        buf.drain(..used);
        if limit.is_some_and(|limit| decoder.received > limit) && !over {
            if !drain {
                return Chunked::TooLarge;
            }
            over = true;
        }
        if over {
            // Dropped as it arrives: a drained body is never held.
            body.clear();
        }
        if decoder.is_done() {
            return if over {
                Chunked::TooLarge
            } else {
                Chunked::Body(body)
            };
        }
        if !read_more(stream, buf).await {
            return Chunked::Broken;
        }
    }
}

/// Netty 4.1.130 `HttpObjectDecoder`'s chunked body, with the strict line parsing 26.5.3 runs with: every line ends
/// in CRLF, a chunk's data is followed by exactly CRLF, and the chunk size is `getChunkSize`'s. A body that breaks a
/// rule is Netty's `invalidChunk`: on HTTP/1.1 the connection closes with no answer, on an `Upgrade: h2c` request the
/// body ends with what was decoded before it (oracle).
pub(crate) struct ChunkedDecoder {
    state: ChunkState,
    /// The current line so far (chunk-size or trailer line), or the bytes after a chunk's data.
    line: Vec<u8>,
    /// `max-initial-line-length`: Netty's `LineParser` reads chunk-size lines.
    line_limit: usize,
    /// What `max-header-size` leaves after the request's header lines: Netty's `HeaderParser` reads the trailers and
    /// keeps counting from the head.
    trailer_budget: usize,
    last_trailer: LastTrailer,
    /// The data bytes decoded so far: Quarkus's body limit counts these, not the declared chunk sizes (oracle: a chunk declared past the limit is answered `413` once its data passes the limit).
    pub(crate) received: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(u32),
    Delimiter,
    Trailer,
    Done,
}

/// The decoder found a body Netty refuses.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidChunk;

impl ChunkedDecoder {
    /// For a request with the head `head` (its bytes up to and with the empty line) under `limits`.
    pub(crate) fn new(limits: Limits, head: &[u8]) -> Self {
        ChunkedDecoder {
            state: ChunkState::Size,
            line: Vec::new(),
            line_limit: limits.initial_line,
            trailer_budget: limits.header_size.saturating_sub(header_bytes(head)),
            last_trailer: LastTrailer::None,
            received: 0,
        }
    }

    /// The last chunk and the trailers were read.
    pub(crate) fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// The last chunk carried at least one trailer line, kept or dropped: Netty's `readTrailingHeaders` then ends the
    /// body with a `DefaultLastHttpContent` of its own instead of `LastHttpContent.EMPTY_LAST_CONTENT`.
    pub(crate) fn had_trailers(&self) -> bool {
        self.last_trailer != LastTrailer::None
    }

    /// Decodes from `input`, appending chunk data to `body` as it arrives; the bytes used. Stops at the body's end,
    /// leaving what follows.
    pub(crate) fn decode(
        &mut self,
        input: &[u8],
        body: &mut Vec<u8>,
    ) -> Result<usize, InvalidChunk> {
        let mut used = 0;
        while used < input.len() {
            let rest = &input[used..];
            match self.state {
                ChunkState::Done => break,
                ChunkState::Data(left) => {
                    let n = rest.len().min(left as usize);
                    body.extend_from_slice(&rest[..n]);
                    self.received += n as u64;
                    used += n;
                    self.state = match left - n as u32 {
                        0 => ChunkState::Delimiter,
                        left => ChunkState::Data(left),
                    };
                }
                ChunkState::Delimiter => {
                    // Netty waits for two bytes, then wants CR LF.
                    let n = (2 - self.line.len()).min(rest.len());
                    self.line.extend_from_slice(&rest[..n]);
                    used += n;
                    if self.line.len() == 2 {
                        if self.line != b"\r\n" {
                            return Err(InvalidChunk);
                        }
                        self.line.clear();
                        self.state = ChunkState::Size;
                    }
                }
                ChunkState::Size | ChunkState::Trailer => {
                    let limit = if self.state == ChunkState::Size {
                        self.line_limit
                    } else {
                        self.trailer_budget
                    };
                    let Some(lf) = rest.iter().position(|&b| b == b'\n') else {
                        self.line.extend_from_slice(rest);
                        used = input.len();
                        let len = self.line.len() - usize::from(self.line.last() == Some(&b'\r'));
                        if len > limit {
                            return Err(InvalidChunk);
                        }
                        break;
                    };
                    self.line.extend_from_slice(&rest[..lf]);
                    used += lf + 1;
                    // Strict line parsing: a bare LF fails the body.
                    if self.line.pop() != Some(b'\r') || self.line.len() > limit {
                        return Err(InvalidChunk);
                    }
                    let line = std::mem::take(&mut self.line);
                    if self.state == ChunkState::Size {
                        let size = chunk_size(&line)?;
                        self.state = if size == 0 {
                            ChunkState::Trailer
                        } else {
                            ChunkState::Data(size)
                        };
                    } else {
                        self.trailer_budget -= line.len();
                        if line.is_empty() {
                            self.state = ChunkState::Done;
                        } else {
                            self.last_trailer = trailer(&line, self.last_trailer)?;
                        }
                    }
                }
            }
        }
        Ok(used)
    }
}

/// Netty `getChunkSize`: hex digits after leading whitespace, up to `;` or any control or whitespace byte, in a Java
/// `int` whose multiplication wraps (`100000000` reads as 0) and which fails once negative.
fn chunk_size(line: &[u8]) -> Result<u32, InvalidChunk> {
    let digits = match line.iter().position(|&b| !java_whitespace(b)) {
        Some(start) => &line[start..],
        None => return Err(InvalidChunk),
    };
    let mut size: i32 = 0;
    for (i, &b) in digits.iter().enumerate() {
        let Some(digit) = (b as char).to_digit(16).filter(|_| b.is_ascii()) else {
            if b == b';' || java_whitespace(b) || b < 0x20 || b == 0x7f {
                return if i == 0 {
                    Err(InvalidChunk)
                } else {
                    Ok(size as u32)
                };
            }
            return Err(InvalidChunk);
        };
        size = size.wrapping_mul(16).wrapping_add(digit as i32);
        if size < 0 {
            return Err(InvalidChunk);
        }
    }
    Ok(size as u32)
}

/// `Character.isWhitespace` on a Java `byte` (negative for bytes past ASCII, which are never whitespace).
fn java_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0x1c..=0x1f)
}

/// The trailer line before the current one, as `readTrailingHeaders` left it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastTrailer {
    None,
    /// Taken into the trailing headers.
    Kept,
    /// `Content-Length`, `Transfer-Encoding` or `Trailer`, which Netty drops.
    Dropped,
}

/// One trailer line, as `readTrailingHeaders` takes it into the last content's trailing headers (validated by
/// `DefaultHttpHeadersFactory`). A continuation line (leading SP or HTAB) after a kept trailer fails, since Netty sets
/// into an unmodifiable list; after a dropped one it is ignored.
fn trailer(line: &[u8], last: LastTrailer) -> Result<LastTrailer, InvalidChunk> {
    if matches!(line[0], b' ' | b'\t') {
        match last {
            LastTrailer::Kept => return Err(InvalidChunk),
            LastTrailer::Dropped => return Ok(LastTrailer::Dropped),
            LastTrailer::None => {}
        }
    }
    let colon = line.iter().position(|&b| b == b':').ok_or(InvalidChunk)?;
    let name = &line[..colon];
    let value = &line[colon + 1..];
    // `findNonWhitespace`: leading whitespace other than SP and HTAB fails.
    let start = value
        .iter()
        .position(|&b| !java_whitespace(b))
        .unwrap_or(value.len());
    if value[..start].iter().any(|&b| !matches!(b, b' ' | b'\t')) {
        return Err(InvalidChunk);
    }
    let dropped = [&b"content-length"[..], b"transfer-encoding", b"trailer"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n));
    if dropped {
        return Ok(LastTrailer::Dropped);
    }
    let token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    if name.is_empty() || !name.iter().all(token) {
        return Err(InvalidChunk);
    }
    // `findEndOfString` trims trailing whitespace; the value validator refuses control bytes but HTAB.
    let end = value
        .iter()
        .rposition(|&b| !java_whitespace(b))
        .map_or(start, |i| i + 1);
    if value[start..end]
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(InvalidChunk);
    }
    Ok(LastTrailer::Kept)
}

/// The header lines' bytes in a request head, each without its line end, as Netty's `HeaderParser` counts them.
fn header_bytes(head: &[u8]) -> usize {
    let start = head
        .iter()
        .position(|b| !b.is_ascii_whitespace() && !b.is_ascii_control())
        .unwrap_or(head.len());
    head[start..]
        .split(|&b| b == b'\n')
        .skip(1)
        .map(|line| line.len() - usize::from(line.last() == Some(&b'\r')))
        .sum()
}

/// Quarkus `VertxHttpRecorder.uriValid`, the main router's first handler: a request target `java.net.URI` cannot
/// parse answers 400 with an empty body (no headers on HEAD), ahead of every filter and route, in both path modes.
/// Netty decodes the request line byte for byte (ISO-8859-1), so each byte is one Java `char`.
pub fn reject_invalid_uri(request: &Request) -> Option<Response> {
    if crate::java::uri::parse_latin1(request.target.as_bytes()).is_ok() {
        return None;
    }
    let response = Response::new(400);
    Some(if request.method == "HEAD" {
        response
    } else {
        response.header("content-length", "0")
    })
}

/// What a request target is to Vert.x (`HttpUtils.parsePath`), which both routers see: origin-form (`/...`), a target
/// whose path does not start with `/` (the asterisk-form `*`, `http:/x`), or an absolute-form target
/// (`scheme://authority/path`, any scheme, upper case too).
pub enum TargetForm {
    /// Origin-form; nothing changed.
    Origin,
    /// A path no route matches: the router's 404 with an empty body (no headers on HEAD), ahead of every filter.
    Unroutable(Response),
    /// Absolute-form: the request's target is now its path and query, the authority ignored (`Host` still names the
    /// host, oracle `request_target_forms`). `raw` is the target as sent; `no_path` when it had no path after the
    /// authority (Vert.x's path is then `/`).
    Absolute { raw: String, no_path: bool },
}

/// Vert.x `HttpUtils.parsePath`: after the first `://` the path starts at the next `/` (`/` when there is none), and a
/// target without `://` that does not open with `/` is its own path (`*`), which no route matches. The query is read
/// from the target as sent. Rewrites an absolute-form target to its path and query.
pub fn request_target_form(request: &mut Request) -> TargetForm {
    if request.target.starts_with('/') || request.target.is_empty() {
        return TargetForm::Origin;
    }
    let Some(scheme_end) = request.target.find("://") else {
        let response = Response::new(404);
        return TargetForm::Unroutable(if request.method == "HEAD" {
            response
        } else {
            response.header("content-length", "0")
        });
    };
    let raw = std::mem::take(&mut request.target);
    let path_start = raw[scheme_end + 3..].find('/').map(|i| scheme_end + 3 + i);
    let no_path = path_start.is_none();
    let from = path_start.unwrap_or(0);
    let query = raw[from..]
        .find('?')
        .map(|i| &raw[from + i..])
        .unwrap_or("");
    let path = match path_start {
        Some(start) => &raw[start..raw[start..].find('?').map_or(raw.len(), |i| start + i)],
        None => "/",
    };
    request.target = format!("{path}{query}");
    TargetForm::Absolute { raw, no_path }
}

/// `RejectNonNormalizedPathFilter`, installed on both interfaces unless `http-accept-non-normalized-paths=true`: a
/// path that differs from Vert.x's normalised one answers `missingNormalization`, then a path with `;` (a matrix
/// parameter) `invalidCharacter`. The query is never looked at. A path Vert.x cannot normalise passes through.
pub fn reject_non_normalized(request: &Request) -> Option<Response> {
    let path = request.path();
    let body = if normalize_path(path).is_some_and(|n| n != path) {
        r#"{"error":"missingNormalization","error_description":"Request path not normalized"}"#
    } else if path.contains(';') {
        r#"{"error":"invalidCharacter","error_description":"Request path contains invalid character ';'"}"#
    } else {
        return None;
    };
    let response = Response::new(400).header("Content-Type", "application/json; charset=UTF-8");
    // Vert.x leaves the length off a HEAD answer.
    if request.method == "HEAD" {
        return Some(response);
    }
    Some(
        response
            .header("content-length", body.len().to_string())
            .body(body),
    )
}

/// With `http-accept-non-normalized-paths=true` the routes see Vert.x's normalised path, and RESTEasy drops each
/// segment's matrix parameters (`;...`); the target is rewritten to that, query kept.
pub fn accept_non_normalized(request: &mut Request) {
    let Some(normalized) = normalize_path(request.path()) else {
        return;
    };
    let path = normalized
        .split('/')
        .map(|segment| segment.split(';').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("/");
    let query = request
        .target
        .find('?')
        .map(|i| request.target[i..].to_owned())
        .unwrap_or_default();
    request.target = path + &query;
}

/// Vert.x `HttpUtils.normalizePath` (vertx-core 4.5.23, the oracle's): a leading `/` added, `%XX` escapes of
/// unreserved characters decoded, dot segments removed (RFC 3986 5.2.4) and `//` collapsed. `None` where Vert.x
/// throws (a malformed escape).
pub fn normalize_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return Some("/".into());
    }
    if !path.contains('%') && !path.contains('.') && !path.contains("//") {
        return Some(if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        });
    }
    let mut buf = Vec::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        buf.push(b'/');
    }
    buf.extend_from_slice(path.as_bytes());
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == b'%' {
            let hex = buf.get(i + 1..i + 3)?;
            let octet = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            if octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~') {
                buf[i] = octet;
                buf.drain(i + 1..i + 3);
            }
        }
        i += 1;
    }
    String::from_utf8(remove_dots(&buf)).ok()
}

/// Vert.x `HttpUtils.removeDots`, step for step, including its non-standard `//` -> `/`.
fn remove_dots(input: &[u8]) -> Vec<u8> {
    fn at(path: &[u8], i: usize, what: &[u8]) -> bool {
        path[i..].starts_with(what)
    }
    fn exactly(path: &[u8], i: usize, what: &[u8]) -> bool {
        &path[i..] == what
    }
    fn up(out: &mut Vec<u8>) {
        if let Some(pos) = out.iter().rposition(|&c| c == b'/') {
            out.truncate(pos);
        }
    }
    let mut path = input;
    let mut out = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        if at(path, i, b"./") {
            i += 2;
        } else if at(path, i, b"../") {
            i += 3;
        } else if at(path, i, b"/./") {
            i += 2;
        } else if exactly(path, i, b"/.") {
            path = b"/";
            i = 0;
        } else if at(path, i, b"/../") {
            i += 3;
            up(&mut out);
        } else if exactly(path, i, b"/..") {
            path = b"/";
            i = 0;
            up(&mut out);
        } else if exactly(path, i, b".") || exactly(path, i, b"..") {
            break;
        } else {
            if path[i] == b'/' {
                i += 1;
                if out.last() != Some(&b'/') {
                    out.push(b'/');
                }
            }
            match path[i..].iter().position(|&c| c == b'/') {
                Some(pos) => {
                    out.extend_from_slice(&path[i..i + pos]);
                    i += pos;
                }
                None => {
                    out.extend_from_slice(&path[i..]);
                    break;
                }
            }
        }
    }
    out
}

/// Keycloak's `quarkus.http.limits.max-form-attribute-size=131072`, which RESTEasy Reactive's form parser applies to
/// each name and each value as sent (percent escapes undecoded).
pub const MAX_FORM_ATTRIBUTE_SIZE: usize = 131_072;

/// RESTEasy Reactive's `FormEncodedDataDefinition.maxParams`: more pairs fail with a `RuntimeException`.
pub const MAX_FORM_PARAMS: usize = 1000;

/// Why RESTEasy Reactive's form parser (`FormEncodedDataDefinition.FormEncodedDataParser`) refuses a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormLimit {
    /// A name or value over [`MAX_FORM_ATTRIBUTE_SIZE`]: `WebApplicationException(REQUEST_ENTITY_TOO_LARGE)`, which
    /// `KeycloakErrorHandler` answers `413 {"error":"HTTP 413 Request Entity Too Large"}`.
    TooLarge,
    /// More than [`MAX_FORM_PARAMS`] pairs: `RuntimeException: Param limit of 1000 was exceeded`, a 500
    /// `unknown_error` with the `Uncaught server error` log line.
    TooManyParams,
}

impl FormLimit {
    /// The exception `KeycloakErrorHandler` logs for [`FormLimit::TooManyParams`].
    pub const PARAM_LIMIT_EXCEPTION: &'static str =
        "java.lang.RuntimeException: Param limit of 1000 was exceeded";
    pub const TOO_LARGE_BODY: &'static str = r#"{"error":"HTTP 413 Request Entity Too Large"}"#;
}

/// RESTEasy Reactive's form limits over a request, as its `FormBodyHandler` meets them before a `POST`, `PUT` or
/// `PATCH` resource method runs (`KeycloakHandlerChainCustomizer`): only for a `Content-Type` that starts with
/// `application/x-www-form-urlencoded`, case kept (`FormEncodedDataDefinition.create`). The parser's state machine
/// step for step: a name or value is measured as sent when an `=` or `&` ends it, and the pair count includes the
/// empty pairs a bare `&` adds. One divergence of granularity: the parser also checks the token in progress at the
/// end of each network buffer, which also catches a percent-encoded name ended by `&` (a check the `&` itself skips);
/// the whole body is one buffer here, so such a name is measured at its `&`.
pub fn form_limit(request: &Request) -> Option<FormLimit> {
    let form = request
        .header("Content-Type")
        .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
    if !form {
        return None;
    }
    let body = &request.body;
    let mut pairs = 0usize;
    let mut token = 0usize;
    // RESTEasy's states 0/1 (name) and 2/3 (value); decoding never changes the measure, only which state.
    let mut in_value = false;
    let add = |pairs: &mut usize| {
        *pairs += 1;
        *pairs > MAX_FORM_PARAMS
    };
    for &b in body {
        match (in_value, b) {
            (false, b'=') => {
                if token > MAX_FORM_ATTRIBUTE_SIZE {
                    return Some(FormLimit::TooLarge);
                }
                token = 0;
                in_value = true;
            }
            (_, b'&') => {
                if token > MAX_FORM_ATTRIBUTE_SIZE {
                    return Some(FormLimit::TooLarge);
                }
                if add(&mut pairs) {
                    return Some(FormLimit::TooManyParams);
                }
                token = 0;
                in_value = false;
            }
            _ => token += 1,
        }
    }
    if token > MAX_FORM_ATTRIBUTE_SIZE {
        return Some(FormLimit::TooLarge);
    }
    // `inputDone`: a value in progress, or a non-empty name, is the last pair.
    if (in_value || token > 0) && add(&mut pairs) {
        return Some(FormLimit::TooManyParams);
    }
    None
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    fn form(body: &[u8], content_type: &str) -> Request {
        Request {
            method: "POST".into(),
            target: "/".into(),
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.to_vec(),
            peer: None,
            forwarded_for: None,
        }
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    /// The oracle's boundaries (2026-10-09): 131072 bytes of name or value pass, 131073 do not, escapes counted as
    /// sent; 1000 pairs pass, 1001 (empty ones from bare `&` included) fail; other content types are not forms.
    #[test]
    fn form_limits_follow_resteasy() {
        let value = |n: usize| [b"a=".as_slice(), &vec![b'x'; n]].concat();
        assert_eq!(form_limit(&form(&value(131_072), FORM)), None);
        assert_eq!(
            form_limit(&form(&value(131_073), FORM)),
            Some(FormLimit::TooLarge)
        );
        let escaped = [b"a=".as_slice(), &b"%41".repeat(43_691)].concat();
        assert_eq!(form_limit(&form(&escaped, FORM)), Some(FormLimit::TooLarge));
        let name = [vec![b'x'; 131_073], b"=1".to_vec()].concat();
        assert_eq!(form_limit(&form(&name, FORM)), Some(FormLimit::TooLarge));
        let both = [vec![b'x'; 131_072], b"=".to_vec(), vec![b'y'; 131_072]].concat();
        assert_eq!(form_limit(&form(&both, FORM)), None);
        let fields = |n: usize| {
            (0..n)
                .map(|i| format!("f{i}=1"))
                .collect::<Vec<_>>()
                .join("&")
        };
        assert_eq!(form_limit(&form(fields(1000).as_bytes(), FORM)), None);
        assert_eq!(
            form_limit(&form((fields(1000) + "&").as_bytes(), FORM)),
            None
        );
        assert_eq!(
            form_limit(&form(fields(1001).as_bytes(), FORM)),
            Some(FormLimit::TooManyParams)
        );
        assert_eq!(
            form_limit(&form(&b"&".repeat(1001), FORM)),
            Some(FormLimit::TooManyParams)
        );
        let charset = format!("{FORM}; charset=ISO-8859-1");
        assert_eq!(
            form_limit(&form(&value(131_073), &charset)),
            Some(FormLimit::TooLarge)
        );
        assert_eq!(
            form_limit(&form(&value(131_073), "Application/X-WWW-form-urlencoded")),
            None
        );
        assert_eq!(form_limit(&form(&value(131_073), "application/json")), None);
    }

    #[test]
    fn head_limits_count_line_bytes_without_crlf() {
        let line = |n: usize| {
            let mut l = b"GET /?q=".to_vec();
            l.resize(n - b" HTTP/1.1".len(), b'a');
            l.extend_from_slice(b" HTTP/1.1\r\n");
            l
        };
        assert_eq!(over_head_limits(&line(32779), MAIN), None);
        assert_eq!(over_head_limits(&line(32780), MAIN), Some(414));
        assert_eq!(over_head_limits(&line(4097), MANAGEMENT), Some(414));
        // Still inside the request line: measured as it arrives.
        assert_eq!(over_head_limits(&vec![b'G'; 32780], MAIN), Some(414));
        let headers = |total: usize| {
            let mut h = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-A: ".to_vec();
            h.resize(h.len() + total - 15 - 5, b'v');
            h.extend_from_slice(b"\r\n\r\n");
            h
        };
        assert_eq!(over_head_limits(&headers(65535), MAIN), None);
        assert_eq!(over_head_limits(&headers(65536), MAIN), Some(431));
        assert_eq!(over_head_limits(&headers(20481), MANAGEMENT), Some(431));
    }

    #[test]
    fn content_length_is_one_decimal_value() {
        let h = |vs: &[&str]| {
            vs.iter()
                .map(|v| ("Content-Length".to_owned(), v.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(content_length(&h(&[])), Ok(None));
        assert_eq!(content_length(&h(&["5"])), Ok(Some(5)));
        for bad in [
            &["abc"][..],
            &["-1"],
            &["+5"],
            &["5, 5"],
            &["5", "5"],
            &["99999999999999999999"],
        ] {
            assert_eq!(content_length(&h(bad)), Err(()), "{bad:?}");
        }
    }

    async fn exchange(limits: Limits, input: Vec<u8>) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_limited(
            server,
            None,
            "http",
            limits,
            |r: Request| async move {
                Response::new(200)
                    .header("content-length", r.body.len().to_string())
                    .body(r.body)
            },
        ));
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&input).await;
            let _ = client.shutdown().await;
            let mut out = Vec::new();
            let _ = client.read_to_end(&mut out).await;
            out
        });
        let out = writer.await.unwrap();
        let _ = task.await;
        out
    }

    #[tokio::test]
    async fn body_limits_answer_as_vertx() {
        let big = format!("Content-Length: {}\r\n", MAX_BODY_SIZE + 1);
        // Main: answered from the head, connection closed; HEAD without the length.
        let out = exchange(
            MAIN,
            format!("HEAD / HTTP/1.1\r\nHost: x\r\n{big}\r\nGET / HTTP/1.1\r\n\r\n").into_bytes(),
        )
        .await;
        assert_eq!(
            out,
            b"HTTP/1.1 413 Request Entity Too Large\r\nconnection: close\r\n\r\n"
        );
        let out = exchange(
            MAIN,
            format!("GET / HTTP/1.1\r\nHost: x\r\n{big}\r\n").into_bytes(),
        )
        .await;
        assert_eq!(
            out,
            b"HTTP/1.1 413 Request Entity Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        );
        // Management: GET passes; POST is refused, its body dropped, the next request served.
        let body = vec![b' '; MAX_BODY_SIZE as usize + 1];
        let mut input = format!("POST / HTTP/1.1\r\nHost: x\r\n{big}\r\n").into_bytes();
        input.extend_from_slice(&body);
        input.extend_from_slice(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nok");
        let out = exchange(MANAGEMENT, input).await;
        assert_eq!(
            out,
            b"HTTP/1.1 413 Request Entity Too Large\r\ncontent-length: 0\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
        );
        // A chunked body past the limit.
        let mut input = b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..11 {
            input.extend_from_slice(b"100000\r\n");
            input.extend_from_slice(&vec![b' '; 0x100000]);
            input.extend_from_slice(b"\r\n");
        }
        input.extend_from_slice(b"0\r\n\r\n");
        let out = exchange(MAIN, input.clone()).await;
        assert_eq!(
            out,
            b"HTTP/1.0 413 Request Entity Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        );
        input.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        let out = exchange(MANAGEMENT, input).await;
        assert_eq!(
            out,
            b"HTTP/1.0 413 Request Entity Too Large\r\ncontent-length: 0\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"
        );
    }

    #[test]
    fn chunk_sizes_read_as_netty_get_chunk_size() {
        // Oracle 26.5.3: hex after whitespace, ending at `;` or a control or whitespace byte.
        for (line, size) in [
            (&b"1e"[..], 30),
            (b"1E", 30),
            (b"001e", 30),
            (b" \t1e junk", 30),
            (b"1e;a=b", 30),
            (b"1e\rX", 30),
            (b"\x1c1e", 30),
            (b"1e\x01", 30),
            (b"0", 0),
            (b"7fffffff", i32::MAX as u32),
            // A Java `int` multiplication wraps: the oracle reads this as the last chunk.
            (b"100000000", 0),
        ] {
            assert_eq!(chunk_size(line), Ok(size), "{line:?}");
        }
        for line in [
            &b""[..],
            b" \t",
            b";1e",
            b"+1e",
            b"-1",
            b"0x1e",
            b"1g",
            b"1e\xa0",
            b"80000000",
            b"fffffffff",
        ] {
            assert_eq!(chunk_size(line), Err(InvalidChunk), "{line:?}");
        }
    }

    /// A POST with the chunked body `body` and then a GET, on the main interface: the echoed body and the GET's
    /// answer, or nothing when Netty refuses the body (the connection closes with no answer).
    async fn chunked_exchange(body: &[u8]) -> Vec<u8> {
        let input = [
            &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            body,
            b"GET / HTTP/1.1\r\n\r\n",
        ]
        .concat();
        exchange(MAIN, input).await
    }

    fn echoed(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn chunked_line_ends_are_strict_as_on_the_oracle() {
        // Accepted by 26.5.3 (raw-socket probe and `http1_chunked_line_ends`).
        for body in [
            &b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..],
            b" \t3 junk\r\nabc\r\n2\t\r\nde\r\n0 \r\n\r\n",
            b"003;a=b\r\nabc\r\n2;name=\"v\";c\r\nde\r\n000;z\r\n\r\n",
            b"3\rX\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            b"3\r\nabc\r\n2\r\nde\r\n100000000\r\n\r\n",
        ] {
            assert_eq!(chunked_exchange(body).await, echoed("abcde"), "{body:?}");
        }
        // Refused: the connection closes with no answer.
        for body in [
            &b"3\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..],
            b"3\r\nabc\r\n2\r\nde\r\n0\n\r\n",
            b"3\r\nabc\n2\r\nde\r\n0\r\n\r\n",
            b"3\nabc\n2\nde\n0\n\n",
            b"3\r\nabcXYZ\r\n2\r\nde\r\n0\r\n\r\n",
            b"3\r\nabc2\r\nde\r\n0\r\n\r\n",
            // A chunk declared a byte longer than its data reads the CR as data, then wants CRLF.
            b"3\r\nabc\r\n3\r\nde\r\n0\r\n\r\n",
            b"3\r\nabc\r\n1\r\nde\r\n0\r\n\r\n",
            b"\r\nabc\r\n0\r\n\r\n",
            b"+3\r\nabc\r\n0\r\n\r\n",
            b"0x3\r\nabc\r\n0\r\n\r\n",
            b"3g\r\nabc\r\n0\r\n\r\n",
            b"80000000\r\nabc\r\n0\r\n\r\n",
        ] {
            assert_eq!(chunked_exchange(body).await, b"", "{body:?}");
        }
    }

    #[tokio::test]
    async fn trailers_are_read_as_on_the_oracle() {
        let with = |trailers: &[u8]| [&b"3\r\nabc\r\n0\r\n"[..], trailers, b"\r\n"].concat();
        for trailers in [
            &b"X-T: a\r\nX-U:b\r\n"[..],
            b"X-T:\ta\tb \r\n",
            b"X-T: a\xe9b\r\n",
            b"X-T:\r\n",
            // A continuation after a dropped trailer is ignored.
            b"Content-Length: 1\r\n b\r\n",
        ] {
            assert_eq!(
                chunked_exchange(&with(trailers)).await,
                echoed("abc"),
                "{trailers:?}"
            );
        }
        for trailers in [
            &b"X-T: a\n"[..],
            b"nocolon\r\n",
            b"X T: a\r\n",
            b": a\r\n",
            b"X\xe9: a\r\n",
            b"X-T: a\x01b\r\n",
            b"X-T:\x0ba\r\n",
            // A continuation after a kept trailer fails (Netty sets into an unmodifiable list).
            b"X-T: a\r\n b\r\n",
            b" b\r\n",
        ] {
            assert_eq!(chunked_exchange(&with(trailers)).await, b"", "{trailers:?}");
        }
        assert_eq!(
            chunked_exchange(b"3\r\nabc\r\n0\r\n\n").await,
            b"",
            "bare-LF final line"
        );
    }

    #[tokio::test]
    async fn chunked_lines_have_netty_limits() {
        // A chunk-size line within `max-initial-line-length` (oracle: 32779 bytes on the main interface).
        let line = |len: usize| format!("3;{}", "a".repeat(len - 2));
        let body = format!("{}\r\nabc\r\n0\r\n\r\n", line(MAIN.initial_line));
        assert_eq!(chunked_exchange(body.as_bytes()).await, echoed("abc"));
        let body = format!("{}\r\nabc\r\n0\r\n\r\n", line(MAIN.initial_line + 1));
        assert_eq!(chunked_exchange(body.as_bytes()).await, b"");
        // Trailers share `max-header-size` with the head's header lines (here `Transfer-Encoding: chunked`, 26 bytes).
        let head = "Transfer-Encoding: chunked".len();
        let trailer = |total: usize| format!("X-T: {}", "a".repeat(total - head - 5));
        let body = format!("3\r\nabc\r\n0\r\n{}\r\n\r\n", trailer(MAIN.header_size));
        assert_eq!(chunked_exchange(body.as_bytes()).await, echoed("abc"));
        let body = format!("3\r\nabc\r\n0\r\n{}\r\n\r\n", trailer(MAIN.header_size + 1));
        assert_eq!(chunked_exchange(body.as_bytes()).await, b"");
    }

    /// Oracle: a chunk declared past the body limit is answered once its data passes the limit, not on
    /// its size line.
    #[tokio::test]
    async fn a_chunked_body_is_refused_once_its_data_passes_the_limit() {
        let input = |data: usize| {
            let mut input =
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n7fffffff\r\n".to_vec();
            input.resize(input.len() + data, b' ');
            input
        };
        assert_eq!(exchange(MAIN, input(0)).await, b"");
        assert_eq!(exchange(MAIN, input(MAX_BODY_SIZE as usize)).await, b"");
        assert_eq!(
            exchange(MAIN, input(MAX_BODY_SIZE as usize + 1)).await,
            b"HTTP/1.1 413 Request Entity Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        );
    }

    /// Reads from `client` until `want` bytes arrived or 2 s passed.
    async fn read_some(client: &mut tokio::io::DuplexStream, want: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut chunk = [0u8; 4096];
        while out.len() < want {
            match tokio::time::timeout_at(deadline, client.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => out.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        out
    }

    /// A router that answers from the request head (oracle, raw sockets, 2026-12-23: Vert.x routes a request once its
    /// head is read): the answer is on the wire while the body has not been sent, and the body, sent afterwards, is
    /// dropped before the next request on the connection.
    #[tokio::test]
    async fn a_resource_that_reads_no_body_answers_before_it_arrives() {
        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        let chunks = |n: usize| {
            let mut out = Vec::new();
            for _ in 0..n {
                out.extend_from_slice(b"100000\r\n");
                out.resize(out.len() + 0x100000, b' ');
                out.extend_from_slice(b"\r\n");
            }
            out
        };
        let cases: [(Limits, &str, Vec<u8>); 7] = [
            // A management GET: a Content-Length, and chunked.
            (
                MANAGEMENT,
                "GET /health HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
                b"hello".to_vec(),
            ),
            (
                MANAGEMENT,
                "GET /health HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"5\r\nhello\r\n0\r\n\r\n".to_vec(),
            ),
            // The main interface's GET with a chunked body over the limit, and a POST its resource does not have.
            (
                MAIN,
                "GET /realms/master HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                [chunks(11), b"0\r\n\r\n".to_vec()].concat(),
            ),
            (
                MAIN,
                "POST /realms/master HTTP/1.1\r\nContent-Length: 10485760\r\n\r\n",
                vec![b' '; 10485760],
            ),
            // The token endpoint without a form type: a chunked body over 10 MiB is no reason to refuse.
            (
                MAIN,
                "POST /realms/master/protocol/openid-connect/token HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                [chunks(11), b"0\r\n\r\n".to_vec()].concat(),
            ),
            (
                MAIN,
                "POST /realms/master/protocol/openid-connect/token HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n",
                b"hello".to_vec(),
            ),
            (
                MAIN,
                "POST /realms/master/login-actions/authenticate HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
                b"hello".to_vec(),
            ),
        ];
        for (limits, head, body) in cases {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let task = tokio::spawn(serve_limited(
                server,
                None,
                "http",
                limits,
                |r: Request| async move {
                    assert!(r.body.is_empty(), "the handler gets no body");
                    Response::new(200).header("content-length", "0")
                },
            ));
            client.write_all(head.as_bytes()).await.unwrap();
            assert_eq!(read_some(&mut client, answer.len()).await, answer, "{head}");
            // The body arrives, then the next request: both are read, the body dropped.
            let writer = tokio::spawn(async move {
                client.write_all(&body).await.unwrap();
                client
                    .write_all(b"GET /realms/master HTTP/1.1\r\n\r\n")
                    .await
                    .unwrap();
                client
            });
            let mut client = writer.await.unwrap();
            assert_eq!(read_some(&mut client, answer.len()).await, answer, "{head}");
            drop(client);
            let _ = task.await;
        }
    }

    /// A body Netty refuses that arrives with the head closes the connection before the answer (oracle:
    /// `GET /realms/master` with a chunk longer than its data, in one segment).
    #[tokio::test]
    async fn a_refused_chunked_body_in_the_head_segment_loses_the_answer() {
        for limits in [MAIN, MANAGEMENT] {
            let out = exchange(
                limits,
                b"GET /realms/master HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello\r\n0\r\n\r\n"
                    .to_vec(),
            )
            .await;
            assert_eq!(out, b"");
        }
    }

    /// The resources that read the body wait for it: a form, a JSON entity, and a management `POST`.
    #[tokio::test]
    async fn a_resource_that_reads_the_body_waits_for_it() {
        for (limits, head) in [
            (
                MAIN,
                "POST /realms/master/protocol/openid-connect/token HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\n",
            ),
            (
                MAIN,
                "POST /admin/realms HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n",
            ),
            (
                MAIN,
                "POST /realms/demo/protocol/openid-connect/ext/ciba/auth/callback HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n",
            ),
            (
                MANAGEMENT,
                "POST /health HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
            ),
        ] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let task = tokio::spawn(serve_limited(
                server,
                None,
                "http",
                limits,
                |r: Request| async move {
                    Response::new(200)
                        .header("content-length", r.body.len().to_string())
                        .body(r.body)
                },
            ));
            client.write_all(head.as_bytes()).await.unwrap();
            let early = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                read_some(&mut client, 1),
            )
            .await;
            assert!(early.is_err(), "no answer before the body: {head}");
            client.write_all(b"hello").await.unwrap();
            assert!(
                read_some(&mut client, 1).await.ends_with(b"hello"),
                "{head}"
            );
            drop(client);
            let _ = task.await;
        }
    }

    /// Management's chunked `413` is written when the data passes the limit, not after the rest of the body (oracle,
    /// 2026-12-23), and the connection serves the next request after the body.
    #[tokio::test]
    async fn a_management_chunked_413_is_written_when_the_limit_passes() {
        let refusal = b"HTTP/1.1 413 Request Entity Too Large\r\ncontent-length: 0\r\n\r\n";
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(serve_limited(
            server,
            None,
            "http",
            MANAGEMENT,
            |_: Request| async move { Response::new(200).header("content-length", "0") },
        ));
        client
            .write_all(b"POST /health HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        let (mut read, mut write) = tokio::io::split(client);
        let sender = tokio::spawn(async move {
            for _ in 0..10 {
                write.write_all(b"100000\r\n").await.unwrap();
                write.write_all(&vec![b' '; 0x100000]).await.unwrap();
                write.write_all(b"\r\n").await.unwrap();
            }
            write.write_all(b"1\r\nx\r\n").await.unwrap();
            write
        });
        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        while got.len() < refusal.len() {
            let n = tokio::time::timeout(std::time::Duration::from_secs(5), read.read(&mut chunk))
                .await
                .expect("the 413 arrives before the body ends")
                .unwrap();
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got, refusal);
        let mut write = sender.await.unwrap();
        write
            .write_all(b"0\r\n\r\nGET /health HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut next = vec![0u8; 38];
        read.read_exact(&mut next).await.unwrap();
        assert_eq!(next, b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
        drop((read, write));
        let _ = task.await;
    }

    #[test]
    fn which_requests_the_router_answers_from_the_head() {
        let h = |ct: Option<&str>| -> Vec<(String, String)> {
            ct.map(|v| vec![("Content-Type".to_owned(), v.to_owned())])
                .unwrap_or_default()
        };
        let main =
            |m: &str, t: &str, ct: Option<&str>| answers_before_body(BodyLimit::Main, m, t, &h(ct));
        let form = Some("application/x-www-form-urlencoded");
        assert!(main("GET", "/realms/master", None));
        assert!(main("HEAD", "/admin/realms", None));
        assert!(main("OPTIONS", "/realms/master", None));
        assert!(main("POST", "/realms/master", None));
        assert!(main(
            "POST",
            "/realms/master/protocol/openid-connect/token?x=1",
            Some("application/json")
        ));
        assert!(main(
            "POST",
            "/realms/master/login-actions/authenticate/",
            None
        ));
        // Forms are read, a case-different type is not a form for Quarkus.
        assert!(!main(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            form
        ));
        assert!(main(
            "POST",
            "/realms/master/protocol/openid-connect/token",
            Some("Application/x-www-form-urlencoded")
        ));
        // Entities are read by their resources.
        assert!(!main(
            "POST",
            "/admin/realms/master/users",
            Some("application/json")
        ));
        assert!(!main("PUT", "/admin/realms/master", None));
        assert!(!main(
            "POST",
            "/realms/demo/protocol/openid-connect/ext/ciba/auth/callback",
            Some("application/json")
        ));
        assert!(!main(
            "POST",
            "/realms/master/clients-registrations/default",
            Some("application/json")
        ));
        let management = |m: &str| answers_before_body(BodyLimit::Management, m, "/health", &[]);
        assert!(management("GET") && management("HEAD") && management("OPTIONS"));
        assert!(!management("POST") && !management("PUT") && !management("DELETE"));
    }

    #[test]
    fn the_chunked_decoder_takes_input_in_any_pieces() {
        let input = b"3;x\r\nabc\r\n2\r\nde\r\n0\r\nX-T: a\r\n\r\nNEXT";
        let mut decoder = ChunkedDecoder::new(MAIN, b"POST / HTTP/1.1\r\n\r\n");
        let mut body = Vec::new();
        let mut used = 0;
        for i in 0..input.len() {
            used += decoder.decode(&input[used..=i], &mut body).unwrap();
            if decoder.is_done() {
                break;
            }
        }
        assert_eq!(
            (body.as_slice(), &input[used..]),
            (&b"abcde"[..], &b"NEXT"[..])
        );
        // Netty decides on the line after a chunk's data once two bytes are there.
        let mut decoder = ChunkedDecoder::new(MAIN, b"");
        assert_eq!(decoder.decode(b"3\r\nabcX", &mut Vec::new()), Ok(7));
        assert_eq!(decoder.decode(b"\n", &mut Vec::new()), Err(InvalidChunk));
    }

    /// oracle 2026-10-10: any trailer line on a chunked form body for a resource method without
    /// `@FormParam` appends a NUL; other methods, content types, `@FormParam` paths and trailer-less bodies are whole.
    #[tokio::test]
    async fn a_chunked_form_with_trailers_gains_a_nul() {
        let body = |method: &str, path: &str, ctype: &str, trailer: &str| {
            let input = format!(
                "{method} {path} HTTP/1.1\r\nContent-Type: {ctype}\r\nTransfer-Encoding: chunked\r\n\r\n\
                 3\r\na=b\r\n0\r\n{trailer}\r\n"
            );
            async move {
                let out = exchange(MAIN, input.into_bytes()).await;
                let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                out[at + 4..].to_vec()
            }
        };
        let form = "application/x-www-form-urlencoded";
        let token = "/realms/master/protocol/openid-connect/token";
        for trailer in [
            "X-T: a\r\n",
            "Content-Length: 5\r\n",
            "Trailer: X\r\nX-U: b\r\n",
        ] {
            assert_eq!(body("POST", token, form, trailer).await, b"a=b\0");
        }
        assert_eq!(body("POST", token, form, "").await, b"a=b");
        assert_eq!(
            body("PUT", "/x", &format!("{form}; charset=UTF-8"), "X: 1\r\n").await,
            b"a=b\0"
        );
        assert_eq!(body("PATCH", "/x", form, "X: 1\r\n").await, b"a=b\0");
        assert_eq!(body("DELETE", "/x", form, "X: 1\r\n").await, b"a=b");
        assert_eq!(
            body("POST", "/x", "application/json", "X: 1\r\n").await,
            b"a=b"
        );
        assert_eq!(
            body(
                "POST",
                "/x",
                "Application/x-www-form-urlencoded",
                "X: 1\r\n"
            )
            .await,
            b"a=b"
        );
        for path in [
            "/realms/master/protocol/saml",
            "/realms/master/protocol/saml/",
            "/realms/master/broker/idp/endpoint",
            "/realms/master/broker/idp/endpoint/clients/app",
            "/admin/realms/master/testSMTPConnection",
            "/admin/realms/master/testLDAPConnection",
            "/admin/realms/master/organizations/o/members/invite-user",
            "/admin/realms/master/organizations/o/members/invite-existing-user?x=1",
        ] {
            assert_eq!(body("POST", path, form, "X: 1\r\n").await, b"a=b", "{path}");
        }
        assert_eq!(
            body(
                "POST",
                "/realms/master/protocol/saml/clients/app",
                form,
                "X: 1\r\n"
            )
            .await,
            b"a=b\0"
        );
    }

    #[tokio::test]
    async fn decoder_failures_answer_400_and_close() {
        let out = exchange(MAIN, b"garbage\r\n\r\nGET / HTTP/1.1\r\n\r\n".to_vec()).await;
        assert_eq!(
            out,
            b"HTTP/1.0 400 Bad Request\r\ncontent-length: 0\r\n\r\n"
        );
        let out = exchange(
            MAIN,
            b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde".to_vec(),
        )
        .await;
        assert_eq!(
            out,
            b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n"
        );
        let mut many = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..200 {
            many.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        let out = exchange(MAIN, many).await;
        assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"), "200 headers pass");
        let out = exchange(
            MAIN,
            [
                b"GET /".as_slice(),
                &vec![b'a'; 40_000],
                b" HTTP/1.1\r\n\r\n",
            ]
            .concat(),
        )
        .await;
        assert_eq!(
            out,
            b"HTTP/1.0 414 Request-URI Too Long\r\ncontent-length: 0\r\n\r\n"
        );
    }
}

#[cfg(test)]
mod park_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// A parked connection sends no byte and does not complete while the peer stays open; closing the peer releases
    /// it. A parked task that busy-looped (as the oracle's worker does) would peg a core; this one only awaits a read,
    /// so many of them cost no more than idle open connections.
    #[tokio::test]
    async fn park_holds_then_releases_on_close() {
        let (server, mut client) = tokio::io::duplex(1024);
        let mut server = server;
        let task = tokio::spawn(async move { park_until_closed(&mut server).await });

        // Nothing comes back and the task stays alive while the client keeps the connection open, even after sending.
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let held = tokio::time::timeout(std::time::Duration::from_millis(200), async {
            let mut buf = [0u8; 1];
            tokio::io::AsyncReadExt::read(&mut client, &mut buf).await
        })
        .await;
        assert!(
            held.is_err(),
            "parked connection must send nothing and stay open"
        );

        // Closing the client releases the parked task promptly.
        drop(client);
        let released = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
        assert!(
            released.is_ok(),
            "closing the peer must release the parked task"
        );
    }

    /// N concurrent parked connections do not keep the runtime from making progress on other work: a parked task only
    /// awaits a read, so the scheduler is free (the oracle instead loses a worker and a core per hang).
    #[tokio::test]
    async fn many_parked_connections_leave_the_runtime_free() {
        let mut parked = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..64 {
            let (server, client) = tokio::io::duplex(64);
            let mut server = server;
            parked.push(tokio::spawn(
                async move { park_until_closed(&mut server).await },
            ));
            clients.push(client);
        }
        // Other work still runs to completion while 64 connections are parked.
        let mut total = 0u64;
        for i in 0..1000u64 {
            tokio::task::yield_now().await;
            total += i;
        }
        assert_eq!(total, 499_500);
        // Releasing every client lets every parked task finish.
        drop(clients);
        for p in parked {
            tokio::time::timeout(std::time::Duration::from_secs(5), p)
                .await
                .expect("parked task released")
                .unwrap();
        }
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// The bytes `serve` writes for `request` (sent, then the client's write side shut) and whether the server closed
    /// the connection within a short wait after its answer.
    async fn exchange(request: &str, response: fn() -> Response) -> (String, bool) {
        let (server, mut client) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(serve(
            server,
            None,
            "http",
            move |_| async move { response() },
        ));
        client.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let closed = loop {
            match tokio::time::timeout(
                std::time::Duration::from_millis(300),
                tokio::io::AsyncReadExt::read(&mut client, &mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => break true,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Err(_) => break false,
            }
        };
        drop(client);
        let _ = task.await;
        (String::from_utf8(out).unwrap(), closed)
    }

    fn vertx_length() -> Response {
        Response::new(200)
            .header("content-type", "text/plain")
            .header("content-length", "2")
            .body("ok")
    }

    fn explicit_length() -> Response {
        Response::new(200)
            .header("content-length", "2")
            .header("Content-Type", "text/plain")
            .body("ok")
    }

    fn template_page() -> Response {
        explicit_length().length_by_vertx()
    }

    fn no_length() -> Response {
        Response::new(204).header("X-Robots-Tag", "none")
    }

    /// The oracle, 2026-10-16: an `HTTP/1.0` request is answered `HTTP/1.0` and closed; with
    /// `Connection: keep-alive` it gets `connection: keep-alive` where `connection: close` would go and stays open.
    #[tokio::test]
    async fn http_1_0_closes_unless_kept_alive() {
        let (out, closed) = exchange("GET / HTTP/1.0\r\n\r\n", vertx_length).await;
        assert_eq!(
            out,
            "HTTP/1.0 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok"
        );
        assert!(closed);

        let (out, closed) = exchange(
            "GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n",
            explicit_length,
        )
        .await;
        assert_eq!(
            out,
            "HTTP/1.0 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\nContent-Type: text/plain\r\n\r\nok"
        );
        assert!(!closed);

        // A value is compared whole: `keep-alive, foo` is not `keep-alive`.
        let (out, closed) = exchange(
            "GET / HTTP/1.0\r\nConnection: keep-alive, foo\r\n\r\n",
            no_length,
        )
        .await;
        assert_eq!(out, "HTTP/1.0 204 No Content\r\nX-Robots-Tag: none\r\n\r\n");
        assert!(closed);
    }

    /// The oracle, 2026-11-23: a body a handler chunk-encodes goes to an `HTTP/1.0` client as it is,
    /// without `transfer-encoding`, delimited by the close; an `HTTP/1.1` client keeps the chunks.
    #[tokio::test]
    async fn http_1_0_gets_no_chunked_encoding() {
        let chunked = || {
            Response::new(200)
                .header("transfer-encoding", "chunked")
                .header("Content-Type", "text/plain")
                .body("2\r\nok\r\n3\r\nabc\r\n0\r\n\r\n")
        };
        let (out, closed) = exchange("GET / HTTP/1.0\r\n\r\n", chunked).await;
        assert_eq!(
            out,
            "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nokabc"
        );
        assert!(closed);
        let (out, _) = exchange("GET / HTTP/1.1\r\nConnection: close\r\n\r\n", chunked).await;
        assert!(out.contains("transfer-encoding: chunked") && out.ends_with("0\r\n\r\n"));
    }

    /// `HTTP/1.1`: a `Connection` value that is `close` (any case, any of several lines) closes with
    /// `connection: close`; `keep-alive, close` is not `close` and keeps the connection without the header.
    #[tokio::test]
    async fn http_1_1_close_is_a_whole_value() {
        let (out, closed) = exchange(
            "GET / HTTP/1.1\r\nConnection: keep-alive\r\nConnection: CLOSE\r\n\r\n",
            no_length,
        )
        .await;
        assert_eq!(
            out,
            "HTTP/1.1 204 No Content\r\nX-Robots-Tag: none\r\nconnection: close\r\n\r\n"
        );
        assert!(closed);

        let (out, closed) = exchange(
            "GET / HTTP/1.1\r\nConnection: keep-alive, close\r\n\r\n",
            vertx_length,
        )
        .await;
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok"
        );
        assert!(!closed);
    }

    /// Where `connection: close` goes: before a last or Vert.x-computed length, after an explicit one.
    #[tokio::test]
    async fn close_header_position() {
        let close = "GET / HTTP/1.1\r\nConnection: close\r\n\r\n";
        let (out, _) = exchange(close, vertx_length).await;
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok"
        );
        let (out, _) = exchange(close, explicit_length).await;
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\nContent-Type: text/plain\r\n\r\nok"
        );
        let (out, _) = exchange(close, template_page).await;
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\nContent-Type: text/plain\r\n\r\nok"
        );
    }

    /// An answer on a kept-alive connection reaches the peer before the next request is awaited. tokio-rustls holds
    /// written records until a flush once the socket is full, so without one the tail of a large answer (a client's
    /// `GET /metrics`, 160 KB over TLS) stayed buffered and the client waited for it forever. A
    /// `BufWriter` holds bytes the same way.
    #[tokio::test]
    async fn kept_alive_answer_is_flushed() {
        let (server, mut client) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(serve(
            tokio::io::BufWriter::with_capacity(1 << 16, server),
            None,
            "http",
            |_| async { explicit_length() },
        ));
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while !out.ends_with(b"ok") {
            match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut client, &mut buf),
            )
            .await
            {
                Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
                other => panic!(
                    "answer not delivered ({other:?}); got {:?}",
                    String::from_utf8_lossy(&out)
                ),
            }
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nContent-Type: text/plain\r\n\r\nok"
        );
        drop(client);
        let _ = task.await;
    }
}
