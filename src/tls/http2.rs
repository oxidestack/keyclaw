//! HTTP/2 as Vert.x serves it on both interfaces (`quarkus.http.http2`, on by default): over TLS when ALPN picks `h2`,
//! and in clear text when the connection opens with the HTTP/2 preface (prior knowledge, `h2c`). Each stream becomes
//! one [`Request`] for the same handlers HTTP/1.1 feeds: `:authority` is the `Host` header, the response's header
//! names go out lowercased (HTTP/2 has no other spelling) in the handlers' order, without HTTP/1.1's
//! connection-specific headers.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::http1::{self, BodyLimit, Limits, Request, Response};

/// The client connection preface (RFC 9113 §3.4).
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Headers HTTP/2 forbids (RFC 9113 §8.2.2); the h2 codec refuses to send them.
pub(super) const CONNECTION_SPECIFIC: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Whether a plain connection that opened with `peeked` speaks HTTP/2 with prior knowledge: `Some(true)` for the
/// whole preface, `Some(false)` as soon as the bytes leave it, `None` while they are still a proper prefix of it.
pub fn is_preface(peeked: &[u8]) -> Option<bool> {
    let n = peeked.len().min(PREFACE.len());
    if peeked[..n] != PREFACE[..n] {
        return Some(false);
    }
    (n == PREFACE.len()).then_some(true)
}

/// What Netty's `Http2ConnectionHandler.PrefaceDecoder` (Vert.x's HTTP/2 server) makes of a client's opening bytes:
/// the client preface, compared as it arrives, then a first frame that must be a SETTINGS frame without `ACK`.
/// Anything else is a connection error `PROTOCOL_ERROR` with Netty's message, which [`refusal`] turns into the
/// GOAWAY Vert.x sends before closing (oracle).
#[derive(Default)]
pub(super) struct Opening {
    /// Preface bytes matched so far (Netty consumes them as they match).
    matched: usize,
}

pub(super) enum Verdict {
    /// Not enough bytes to decide.
    More,
    /// The preface and a SETTINGS frame: the connection is HTTP/2.
    Accepted,
    /// A connection error, with Netty's message.
    Refused(String),
}

impl Opening {
    /// Judges `received`, every byte the client has sent so far.
    pub(super) fn judge(&mut self, received: &[u8]) -> Verdict {
        let unread = &received[self.matched.min(received.len())..];
        let n = unread.len().min(PREFACE.len() - self.matched);
        if self.matched < PREFACE.len() {
            if unread.is_empty() {
                return Verdict::More;
            }
            if unread[..n] != PREFACE[self.matched..self.matched + n] {
                // `readClientPrefaceString`: an HTTP/1.x request line within the first 1024 bytes is named.
                let search = &unread[..unread.len().min(1024)];
                if let Some(at) = search.windows(7).position(|w| w == b"HTTP/1.") {
                    let chunk: String =
                        unread[..at].iter().map(|&b| char::from(b & 0x7f)).collect();
                    return Verdict::Refused(format!("Unexpected HTTP/1.x request: {chunk}"));
                }
                return Verdict::Refused(format!(
                    "HTTP/2 client preface string missing or corrupt. Hex dump for received bytes: {}",
                    hex(&unread[..n])
                ));
            }
            self.matched += n;
            if self.matched < PREFACE.len() {
                return Verdict::More;
            }
        }
        // `verifyFirstFrameIsSettings`: the first frame's type and flags.
        let frame = &received[PREFACE.len()..];
        if frame.len() < 5 {
            return Verdict::More;
        }
        if frame[3] != 0x4 || frame[4] & 0x1 != 0 {
            return Verdict::Refused(format!(
                "First received frame was not SETTINGS. Hex dump for first 5 bytes: {}",
                hex(&frame[..5])
            ));
        }
        Verdict::Accepted
    }
}

/// Netty's `ByteBufUtil.hexDump`: lowercase, no separators.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The GOAWAY of a connection error found in the client's opening: Netty's hard shutdown names the last stream
/// `Integer.MAX_VALUE` (`Http2ConnectionHandler.goAway`), and the debug data is the error's message.
pub(super) fn refusal(message: &str) -> Vec<u8> {
    let mut payload = 0x7fff_ffffu32.to_be_bytes().to_vec();
    payload.extend_from_slice(&u32::from(h2::Reason::PROTOCOL_ERROR).to_be_bytes());
    payload.extend_from_slice(message.as_bytes());
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[0x7, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(&payload);
    frame
}

/// Serves one HTTP/2 connection until the peer closes it. Streams run concurrently, each with the connection's
/// `scheme` (after proxy headers), its `peer` and its TLS client certificate `chain`. The main interface's limits
/// apply.
pub async fn serve<S, F, Fut>(
    io: S,
    peer: Option<IpAddr>,
    scheme: &'static str,
    chain: Vec<Vec<u8>>,
    handle: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    serve_limited(io, peer, scheme, chain, http1::MAIN, handle).await;
}

/// [`serve`] with an interface's own body limit.
pub async fn serve_limited<S, F, Fut>(
    io: S,
    peer: Option<IpAddr>,
    scheme: &'static str,
    chain: Vec<Vec<u8>>,
    limits: Limits,
    handle: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    serve_with(
        h2::server::Builder::new(),
        io,
        peer,
        scheme,
        chain,
        limits,
        handle,
    )
    .await;
}

/// Vert.x's `SETTINGS_MAX_HEADER_LIST_SIZE` (`Http2Settings.DEFAULT_MAX_HEADER_LIST_SIZE`), which Quarkus and Keycloak
/// leave: a larger header list is answered `431` with no other header (oracle, 2026-10-09). The `http-max-header-size`
/// of HTTP/1.1 does not apply to HTTP/2.
pub const MAX_HEADER_LIST_SIZE: u32 = 8192;

/// The management interface's `SETTINGS_MAX_CONCURRENT_STREAMS`: Vert.x's default
/// (`Http2Settings.DEFAULT_MAX_CONCURRENT_STREAMS`), which the main interface's SETTINGS frame leaves out (oracle).
pub const MANAGEMENT_MAX_CONCURRENT_STREAMS: u32 = 100;

/// [`serve_limited`] with the connection's settings from `builder`.
pub async fn serve_with<S, F, Fut>(
    mut builder: h2::server::Builder,
    io: S,
    peer: Option<IpAddr>,
    scheme: &'static str,
    chain: Vec<Vec<u8>>,
    limits: Limits,
    handle: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    if limits.body == BodyLimit::Management {
        builder.max_concurrent_streams(MANAGEMENT_MAX_CONCURRENT_STREAMS);
    }
    builder.max_header_list_size(MAX_HEADER_LIST_SIZE);
    let flushed = Arc::new(AtomicBool::new(true));
    let io = Checked::new(Flushed {
        io,
        flushed: flushed.clone(),
    });
    let Ok(mut connection) = builder.handshake(io).await else {
        return;
    };
    // A stream refused for its body size on the main interface closes the connection (Quarkus's `connection: close`,
    // which Vert.x turns into a GOAWAY) once its `413` is on the wire: `abrupt_shutdown` drops every frame still
    // queued.
    let refused = Arc::new(tokio::sync::Notify::new());
    loop {
        let next = tokio::select! {
            next = connection.accept() => next,
            () = refused.notified() => {
                if !written(&mut connection, &flushed).await {
                    return;
                }
                connection.abrupt_shutdown(h2::Reason::NO_ERROR);
                while let Some(Ok(_)) = connection.accept().await {}
                return;
            }
        };
        let Some(Ok((request, respond))) = next else {
            return;
        };
        let handle = handle.clone();
        let chain = chain.clone();
        let refused = refused.clone();
        tokio::spawn(async move {
            let (mut request, unread) = match request_of(request, peer, limits).await {
                Body::Read(request, unread) => (request, unread),
                Body::TooLarge => {
                    too_large(respond);
                    if limits.body == BodyLimit::Main {
                        refused.notify_one();
                    }
                    return;
                }
                Body::Broken => return,
            };
            let scheme = crate::hostname::adjust(&mut request, scheme);
            let lookup = crate::x509_lookup::capture(&request);
            let head = request.method == "HEAD";
            let late = Arc::new(http1::LateRead::default());
            let response = Box::pin(super::with_peer_certificates(
                chain,
                crate::http1::with_protocol(
                    "HTTP/2",
                    crate::http1::with_late_read(
                        late.clone(),
                        crate::hostname::with_scheme(
                            scheme,
                            Box::pin(crate::x509_lookup::with(lookup, handle(request))),
                        ),
                    ),
                ),
            ))
            .await;
            answer(respond, response, head).await;
            // A request routed from its head (`http1::answers_before_body`): the DATA that follows is read and
            // dropped, so the stream ends as it does on the oracle, with no reset.
            if let Some(mut body) = unread {
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    late.add(chunk.len());
                }
            }
        });
    }
}

/// Drives `connection` until every frame queued so far is written and flushed; `false` when the connection ends
/// first. New streams that arrive meanwhile are dropped, as the GOAWAY that follows refuses them.
///
/// The h2 connection returns `Pending` either from its send queue's flush having completed with nothing left queued,
/// whose last write-side call is a successful `poll_flush`, or from a write or flush that is itself pending, so the
/// last call's outcome tells the two apart.
async fn written<S>(
    connection: &mut h2::server::Connection<Checked<Flushed<S>>, Bytes>,
    flushed: &AtomicBool,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    std::future::poll_fn(|cx| {
        loop {
            match connection.poll_accept(cx) {
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(_) => return Poll::Ready(false),
                Poll::Pending if flushed.load(Ordering::Relaxed) => return Poll::Ready(true),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

/// The connection's transport, recording whether everything written to it has been flushed: set by a successful
/// `poll_flush`, cleared by any other write-side call.
struct Flushed<S> {
    io: S,
    flushed: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Flushed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Flushed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.flushed.store(false, Ordering::Relaxed);
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.flushed.store(false, Ordering::Relaxed);
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let done = Pin::new(&mut self.io).poll_flush(cx);
        self.flushed
            .store(matches!(done, Poll::Ready(Ok(()))), Ordering::Relaxed);
        done
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flushed.store(false, Ordering::Relaxed);
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The connection between h2 and the client, for what the h2 codec cannot be configured to do as Vert.x does.
///
/// Reading: the client's opening is held back until [`Opening`] accepts it, so h2 never acts on bytes Vert.x refuses
/// (h2 closes on a bad preface without a GOAWAY, and answers frames sent before the client's SETTINGS). A refused
/// opening gets [`refusal`]'s GOAWAY, written between h2's frames, and h2 then reads the end of the connection.
///
/// Writing: every HEADERS frame goes out with the `PRIORITY` flag and Vert.x's default priority (no dependency, not
/// exclusive, weight 16): Vert.x's `VertxHttp2ConnectionHandler.writeHeaders` passes the stream's priority to Netty's
/// frame writer, which sets them on every HEADERS frame (oracle); h2 never sends priority. A frame whose
/// block would then pass 16384 bytes, the smallest `SETTINGS_MAX_FRAME_SIZE` a client may have, or that is padded,
/// goes out as h2 wrote it. Every other byte passes through as h2 wrote it.
struct Checked<S> {
    io: S,
    /// `Some` until the opening is accepted.
    opening: Option<Opening>,
    /// The client's bytes while the opening is judged, then until h2 has read them (from `given`).
    held: Vec<u8>,
    given: usize,
    /// The opening's refusal: its GOAWAY, until queued in `inject`.
    refusal: Option<Vec<u8>>,
    refused: bool,
    /// h2's output: the current frame's header so far (taken from h2, not yet written), the payload bytes of the
    /// current frame still to pass through, and bytes to write before anything more of h2's.
    header: Vec<u8>,
    left: usize,
    inject: Vec<u8>,
}

/// The priority fields Vert.x's HEADERS frames carry: stream dependency 0, not exclusive, weight 16 (sent as 15).
const DEFAULT_PRIORITY: [u8; 5] = [0, 0, 0, 0, 15];

/// The smallest `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2), within which a HEADERS frame may grow.
const MIN_MAX_FRAME_SIZE: usize = 16384;

impl<S> Checked<S> {
    fn new(io: S) -> Self {
        Checked {
            io,
            opening: Some(Opening::default()),
            held: Vec::new(),
            given: 0,
            refusal: None,
            refused: false,
            header: Vec::new(),
            left: 0,
            inject: Vec::new(),
        }
    }

    /// Whether h2's output is between whole frames.
    fn between_frames(&self) -> bool {
        self.header.is_empty() && self.left == 0
    }

    /// A whole frame header from h2, as it goes out.
    fn frame_header(&mut self, h: [u8; 9]) {
        let length = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        self.left = length;
        const HEADERS: u8 = 0x1;
        const PADDED: u8 = 0x8;
        const PRIORITY: u8 = 0x20;
        if h[3] == HEADERS
            && h[4] & (PADDED | PRIORITY) == 0
            && length + DEFAULT_PRIORITY.len() <= MIN_MAX_FRAME_SIZE
        {
            let grown = (length + DEFAULT_PRIORITY.len()) as u32;
            self.inject.extend_from_slice(&grown.to_be_bytes()[1..]);
            self.inject.extend_from_slice(&[h[3], h[4] | PRIORITY]);
            self.inject.extend_from_slice(&h[5..]);
            self.inject.extend_from_slice(&DEFAULT_PRIORITY);
        } else {
            self.inject.extend_from_slice(&h);
        }
    }
}

impl<S: AsyncWrite + Unpin> Checked<S> {
    /// Writes `inject` out.
    fn poll_inject(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while !self.inject.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &self.inject) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => {
                    self.inject.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Checked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.refusal.is_some() {
                if !this.refused {
                    if !this.between_frames() {
                        // h2 is inside a frame: let it finish writing first.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let goaway = this.refusal.take().unwrap_or_default();
                    this.inject.extend_from_slice(&goaway);
                    this.refusal = Some(Vec::new());
                    this.refused = true;
                }
                // The GOAWAY, then the end of the connection, for h2 and for the client.
                return match this.poll_inject(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())) => match Pin::new(&mut this.io).poll_flush(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(_) => Poll::Ready(Ok(())),
                    },
                };
            }
            if this.given < this.held.len() && this.opening.is_none() {
                let n = buf.remaining().min(this.held.len() - this.given);
                buf.put_slice(&this.held[this.given..this.given + n]);
                this.given += n;
                if this.given == this.held.len() {
                    this.held = Vec::new();
                    this.given = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let Some(opening) = &mut this.opening else {
                return Pin::new(&mut this.io).poll_read(cx, buf);
            };
            let mut chunk = [0u8; 4096];
            let mut read = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.io).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // The client left before its opening was judged: h2 sees the end.
                Poll::Ready(Ok(())) if read.filled().is_empty() => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(())) => this.held.extend_from_slice(read.filled()),
            }
            match opening.judge(&this.held) {
                Verdict::More => {}
                Verdict::Accepted => this.opening = None,
                Verdict::Refused(message) => this.refusal = Some(refusal(&message)),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Checked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if this.refused {
            // After the GOAWAY nothing more goes out.
            return Poll::Ready(Ok(buf.len()));
        }
        // What was taken from `buf` so far: a write that stops early reports it.
        let mut taken = 0;
        let stop = |taken: usize, poll: Poll<std::io::Error>| match poll {
            Poll::Ready(e) if taken == 0 => Poll::Ready(Err(e)),
            Poll::Pending if taken == 0 => Poll::Pending,
            _ => Poll::Ready(Ok(taken)),
        };
        loop {
            match this.poll_inject(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return stop(taken, Poll::Ready(e)),
                Poll::Pending => return stop(taken, Poll::Pending),
            }
            if taken == buf.len() {
                return Poll::Ready(Ok(taken));
            }
            let rest = &buf[taken..];
            if this.left > 0 {
                let n = this.left.min(rest.len());
                match Pin::new(&mut this.io).poll_write(cx, &rest[..n]) {
                    Poll::Ready(Ok(0)) => {
                        return stop(taken, Poll::Ready(std::io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(w)) => {
                        this.left -= w;
                        taken += w;
                    }
                    Poll::Ready(Err(e)) => return stop(taken, Poll::Ready(e)),
                    Poll::Pending => return stop(taken, Poll::Pending),
                }
                continue;
            }
            let n = (9 - this.header.len()).min(rest.len());
            this.header.extend_from_slice(&rest[..n]);
            taken += n;
            if this.header.len() == 9 {
                let h: [u8; 9] = std::mem::take(&mut this.header).try_into().unwrap();
                this.frame_header(h);
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if !this.refused {
            match this.poll_inject(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if !this.refused {
            match this.poll_inject(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// The `413` of a body over the limit: `content-length: 0` and no body. Quarkus also sends `connection: close`, which
/// the h2 codec refuses to send (`docs/divergences.md`, "Request size limits").
fn too_large(mut respond: h2::server::SendResponse<Bytes>) {
    let head = http::Response::builder()
        .status(413)
        .header("content-length", "0")
        .body(())
        .expect("static response head");
    let _ = respond.send_response(head, true);
}

enum Body {
    /// The request, and its body stream when the body was not read.
    Read(Request, Option<h2::RecvStream>),
    /// The body passes [`http1::MAX_BODY_SIZE`] where the interface limits it.
    TooLarge,
    /// The stream was reset.
    Broken,
}

/// The stream's request as the HTTP/1.1 reader builds it, under the interface's body limit: a `content-length` over
/// it is refused before any DATA, a body without one once it passes it.
async fn request_of(
    request: http::Request<h2::RecvStream>,
    peer: Option<IpAddr>,
    limits: Limits,
) -> Body {
    let (parts, mut body) = request.into_parts();
    let limited = match limits.body {
        BodyLimit::Main => true,
        BodyLimit::Management => {
            matches!(parts.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        }
    };
    let declared = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if limited && declared.is_some_and(|n| n > http1::MAX_BODY_SIZE) {
        return Body::TooLarge;
    }
    let mut headers = Vec::with_capacity(parts.headers.len() + 1);
    if let Some(authority) = parts.uri.authority()
        && !parts.headers.contains_key(http::header::HOST)
    {
        headers.push(("Host".to_owned(), authority.as_str().to_owned()));
    }
    for (name, value) in &parts.headers {
        headers.push((
            name.as_str().to_owned(),
            String::from_utf8_lossy(value.as_bytes()).into_owned(),
        ));
    }
    let target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "/".into());
    let method = parts.method.as_str().to_owned();
    let mut bytes = Vec::new();
    let mut unread = None;
    if http1::answers_before_body(limits.body, &method, &target, &headers) {
        // Only what has arrived is taken (the bytes-read metric counts it), after a few turns of the runtime for the
        // frames that came with the HEADERS; the rest is read after the answer.
        let mut turns = 0;
        loop {
            match std::future::poll_fn(|cx| Poll::Ready(body.poll_data(cx))).await {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    bytes.extend_from_slice(&chunk);
                }
                Poll::Ready(Some(Err(_))) => return Body::Broken,
                Poll::Ready(None) => break,
                Poll::Pending if turns < 4 => {
                    turns += 1;
                    tokio::task::yield_now().await;
                }
                Poll::Pending => {
                    unread = Some(body);
                    break;
                }
            }
        }
    } else {
        while let Some(chunk) = body.data().await {
            let Ok(chunk) = chunk else {
                return Body::Broken;
            };
            let _ = body.flow_control().release_capacity(chunk.len());
            bytes.extend_from_slice(&chunk);
            if limited && bytes.len() as u64 > http1::MAX_BODY_SIZE {
                return Body::TooLarge;
            }
        }
    }
    Body::Read(
        Request {
            method,
            target,
            headers,
            body: bytes,
            peer,
            forwarded_for: None,
        },
        unread,
    )
}

async fn answer(mut respond: h2::server::SendResponse<Bytes>, response: Response, head: bool) {
    if response.park {
        // No answer until the client gives up on the stream.
        let _ = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
        return;
    }
    let mut builder = http::Response::builder().status(response.status);
    for (name, value) in &response.headers {
        if CONNECTION_SPECIFIC
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h))
        {
            continue;
        }
        builder = builder.header(*name, value.as_bytes());
    }
    let Ok(head_frame) = builder.body(()) else {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    };
    let empty = head || response.body.is_empty();
    let Ok(mut send) = respond.send_response(head_frame, empty) else {
        return;
    };
    if !empty {
        let _ = send.send_data(Bytes::from(response.body), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preface_is_recognised_from_its_first_bytes() {
        assert_eq!(is_preface(b"GET / HTTP/1.1\r\n"), Some(false));
        assert_eq!(is_preface(b"PRI * HTTP/2.0\r\n"), None);
        assert_eq!(is_preface(b"PRI * HTTP/1.1\r\n"), Some(false));
        assert_eq!(is_preface(PREFACE), Some(true));
        assert_eq!(
            is_preface(&[PREFACE.as_slice(), b"\0\0"].concat()),
            Some(true)
        );
        assert_eq!(is_preface(b"P"), None);
    }

    /// Netty's `PrefaceDecoder` verdicts and messages, as the oracle sends them in its GOAWAY.
    #[test]
    fn the_opening_is_judged_as_netty_does() {
        let judge = |bytes: &[u8]| match Opening::default().judge(bytes) {
            Verdict::More => "more".to_owned(),
            Verdict::Accepted => "accepted".to_owned(),
            Verdict::Refused(message) => message,
        };
        assert_eq!(judge(b"PRI * HTTP/2.0\r\n"), "more");
        assert_eq!(judge(PREFACE), "more");
        assert_eq!(judge(&[PREFACE.as_slice(), b"\0\0\0\x04"].concat()), "more");
        assert_eq!(
            judge(&[PREFACE.as_slice(), b"\0\0\0\x04\0"].concat()),
            "accepted"
        );
        assert_eq!(
            judge(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            "Unexpected HTTP/1.x request: GET / "
        );
        assert_eq!(
            judge(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"),
            "HTTP/2 client preface string missing or corrupt. Hex dump for received bytes: \
             505249202a20485454502f322e300d0a0d0a58580d0a0d0a"
        );
        assert_eq!(
            judge(&[PREFACE.as_slice(), b"\0\0\0\x04\x01\0\0\0\0"].concat()),
            "First received frame was not SETTINGS. Hex dump for first 5 bytes: 0000000401"
        );
        // The preface is matched as it arrives: what was matched is not dumped again.
        let mut opening = Opening::default();
        assert!(matches!(opening.judge(b"PRI * "), Verdict::More));
        match opening.judge(b"PRI * X") {
            Verdict::Refused(message) => assert!(message.ends_with("bytes: 58"), "{message}"),
            _ => panic!("refused"),
        }
        assert_eq!(
            refusal("m"),
            [
                0, 0, 9, 7, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 1, b'm'
            ]
        );
    }

    /// Every HEADERS frame goes out with Vert.x's default priority, and only the frame header changes.
    #[tokio::test]
    async fn headers_frames_carry_the_default_priority() {
        let (client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(
            server,
            None,
            "http",
            Vec::new(),
            |_: Request| async move { Response::new(200).body(b"ok".to_vec()) },
        ));
        let (h2, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        let mut h2 = h2.ready().await.unwrap();
        for _ in 0..3 {
            let request = http::Request::get("http://kc.example/").body(()).unwrap();
            let (response, _) = h2.send_request(request, true).unwrap();
            let response = response.await.expect("h2 reads the prioritised HEADERS");
            assert_eq!(response.status(), 200);
            let mut body = response.into_body();
            assert_eq!(&body.data().await.unwrap().unwrap()[..], b"ok");
            h2 = h2.ready().await.unwrap();
        }
    }

    /// Both interfaces' handlers over a real h2 client: `:authority` becomes `Host`, headers come back lowercased in
    /// order, HEAD has no body, connection-specific headers are dropped.
    #[tokio::test]
    async fn a_stream_is_one_request() {
        let (client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(
            server,
            None,
            "https",
            Vec::new(),
            |r: Request| async move {
                Response::new(200)
                    .header("content-length", r.body.len().to_string())
                    .header("Connection", "close")
                    .header("X-Host", r.header("Host").unwrap_or("").to_owned())
                    .header("X-Target", r.target.clone())
                    .body(r.body)
            },
        ));
        let (h2, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        let mut h2 = h2.ready().await.unwrap();
        let request = http::Request::post("https://kc.example:8443/admin/realms/x?q=1")
            .body(())
            .unwrap();
        let (response, mut send) = h2.send_request(request, false).unwrap();
        send.send_data(Bytes::from_static(b"abc"), true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let names: Vec<_> = response.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["content-length", "x-host", "x-target"]);
        assert_eq!(response.headers()["x-host"], "kc.example:8443");
        assert_eq!(response.headers()["x-target"], "/admin/realms/x?q=1");
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes, b"abc");

        let mut h2 = h2.ready().await.unwrap();
        let request = http::Request::head("https://kc.example/x")
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert!(response.body().is_end_stream());
    }

    /// A stream routed from its head (oracle, 2026-12-23, `GET /realms/master` with DATA still to come) is answered
    /// before its body ends; the DATA sent afterwards is dropped and the stream ends without a reset.
    #[tokio::test]
    async fn a_stream_routed_from_its_head_is_answered_before_its_body() {
        let (client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(
            server,
            None,
            "http",
            Vec::new(),
            |_: Request| async move {
                Response::new(200)
                    .header("content-length", "2")
                    .body(b"ok".to_vec())
            },
        ));
        let (h2, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        let mut h2 = h2.ready().await.unwrap();
        let request = http::Request::get("http://kc.example/realms/master")
            .body(())
            .unwrap();
        let (response, mut send) = h2.send_request(request, false).unwrap();
        send.send_data(Bytes::from_static(b"abc"), false).unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), response)
            .await
            .expect("answered with the request still open")
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        assert_eq!(&body.data().await.unwrap().unwrap()[..], b"ok");
        send.send_data(Bytes::from_static(b"def"), true).unwrap();
        let mut h2 = h2.ready().await.unwrap();
        let request = http::Request::get("http://kc.example/realms/master")
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
    }

    /// A body over the limit on the main interface: the `413` HEADERS reach the client, then the GOAWAY ends the
    /// connection (oracle). Repeated, since losing the `413` to the GOAWAY was a race.
    #[tokio::test]
    async fn a_refused_body_is_answered_before_the_goaway() {
        for _ in 0..20 {
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(serve(
                server,
                None,
                "http",
                Vec::new(),
                |_: Request| async move { Response::new(200) },
            ));
            let (h2, connection) = h2::client::handshake(client).await.unwrap();
            let connection = tokio::spawn(connection);
            let mut h2 = h2.ready().await.unwrap();
            let request = http::Request::post("http://kc.example/")
                .header("content-length", (http1::MAX_BODY_SIZE + 1).to_string())
                .body(())
                .unwrap();
            let (response, _send) = h2.send_request(request, false).unwrap();
            let response = response.await.expect("the 413 before the GOAWAY");
            assert_eq!(response.status(), 413);
            drop(h2);
            assert!(connection.await.unwrap().is_ok(), "GOAWAY NO_ERROR");
        }
    }
}
