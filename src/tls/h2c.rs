//! The HTTP/1.1 `Upgrade: h2c` handshake on clear-text listeners, as Vert.x's `Http1xUpgradeToH2CHandler` does it
//! (both interfaces): only the connection's first request is looked at. An `Upgrade` header equal to `h2c` (any
//! case; one of several `Upgrade` headers is enough) with a first `Connection` header naming both `upgrade` and
//! `http2-settings`, and a first `HTTP2-Settings` header that `HttpUtils.decodeSettings` takes (URL-safe base64 of
//! 6-byte settings Netty's `Http2Settings.put` accepts), is answered `101 Switching Protocols`, then the request on
//! stream 1 of an HTTP/2 connection. Any other `h2c` upgrade is answered `400` with `connection: close`, and the
//! connection (which Vert.x does not close) goes on as HTTP/1.1. Requests without one are HTTP/1.1, as is everything
//! after the first request. Both answers go out on the request head, before any body byte (oracle, 297); a refused
//! upgrade's body (with a `Content-Length` or chunked) is read and dropped, an upgraded one streams into stream 1.
//!
//! The h2 crate has no server-side upgrade, so the request is handed to it as a client with prior knowledge would
//! have sent it, at once, as Vert.x hands it to its HTTP/2 handler without waiting for the client: [`Upgraded`] gives
//! h2 a preface, a SETTINGS frame with the `HTTP2-Settings` values (whose acknowledgement it keeps from the client,
//! as Netty applies them unacknowledged), the HEADERS frame for stream 1, then the body as DATA frames as it arrives,
//! within the windows h2 opens. The client's own preface is dropped when it comes; its frames follow unchanged.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::http1::{self, Request, Response};

/// What the listener reads ahead of the first request's head before it gives the bytes to the HTTP/1.1 reader
/// unexamined (that reader's own 128-header limit cuts in long before).
const HEAD_LIMIT: usize = 1 << 16;

/// The `101` Vert.x writes (`DefaultFullHttpResponse` with `connection` and `upgrade`, no length).
const SWITCHING: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: h2c\r\n\r\n";

/// The `400` for an `h2c` upgrade it cannot take.
const REFUSED: &[u8] = b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n";

/// HTTP/2's default `SETTINGS_INITIAL_WINDOW_SIZE` and `SETTINGS_MAX_FRAME_SIZE` (RFC 9113 §6.5.2), which h2 keeps
/// on the upgraded connection's receiving side.
const DEFAULT_WINDOW: i64 = 65_535;
const MAX_FRAME: usize = 16_384;

/// Serves one clear-text connection that did not open with the HTTP/2 preface: HTTP/1.1, unless its first request
/// upgrades to `h2c`.
///
/// The connection's serve futures are [`boxed`](crate::main_plane::boxed): inline, a debug build keeps copies of
/// them, request futures included, in this poll frame.
pub async fn serve<S, F, Fut>(mut stream: S, peer: Option<IpAddr>, limits: http1::Limits, handle: F)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Request) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 8192];
    // Vert.x keeps its upgrade handler through refused upgrades, up to the first request that tries none.
    let (head, framing, decoder, rest) = loop {
        let head = loop {
            match parse_head(&buf) {
                Head::Complete(head) => break head,
                Head::Unparsable => {
                    return crate::main_plane::boxed(|| {
                        http1::serve_limited(Rewind::new(buf, stream), peer, "http", limits, handle)
                    })
                    .await;
                }
                Head::Partial if buf.len() >= HEAD_LIMIT => {
                    return crate::main_plane::boxed(|| {
                        http1::serve_limited(Rewind::new(buf, stream), peer, "http", limits, handle)
                    })
                    .await;
                }
                Head::Partial => {}
            }
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ if buf.is_empty() => return,
                _ => {
                    return crate::main_plane::boxed(|| {
                        http1::serve_limited(Rewind::new(buf, stream), peer, "http", limits, handle)
                    })
                    .await;
                }
            }
        };
        let decision = decide(&head.headers);
        let framing = framing(&head.headers);
        let decoder = http1::ChunkedDecoder::new(limits, &buf[..head.len]);
        match (&decision, framing) {
            // The body follows on stream 1 as it arrives; one over the size limit is stream 1's to refuse.
            (Decision::Upgrade, Some(framing)) => {
                if stream.write_all(SWITCHING).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                buf.drain(..head.len);
                break (head, framing, decoder, buf);
            }
            // A refused upgrade's body is read and dropped (a `Content-Length` over the size limit is the HTTP/1.1
            // reader's to refuse, before any body byte), and the next request is read.
            (Decision::Refuse, Some(framing)) if !matches!(framing, Framing::Length(n) if n as u64 > http1::MAX_BODY_SIZE) =>
            {
                if stream.write_all(REFUSED).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                buf.drain(..head.len);
                match framing {
                    Framing::Length(len) => {
                        while buf.len() < len {
                            match stream.read(&mut chunk).await {
                                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                                _ => return,
                            }
                        }
                        buf.drain(..len);
                    }
                    Framing::Chunked => {
                        let limit = Some(http1::MAX_BODY_SIZE);
                        match http1::read_chunked(&mut stream, &mut buf, decoder, limit, true).await
                        {
                            http1::Chunked::Body(_) | http1::Chunked::TooLarge => {}
                            http1::Chunked::Broken => return,
                        }
                    }
                }
            }
            // An unreadable `Content-Length` is the HTTP/1.1 reader's to refuse.
            _ => {
                return crate::main_plane::boxed(|| {
                    http1::serve_limited(Rewind::new(buf, stream), peer, "http", limits, handle)
                })
                .await;
            }
        }
    };
    let settings = first(&head.headers, "http2-settings")
        .and_then(decode_settings)
        .unwrap_or_default();
    let io = Upgraded::new(
        Rewind::new(rest, stream),
        &settings,
        &head,
        framing,
        decoder,
    );
    crate::main_plane::boxed(|| {
        super::http2::serve_with(
            h2::server::Builder::new(),
            io,
            peer,
            "http",
            Vec::new(),
            limits,
            handle,
        )
    })
    .await;
}

/// The first request's head as `httparse` read it.
struct RequestHead {
    len: usize,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

enum Head {
    Complete(RequestHead),
    Partial,
    Unparsable,
}

fn parse_head(buf: &[u8]) -> Head {
    let mut parsed = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut parsed);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(len)) => {
            let (Some(method), Some(target)) = (req.method, req.path) else {
                return Head::Unparsable;
            };
            Head::Complete(RequestHead {
                len,
                method: method.to_owned(),
                target: target.to_owned(),
                headers: req
                    .headers
                    .iter()
                    .map(|h| {
                        (
                            h.name.to_owned(),
                            String::from_utf8_lossy(h.value).trim().to_owned(),
                        )
                    })
                    .collect(),
            })
        }
        Ok(httparse::Status::Partial) => Head::Partial,
        Err(_) => Head::Unparsable,
    }
}

#[derive(Debug, PartialEq)]
enum Decision {
    Http1,
    Upgrade,
    Refuse,
}

fn first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// `Http1xUpgradeToH2CHandler.channelRead` on the first request.
fn decide(headers: &[(String, String)]) -> Decision {
    // `headers().contains(UPGRADE, "h2c", true)`: any `Upgrade` header, its whole value, ignoring case.
    if !headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("h2c"))
    {
        return Decision::Http1;
    }
    // The first `Connection` header, split at `,` with every space dropped and lowercased.
    let (mut upgrade, mut settings) = (false, false);
    for token in first(headers, "connection").unwrap_or("").split(',') {
        let token: String = token
            .chars()
            .filter(|c| *c != ' ')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        upgrade |= token == "upgrade";
        settings |= token == "http2-settings";
    }
    if upgrade
        && settings
        && first(headers, "http2-settings").is_some_and(|s| decode_settings(s).is_some())
    {
        Decision::Upgrade
    } else {
        Decision::Refuse
    }
}

/// `HttpUtils.decodeSettings`: `Base64.getUrlDecoder()` (padding optional, no other alphabet, no whitespace), then
/// 6-byte identifier/value pairs through `Http2Settings.put`, which checks the standard settings' ranges.
fn decode_settings(text: &str) -> Option<Vec<(u16, u32)>> {
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let bytes = engine.decode(text).ok()?;
    if bytes.len() % 6 != 0 {
        return None;
    }
    bytes
        .chunks(6)
        .map(|c| {
            let id = u16::from_be_bytes([c[0], c[1]]);
            let value = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
            let valid = match id {
                // SETTINGS_ENABLE_PUSH
                2 => value <= 1,
                // SETTINGS_INITIAL_WINDOW_SIZE
                4 => value <= i32::MAX as u32,
                // SETTINGS_MAX_FRAME_SIZE
                5 => (16_384..=16_777_215).contains(&value),
                _ => true,
            };
            valid.then_some((id, value))
        })
        .collect()
}

/// How the upgrade request's body is delimited.
#[derive(Debug, PartialEq)]
enum Framing {
    Length(usize),
    Chunked,
}

/// The body's framing as the HTTP/1.1 reader takes it: chunked, else a `Content-Length` (none is an empty body);
/// `None` for an unreadable `Content-Length`.
fn framing(headers: &[(String, String)]) -> Option<Framing> {
    if first(headers, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        return Some(Framing::Chunked);
    }
    first(headers, "content-length")
        .map_or(Some(0), |v| v.parse().ok())
        .map(Framing::Length)
}

/// The upgrade request's head as HTTP/2 HEADERS (and CONTINUATION) frames on stream 1
/// (`HttpConversionUtil.toHttp2Headers`): the pseudo-headers, then the other headers lowercased without the
/// connection-specific ones and those `Connection` names.
fn stream_one(head: &RequestHead, end_stream: bool) -> Vec<u8> {
    let nominated: Vec<String> = first(&head.headers, "connection")
        .unwrap_or("")
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    let mut block = Vec::new();
    literal(&mut block, b":method", head.method.as_bytes());
    literal(&mut block, b":scheme", b"http");
    if let Some(host) = first(&head.headers, "host") {
        literal(&mut block, b":authority", host.as_bytes());
    }
    literal(&mut block, b":path", head.target.as_bytes());
    for (name, value) in &head.headers {
        let name = name.to_ascii_lowercase();
        if name == "host"
            || name == "http2-settings"
            || name == "te"
            || super::http2::CONNECTION_SPECIFIC.contains(&name.as_str())
            || nominated.contains(&name)
        {
            continue;
        }
        literal(&mut block, name.as_bytes(), value.as_bytes());
    }
    let mut out = Vec::new();
    let pieces: Vec<&[u8]> = block.chunks(MAX_FRAME).collect();
    for (i, piece) in pieces.iter().enumerate() {
        let last = i + 1 == pieces.len();
        let (ty, mut flags) = if i == 0 { (0x1, 0) } else { (0x9, 0) };
        if last {
            flags |= 0x4; // END_HEADERS
        }
        if i == 0 && end_stream {
            flags |= 0x1; // END_STREAM
        }
        frame(&mut out, ty, flags, 1, piece);
    }
    out
}

fn frame(out: &mut Vec<u8>, ty: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// An HPACK literal header field without indexing, new name, no Huffman coding (RFC 7541 §6.2.2).
fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x00);
    for s in [name, value] {
        integer(out, 7, 0, s.len());
        out.extend_from_slice(s);
    }
}

/// An HPACK integer with an `n`-bit prefix (RFC 7541 §5.1).
fn integer(out: &mut Vec<u8>, n: u32, flags: u8, mut value: usize) {
    let max = (1usize << n) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value % 128 + 128) as u8);
        value /= 128;
    }
    out.push(value as u8);
}

/// A stream whose first reads return bytes already taken from it.
pub struct Rewind<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Rewind<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Rewind {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How much of stream 1's body is held for want of a window before the client's bytes are no longer read.
const BODY_HOLD: usize = 1 << 16;

/// The upgraded connection as the h2 server sees it. Reading: a preface, a SETTINGS frame with the `HTTP2-Settings`
/// values and stream 1's HEADERS come first, without waiting for the client; the request's HTTP/1.1 body follows as
/// it arrives, as DATA frames within h2's receive windows (the default ones, opened by the WINDOW_UPDATE frames h2
/// writes), placed between whole client frames. The client's preface is dropped once [`http2::Opening`] accepts it
/// with the SETTINGS frame after it; a client that opens otherwise gets Vert.x's GOAWAY (`http2::refusal`) after
/// h2's last whole frame, and h2 then reads the end of the connection (oracle). Writing: the SETTINGS
/// acknowledgement for the inserted SETTINGS frame is kept from the client, which never sent that frame.
struct Upgraded<S> {
    inner: S,
    /// Bytes ready for the h2 reader, from `pos`.
    ready: Vec<u8>,
    pos: usize,
    /// What remains of the HTTP/1.1 body on the wire.
    source: Source,
    /// Body bytes not yet sent as DATA.
    body: Vec<u8>,
    /// Stream 1's END_STREAM has been sent.
    ended: bool,
    /// Client bytes after the body, not yet passed on.
    client: Vec<u8>,
    preface: Preface,
    opening: super::http2::Opening,
    /// The refusal's GOAWAY is queued; h2's later writes go nowhere.
    refused: bool,
    /// h2's receive windows as the inserted DATA sees them: the connection's and stream 1's.
    connection_window: i64,
    stream_window: i64,
    /// The reader waiting for a window to open.
    reader: Option<std::task::Waker>,
    out: Outgoing,
}

/// The HTTP/1.1 body still to read.
enum Source {
    /// Bytes left of a `Content-Length` body.
    Length(u64),
    /// The HTTP/1.1 reader's chunked decoder (Netty's `HttpObjectDecoder` stays in the pipeline until the body ends).
    Chunked(http1::ChunkedDecoder),
    Done,
}

#[derive(PartialEq)]
enum Preface {
    Expected,
    Dropped,
    /// The client did not open with the preface and a SETTINGS frame: its GOAWAY.
    Refused(Vec<u8>),
}

/// h2's outgoing frames, followed while the SETTINGS acknowledgement is still to drop, stream 1's body to send or its
/// window credit to withhold. A frame header is held until it is whole, so the acknowledgement can be left out, and a
/// WINDOW_UPDATE until its payload is: the client never sent the inserted DATA, so it gets no credit for it (Vert.x
/// hands the upgrade request's body to its HTTP/2 handler outside flow control, and sends none).
#[derive(Default)]
struct Outgoing {
    /// Bytes accepted from h2 and not yet written.
    pending: Vec<u8>,
    /// The current frame's header so far.
    header: Vec<u8>,
    /// Payload bytes of the current frame still to come.
    left: usize,
    /// The current frame is a WINDOW_UPDATE on this stream (0 or 1): its header, its payload so far.
    update: Option<(u32, Vec<u8>, Vec<u8>)>,
    ack_dropped: bool,
    /// Connection credit for the inserted DATA not yet kept from the client.
    withhold: i64,
}

impl<S> Upgraded<S> {
    fn new(
        inner: S,
        settings: &[(u16, u32)],
        head: &RequestHead,
        framing: Framing,
        decoder: http1::ChunkedDecoder,
    ) -> Self {
        let mut ready = super::http2::PREFACE.to_vec();
        // The standard settings only: h2 refuses some values Netty's `Http2Settings.put` lets through for others.
        let payload: Vec<u8> = settings
            .iter()
            .filter(|(id, _)| (1..=6).contains(id))
            .flat_map(|(id, value)| [id.to_be_bytes().as_slice(), &value.to_be_bytes()].concat())
            .collect();
        frame(&mut ready, 0x4, 0, 0, &payload);
        let source = match framing {
            Framing::Length(0) => Source::Done,
            Framing::Length(n) => Source::Length(n as u64),
            Framing::Chunked => Source::Chunked(decoder),
        };
        let ended = matches!(source, Source::Done);
        ready.extend_from_slice(&stream_one(head, ended));
        Upgraded {
            inner,
            ready,
            pos: 0,
            source,
            body: Vec::new(),
            ended,
            client: Vec::new(),
            preface: Preface::Expected,
            opening: super::http2::Opening::default(),
            refused: false,
            connection_window: DEFAULT_WINDOW,
            stream_window: DEFAULT_WINDOW,
            reader: None,
            out: Outgoing::default(),
        }
    }

    /// Takes bytes read from the client: the HTTP/1.1 body's into `body`, the rest into `client`.
    fn take_read(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.source {
                Source::Done => {
                    self.client.extend_from_slice(bytes);
                    return;
                }
                Source::Length(left) => {
                    let n = (*left).min(bytes.len() as u64) as usize;
                    self.body.extend_from_slice(&bytes[..n]);
                    *left -= n as u64;
                    bytes = &bytes[n..];
                    if *left == 0 {
                        self.source = Source::Done;
                    }
                }
                Source::Chunked(decoder) => match decoder.decode(bytes, &mut self.body) {
                    Ok(used) => {
                        bytes = &bytes[used..];
                        if decoder.is_done() {
                            self.source = Source::Done;
                        }
                    }
                    Err(http1::InvalidChunk) => {
                        // Netty's `invalidChunk` is a last content: Vert.x's `Http1xUpgradeToH2CHandler` ends stream
                        // 1's body with what was decoded, and the bytes read with it are skipped (oracle).
                        self.source = Source::Done;
                        return;
                    }
                },
            }
        }
    }

    /// Moves what may go to the h2 reader into `ready`; whether anything moved.
    fn fill(&mut self) -> bool {
        let mut moved = false;
        while !self.ended {
            let window = self.connection_window.min(self.stream_window).max(0) as usize;
            let n = self.body.len().min(MAX_FRAME).min(window);
            let last = matches!(self.source, Source::Done) && n == self.body.len();
            if n == 0 && !last {
                break;
            }
            frame(&mut self.ready, 0x0, u8::from(last), 1, &self.body[..n]);
            self.body.drain(..n);
            self.connection_window -= n as i64;
            self.stream_window -= n as i64;
            self.out.withhold += n as i64;
            self.ended = last;
            moved = true;
        }
        if self.preface == Preface::Expected {
            match self.opening.judge(&self.client) {
                super::http2::Verdict::Accepted => {
                    self.client.drain(..super::http2::PREFACE.len());
                    self.preface = Preface::Dropped;
                }
                super::http2::Verdict::Refused(message) => {
                    self.client.clear();
                    self.preface = Preface::Refused(super::http2::refusal(&message));
                    // The reader goes on to the GOAWAY.
                    return true;
                }
                super::http2::Verdict::More => return moved,
            }
        }
        if matches!(self.preface, Preface::Refused(_)) {
            return moved;
        }
        if self.ended {
            moved |= !self.client.is_empty();
            self.ready.append(&mut self.client);
            return moved;
        }
        // Whole frames only while DATA frames are still to go in between; the client's DATA on other streams uses
        // up the same connection window.
        let mut whole = 0;
        while self.client.len() - whole >= 9 {
            let h = &self.client[whole..whole + 9];
            let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
            if self.client.len() - whole < 9 + len {
                break;
            }
            if h[3] == 0x0 {
                self.connection_window -= len as i64;
            }
            whole += 9 + len;
        }
        if whole > 0 {
            self.ready.extend(self.client.drain(..whole));
            moved = true;
        }
        moved
    }

    /// Takes h2's `bytes` into `out.pending`, without the first SETTINGS acknowledgement, stream 1's WINDOW_UPDATE
    /// frames and the connection credit for the inserted DATA, and follows h2's windows through them.
    fn take_written(&mut self, mut bytes: &[u8]) {
        let out = &mut self.out;
        while !bytes.is_empty() {
            if out.left > 0 {
                let n = out.left.min(bytes.len());
                match &mut out.update {
                    Some((_, _, payload)) => payload.extend_from_slice(&bytes[..n]),
                    None => out.pending.extend_from_slice(&bytes[..n]),
                }
                out.left -= n;
                bytes = &bytes[n..];
                if out.left == 0
                    && let Some((stream, header, payload)) = out.update.take()
                {
                    let increment =
                        (u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                            & 0x7fff_ffff) as i64;
                    if stream == 0 {
                        self.connection_window += increment;
                        let kept = increment.min(out.withhold);
                        out.withhold -= kept;
                        if increment > kept {
                            out.pending.extend_from_slice(&header);
                            out.pending
                                .extend_from_slice(&((increment - kept) as u32).to_be_bytes());
                        }
                    } else {
                        self.stream_window += increment;
                    }
                    if let Some(reader) = self.reader.take() {
                        reader.wake();
                    }
                }
                continue;
            }
            let n = (9 - out.header.len()).min(bytes.len());
            out.header.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if out.header.len() < 9 {
                continue;
            }
            let h = std::mem::take(&mut out.header);
            let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
            let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
            if !out.ack_dropped && h[3] == 0x4 && h[4] & 0x1 == 0x1 && stream == 0 && len == 0 {
                out.ack_dropped = true;
                continue;
            }
            out.left = len;
            if h[3] == 0x8 && stream <= 1 && len == 4 {
                out.update = Some((stream, h, Vec::new()));
            } else {
                out.pending.extend_from_slice(&h);
            }
        }
    }

    /// Whether h2's output still needs following (or is inside a frame).
    fn following(&self) -> bool {
        !self.out.ack_dropped
            || self.preface != Preface::Dropped
            || !self.ended
            || self.out.withhold > 0
            || !self.out.header.is_empty()
            || self.out.left > 0
    }
}

impl<S: AsyncWrite + Unpin> Upgraded<S> {
    /// Writes `out.pending` to the client.
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out.pending) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.out.pending.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Upgraded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Preface::Refused(goaway) = &mut this.preface {
                if !this.refused {
                    if !this.out.header.is_empty() || this.out.left > 0 {
                        // h2 is inside a frame: let it finish writing first.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    this.out.pending.append(goaway);
                    this.refused = true;
                }
                // The GOAWAY, then the end of the connection, for h2 and for the client.
                return match this.poll_pending(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())) => match Pin::new(&mut this.inner).poll_flush(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(_) => Poll::Ready(Ok(())),
                    },
                };
            }
            if this.pos < this.ready.len() {
                let n = buf.remaining().min(this.ready.len() - this.pos);
                buf.put_slice(&this.ready[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos == this.ready.len() {
                    this.ready.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.fill() {
                continue;
            }
            if this.ended && this.preface != Preface::Expected && this.client.is_empty() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if !this.ended {
                // Woken by `take_written` when h2 opens a window.
                this.reader = Some(cx.waker().clone());
                if this.body.len() >= BODY_HOLD {
                    return Poll::Pending;
                }
            }
            let mut chunk = [0u8; 8192];
            let mut read = ReadBuf::new(&mut chunk);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    // The client is gone: what it sent after the body goes through as it is.
                    if this.client.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.ready.append(&mut this.client);
                }
                Poll::Ready(Ok(())) => this.take_read(read.filled()),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Upgraded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.refused {
            // After the GOAWAY nothing more goes out.
            return Poll::Ready(Ok(buf.len()));
        }
        if this.out.pending.is_empty() && !this.following() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        // Earlier bytes go first; a full buffer holds h2 back.
        if let Poll::Ready(Err(e)) = this.poll_pending(cx) {
            return Poll::Ready(Err(e));
        }
        if this.out.pending.len() >= MAX_FRAME {
            return Poll::Pending;
        }
        this.take_written(buf);
        if let Poll::Ready(Err(e)) = this.poll_pending(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    const U: (&str, &str) = ("Upgrade", "h2c");
    const C: (&str, &str) = ("Connection", "Upgrade, HTTP2-Settings");

    /// Each case measured against the oracle (010-5): 101 or 400 for the first request.
    #[test]
    fn the_upgrade_is_decided_as_vertx_does() {
        let s = |v: &'static str| ("HTTP2-Settings", v);
        let cases: &[(&[(&str, &str)], Decision)] = &[
            (&[C, s("")], Decision::Http1),
            (&[("Upgrade", "h2c, websocket"), C, s("")], Decision::Http1),
            (&[U, C, s("AAMAAABkAAQAoAAAAAIAAAAA")], Decision::Upgrade),
            (&[("Upgrade", "H2C"), C, s("")], Decision::Upgrade),
            (&[("Upgrade", "websocket"), U, C, s("")], Decision::Upgrade),
            (
                &[U, ("Connection", "upgrade,http2-settings"), s("")],
                Decision::Upgrade,
            ),
            (
                &[
                    U,
                    ("Connection", "keep-alive, Upgrade, HTTP2-Settings"),
                    s(""),
                ],
                Decision::Upgrade,
            ),
            (
                &[
                    U,
                    ("Connection", "Upgrade"),
                    ("Connection", "HTTP2-Settings"),
                    s(""),
                ],
                Decision::Refuse,
            ),
            (
                &[U, ("Connection", "Upgrades, HTTP2-Settings"), s("")],
                Decision::Refuse,
            ),
            (&[U, ("Connection", "Upgrade")], Decision::Refuse),
            (&[U, s("")], Decision::Refuse),
            (&[U, C, s("!!!")], Decision::Refuse),
            (&[U, C, s("AAMAAAB")], Decision::Refuse),
            (&[U, C, s("AAMAAABk")], Decision::Upgrade),
            (&[U, C, s("AAMAAAA=")], Decision::Refuse),
            (&[U, C, s("AAP___8A")], Decision::Upgrade),
            (&[U, C, s("AAP+++8A")], Decision::Refuse),
            (&[U, C, s("AAIAAAAC")], Decision::Refuse),
            (&[U, C, s("AP8AAAAB")], Decision::Upgrade),
            (&[U, C, s("AAT_____")], Decision::Refuse),
            (&[U, C, s("AAUAAAAB")], Decision::Refuse),
            (&[U, C, s(""), s("!!")], Decision::Upgrade),
        ];
        for (list, expected) in cases {
            assert_eq!(&decide(&headers(list)), expected, "{list:?}");
        }
    }

    #[test]
    fn hpack_integers_follow_rfc_7541() {
        let mut out = Vec::new();
        integer(&mut out, 5, 0, 10);
        integer(&mut out, 5, 0, 1337);
        integer(&mut out, 7, 0, 127);
        assert_eq!(out, [10, 31, 154, 10, 127, 0]);
    }

    /// The upgraded request reaches the handler on stream 1: method, target, `Host` from `:authority`, the body; the
    /// connection-specific headers are gone. As on the oracle, the `101` comes on the head, before the body, and the
    /// answer before the client's preface; the only SETTINGS acknowledgement the client sees is for its own SETTINGS,
    /// and no WINDOW_UPDATE credits it for the body it sent over HTTP/1.1.
    #[tokio::test]
    async fn the_first_request_is_answered_on_stream_one() {
        // Empty, within the default window, larger than it (sent as h2 opens its windows).
        for size in [0, 1000, 100_000] {
            for chunked in [false, true] {
                upgrade_with_body(size, chunked).await;
            }
        }
    }

    /// A raw HTTP/2 client's view: the next frame's type, flags, stream and payload.
    async fn next_frame<S: AsyncRead + Unpin>(client: &mut S) -> (u8, u8, u32, Vec<u8>) {
        let mut h = [0u8; 9];
        client.read_exact(&mut h).await.unwrap();
        let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        let mut payload = vec![0u8; len];
        client.read_exact(&mut payload).await.unwrap();
        let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        (h[3], h[4], stream, payload)
    }

    async fn read_head<S: AsyncRead + Unpin>(client: &mut S) -> Vec<u8> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            client.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        head
    }

    async fn upgrade_with_body(size: usize, chunked: bool) {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve(server, None, http1::MAIN, |r: Request| async move {
            let names: Vec<_> = r.headers.iter().map(|(n, _)| n.as_str()).collect();
            let text = format!(
                "{} {} {} {} {}",
                r.method,
                r.target,
                r.header("Host").unwrap_or(""),
                names.join(","),
                r.body.len()
            );
            Response::new(200).body(text)
        }));
        let framing = if chunked {
            "Transfer-Encoding: chunked".to_owned()
        } else {
            format!("Content-Length: {size}")
        };
        client
            .write_all(
                format!(
                    "POST /admin/realms/x?q=1 HTTP/1.1\r\nHost: kc.example\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                     Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nX-One: 1\r\n{framing}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(read_head(&mut client).await, SWITCHING, "{size} {chunked}");
        let body = vec![b'x'; size];
        if chunked {
            for piece in body.chunks(30_000) {
                client
                    .write_all(format!("{:x}\r\n", piece.len()).as_bytes())
                    .await
                    .unwrap();
                client.write_all(piece).await.unwrap();
                client.write_all(b"\r\n").await.unwrap();
            }
            client.write_all(b"0\r\n\r\n").await.unwrap();
        } else {
            client.write_all(&body).await.unwrap();
        }
        // The answer on stream 1 comes with no client preface sent.
        let mut data = Vec::new();
        loop {
            let (ty, flags, stream, payload) = next_frame(&mut client).await;
            assert!(
                !(ty == 0x4 && flags & 1 == 1),
                "a SETTINGS acknowledgement nobody asked for"
            );
            assert_ne!(ty, 0x8, "window credit for DATA the client never sent");
            if (ty, stream) == (0x0, 1) {
                data.extend_from_slice(&payload);
                if flags & 1 == 1 {
                    break;
                }
            }
        }
        let names = if chunked {
            "Host,x-one"
        } else {
            "Host,x-one,content-length"
        };
        assert_eq!(
            String::from_utf8_lossy(&data),
            format!("POST /admin/realms/x?q=1 kc.example {names} {size}")
        );
        // The client's preface and SETTINGS, then a PING: one acknowledgement each.
        client
            .write_all(super::super::http2::PREFACE)
            .await
            .unwrap();
        client
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        client
            .write_all(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])
            .await
            .unwrap();
        let mut acks = 0;
        loop {
            match next_frame(&mut client).await {
                (0x4, 1, 0, _) => acks += 1,
                (0x8, ..) => panic!("window credit for DATA the client never sent"),
                (0x6, 1, 0, payload) => {
                    assert_eq!(payload, [1, 2, 3, 4, 5, 6, 7, 8]);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(acks, 1, "{size} {chunked}");
    }

    /// The `HTTP2-Settings` values apply from the start, as Netty applies them: an initial window of 10 bytes holds
    /// the answer's DATA at 10 bytes until the client opens the stream's window.
    #[tokio::test]
    async fn the_upgrade_settings_apply() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(server, None, http1::MAIN, |_: Request| async move {
            Response::new(200).body("0123456789abcdefghij")
        }));
        client
            .write_all(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                  HTTP2-Settings: AAQAAAAK\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_head(&mut client).await, SWITCHING);
        let mut data = Vec::new();
        while data.len() < 10 {
            if let (0x0, _, 1, payload) = next_frame(&mut client).await {
                data.extend_from_slice(&payload);
            }
        }
        assert_eq!(data, b"0123456789");
        let mut h = [0u8; 9];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client.read_exact(&mut h)
            )
            .await
            .is_err(),
            "more than the window allows"
        );
        client
            .write_all(super::super::http2::PREFACE)
            .await
            .unwrap();
        client
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        client
            .write_all(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 1, 0])
            .await
            .unwrap();
        loop {
            if let (0x0, flags, 1, payload) = next_frame(&mut client).await {
                data.extend_from_slice(&payload);
                if flags & 1 == 1 {
                    break;
                }
            }
        }
        assert_eq!(data, b"0123456789abcdefghij");
    }

    /// A `Content-Length` over the size limit still upgrades, and stream 1 is refused at once: the connection ends with
    /// a GOAWAY naming stream 1 (oracle: `101`, then `413` on stream 1, then the close). Repeated, since losing the
    /// `413` HEADERS to the GOAWAY was a race.
    #[tokio::test]
    async fn an_upgrade_over_the_size_limit_is_refused_on_stream_one() {
        for _ in 0..20 {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(serve(server, None, http1::MAIN, |_: Request| async move {
                Response::new(200)
            }));
            client
                .write_all(
                    b"POST / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                      HTTP2-Settings: \r\nContent-Length: 11534336\r\n\r\n",
                )
                .await
                .unwrap();
            assert_eq!(read_head(&mut client).await, SWITCHING);
            let mut headers = false;
            loop {
                let (ty, _, stream, payload) = next_frame(&mut client).await;
                assert!(ty != 0x0 || stream != 1, "no DATA on stream 1");
                headers |= ty == 0x1 && stream == 1;
                if ty == 0x7 {
                    assert!(headers, "the 413 HEADERS before the GOAWAY");
                    assert_eq!(payload[..8], [0, 0, 0, 1, 0, 0, 0, 0]);
                    break;
                }
            }
        }
    }

    /// Stream 1's body for an upgrade whose chunked body is `body`.
    async fn upgraded_body(body: &[u8]) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        // Bracketed, so an empty body still answers DATA.
        tokio::spawn(serve(server, None, http1::MAIN, |r: Request| async move {
            Response::new(200).body([&b"<"[..], &r.body, b">"].concat())
        }));
        let head = b"POST / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                     HTTP2-Settings: \r\nTransfer-Encoding: chunked\r\n\r\n";
        client.write_all(&[&head[..], body].concat()).await.unwrap();
        assert_eq!(read_head(&mut client).await, SWITCHING);
        let mut data = Vec::new();
        loop {
            if let (0x0, flags, 1, payload) = next_frame(&mut client).await {
                data.extend_from_slice(&payload);
                if flags & 1 == 1 {
                    return data[1..data.len() - 1].to_vec();
                }
            }
        }
    }

    /// The body is decoded by the HTTP/1.1 reader's decoder: chunk extensions and trailers are read, and a body Netty
    /// refuses ends stream 1's body with what was decoded before it (oracle: a password grant whose last
    /// chunk is declared a byte long reads the password with its CR, one with a bare-LF chunk-size line reads no form).
    #[tokio::test]
    async fn chunked_bodies_are_read_as_netty_reads_them() {
        let wellformed = b"3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(upgraded_body(wellformed).await, b"abcde");
        let long = b"3\r\nabc\r\n3\r\nde\r\n0\r\n\r\n";
        assert_eq!(upgraded_body(long).await, b"abcde\r");
        let bare_lf = b"3\r\nabc\r\n2\nde\r\n0\r\n\r\n";
        assert_eq!(upgraded_body(bare_lf).await, b"abc");
        assert_eq!(upgraded_body(b"3\nabc\n0\n\n").await, b"");
    }

    /// A chunked refused upgrade: `400` on the head, the body read and dropped, the next request over HTTP/1.1.
    #[tokio::test]
    async fn a_refused_chunked_upgrade_drops_its_body() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(server, None, http1::MAIN, |r: Request| async move {
            Response::new(200)
                .header("content-length", r.target.len().to_string())
                .body(r.target)
        }));
        client
            .write_all(
                b"POST /a HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_head(&mut client).await, REFUSED);
        client
            .write_all(b"3\r\nabc\r\n0\r\n\r\nGET /bc HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let expected = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n/bc";
        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(expected)
        );
    }

    /// A refused upgrade is answered `400` with `connection: close`, the connection stays open, and the next request
    /// may still upgrade; a request that tries none ends the upgrade window (as on the oracle).
    #[tokio::test]
    async fn a_refused_upgrade_keeps_the_handler() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(server, None, http1::MAIN, |r: Request| async move {
            Response::new(200)
                .header("content-length", r.target.len().to_string())
                .body(r.target)
        }));
        client
            .write_all(
                b"GET /a HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nContent-Length: 2\r\n\r\nzz\
                  GET /bc HTTP/1.1\r\nHost: x\r\n\r\n\
                  GET /d HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                  HTTP2-Settings: \r\n\r\n",
            )
            .await
            .unwrap();
        let expected = [
            REFUSED,
            b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\n/bc",
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n/d",
        ]
        .concat();
        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&expected)
        );
    }

    #[tokio::test]
    async fn an_upgrade_after_a_refused_one_switches() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(server, None, http1::MAIN, |_: Request| async move {
            Response::new(200)
        }));
        client
            .write_all(
                b"GET /e HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n\
                  GET /f HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                  HTTP2-Settings: \r\n\r\n",
            )
            .await
            .unwrap();
        let expected = [REFUSED, SWITCHING].concat();
        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&expected)
        );
    }
}
