//! Steps with `"http2": true`: the request goes out over HTTP/2, with prior knowledge on clear text and
//! with ALPN `h2` over TLS, and the answer to its stream is recorded as the server sent it.
//!
//! The h2 crate drives the client side (preface, SETTINGS, flow control, HPACK encoding of the request). The answer is
//! read by a tap on the connection's read side that sees the server's frames unchanged ([`Observed`]): the h2 crate
//! resets a stream whose answer carries a connection-specific header (the oracle's main `413` carries
//! `connection: close`) and does not expose a GOAWAY's last stream id, and both are part of what the oracle answers.
//! After the stream ends, a PING round trip collects a GOAWAY the server sends right after the answer (Vert.x's main
//! `413` is followed by GOAWAY `NO_ERROR`).
//!
//! The result is `status` (`:status`), `headers` (the other fields as received: lowercase names, wire order), `body`;
//! `trailers` for a trailing header block, `informational` for 1xx statuses before the answer; `rst_stream` for the
//! server's RST_STREAM on the stream and `goaway` (`error_code`, `last_stream_id`) for its GOAWAY, by RFC 9113 error
//! code name; `closed: true` when the connection ended before the stream did. A connection closed before the server
//! sent a single byte is `{"error": "closed", "received": ""}`, as for HTTP/1.1 steps.
//!
//! Frame-level steps:
//! - `"frames": true` adds `frames`, every frame the server sent on the connection in order, one line each (see
//!   [`describe`]): its SETTINGS values, WINDOW_UPDATEs, HEADERS flags and priority fields, DATA lengths, PING
//!   acknowledgements, RST_STREAM and GOAWAY codes (a GOAWAY's debug data as text).
//! - `"preface": "<bytes>"` drives the connection by hand and sends those bytes where the client preface belongs:
//!   on a fresh clear-text connection (prior knowledge, so they should open with the preface's first bytes), right
//!   after the TLS handshake (ALPN `h2`) with `"scheme": "https"`, or with `"upgrade": true` after an HTTP/1.1
//!   `Upgrade: h2c` request (the step's method, path, headers and body, sent as an HTTP/1.1 step sends them) is
//!   answered `101` and stream 1's answer has ended. The connection is then read until the server closes it (or the
//!   step timeout). The result is `frames` and `closed`, plus `upgrade` (the `101`'s status line) for an upgrade,
//!   and `trailing` for received bytes that never formed a whole frame (a TLS alert sent to a clear-text client).
#![allow(dead_code)] // only the oracle harness has HTTP/2 steps

use bytes::Bytes;
use serde_json::{Value, json};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// The stream every step's request is sent on: the first a client opens.
const STREAM: u32 = 1;

/// Sends `step` over HTTP/2 to `127.0.0.1:<port>`: clear text with prior knowledge, or TLS with ALPN `h2` when `tls`.
pub async fn send(port: u16, step: &Value, tls: bool) -> Value {
    let tcp = match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return json!({ "error": "connection refused" });
        }
        Err(e) => panic!("connect to {port}: {e}"),
    };
    let timeout = if super::writes_slowly(step) {
        super::scaled(super::POST_STEP_TIMEOUT)
    } else {
        super::scaled(super::STEP_TIMEOUT)
    };
    let preface = step["preface"].as_str().map(|p| p.as_bytes().to_vec());
    if !tls {
        if let Some(preface) = preface {
            return raw(tcp, port, step, &preface, timeout).await;
        }
        return exchange(tcp, port, step, "http", timeout).await;
    }
    let mut config = super::tls_client_config(step);
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let stream = match tokio::time::timeout(
        super::scaled(super::STEP_TIMEOUT),
        connector.connect(name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return json!({ "error": "tls" }),
        Err(_) => return json!({ "error": "no response within the step timeout" }),
    };
    let alpn = stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    if alpn.as_deref() != Some("h2") {
        // The server did not pick `h2`; what it picked instead is the answer.
        return json!({ "error": "alpn", "alpn": alpn });
    }
    if let Some(preface) = preface {
        return raw(stream, port, step, &preface, timeout).await;
    }
    exchange(stream, port, step, "https", timeout).await
}

/// A `"preface"` step: the connection by hand, `preface` sent where the client preface belongs (after the `101` and
/// stream 1's answer for an `"upgrade"` step), then everything the server sends until it closes.
async fn raw<S>(
    mut io: S,
    port: u16,
    step: &Value,
    preface: &[u8],
    timeout: std::time::Duration,
) -> Value
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut observed = Observed::default();
    let mut upgrade = None;
    let work = async {
        let mut buf = vec![0u8; 16384];
        if step["upgrade"].as_bool() == Some(true) {
            if io.write_all(&super::raw_request(step, port)).await.is_err() {
                return;
            }
            // The 101's head, then the server's frames.
            let mut head = Vec::new();
            let end = loop {
                let Ok(n) = io.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    observed.closed = true;
                    return;
                }
                head.extend_from_slice(&buf[..n]);
                if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let status_line = head.split(|&b| b == b'\r').next().unwrap_or(&[]);
            upgrade = Some(String::from_utf8_lossy(status_line).into_owned());
            if !status_line.starts_with(b"HTTP/1.1 101") {
                return;
            }
            observed.receive(&head[end..]);
            while !observed.stream_done() {
                match io.read(&mut buf).await {
                    Ok(n) if n > 0 => observed.receive(&buf[..n]),
                    _ => {
                        observed.closed = true;
                        return;
                    }
                }
            }
        }
        // A failed write leaves what the server sent before closing still to be read.
        if io.write_all(preface).await.is_ok() {
            let _ = io.flush().await;
        }
        loop {
            match io.read(&mut buf).await {
                Ok(n) if n > 0 => observed.receive(&buf[..n]),
                _ => {
                    observed.closed = true;
                    return;
                }
            }
        }
    };
    let _ = tokio::time::timeout(timeout, work).await;
    let mut result = serde_json::Map::new();
    if let Some(upgrade) = upgrade {
        result.insert("upgrade".into(), json!(upgrade));
    }
    result.insert("frames".into(), json!(observed.frames));
    result.insert("closed".into(), json!(observed.closed));
    if let Some(unreadable) = &observed.unreadable {
        result.insert("unreadable".into(), json!(unreadable));
    }
    if !observed.pending.is_empty() {
        result.insert(
            "trailing".into(),
            json!(String::from_utf8_lossy(&observed.pending)),
        );
    }
    Value::Object(result)
}

async fn exchange<S>(
    io: S,
    port: u16,
    step: &Value,
    scheme: &str,
    timeout: std::time::Duration,
) -> Value
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let observed = Arc::new(Mutex::new(Observed::default()));
    let changed = Arc::new(Notify::new());
    let tap = Tap {
        inner: io,
        observed: observed.clone(),
        changed: changed.clone(),
    };
    let work = async {
        let (client, mut connection) = match h2::client::Builder::new()
            .enable_push(false)
            .handshake::<_, Bytes>(tap)
            .await
        {
            Ok(pair) => pair,
            Err(_) => return,
        };
        let mut ping = connection.ping_pong().expect("the first ping_pong");
        // The tap learns of the server's close only from a read. The connection future can end without one (a write
        // that meets the server's reset before the read side is polled again): then it is the close. Once
        // the step has its answer (`settled`), the connection's end changes nothing.
        let (ended, woken) = (observed.clone(), changed.clone());
        tokio::spawn(async move {
            let end = connection.await;
            let mut observed = ended.lock().unwrap();
            if !observed.closed && !observed.settled {
                observed.closed = true;
                observed.ended_unread = Some(format!("{end:?}"));
            }
            drop(observed);
            woken.notify_waiters();
        });
        let Ok(mut client) = client.ready().await else {
            return;
        };
        let (request, body) = request(step, port, scheme);
        let Ok((response, mut sending)) = client.send_request(request, body.is_none()) else {
            return;
        };
        if let Some(body) = body {
            tokio::spawn(async move {
                let mut rest = Bytes::from(body);
                while !rest.is_empty() {
                    sending.reserve_capacity(rest.len());
                    let n = match std::future::poll_fn(|cx| sending.poll_capacity(cx)).await {
                        Some(Ok(n)) => n,
                        _ => return,
                    };
                    let chunk = rest.split_to(n.min(rest.len()));
                    if sending.send_data(chunk, rest.is_empty()).is_err() {
                        return;
                    }
                }
            });
        }
        // The answer is read from the tap; draining it through the h2 crate as well returns the flow-control window,
        // so an answer longer than the initial window still arrives.
        tokio::spawn(async move {
            let Ok(response) = response.await else {
                return;
            };
            let mut body = response.into_body();
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
            }
        });
        loop {
            let notified = changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if observed.lock().unwrap().stream_done() {
                break;
            }
            notified.await;
        }
        if !observed.lock().unwrap().closed {
            let _ = tokio::time::timeout(super::STEP_TIMEOUT, ping.ping(h2::Ping::opaque())).await;
        }
    };
    let timed_out = tokio::time::timeout(timeout, work).await.is_err();
    observed.lock().unwrap().settled = true;
    if timed_out {
        return json!({ "error": "no response within the step timeout" });
    }
    if let Some(end) = &observed.lock().unwrap().ended_unread {
        eprintln!(
            "http2 step: the client connection ended before its read side saw the close: {end}"
        );
    }
    let mut result = observed.lock().unwrap().result();
    if step["frames"].as_bool() == Some(true)
        && let Value::Object(map) = &mut result
    {
        map.insert("frames".into(), json!(observed.lock().unwrap().frames));
    }
    result
}

/// The request for `step`: `:authority` from the step's own `Host` header or `localhost:<port>`, the other step headers
/// in order (names lowercased, as HTTP/2 sends them), and `content-length` for a body unless the step sets one.
fn request(step: &Value, port: u16, scheme: &str) -> (http::Request<()>, Option<Vec<u8>>) {
    let method = step["method"].as_str().unwrap_or("GET");
    let path = step["path"].as_str().expect("step.path");
    let headers = super::step_headers(step);
    let header = |name: &str| {
        headers.and_then(|h| {
            h.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str().expect("header values are strings").to_owned())
        })
    };
    let authority = header("host").unwrap_or_else(|| format!("localhost:{port}"));
    let mut builder = http::Request::builder()
        .method(method)
        .uri(format!("{scheme}://{authority}{path}"));
    for (k, v) in headers.into_iter().flatten() {
        if !k.eq_ignore_ascii_case("host") {
            builder = builder.header(k.as_str(), v.as_str().expect("header values are strings"));
        }
    }
    let body = super::body_bytes(step);
    if let Some(body) = &body
        && header("content-length").is_none()
    {
        builder = builder.header("content-length", body.len());
    }
    (builder.body(()).expect("an HTTP/2 request"), body)
}

/// A connection whose read side reports every byte the server sends to [`Observed`] before the h2 crate sees it.
struct Tap<S> {
    inner: S,
    observed: Arc<Mutex<Observed>>,
    changed: Arc<Notify>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &poll {
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                self.observed
                    .lock()
                    .unwrap()
                    .receive(&buf.filled()[before..]);
                self.changed.notify_waiters();
            }
            Poll::Ready(_) => {
                self.observed.lock().unwrap().closed = true;
                self.changed.notify_waiters();
            }
            Poll::Pending => {}
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The server's frames as received (RFC 9113 §4.1), reduced to what a step records.
#[derive(Default)]
struct Observed {
    /// Received bytes not yet forming a whole frame.
    pending: Vec<u8>,
    received_any: bool,
    /// The connection's HPACK decoding context: every header block on the connection goes through it, in order.
    decoder: Decoder,
    /// A header block still waiting for its CONTINUATION frames: its stream and fragments so far.
    block: Option<(u32, Vec<u8>)>,
    /// The stream's header blocks, decoded, in order.
    blocks: Vec<Vec<(String, String)>>,
    body: Vec<u8>,
    end_stream: bool,
    rst_stream: Option<u32>,
    /// A GOAWAY's last stream id and error code.
    goaway: Option<(u32, u32)>,
    closed: bool,
    /// How the h2 client's connection future ended when it ended before the tap read the server's close.
    ended_unread: Option<String>,
    /// The step's wait is over; what the connection does afterwards is not recorded.
    settled: bool,
    /// A frame the tap could not read (a header block HPACK could not decode).
    unreadable: Option<String>,
    /// Every frame, as [`describe`] writes it.
    frames: Vec<String>,
}

/// `loona_hpack::Decoder` with the `Default` the observer needs.
struct Decoder(loona_hpack::Decoder<'static>);

impl Default for Decoder {
    fn default() -> Self {
        Decoder(loona_hpack::Decoder::new())
    }
}

impl Observed {
    fn receive(&mut self, bytes: &[u8]) {
        self.received_any = true;
        self.pending.extend_from_slice(bytes);
        while self.pending.len() >= 9 {
            let head = &self.pending[..9];
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            if self.pending.len() < 9 + length {
                return;
            }
            let (kind, flags) = (head[3], head[4]);
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            let payload: Vec<u8> = self.pending[9..9 + length].to_vec();
            self.pending.drain(..9 + length);
            self.frames.push(describe(kind, flags, stream, &payload));
            self.frame(kind, flags, stream, &payload);
        }
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        const END_STREAM: u8 = 0x1;
        const END_HEADERS: u8 = 0x4;
        const PADDED: u8 = 0x8;
        const PRIORITY: u8 = 0x20;
        let unpadded = |payload: &[u8]| -> Vec<u8> {
            if flags & PADDED == 0 || payload.is_empty() {
                return payload.to_vec();
            }
            let pad = payload[0] as usize;
            payload[1..payload.len().saturating_sub(pad).max(1)].to_vec()
        };
        match kind {
            // DATA
            0x0 if stream == STREAM => {
                self.body.extend_from_slice(&unpadded(payload));
                self.end_stream |= flags & END_STREAM != 0;
            }
            // HEADERS
            0x1 => {
                let mut fragment = unpadded(payload);
                if flags & PRIORITY != 0 {
                    fragment.drain(..5.min(fragment.len()));
                }
                if stream == STREAM {
                    self.end_stream |= flags & END_STREAM != 0;
                }
                self.block = Some((stream, fragment));
                if flags & END_HEADERS != 0 {
                    self.end_block();
                }
            }
            // RST_STREAM
            0x3 if stream == STREAM && payload.len() >= 4 => {
                self.rst_stream = Some(u32::from_be_bytes(payload[..4].try_into().unwrap()));
            }
            // PUSH_PROMISE (push is disabled, but its block still updates the decoding context)
            0x5 => {
                let fragment = unpadded(payload);
                self.block = Some((0, fragment.get(4..).unwrap_or(&[]).to_vec()));
                if flags & END_HEADERS != 0 {
                    self.end_block();
                }
            }
            // GOAWAY
            0x7 if payload.len() >= 8 => {
                let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
                let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                self.goaway = Some((last, code));
            }
            // CONTINUATION
            0x9 => {
                if let Some((_, fragment)) = &mut self.block {
                    fragment.extend_from_slice(payload);
                }
                if flags & END_HEADERS != 0 {
                    self.end_block();
                }
            }
            _ => {}
        }
    }

    fn end_block(&mut self) {
        let Some((stream, fragment)) = self.block.take() else {
            return;
        };
        match self.decoder.0.decode(&fragment) {
            Ok(fields) if stream == STREAM => self.blocks.push(
                fields
                    .into_iter()
                    .map(|(n, v)| {
                        (
                            String::from_utf8_lossy(&n).into_owned(),
                            String::from_utf8_lossy(&v).into_owned(),
                        )
                    })
                    .collect(),
            ),
            Ok(_) => {}
            Err(e) => self.unreadable = Some(format!("HPACK: {e:?}")),
        }
    }

    /// Whether the stream's answer is complete, or will not come.
    fn stream_done(&self) -> bool {
        (self.end_stream && self.block.is_none())
            || self.rst_stream.is_some()
            || self.goaway.is_some_and(|(last, _)| last < STREAM)
            || self.closed
            || self.unreadable.is_some()
    }

    fn result(&self) -> Value {
        if !self.received_any {
            return json!({ "error": "closed", "received": "" });
        }
        let reason = |code: u32| format!("{:?}", h2::Reason::from(code));
        let status = |block: &[(String, String)]| {
            block
                .iter()
                .find(|(n, _)| n == ":status")
                .and_then(|(_, v)| v.parse::<u16>().ok())
        };
        let fields = |block: &[(String, String)]| -> Vec<Value> {
            block
                .iter()
                .filter(|(n, _)| !n.starts_with(':'))
                .map(|(n, v)| json!([n, v]))
                .collect()
        };
        let mut result = serde_json::Map::new();
        let mut blocks = self.blocks.iter().peekable();
        let mut informational = Vec::new();
        while let Some(block) = blocks.next_if(|b| status(b).is_some_and(|s| s < 200)) {
            informational.push(json!(status(block)));
        }
        if !informational.is_empty() {
            result.insert("informational".into(), json!(informational));
        }
        if let Some(block) = blocks.next() {
            result.insert("status".into(), json!(status(block)));
            result.insert("headers".into(), json!(fields(block)));
            result.insert("body".into(), json!(String::from_utf8_lossy(&self.body)));
        }
        if let Some(block) = blocks.next() {
            result.insert("trailers".into(), json!(fields(block)));
        }
        if let Some(code) = self.rst_stream {
            result.insert("rst_stream".into(), json!(reason(code)));
        }
        if let Some((last, code)) = self.goaway {
            result.insert(
                "goaway".into(),
                json!({ "error_code": reason(code), "last_stream_id": last }),
            );
        }
        if self.closed && !(self.end_stream || self.rst_stream.is_some()) {
            result.insert("closed".into(), json!(true));
        }
        if let Some(unreadable) = &self.unreadable {
            result.insert("unreadable".into(), json!(unreadable));
        }
        Value::Object(result)
    }
}

/// One frame as a `frames` line: its type, its stream (`stream=N`, left out for stream 0), its flags by name, and what
/// its payload says on the wire: SETTINGS values by RFC 9113 name, a WINDOW_UPDATE's increment, a HEADERS frame's
/// priority fields, a DATA frame's length, RST_STREAM and GOAWAY error codes, a GOAWAY's last stream and debug data.
fn describe(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> String {
    let u32_at = |i: usize| {
        payload
            .get(i..i + 4)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
            .unwrap_or(0)
    };
    let reason = |code: u32| format!("{:?}", h2::Reason::from(code));
    let (name, known): (&str, &[(u8, &str)]) = match kind {
        0x0 => ("DATA", &[(0x1, "END_STREAM"), (0x8, "PADDED")]),
        0x1 => (
            "HEADERS",
            &[
                (0x1, "END_STREAM"),
                (0x4, "END_HEADERS"),
                (0x8, "PADDED"),
                (0x20, "PRIORITY"),
            ],
        ),
        0x2 => ("PRIORITY", &[]),
        0x3 => ("RST_STREAM", &[]),
        0x4 => ("SETTINGS", &[(0x1, "ACK")]),
        0x5 => ("PUSH_PROMISE", &[(0x4, "END_HEADERS"), (0x8, "PADDED")]),
        0x6 => ("PING", &[(0x1, "ACK")]),
        0x7 => ("GOAWAY", &[]),
        0x8 => ("WINDOW_UPDATE", &[]),
        0x9 => ("CONTINUATION", &[(0x4, "END_HEADERS")]),
        _ => ("", &[]),
    };
    let mut line = if name.is_empty() {
        format!("type=0x{kind:02x}")
    } else {
        name.to_owned()
    };
    if stream != 0 {
        line.push_str(&format!(" stream={stream}"));
    }
    let mut rest = flags;
    for (bit, flag) in known {
        if flags & bit != 0 {
            line.push(' ');
            line.push_str(flag);
            rest &= !bit;
        }
    }
    if rest != 0 {
        line.push_str(&format!(" flags=0x{rest:02x}"));
    }
    let padded = flags & 0x8 != 0 && matches!(kind, 0x0 | 0x1 | 0x5);
    let pad = if padded {
        payload.first().copied().unwrap_or(0) as usize
    } else {
        0
    };
    let start = usize::from(padded);
    match kind {
        0x0 => line.push_str(&format!(
            " length={}",
            payload.len().saturating_sub(start + pad)
        )),
        0x1 if flags & 0x20 != 0 => {
            let dependency = u32_at(start);
            let weight = payload.get(start + 4).copied().unwrap_or(0) as u32 + 1;
            line.push_str(&format!(
                " depends_on={} exclusive={} weight={weight}",
                dependency & 0x7fff_ffff,
                dependency & 0x8000_0000 != 0
            ));
        }
        0x2 => {
            let dependency = u32_at(0);
            let weight = payload.get(4).copied().unwrap_or(0) as u32 + 1;
            line.push_str(&format!(
                " depends_on={} exclusive={} weight={weight}",
                dependency & 0x7fff_ffff,
                dependency & 0x8000_0000 != 0
            ));
        }
        0x3 => line.push_str(&format!(" {}", reason(u32_at(0)))),
        0x4 => {
            for entry in payload.chunks_exact(6) {
                let id = u16::from_be_bytes([entry[0], entry[1]]);
                let value = u32::from_be_bytes(entry[2..6].try_into().unwrap());
                let id = match id {
                    0x1 => "HEADER_TABLE_SIZE".to_owned(),
                    0x2 => "ENABLE_PUSH".to_owned(),
                    0x3 => "MAX_CONCURRENT_STREAMS".to_owned(),
                    0x4 => "INITIAL_WINDOW_SIZE".to_owned(),
                    0x5 => "MAX_FRAME_SIZE".to_owned(),
                    0x6 => "MAX_HEADER_LIST_SIZE".to_owned(),
                    0x8 => "ENABLE_CONNECT_PROTOCOL".to_owned(),
                    0x9 => "NO_RFC7540_PRIORITIES".to_owned(),
                    other => format!("0x{other:04x}"),
                };
                line.push_str(&format!(" {id}={value}"));
            }
        }
        0x7 => {
            line.push_str(&format!(
                " last_stream_id={} {}",
                u32_at(0) & 0x7fff_ffff,
                reason(u32_at(4))
            ));
            if payload.len() > 8 {
                line.push_str(&format!(
                    " debug={:?}",
                    String::from_utf8_lossy(&payload[8..])
                ));
            }
        }
        0x8 => line.push_str(&format!(" increment={}", u32_at(0) & 0x7fff_ffff)),
        _ => {}
    }
    line
}
