//! The HTTP capture seam: an in-process listener a scenario starts, so the requests a server sends out on its own
//! (a client's backchannel logout, an admin push to a client's management URL, an identity provider's key or JWKS
//! fetch) can be compared between the oracle and keyclaw.
//!
//! It listens on all interfaces (the oracle's container reaches it through Docker's host gateway, as the SMTP and
//! OTLP sinks), reads each request whole (the head, then the body by `Content-Length` or chunked framing) and keeps
//! its request line, its header names and values in the order received, and its body. Each request is answered with
//! the response configured for its path (`responses`, else `default`, else an empty `200`) and the connection is closed
//! after the answer; a response with `"hang": true` is never answered: the connection stays open (with the request
//! read) until the scenario ends, for a server's timeout.
#![allow(dead_code)] // the process and image harnesses include `common` without using the listener

use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long [`Capture::take`] waits for the requests it was asked for.
const WAIT: Duration = Duration::from_secs(30);

/// One configured response.
#[derive(Clone, Default)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    hang: bool,
}

#[derive(Clone, Default)]
struct Config {
    responses: HashMap<String, Response>,
    default: Option<Response>,
}

/// A running listener; dropped with the scenario.
pub struct Capture {
    pub port: u16,
    seen: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn response(spec: &Value) -> Response {
    Response {
        status: spec["status"].as_u64().unwrap_or(200) as u16,
        headers: spec["headers"].as_object().map_or_else(Vec::new, |h| {
            h.iter()
                .map(|(n, v)| (n.clone(), v.as_str().unwrap_or_default().to_owned()))
                .collect()
        }),
        body: super::body_bytes(spec).unwrap_or_default(),
        hang: spec["hang"].as_bool() == Some(true),
    }
}

impl Capture {
    /// `spec` is the scenario's `http_capture`: `true`, or `{"responses": {"<path>": <response>}, "default":
    /// <response>}` with a response `{"status", "headers", "body", "hang"}`.
    pub async fn start(spec: &Value) -> Capture {
        let config = Arc::new(Config {
            responses: spec["responses"]
                .as_object()
                .map_or_else(HashMap::new, |r| {
                    r.iter().map(|(p, v)| (p.clone(), response(v))).collect()
                }),
            default: spec.get("default").map(response),
        });
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .expect("bind the capture listener");
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (config, log) = (config.clone(), log.clone());
                tokio::spawn(async move {
                    let _ = serve(stream, &config, &log).await;
                });
            }
        });
        Capture { port, seen, task }
    }

    /// Waits for `count` requests received since the previous call (up to 30 s; fewer are answered as they are, and
    /// a surplus beyond `count` waits for the next step), and returns them in arrival order as
    /// `{"http_capture": [{"request_line", "headers": [[name, value]...], "body"}]}`.
    pub async fn take(&self, count: usize) -> Value {
        let start = Instant::now();
        while self.seen.lock().unwrap().len() < count && start.elapsed() < super::scaled(WAIT) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // A request that arrives right after the count was reached is a difference worth seeing: a short grace.
        tokio::time::sleep(super::scaled(Duration::from_millis(500))).await;
        let mut seen = self.seen.lock().unwrap();
        let at = count.min(seen.len());
        let rest = seen.split_off(at);
        let taken = std::mem::replace(&mut *seen, rest);
        json!({ "http_capture": taken })
    }
}

async fn serve(
    mut stream: TcpStream,
    config: &Config,
    log: &Mutex<Vec<Value>>,
) -> std::io::Result<()> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 || data.len() > 1 << 20 {
            return Ok(());
        }
        data.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&data[..head_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_owned(), v.trim().to_owned()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let chunked =
        header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length: usize = header("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut rest = data[head_end..].to_vec();
    let body = if chunked {
        loop {
            if let Some(body) = dechunk(&rest) {
                break body;
            }
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break rest.clone();
            }
            rest.extend_from_slice(&buf[..n]);
        }
    } else {
        while rest.len() < length {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&buf[..n]);
        }
        rest.truncate(length);
        rest
    };
    let path = request_line
        .split(' ')
        .nth(1)
        .and_then(|t| t.split('?').next())
        .unwrap_or_default()
        .to_owned();
    log.lock().unwrap().push(json!({
        "request_line": request_line,
        "headers": headers.iter().map(|(n, v)| json!([n, v])).collect::<Vec<_>>(),
        "body": String::from_utf8_lossy(&body),
    }));
    let answer = config
        .responses
        .get(&path)
        .or(config.default.as_ref())
        .cloned()
        .unwrap_or(Response {
            status: 200,
            ..Response::default()
        });
    if answer.hang {
        // Keep the connection open until the listener's task is aborted with the scenario.
        loop {
            if stream.read(&mut buf).await? == 0 {
                return Ok(());
            }
        }
    }
    let mut out = format!("HTTP/1.1 {} {}\r\n", answer.status, reason(answer.status)).into_bytes();
    for (n, v) in &answer.headers {
        out.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            answer.body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&answer.body);
    stream.write_all(&out).await?;
    stream.shutdown().await
}

/// The body of a complete chunked message, or `None` while more is to come.
fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let eol = data.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&data[..eol]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        data = &data[eol + 2..];
        if size == 0 {
            return Some(body);
        }
        if data.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}
