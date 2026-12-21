//! The SMTP capture seam: an in-process SMTP sink a scenario starts, so the mail a server sends can be
//! compared byte for byte between the oracle and keyclaw.
//!
//! The sink answers every client the same way, so whatever differs in a capture is the client's doing: a fixed
//! greeting, an `EHLO` answer advertising `8BITMIME`, `SMTPUTF8` and `AUTH LOGIN PLAIN XOAUTH2` (the extensions whose
//! presence changes what Jakarta Mail sends), any credentials accepted, every message accepted. It records each
//! client line verbatim and the `DATA` bytes (dot-unstuffed), one capture per connection.
//!
//! # Scripted mode
//!
//! [`Sink::set_script`] replaces what the sink answers at named phases, for the connections accepted from then on
//! (the process harness's step field `smtp_script`, `tests/process.rs`). A script is a JSON object from phase to
//! reply; a phase it does not name keeps the default above, and `{}` restores the defaults.
//!
//! - Phases: `greeting` (instead of `220`), `ehlo`, `helo` (the fallback after a refused `EHLO`), `auth` (the answer
//!   to the first `AUTH` line, instead of the `334` challenge or the `235`), `auth_final` (the answer to the last
//!   credential line, instead of `235`), `mail` (`MAIL FROM`), `rcpt` (`RCPT TO`), `data` (`DATA`, instead of `354`),
//!   `message` (the answer after the message's final dot, instead of `250`), `quit`.
//! - A reply is a string, sent with `CRLF` after each of its `\n`-separated lines (so a multi-line `ehlo` is
//!   `"250-sink\n250 AUTH LOGIN"`), or one of the words `"drop"` (close the connection without answering) and
//!   `"hang"` (read what the client sends and never answer, until the client gives up).
//! - A script stays in force across connections until the next `set_script`, so a step that makes the server retry
//!   (an `HELO` after a refused `EHLO`, a second connect) meets the same script.
//!
//! # TLS mode
//!
//! Three more script keys (not phases) make the sink speak TLS, with the throwaway key and certificate of a PEM
//! fixture of `tests/fixtures/smtp-tls/` (see its README), TLS 1.3 and 1.2 on the ring provider:
//!
//! - `tls_cert`: the fixture's file name (`trusted.pem`, `untrusted.pem`, `mismatch.pem`, `expired.pem`); without it
//!   the sink speaks no TLS and the other two keys do nothing.
//! - `tls`: `"implicit"` handshakes straight after the connection is accepted (an `ssl` mail server); anything else
//!   (or nothing) is STARTTLS: the default `EHLO` answer also advertises `STARTTLS` (until the session is encrypted),
//!   the new phase `starttls` answers the command (default `220 2.0.0 Ready to start TLS`) and a `2xx` answer is
//!   followed by the handshake. Without `tls_cert` the `STARTTLS` command is refused with `454` as before, or with the
//!   `starttls` phase's reply when a script gives one.
//! - `tls_fail`: instead of the handshake after the sink's `2xx` to `STARTTLS` (or after the accept, for `implicit`),
//!   `"plain"` goes on talking plain text (a `250` line; the client's handshake reads it as a non-TLS message) and
//!   `"drop"` closes the connection. A plain-text server on an implicit-TLS port needs no key at all: a script
//!   without `tls_cert` and a client that handshakes first meets the greeting as its "TLS" answer.
#![allow(dead_code)] // the process and image harnesses include `common` without using the sink

use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// The connection under the dialogue: the plain socket, or the TLS stream over it.
trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}
type Io = BufReader<Box<dyn Conn>>;

const GREETING: &str = "220 smtp-sink ESMTP\r\n";
const EHLO_STARTTLS: &str = "250-smtp-sink\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-STARTTLS\r\n250-AUTH LOGIN PLAIN XOAUTH2\r\n250 HELP\r\n";
const EHLO: &str =
    "250-smtp-sink\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-AUTH LOGIN PLAIN XOAUTH2\r\n250 HELP\r\n";

/// One client connection: the lines it sent and the messages it transferred.
#[derive(Default, Clone)]
struct Capture {
    commands: Vec<String>,
    messages: Vec<Vec<u8>>,
    closed: bool,
}

impl Capture {
    fn to_json(&self) -> Value {
        let messages: Vec<Value> = self
            .messages
            .iter()
            .map(|m| {
                // CRLF-separated lines keep the bytes exact while staying readable; a non-UTF-8 byte is shown as U+FFFD.
                let text = String::from_utf8_lossy(m);
                let text = text.strip_suffix("\r\n").unwrap_or(&text);
                Value::Array(
                    text.split("\r\n")
                        .map(|l| Value::String(l.to_owned()))
                        .collect(),
                )
            })
            .collect();
        json!({ "commands": self.commands, "messages": messages })
    }
}

/// A running sink on every interface (a native Linux engine's host gateway is the docker bridge, not loopback); dropped with the scenario.
pub struct Sink {
    pub port: u16,
    script: Arc<Mutex<Script>>,
    captures: Arc<Mutex<Vec<Capture>>>,
    task: tokio::task::JoinHandle<()>,
}

/// The scripted replies by phase (see the header); a missing phase answers as the sink always did.
type Script = HashMap<String, String>;

/// How a scripted phase ends.
enum Scripted<'a> {
    /// No script for the phase: the default answer.
    Default,
    Reply(&'a str),
    Drop,
    Hang,
}

fn scripted<'a>(script: &'a Script, phase: &str) -> Scripted<'a> {
    match script.get(phase).map(String::as_str) {
        None => Scripted::Default,
        Some("drop") => Scripted::Drop,
        Some("hang") => Scripted::Hang,
        Some(reply) => Scripted::Reply(reply),
    }
}

/// Sends a scripted reply (`Ok(false)`: nothing was sent and the connection is to be closed; for `hang` it never
/// returns until the client closes) or, for a phase without one, `default`.
async fn answer(
    io: &mut Io,
    script: &Script,
    phase: &str,
    default: &[u8],
) -> std::io::Result<bool> {
    match scripted(script, phase) {
        Scripted::Default => io.get_mut().write_all(default).await?,
        Scripted::Reply(reply) => {
            let mut bytes = Vec::new();
            for line in reply.split('\n') {
                bytes.extend_from_slice(line.as_bytes());
                bytes.extend_from_slice(b"\r\n");
            }
            io.get_mut().write_all(&bytes).await?;
        }
        Scripted::Drop => return Ok(false),
        Scripted::Hang => {
            let mut sink = Vec::new();
            while io.read_until(b'\n', &mut sink).await? > 0 {
                sink.clear();
            }
            return Ok(false);
        }
    }
    Ok(true)
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Sink {
    pub async fn start() -> Sink {
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .expect("bind the SMTP sink");
        let port = listener.local_addr().unwrap().port();
        let captures: Arc<Mutex<Vec<Capture>>> = Arc::default();
        let shared = captures.clone();
        let script: Arc<Mutex<Script>> = Arc::default();
        let scripts = script.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let index = {
                    let mut all = shared.lock().unwrap();
                    all.push(Capture::default());
                    all.len() - 1
                };
                let shared = shared.clone();
                let script = scripts.lock().unwrap().clone();
                tokio::spawn(async move {
                    let _ = serve(stream, &shared, index, &script).await;
                    shared.lock().unwrap()[index].closed = true;
                });
            }
        });
        Sink {
            port,
            script,
            captures,
            task,
        }
    }

    /// Replaces the script (see the header) for the connections accepted from now on.
    pub fn set_script(&self, script: &Value) {
        let script: Script = script
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.as_str().expect("a reply is a string").to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        *self.script.lock().unwrap() = script;
    }

    /// Waits until `count` connections have closed (10 s at most; for `count` 0 a short grace for a stray one), then
    /// answers every capture so far as `{"mails": [...]}` and forgets them.
    pub async fn take(&self, count: usize) -> Value {
        let deadline = Instant::now()
            + if count == 0 {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(10)
            };
        loop {
            let done = {
                let all = self.captures.lock().unwrap();
                all.iter().filter(|c| c.closed).count() >= count.max(1)
                    && all.iter().all(|c| c.closed)
            };
            if done || Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let taken: Vec<Capture> = std::mem::take(&mut *self.captures.lock().unwrap());
        // A capture still open at the deadline stays open: its index is shared with the connection's task.
        json!({ "mails": taken.iter().map(Capture::to_json).collect::<Vec<_>>() })
    }
}

/// Serves one connection, then closes it gracefully: a FIN first, then whatever the client still sends is read away
/// (bounded), so the close never meets unread data in the receive buffer, which would make the kernel answer with a
/// reset instead of the end of stream the oracle's client sees.
async fn serve(
    stream: TcpStream,
    captures: &Mutex<Vec<Capture>>,
    index: usize,
    script: &Script,
) -> std::io::Result<()> {
    let mut io: Io = BufReader::new(Box::new(stream));
    let result = serve_io(&mut io, captures, index, script).await;
    let _ = io.get_mut().shutdown().await;
    let mut rest = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while matches!(io.read(&mut rest).await, Ok(n) if n > 0) {}
    })
    .await;
    result
}

async fn serve_io(
    io: &mut Io,
    captures: &Mutex<Vec<Capture>>,
    index: usize,
    script: &Script,
) -> std::io::Result<()> {
    let tls = tls_acceptor(script);
    let implicit = script.get("tls").map(String::as_str) == Some("implicit");
    if implicit && script.contains_key("tls_cert") {
        match script.get("tls_fail").map(String::as_str) {
            Some("drop") => return not_tls(io, false).await,
            Some("plain") => not_tls(io, true).await?,
            _ => {
                *io = handshake(
                    std::mem::replace(io, BufReader::new(Box::new(tokio::io::empty()))),
                    tls.as_ref().unwrap(),
                )
                .await?
            }
        }
    }
    if !answer(io, script, "greeting", GREETING.as_bytes()).await? {
        return Ok(());
    }
    let mut encrypted = implicit && tls.is_some();
    let record = |line: &[u8]| {
        captures.lock().unwrap()[index]
            .commands
            .push(String::from_utf8_lossy(line).into_owned());
    };
    let mut line = Vec::new();
    // An `AUTH` exchange still expecting this many client lines.
    let mut auth_lines = 0;
    // Answers a phase (scripted or `default`) or ends the connection when the script says so.
    macro_rules! reply {
        ($phase:expr, $default:expr) => {
            if !answer(io, script, $phase, $default).await? {
                return Ok(());
            }
        };
    }
    loop {
        line.clear();
        if io.read_until(b'\n', &mut line).await? == 0 {
            return Ok(());
        }
        let text = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(&line)
            .to_vec();
        record(&text);
        if auth_lines > 0 {
            auth_lines -= 1;
            if auth_lines > 0 {
                io.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            } else {
                reply!("auth_final", b"235 2.7.0 Accepted\r\n");
            }
            continue;
        }
        let upper = String::from_utf8_lossy(&text).to_ascii_uppercase();
        let verb = upper.split(' ').next().unwrap_or("");
        match verb {
            "EHLO" if tls.is_some() && !implicit && !encrypted => {
                reply!("ehlo", EHLO_STARTTLS.as_bytes())
            }
            "EHLO" => reply!("ehlo", EHLO.as_bytes()),
            "HELO" => reply!("helo", b"250 smtp-sink\r\n"),
            "AUTH" => {
                let scripted = script.contains_key("auth");
                let words: Vec<&str> = upper.split(' ').collect();
                match (words.get(1).copied(), words.len()) {
                    _ if scripted => reply!("auth", b""),
                    (Some("LOGIN"), 2) => {
                        auth_lines = 2;
                        io.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await?;
                    }
                    (Some("LOGIN"), _) => {
                        auth_lines = 1;
                        io.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
                    }
                    (Some("PLAIN"), 2) => {
                        auth_lines = 1;
                        io.get_mut().write_all(b"334 \r\n").await?;
                    }
                    _ => reply!("auth_final", b"235 2.7.0 Accepted\r\n"),
                }
            }
            "MAIL" => reply!("mail", b"250 2.0.0 OK\r\n"),
            "RCPT" => reply!("rcpt", b"250 2.0.0 OK\r\n"),
            "DATA" => {
                if script.contains_key("data") {
                    reply!("data", b"");
                    continue;
                }
                io.get_mut()
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await?;
                let mut message = Vec::new();
                loop {
                    line.clear();
                    if io.read_until(b'\n', &mut line).await? == 0 {
                        return Ok(());
                    }
                    if line == b".\r\n" {
                        break;
                    }
                    // RFC 5321 4.5.2: a leading dot was doubled by the client.
                    let unstuffed = if line.starts_with(b".") {
                        &line[1..]
                    } else {
                        &line[..]
                    };
                    message.extend_from_slice(unstuffed);
                }
                captures.lock().unwrap()[index].messages.push(message);
                reply!("message", b"250 2.0.0 OK\r\n");
            }
            "QUIT" => {
                reply!("quit", b"221 2.0.0 Bye\r\n");
                return Ok(());
            }
            "STARTTLS" => {
                let default: &[u8] = if tls.is_some() && !encrypted {
                    b"220 2.0.0 Ready to start TLS\r\n"
                } else {
                    b"454 4.7.0 TLS not available\r\n"
                };
                reply!("starttls", default);
                let accepted =
                    scripted_reply_is_2xx(script, "starttls", tls.is_some() && !encrypted);
                if accepted {
                    match script.get("tls_fail").map(String::as_str) {
                        Some("drop") => return not_tls(io, false).await,
                        Some("plain") => not_tls(io, true).await?,
                        _ => {
                            *io = handshake(
                                std::mem::replace(io, BufReader::new(Box::new(tokio::io::empty()))),
                                tls.as_ref().unwrap(),
                            )
                            .await?;
                            encrypted = true;
                        }
                    }
                }
            }
            _ => io.get_mut().write_all(b"250 2.0.0 OK\r\n").await?,
        }
    }
}

/// Whether the answer to `STARTTLS` was a `2xx` the sink can follow with a handshake: a scripted reply is read, the
/// default is one when the sink has a certificate.
fn scripted_reply_is_2xx(script: &Script, phase: &str, tls: bool) -> bool {
    match script.get(phase).map(String::as_str) {
        None => tls,
        Some(reply) => tls && reply.starts_with('2'),
    }
}

/// The acceptor of the script's `tls_cert` fixture (`None` without the key).
fn tls_acceptor(script: &Script) -> Option<tokio_rustls::TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let name = script.get("tls_cert")?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/smtp-tls")
        .join(name);
    let pem = std::fs::read(&path).unwrap_or_else(|e| panic!("tls_cert {}: {e}", path.display()));
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .expect("tls_cert certificates");
    let key = PrivateKeyDer::from_pem_slice(&pem).expect("tls_cert private key");
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .expect("tls_cert key pair");
    Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Where the handshake would be: reads the client's first flight (a closing socket with unread data resets the
/// connection, which a client on another OS reads as a reset instead of the end of the stream), then answers it with a
/// plain-text line (`plain`) or nothing.
async fn not_tls(io: &mut Io, plain: bool) -> std::io::Result<()> {
    let mut hello = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), io.read(&mut hello)).await;
    if plain {
        io.get_mut().write_all(b"250 2.0.0 OK\r\n").await?;
    }
    Ok(())
}

/// Runs the server side of the handshake over the connection (nothing of the client is buffered yet: it waits for the
/// answer that preceded).
async fn handshake(io: Io, acceptor: &tokio_rustls::TlsAcceptor) -> std::io::Result<Io> {
    let stream = acceptor.accept(io.into_inner()).await?;
    Ok(BufReader::new(Box::new(stream)))
}

/// A port nothing listens on at the time of the call, for steps that need an unreachable SMTP server.
pub fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
