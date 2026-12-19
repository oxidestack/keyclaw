//! The SMTP client of the email sender (replacing lettre's `SmtpConnection`): the
//! conversation of Angus Mail 2.0.4's `SMTPTransport` as the oracle (26.5.3) holds it, checked on the oracle with a
//! scripted server (2026-11-06):
//!
//! - `EHLO <local host name>`; a server that refuses it gets `HELO <local host name>` and the conversation goes on
//!   without extensions;
//! - `timeout` (read) and `writeTimeout` (write) are separate socket timeouts, as `mail.smtp.timeout` and
//!   `mail.smtp.writetimeout`;
//! - authentication with the mechanisms the server offers, in Angus's order `LOGIN`, `PLAIN`, `DIGEST-MD5`, `NTLM`
//!   (`XOAUTH2` only where the caller names it): `AUTH LOGIN` then user and password as base64 lines, `AUTH PLAIN
//!   <base64 of user NUL user NUL password>` (the authorization identity is the user), DIGEST-MD5 with
//!   `digest-uri="smtp/<host>"` and the realm of the challenge (the host without one), NTLM as jcifs computes it
//!   (NTLMv1 or NTLMv2 depending on the type 2 flags; no domain).
//!
//! Blocking, one connection per message, on rustls with the outgoing trust store.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use md5::{Digest, Md5};
use rustls::pki_types::ServerName;

/// Why a step of the conversation failed.
#[derive(Debug)]
pub enum Error {
    /// The socket did not connect.
    Connect(io::Error),
    /// A read or write on the open connection failed (a timeout included).
    Network(io::Error),
    /// The TLS handshake failed (told apart so the caller can word it as JSSE does).
    Tls(TlsFault),
    /// The server answered with something that is not an SMTP reply.
    Response(String),
    /// A 5xx reply (the code, its text, the reply as the server sent it: [`Response::raw`]).
    Permanent(u16, String, String),
    /// A 4xx reply (as [`Error::Permanent`]).
    Transient(u16, String, String),
    /// A reply the exchange did not accept as it was (a code other than the one the step needs); the
    /// code and the reply as the server sent it.
    Reply(u16, String),
    /// The server closed the connection while a reply was awaited.
    Eof,
    /// A line that is not an SMTP reply, as received.
    Invalid(String),
    /// The failure came while the greeting was read (`Got bad greeting from SMTP host`), not later.
    Greeting(Box<Error>),
    /// The client refused to go on (no usable mechanism, a bad challenge).
    Client(String),
}

impl Error {
    /// What Angus Mail's `lastServerResponse` holds after this failure, when the server (not the client) caused it: the
    /// reply as sent, lines joined and ended by a newline, a line that is no reply as received (also ended by one),
    /// `[EOF]` for a closed connection. The reply code is -1 for the last two, as in `SMTPTransport.readServerResponse`.
    pub fn server_response(&self) -> Option<(i32, String)> {
        match self {
            Error::Permanent(code, _, raw)
            | Error::Transient(code, _, raw)
            | Error::Reply(code, raw) => Some((i32::from(*code), format!("{raw}\n"))),
            Error::Eof => Some((-1, "[EOF]".to_owned())),
            Error::Greeting(e) => e.server_response(),
            Error::Invalid(raw) => Some((-1, format!("{raw}\n"))),
            _ => None,
        }
    }

    /// The socket error of a connect that failed, for the caller's `MailConnectException` text.
    pub fn connect_error(&self) -> Option<&io::Error> {
        match self {
            Error::Connect(e) => Some(e),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(e) => write!(f, "Connection error: {e}"),
            Error::Network(e) => write!(f, "network error: {e}"),
            Error::Tls(e) => write!(f, "TLS error: {e}"),
            Error::Response(e) => write!(f, "response error: {e}"),
            Error::Permanent(code, text, _) => write!(f, "permanent error ({code}): {text}"),
            Error::Transient(code, text, _) => write!(f, "transient error ({code}): {text}"),
            Error::Reply(code, raw) => write!(f, "unexpected reply ({code}): {raw}"),
            Error::Eof => write!(f, "response error: incomplete response"),
            Error::Greeting(e) => write!(f, "{e}"),
            Error::Invalid(raw) => write!(f, "response error: invalid reply line {raw:?}"),
            Error::Client(e) => write!(f, "client error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// What went wrong in a TLS handshake, as far as Angus Mail's JSSE words it differently.
#[derive(Debug)]
pub enum TlsFault {
    /// The server's certificate was refused (rustls's verdict).
    Certificate(rustls::CertificateError),
    /// The peer answered with something that is not TLS (`Unsupported or unrecognized SSL message`).
    NotTls,
    /// The peer closed the connection during the handshake (`Remote host terminated the handshake`).
    Terminated,
    /// Any other failure, as rustls words it.
    Other(String),
}

impl std::fmt::Display for TlsFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsFault::Certificate(e) => write!(f, "invalid peer certificate: {e:?}"),
            TlsFault::NotTls => write!(f, "the peer did not answer with TLS"),
            TlsFault::Terminated => {
                write!(f, "the peer closed the connection during the handshake")
            }
            TlsFault::Other(e) => write!(f, "{e}"),
        }
    }
}

impl TlsFault {
    /// Reads a handshake's `io::Error`, whose inner error is rustls's own.
    fn from_io(e: &io::Error) -> TlsFault {
        match e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            // The outgoing trust store's own host name check reports a mismatch as a typed `Other` error.
            Some(e) if crate::outgoing::PeerUnverified::is_in(e) => {
                TlsFault::Certificate(rustls::CertificateError::NotValidForName)
            }
            Some(rustls::Error::InvalidCertificate(c)) => TlsFault::Certificate(c.clone()),
            Some(rustls::Error::InvalidMessage(_)) => TlsFault::NotTls,
            Some(other) => TlsFault::Other(other.to_string()),
            None if e.kind() == io::ErrorKind::UnexpectedEof => TlsFault::Terminated,
            None => TlsFault::Other(e.to_string()),
        }
    }
}

/// One server reply: the code and the text of each line.
#[derive(Debug, Clone)]
pub struct Response {
    pub code: u16,
    pub lines: Vec<String>,
    /// The reply's lines as received (code and separator included), joined by `\n`.
    pub raw: String,
}

impl Response {
    fn text(&self) -> String {
        self.lines.join(" ")
    }
}

/// How a connection reaches TLS: the client configuration and the name the certificate is checked against.
pub struct Tls {
    pub config: Arc<rustls::ClientConfig>,
    pub name: String,
}

/// The socket timeouts (`None` is none).
#[derive(Clone, Copy, Default)]
pub struct Timeouts {
    pub connect: Option<Duration>,
    pub read: Option<Duration>,
    pub write: Option<Duration>,
}

/// An authentication mechanism, in the order Angus tries them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mechanism {
    Login,
    Plain,
    DigestMd5,
    Ntlm,
    Xoauth2,
}

impl Mechanism {
    fn name(self) -> &'static str {
        match self {
            Mechanism::Login => "LOGIN",
            Mechanism::Plain => "PLAIN",
            Mechanism::DigestMd5 => "DIGEST-MD5",
            Mechanism::Ntlm => "NTLM",
            Mechanism::Xoauth2 => "XOAUTH2",
        }
    }
}

/// `mail.smtp.auth.mechanisms` unset (without `XOAUTH2`, which needs an OAuth token rather than a password).
pub const PASSWORD_MECHANISMS: [Mechanism; 4] = [
    Mechanism::Login,
    Mechanism::Plain,
    Mechanism::DigestMd5,
    Mechanism::Ntlm,
];

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
    /// While the stream is being upgraded.
    Gone,
}

impl Stream {
    fn tcp(&self) -> &TcpStream {
        match self {
            Stream::Plain(s) => s,
            Stream::Tls(s) => s.get_ref(),
            Stream::Gone => unreachable!("a connection without a stream"),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            Stream::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
            Stream::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
            Stream::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

/// The local host name `EHLO`, `HELO` and the NTLM workstation field carry.
pub fn local_host_name() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

const MAX_LINE: usize = 4096;
const MAX_REPLY: usize = 65536;

/// One open SMTP connection after the greeting and the hello.
pub struct Connection {
    stream: Stream,
    pending: Vec<u8>,
    hello_name: String,
    /// The host the client dialled: the `digest-uri` and the default DIGEST-MD5 realm.
    host: String,
    features: Vec<String>,
    auth: Vec<String>,
}

impl Connection {
    /// TCP (implicit TLS when `implicit_tls`), greeting, `EHLO` with the `HELO` fallback.
    pub fn connect(
        addresses: &[SocketAddr],
        host: &str,
        timeouts: Timeouts,
        hello_name: &str,
        tls: Option<&Tls>,
        implicit_tls: bool,
    ) -> Result<Connection, Error> {
        let mut last = None;
        let mut tcp = None;
        for address in addresses {
            let attempt = match timeouts.connect {
                Some(t) => TcpStream::connect_timeout(address, t),
                None => TcpStream::connect(address),
            };
            match attempt {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let Some(tcp) = tcp else {
            return Err(Error::Connect(
                last.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
            ));
        };
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(timeouts.read)
            .map_err(Error::Network)?;
        tcp.set_write_timeout(timeouts.write)
            .map_err(Error::Network)?;
        let stream = match (implicit_tls, tls) {
            (true, Some(tls)) => upgrade(tcp, tls)?,
            _ => Stream::Plain(tcp),
        };
        let mut conn = Connection {
            stream,
            pending: Vec::new(),
            hello_name: hello_name.to_owned(),
            host: host.to_owned(),
            features: Vec::new(),
            auth: Vec::new(),
        };
        // Angus: a greeting other than `220` ends the connect (`Got bad greeting from SMTP host`).
        conn.read_response()
            .and_then(|r| expect_code(r, 220))
            .map_err(|e| Error::Greeting(Box::new(e)))?;
        conn.hello()?;
        Ok(conn)
    }

    /// `EHLO`; when the server refuses it, `HELO` (Angus's `ehlo` then `helo`), after which no extension is known.
    fn hello(&mut self) -> Result<(), Error> {
        self.features.clear();
        self.auth.clear();
        self.write_line(&format!("EHLO {}", self.hello_name))?;
        let reply = self.read_response()?;
        if reply.code == 250 {
            for line in reply.lines.iter().skip(1) {
                let upper = line.to_ascii_uppercase();
                let mut words = upper.split_whitespace();
                match words.next() {
                    Some("AUTH") => self.auth.extend(words.map(str::to_owned)),
                    // The legacy `AUTH=PLAIN LOGIN` form some servers still send next to the real one.
                    Some(w) if w.starts_with("AUTH=") => {
                        self.auth.push(w["AUTH=".len()..].to_owned());
                        self.auth.extend(words.map(str::to_owned));
                    }
                    Some(w) => self.features.push(w.to_owned()),
                    None => {}
                }
            }
            return Ok(());
        }
        self.command(&format!("HELO {}", self.hello_name))?;
        Ok(())
    }

    /// Whether the server's `EHLO` named the extension (`SMTPUTF8`, `STARTTLS`, ...).
    pub fn supports(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// Whether the server offers one of the mechanisms.
    pub fn offers_auth(&self, mechanisms: &[Mechanism]) -> bool {
        mechanisms
            .iter()
            .any(|m| self.auth.iter().any(|a| a == m.name()))
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self.stream, Stream::Tls(_))
    }

    /// `STARTTLS`, the handshake, and `EHLO` again.
    pub fn starttls(&mut self, tls: &Tls) -> Result<(), Error> {
        self.command("STARTTLS")?;
        let Stream::Plain(tcp) = std::mem::replace(&mut self.stream, Stream::Gone) else {
            return Err(Error::Client("the connection is already encrypted".into()));
        };
        self.stream = upgrade(tcp, tls)?;
        self.pending.clear();
        self.hello()
    }

    /// Sends one command line and reads the reply; 4xx and 5xx replies are errors.
    pub fn command(&mut self, line: &str) -> Result<Response, Error> {
        self.write_line(line)?;
        self.read_response()?.positive()
    }

    /// Sends one command line and reads the reply; only a reply with a code `ok` accepts is a success, any other
    /// (a 2xx or 3xx included) is the error [`failure`] makes of it, as the `SMTPTransport` commands that need an exact
    /// code (`MAIL FROM` 250, `RCPT TO` 2xx, `DATA` 354) do.
    pub fn command_expecting(
        &mut self,
        line: &str,
        ok: impl Fn(u16) -> bool,
    ) -> Result<Response, Error> {
        self.write_line(line)?;
        let reply = self.read_response()?;
        if ok(reply.code) {
            Ok(reply)
        } else {
            Err(failure(reply))
        }
    }

    /// The `DATA` content (CRLF lines, no final CRLF), dot-stuffed and ended with CRLF `.` CRLF; the reply.
    pub fn message(&mut self, data: &[u8]) -> Result<Response, Error> {
        let mut out = Vec::with_capacity(data.len() + 16);
        let mut line_start = true;
        for &b in data {
            if line_start && b == b'.' {
                out.push(b'.');
            }
            out.push(b);
            line_start = b == b'\n';
        }
        out.extend_from_slice(b"\r\n.\r\n");
        self.write_all(&out)?;
        // The end of the data is accepted with `250` only (`SMTPTransport.finishData`).
        let reply = self.read_response()?;
        if reply.code == 250 {
            Ok(reply)
        } else {
            Err(failure(reply))
        }
    }

    pub fn quit(&mut self) -> Result<Response, Error> {
        self.command("QUIT")
    }

    /// Authenticates with the first offered mechanism of `mechanisms` that the server accepts, as Angus's
    /// `authenticate` walks its mechanism list; the last failure when none does.
    pub fn auth(
        &mut self,
        mechanisms: &[Mechanism],
        user: &str,
        secret: &str,
    ) -> Result<(), Error> {
        let mut failure = None;
        for &mechanism in mechanisms {
            if !self.auth.iter().any(|a| a == mechanism.name()) {
                continue;
            }
            match self.authenticate(mechanism, user, secret) {
                Ok(()) => return Ok(()),
                Err(e @ (Error::Network(_) | Error::Tls(_))) => return Err(e),
                Err(e) => failure = Some(e),
            }
        }
        Err(failure.unwrap_or_else(|| {
            Error::Client("No compatible authentication mechanism was found".into())
        }))
    }

    fn authenticate(
        &mut self,
        mechanism: Mechanism,
        user: &str,
        secret: &str,
    ) -> Result<(), Error> {
        match mechanism {
            Mechanism::Login => {
                self.expect("AUTH LOGIN", 334)?;
                self.expect(&B64.encode(user), 334)?;
                self.expect(&B64.encode(secret), 235)
            }
            Mechanism::Plain => {
                let initial = B64.encode(format!("{user}\0{user}\0{secret}"));
                self.expect(&format!("AUTH PLAIN {initial}"), 235)
            }
            Mechanism::Xoauth2 => {
                let initial = B64.encode(format!("user={user}\x01auth=Bearer {secret}\x01\x01"));
                self.write_line(&format!("AUTH XOAUTH2 {initial}"))?;
                let reply = self.read_response()?;
                if reply.code == 334 {
                    // The error document; an empty line makes the server give the final failure.
                    self.write_line("")?;
                    let reply = self.read_response()?;
                    return Err(match reply.positive() {
                        Ok(r) => {
                            Error::Response(format!("unexpected {} after XOAUTH2 error", r.code))
                        }
                        Err(e) => e,
                    });
                }
                expect_code(reply, 235)
            }
            Mechanism::DigestMd5 => self.auth_digest_md5(user, secret),
            Mechanism::Ntlm => self.auth_ntlm(user, secret),
        }
    }

    /// RFC 2831 as Angus's `DigestMD5` does it: `qop=auth`, `nc=00000001`, a base64 `cnonce`, the realm of the
    /// challenge (its first one) or the host, `charset` echoed when the challenge named one, the empty line that
    /// answers the server's `rspauth`.
    fn auth_digest_md5(&mut self, user: &str, secret: &str) -> Result<(), Error> {
        let challenge = self.challenge("AUTH DIGEST-MD5")?;
        let fields = digest::parse_challenge(&challenge);
        let nonce = fields
            .iter()
            .find(|(k, _)| k == "nonce")
            .map(|(_, v)| v.clone())
            .ok_or_else(|| Error::Client("DIGEST-MD5 challenge without a nonce".into()))?;
        let realm = fields
            .iter()
            .find(|(k, _)| k == "realm")
            .map_or_else(|| self.host.clone(), |(_, v)| v.clone());
        let charset = fields.iter().any(|(k, _)| k == "charset");
        let mut raw = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
        let cnonce = B64.encode(raw);
        let uri = format!("smtp/{}", self.host);
        let response = digest::response(user, secret, &realm, &nonce, &cnonce, &uri, true);
        let mut text = format!(
            "username=\"{user}\",realm=\"{realm}\",qop=auth,nc=00000001,nonce=\"{nonce}\",cnonce=\"{cnonce}\",digest-uri=\"{uri}\","
        );
        if charset {
            text.push_str("charset=\"utf-8\",");
        }
        text.push_str(&format!("response={response}"));
        let reply = self.exchange(&B64.encode(text))?;
        if reply.code == 235 {
            return Ok(());
        }
        if reply.code != 334 {
            return Err(failure(reply));
        }
        // The server proves it knows the password too; a wrong `rspauth` ends the attempt.
        let proof = decode(&reply)?;
        let expected = digest::response(user, secret, &realm, &nonce, &cnonce, &uri, false);
        if proof.trim() != format!("rspauth={expected}") {
            let _ = self.write_line("*");
            let _ = self.read_response();
            return Err(Error::Client(
                "DIGEST-MD5 server authentication failed".into(),
            ));
        }
        self.expect("", 235)
    }

    /// NTLM as jcifs's messages do it, the initial response in the `AUTH` line.
    fn auth_ntlm(&mut self, user: &str, secret: &str) -> Result<(), Error> {
        let workstation = self.hello_name.clone();
        let type1 = ntlm::type1(&workstation);
        let reply = self.exchange_command(&format!("AUTH NTLM {}", B64.encode(&type1.bytes)))?;
        if reply.code != 334 {
            return Err(failure(reply));
        }
        let type2 = B64
            .decode(reply.text().trim())
            .map_err(|e| Error::Response(format!("NTLM challenge: {e}")))?;
        let mut cnonce = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut cnonce);
        let timestamp = ntlm::filetime_now();
        let type3 = ntlm::type3(
            &type1,
            &type2,
            user,
            secret,
            &workstation,
            cnonce,
            timestamp,
        )
        .ok_or_else(|| Error::Response("malformed NTLM type 2 message".into()))?;
        expect_code(self.exchange(&B64.encode(type3))?, 235)
    }

    /// `command` and, for a 334 reply, its text base64-decoded.
    fn challenge(&mut self, command: &str) -> Result<String, Error> {
        let reply = self.exchange_command(command)?;
        if reply.code != 334 {
            return Err(failure(reply));
        }
        decode(&reply)
    }

    fn exchange_command(&mut self, line: &str) -> Result<Response, Error> {
        self.write_line(line)?;
        self.read_response()?.positive()
    }

    /// A client line inside an `AUTH` exchange; a 4xx or 5xx reply is an error.
    fn exchange(&mut self, line: &str) -> Result<Response, Error> {
        self.exchange_command(line)
    }

    /// `line` answered with exactly `code`.
    fn expect(&mut self, line: &str, code: u16) -> Result<(), Error> {
        let reply = self.exchange(line)?;
        expect_code(reply, code)
    }

    fn write_line(&mut self, line: &str) -> Result<(), Error> {
        let mut bytes = Vec::with_capacity(line.len() + 2);
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        self.write_all(&bytes)
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.stream.write_all(bytes).map_err(Error::Network)?;
        self.stream.flush().map_err(Error::Network)
    }

    fn read_line(&mut self) -> Result<String, Error> {
        loop {
            if let Some(end) = self.pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                let text = String::from_utf8_lossy(&line);
                return Ok(text.trim_end_matches(['\r', '\n']).to_owned());
            }
            if self.pending.len() > MAX_LINE {
                return Err(Error::Response("SMTP response line too long".into()));
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk).map_err(Error::Network)?;
            if n == 0 {
                return Err(Error::Eof);
            }
            self.pending.extend_from_slice(&chunk[..n]);
        }
    }

    /// One reply, continuation lines (`250-`) included.
    pub fn read_response(&mut self) -> Result<Response, Error> {
        let mut lines = Vec::new();
        let mut raws: Vec<String> = Vec::new();
        let mut total = 0;
        loop {
            let line = self.read_line()?;
            total += line.len();
            if total > MAX_REPLY {
                return Err(Error::Response("SMTP response too large".into()));
            }
            let bytes = line.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                return Err(Error::Invalid(line));
            }
            let code: u16 = line[..3].parse().unwrap_or(0);
            let more = bytes.get(3) == Some(&b'-');
            lines.push(line.get(4..).unwrap_or("").to_owned());
            raws.push(line);
            if !more {
                return Ok(Response {
                    code,
                    lines,
                    raw: raws.join("\n"),
                });
            }
        }
    }
}

impl Response {
    /// 2xx and 3xx replies; 4xx and 5xx become the matching error.
    fn positive(self) -> Result<Response, Error> {
        match self.code {
            200..=399 => Ok(self),
            400..=499 => Err(Error::Transient(self.code, self.text(), self.raw)),
            _ => Err(Error::Permanent(self.code, self.text(), self.raw)),
        }
    }
}

fn expect_code(reply: Response, code: u16) -> Result<(), Error> {
    if reply.code == code {
        Ok(())
    } else {
        Err(failure(reply))
    }
}

/// A reply that was not the one the exchange needed.
fn failure(reply: Response) -> Error {
    match reply.code {
        400..=499 => Error::Transient(reply.code, reply.text(), reply.raw),
        500..=599 => Error::Permanent(reply.code, reply.text(), reply.raw),
        _ => Error::Reply(reply.code, reply.raw),
    }
}

fn decode(reply: &Response) -> Result<String, Error> {
    let bytes = B64
        .decode(reply.text().trim())
        .map_err(|e| Error::Response(format!("challenge: {e}")))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The TLS handshake over a connected socket.
fn upgrade(mut tcp: TcpStream, tls: &Tls) -> Result<Stream, Error> {
    let name = ServerName::try_from(tls.name.clone()).map_err(|e| {
        Error::Tls(TlsFault::Other(format!(
            "invalid server name {}: {e}",
            tls.name
        )))
    })?;
    let mut conn = rustls::ClientConnection::new(tls.config.clone(), name)
        .map_err(|e| Error::Tls(TlsFault::Other(e.to_string())))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                Error::Network(e)
            } else {
                Error::Tls(TlsFault::from_io(&e))
            }
        })?;
    }
    Ok(Stream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

/// RFC 2831 digest computation.
mod digest {
    use super::*;

    /// The `name=value` pairs of a challenge, quotes removed.
    pub fn parse_challenge(challenge: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut rest = challenge.trim();
        while !rest.is_empty() {
            let Some(eq) = rest.find('=') else { break };
            let key = rest[..eq].trim().to_ascii_lowercase();
            rest = &rest[eq + 1..];
            let value;
            if let Some(quoted) = rest.strip_prefix('"') {
                let end = quoted.find('"').unwrap_or(quoted.len());
                value = quoted[..end].to_owned();
                rest = quoted.get(end + 1..).unwrap_or("");
            } else {
                let end = rest.find(',').unwrap_or(rest.len());
                value = rest[..end].trim().to_owned();
                rest = &rest[end..];
            }
            rest = rest.trim_start_matches([',', ' ']);
            out.push((key, value));
        }
        out
    }

    /// `response=` (the client's, A2 `AUTHENTICATE:<uri>`) or the server's `rspauth` (A2 `:<uri>`), `qop=auth`,
    /// `nc=00000001`.
    pub fn response(
        user: &str,
        secret: &str,
        realm: &str,
        nonce: &str,
        cnonce: &str,
        uri: &str,
        client: bool,
    ) -> String {
        let mut h = Md5::new();
        h.update(format!("{user}:{realm}:{secret}"));
        let secret_hash = h.finalize();
        let mut a1 = secret_hash.to_vec();
        a1.extend_from_slice(format!(":{nonce}:{cnonce}").as_bytes());
        let ha1 = hex::encode(Md5::digest(&a1));
        let a2 = if client {
            format!("AUTHENTICATE:{uri}")
        } else {
            format!(":{uri}")
        };
        let ha2 = hex::encode(Md5::digest(a2.as_bytes()));
        hex::encode(Md5::digest(
            format!("{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}").as_bytes(),
        ))
    }
}

/// NTLM messages as the jcifs-derived `Ntlm` of Angus builds them (domain empty).
mod ntlm {
    use des::cipher::{BlockEncrypt, KeyInit as _};
    use hmac_0_13::{Hmac, KeyInit as _, Mac};
    use md4::Md4;

    use super::*;

    const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
    /// Unicode, OEM, NTLM, workstation supplied, always sign, NTLM2 key.
    const TYPE1_FLAGS: u32 = 0x0008_a203;
    const NTLM2_KEY: u32 = 0x0008_0000;

    pub struct Type1 {
        pub bytes: Vec<u8>,
        flags: u32,
    }

    fn buffer(bytes: &mut Vec<u8>, length: usize, offset: usize) {
        bytes.extend_from_slice(&(length as u16).to_le_bytes());
        bytes.extend_from_slice(&(length as u16).to_le_bytes());
        bytes.extend_from_slice(&(offset as u32).to_le_bytes());
    }

    pub fn type1(workstation: &str) -> Type1 {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&TYPE1_FLAGS.to_le_bytes());
        // Domain (empty, after the workstation), then the workstation.
        buffer(&mut bytes, 0, 32 + workstation.len());
        buffer(&mut bytes, workstation.len(), 32);
        bytes.extend_from_slice(workstation.as_bytes());
        Type1 {
            bytes,
            flags: TYPE1_FLAGS,
        }
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn md4(data: &[u8]) -> [u8; 16] {
        Md4::digest(data).into()
    }

    fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
        let mut mac = Hmac::<Md5>::new_from_slice(key).expect("HMAC takes any key length");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// A DES key from seven bytes, parity bits set.
    fn des_key(seven: &[u8]) -> [u8; 8] {
        let mut key = [0u8; 8];
        key[0] = seven[0];
        key[1] = (seven[0] << 7) | (seven[1] >> 1);
        key[2] = (seven[1] << 6) | (seven[2] >> 2);
        key[3] = (seven[2] << 5) | (seven[3] >> 3);
        key[4] = (seven[3] << 4) | (seven[4] >> 4);
        key[5] = (seven[4] << 3) | (seven[5] >> 5);
        key[6] = (seven[5] << 2) | (seven[6] >> 6);
        key[7] = seven[6] << 1;
        for b in &mut key {
            let ones = (*b >> 1).count_ones();
            *b = (*b & 0xfe) | u8::from(ones % 2 == 0);
        }
        key
    }

    fn des_encrypt(seven: &[u8], block: &[u8]) -> [u8; 8] {
        let cipher = des::Des::new_from_slice(&des_key(seven)).expect("a DES key is 8 bytes");
        let mut out = [0u8; 8];
        out.copy_from_slice(&block[..8]);
        cipher.encrypt_block((&mut out).into());
        out
    }

    /// Three DES encryptions of the 8-byte challenge under the 21-byte zero-padded hash.
    fn des_response(hash: &[u8; 16], challenge: &[u8]) -> [u8; 24] {
        let mut padded = [0u8; 21];
        padded[..16].copy_from_slice(hash);
        let mut out = [0u8; 24];
        for i in 0..3 {
            out[i * 8..i * 8 + 8]
                .copy_from_slice(&des_encrypt(&padded[i * 7..i * 7 + 7], challenge));
        }
        out
    }

    fn lm_hash(secret: &str) -> [u8; 16] {
        let mut upper = [0u8; 14];
        for (slot, b) in upper.iter_mut().zip(secret.to_uppercase().bytes()) {
            *slot = b;
        }
        let magic = b"KGS!@#$%";
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&des_encrypt(&upper[..7], magic));
        out[8..].copy_from_slice(&des_encrypt(&upper[7..], magic));
        out
    }

    /// 100 ns ticks since 1601, as the NTLMv2 blob's timestamp.
    pub fn filetime_now() -> u64 {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        (ms + 11_644_473_600_000) * 10_000
    }

    /// The type 3 message answering `type2`; `None` when `type2` is not a type 2 message.
    pub fn type3(
        type1: &Type1,
        type2: &[u8],
        user: &str,
        secret: &str,
        workstation: &str,
        cnonce: [u8; 8],
        timestamp: u64,
    ) -> Option<Vec<u8>> {
        if type2.len() < 32 || &type2[..8] != SIGNATURE || type2[8..12] != 2u32.to_le_bytes() {
            return None;
        }
        let server_flags = u32::from_le_bytes(type2[20..24].try_into().ok()?);
        let challenge = &type2[24..32];
        let flags = type1.flags & server_flags;
        let nt_hash = md4(&utf16(secret));
        let (lm, nt) = if flags & NTLM2_KEY != 0 {
            // LMv2 and NTLMv2 (no target information, as jcifs's blob has none).
            let v2 = hmac_md5(&nt_hash, &[&utf16(&user.to_uppercase())]);
            let mut blob = vec![1, 1, 0, 0, 0, 0, 0, 0];
            blob.extend_from_slice(&timestamp.to_le_bytes());
            blob.extend_from_slice(&cnonce);
            blob.extend_from_slice(&[0; 4]);
            blob.extend_from_slice(&[0; 4]);
            let mut lm = hmac_md5(&v2, &[challenge, &cnonce]).to_vec();
            lm.extend_from_slice(&cnonce);
            let mut nt = hmac_md5(&v2, &[challenge, &blob]).to_vec();
            nt.extend_from_slice(&blob);
            (lm, nt)
        } else {
            (
                des_response(&lm_hash(secret), challenge).to_vec(),
                des_response(&nt_hash, challenge).to_vec(),
            )
        };
        let user = utf16(user);
        let workstation = utf16(workstation);
        let domain_at = 64;
        let user_at = domain_at;
        let workstation_at = user_at + user.len();
        let lm_at = workstation_at + workstation.len();
        let nt_at = lm_at + lm.len();
        let key_at = nt_at + nt.len();
        let mut out = SIGNATURE.to_vec();
        out.extend_from_slice(&3u32.to_le_bytes());
        buffer(&mut out, lm.len(), lm_at);
        buffer(&mut out, nt.len(), nt_at);
        buffer(&mut out, 0, domain_at);
        buffer(&mut out, user.len(), user_at);
        buffer(&mut out, workstation.len(), workstation_at);
        buffer(&mut out, 0, key_at);
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&user);
        out.extend_from_slice(&workstation);
        out.extend_from_slice(&lm);
        out.extend_from_slice(&nt);
        Some(out)
    }
}

#[cfg(test)]
mod tests;
