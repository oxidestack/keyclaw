//! the client against a scripted in-process server. The byte vectors are what the oracle's Angus Mail
//! 2.0.4 sent to a scripted server on 2026-11-06 (user `smtp-user`, password `sekret`, local host name
//! `8f29428bf208`, server host `host.docker.internal`).

use super::*;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::thread::JoinHandle;
use std::time::Instant;

/// The server's end: plain, or TLS once the script upgrades it (or from the start).
enum Wire {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
    Gone,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.read(buf),
            Wire::Tls(s) => s.read(buf),
            Wire::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.write(buf),
            Wire::Tls(s) => s.write(buf),
            Wire::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Wire::Plain(s) => s.flush(),
            Wire::Tls(s) => s.flush(),
            Wire::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

const CERT: &str = include_str!("../../tls/test-cert.pem");
const KEY: &str = include_str!("../../tls/test-key.pem");
/// A certificate that did not sign the server's (the OTLP test CA).
const OTHER_CA: &str = include_str!("../../../tests/fixtures/otlp/ca.pem");

fn server_tls(tcp: TcpStream) -> Wire {
    use rustls::pki_types::pem::PemObject;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()],
        rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap(),
    )
    .unwrap();
    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    Wire::Tls(Box::new(rustls::StreamOwned::new(connection, tcp)))
}

/// The client's TLS parameters as `email::tls` builds them: the outgoing trust store's configuration, here holding
/// `ca_pem` as its only anchor.
fn client_tls(ca_pem: &str, name: &str, any_hostname: bool) -> Tls {
    use rustls::pki_types::pem::PemObject;
    let trust = crate::outgoing::Trust {
        certificates: vec![
            rustls::pki_types::CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap(),
        ],
        any_hostname,
        policy: Default::default(),
    };
    Tls {
        config: trust.client_config().unwrap(),
        name: name.to_owned(),
    }
}

/// The server side of a scripted conversation.
struct Peer {
    reader: BufReader<Wire>,
}

impl Peer {
    fn say(&mut self, text: &str) {
        self.reader.get_mut().write_all(text.as_bytes()).unwrap();
        self.reader.get_mut().flush().unwrap();
    }

    fn hear(&mut self) -> String {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        line.trim_end_matches(['\r', '\n']).to_owned()
    }

    /// The TLS handshake as the server, after a `220` to `STARTTLS`.
    fn upgrade(&mut self) {
        let Wire::Plain(tcp) = std::mem::replace(self.reader.get_mut(), Wire::Gone) else {
            panic!("already encrypted");
        };
        *self.reader.get_mut() = server_tls(tcp);
    }
}

fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> (u16, JoinHandle<()>) {
    serve_with(false, script)
}

fn serve_with(
    tls_first: bool,
    script: impl FnOnce(&mut Peer) + Send + 'static,
) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let wire = if tls_first {
            server_tls(stream)
        } else {
            Wire::Plain(stream)
        };
        let mut peer = Peer {
            reader: BufReader::new(wire),
        };
        script(&mut peer);
    });
    (port, handle)
}

fn connect(port: u16, timeouts: Timeouts) -> Result<Connection, Error> {
    connect_tls(port, timeouts, None, false)
}

fn connect_tls(
    port: u16,
    timeouts: Timeouts,
    tls: Option<&Tls>,
    implicit: bool,
) -> Result<Connection, Error> {
    Connection::connect(
        &[SocketAddr::from(([127, 0, 0, 1], port))],
        "host.docker.internal",
        timeouts,
        "8f29428bf208",
        tls,
        implicit,
    )
}

fn seconds() -> Timeouts {
    Timeouts {
        connect: Some(Duration::from_secs(5)),
        read: Some(Duration::from_secs(5)),
        write: Some(Duration::from_secs(5)),
    }
}

#[test]
fn helo_follows_a_refused_ehlo() {
    let (port, server) = serve(|p| {
        p.say("220 probe ESMTP\r\n");
        assert_eq!(p.hear(), "EHLO 8f29428bf208");
        p.say("502 5.5.1 EHLO not implemented\r\n");
        assert_eq!(p.hear(), "HELO 8f29428bf208");
        p.say("250 probe\r\n");
        assert_eq!(p.hear(), "MAIL FROM:<a@example.org>");
        p.say("250 ok\r\n");
        assert_eq!(p.hear(), "QUIT");
        p.say("221 bye\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    assert!(!conn.supports("8BITMIME") && !conn.offers_auth(&PASSWORD_MECHANISMS));
    conn.command("MAIL FROM:<a@example.org>").unwrap();
    conn.quit().unwrap();
    server.join().unwrap();
}

#[test]
fn a_refused_helo_after_a_refused_ehlo_fails() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n");
        p.hear();
        p.say("500 no\r\n");
        p.hear();
        p.say("503 no\r\n");
    });
    let error = connect(port, seconds()).err().unwrap();
    assert_eq!(error.to_string(), "permanent error (503): no");
    server.join().unwrap();
}

#[test]
fn the_extensions_of_a_multi_line_ehlo_are_read() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n");
        p.hear();
        p.say(
            "250-probe\r\n250-8bitmime\r\n250-SMTPUTF8\r\n250-AUTH PLAIN login\r\n250 STARTTLS\r\n",
        );
    });
    let conn = connect(port, seconds()).unwrap();
    assert!(conn.supports("SMTPUTF8") && conn.supports("8BITMIME") && conn.supports("STARTTLS"));
    assert!(conn.offers_auth(&[Mechanism::Login]) && !conn.offers_auth(&[Mechanism::Ntlm]));
    drop(conn);
    server.join().unwrap();
}

/// The error is a socket timeout (not a reset, a broken pipe or an EOF).
fn is_timeout(error: &Error) -> bool {
    matches!(error, Error::Network(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock))
}

/// A server that never answers: the read timeout ends the wait, the (long) write timeout plays no part.
#[test]
fn the_read_timeout_is_its_own() {
    // The server keeps the socket open until the client is done (capped), so only the client's own timeout can end
    // the wait: the error kind says which timeout fired, and the bound is loose enough for a loaded host.
    let (done, release) = std::sync::mpsc::channel::<()>();
    let (port, server) = serve(move |p| {
        p.say("220 probe\r\n");
        p.hear();
        let _ = release.recv_timeout(Duration::from_secs(30));
    });
    let started = Instant::now();
    let error = connect(
        port,
        Timeouts {
            connect: None,
            read: Some(Duration::from_millis(300)),
            write: Some(Duration::from_secs(60)),
        },
    )
    .err()
    .unwrap();
    assert!(is_timeout(&error), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
    done.send(()).unwrap();
    server.join().unwrap();
}

/// A server that stops reading: the write timeout ends a write that blocks, the (long) read timeout plays no part.
#[test]
fn the_write_timeout_is_its_own() {
    // The server stops reading but keeps the socket open until the client is done (capped); see the read test.
    let (done, release) = std::sync::mpsc::channel::<()>();
    let (port, server) = serve(move |p| {
        p.say("220 probe\r\n250 probe\r\n");
        p.hear();
        let _ = release.recv_timeout(Duration::from_secs(30));
    });
    let mut conn = connect(
        port,
        Timeouts {
            connect: None,
            read: Some(Duration::from_secs(60)),
            write: Some(Duration::from_millis(300)),
        },
    )
    .unwrap();
    let started = Instant::now();
    let error = conn.message(&vec![b'x'; 64 * 1024 * 1024]).err().unwrap();
    assert!(is_timeout(&error), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
    done.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn login_is_the_bare_command_and_two_lines() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH LOGIN PLAIN\r\n");
        p.hear();
        assert_eq!(p.hear(), "AUTH LOGIN");
        p.say("334 VXNlcm5hbWU6\r\n");
        assert_eq!(p.hear(), "c210cC11c2Vy");
        p.say("334 UGFzc3dvcmQ6\r\n");
        assert_eq!(p.hear(), "c210cC1zZWNyZXQ=");
        p.say("235 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.auth(&PASSWORD_MECHANISMS, "smtp-user", "smtp-secret")
        .unwrap();
    server.join().unwrap();
}

/// Angus's `AUTH PLAIN <b64>` carries the user as authorization identity too.
#[test]
fn plain_carries_the_user_as_authorization_identity() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH PLAIN\r\n");
        p.hear();
        assert_eq!(p.hear(), "AUTH PLAIN c210cC11c2VyAHNtdHAtdXNlcgBzZWtyZXQ=");
        p.say("235 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.auth(&PASSWORD_MECHANISMS, "smtp-user", "sekret")
        .unwrap();
    server.join().unwrap();
}

#[test]
fn a_failed_mechanism_gives_way_to_the_next() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH PLAIN LOGIN\r\n");
        p.hear();
        assert_eq!(p.hear(), "AUTH LOGIN");
        p.say("504 5.5.4 no\r\n");
        assert!(p.hear().starts_with("AUTH PLAIN "));
        p.say("235 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.auth(&PASSWORD_MECHANISMS, "u", "p").unwrap();
    server.join().unwrap();
}

#[test]
fn no_offered_mechanism_is_a_client_error() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH CRAM-MD5\r\n");
        p.hear();
    });
    let mut conn = connect(port, seconds()).unwrap();
    let error = conn.auth(&PASSWORD_MECHANISMS, "u", "p").unwrap_err();
    assert!(matches!(error, Error::Client(_)));
    server.join().unwrap();
}

/// The digest of the oracle's capture (RFC 2831 `md5-sess`, `qop=auth`).
#[test]
fn the_digest_matches_the_oracles() {
    let args = (
        "smtp-user",
        "sekret",
        "probe",
        "OA6MG9tEQGm2hh",
        "6IkoCg7c3aG//4Mq2urUfNGIqtVLyt20rgwsoisUuM8=",
        "smtp/host.docker.internal",
    );
    let client = digest::response(args.0, args.1, args.2, args.3, args.4, args.5, true);
    assert_eq!(client, "32a65809ed31fb0a1a9dad3883164458");
    let server = digest::response(args.0, args.1, args.2, args.3, args.4, args.5, false);
    assert_eq!(server, "1de38383a215054460f6bd76146606ec");
}

#[test]
fn digest_md5_runs_the_whole_exchange() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH DIGEST-MD5\r\n");
        p.hear();
        assert_eq!(p.hear(), "AUTH DIGEST-MD5");
        let challenge =
            r#"realm="probe",nonce="OA6MG9tEQGm2hh",qop="auth",charset=utf-8,algorithm=md5-sess"#;
        p.say(&format!("334 {}\r\n", B64.encode(challenge)));
        let answer = String::from_utf8(B64.decode(p.hear()).unwrap()).unwrap();
        let fields = digest::parse_challenge(&answer);
        let get = |k: &str| fields.iter().find(|(n, _)| n == k).unwrap().1.clone();
        assert_eq!(get("username"), "smtp-user");
        assert_eq!(get("realm"), "probe");
        assert_eq!(get("qop"), "auth");
        assert_eq!(get("nc"), "00000001");
        assert_eq!(get("digest-uri"), "smtp/host.docker.internal");
        assert_eq!(get("charset"), "utf-8");
        assert_eq!(B64.decode(get("cnonce")).unwrap().len(), 32);
        assert_eq!(
            get("response"),
            digest::response(
                "smtp-user",
                "sekret",
                "probe",
                "OA6MG9tEQGm2hh",
                &get("cnonce"),
                &get("digest-uri"),
                true
            )
        );
        let rspauth = digest::response(
            "smtp-user",
            "sekret",
            "probe",
            "OA6MG9tEQGm2hh",
            &get("cnonce"),
            &get("digest-uri"),
            false,
        );
        p.say(&format!(
            "334 {}\r\n",
            B64.encode(format!("rspauth={rspauth}"))
        ));
        assert_eq!(p.hear(), "");
        p.say("235 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.auth(&PASSWORD_MECHANISMS, "smtp-user", "sekret")
        .unwrap();
    server.join().unwrap();
}

#[test]
fn digest_md5_without_a_realm_uses_the_host_and_no_charset() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH DIGEST-MD5\r\n");
        p.hear();
        p.hear();
        p.say(&format!(
            "334 {}\r\n",
            B64.encode(r#"nonce="n1",qop="auth",algorithm=md5-sess"#)
        ));
        let answer = String::from_utf8(B64.decode(p.hear()).unwrap()).unwrap();
        assert!(answer.starts_with(r#"username="u",realm="host.docker.internal",qop=auth,nc=00000001,nonce="n1",cnonce=""#), "{answer}");
        assert!(!answer.contains("charset"));
        p.say("535 5.7.8 no\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    assert!(conn.auth(&PASSWORD_MECHANISMS, "u", "p").is_err());
    server.join().unwrap();
}

fn type2(flags: u32, challenge: &str) -> Vec<u8> {
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&2u32.to_le_bytes());
    m.extend_from_slice(&[0, 0, 0, 0, 48, 0, 0, 0]);
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&hex::decode(challenge).unwrap());
    m.extend_from_slice(&[0; 16]);
    m
}

#[test]
fn ntlm_type1_matches_the_oracles() {
    assert_eq!(
        hex::encode(ntlm::type1("8f29428bf208").bytes),
        "4e544c4d535350000100000003a20800000000002c0000000c000c0020000000386632393432386266323038"
    );
}

/// The server's flags lack NTLM2 key: the LM and NT responses are NTLMv1 (Angus's capture, challenge
/// `0123456789abcdef`).
#[test]
fn ntlm_v1_type3_matches_the_oracles() {
    let type1 = ntlm::type1("8f29428bf208");
    let type3 = ntlm::type3(
        &type1,
        &type2(0x0002_8201, "0123456789abcdef"),
        "smtp-user",
        "sekret",
        "8f29428bf208",
        [0; 8],
        0,
    )
    .unwrap();
    assert_eq!(
        hex::encode(type3),
        "4e544c4d5353500003000000180018006a0000001800180082000000000000004000000012001200400000001800180052000000000000009a0000000182000073006d00740070002d007500730065007200380066003200390034003200380062006600320030003800bd3e7cb6068155f8996374d41b378fef5f3231384d879388fe84c0f0dc1ca35d473c3ae55aedfcb076d5ba78b1a67f42"
    );
}

/// NTLM2 key negotiated: LMv2 and NTLMv2 with the oracle's cnonce and timestamp.
#[test]
fn ntlm_v2_type3_matches_the_oracles() {
    let type1 = ntlm::type1("8f29428bf208");
    let timestamp =
        u64::from_le_bytes(hex::decode("b0f6d2b1686edd01").unwrap().try_into().unwrap());
    let cnonce: [u8; 8] = hex::decode("f9d2379d98bd71de").unwrap().try_into().unwrap();
    let type3 = ntlm::type3(
        &type1,
        &type2(0x0008_8205, "0123456789abcdef"),
        "smtp-user",
        "sekret",
        "8f29428bf208",
        cnonce,
        timestamp,
    )
    .unwrap();
    assert_eq!(
        hex::encode(type3),
        "4e544c4d5353500003000000180018006a000000300030008200000000000000400000001200120040000000180018005200000000000000b20000000182080073006d00740070002d007500730065007200380066003200390034003200380062006600320030003800f081f4bbe952c5fb541848bcd588632bf9d2379d98bd71de0fa62b9bc491f93c2936daba962b501d0101000000000000b0f6d2b1686edd01f9d2379d98bd71de0000000000000000"
    );
}

#[test]
fn ntlm_runs_the_whole_exchange() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 AUTH NTLM\r\n");
        p.hear();
        let first = p.hear();
        let initial = first.strip_prefix("AUTH NTLM ").unwrap();
        assert_eq!(B64.decode(initial).unwrap()[..12], *b"NTLMSSP\0\x01\0\0\0");
        p.say(&format!(
            "334 {}\r\n",
            B64.encode(type2(0x0008_8205, "0123456789abcdef"))
        ));
        let third = B64.decode(p.hear()).unwrap();
        assert_eq!(third[..12], *b"NTLMSSP\0\x03\0\0\0");
        p.say("235 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.auth(&PASSWORD_MECHANISMS, "smtp-user", "sekret")
        .unwrap();
    server.join().unwrap();
}

#[test]
fn the_message_is_dot_stuffed_and_ended() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250 probe\r\n");
        p.hear();
        let mut seen = Vec::new();
        loop {
            let line = p.hear();
            if line == "." {
                break;
            }
            seen.push(line);
        }
        assert_eq!(seen, ["a", "..b", "...", "c"]);
        p.say("250 ok\r\n");
    });
    let mut conn = connect(port, seconds()).unwrap();
    conn.message(b"a\r\n.b\r\n..\r\nc").unwrap();
    server.join().unwrap();
}

#[test]
fn a_connect_failure_keeps_the_socket_error() {
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let error = connect(closed, seconds()).err().unwrap();
    assert_eq!(
        error.connect_error().unwrap().kind(),
        io::ErrorKind::ConnectionRefused
    );
}

/// `ssl=true`: the handshake first, then the greeting inside TLS.
#[test]
fn implicit_tls_greets_inside_the_tunnel() {
    let (port, server) = serve_with(true, |p| {
        p.say("220 probe\r\n250-probe\r\n250 8BITMIME\r\n");
        assert_eq!(p.hear(), "EHLO 8f29428bf208");
        assert_eq!(p.hear(), "NOOP");
        p.say("250 ok\r\n");
    });
    let tls = client_tls(CERT, "localhost", false);
    let mut conn = connect_tls(port, seconds(), Some(&tls), true).unwrap();
    assert!(conn.is_encrypted() && conn.supports("8BITMIME"));
    conn.command("NOOP").unwrap();
    server.join().unwrap();
}

/// `ssl=false, starttls=true`: `STARTTLS`, the handshake, then `EHLO` again; the extensions are the new answer's.
#[test]
fn starttls_upgrades_and_says_ehlo_again() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 STARTTLS\r\n");
        assert_eq!(p.hear(), "EHLO 8f29428bf208");
        assert_eq!(p.hear(), "STARTTLS");
        p.say("220 2.0.0 Ready to start TLS\r\n");
        p.upgrade();
        assert_eq!(p.hear(), "EHLO 8f29428bf208");
        p.say("250-probe\r\n250-SMTPUTF8\r\n250 AUTH PLAIN\r\n");
        assert_eq!(p.hear(), "NOOP");
        p.say("250 ok\r\n");
    });
    let tls = client_tls(CERT, "localhost", false);
    let mut conn = connect_tls(port, seconds(), Some(&tls), false).unwrap();
    assert!(!conn.is_encrypted() && conn.supports("STARTTLS"));
    conn.starttls(&tls).unwrap();
    assert!(conn.is_encrypted());
    assert!(!conn.supports("STARTTLS") && conn.supports("SMTPUTF8"));
    assert!(conn.offers_auth(&[Mechanism::Plain]));
    conn.command("NOOP").unwrap();
    server.join().unwrap();
}

#[test]
fn a_refused_starttls_is_the_servers_error() {
    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 STARTTLS\r\n");
        p.hear();
        p.hear();
        p.say("454 4.7.0 TLS not available\r\n");
    });
    let tls = client_tls(CERT, "localhost", false);
    let mut conn = connect_tls(port, seconds(), Some(&tls), false).unwrap();
    let error = conn.starttls(&tls).unwrap_err();
    assert_eq!(
        error.to_string(),
        "transient error (454): 4.7.0 TLS not available"
    );
    server.join().unwrap();
}

/// A server certificate the trust store does not cover fails the handshake, implicit or after `STARTTLS`.
#[test]
fn an_untrusted_certificate_fails_the_handshake() {
    let (port, server) = serve_with(true, |p| {
        let mut line = String::new();
        let _ = p.reader.read_line(&mut line);
    });
    let tls = client_tls(OTHER_CA, "localhost", false);
    let error = connect_tls(port, seconds(), Some(&tls), true)
        .err()
        .unwrap();
    assert!(matches!(error, Error::Tls(_)), "{error}");
    assert!(error.to_string().starts_with("TLS error: "), "{error}");
    server.join().unwrap();

    let (port, server) = serve(|p| {
        p.say("220 probe\r\n250-probe\r\n250 STARTTLS\r\n");
        p.hear();
        p.hear();
        p.say("220 go\r\n");
        p.upgrade();
        let mut line = String::new();
        let _ = p.reader.read_line(&mut line);
    });
    let mut conn = connect_tls(port, seconds(), Some(&tls), false).unwrap();
    let error = conn.starttls(&tls).unwrap_err();
    assert!(matches!(error, Error::Tls(_)), "{error}");
    server.join().unwrap();
}

/// The certificate is checked against the host name unless `tls-hostname-verifier=ANY`.
#[test]
fn the_host_name_is_checked_unless_any() {
    for (any, ok) in [(false, false), (true, true)] {
        let (port, server) = serve_with(true, |p| {
            let mut line = String::new();
            let _ = p.reader.read_line(&mut line);
            p.say("");
        });
        // Unblock the server's read when the handshake succeeds and the client greets nothing.
        let tls = client_tls(CERT, "other.example", any);
        let result = connect_tls(
            port,
            Timeouts {
                connect: None,
                read: Some(Duration::from_millis(300)),
                write: None,
            },
            Some(&tls),
            true,
        );
        match (ok, result) {
            (false, Err(Error::Tls(_))) => {}
            // Past the handshake: the silent server times the greeting out.
            (true, Err(Error::Greeting(e))) if matches!(*e, Error::Network(_)) => {}
            (_, other) => panic!("any={any}: {:?}", other.err().map(|e| e.to_string())),
        }
        let _ = server.join();
    }
}
