use std::io::{Read, Write};
use std::sync::Mutex;

use super::*;
use crate::trust_anchors::tests::{TLS12, TLS13, certificates, fixture, server_config, tls_server};

const PASSWORD: &str = "the-password-of-the-database";

fn framed(seq: u8, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap().to_le_bytes();
    let mut out = vec![len[0], len[1], 0, seq];
    out.extend(payload);
    out
}

/// A server's first packet: protocol 10, the 4.1 protocol among its capabilities, TLS if `tls`.
fn greeting_of(plugin: &str, tls: bool) -> Vec<u8> {
    let mut packet = vec![10];
    packet.extend(b"8.0.36\0");
    packet.extend([1, 0, 0, 0]); // connection id
    packet.extend(&SEED[..8]); // the first part of the nonce
    packet.push(0);
    packet.extend([0x00, if tls { 0x8a } else { 0x82 }]); // CLIENT_PROTOCOL_41, CLIENT_SSL, CLIENT_SECURE_CONNECTION
    packet.extend([45, 2, 0]); // utf8mb4, autocommit
    packet.extend([0x08, 0x00]); // CLIENT_PLUGIN_AUTH
    packet.push(21);
    packet.extend([0; 10]);
    packet.extend(&SEED[8..]);
    packet.push(0);
    packet.extend(plugin.as_bytes());
    packet.push(0);
    framed(0, &packet)
}

/// A certificate for another host, signed by a CA of the trust store beside it.
const OTHER: &str = "../server-names/other.pem";

const SEED: &[u8; 20] = b"12345678123456789012";

fn greeting() -> Vec<u8> {
    greeting_of("mysql_native_password", true)
}

fn datasource(vendor: &str, port: u16, query: String) -> Datasource {
    Datasource {
        vendor: vendor.into(),
        url: format!("jdbc:{vendor}://localhost:{port}/keycloak?{query}"),
        host: "localhost".into(),
        port,
        database: "keycloak".into(),
        user: "u".into(),
        password: Some(PASSWORD.into()),
        max_lifetime: None,
        query,
    }
}

/// The URL parameters of `mode` with the trust store beside the fixture `cert`.
fn trusting(vendor: &str, mode: &str, cert: &str) -> String {
    let store = fixture(cert).with_file_name("trust.p12");
    let store = store.display();
    if vendor == "mysql" {
        format!(
            "sslMode={mode}&trustCertificateKeyStoreUrl=file:{store}&trustCertificateKeyStorePassword=password"
        )
    } else {
        format!("sslMode={mode}&trustStore=file:{store}&trustStorePassword=password")
    }
}

/// Whether the handshake with a server that presents `name` completes.
async fn takes(mode: &str, name: &str) -> bool {
    // `SSLRequest` is 32 bytes behind a packet header.
    let (port, server) = tls_server(name, greeting(), 36);
    let ds = datasource("mysql", port, trusting("mysql", mode, name));
    // The server closes after the handshake.
    assert!(open(&ds).await.is_err());
    server.join().unwrap()
}

#[tokio::test]
async fn a_server_is_checked_against_the_certificates_that_may_issue() {
    for mode in ["VERIFY_CA", "VERIFY_IDENTITY"] {
        assert!(takes(mode, "by_ca.pem").await, "{mode}");
        for name in ["by_notca.pem", "by_pinned.pem", "by_ca_expired.pem"] {
            assert!(!takes(mode, name).await, "{mode} {name}");
        }
    }
    assert!(takes("VERIFY_CA", OTHER).await);
    assert!(!takes("VERIFY_IDENTITY", OTHER).await);
}

/// One thing a scripted server does after the login request.
enum Answer {
    /// Sends the payload, then reads the client's packet.
    Say(Vec<u8>),
    /// Sends the payload to whatever the client asks from now on.
    Always(Vec<u8>),
}

/// What the client sent in one connection: every payload, decrypted, without the request for TLS.
type Sent = Vec<Vec<u8>>;

/// A server that greets with `plugin`, starts TLS with the fixture `cert` and answers the login request with
/// `answers`. It takes any number of connections (a driver looks whether the port is open, and a refusal asks for the
/// connection's number) and keeps the one that got furthest.
fn scripted(plugin: &str, cert: Option<&str>, answers: Vec<Answer>) -> (u16, Arc<Mutex<Sent>>) {
    let tls = cert.map(|name| server_config(name, name, rustls::ALL_VERSIONS));
    scripted_with(plugin, tls, answers)
}

fn scripted_with(
    plugin: &str,
    tls: Option<Arc<rustls::ServerConfig>>,
    answers: Vec<Answer>,
) -> (u16, Arc<Mutex<Sent>>) {
    trait Stream: Read + Write {}
    impl<T: Read + Write> Stream for T {}
    fn packet(stream: &mut dyn Stream) -> Option<(u8, Vec<u8>)> {
        let mut head = [0; 4];
        stream.read_exact(&mut head).ok()?;
        let mut payload = vec![0; u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize];
        stream.read_exact(&mut payload).ok()?;
        Some((head[3], payload))
    }

    let hello = greeting_of(plugin, tls.is_some());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let kept = Arc::new(Mutex::new(Sent::new()));
    let longest = Arc::clone(&kept);
    std::thread::spawn(move || {
        while let Ok((mut tcp, _)) = listener.accept() {
            let mut sent = Sent::new();
            let mut serve = || -> Option<()> {
                tcp.write_all(&hello).ok()?;
                let mut stream: Box<dyn Stream> = Box::new(tcp);
                if let Some(config) = &tls {
                    packet(&mut stream)?;
                    let session = rustls::ServerConnection::new(Arc::clone(config)).unwrap();
                    stream = Box::new(rustls::StreamOwned::new(session, stream));
                }
                let (mut seq, login) = packet(&mut stream)?;
                sent.push(login);
                for answer in &answers {
                    let (payload, forever) = match answer {
                        Answer::Say(payload) => (payload, false),
                        Answer::Always(payload) => (payload, true),
                    };
                    loop {
                        stream.write_all(&framed(seq + 1, payload)).ok()?;
                        stream.flush().ok()?;
                        let (next, request) = packet(&mut stream)?;
                        seq = next;
                        // `COM_QUIT`: the client hangs up.
                        if next == 0 && request == [1] {
                            return None;
                        }
                        sent.push(request);
                        if !forever {
                            break;
                        }
                    }
                }
                Some(())
            };
            serve();
            let mut longest = longest.lock().unwrap();
            if sent.len() > longest.len() {
                *longest = sent;
            }
        }
    });
    (port, kept)
}

fn switch_to(plugin: &str) -> Answer {
    let mut payload = vec![0xfe];
    payload.extend(plugin.as_bytes());
    payload.push(0);
    payload.extend(SEED);
    payload.push(0);
    Answer::Say(payload)
}

fn ok(info: &[u8]) -> Vec<u8> {
    let mut payload = vec![0, 0, 0, 2, 0, 0, 0];
    payload.extend(info);
    payload
}

/// What the client sent in its longest connection. The server takes one connection at a time, so once it greets this
/// one it is done with the client's.
async fn received(port: u16, kept: &Mutex<Sent>) -> Sent {
    use tokio::io::AsyncReadExt;
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tcp.read_exact(&mut [0; 4]).await.unwrap();
    kept.lock().unwrap().clone()
}

async fn refusal(ds: &Datasource) -> String {
    match open(ds).await {
        Ok(_) => panic!("the connection is open"),
        Err(Failure(lines)) => lines.join("\n"),
    }
}

/// `mysql_native_password`'s answer: `SHA-1(password) XOR SHA-1(seed || SHA-1(SHA-1(password)))`.
fn native_answer() -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let once = Sha1::digest(PASSWORD);
    let mut mask = Sha1::new();
    mask.update(SEED);
    mask.update(Sha1::digest(once));
    once.iter()
        .zip(mask.finalize())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn contains(packet: &[u8], part: &[u8]) -> bool {
    packet.windows(part.len()).any(|w| w == part)
}

#[tokio::test]
async fn a_certificate_that_is_not_trusted_is_proven_before_another_plugin_is_answered() {
    for (greets, switches) in [
        ("mysql_native_password", "mysql_clear_password"),
        ("mysql_native_password", "caching_sha2_password"),
        ("caching_sha2_password", "caching_sha2_password"),
        ("mysql_native_password", "sha256_password"),
        ("mysql_native_password", "dialog"),
        ("mysql_clear_password", "mysql_clear_password"),
    ] {
        for mode in ["verify-ca", "verify-full"] {
            let (port, sent) = scripted(
                greets,
                Some("by_stranger.pem"),
                vec![switch_to(switches), Answer::Say(vec![1, 4])],
            );
            let ds = datasource(
                "mariadb",
                port,
                trusting("mariadb", mode, "by_stranger.pem"),
            );
            let refusal = refusal(&ds).await;
            assert!(
                refusal.contains(&format!(
                    "Cannot use authentication plugin {switches} with a Self signed"
                )) || switches == "dialog",
                "{switches}: {refusal}"
            );
            let sent = received(port, &sent).await;
            assert_eq!(sent.len(), 1, "{switches}: only the login request");
            assert!(contains(&sent[0], &native_answer()), "{greets}");
        }
    }
}

#[tokio::test]
async fn a_certificate_that_is_not_trusted_is_proven_by_the_fingerprint() {
    use sha2::{Digest, Sha256};
    let leaf = &certificates("by_stranger.pem")[0];
    let proof = |leaf: &[u8], password: &str| {
        let mut proof = Sha256::new();
        proof.update(proof_hash(b"mysql_native_password", password).unwrap());
        proof.update(SEED);
        proof.update(Sha256::digest(leaf));
        let mut info = vec![65, 1];
        info.extend(
            proof
                .finalize()
                .iter()
                .flat_map(|b| format!("{b:02x}").into_bytes()),
        );
        info
    };
    let taken = |info: Vec<u8>| async move {
        let answers = vec![
            Answer::Say(ok(&info)),
            Answer::Always(vec![0xff, 1, 0, b'e']),
        ];
        let (port, sent) = scripted("mysql_native_password", Some("by_stranger.pem"), answers);
        let ds = datasource(
            "mariadb",
            port,
            trusting("mariadb", "verify-ca", "by_stranger.pem"),
        );
        let taken = !refusal(&ds).await.contains("Self signed certificates");
        // The login, then a query to a server that is proven only.
        assert_eq!(received(port, &sent).await.len(), 1 + usize::from(taken));
        taken
    };
    // The scripted server refuses the first query, so an accepted certificate fails later and with another text.
    assert!(taken(proof(leaf, PASSWORD)).await);
    assert!(!taken(Vec::new()).await);
    assert!(!taken(proof(leaf, "another")).await);
    assert!(!taken(proof(&certificates("by_ca.pem")[0], PASSWORD)).await);
}

/// Without a password there is nothing to prove a certificate by: every hash of it is known.
#[tokio::test]
async fn an_empty_password_proves_no_certificate() {
    use sha2::{Digest, Sha256};
    let mut proof = Sha256::new();
    proof.update(proof_hash(b"mysql_native_password", "").unwrap());
    proof.update(SEED);
    proof.update(Sha256::digest(&certificates("by_stranger.pem")[0]));
    let mut info = vec![65, 1];
    for byte in proof.finalize() {
        info.extend(format!("{byte:02x}").into_bytes());
    }
    for (answer, refused) in [
        (
            switch_to("mysql_native_password"),
            "Cannot use authentication plugin mysql_native_password",
        ),
        (Answer::Say(ok(&info)), "Self signed certificates"),
    ] {
        let cert = Some("by_stranger.pem");
        let (port, sent) = scripted("mysql_native_password", cert, vec![answer]);
        let query = trusting("mariadb", "verify-full", "by_stranger.pem");
        let mut ds = datasource("mariadb", port, query);
        ds.password = None;
        let refusal = refusal(&ds).await;
        assert!(refusal.contains(refused), "{refusal}");
        assert_eq!(received(port, &sent).await.len(), 1, "{refused}");
    }
}

#[tokio::test]
async fn a_trusted_server_certificate_names_the_host_before_the_login() {
    let pinned_other = "../server-names/pinned_other.pem";
    let pinned_issued = "../server-names/pinned_issued.pem";
    for (mode, cert, logs_in) in [
        ("verify-full", "pinned.pem", true),
        ("verify-full", pinned_other, false),
        ("verify-ca", pinned_other, true),
        ("verify-full", pinned_issued, false),
        ("verify-ca", pinned_issued, true),
        ("verify-full", "by_ca.pem", true),
        ("verify-full", OTHER, false),
        ("verify-ca", OTHER, true),
    ] {
        let (port, sent) = scripted(
            "mysql_native_password",
            Some(cert),
            vec![switch_to("sha256_password")],
        );
        let ds = datasource("mariadb", port, trusting("mariadb", mode, cert));
        let refusal = refusal(&ds).await;
        assert!(!refusal.contains("Self signed"), "{mode} {cert}: {refusal}");
        assert_eq!(
            !received(port, &sent).await.is_empty(),
            logs_in,
            "{mode} {cert}: {refusal}"
        );
    }
}

/// A trusted certificate is the server's only with its private key.
#[tokio::test]
async fn a_server_signs_the_handshake_with_the_key_of_its_certificate() {
    for (vendor, mode) in [("mysql", "VERIFY_IDENTITY"), ("mariadb", "verify-full")] {
        for versions in [TLS12, TLS13] {
            for (key, logs_in) in [("by_ca.pem", true), ("pinned.pem", false)] {
                let config = server_config("by_ca.pem", key, versions);
                let (port, sent) = scripted_with("mysql_native_password", Some(config), Vec::new());
                let ds = datasource(vendor, port, trusting(vendor, mode, "by_ca.pem"));
                refusal(&ds).await;
                let sent = received(port, &sent).await;
                assert_eq!(!sent.is_empty(), logs_in, "{vendor} {versions:?} {key}");
            }
        }
    }
}

/// The product probe asks the same opener.
#[tokio::test]
async fn the_product_is_asked_over_the_same_tls() {
    let (port, sent) = scripted("mysql_native_password", Some(OTHER), Vec::new());
    let ds = datasource("mysql", port, trusting("mysql", "VERIFY_IDENTITY", OTHER));
    assert!(super::super::product_of(&ds).await.is_none());
    assert!(received(port, &sent).await.is_empty());
}

/// Without TLS a password is encrypted, with a key that is given or that the URL allows asking the server for.
#[tokio::test]
async fn a_password_is_encrypted_with_a_key_the_url_allows() {
    let key_file = fixture("../server-names/rsa_public.pem");
    let key = std::fs::read(&key_file).unwrap();
    let given = format!("serverRSAPublicKeyFile={}", key_file.display());
    for (vendor, plugin, request) in [
        ("mysql", "caching_sha2_password", 2),
        ("mysql", "sha256_password", 1),
        ("mariadb", "caching_sha2_password", 2),
    ] {
        let off = if vendor == "mysql" {
            "sslMode=DISABLED"
        } else {
            "sslMode=disable"
        };
        for (query, asks) in [
            ("", None),
            ("allowPublicKeyRetrieval=true", Some(true)),
            (&*given, Some(false)),
        ] {
            let mut answers = vec![switch_to(plugin)];
            if plugin == "caching_sha2_password" {
                answers.push(Answer::Say(vec![1, 4]));
            }
            if asks == Some(true) {
                let mut payload = vec![1];
                payload.extend(&key);
                answers.push(Answer::Say(payload));
            }
            let (port, sent) = scripted("mysql_native_password", None, answers);
            let ds = datasource(vendor, port, format!("{off}&{query}"));
            let refusal = refusal(&ds).await;
            let sent = received(port, &sent).await;
            let case = format!("{vendor} {plugin} {query}: {refusal}");
            assert!(
                !sent.iter().any(|p| contains(p, PASSWORD.as_bytes())),
                "{case}"
            );
            assert_eq!(sent.contains(&vec![request]), asks == Some(true), "{case}");
            let encrypted = sent.iter().skip(1).any(|p| p.len() == 128);
            assert_eq!(encrypted, asks.is_some(), "{case}");
            assert_eq!(
                refusal.contains("\nPublic Key Retrieval is not allowed")
                    || refusal.contains("RSA public key is not available client side"),
                asks.is_none(),
                "{case}"
            );
        }
    }
}

/// A server may answer any query by asking for a file of the client's.
#[tokio::test]
async fn no_file_is_sent_to_a_server_that_asks_for_one() {
    let mut ask = vec![0xfb];
    ask.extend(fixture("README.md").display().to_string().into_bytes());
    for (vendor, mode) in [("mysql", "VERIFY_IDENTITY"), ("mariadb", "verify-full")] {
        let answers = vec![Answer::Say(ok(&[])), Answer::Always(ask.clone())];
        let (port, sent) = scripted("mysql_native_password", Some("by_ca.pem"), answers);
        let ds = datasource(vendor, port, trusting(vendor, mode, "by_ca.pem"));
        refusal(&ds).await;
        let sent = received(port, &sent).await;
        assert!(sent.len() > 1, "{vendor}: a query");
        // The client stays on this connection, whichever socket the server would name.
        assert!(!contains(&sent[1], b"@@socket"), "{vendor}");
        assert!(!sent.iter().any(|p| contains(p, b"Test-only")), "{vendor}");
    }
}

/// A MySQL server whose certificate is checked gets the password itself, over TLS.
#[tokio::test]
async fn sha256_password_is_answered_over_tls() {
    let answers = vec![switch_to("sha256_password")];
    let (port, sent) = scripted("mysql_native_password", Some("by_ca.pem"), answers);
    let ds = datasource(
        "mysql",
        port,
        trusting("mysql", "VERIFY_IDENTITY", "by_ca.pem"),
    );
    refusal(&ds).await;
    let sent = received(port, &sent).await;
    assert_eq!(sent[1], format!("{PASSWORD}\0").into_bytes());
}

/// A server that says it has no TLS gets the login only in the modes that go on without it, as in the `plain` column of
/// `tests/mysql/tls-options/golden.jsonl`.
#[tokio::test]
async fn a_server_without_tls_gets_the_login_only_where_the_mode_allows_it() {
    for (vendor, query, asked) in [
        ("mysql", "", true),
        ("mysql", "sslMode=DISABLED", true),
        ("mysql", "sslMode=PREFERRED", true),
        ("mysql", "useSSL=true", true),
        ("mysql", "sslMode=REQUIRED", false),
        ("mysql", "sslMode=VERIFY_CA", false),
        ("mysql", "sslMode=VERIFY_IDENTITY", false),
        ("mysql", "requireSSL=true", false),
        ("mysql", "verifyServerCertificate=true", false),
        ("mysql", "useSSL=false&sslMode=REQUIRED", false),
        ("mariadb", "", true),
        ("mariadb", "sslMode=disable", true),
        ("mariadb", "sslMode=trust", false),
        ("mariadb", "sslMode=verify-ca", false),
        ("mariadb", "sslMode=verify-full", false),
        ("mariadb", "useSSL", false),
        ("mariadb", "useSsl=1", false),
        ("mariadb", "sslMode=disable&useSSL=true", false),
    ] {
        for plugin in ["mysql_native_password", "caching_sha2_password"] {
            let (port, sent) = scripted(plugin, None, Vec::new());
            let text = refusal(&datasource(vendor, port, query.into())).await;
            let sent = received(port, &sent).await;
            assert_eq!(sent.len(), usize::from(asked), "{vendor} {query}: {text}");
        }
    }
}

/// Whatever plugins a server names, however often and with whatever data, the login ends with an answer.
#[tokio::test]
async fn a_server_may_name_any_plugin_any_number_of_times() {
    const PLUGINS: [&str; 9] = [
        "mysql_native_password",
        "mysql_old_password",
        "mysql_clear_password",
        "caching_sha2_password",
        "sha256_password",
        "client_ed25519",
        "parsec",
        "dialog",
        "",
    ];
    let named = |plugin: &str, data: &[u8]| {
        let mut payload = vec![0xfe];
        payload.extend(plugin.as_bytes());
        payload.push(0);
        payload.extend(data);
        Answer::Say(payload)
    };
    let mut panicked = Vec::new();
    for vendor in ["mysql", "mariadb"] {
        for first in PLUGINS {
            for second in PLUGINS {
                for data in [&b""[..], b"\0", b"1", &[0; 20], SEED, &[7; 33]] {
                    let answers = vec![named(first, data), named(second, data), named(first, data)];
                    let (port, _) = scripted(first, None, answers);
                    let ds = datasource(vendor, port, "allowPublicKeyRetrieval=true".into());
                    let login = tokio::spawn(async move { open(&ds).await.is_err() });
                    if !login.await.unwrap_or(false) {
                        panicked.push(format!("{vendor} {first} {second} {data:?}"));
                    }
                }
            }
        }
    }
    assert!(panicked.is_empty(), "{}", panicked.join("\n"));
    // A request that is cut short, and one without a name.
    for payload in [vec![0xfe], vec![0xfe, 0], vec![1, 0xfe], vec![1], vec![]] {
        for first in PLUGINS {
            let (port, _) = scripted(
                first,
                None,
                vec![switch_to(first), Answer::Say(payload.clone())],
            );
            let ds = datasource("mariadb", port, String::new());
            let login = tokio::spawn(async move { open(&ds).await.is_err() });
            assert!(login.await.unwrap_or(false), "{first} {payload:?}");
        }
    }
}

/// The versions and the suites of the URL are all the client offers.
#[tokio::test]
async fn the_url_limits_what_is_offered() {
    let (suite12, suite13) = (
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
    );
    for (vendor, mode, version, suites) in [
        ("mysql", "VERIFY_CA", "tlsVersions", "tlsCiphersuites"),
        (
            "mysql",
            "REQUIRED",
            "enabledTLSProtocols",
            "enabledSSLCipherSuites",
        ),
        (
            "mariadb",
            "verify-ca",
            "enabledSslProtocolSuites",
            "enabledSslCipherSuites",
        ),
    ] {
        for (server, option, taken) in [
            (TLS12, format!("{version}=TLSv1.2"), true),
            (TLS12, format!("{version}=TLSv1.3"), false),
            (TLS13, format!("{version}=TLSv1.3"), true),
            (TLS13, format!("{version}=TLSv1.2"), false),
            (TLS12, format!("{suites}={suite12}"), true),
            (TLS12, format!("{suites}={suite13}"), false),
            (TLS13, format!("{suites}={suite13}"), true),
            (TLS13, format!("{suites}={suite12}"), false),
        ] {
            let config = server_config("by_ca.pem", "by_ca.pem", server);
            let (port, kept) = scripted_with(
                "mysql_native_password",
                Some(config),
                vec![Answer::Say(ok(b""))],
            );
            let query = format!("{}&{option}", trusting(vendor, mode, "by_ca.pem"));
            let _ = open(&datasource(vendor, port, query)).await;
            assert_eq!(
                !received(port, &kept).await.is_empty(),
                taken,
                "{vendor} {mode} {option}"
            );
        }
    }
}

#[tokio::test]
async fn a_url_may_leave_the_system_store_out() {
    for (vendor, mode, text) in [
        ("mysql", "VERIFY_CA", "no X.509 Trust Manager was found"),
        ("mariadb", "verify-ca", "No X509TrustManager found"),
    ] {
        let (port, kept) = scripted("mysql_native_password", Some("by_ca.pem"), Vec::new());
        let query = format!("sslMode={mode}&fallbackToSystemTrustStore=false");
        let text_of = refusal(&datasource(vendor, port, query)).await;
        assert!(text_of.contains(text), "{text_of}");
        assert!(received(port, &kept).await.is_empty());
    }
}
