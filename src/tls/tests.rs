//! The acceptors over the key stores `tests/fixtures/https/` holds (written by the oracle image's own `keytool`; see
//! `tests/scenarios/https_key_store_*.json`), and client certificate handshakes in each `https-client-auth` mode with
//! the outcomes measured on the oracle (curl, TLS 1.2 and 1.3): `request` accepts no certificate and a trusted one and
//! fails an untrusted one; `required` fails without a certificate too.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A self-signed `CN=localhost` RSA certificate and its PKCS#8 key (`openssl req -x509 -newkey rsa:2048`).
const CERT: &str = include_str!("test-cert.pem");
const KEY: &str = include_str!("test-key.pem");

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/https")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn store(name: &str, kind: &str, password: &str) -> KeyMaterial {
    KeyMaterial::Store {
        bytes: fixture(name),
        kind: kind.into(),
        password: password.into(),
        file: None,
    }
}

fn material(key: KeyMaterial, client_auth: ClientAuth, trust: Option<&str>) -> Material {
    Material {
        key,
        client_auth,
        trust: trust.map(|t| (fixture(t), "jks".into(), "password".into())),
        trust_file: None,
        listener: Listener::default(),
    }
}

/// A client certificate and key out of a fixture PKCS12 store.
fn client_identity(name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let store = keystore::load("PKCS12", &fixture(name), "password").unwrap();
    let alias = store.aliases().remove(0);
    let Some(Entry::PrivateKey { key, chain }) = store.entry(&alias, "password").unwrap() else {
        panic!("{name}: no key entry");
    };
    (
        chain.into_iter().map(CertificateDer::from).collect(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8)),
    )
}

#[derive(Debug)]
struct AnyServer(Arc<CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        rustls::crypto::verify_tls13_signature(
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

/// One GET over TLS (`version` 1.2 or 1.3) with an optional client certificate store: the answer body, which is the
/// number of client certificates the request saw, or `None` when the handshake or the exchange failed.
async fn exchange(acceptor: TlsAcceptor, version: u8, client: Option<&str>) -> Option<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let chain: Vec<Vec<u8>> = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(|c| c.iter().map(|c| c.to_vec()).collect())
            .unwrap_or_default();
        with_peer_certificates(
            chain,
            crate::http1::serve(tls, None, "https", |_r| async move {
                let body = client_certificates().len().to_string();
                crate::http1::Response::new(200)
                    .header("content-length", &body.len().to_string())
                    .body(body)
            }),
        )
        .await;
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if version == 3 {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12]
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)));
    let config = match client {
        Some(name) => {
            let (chain, key) = client_identity(name);
            builder.with_client_auth_cert(chain, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .ok()?;
    // TLS 1.3 client authentication fails after the client's Finished: the alert arrives on the first read.
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .ok()?;
    // The server closes without close_notify, which rustls reports as an error after the bytes it read.
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    answer
        .starts_with("HTTP/1.1 200 OK\r\n")
        .then(|| answer.rsplit("\r\n\r\n").next().unwrap_or("").to_owned())
}

/// A TLS handshake and one HTTP/1.1 exchange through `http1::serve` over the acceptor.
#[tokio::test]
async fn serves_http_over_tls() {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(CERT.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let signing = provider.key_provider.load_private_key(key).unwrap();
    let certified = Arc::new(CertifiedKey::new(certs.clone(), signing));
    let acceptor = TlsAcceptor::from(Arc::new(
        server_config(Some(certified), None, provider).unwrap(),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        crate::http1::serve(tls, None, "https", |r| async move {
            crate::http1::Response::new(200)
                .header("content-length", "5")
                .body(
                    if crate::hostname::frontend(&r, None).starts_with("https://") {
                        "https"
                    } else {
                        "plain"
                    },
                )
        })
        .await;
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nhttps"), "{answer}");
}

#[tokio::test]
async fn serves_from_jks_and_pkcs12_key_stores() {
    for (name, kind) in [
        ("server.jks", "jks"),
        ("server.p12", "pkcs12"),
        ("server-legacy.p12", "pkcs12"),
        // SUN's key stores are dual-format.
        ("server.p12", "JKS"),
    ] {
        let acceptor = acceptor(
            material(store(name, kind, "password"), ClientAuth::None, None),
            &Interface::Main,
        )
        .unwrap();
        for version in [2, 3] {
            assert_eq!(
                exchange(acceptor.clone(), version, None).await.as_deref(),
                Some("0"),
                "{name} as {kind}, TLS 1.{version}"
            );
        }
    }
}

#[tokio::test]
async fn a_store_without_a_key_entry_starts_and_fails_every_handshake() {
    let acceptor = acceptor(
        material(
            store("truststore.p12", "pkcs12", "password"),
            ClientAuth::None,
            None,
        ),
        &Interface::Main,
    )
    .unwrap();
    assert_eq!(exchange(acceptor, 3, None).await, None);
}

fn failure(name: &str, kind: &str, password: &str, interface: &Interface) -> Vec<String> {
    acceptor(
        material(store(name, kind, password), ClientAuth::None, None),
        interface,
    )
    .err()
    .unwrap()
}

#[test]
fn key_store_load_failures_are_the_oracles_start_failures() {
    let main = Interface::Main;
    assert_eq!(
        failure("server.jks", "jks", "nope", &main),
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.io.IOException: Keystore was tampered with, or password was incorrect",
            "ERROR: Keystore was tampered with, or password was incorrect",
            "ERROR: Password verification failed",
        ]
    );
    let bad_padding = "ERROR: failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.";
    assert_eq!(
        failure("server.p12", "pkcs12", "nope", &main),
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.io.IOException: keystore password was incorrect",
            "ERROR: keystore password was incorrect",
            bad_padding,
        ]
    );
    assert_eq!(
        failure("corrupt.p12", "pkcs12", "password", &main),
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.io.IOException: toDerInputStream rejects tag type 52",
            "ERROR: toDerInputStream rejects tag type 52",
        ]
    );
    assert_eq!(
        failure("server.p12", "foo", "password", &main),
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.security.KeyStoreException: FOO not found",
            "ERROR: FOO not found",
            "ERROR: FOO KeyStore not available",
        ]
    );
    assert_eq!(
        failure(
            "server.p12",
            "pkcs12",
            "nope",
            &Interface::Management("0.0.0.0:9000".into())
        ),
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.lang.IllegalStateException: Unable to start the management interface on 0.0.0.0:9000",
            "ERROR: Unable to start the management interface on 0.0.0.0:9000",
            "ERROR: keystore password was incorrect",
            bad_padding,
        ]
    );
}

#[test]
fn trust_store_load_failures_are_start_failures() {
    let e = acceptor(
        Material {
            key: store("server.p12", "pkcs12", "password"),
            client_auth: ClientAuth::Required,
            trust: Some((fixture("truststore.jks"), "jks".into(), "nope".into())),
            trust_file: None,
            listener: Listener::default(),
        },
        &Interface::Main,
    )
    .err()
    .unwrap();
    assert_eq!(
        e,
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.io.IOException: Keystore was tampered with, or password was incorrect",
            "ERROR: Keystore was tampered with, or password was incorrect",
            "ERROR: Password verification failed",
        ]
    );
}

#[test]
fn store_types_follow_the_file_extension() {
    assert_eq!(store_type("/x/a.P12", false).as_deref(), Some("pkcs12"));
    assert_eq!(store_type("/x/a.pfx", true).as_deref(), Some("pkcs12"));
    assert_eq!(
        store_type("/x/server.keystore", false).as_deref(),
        Some("jks")
    );
    assert_eq!(store_type("/x/server.keystore", true), None);
    assert_eq!(store_type("/x/a.truststore", true).as_deref(), Some("jks"));
    assert_eq!(store_type("/x/a.bin", false), None);
    assert_eq!(
        undetermined("/x/a.bin", false),
        [
            "ERROR: Unable to determine 'https-key-store-type' automatically. Adjust the file extension or specify the property.",
            "ERROR: Could not determine the keystore type from the file name: /x/a.bin. Configure the `quarkus.http.ssl.certificate.key-store-file-type` property.",
        ]
    );
}

#[tokio::test]
async fn client_auth_modes_end_handshakes_as_the_oracle() {
    // (mode, client store, expected client certificates seen; None = failed handshake)
    let cases = [
        (ClientAuth::None, None, Some("0")),
        (ClientAuth::None, Some("client.p12"), Some("0")),
        (ClientAuth::None, Some("untrusted.p12"), Some("0")),
        (ClientAuth::Request, None, Some("0")),
        (ClientAuth::Request, Some("client.p12"), Some("1")),
        (ClientAuth::Request, Some("untrusted.p12"), None),
        (ClientAuth::Required, None, None),
        (ClientAuth::Required, Some("client.p12"), Some("1")),
        (ClientAuth::Required, Some("untrusted.p12"), None),
    ];
    for (mode, client, expected) in cases {
        let acceptor = acceptor(
            material(
                store("server.p12", "pkcs12", "password"),
                mode,
                Some("truststore.jks"),
            ),
            &Interface::Main,
        )
        .unwrap();
        for version in [2, 3] {
            assert_eq!(
                exchange(acceptor.clone(), version, client).await.as_deref(),
                expected,
                "{mode:?} with {client:?}, TLS 1.{version}"
            );
        }
    }
}

#[test]
fn the_certificate_request_names_the_trusted_subjects() {
    let trusted = trusted_certificates(&fixture("truststore.jks"), "jks", "password").unwrap();
    assert_eq!(trusted.len(), 1);
    let verifier = JsseClientVerifier::new(
        trusted,
        false,
        Arc::new(rustls::crypto::ring::default_provider()),
    );
    assert_eq!(verifier.root_hint_subjects().len(), 1);
    // `CN=myclient`
    assert!(
        verifier.root_hint_subjects()[0]
            .as_ref()
            .windows(8)
            .any(|w| w == b"myclient")
    );
}

/// The listener's trust: every trusted certificate is named to the client, and one that may not issue vouches for
/// itself only.
#[test]
fn clients_are_checked_against_the_certificates_that_may_issue() {
    use crate::trust_anchors::tests::certificates;
    let trusted = certificates("trust.pem");
    let verifier = |trusted| {
        JsseClientVerifier::new(
            trusted,
            true,
            Arc::new(rustls::crypto::ring::default_provider()),
        )
    };
    let all = verifier(trusted.clone());
    assert_eq!(all.root_hint_subjects().len(), trusted.len());
    // `notca` alone: nothing may issue.
    let none = verifier(vec![trusted[5].clone()]);
    for (name, taken) in [
        ("by_ca", true),
        ("by_int_sent", true),
        ("by_int_nosign_sent", false),
        ("pinned", true),
        ("pinned_expired", true),
        ("by_notca", false),
        ("by_pinned", false),
        ("by_stranger", false),
    ] {
        let chain = certificates(&format!("{name}.pem"));
        let check = |verifier: &JsseClientVerifier| {
            verifier
                .verify_client_cert(&chain[0], &chain[1..], UnixTime::now())
                .is_ok()
        };
        assert_eq!(check(&all), taken, "{name}");
        assert!(!check(&none), "{name}, with nothing that may issue");
    }
}

/// A trusted certificate is the client's only with its private key.
#[test]
fn a_client_signs_the_handshake_with_the_key_of_its_certificate() {
    use crate::trust_anchors::tests::{TLS12, TLS13, certificates, certified, handshake};
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    for versions in [TLS12, TLS13] {
        for (key, taken) in [("pinned.pem", true), ("by_ca.pem", false)] {
            let verifier =
                JsseClientVerifier::new(certificates("trust.pem"), true, provider.clone());
            let server = rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(versions)
                .unwrap()
                .with_client_cert_verifier(Arc::new(verifier))
                .with_cert_resolver(certified("by_ca.pem", "by_ca.pem"));
            let client = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyServer(provider.clone())))
                .with_client_cert_resolver(certified("pinned.pem", key));
            assert_eq!(
                handshake(client, Arc::new(server)),
                taken,
                "{versions:?}, {key}"
            );
        }
    }
}

/// A bare handshake with a client limited to TLS 1.`version` and, when given, to the named suites: the negotiated
/// suite's JSSE name, or `None` when the handshake fails.
async fn handshake(acceptor: TlsAcceptor, version: u8, suites: Option<&[&str]>) -> Option<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        if let Ok(mut tls) = acceptor.accept(tcp).await {
            let _ = tls.shutdown().await;
        }
    });
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(names) = suites {
        provider
            .cipher_suites
            .retain(|s| names.contains(&jsse_name(s).as_str()));
    }
    let provider = Arc::new(provider);
    let versions: &[&rustls::SupportedProtocolVersion] = if version == 3 {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12]
    };
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .ok()?;
    tls.get_ref()
        .1
        .negotiated_cipher_suite()
        .map(|s| jsse_name(&s))
}

fn with_listener(listener: Listener) -> TlsAcceptor {
    let mut m = material(
        store("server.p12", "pkcs12", "password"),
        ClientAuth::None,
        None,
    );
    m.listener = listener;
    acceptor(m, &Interface::Main).unwrap()
}

/// `https-protocols` as measured on the oracle: `TLSv1.2` alone refuses TLS 1.3 (protocol_version alert), an unknown
/// name next to it is ignored, and `TLSv1.1` alone (disabled by the JDK) leaves nothing to negotiate.
#[tokio::test]
async fn https_protocols_restrict_the_versions() {
    for protocols in ["TLSv1.2", "BOGUS,TLSv1.2"] {
        let listener = Listener {
            protocols: Some(protocols.into()),
            ..Listener::default()
        };
        assert_eq!(
            handshake(with_listener(listener.clone()), 3, None).await,
            None,
            "{protocols}"
        );
        assert!(
            handshake(with_listener(listener), 2, None).await.is_some(),
            "{protocols}"
        );
    }
    let listener = Listener {
        protocols: Some("TLSv1.1".into()),
        ..Listener::default()
    };
    assert_eq!(
        handshake(with_listener(listener.clone()), 3, None).await,
        None
    );
    assert_eq!(handshake(with_listener(listener), 2, None).await, None);
    assert!(
        handshake(with_listener(Listener::default()), 3, None)
            .await
            .is_some()
    );
    assert!(
        handshake(with_listener(Listener::default()), 2, None)
            .await
            .is_some()
    );
}

/// `https-cipher-suites` as measured on the oracle: only the listed suites negotiate; one name the JDK does not know
/// fails every connection.
#[tokio::test]
async fn https_cipher_suites_restrict_the_suites() {
    let listener = Listener {
        cipher_suites: Some("TLS_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
        ..Listener::default()
    };
    let cases: [(u8, &str, bool); 4] = [
        (3, "TLS_AES_128_GCM_SHA256", false),
        (3, "TLS_AES_256_GCM_SHA384", true),
        (2, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", true),
        (2, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", false),
    ];
    for (version, suite, ok) in cases {
        let negotiated = handshake(with_listener(listener.clone()), version, Some(&[suite])).await;
        assert_eq!(negotiated.as_deref(), ok.then_some(suite), "{suite}");
    }
    let bogus = Listener {
        cipher_suites: Some("TLS_AES_256_GCM_SHA384,BOGUS".into()),
        ..Listener::default()
    };
    assert_eq!(handshake(with_listener(bogus.clone()), 3, None).await, None);
    assert_eq!(handshake(with_listener(bogus.clone()), 2, None).await, None);
    // Such a listener is closed without an alert by the accept loop (`crate::server`).
    assert!(super::refuses_every_connection(&with_listener(bogus)));
    assert!(!super::refuses_every_connection(&with_listener(listener)));
    let disabled = Listener {
        protocols: Some("TLSv1.1".into()),
        ..Listener::default()
    };
    assert!(super::refuses_every_connection(&with_listener(disabled)));
}

/// `https-certificates-reload-period` below 30 seconds fails the listener as Quarkus's `TlsCertificateReloader` does.
#[test]
fn short_reload_periods_fail_the_listener() {
    let mut m = material(
        store("server.p12", "pkcs12", "password"),
        ClientAuth::None,
        None,
    );
    m.listener.reload_millis = Some(10_000);
    let e = acceptor(m, &Interface::Main).err().unwrap();
    assert_eq!(
        e,
        [
            "ERROR: Unable to start HTTP server",
            "ERROR: java.lang.IllegalArgumentException: Unable to configure TLS reloading - The reload period cannot be less than 30 seconds",
            "ERROR: Unable to configure TLS reloading - The reload period cannot be less than 30 seconds",
        ]
    );
    let mut m = material(
        store("server.p12", "pkcs12", "password"),
        ClientAuth::None,
        None,
    );
    m.listener.reload_millis = Some(30_000);
    assert!(acceptor(m, &Interface::Main).is_ok());
}

/// A reload reads the key material once the period is over, and a failed read keeps the certificate.
#[test]
fn reloads_after_the_period() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = reads.clone();
    let reload = Reload::new(
        Duration::ZERO,
        Some(Box::new(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(None)
            } else {
                Err("gone".into())
            }
        })),
    );
    assert!(matches!(reload.due(), Some(None)));
    assert!(reload.due().is_none());
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    let later = Reload::new(Duration::from_secs(3600), Some(Box::new(|| Ok(None))));
    assert!(later.due().is_none());
}

/// A failed reload keeps the certificate and logs one ERROR record with `TlsCertificateReloader`'s text and the cause
/// (the text and level measured on 26.5.3: `Unable to reload the TLS certificate, keeping the current
/// one.: <cause>`). The record goes through the log handlers; `tests/process/https_reload_failure` compares it with
/// the oracle's.
#[test]
fn a_failed_reload_logs_the_oracles_error_record() {
    let reload = Reload::new(
        Duration::ZERO,
        Some(Box::new(|| {
            Err("java.lang.RuntimeException: Missing -----BEGIN CERTIFICATE----- delimiter".into())
        })),
    );
    assert!(reload.due().is_none());
    assert_eq!(
        reload_failure_message(
            "java.lang.RuntimeException: Missing -----BEGIN CERTIFICATE----- delimiter"
        ),
        "Unable to reload the TLS certificate, keeping the current one.: java.lang.RuntimeException: Missing -----BEGIN CERTIFICATE----- delimiter"
    );
    assert_eq!(
        RELOAD_FAILURE_CATEGORY,
        "io.quarkus.vertx.http.runtime.options.TlsCertificateReloader"
    );
}

/// A reloading trust store is read again once the period is over: a changed file replaces the trusted certificates
/// and the CertificateRequest names; an unreadable or unparsable one keeps them.
#[test]
fn trust_stores_reload_after_the_period() {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let file = std::env::temp_dir().join(format!("kc-rs-trust-reload-{}.pem", std::process::id()));
    let first = fixture("client.pem");
    std::fs::write(&file, &first).unwrap();
    let trusted = |bytes: &[u8]| trusted_certificates(bytes, "pem", "").unwrap();
    let verifier = ReloadingVerifier::new(
        JsseClientVerifier::new(trusted(&first), true, provider.clone()),
        Duration::ZERO,
        TrustSource {
            file: file.display().to_string(),
            kind: "pem".into(),
            password: String::new(),
            bytes: first.clone(),
        },
        provider.clone(),
    );
    let names = |v: &ReloadingVerifier| -> Vec<Vec<u8>> {
        v.root_hint_subjects()
            .iter()
            .map(|n| n.as_ref().to_vec())
            .collect()
    };
    let before = names(&verifier);
    assert!(!before.is_empty());
    // Unchanged file: nothing replaced.
    assert!(verifier.offer_client_auth());
    assert_eq!(names(&verifier), before);
    // Another trust store: replaced at the next handshake.
    let second = fixture("untrusted.pem");
    std::fs::write(&file, &second).unwrap();
    verifier.offer_client_auth();
    let after = names(&verifier);
    assert_ne!(after, before);
    assert_eq!(
        *verifier.verifier().anchors.trusted,
        trusted(&second),
        "the new certificates are trusted"
    );
    // A missing file keeps the current ones.
    std::fs::remove_file(&file).unwrap();
    verifier.offer_client_auth();
    assert_eq!(names(&verifier), after);
}

#[test]
fn a_clear_text_opening_is_no_tls_record_as_netty_judges() {
    use super::opens_with_tls_record as judge;
    // Too short to decide.
    assert_eq!(judge(b"\x16\x03\x01\x00"), None);
    // A TLS 1.0 record header (what every ClientHello opens with), and other content types.
    assert_eq!(judge(b"\x16\x03\x01\x02\x00"), Some(true));
    assert_eq!(judge(b"\x15\x03\x03\x00\x02"), Some(true));
    assert_eq!(judge(b"\x18\x03\x03\x00\x02"), Some(true));
    // Clear text: HTTP/1.1 and the HTTP/2 preface.
    assert_eq!(judge(b"GET / HTTP/1.1\r\n"), Some(false));
    assert_eq!(judge(b"PRI * HTTP/2.0\r\n"), Some(false));
    // A TLS content type with a version that is none, and an empty record.
    assert_eq!(judge(b"\x16\x01\x00\x00\x10aaaa"), Some(false));
    assert_eq!(judge(b"\x16\x03\x03\x00\x00"), Some(false));
    // GMSSL; DTLS waits for its 13-byte header.
    assert_eq!(judge(b"\x16\x01\x01\x00\x10"), Some(true));
    assert_eq!(judge(b"\x16\xfe\xfd\x00\x00"), None);
    assert_eq!(
        judge(b"\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10"),
        Some(true)
    );
    // An SSLv2 ClientHello (2-byte header, version 3.1).
    assert_eq!(judge(b"\x80\x2e\x01\x03\x01"), Some(true));
}

/// A PEM reload of a certificate file holding no `CERTIFICATE` block fails with Vert.x's cause, as on 26.5.3
/// (`tests/process/https_reload_failure`), instead of installing an empty chain; good files reload.
#[test]
fn a_pem_reload_without_a_certificate_fails_with_vertx_cause() {
    let provider = rustls::crypto::ring::default_provider();
    let dir = std::env::temp_dir().join(format!("kc-rs-pem-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("tls.crt"), dir.join("tls.key"));
    std::fs::write(&key, KEY).unwrap();
    std::fs::write(&cert, CERT).unwrap();
    let (c, k) = (cert.display().to_string(), key.display().to_string());
    assert!(reloaded_pem(&c, &k, &provider).is_ok());
    std::fs::write(&cert, "not a certificate\n").unwrap();
    assert_eq!(
        reloaded_pem(&c, &k, &provider).err().as_deref(),
        Some("java.lang.RuntimeException: Missing -----BEGIN CERTIFICATE----- delimiter")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// At startup, a PEM key file without a key block and a certificate file without a `CERTIFICATE` block fail with
/// Vert.x's cause, the key first (26.5.3, `tests/process/https_pem_without_certificate`).
#[test]
fn a_pem_file_without_its_block_fails_as_vertx_key_first() {
    let provider = rustls::crypto::ring::default_provider();
    let dir = std::env::temp_dir().join(format!("kc-rs-pem-start-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str, content: &str| {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        p.display().to_string()
    };
    let (cert, key) = (path("tls.crt", CERT), path("tls.key", KEY));
    let (bad_cert, bad_key) = (
        path("bad.crt", "not a certificate\n"),
        path("bad.key", "not a key\n"),
    );
    let missing_key = PemFailure::Vertx(
        "Missing -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY----- or -----BEGIN EC PRIVATE KEY----- delimiter",
    );
    assert!(pem_key_cert(&cert, &key, &provider).is_ok());
    assert_eq!(
        pem_key_cert(&bad_cert, &key, &provider).err(),
        Some(PemFailure::Vertx(
            "Missing -----BEGIN CERTIFICATE----- delimiter"
        ))
    );
    assert_eq!(
        pem_key_cert(&cert, &bad_key, &provider).err(),
        Some(missing_key)
    );
    let missing_key = PemFailure::Vertx(
        "Missing -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY----- or -----BEGIN EC PRIVATE KEY----- delimiter",
    );
    assert_eq!(
        pem_key_cert(&bad_cert, &bad_key, &provider).err(),
        Some(missing_key)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The listener's client certificate check over X.509 version 1 certificates: the oracle's verdicts
/// (`tests/scenarios/https_client_auth_version1`), and the proof of the key in TLS 1.2 and 1.3.
#[test]
fn client_certificates_of_version_1() {
    use crate::x509_v1::tests::{certificates, handshake, identity};
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../tests/fixtures/x509-v1/127.0.0.1/",
                $name,
                ".pem"
            ))
            .as_slice()
        };
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let trusted = certificates(include_bytes!("../../tests/fixtures/x509-v1/trust.pem"));
    let verifier = Arc::new(JsseClientVerifier::new(trusted, true, provider.clone()));
    let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
    let certified = Arc::new(CertifiedKey::new(
        certificates(CERT.as_bytes()),
        provider.key_provider.load_private_key(key).unwrap(),
    ));
    let server =
        Arc::new(server_config(Some(certified), Some(verifier), provider.clone()).unwrap());
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let present = |chain: &[u8], key: &[u8]| {
            let client = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[version])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyServer(provider.clone())))
                .with_client_cert_resolver(identity(chain, key));
            handshake(Arc::new(client), server.clone(), "localhost")
        };
        for pem in [
            fixture!("pinned"),
            fixture!("pinned_expired"),
            fixture!("by_v3ca"),
            fixture!("by_v1root"),
        ] {
            present(pem, pem).unwrap();
        }
        for pem in [
            fixture!("by_notca"),
            fixture!("by_bare"),
            fixture!("by_stranger"),
            fixture!("expired_by_v3ca"),
            fixture!("behind_int_v1"),
            fixture!("v3_behind_int_v1"),
        ] {
            assert!(matches!(
                present(pem, pem),
                Err(rustls::Error::InvalidCertificate(_))
            ));
        }
        for pem in [fixture!("pinned"), fixture!("by_v3ca")] {
            assert_eq!(
                present(pem, fixture!("by_v1root")),
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature
                ))
            );
        }
    }
}
