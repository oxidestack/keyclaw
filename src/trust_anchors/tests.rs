//! Over the certificates of `tests/fixtures/trust-anchors/` (its README says what each is). What Keycloak answers to
//! the same ones is recorded in the `*_trust_anchors` scenarios.

use std::io::{Read, Write};
use std::path::PathBuf;

use rustls::CertificateError;
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};

use super::*;

pub(crate) fn fixture(name: &str) -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/trust-anchors")
        .join(name)
}

/// The certificates of a PEM fixture: the trust store, or what a peer presents, its own first.
pub(crate) fn certificates(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(fixture(name))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A server on `localhost` that presents a fixture to one connection: it sends `greeting`, reads `request` bytes, then
/// starts TLS 1.3. Joined, whether the client took its certificate.
pub(crate) fn tls_server(
    name: &str,
    greeting: Vec<u8>,
    request: usize,
) -> (u16, std::thread::JoinHandle<bool>) {
    let key = PrivateKeyDer::from_pem_file(fixture(name)).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates(name), key)
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        loop {
            let (mut tcp, _) = listener.accept().unwrap();
            // A driver may look whether the port is open before it connects.
            if tcp.write_all(&greeting).is_err() || tcp.read_exact(&mut vec![0; request]).is_err() {
                continue;
            }
            let mut tls = rustls::ServerConnection::new(Arc::new(config.clone())).unwrap();
            while tls.is_handshaking() {
                match tls.complete_io(&mut tcp) {
                    Ok((0, 0)) => return false,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
            return true;
        }
    });
    (port, server)
}

/// The certificates of the fixture `cert` with the private key of the fixture `key`, whether or not they belong together.
pub(crate) fn certified(cert: &str, key: &str) -> Arc<rustls::sign::SingleCertAndKey> {
    let key = PrivateKeyDer::from_pem_file(fixture(key)).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let certified = rustls::sign::CertifiedKey::new(certificates(cert), key);
    Arc::new(certified.into())
}

/// A server that presents the fixture `cert` and signs with the key of the fixture `key`, to clients without a
/// certificate.
pub(crate) fn server_config(
    cert: &str,
    key: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(certified(cert, key));
    Arc::new(config)
}

/// Whether a handshake completes on both sides.
pub(crate) fn handshake(client: rustls::ClientConfig, server: Arc<rustls::ServerConfig>) -> bool {
    let host = "localhost".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client), host).unwrap();
    let mut server = rustls::ServerConnection::new(server).unwrap();
    for _ in 0..8 {
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let mut bytes = &bytes[..];
        while !bytes.is_empty() {
            server.read_tls(&mut bytes).unwrap();
            if server.process_new_packets().is_err() {
                return false;
            }
        }
        let mut bytes = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        let mut bytes = &bytes[..];
        while !bytes.is_empty() {
            client.read_tls(&mut bytes).unwrap();
            if client.process_new_packets().is_err() {
                return false;
            }
        }
    }
    !client.is_handshaking() && !server.is_handshaking()
}

/// Whether a client takes the certificate of `config`, as the option tables of the database drivers
/// (`tests/*/tls-options`) write it: "taken" when something comes inside TLS, else "refused".
pub(crate) fn verdict(
    stream: impl Read + Write,
    config: &Arc<rustls::ServerConfig>,
) -> &'static str {
    let session = rustls::ServerConnection::new(Arc::clone(config)).unwrap();
    let mut stream = rustls::StreamOwned::new(session, stream);
    match stream.read(&mut [0; 4096]) {
        Ok(n) if n > 0 => "taken",
        _ => "refused",
    }
}

/// The lines of an option table, `name` under `tests/`, with its `{trust}`, `{other}` and `{absent}` files filled in by
/// [`fill`].
pub(crate) fn option_table(name: &str) -> Vec<serde_json::Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(name);
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

pub(crate) fn fill(text: &str) -> String {
    let own = |name: &str| fixture(name).display().to_string();
    text.replace("{trust}", &own("trust.p12"))
        .replace("{other}", &own("../server-names/trust.p12"))
        .replace("{absent}", &own("absent.p12"))
}

pub(crate) const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
pub(crate) const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[test]
fn a_ca_that_may_sign_or_a_version_1_certificate_may_issue() {
    // The order of trust.pem.
    let expected = [
        ("ca", true),
        ("root_v1", true),
        ("ca_expired", true),
        ("ca_nousage", true),
        ("ca_nosign", false),
        ("notca", false),
        ("notca_by_ca", false),
        ("pinned", false),
        ("pinned_expired", false),
        ("pinned_client", false),
        ("pinned_server", false),
        ("pinned_by_stranger", false),
    ];
    let trusted = certificates("trust.pem");
    assert_eq!(trusted.len(), expected.len());
    for (cert, (name, issues)) in trusted.iter().zip(expected) {
        assert_eq!(may_issue(cert), issues, "{name}");
        // Version 1 has no extension that could make an intermediate a CA.
        assert_eq!(is_ca(cert), issues && name != "root_v1", "{name}");
    }
}

/// `SEQUENCE`, `OCTET STRING`, ... of under 128 bytes.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
    assert!(content.len() < 128);
    out.extend_from_slice(content);
    out
}

fn certificate(version: Option<u8>, extensions: Option<&[u8]>) -> Vec<u8> {
    let empty = tlv(0x30, &[]);
    let mut tbs = Vec::new();
    if let Some(version) = version {
        tbs.extend(tlv(0xa0, &tlv(0x02, &[version])));
    }
    tbs.extend(tlv(0x02, &[1]));
    for _ in 0..5 {
        tbs.extend_from_slice(&empty); // signature, issuer, validity, subject, key
    }
    if let Some(extensions) = extensions {
        tbs.extend(tlv(0xa3, &tlv(0x30, extensions)));
    }
    tlv(0x30, &tlv(0x30, &tbs))
}

#[test]
fn the_version_and_the_extensions_decide() {
    let extension = |id: &[u8], critical: bool, value: &[u8]| {
        let mut parts = tlv(0x06, id);
        if critical {
            parts.extend([0x01, 0x01, 0xff]);
        }
        parts.extend(tlv(0x04, value));
        tlv(0x30, &parts)
    };
    let ca = extension(BASIC_CONSTRAINTS, true, &[0x30, 0x03, 0x01, 0x01, 0xff]);
    let ca_not_critical = extension(BASIC_CONSTRAINTS, false, &[0x30, 0x03, 0x01, 0x01, 0xff]);
    let not_ca = extension(BASIC_CONSTRAINTS, true, &[0x30, 0x00]);
    let signs = extension(KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]);
    let does_not_sign = extension(KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
    let other = extension(&[0x55, 0x1d, 0x0e], false, &[0x04, 0x01, 0x00]);
    let v3 = Some(2);
    for (case, version, extensions, issues) in [
        ("version 1", None, None, true),
        ("version 2", Some(1), None, true),
        ("version 1 with extensions", None, Some(vec![&ca]), false),
        ("version 3 without extensions", v3, None, false),
        (
            "version 3 with other extensions",
            v3,
            Some(vec![&other]),
            false,
        ),
        ("CA", v3, Some(vec![&ca]), true),
        ("CA, not critical", v3, Some(vec![&ca_not_critical]), true),
        ("CA that signs", v3, Some(vec![&other, &ca, &signs]), true),
        (
            "CA that does not sign",
            v3,
            Some(vec![&ca, &does_not_sign]),
            false,
        ),
        ("no CA that signs", v3, Some(vec![&not_ca, &signs]), false),
        ("signs, without constraints", v3, Some(vec![&signs]), false),
        ("constraints twice", v3, Some(vec![&not_ca, &ca]), false),
        (
            "key usage twice",
            v3,
            Some(vec![&ca, &does_not_sign, &signs]),
            false,
        ),
        (
            "constraints that cannot be read",
            v3,
            Some(vec![&extension(BASIC_CONSTRAINTS, true, &[0x05, 0x00])]),
            false,
        ),
        (
            "a key usage that cannot be read",
            v3,
            Some(vec![&ca, &extension(KEY_USAGE, true, &[0x05, 0x00])]),
            false,
        ),
        (
            "bytes after the extensions",
            v3,
            Some(vec![&ca, &vec![0x30, 0x7f]]),
            false,
        ),
    ] {
        let extensions = extensions.map(|e| e.into_iter().flatten().copied().collect::<Vec<u8>>());
        let cert = certificate(version, extensions.as_deref());
        assert_eq!(may_issue(&cert), issues, "{case}");
    }
    assert!(!may_issue(b"not a certificate"));
}

#[test]
fn a_server_is_trusted_itself_or_through_a_certificate_that_may_issue() {
    let anchors = TrustAnchors::new(certificates("trust.pem"));
    for (name, trusted) in [
        ("pinned", true),
        ("pinned_expired", true),
        ("pinned_client", true),
        ("pinned_server", true),
        ("pinned_by_stranger", true),
        ("pinned_renewed", false),
        ("pinned_name", false),
        ("pinned_key", false),
        ("by_ca", true),
        ("by_root_v1", true),
        ("by_ca_expired", true),
        ("by_ca_nousage", true),
        ("by_ca_nosign", false),
        ("by_notca", false),
        ("by_notca_sent", false),
        ("by_notca_by_ca", false),
        ("by_notca_by_ca_sent", false),
        ("by_pinned", false),
        ("by_pinned_by_stranger", false),
        ("by_stranger", false),
        ("by_int_sent", true),
        ("by_int_nosign_sent", false),
        ("by_int_v1_sent", false),
    ] {
        let chain = certificates(&format!("{name}.pem"));
        let checked = anchors.check_server(&chain[0], &chain[1..], UnixTime::now());
        assert_eq!(checked.is_ok(), trusted, "{name}: {checked:?}");
    }
}

#[test]
fn no_anchor_is_an_unknown_issuer() {
    let chain = certificates("by_ca.pem");
    let checked = TrustAnchors::new(Vec::new()).check_server(&chain[0], &[], UnixTime::now());
    assert_eq!(
        checked,
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}
