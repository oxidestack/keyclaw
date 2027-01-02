use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, Error};

use super::Version1;
use crate::outgoing::{PeerUnverified, Trust};
use crate::trust_anchors::TrustAnchors;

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

const TRUST: &[u8] = include_bytes!("../../tests/fixtures/x509-v1/trust.pem");

pub(crate) fn certificates(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The chain of a fixture with the private key of another one (or its own), unchecked.
pub(crate) fn identity(chain: &[u8], key: &[u8]) -> Arc<SingleCertAndKey> {
    let key = PrivateKeyDer::from_pem_slice(key).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    Arc::new(CertifiedKey::new(certificates(chain), key).into())
}

/// A handshake in memory, until both sides are done or one refuses.
pub(crate) fn handshake(
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    name: &'static str,
) -> Result<(), Error> {
    let name = ServerName::try_from(name).unwrap();
    let mut client = rustls::ClientConnection::new(client, name)?;
    let mut server = rustls::ServerConnection::new(server)?;
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut read = wire.as_slice();
        while !read.is_empty() {
            server.read_tls(&mut read).unwrap();
            server.process_new_packets()?;
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        let mut read = wire.as_slice();
        while !read.is_empty() {
            client.read_tls(&mut read).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(())
}

fn verify(cert: &CertificateDer<'_>) -> Result<(), Error> {
    let cert = Version1::parse(cert).expect("version 1");
    TrustAnchors::new(certificates(TRUST)).check_version_1(&cert, UnixTime::now())
}

fn leaf(pem: &[u8]) -> CertificateDer<'static> {
    certificates(pem).swap_remove(0)
}

/// The oracle's verdicts (`tests/scenarios/https_client_auth_version1`), and a signature by another key.
#[test]
fn trusted_as_it_is_or_signed_by_an_anchor_that_may_issue() {
    for pem in [
        fixture!("pinned"),
        fixture!("pinned_expired"),
        fixture!("by_v3ca"),
        fixture!("by_v1root"),
        fixture!("by_pinned"),
        fixture!("by_constrained"),
    ] {
        verify(&leaf(pem)).unwrap();
    }
    // `by_notca`, `by_nosign` and `by_bare`: the signer is trusted and may not issue. `behind_int_*`: no anchor signed the certificate, and a
    // version 1 certificate issues nothing. `self_untrusted` has the name of a trusted certificate and another key.
    for (name, pem) in [
        ("by_notca", fixture!("by_notca")),
        ("by_nosign", fixture!("by_nosign")),
        ("by_bare", fixture!("by_bare")),
        ("by_stranger", fixture!("by_stranger")),
        ("self_untrusted", fixture!("self_untrusted")),
        ("behind_int_v3", fixture!("behind_int_v3")),
        ("behind_int_v1", fixture!("behind_int_v1")),
    ] {
        assert_eq!(
            verify(&leaf(pem)),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer)),
            "{name}"
        );
    }
    assert!(matches!(
        verify(&leaf(fixture!("expired_by_v3ca"))),
        Err(Error::InvalidCertificate(
            CertificateError::ExpiredContext { .. }
        ))
    ));
    assert!(matches!(
        verify(&leaf(fixture!("future_by_v3ca"))),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidYetContext { .. }
        ))
    ));
}

/// Trust by identity is of the whole certificate, and a changed signature is no anchor's.
#[test]
fn a_changed_certificate_is_not_trusted() {
    for pem in [fixture!("pinned_expired"), fixture!("by_v3ca")] {
        let mut der = leaf(pem).to_vec();
        *der.last_mut().unwrap() ^= 1;
        assert!(verify(&CertificateDer::from(der)).is_err());
    }
}

/// The signer is looked for by name as well as by key: the same key under another name signed nothing.
#[test]
fn the_issuer_name_must_be_the_anchors() {
    use x509_cert::der::{Decode, Encode};
    let cert = leaf(fixture!("by_v3ca"));
    let cert = Version1::parse(&cert).expect("version 1");
    let trusted = |anchor: &x509_cert::Certificate| {
        TrustAnchors::new(vec![anchor.to_der().unwrap().into()])
            .check_version_1(&cert, UnixTime::now())
    };
    // The second of trust.pem: `v3 ca`, and the first: `v1 root`.
    let anchors = certificates(TRUST);
    let mut ca = x509_cert::Certificate::from_der(&anchors[1]).unwrap();
    trusted(&ca).unwrap();
    ca.tbs_certificate.subject = x509_cert::Certificate::from_der(&anchors[0])
        .unwrap()
        .tbs_certificate
        .subject;
    assert_eq!(
        trusted(&ca),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}

/// A certificate that leaves the version out and still carries extensions is not a version 1 certificate.
#[test]
fn extensions_make_it_no_version_1_certificate() {
    use x509_cert::der::{Decode, Encode};
    let v3 = leaf(include_bytes!(
        "../../tests/fixtures/x509-v1/127.0.0.1/v3_by_v1root.pem"
    ));
    let mut cert = x509_cert::Certificate::from_der(&v3).unwrap();
    cert.tbs_certificate.version = x509_cert::Version::V1;
    let claimed = CertificateDer::from(cert.to_der().unwrap());
    assert!(Version1::parse(&claimed).is_none());
}

/// The two algorithm fields of a certificate must name the same algorithm.
#[test]
fn the_signature_algorithm_outside_must_be_the_signed_one() {
    use x509_cert::der::{Decode, Encode};
    let mut cert = x509_cert::Certificate::from_der(&leaf(fixture!("by_v3ca"))).unwrap();
    cert.signature_algorithm.oid =
        x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    let changed = CertificateDer::from(cert.to_der().unwrap());
    assert!(Version1::parse(&changed).is_none());
}

fn trust() -> Trust {
    Trust {
        certificates: certificates(TRUST),
        ..Trust::default()
    }
}

fn server(
    version: &'static rustls::SupportedProtocolVersion,
    identity: Arc<SingleCertAndKey>,
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(identity);
    Arc::new(config)
}

const VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
    [&rustls::version::TLS12, &rustls::version::TLS13];

/// The outgoing trust store's clients: HTTPS and SMTP, then the directory's.
fn clients() -> [Arc<rustls::ClientConfig>; 2] {
    [
        trust().client_config().unwrap(),
        trust().directory_client_config().unwrap(),
    ]
}

#[test]
fn a_version_1_server_is_taken_with_the_name_in_its_common_name() {
    for version in VERSIONS {
        for client in clients() {
            let pem = fixture!("by_v3ca");
            let server = server(version, identity(pem, pem));
            handshake(client.clone(), server.clone(), "127.0.0.1").unwrap();
            let refused = handshake(client, server, "db.example.com").unwrap_err();
            assert!(PeerUnverified::is_in(&refused), "{refused:?}");
        }
    }
}

#[test]
fn a_version_1_server_must_hold_the_key_of_its_certificate() {
    for version in VERSIONS {
        for client in clients() {
            // Pinned and signed by an anchor alike: the certificate alone proves nothing.
            for pem in [fixture!("pinned"), fixture!("by_v3ca")] {
                let server = server(version, identity(pem, fixture!("by_v1root")));
                assert_eq!(
                    handshake(client.clone(), server, "127.0.0.1"),
                    Err(Error::InvalidCertificate(CertificateError::BadSignature))
                );
            }
        }
    }
}

#[test]
fn an_intermediate_of_version_1_issues_nothing() {
    for client in clients() {
        for pem in [fixture!("behind_int_v1"), fixture!("v3_behind_int_v1")] {
            let server = server(&rustls::version::TLS13, identity(pem, pem));
            assert!(matches!(
                handshake(client.clone(), server, "127.0.0.1"),
                Err(Error::InvalidCertificate(_))
            ));
        }
    }
}
