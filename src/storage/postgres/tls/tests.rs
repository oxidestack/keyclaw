//! The checks on a version 1 server certificate that the oracle cases cannot reach: their servers all hold the key of
//! the certificate they send, and `openssl` writes none of the malformed forms.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, Error, SupportedProtocolVersion};
use x509_cert::der::asn1::{Any, BitString, GeneralizedTime, ObjectIdentifier};
use x509_cert::der::{Encode, Tag};
use x509_cert::name::Name;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};

use super::{Trusting, Version1, verifying};

const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256: &str = "1.2.840.10045.3.1.7";
/// Seconds since 1970 around which the certificates are dated: 2023 and 2090.
const PAST: u64 = 1_700_000_000;
const FUTURE: u64 = 3_800_000_000;

struct Key {
    pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

fn key() -> Key {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap();
    Key {
        pkcs8: pkcs8.as_ref().to_vec(),
        pair,
    }
}

fn algorithm(oid: &str) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    }
}

fn time(seconds: u64) -> Time {
    Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap())
}

/// An unsigned version 1 certificate of `subject`'s `key`, issued by `issuer`, valid from `not_before`.
fn body(subject: &str, key: &Key, issuer: &str, not_before: u64) -> TbsCertificate {
    let curve = ObjectIdentifier::new_unwrap(P256);
    TbsCertificate {
        version: x509_cert::Version::V1,
        serial_number: x509_cert::serial_number::SerialNumber::new(&[1]).unwrap(),
        signature: algorithm(ECDSA_SHA256),
        issuer: Name::from_str(issuer).unwrap(),
        validity: Validity {
            not_before: time(not_before),
            not_after: time(FUTURE + 1_000),
        },
        subject: Name::from_str(subject).unwrap(),
        subject_public_key_info: SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(EC_PUBLIC_KEY),
                parameters: Some(Any::new(Tag::ObjectIdentifier, curve.as_bytes()).unwrap()),
            },
            subject_public_key: BitString::from_bytes(key.pair.public_key().as_ref()).unwrap(),
        },
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    }
}

fn sign(tbs: TbsCertificate, outer: &str, issuer: &Key) -> CertificateDer<'static> {
    let signature = issuer
        .pair
        .sign(&SystemRandom::new(), &tbs.to_der().unwrap())
        .unwrap();
    let certificate = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm(outer),
        signature: BitString::from_bytes(signature.as_ref()).unwrap(),
    };
    CertificateDer::from(certificate.to_der().unwrap())
}

/// A version 1 root `CN=ca` and a leaf `CN=localhost` it signed.
struct Chain {
    ca_key: Key,
    ca: CertificateDer<'static>,
    leaf_key: Key,
    leaf: CertificateDer<'static>,
}

fn chain() -> Chain {
    let (ca_key, leaf_key) = (key(), key());
    let ca = sign(body("CN=ca", &ca_key, "CN=ca", PAST), ECDSA_SHA256, &ca_key);
    let tbs = body("CN=localhost", &leaf_key, "CN=ca", PAST);
    let leaf = sign(tbs, ECDSA_SHA256, &ca_key);
    Chain {
        ca_key,
        ca,
        leaf_key,
        leaf,
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn verify(root: &CertificateDer<'static>, leaf: &CertificateDer<'static>) -> Result<(), Error> {
    let name = ServerName::try_from("localhost").unwrap();
    verifying(vec![root.clone()], None, None, &provider())
        .verify_server_cert(leaf, &[], &name, &[], UnixTime::now())
        .map(|_| ())
}

/// The client's side of a handshake, in memory, with a server that sends `leaf` and signs with `key`.
fn handshake(
    verifier: Arc<dyn ServerCertVerifier>,
    leaf: &CertificateDer<'static>,
    key: &Key,
    version: &'static SupportedProtocolVersion,
) -> Result<(), Error> {
    let provider = provider();
    let signing = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.pkcs8.clone(),
        )))
        .unwrap();
    let resolver = SingleCertAndKey::from(CertifiedKey::new(vec![leaf.clone()], signing));
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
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

/// Anyone can send a public certificate: only the handshake signature shows the server holds its key.
#[test]
fn a_version_1_server_must_hold_the_key_of_its_certificate() {
    let chain = chain();
    let other = key();
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let trusting = || -> Arc<dyn ServerCertVerifier> {
            Arc::new(Trusting {
                provider: provider(),
                host_name: None,
            })
        };
        let checking = || verifying(vec![chain.ca.clone()], None, None, &provider());
        for verifier in [trusting(), checking()] {
            let held = handshake(verifier.clone(), &chain.leaf, &chain.leaf_key, version);
            assert_eq!(held, Ok(()), "{version:?}");
            assert_eq!(
                handshake(verifier, &chain.leaf, &other, version),
                Err(Error::InvalidCertificate(CertificateError::BadSignature)),
                "{version:?}"
            );
        }
    }
}

#[test]
fn a_version_1_certificate_is_not_valid_before_its_not_before() {
    let chain = chain();
    assert_eq!(verify(&chain.ca, &chain.leaf), Ok(()));
    let tbs = body("CN=localhost", &chain.leaf_key, "CN=ca", FUTURE);
    let early = sign(tbs, ECDSA_SHA256, &chain.ca_key);
    assert!(matches!(
        verify(&chain.ca, &early),
        Err(Error::InvalidCertificate(
            CertificateError::NotValidYetContext { .. }
        ))
    ));
}

#[test]
fn a_certificate_with_anything_of_later_versions_is_not_version_1() {
    let chain = chain();
    assert!(Version1::parse(&chain.leaf).is_some());
    let unique = BitString::from_bytes(&[1]).unwrap();
    let plain = || body("CN=localhost", &chain.leaf_key, "CN=ca", PAST);
    let mut extensions = plain();
    extensions.extensions = Some(Vec::new());
    let mut issuer_id = plain();
    issuer_id.issuer_unique_id = Some(unique.clone());
    let mut subject_id = plain();
    subject_id.subject_unique_id = Some(unique);
    for (what, tbs, outer) in [
        ("extensions", extensions, ECDSA_SHA256),
        ("issuer unique id", issuer_id, ECDSA_SHA256),
        ("subject unique id", subject_id, ECDSA_SHA256),
        ("algorithm mismatch", plain(), ECDSA_SHA384),
    ] {
        let certificate = sign(tbs, outer, &chain.ca_key);
        assert!(Version1::parse(&certificate).is_none(), "{what}");
    }
}

#[test]
fn a_root_of_another_name_issued_nothing_whatever_its_key() {
    let chain = chain();
    let tbs = body("CN=other", &chain.ca_key, "CN=other", PAST);
    let renamed = sign(tbs, ECDSA_SHA256, &chain.ca_key);
    assert_eq!(
        verify(&renamed, &chain.leaf),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}
