//! The checks on a version 1 server certificate that the oracle cases cannot reach: their servers all hold the key of
//! the certificate they send, and `openssl` writes none of the malformed forms.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use rsa::pkcs8::EncodePrivateKey;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{CertificateError, Error, SupportedProtocolVersion};
use x509_cert::TbsCertificate;
use x509_cert::der::asn1::{
    Any, BitString, GeneralizedTime, Ia5String, ObjectIdentifier, OctetString,
};
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader, Tag};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, NameConstraints, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

use super::{
    APACHE_VERIFIER, CertsError, NameCheck, Trusting, Verifying, Version1, anchor, check_name,
    read_certificates, rustls_lines, verifying,
};

const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256: &str = "1.2.840.10045.3.1.7";
const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const SUBJECT_ALT_NAME: &str = "2.5.29.17";
const KEY_USAGE: &str = "2.5.29.15";
const EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const NAME_CONSTRAINTS: &str = "2.5.29.30";
const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
const AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
/// Seconds since 1970 around which the certificates are dated: 2023 and 2090.
const PAST: u64 = 1_700_000_000;
const FUTURE: u64 = 3_800_000_000;

#[derive(Clone, Copy, Debug)]
enum Kind {
    Ec,
    Rsa,
}

enum Pair {
    Ec(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

struct Key {
    pkcs8: Vec<u8>,
    pair: Pair,
}

impl Key {
    fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        match self.pair {
            Pair::Ec(_) => algorithm(ECDSA_SHA256),
            Pair::Rsa(_) => with_null(RSA_SHA256),
        }
    }

    fn public_key_info(&self) -> SubjectPublicKeyInfoOwned {
        let (algorithm, key) = match &self.pair {
            Pair::Ec(pair) => {
                let curve = ObjectIdentifier::new_unwrap(P256);
                let mut of_curve = algorithm(EC_PUBLIC_KEY);
                of_curve.parameters =
                    Some(Any::new(Tag::ObjectIdentifier, curve.as_bytes()).unwrap());
                (of_curve, pair.public_key().as_ref())
            }
            Pair::Rsa(pair) => (with_null(RSA_ENCRYPTION), pair.public().as_ref()),
        };
        SubjectPublicKeyInfoOwned {
            algorithm,
            subject_public_key: BitString::from_bytes(key).unwrap(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let random = SystemRandom::new();
        match &self.pair {
            Pair::Ec(pair) => pair.sign(&random, message).unwrap().as_ref().to_vec(),
            Pair::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &random, message, &mut signature)
                    .unwrap();
                signature
            }
        }
    }
}

fn key_of(kind: Kind) -> Key {
    match kind {
        Kind::Ec => key(),
        Kind::Rsa => {
            let private = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).unwrap();
            let pkcs8 = private.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let pair = Pair::Rsa(RsaKeyPair::from_pkcs8(&pkcs8).unwrap());
            Key { pkcs8, pair }
        }
    }
}

fn key() -> Key {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap();
    Key {
        pkcs8: pkcs8.as_ref().to_vec(),
        pair: Pair::Ec(pair),
    }
}

fn algorithm(oid: &str) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    }
}

/// An RSA algorithm identifier, whose parameters are NULL.
fn with_null(oid: &str) -> AlgorithmIdentifierOwned {
    let mut identifier = algorithm(oid);
    identifier.parameters = Some(Any::null());
    identifier
}

fn time(seconds: u64) -> Time {
    Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap())
}

/// An unsigned version 1 certificate of `subject`'s `key`, issued by `issuer`, valid from `not_before`.
fn body(subject: &str, key: &Key, issuer: &str, not_before: u64) -> TbsCertificate {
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
        subject_public_key_info: key.public_key_info(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    }
}

fn extension(oid: &str, value: Vec<u8>) -> Extension {
    Extension {
        extn_id: ObjectIdentifier::new_unwrap(oid),
        critical: false,
        extn_value: OctetString::new(value).unwrap(),
    }
}

fn basic_constraints(ca: bool) -> Extension {
    let constraints = BasicConstraints {
        ca,
        path_len_constraint: None,
    };
    extension(BASIC_CONSTRAINTS, constraints.to_der().unwrap())
}

fn alt_name_localhost() -> Extension {
    let name = GeneralName::DnsName(Ia5String::new("localhost").unwrap());
    let names = SubjectAltName(vec![name]);
    extension(SUBJECT_ALT_NAME, names.to_der().unwrap())
}

fn version_3(mut tbs: TbsCertificate, extensions: Vec<Extension>) -> TbsCertificate {
    tbs.version = x509_cert::Version::V3;
    tbs.extensions = Some(extensions);
    tbs
}

fn sequence(content: Vec<u8>) -> Vec<u8> {
    let header = Header::new(Tag::Sequence, content.len()).unwrap();
    [header.to_der().unwrap(), content].concat()
}

/// `tbs` with a serial number of 24 bytes, which `x509-cert` does not read.
fn long_serial(tbs: &[u8]) -> Vec<u8> {
    let mut reader = SliceReader::new(tbs).unwrap();
    Header::decode(&mut reader).unwrap();
    let mut fields = Vec::new();
    while !reader.is_finished() {
        fields.push(reader.tlv_bytes().unwrap().to_vec());
    }
    let serial = usize::from(fields[0][0] == 0xa0);
    fields[serial] = [vec![0x02, 24], (1..=24).collect()].concat();
    sequence(fields.concat())
}

/// `tbs`, as encoded, signed by `issuer` and named as signed with `outer`.
fn assemble(
    tbs: Vec<u8>,
    outer: AlgorithmIdentifierOwned,
    issuer: &Key,
) -> CertificateDer<'static> {
    let signature = BitString::from_bytes(&issuer.sign(&tbs)).unwrap();
    let parts = [tbs, outer.to_der().unwrap(), signature.to_der().unwrap()];
    CertificateDer::from(sequence(parts.concat()))
}

/// `tbs` signed by `issuer` with the algorithm of its key.
fn issue(mut tbs: TbsCertificate, issuer: &Key) -> CertificateDer<'static> {
    tbs.signature = issuer.signature_algorithm();
    assemble(tbs.to_der().unwrap(), issuer.signature_algorithm(), issuer)
}

/// [`issue`] with a long serial number.
fn issue_long(mut tbs: TbsCertificate, issuer: &Key) -> CertificateDer<'static> {
    tbs.signature = issuer.signature_algorithm();
    let tbs = long_serial(&tbs.to_der().unwrap());
    assemble(tbs, issuer.signature_algorithm(), issuer)
}

/// A version 1 root `CN=ca` and a leaf `CN=localhost` it signed.
struct Chain {
    ca_key: Key,
    ca: CertificateDer<'static>,
    leaf_key: Key,
    leaf: CertificateDer<'static>,
}

fn chain() -> Chain {
    chain_of(Kind::Ec)
}

fn chain_of(kind: Kind) -> Chain {
    let (ca_key, leaf_key) = (key_of(kind), key_of(kind));
    let ca = issue(body("CN=ca", &ca_key, "CN=ca", PAST), &ca_key);
    let leaf = issue(body("CN=localhost", &leaf_key, "CN=ca", PAST), &ca_key);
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
    verify_sent(root, leaf, &[])
}

fn verify_sent(
    root: &CertificateDer<'static>,
    leaf: &CertificateDer<'static>,
    intermediates: &[CertificateDer<'static>],
) -> Result<(), Error> {
    let name = ServerName::try_from("localhost").unwrap();
    verifying(vec![root.clone()], None, &provider())
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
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
    for kind in [Kind::Ec, Kind::Rsa] {
        server_holds_its_key(kind);
    }
}

fn server_holds_its_key(kind: Kind) {
    let chain = chain_of(kind);
    let other = key_of(kind);
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let trusting = || -> Arc<dyn ServerCertVerifier> {
            Arc::new(Trusting {
                provider: provider(),
                host_name: None,
            })
        };
        let checking = || verifying(vec![chain.ca.clone()], None, &provider());
        for verifier in [trusting(), checking()] {
            let held = handshake(verifier.clone(), &chain.leaf, &chain.leaf_key, version);
            assert_eq!(held, Ok(()), "{kind:?} {version:?}");
            assert_eq!(
                handshake(verifier, &chain.leaf, &other, version),
                Err(Error::InvalidCertificate(CertificateError::BadSignature)),
                "{kind:?} {version:?}"
            );
        }
    }
}

#[test]
fn a_version_1_certificate_is_not_valid_before_its_not_before() {
    let chain = chain();
    assert_eq!(verify(&chain.ca, &chain.leaf), Ok(()));
    let tbs = body("CN=localhost", &chain.leaf_key, "CN=ca", FUTURE);
    let early = issue(tbs, &chain.ca_key);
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
        let certificate = assemble(tbs.to_der().unwrap(), algorithm(outer), &chain.ca_key);
        assert!(Version1::parse(&certificate).is_none(), "{what}");
    }
}

#[test]
fn a_root_of_another_name_issued_nothing_whatever_its_key() {
    let chain = chain();
    let tbs = body("CN=other", &chain.ca_key, "CN=other", PAST);
    let renamed = issue(tbs, &chain.ca_key);
    assert_eq!(
        verify(&renamed, &chain.leaf),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}

/// The refusal's lines, when `result` is pgjdbc's.
fn refused_with(result: Result<(), Error>, text: &str) -> bool {
    result.is_err_and(|e| rustls_lines(&e).iter().any(|line| line.contains(text)))
}

/// A version 3 RSA root `CN=ca` that is a CA or not, with a version 1 and a version 3 server certificate it signed.
fn rooted(
    ca: bool,
    issue_root: fn(TbsCertificate, &Key) -> CertificateDer<'static>,
) -> (CertificateDer<'static>, [CertificateDer<'static>; 2]) {
    let (root_key, leaf_key) = (key_of(Kind::Rsa), key());
    let tbs = body("CN=ca", &root_key, "CN=ca", PAST);
    let root = issue_root(version_3(tbs, vec![basic_constraints(ca)]), &root_key);
    let tbs = || body("CN=localhost", &leaf_key, "CN=ca", PAST);
    let first = issue(tbs(), &root_key);
    let third = issue(version_3(tbs(), vec![alt_name_localhost()]), &root_key);
    (root, [first, third])
}

#[test]
fn only_a_root_that_is_a_ca_issues() {
    for issue_root in [issue, issue_long] {
        let (root, leaves) = rooted(true, issue_root);
        for leaf in &leaves {
            assert_eq!(verify(&root, leaf), Ok(()));
        }
        let (root, leaves) = rooted(false, issue_root);
        for leaf in &leaves {
            assert!(refused_with(verify(&root, leaf), "is not a CA certificate"));
        }
    }
}

/// As the JDK: a root with a critical extension that does not decode is not loaded; the same extension not critical
/// counts as no key usage, and as no certificate authority.
#[test]
fn an_extension_that_does_not_decode_counts_as_the_jdk_counts_it() {
    let root_key = key();
    let root = |extensions: Vec<Extension>| {
        let tbs = body("CN=ca", &root_key, "CN=ca", PAST);
        issue(version_3(tbs, extensions), &root_key)
    };
    let broken = |oid: &str, critical: bool| Extension {
        critical,
        ..extension(oid, vec![0x04, 0x01, 0x00])
    };
    for (oid, reason) in [
        (BASIC_CONSTRAINTS, "Invalid encoding of BasicConstraints"),
        (KEY_USAGE, "Too short"),
    ] {
        let extensions = |critical| {
            let mut extensions = vec![broken(oid, critical)];
            if oid == KEY_USAGE {
                extensions.push(basic_constraints(true));
            }
            extensions
        };
        let refused = read_certificates(&root(extensions(true)));
        assert!(matches!(refused, Err(CertsError::Extension(why)) if why == reason));
        let soft = root(extensions(false));
        assert_eq!(anchor::unloadable(&soft), None);
        // rustls-webpki takes no broken basic constraints at all (docs/divergences.md).
        assert_eq!(read_certificates(&soft).is_ok(), oid == KEY_USAGE);
        assert_eq!(anchor::refusal(&soft).is_none(), oid == KEY_USAGE);
    }
}

#[test]
fn a_root_that_cannot_be_read_may_not_issue() {
    let unreadable = CertificateDer::from(vec![0x30, 0x00]);
    assert!(anchor::refusal(&unreadable).is_some());
}

/// A self-signed server certificate for `localhost` that expired, marked for `purpose` only.
fn expired_for_localhost(key: &Key, purpose: &str) -> TbsCertificate {
    let mut tbs = body("CN=localhost", key, "CN=localhost", PAST);
    tbs.validity.not_after = time(PAST + 1_000);
    let usage = ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap(purpose)]);
    let usage = extension(EXTENDED_KEY_USAGE, usage.to_der().unwrap());
    version_3(
        tbs,
        vec![basic_constraints(false), alt_name_localhost(), usage],
    )
}

/// `verify-full`'s verifier of the trust anchor `root`.
fn full(root: &CertificateDer<'static>) -> Arc<dyn ServerCertVerifier> {
    let check = NameCheck::Matching("PgjdbcHostnameVerifier");
    verifying(vec![root.clone()], Some(check), &provider())
}

fn verify_full(
    root: &CertificateDer<'static>,
    leaf: &CertificateDer<'static>,
    intermediates: &[CertificateDer<'static>],
    host: &'static str,
) -> Result<(), Error> {
    verify_full_by("PgjdbcHostnameVerifier", root, leaf, intermediates, host)
}

/// [`verify_full`] with the host name verifier `verifier`.
fn verify_full_by(
    verifier: &'static str,
    root: &CertificateDer<'static>,
    leaf: &CertificateDer<'static>,
    intermediates: &[CertificateDer<'static>],
    host: &'static str,
) -> Result<(), Error> {
    let name = ServerName::try_from(host).unwrap();
    let check = NameCheck::Matching(verifier);
    verifying(vec![root.clone()], Some(check), &provider())
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .map(|_| ())
}

/// Trust in the exact certificate of `sslrootcert`, and in no other: not one of its name and key, not one with its
/// bytes but for the signature. The server must still hold its key and carry the name asked for.
#[test]
fn only_the_pinned_certificate_itself_may_be_expired_and_for_clients() {
    let (key, other) = (key(), key_of(Kind::Ec));
    for issue_pinned in [issue, issue_long] {
        let pinned = issue_pinned(expired_for_localhost(&key, CLIENT_AUTH), &key);
        assert_eq!(verify_full(&pinned, &pinned, &[], "localhost"), Ok(()));
        assert!(refused_with(
            verify_full(&pinned, &pinned, &[], "elsewhere"),
            "could not be verified"
        ));
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            assert_eq!(handshake(full(&pinned), &pinned, &key, version), Ok(()));
            assert_eq!(
                handshake(full(&pinned), &pinned, &other, version),
                Err(Error::InvalidCertificate(CertificateError::BadSignature))
            );
        }
    }
    let pinned = issue(expired_for_localhost(&key, SERVER_AUTH), &key);
    let mut renewed = expired_for_localhost(&key, SERVER_AUTH);
    renewed.validity.not_after = time(PAST + 2_000);
    let mut broken = pinned.as_ref().to_vec();
    *broken.last_mut().unwrap() ^= 1;
    for presented in [
        issue(renewed, &key),
        issue(expired_for_localhost(&other, SERVER_AUTH), &other),
        CertificateDer::from(broken),
    ] {
        assert!(verify_full(&pinned, &presented, &[], "localhost").is_err());
    }
    let unreadable = CertificateDer::from(vec![0x30, 0x00]);
    assert_eq!(
        Verifying::validity(&unreadable, UnixTime::now()),
        Err(Error::InvalidCertificate(CertificateError::BadEncoding))
    );
}

/// A version 3 CA of `key` named `name`, signed by `issuer_key`, with `more` extensions.
fn authority(
    name: &str,
    key: &Key,
    issuer_key: &Key,
    more: Vec<Extension>,
) -> CertificateDer<'static> {
    let mut extensions = vec![basic_constraints(true)];
    extensions.extend(more);
    let tbs = version_3(body(name, key, "CN=ca", PAST), extensions);
    issue(tbs, issuer_key)
}

fn alt_name(name: GeneralName) -> Extension {
    let names = SubjectAltName(vec![name]);
    extension(SUBJECT_ALT_NAME, names.to_der().unwrap())
}

#[test]
fn the_common_name_counts_only_without_alternative_names_and_constraints() {
    let (root_key, mid_key, leaf_key) = (key(), key(), key());
    let root = authority("CN=ca", &root_key, &root_key, vec![]);
    let leaf = |subject: &str, issuer: &str, key: &Key, names: Vec<Extension>| {
        let tbs = body(subject, &leaf_key, issuer, PAST);
        issue(version_3(tbs, names), key)
    };
    let direct = |subject: &str, names: Vec<Extension>| leaf(subject, "CN=ca", &root_key, names);
    let address = || GeneralName::IpAddress(OctetString::new(vec![192, 0, 2, 1]).unwrap());
    let other_name = || GeneralName::DnsName(Ia5String::new("other.invalid").unwrap());
    let refused = |result| refused_with(result, "could not be verified");

    let bare = direct("CN=LocalHost", vec![]);
    assert_eq!(verify_full(&root, &bare, &[], "localhost"), Ok(()));
    assert!(refused(verify_full(&root, &bare, &[], "elsewhere")));
    let by_address = direct("CN=localhost", vec![alt_name(address())]);
    assert_eq!(verify_full(&root, &by_address, &[], "localhost"), Ok(()));
    let named = direct("CN=localhost", vec![alt_name(other_name())]);
    assert!(refused(verify_full(&root, &named, &[], "localhost")));
    let wildcard = direct("CN=*.example.com", vec![]);
    assert!(refused(verify_full(
        &root,
        &wildcard,
        &[],
        "db.example.com"
    )));
    // An address asked for, and an address entry that is another one.
    let numbered = direct("CN=192.0.2.2", vec![alt_name(address())]);
    assert!(refused(verify_full(&root, &numbered, &[], "192.0.2.2")));

    let constraints = NameConstraints {
        permitted_subtrees: Some(vec![GeneralSubtree {
            base: other_name(),
            minimum: 0,
            maximum: None,
        }]),
        excluded_subtrees: None,
    };
    let constraints = extension(NAME_CONSTRAINTS, constraints.to_der().unwrap());
    let below = leaf("CN=localhost", "CN=mid", &mid_key, vec![]);
    let plain = authority("CN=mid", &mid_key, &root_key, vec![]);
    assert_eq!(verify_full(&root, &below, &[plain], "localhost"), Ok(()));
    let constrained = authority("CN=mid", &mid_key, &root_key, vec![constraints]);
    assert!(refused(verify_full(
        &root,
        &below,
        &[constrained],
        "localhost"
    )));
}

/// Trust in a certificate as it stands is for the one the server proves to hold, not for one it sends behind it.
#[test]
fn a_trusted_certificate_sent_behind_the_servers_own_vouches_for_nothing() {
    let (key, stranger) = (key(), key_of(Kind::Ec));
    let root = authority("CN=ca", &key, &key, vec![]);
    let pinned = issue(expired_for_localhost(&key, SERVER_AUTH), &key);
    let own = issue(expired_for_localhost(&stranger, SERVER_AUTH), &stranger);
    for anchor in [&root, &pinned] {
        let sent = std::slice::from_ref(anchor);
        assert!(verify_sent(anchor, &own, sent).is_err());
        assert!(verify_full(anchor, &own, sent, "localhost").is_err());
    }
}

/// A version 3 root `CN=ca`, its key, and a maker of the certificates without alternative names it signs.
fn common_name_leaves() -> (
    CertificateDer<'static>,
    impl Fn(&str) -> CertificateDer<'static>,
) {
    let (root_key, leaf_key) = (key(), key());
    let root = authority("CN=ca", &root_key, &root_key, vec![]);
    let leaf = move |subject: &str| {
        let tbs = body(subject, &leaf_key, "CN=ca", PAST);
        issue(version_3(tbs, vec![]), &root_key)
    };
    (root, leaf)
}

fn name_refused(result: Result<(), Error>) -> bool {
    refused_with(result, "could not be verified")
}

#[test]
fn a_common_name_is_the_whole_host_name() {
    let (root, leaf) = common_name_leaves();
    for subject in ["CN=localhost.evil.example", "CN=local"] {
        let leaf = leaf(subject);
        assert!(
            name_refused(verify_full(&root, &leaf, &[], "localhost")),
            "{subject}"
        );
    }
}

/// pgjdbc's verifier takes the most specific common name, httpclient's the first of the last RDN: here they disagree.
/// `Name::from_str` puts the last RDN of the text first in DER.
#[test]
fn each_verifier_picks_its_own_common_name_of_a_version_3_certificate() {
    let (root, leaf) = common_name_leaves();
    for (subject, pgjdbc, apache) in [
        ("CN=localhost,CN=other.invalid", false, true),
        ("CN=a,CN=localhost", true, false),
    ] {
        let leaf = leaf(subject);
        for (verifier, accepted) in [
            ("PgjdbcHostnameVerifier", pgjdbc),
            (APACHE_VERIFIER, apache),
        ] {
            let result = verify_full_by(verifier, &root, &leaf, &[], "localhost");
            assert_eq!(result.is_ok(), accepted, "{subject} {verifier}");
        }
    }
}

/// Every certificate sent is looked at for name constraints, wherever in the list it is.
#[test]
fn no_common_name_counts_with_a_sent_certificate_that_may_constrain_it() {
    let (root, leaf) = common_name_leaves();
    let leaf = leaf("CN=localhost");
    let mid_key = key();
    let mid = |more| authority("CN=mid", &mid_key, &mid_key, more);
    let plain = mid(vec![]);
    let permitted = NameConstraints {
        permitted_subtrees: Some(vec![GeneralSubtree {
            base: GeneralName::DnsName(Ia5String::new("other.invalid").unwrap()),
            minimum: 0,
            maximum: None,
        }]),
        excluded_subtrees: None,
    };
    let constrained = mid(vec![extension(
        NAME_CONSTRAINTS,
        permitted.to_der().unwrap(),
    )]);
    let undecodable = mid(vec![extension(NAME_CONSTRAINTS, vec![0x04, 0x01, 0x00])]);
    let unreadable = CertificateDer::from(vec![0x30, 0x00]);
    assert_eq!(
        verify_full(&root, &leaf, std::slice::from_ref(&plain), "localhost"),
        Ok(())
    );
    for (what, sent) in [
        ("constrained, second", constrained),
        ("constraints that do not decode", undecodable),
        ("unreadable", unreadable),
    ] {
        let sent = [plain.clone(), sent];
        assert!(
            name_refused(verify_full(&root, &leaf, &sent, "localhost")),
            "{what}"
        );
    }
}

/// An alternative name that does not decode may hold a DNS name. webpki takes no such certificate on a path, so only
/// `NonValidatingFactory` gets here.
#[test]
fn an_alternative_name_that_does_not_decode_keeps_the_common_name_out() {
    let key = key();
    let name = ServerName::try_from("localhost").unwrap();
    let check = NameCheck::Matching("PgjdbcHostnameVerifier");
    let leaf = |more| {
        let tbs = body("CN=localhost", &key, "CN=ca", PAST);
        issue(version_3(tbs, more), &key)
    };
    assert_eq!(check_name(&check, &leaf(vec![]), &[], &name), Ok(()));
    // A sequence, as webpki asks, of something that is no name.
    let names = vec![0x30, 0x03, 0x04, 0x01, 0x00];
    let broken = leaf(vec![extension(SUBJECT_ALT_NAME, names)]);
    assert!(name_refused(check_name(&check, &broken, &[], &name)));
}

/// The JDK's two texts for a signature that does not verify, by whether the certificate names the anchor's key.
#[test]
fn a_root_of_the_same_name_with_another_key_is_refused_as_the_jdk_words_it() {
    let (root_key, signer, leaf_key) = (key(), key(), key());
    let named = |id: u8| {
        let id = SubjectKeyIdentifier(OctetString::new(vec![id; 20]).unwrap());
        extension(SUBJECT_KEY_IDENTIFIER, id.to_der().unwrap())
    };
    let root = authority("CN=ca", &root_key, &root_key, vec![named(1)]);
    let leaf = |key_id: Option<u8>| {
        let mut extensions = vec![alt_name_localhost()];
        if let Some(id) = key_id {
            let id = AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(vec![id; 20]).unwrap()),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            };
            extensions.push(extension(AUTHORITY_KEY_IDENTIFIER, id.to_der().unwrap()));
        }
        let tbs = body("CN=localhost", &leaf_key, "CN=ca", PAST);
        issue(version_3(tbs, extensions), &signer)
    };
    assert!(refused_with(
        verify(&root, &leaf(Some(2))),
        "Path does not chain"
    ));
    for key_id in [Some(1), None] {
        assert!(refused_with(
            verify(&root, &leaf(key_id)),
            "signature check failed"
        ));
    }
}

/// The peer chooses how many certificates it sends: only the first few are tried as the issuer the failure names.
#[test]
fn a_failed_handshake_looks_at_few_issuers() {
    let (root_key, issuer_key, leaf_key, stranger) = (key(), key(), key(), key());
    let root = issue(body("CN=ca", &root_key, "CN=ca", PAST), &root_key);
    let issuer = issue(body("CN=mid", &issuer_key, "CN=ca", PAST), &root_key);
    let leaf = issue(body("CN=localhost", &leaf_key, "CN=mid", PAST), &issuer_key);
    let unsigned = issue(body("CN=mid", &stranger, "CN=ca", PAST), &stranger);
    let named = "basic constraints check failed";
    let mut sent = vec![unsigned; 7];
    sent.push(issuer.clone());
    assert!(refused_with(verify_sent(&root, &leaf, &sent), named));
    sent.insert(0, sent[0].clone());
    assert_eq!(
        verify_sent(&root, &leaf, &sent),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );
}
