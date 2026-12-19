//! `PackedAttestationStatementVerifier` of webauthn4j 0.29.3: a `packed` statement is a signature over
//! `authenticatorData || clientDataHash`, made either with the credential's own key (self attestation) or with the
//! key of the first certificate of `x5c`. webauthn4j reads no more of that certificate than its public key and its
//! `id-fido-gen-ce-aaguid` extension, and its `AttestationCertificate.validate` (version 3; subject C, O, OU
//! `Authenticator Attestation` and CN; not a CA certificate). The certificate path is checked afterwards against
//! the truststore's anchors ([`trusted`]), as `DefaultCertPathTrustworthinessVerifier` does for Keycloak, whose
//! truststore always holds at least the default one; a self-signed certificate answers `invalid cert path`.

use ciborium::value::Value as Cbor;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
    ext::pkix::BasicConstraints,
};

use super::{AttestedParts, CONVERSION};

/// `id-fido-gen-ce-aaguid`.
const AAGUID_EXTENSION: &str = "1.3.6.1.4.1.45724.1.1.4";

/// The messages of the exceptions the verifier throws.
const BAD_SIGNATURE: &str = "`sig` in attestation statement is not valid signature over the concatenation of authenticatorData and clientDataHash.";
const AAGUID_MISMATCH: &str =
    "AAGUID in attestation certificate doesn't match the AAGUID in authenticatorData.";
const AAGUID_UNREADABLE: &str = "Failed to extract aaguid from Packed attestation statement.";
const ALG_MISMATCH: &str = "`alg` in attestation statement doesn't match the algorithm of the coseKey in authenticatorData.";

/// The statement's `alg`, `sig` and `x5c`.
struct Statement {
    alg: i64,
    sig: Vec<u8>,
    x5c: Option<Vec<Vec<u8>>>,
}

/// `PackedAttestationStatement` as the attestation object's `attStmt`; a missing `alg` or `sig` is a conversion error
/// as recorded (the constructor's "alg must not be null" is wrapped by the converter).
fn statement(att_stmt: Option<&Cbor>) -> Result<Statement, String> {
    let map = att_stmt.and_then(Cbor::as_map).ok_or(CONVERSION)?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let alg = match member("alg") {
        None => return Err(CONVERSION.into()),
        Some(v) => v
            .as_integer()
            .and_then(|i| i64::try_from(i128::from(i)).ok())
            .ok_or(CONVERSION)?,
    };
    let sig = match member("sig") {
        None => return Err(CONVERSION.into()),
        Some(v) => v.as_bytes().ok_or(CONVERSION)?.clone(),
    };
    let x5c = match member("x5c") {
        None => None,
        Some(v) => Some(
            v.as_array()
                .ok_or(CONVERSION)?
                .iter()
                .map(|c| c.as_bytes().cloned().ok_or_else(|| CONVERSION.to_owned()))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    Ok(Statement { alg, sig, x5c })
}

/// A COSE signature algorithm as webauthn4j's `SignatureAlgorithm` and the JCA verify it.
fn algorithm(alg: i64) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match alg {
        -7 => &signature::ECDSA_P256_SHA256_ASN1,
        -35 => &signature::ECDSA_P384_SHA384_ASN1,
        -257 => &signature::RSA_PKCS1_2048_8192_SHA256,
        -258 => &signature::RSA_PKCS1_2048_8192_SHA384,
        -259 => &signature::RSA_PKCS1_2048_8192_SHA512,
        -37 => &signature::RSA_PSS_2048_8192_SHA256,
        -38 => &signature::RSA_PSS_2048_8192_SHA384,
        -39 => &signature::RSA_PSS_2048_8192_SHA512,
        -8 => &signature::ED25519,
        _ => return None,
    })
}

/// `verifySignature`: false for a key the algorithm cannot use, as the JCA's `InvalidKeyException` is caught.
pub(super) fn verifies(alg: i64, public_key: &[u8], message: &[u8], sig: &[u8]) -> bool {
    algorithm(alg).is_some_and(|a| {
        UnparsedPublicKey::new(a, public_key)
            .verify(message, sig)
            .is_ok()
    })
}

/// The key bytes ring takes, from a COSE key: the uncompressed point of EC2, the `RSAPublicKey` of RSA, the raw key
/// of OKP.
pub(super) fn cose_public_key(cose: &Cbor) -> Option<Vec<u8>> {
    let map = cose.as_map()?;
    let get = |label: i64| {
        map.iter()
            .find(|(k, _)| {
                k.as_integer()
                    .is_some_and(|i| i128::from(i) == i128::from(label))
            })
            .map(|(_, v)| v)
    };
    let bytes = |label: i64| get(label).and_then(Cbor::as_bytes).cloned();
    match get(1)?.as_integer().map(i128::from)? {
        2 => {
            let mut point = vec![4u8];
            point.extend(bytes(-2)?);
            point.extend(bytes(-3)?);
            Some(point)
        }
        3 => Some(rsa_public_key(&bytes(-1)?, &bytes(-2)?)),
        1 => bytes(-2),
        _ => None,
    }
}

/// DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn rsa_public_key(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn length(len: usize, out: &mut Vec<u8>) {
        match len {
            0..=127 => out.push(len as u8),
            128..=255 => out.extend([0x81, len as u8]),
            _ => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
    }
    fn integer(bytes: &[u8], out: &mut Vec<u8>) {
        let bytes = match bytes.iter().position(|b| *b != 0) {
            Some(i) => &bytes[i..],
            None => &[0],
        };
        let pad = bytes[0] & 0x80 != 0;
        out.push(0x02);
        length(bytes.len() + usize::from(pad), out);
        if pad {
            out.push(0);
        }
        out.extend(bytes);
    }
    let mut body = Vec::new();
    integer(n, &mut body);
    integer(e, &mut body);
    let mut out = vec![0x30];
    length(body.len(), &mut out);
    out.extend(body);
    out
}

/// The certificate's key as ring takes it and its AAGUID extension (`extractAAGUIDFromAttestationCertificate`).
fn certificate(der: &[u8]) -> Result<(Vec<u8>, Option<[u8; 16]>), String> {
    let cert = Certificate::from_der(der).map_err(|_| CONVERSION.to_owned())?;
    let tbs = &cert.tbs_certificate;
    let key = tbs
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let mut aaguid = None;
    for extension in tbs.extensions.iter().flatten() {
        if extension.extn_id.to_string() == AAGUID_EXTENSION {
            // The extension's value is an OCTET STRING of the 16 bytes.
            let value = extension.extn_value.as_bytes();
            let bytes = match value {
                [0x04, 16, rest @ ..] if rest.len() == 16 => rest,
                _ => return Err(AAGUID_UNREADABLE.into()),
            };
            aaguid = Some(<[u8; 16]>::try_from(bytes).map_err(|_| AAGUID_UNREADABLE.to_owned())?);
        }
    }
    Ok((key, aaguid))
}

/// `verify`: the statement's signature over `authenticatorData || clientDataHash`.
pub(super) fn verify(
    att_stmt: Option<&Cbor>,
    auth_data: &[u8],
    client_data_hash: &[u8],
    attested: &AttestedParts<'_>,
    anchors: &[Vec<u8>],
) -> Result<(), String> {
    let statement = statement(att_stmt)?;
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(client_data_hash);
    // An empty `x5c` array reads as no `x5c` (recorded: such a statement registers as a self attestation).
    if let Some(chain) = statement.x5c.as_ref().filter(|c| !c.is_empty()) {
        let leaf = &chain[0];
        let (key, aaguid) = certificate(leaf)?;
        if !verifies(statement.alg, &key, &signed, &statement.sig) {
            return Err(BAD_SIGNATURE.into());
        }
        validate(leaf)?;
        if aaguid.is_some_and(|a| a != *attested.aaguid) {
            return Err(AAGUID_MISMATCH.into());
        }
        if anchors.is_empty() {
            return Err("TrustAnchors are not found".into());
        }
        if !trusted(
            chain,
            anchors,
            crate::clock::current_time_millis().max(0) as u64 / 1000,
        ) {
            return Err("invalid cert path".into());
        }
        return Ok(());
    }
    // Self attestation.
    let cose: Cbor =
        ciborium::de::from_reader(attested.cose_key).map_err(|_| CONVERSION.to_owned())?;
    let key_alg = cose.as_map().and_then(|m| {
        m.iter()
            .find(|(k, _)| k.as_integer().is_some_and(|i| i128::from(i) == 3))
            .and_then(|(_, v)| v.as_integer())
            .map(i128::from)
    });
    if key_alg != Some(i128::from(statement.alg)) {
        return Err(ALG_MISMATCH.into());
    }
    let key = cose_public_key(&cose).unwrap_or_default();
    if !verifies(statement.alg, &key, &signed, &statement.sig) {
        return Err(BAD_SIGNATURE.into());
    }
    Ok(())
}

/// `AttestationCertificate.validate`, in webauthn4j's order.
fn validate(der: &[u8]) -> Result<(), String> {
    let cert = Certificate::from_der(der).map_err(|_| CONVERSION.to_owned())?;
    let tbs = &cert.tbs_certificate;
    if tbs.version != x509_cert::certificate::Version::V3 {
        return Err("Attestation certificate must be version 3".into());
    }
    let attribute = |oid: &str| {
        tbs.subject
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .find_map(|atv| {
                (atv.oid.to_string() == oid)
                    .then(|| String::from_utf8_lossy(atv.value.value()).into_owned())
            })
    };
    if attribute("2.5.4.6").is_none_or(|v| v.is_empty()) {
        return Err("Subject-C must be present".into());
    }
    if attribute("2.5.4.10").is_none_or(|v| v.is_empty()) {
        return Err("Subject-O must be present".into());
    }
    if attribute("2.5.4.11").as_deref() != Some("Authenticator Attestation") {
        return Err("Subject-OU must be present".into());
    }
    if attribute("2.5.4.3").is_none_or(|v| v.is_empty()) {
        return Err("Subject-CN must be present".into());
    }
    if is_ca(&cert) {
        return Err("Attestation certificate must not be CA certificate".into());
    }
    Ok(())
}

fn is_ca(cert: &Certificate) -> bool {
    cert.tbs_certificate
        .get::<BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, bc)| bc.ca)
}

/// The PKIX check `DefaultCertPathTrustworthinessVerifier` runs without revocation: every certificate is valid at
/// `now` (seconds) and issued by the next one of the chain, which must be a CA certificate, and the last one is issued
/// by a trust anchor.
pub(super) fn trusted(chain: &[Vec<u8>], anchors: &[Vec<u8>], now: u64) -> bool {
    let Ok(certs) = chain
        .iter()
        .map(|c| Certificate::from_der(c))
        .collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let anchors: Vec<Certificate> = anchors
        .iter()
        .filter_map(|a| Certificate::from_der(a).ok())
        .collect();
    for (i, cert) in certs.iter().enumerate() {
        let validity = &cert.tbs_certificate.validity;
        if validity.not_before.to_unix_duration().as_secs() > now
            || validity.not_after.to_unix_duration().as_secs() < now
        {
            return false;
        }
        let issued_by = |issuer: &Certificate| {
            issuer.tbs_certificate.subject == cert.tbs_certificate.issuer && signed_by(cert, issuer)
        };
        let ok = match certs.get(i + 1) {
            Some(next) => is_ca(next) && issued_by(next),
            None => anchors.iter().any(issued_by),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The certificate's signature, checked with the issuer's key.
fn signed_by(cert: &Certificate, issuer: &Certificate) -> bool {
    let algorithm: &'static dyn VerificationAlgorithm =
        match cert.signature_algorithm.oid.to_string().as_str() {
            "1.2.840.10045.4.3.2" => &signature::ECDSA_P256_SHA256_ASN1,
            "1.2.840.10045.4.3.3" => &signature::ECDSA_P384_SHA384_ASN1,
            "1.2.840.113549.1.1.11" => &signature::RSA_PKCS1_2048_8192_SHA256,
            "1.2.840.113549.1.1.12" => &signature::RSA_PKCS1_2048_8192_SHA384,
            "1.2.840.113549.1.1.13" => &signature::RSA_PKCS1_2048_8192_SHA512,
            "1.3.101.112" => &signature::ED25519,
            _ => return false,
        };
    let (Ok(tbs), Some(sig)) = (cert.tbs_certificate.to_der(), cert.signature.as_bytes()) else {
        return false;
    };
    let key = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    UnparsedPublicKey::new(algorithm, key)
        .verify(&tbs, sig)
        .is_ok()
}
