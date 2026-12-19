//! `TPMAttestationStatementVerifier` of webauthn4j 0.29.3: a `tpm` statement carries the TPM's
//! `certInfo` (a `TPMS_ATTEST` of type certify) and `pubArea` (the credential key as a `TPMT_PUBLIC`), signed with the
//! AIK certificate of `x5c`. The checks run in webauthn4j's order: the version, the credential key against the
//! `pubArea`'s unique field, the magic and type of `certInfo`, its `extraData` (the hash of `authData ||
//! clientDataHash`, with the hash of the statement's `alg`), the certified name (the hash of the `pubArea`), the
//! signature over `certInfo`, the AIK certificate's requirements, and the certificate path against the truststore
//! ([`super::packed::trusted`]). A device property verifier is not configured (`NullTPMDevicePropertyVerifier`), so the
//! subject alternative name only has to carry a directory name.

use ciborium::value::Value as Cbor;
use ring::digest;
use x509_cert::{
    Certificate,
    certificate::Version,
    der::Decode,
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, SubjectAltName, name::GeneralName},
};

use super::{AttestedParts, CONVERSION, packed};

const BAD_VERSION: &str = "TPM version is not supported.";
/// What the converters throw for a value outside an enumeration (`TPMGenerated.create` and the like) in the
/// `certInfo`, whose deserializer does not catch it, and for any structure that is not implemented.
const OUT_OF_RANGE: &str = "java.lang.IllegalArgumentException: value is out of range";
const NOT_IMPLEMENTED: &str = "Not implemented feature is called.";
/// A `BufferUnderflowException`'s message.
const UNDERFLOW: &str = "null";
const NO_SAN: &str = "java.lang.IllegalArgumentException: java.security.cert.CertificateParsingException: X.509 Certificate is incomplete: subject field is empty, and SubjectAlternativeName extension is absent";
const SAN_NOT_CRITICAL: &str = "java.lang.IllegalArgumentException: java.security.cert.CertificateParsingException: X.509 Certificate is incomplete: SubjectAlternativeName extension MUST be marked critical when subject field is empty";
const NULL_X5C: &str = "Cannot invoke \"com.webauthn4j.data.attestation.statement.AttestationCertificatePath.isEmpty()\" because \"this.x5c\" is null";
const CAST_TO_RSA: &str = "class sun.security.ec.ECPublicKeyImpl cannot be cast to class java.security.interfaces.RSAPublicKey (sun.security.ec.ECPublicKeyImpl is in module jdk.crypto.ec of loader 'platform'; java.security.interfaces.RSAPublicKey is in module java.base of loader 'bootstrap')";
const CAST_TO_EC: &str = "class sun.security.rsa.RSAPublicKeyImpl cannot be cast to class java.security.interfaces.ECPublicKey (sun.security.rsa.RSAPublicKeyImpl is in module java.base of loader 'bootstrap'; java.security.interfaces.ECPublicKey is in module java.base of loader 'bootstrap')";
const BAD_EXTRA_DATA: &str = "extraData must be equals to the hash of attToBeSigned";
const BAD_NAME: &str = "hash of `attested` doesn't match with name field of certifyInfo";
const BAD_SIGNATURE: &str = "hash of certInfo doesn't match with sig.";
const SIGNATURE_FAILED: &str = "Failed to verify the signature.";
const BAD_KEY: &str = "publicKey in authData and publicKey in unique pubArea doesn't match";
const BAD_AAGUID: &str = "AAGUID in aikCert doesn't match with that in authenticatorData";
const NO_DEVICE_PROPERTY: &str = "The Subject Alternative Name extension of attestation certificate does not contain a TPM device property";
const BAD_EKU: &str =
    "Attestation certificate doesn't contain tcg-kp-AIKCertificate (2.23.133.8.3) OID";
const BAD_CA: &str = "The Basic Constraints extension of attestation certificate must have the CA component set to false";

const TPM_GENERATED: u32 = 0xff54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const AIK_CERTIFICATE_EKU: &str = "2.23.133.8.3";
const AAGUID_EXTENSION: &str = "1.3.6.1.4.1.45724.1.1.4";

/// The statement as its converter reads it.
pub(super) struct Statement {
    ver: String,
    alg: i64,
    x5c: Option<Vec<Vec<u8>>>,
    sig: Vec<u8>,
    cert_info: CertInfo,
    pub_area: PubArea,
}

/// `TPMS_ATTEST` of a certify attestation.
struct CertInfo {
    extra_data: Vec<u8>,
    /// The certified object's name: a `TPMT_HA`.
    name_alg: u16,
    name_digest: Vec<u8>,
    bytes: Vec<u8>,
}

/// `TPMT_PUBLIC` with the key it names.
struct PubArea {
    bytes: Vec<u8>,
    key: PubKey,
}

enum PubKey {
    Rsa { exponent: u32, modulus: Vec<u8> },
    Ecc { curve: u16, x: Vec<u8>, y: Vec<u8> },
}

/// A big-endian reader that fails as `ByteBuffer` does on too little data.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err(UNDERFLOW.to_owned());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| CONVERSION)?,
        ))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| CONVERSION)?,
        ))
    }
    /// A `TPM2B`: a 16-bit size and that many bytes.
    fn sized(&mut self) -> Result<&'a [u8], String> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }
    fn finish(&self) -> Result<(), String> {
        // `input byte array contains surplus data`
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CONVERSION.to_owned())
        }
    }
}

/// `TPMSAttestDeserializer`: an enumeration value it does not know is `value is out of range` (not caught), a
/// type other than certify `NotImplementedException`, and surplus data the converter's own message.
fn cert_info(bytes: &[u8]) -> Result<CertInfo, String> {
    let mut r = Reader(bytes);
    if r.u32()? != TPM_GENERATED {
        return Err(OUT_OF_RANGE.into());
    }
    let kind = r.u16()?;
    if !matches!(kind, 0x8014..=0x801a) {
        return Err(OUT_OF_RANGE.into());
    }
    r.sized()?; // qualifiedSigner
    let extra_data = r.sized()?.to_vec();
    r.take(8 + 4 + 4 + 1)?; // clockInfo
    r.take(8)?; // firmwareVersion
    if kind != TPM_ST_ATTEST_CERTIFY {
        return Err(NOT_IMPLEMENTED.into());
    }
    let name = tpmt_ha(&mut r)?;
    tpmt_ha(&mut r)?; // qualifiedName
    r.finish()?;
    Ok(CertInfo {
        extra_data,
        name_alg: name.0,
        name_digest: name.1,
        bytes: bytes.to_vec(),
    })
}

/// `extractTPMTHA`: a size, the hash algorithm and the digest (the rest of the size).
fn tpmt_ha(r: &mut Reader<'_>) -> Result<(u16, Vec<u8>), String> {
    let size = usize::from(r.u16()?);
    let alg = r.u16()?;
    if !matches!(alg, 0 | 4 | 0x0b | 0x0c | 0x0d | 0x10) {
        return Err(OUT_OF_RANGE.into());
    }
    let digest = r.take(size.checked_sub(2).ok_or(CONVERSION)?)?;
    Ok((alg, digest.to_vec()))
}

/// `TPMTPublicDeserializer`.
fn pub_area(bytes: &[u8]) -> Result<PubArea, String> {
    let mut r = Reader(bytes);
    let kind = r.u16()?;
    if !matches!(kind, 0 | 1 | 0x10 | 0x18 | 0x23) {
        return Err(CONVERSION.to_owned());
    }
    let name_alg = r.u16()?;
    if !matches!(name_alg, 0 | 4 | 0x0b | 0x0c | 0x0d | 0x10) {
        return Err(CONVERSION.to_owned());
    }
    r.u32()?; // objectAttributes
    r.sized()?; // authPolicy
    let key = match kind {
        1 => {
            r.take(2 + 2 + 2)?; // symmetric, scheme, keyBits
            let exponent = r.u32()?;
            PubKey::Rsa {
                exponent,
                modulus: r.sized()?.to_vec(),
            }
        }
        0x23 => {
            r.take(2 + 2)?; // symmetric, scheme
            let curve = r.u16()?;
            if !matches!(curve, 0..=5 | 0x10 | 0x11 | 0x20) {
                return Err(CONVERSION.to_owned());
            }
            r.take(2)?; // kdf
            PubKey::Ecc {
                curve,
                x: r.sized()?.to_vec(),
                y: r.sized()?.to_vec(),
            }
        }
        _ => return Err(NOT_IMPLEMENTED.into()),
    };
    r.finish()?;
    Ok(PubArea {
        bytes: bytes.to_vec(),
        key,
    })
}

/// `TPMAttestationStatement` as the attestation object's `attStmt` is converted (`parse`, before any check of the
/// client data): the members are read in the order of the map (the certificates, `certInfo` and `pubArea` fail as
/// they are read), then the constructor's `must not be null` and `validate` (`x5c` present and not empty).
pub(super) fn statement(att_stmt: Option<&Cbor>) -> Result<Statement, String> {
    let map = att_stmt.and_then(Cbor::as_map).ok_or(CONVERSION)?;
    let mut x5c = None;
    let mut cert_info_read = None;
    let mut pub_area_read = None;
    for (key, value) in map {
        match key.as_text() {
            Some("x5c") => {
                let chain = value
                    .as_array()
                    .ok_or(CONVERSION)?
                    .iter()
                    .map(|c| c.as_bytes().cloned().ok_or_else(|| CONVERSION.to_owned()))
                    .collect::<Result<Vec<_>, _>>()?;
                for der in &chain {
                    parse_certificate(der)?;
                }
                x5c = Some(chain);
            }
            Some("certInfo") => {
                cert_info_read = Some(cert_info(value.as_bytes().ok_or(CONVERSION)?)?);
            }
            Some("pubArea") => {
                pub_area_read = Some(pub_area(value.as_bytes().ok_or(CONVERSION)?)?);
            }
            _ => {}
        }
    }
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let ver = member("ver")
        .and_then(Cbor::as_text)
        .ok_or(CONVERSION)?
        .to_owned();
    let alg = member("alg")
        .and_then(Cbor::as_integer)
        .and_then(|i| i64::try_from(i128::from(i)).ok())
        .ok_or(CONVERSION)?;
    let sig = member("sig")
        .and_then(Cbor::as_bytes)
        .ok_or(CONVERSION)?
        .clone();
    let (Some(cert_info), Some(pub_area)) = (cert_info_read, pub_area_read) else {
        return Err(CONVERSION.into());
    };
    match &x5c {
        None => return Err(NULL_X5C.into()),
        Some(chain) if chain.is_empty() => return Err("x5c must not be empty".into()),
        Some(_) => {}
    }
    Ok(Statement {
        ver,
        alg,
        x5c,
        sig,
        cert_info,
        pub_area,
    })
}

/// A certificate as `CertificateFactory` reads it: Java's `X509CertImpl` refuses an empty subject without a critical
/// subject alternative name.
fn parse_certificate(der: &[u8]) -> Result<Certificate, String> {
    let cert = Certificate::from_der(der).map_err(|_| CONVERSION.to_owned())?;
    let tbs = &cert.tbs_certificate;
    if tbs.subject.0.is_empty() {
        let san = tbs
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == "2.5.29.17");
        match san {
            None => return Err(NO_SAN.into()),
            Some(e) if !e.critical => return Err(SAN_NOT_CRITICAL.into()),
            Some(_) => {}
        }
    }
    Ok(cert)
}

/// The hash of a COSE signature algorithm (`SignatureAlgorithm.getMessageDigestAlgorithm`).
pub(super) fn algorithm_digest(alg: i64) -> Option<&'static digest::Algorithm> {
    Some(match alg {
        -7 | -257 | -37 => &digest::SHA256,
        -35 | -258 | -38 => &digest::SHA384,
        -36 | -259 | -39 | -8 => &digest::SHA512,
        -65535 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        _ => return None,
    })
}

/// `getAlgJcaName` of the name algorithm.
fn name_digest(alg: u16) -> Result<&'static digest::Algorithm, String> {
    Ok(match alg {
        0x04 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        0x0b => &digest::SHA256,
        0x0c => &digest::SHA384,
        0x0d => &digest::SHA512,
        other => {
            let name = if other == 0 {
                "TPM_ALG_ERROR"
            } else {
                "TPM_ALG_NULL"
            };
            return Err(format!("nameAlg '{name}' is not supported."));
        }
    })
}

/// The unsigned number of big-endian bytes, without leading zeros.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// `verifyPublicKeyEquality`: the COSE key of the authenticator data against the `pubArea`'s unique field. A key of
/// the other type than the `pubArea` names is a `ClassCastException`, whose message is shown.
fn check_key(cose_key: &[u8], area: &PubArea) -> Result<(), String> {
    let Ok(cose) = ciborium::de::from_reader::<Cbor, _>(cose_key) else {
        return Err(BAD_KEY.into());
    };
    let Some(map) = cose.as_map() else {
        return Err(BAD_KEY.into());
    };
    let get = |label: i64| {
        map.iter()
            .find(|(k, _)| {
                k.as_integer()
                    .is_some_and(|i| i128::from(i) == i128::from(label))
            })
            .map(|(_, v)| v)
    };
    let bytes = |label: i64| get(label).and_then(Cbor::as_bytes).map(|b| trimmed(b));
    let kty = get(1).and_then(Cbor::as_integer).map(i128::from);
    let same = match (&area.key, kty) {
        (PubKey::Rsa { .. }, Some(2)) => return Err(CAST_TO_RSA.into()),
        (PubKey::Ecc { .. }, Some(3)) => return Err(CAST_TO_EC.into()),
        (PubKey::Rsa { exponent, modulus }, Some(3)) => {
            let exponent = if *exponent == 0 { 65537 } else { *exponent };
            bytes(-1) == Some(trimmed(modulus))
                && bytes(-2) == Some(trimmed(&exponent.to_be_bytes()))
        }
        (PubKey::Ecc { curve, x, y }, Some(2)) => {
            // COSE crv: 1 P-256, 2 P-384, 3 P-521; TPM_ECC_NIST_P256, P384, P521: 3, 4, 5.
            let crv = get(-1).and_then(Cbor::as_integer).map(i128::from);
            let same_curve = matches!((crv, *curve), (Some(1), 3) | (Some(2), 4) | (Some(3), 5));
            same_curve && bytes(-2) == Some(trimmed(x)) && bytes(-3) == Some(trimmed(y))
        }
        _ => false,
    };
    if same { Ok(()) } else { Err(BAD_KEY.into()) }
}

/// `Signature.verify` with the certificate's key: what the JCA throws (a key of the wrong type, a malformed
/// signature) is `Failed to verify the signature.`, a signature that does not verify is the other message.
fn check_signature(alg: i64, cert: &Certificate, message: &[u8], sig: &[u8]) -> Result<(), String> {
    const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    const ED25519: &str = "1.3.101.112";
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_oid = spki.algorithm.oid.to_string();
    let needs = match alg {
        -7 | -35 | -36 => EC_PUBLIC_KEY,
        -8 => ED25519,
        _ => RSA_ENCRYPTION,
    };
    if key_oid != needs {
        return Err(SIGNATURE_FAILED.into());
    }
    if needs == EC_PUBLIC_KEY && !is_der_ecdsa_signature(sig) {
        return Err(SIGNATURE_FAILED.into());
    }
    let key = match needs {
        // ring takes an RSA key as the `RSAPublicKey`, which is what the SubjectPublicKeyInfo's bit string holds.
        _ => spki.subject_public_key.raw_bytes(),
    };
    if !packed::verifies(alg, key, message, sig) {
        return Err(BAD_SIGNATURE.into());
    }
    Ok(())
}

/// `SEQUENCE { INTEGER r, INTEGER s }` filling the whole signature.
fn is_der_ecdsa_signature(sig: &[u8]) -> bool {
    use x509_cert::der::{Reader as _, SliceReader, asn1::UintRef};
    let Ok(mut reader) = SliceReader::new(sig) else {
        return false;
    };
    reader
        .sequence(|seq| {
            UintRef::decode(seq)?;
            UintRef::decode(seq)?;
            Ok(())
        })
        .is_ok()
        && reader.finish(()).is_ok()
}

/// `verifyAikCert`, in webauthn4j's order.
fn verify_aik_certificate(cert: &Certificate) -> Result<(), String> {
    let tbs = &cert.tbs_certificate;
    if tbs.version != Version::V3 {
        return Err("x5c must be version 3.".into());
    }
    if !tbs.subject.0.is_empty() {
        return Err("x5c subject field MUST be set to empty".into());
    }
    verify_subject_alternative_name(cert)?;
    let has_aik_eku = tbs
        .get::<ExtendedKeyUsage>()
        .ok()
        .flatten()
        .is_some_and(|(_, eku)| eku.0.iter().any(|o| o.to_string() == AIK_CERTIFICATE_EKU));
    if !has_aik_eku {
        return Err(BAD_EKU.into());
    }
    let is_ca = tbs
        .get::<BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, bc)| bc.ca);
    if is_ca {
        return Err(BAD_CA.into());
    }
    Ok(())
}

/// `verifySubjectAlternativeName`: the first directory name of the extension is decoded into its attributes (a
/// repeated attribute type fails the decoder); any other outcome is the one message.
fn verify_subject_alternative_name(cert: &Certificate) -> Result<(), String> {
    let san = cert
        .tbs_certificate
        .get::<SubjectAltName>()
        .ok()
        .flatten()
        .ok_or(NO_DEVICE_PROPERTY)?
        .1;
    for entry in &san.0 {
        if let GeneralName::DirectoryName(name) = entry {
            let mut seen = Vec::new();
            for atv in name.0.iter().flat_map(|rdn| rdn.0.iter()) {
                if seen.contains(&atv.oid) {
                    return Err(NO_DEVICE_PROPERTY.into());
                }
                seen.push(atv.oid);
            }
            return Ok(());
        }
    }
    Err(NO_DEVICE_PROPERTY.into())
}

/// `extractAAGUID`: webauthn4j reads the first 16 bytes of the extension's DER value (the OCTET STRING that wraps
/// the extension's content), as `getExtensionValue` returns it.
fn aaguid_extension(cert: &Certificate) -> Option<Vec<u8>> {
    let extension = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id.to_string() == AAGUID_EXTENSION)?;
    let content = extension.extn_value.as_bytes();
    let mut der = vec![0x04];
    match content.len() {
        0..=127 => der.push(content.len() as u8),
        128..=255 => der.extend([0x81, content.len() as u8]),
        n => der.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    der.extend_from_slice(content);
    Some(der)
}

pub(super) fn verify(
    statement: &Statement,
    auth_data: &[u8],
    client_data_hash: &[u8],
    attested: &AttestedParts<'_>,
    anchors: &[Vec<u8>],
) -> Result<(), String> {
    if statement.ver != "2.0" {
        return Err(BAD_VERSION.into());
    }
    check_key(attested.cose_key, &statement.pub_area)?;
    let info = &statement.cert_info;
    let Some(hash) = algorithm_digest(statement.alg) else {
        return Err(format!(
            "COSEAlgorithmIdentifier {} is unknown.",
            statement.alg
        ));
    };
    let mut to_be_signed = auth_data.to_vec();
    to_be_signed.extend_from_slice(client_data_hash);
    if digest::digest(hash, &to_be_signed).as_ref() != info.extra_data {
        return Err(BAD_EXTRA_DATA.into());
    }
    let name_hash = name_digest(info.name_alg)?;
    if digest::digest(name_hash, &statement.pub_area.bytes).as_ref() != info.name_digest {
        return Err(BAD_NAME.into());
    }
    let chain = statement.x5c.as_deref().unwrap_or_default();
    let leaf = chain.first().ok_or("x5c must not be empty")?;
    let cert = parse_certificate(leaf)?;
    check_signature(statement.alg, &cert, &info.bytes, &statement.sig)?;
    verify_aik_certificate(&cert)?;
    if let Some(value) = aaguid_extension(&cert) {
        let mut uuid = [0u8; 16];
        let Some(head) = value.get(..16) else {
            return Err(UNDERFLOW.into());
        };
        uuid.copy_from_slice(head);
        if uuid != *attested.aaguid {
            return Err(BAD_AAGUID.into());
        }
    }
    if anchors.is_empty() {
        return Err("TrustAnchors are not found".into());
    }
    if !packed::trusted(
        chain,
        anchors,
        crate::clock::current_time_millis().max(0) as u64 / 1000,
    ) {
        return Err("invalid cert path".into());
    }
    Ok(())
}
