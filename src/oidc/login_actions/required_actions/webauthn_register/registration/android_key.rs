//! `AndroidKeyAttestationStatementVerifier` of webauthn4j 0.29.3: an `android-key` statement is a
//! signature over `authenticatorData || clientDataHash` made with the credential key, whose certificate is the first of
//! `x5c`. The checks run in webauthn4j's order: `x5c` not empty, the signature algorithm and the signature (with the
//! certificate's key), the certificate's key against the credential key, then `KeyDescriptionVerifier` on the Android
//! attestation extension (`1.3.6.1.4.1.11129.2.1.17`): the attestation challenge is the client data hash,
//! `allApplications` is absent from both authorization lists, and (`teeEnforcedOnly`, the default) the TEE-enforced list
//! holds origin 0 (generated) and a purpose of sign (2). The certificate path against the truststore follows
//! ([`super::packed::trusted`]).

use ciborium::value::Value as Cbor;
use x509_cert::{Certificate, der::Decode};

use super::{AttestedParts, CONVERSION, asn1, certificate, packed, tpm};

const ATTESTATION_EXTENSION: &str = "1.3.6.1.4.1.11129.2.1.17";
const NO_CERTIFICATE: &str =
    "No attestation certificate is found in android key attestation statement.";
const BAD_SIGNATURE: &str = "`sig` in attestation statement is not valid signature over the concatenation of authenticatorData and clientDataHash.";
const KEY_MISMATCH: &str = "The public key in the first certificate in x5c doesn't matches the credentialPublicKey in the attestedCredentialData in authenticatorData.";
/// A certificate of `x5c` the JDK cannot read, as the deserializer wraps it.
const WRAPPED: &str =
    "java.lang.IllegalArgumentException: java.security.cert.CertificateException: ";

/// The statement as its converter reads it.
pub(super) struct Statement {
    alg: i64,
    sig: Vec<u8>,
    /// The certificates as DER.
    x5c: Vec<Vec<u8>>,
}

/// `AndroidKeyAttestationStatement` as `attStmt` is converted (before any check of the client data): the certificates
/// are read as the members come (an unreadable one is the JDK's message), a missing member is the constructor's `must not
/// be null` wrapped by the converter.
pub(super) fn statement(att_stmt: Option<&Cbor>) -> Result<Statement, String> {
    let map = att_stmt.and_then(Cbor::as_map).ok_or(CONVERSION)?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let x5c = match member("x5c") {
        None => None,
        Some(v) => {
            let mut chain = Vec::new();
            for entry in v.as_array().ok_or(CONVERSION)? {
                let bytes = entry.as_bytes().ok_or(CONVERSION)?;
                chain.push(certificate::first_der(bytes).map_err(|m| format!("{WRAPPED}{m}"))?);
            }
            Some(chain)
        }
    };
    let alg = member("alg")
        .and_then(Cbor::as_integer)
        .and_then(|i| i64::try_from(i128::from(i)).ok())
        .ok_or(CONVERSION)?;
    let sig = member("sig")
        .and_then(Cbor::as_bytes)
        .ok_or(CONVERSION)?
        .clone();
    let x5c = x5c.ok_or(CONVERSION)?;
    Ok(Statement { alg, sig, x5c })
}

pub(super) fn verify(
    statement: &Statement,
    auth_data: &[u8],
    client_data_hash: &[u8],
    attested: &AttestedParts<'_>,
    anchors: &[Vec<u8>],
) -> Result<(), String> {
    let Some(leaf_der) = statement.x5c.first() else {
        return Err(NO_CERTIFICATE.into());
    };
    let leaf = Certificate::from_der(leaf_der).map_err(|_| CONVERSION.to_owned())?;
    let key = leaf
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    if tpm::algorithm_digest(statement.alg).is_none() {
        return Err(format!(
            "COSEAlgorithmIdentifier {} is unknown.",
            statement.alg
        ));
    }
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(client_data_hash);
    if !packed::verifies(statement.alg, key, &signed, &statement.sig) {
        return Err(BAD_SIGNATURE.into());
    }
    let cose: Cbor =
        ciborium::de::from_reader(attested.cose_key).map_err(|_| CONVERSION.to_owned())?;
    if packed::cose_public_key(&cose).as_deref() != Some(key) {
        return Err(KEY_MISMATCH.into());
    }
    key_description(&leaf, client_data_hash)?;
    if anchors.is_empty() {
        return Err("TrustAnchors are not found".into());
    }
    if !packed::trusted(
        &statement.x5c,
        anchors,
        crate::clock::current_time_millis().max(0) as u64 / 1000,
    ) {
        return Err("invalid cert path".into());
    }
    Ok(())
}

/// `KeyDescriptionVerifier.verify`.
fn key_description(leaf: &Certificate, client_data_hash: &[u8]) -> Result<(), String> {
    let extension = leaf
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id.to_string() == ATTESTATION_EXTENSION)
        .ok_or("KeyDescription must not be null")?;
    let description = asn1::Node::parse_structure(extension.extn_value.as_bytes())?;
    if description.child(4)?.primitive()? != client_data_hash {
        return Err("Attestation challenge doesn't match.".into());
    }
    let software = description.child(6)?.structure()?;
    let tee = description.child(7)?.structure()?;
    if software.entry(600)?.is_some() || tee.entry(600)?.is_some() {
        return Err("Key is not scoped properly.".into());
    }
    // `teeEnforcedOnly`: only the TEE-enforced list counts.
    if !tee
        .entry(702)?
        .is_some_and(|origin| origin.integer() == Some(0))
    {
        return Err("Key is not generated in keymaster.".into());
    }
    if !signs(tee.entry(1)?) {
        return Err("Key purpose is invalid.".into());
    }
    Ok(())
}

/// `containsValidPurpose`: a structure with an INTEGER 2 among its items; an item that is not an INTEGER ends the
/// search with false (the exception it throws is caught around the loop).
fn signs(purposes: Option<&asn1::Node>) -> bool {
    let Some(items) = purposes.and_then(asn1::Node::items) else {
        return false;
    };
    for item in items {
        match item.integer() {
            Some(2) => return true,
            Some(_) => {}
            None => return false,
        }
    }
    false
}
