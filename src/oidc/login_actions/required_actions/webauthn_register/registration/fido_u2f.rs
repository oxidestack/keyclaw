//! `FIDOU2FAttestationStatementVerifier` of webauthn4j 0.29.3: a `fido-u2f` statement is `sig` and a
//! single `x5c` certificate. The certificate's key must be an EC P-256 key, the signature (ES256) is over
//! `0x00 || rpIdHash || clientDataHash || credentialId || 0x04 || x || y` of the credential's key, the AAGUID of the
//! authenticator data must be zero, and the certificate path is checked as for `packed` (the truststore's anchors).
//! No attestation certificate requirements (subject, CA constraint) apply, as recorded.

use ciborium::value::Value as Cbor;
use x509_cert::{Certificate, der::Decode};

use super::{AttestedParts, CONVERSION, packed};

const BAD_SIGNATURE: &str = "`sig` in attestation statement is not valid signature. Please refer U2F Raw Message Formats. https://fidoalliance.org/specs/fido-u2f-v1.1-id-20160915/fido-u2f-raw-message-formats-v1.1-id-20160915.html";

const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const SECP256R1: &str = "1.2.840.10045.3.1.7";

pub(super) fn verify(
    att_stmt: Option<&Cbor>,
    auth_data: &[u8],
    client_data_hash: &[u8],
    attested: &AttestedParts<'_>,
    anchors: &[Vec<u8>],
) -> Result<(), String> {
    let map = att_stmt.and_then(Cbor::as_map).ok_or(CONVERSION)?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let sig = member("sig")
        .and_then(Cbor::as_bytes)
        .ok_or(CONVERSION)?
        .clone();
    let chain = member("x5c")
        .and_then(Cbor::as_array)
        .ok_or(CONVERSION)?
        .iter()
        .map(|c| c.as_bytes().cloned().ok_or_else(|| CONVERSION.to_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    if chain.len() != 1 {
        return Err("x5c must have exactly one certificate".into());
    }
    let cert = Certificate::from_der(&chain[0]).map_err(|_| CONVERSION.to_owned())?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid.to_string() != EC_PUBLIC_KEY {
        return Err("FIDO-U2F attestation statement supports ECDSA only.".into());
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok());
    if curve.is_none_or(|c| c.to_string() != SECP256R1) {
        return Err("FIDO-U2F attestation statement supports secp256r1 curve only.".into());
    }
    let cose: Cbor =
        ciborium::de::from_reader(attested.cose_key).map_err(|_| CONVERSION.to_owned())?;
    let credential_key = packed::cose_public_key(&cose).unwrap_or_default();
    let mut signed = vec![0u8];
    signed.extend_from_slice(&auth_data[..32]);
    signed.extend_from_slice(client_data_hash);
    signed.extend_from_slice(attested.credential_id);
    signed.extend_from_slice(&credential_key);
    if !packed::verifies(-7, spki.subject_public_key.raw_bytes(), &signed, &sig) {
        return Err(BAD_SIGNATURE.into());
    }
    if attested.aaguid.iter().any(|b| *b != 0) {
        return Err(
            "AAGUID is expected to be zero filled in U2F attestation, but it isn't.".into(),
        );
    }
    if anchors.is_empty() {
        return Err("TrustAnchors are not found".into());
    }
    if !packed::trusted(
        &chain,
        anchors,
        crate::clock::current_time_millis().max(0) as u64 / 1000,
    ) {
        return Err("invalid cert path".into());
    }
    Ok(())
}
