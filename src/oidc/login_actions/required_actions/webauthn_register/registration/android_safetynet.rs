//! `AndroidSafetyNetAttestationStatementVerifier` of webauthn4j 0.29.3: an `android-safetynet` statement
//! is `ver` and `response`, a JWS whose header carries the certificates (`x5c`) and whose payload is the SafetyNet
//! response. The converter reads it as `attStmt` is converted (before any check of the client data): the JWS in three
//! parts, a header with a known `alg` (or none) and `x5c`, a payload of the response's members, a statement without
//! certificates refused. The verifier then checks, in this order: the response's members are present, the version, the
//! nonce (the SHA-256 of `authenticatorData || clientDataHash`, base64), the certificate's subject name
//! (`attest.android.com`), `ctsProfileMatch`, the timestamp (at most 60 s old, not ahead), the JWS signature with the
//! certificate's key; the certificate path against the truststore follows ([`super::packed::trusted`]).
//! A signature through ring does not cover ES512 and RS1, which the JCA verifies.

use base64::Engine;
use ciborium::value::Value as Cbor;
use ring::{digest, signature};
use serde_json::Value;
use x509_cert::{Certificate, der::Decode};

use super::{AttestedParts, CONVERSION, certificate, packed};

const NO_CERTIFICATE: &str =
    "No attestation certificate is found in android safetynet attestation statement.";
const NULL_X5C: &str = "Cannot invoke \"com.fasterxml.jackson.databind.JsonNode.iterator()\" because \"x5cNode\" is null";
const BACKWARD_THRESHOLD: i64 = 60;

/// The statement as its converter reads it.
pub(super) struct Statement {
    ver: String,
    /// The certificates of the JWS header, as DER.
    x5c: Vec<Vec<u8>>,
    alg: Option<String>,
    /// The JWS's first two parts (what the signature covers) and its signature.
    signed: String,
    signature: Vec<u8>,
    response: Response,
}

/// `Response`: every member may be missing (checked at verification).
struct Response {
    nonce: Option<String>,
    timestamp_ms: Option<i64>,
    apk_package_name: Option<String>,
    apk_certificate_digest: Option<()>,
    apk_digest: Option<String>,
    cts_profile_match: Option<bool>,
    basic_integrity: Option<bool>,
}

fn base64url(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| CONVERSION.to_owned())
}

/// Jackson's coercion of a JSON scalar to a `String` (`null` and a structure are not one).
fn string(v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(CONVERSION.into()),
    }
}

fn boolean(v: &Value) -> Result<Option<bool>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        Value::String(s) if s == "true" => Ok(Some(true)),
        Value::String(s) if s == "false" => Ok(Some(false)),
        Value::Number(n) => Ok(Some(n.as_f64() != Some(0.0))),
        _ => Err(CONVERSION.into()),
    }
}

fn long(v: &Value) -> Result<Option<i64>, String> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .map(Some)
            .ok_or_else(|| CONVERSION.to_owned()),
        Value::String(s) => s
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| CONVERSION.to_owned()),
        _ => Err(CONVERSION.into()),
    }
}

/// `AndroidSafetyNetAttestationStatement` as `attStmt` is converted.
pub(super) fn statement(att_stmt: Option<&Cbor>) -> Result<Statement, String> {
    let map = att_stmt.and_then(Cbor::as_map).ok_or(CONVERSION)?;
    let member = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let response = member("response");
    let ver = member("ver");
    let jws = match response {
        None => None,
        Some(v) => Some(read_jws(v.as_bytes().ok_or(CONVERSION)?)?),
    };
    let ver = ver.and_then(Cbor::as_text).ok_or(CONVERSION)?.to_owned();
    let (alg, x5c, signed, signature, response) = jws.ok_or(CONVERSION)?;
    if x5c.is_empty() {
        return Err(NO_CERTIFICATE.into());
    }
    Ok(Statement {
        ver,
        x5c,
        alg,
        signed,
        signature,
        response,
    })
}

type Jws = (Option<String>, Vec<Vec<u8>>, String, Vec<u8>, Response);

/// `JWSFactory.parse` with the header and the response payload.
fn read_jws(bytes: &[u8]) -> Result<Jws, String> {
    let text = String::from_utf8_lossy(bytes).into_owned();
    // `String.split("\\.")` drops trailing empty strings.
    let mut parts: Vec<&str> = text.split('.').collect();
    while parts.last() == Some(&"") {
        parts.pop();
    }
    let [head, body, sig] = parts[..] else {
        return Err(CONVERSION.into());
    };
    let header: Value =
        serde_json::from_slice(&base64url(head)?).map_err(|_| CONVERSION.to_owned())?;
    let alg = match header.get("alg") {
        None | Some(Value::Null) => None,
        Some(Value::String(a))
            if ["RS1", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]
                .contains(&a.as_str()) =>
        {
            Some(a.clone())
        }
        Some(_) => return Err(CONVERSION.into()),
    };
    let mut x5c = Vec::new();
    match header.get("x5c") {
        None | Some(Value::Null) => return Err(NULL_X5C.into()),
        Some(Value::Array(entries)) => {
            for entry in entries {
                let encoded = match entry {
                    Value::String(s) => s.as_str(),
                    _ => "",
                };
                let der = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| CONVERSION.to_owned())?;
                x5c.push(certificate::first_der(&der).map_err(|_| CONVERSION.to_owned())?);
            }
        }
        Some(_) => return Err(CONVERSION.into()),
    }
    let payload: Value =
        serde_json::from_slice(&base64url(body)?).map_err(|_| CONVERSION.to_owned())?;
    let object = payload.as_object().ok_or(CONVERSION)?;
    let field = |name: &str| object.get(name).unwrap_or(&Value::Null);
    let digests = match field("apkCertificateDigestSha256") {
        Value::Null => None,
        Value::Array(items) => {
            for item in items {
                string(item)?;
            }
            Some(())
        }
        _ => return Err(CONVERSION.into()),
    };
    let response = Response {
        nonce: string(field("nonce"))?,
        timestamp_ms: long(field("timestampMs"))?,
        apk_package_name: string(field("apkPackageName"))?,
        apk_certificate_digest: digests,
        apk_digest: string(field("apkDigestSha256"))?,
        cts_profile_match: boolean(field("ctsProfileMatch"))?,
        basic_integrity: boolean(field("basicIntegrity"))?,
    };
    let signature = base64url(sig)?;
    Ok((alg, x5c, format!("{head}.{body}"), signature, response))
}

pub(super) fn verify(
    statement: &Statement,
    auth_data: &[u8],
    client_data_hash: &[u8],
    _attested: &AttestedParts<'_>,
    anchors: &[Vec<u8>],
) -> Result<(), String> {
    let response = &statement.response;
    // `verifyAttestationStatementNotNull`.
    let Some(nonce) = &response.nonce else {
        return Err("nonce must not be null.".into());
    };
    let Some(timestamp) = response.timestamp_ms else {
        return Err("timeStampMs must not be null.".into());
    };
    if response.apk_package_name.is_none() {
        return Err("apkPackageName must not be null.".into());
    }
    if response.apk_certificate_digest.is_none() {
        return Err("apkCertificateDigestSha256 must not be null.".into());
    }
    if response.apk_digest.is_none() {
        return Err("apkDigestSha256 must not be null.".into());
    }
    let Some(cts) = response.cts_profile_match else {
        return Err("ctsProfileMatch must not be null.".into());
    };
    if response.basic_integrity.is_none() {
        return Err("basicIntegrity must not be null.".into());
    }
    // The version.
    match statement.ver.parse::<i32>() {
        Ok(v) if v < 0 => {
            return Err("The version number of Google Play Services responsible for providing the SafetyNet API doesn't conform minimal requirement.".into());
        }
        Ok(_) => {}
        Err(_) => {
            return Err(
                "`ver` in android safetynet attestation statement cannot be parsed as number."
                    .into(),
            );
        }
    }
    // The nonce.
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(nonce)
        .map_err(|e| base64_message(nonce, &e))?;
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(client_data_hash);
    if digest::digest(&digest::SHA256, &signed).as_ref() != decoded {
        return Err("Nonce in the Android safetynet response doesn't match.".into());
    }
    let leaf = statement.x5c.first().ok_or(NO_CERTIFICATE)?;
    let leaf_certificate = Certificate::from_der(leaf).map_err(|_| CONVERSION.to_owned())?;
    if common_name(&leaf_certificate).as_deref() != Some("attest.android.com") {
        return Err("The attestation certificate is not issued to 'attest.android.com'.".into());
    }
    if !cts {
        return Err("The profile of the device doesn't match the profile of a device that has passed Android Compatibility Test Suite.".into());
    }
    let now = crate::clock::current_time_millis();
    if timestamp < now - BACKWARD_THRESHOLD * 1000 {
        return Err("timestampMs violates backwardThreshold.".into());
    }
    if timestamp > now {
        return Err("timestampMs violates forwardThreshold.".into());
    }
    if !valid_signature(statement, &leaf_certificate) {
        return Err("Android safetynet response in the attestation statement doesn't have a valid signature.".into());
    }
    if anchors.is_empty() {
        return Err("TrustAnchors are not found".into());
    }
    if !packed::trusted(&statement.x5c, anchors, now.max(0) as u64 / 1000) {
        return Err("invalid cert path".into());
    }
    Ok(())
}

/// `java.util.Base64`'s message for the first character it refuses (the ones other messages cover are not told apart).
fn base64_message(text: &str, _error: &base64::DecodeError) -> String {
    match text
        .bytes()
        .find(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')))
    {
        Some(b) => format!("Illegal base64 character {b:x}"),
        None => "Input byte array has wrong 4-byte ending unit".to_owned(),
    }
}

/// The first `CN` of the certificate's subject (`getSubjectCommonName`).
fn common_name(cert: &Certificate) -> Option<String> {
    cert.tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|atv| atv.oid.to_string() == "2.5.4.3")
        .map(|atv| String::from_utf8_lossy(atv.value.value()).into_owned())
}

/// `JWS.isValidSignature`: the header's `alg` with the first certificate's key; false for what the JCA rejects as a key.
fn valid_signature(statement: &Statement, leaf: &Certificate) -> bool {
    let Some(alg) = &statement.alg else {
        return false;
    };
    let key = leaf
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let algorithm: &'static dyn signature::VerificationAlgorithm = match alg.as_str() {
        "ES256" => &signature::ECDSA_P256_SHA256_FIXED,
        "ES384" => &signature::ECDSA_P384_SHA384_FIXED,
        "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
        "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
        _ => return false,
    };
    signature::UnparsedPublicKey::new(algorithm, key)
        .verify(statement.signed.as_bytes(), &statement.signature)
        .is_ok()
}
