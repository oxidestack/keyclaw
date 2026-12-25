//! Attestation proofs and key attestations of OID4VCI (`AttestationProofValidator`, `AttestationValidatorUtil`,
//! `AttestationProofValidatorFactory`, `StaticAttestationKeyResolver`; keycloak 26.5.3,
//! `services/.../oid4vc/issuance/keybinding/`).
//!
//! An attestation JWT (`typ` `key-attestation+jwt`, or the deprecated `keyattestation+jwt`) is signed by a key the
//! issuer trusts: the `kid` of its header names one of the trusted keys (the realm's own keys, the JWK array of the
//! realm attribute `oid4vc.attestation.trusted_keys` and the realm keys the attribute `oid4vc.attestation.trusted_key_ids`
//! names), or its `x5c` header carries a self-signed certificate. Its payload names the attested keys and, when the
//! credential configuration requires a key attestation, resistance levels (`key_storage`, `user_authentication`).
//!
//! A certificate chain that is not self-signed is validated by Keycloak against the JVM's `cacerts`; keyclaw has no
//! such store and refuses it as the server does when no anchor matches (`Failed to validate x5c certificate chain`).

use std::collections::HashMap;

use serde_json::Value;

use crate::crypto;
use crate::oidc::client_jws::{Jws, jwk_key, verify_asymmetric};

/// `AttestationValidatorUtil.ATTESTATION_JWT_TYP` and the deprecated `LEGACY_ATTESTATION_JWT_TYP`.
pub const ATTESTATION_JWT_TYP: &str = "key-attestation+jwt";
pub const LEGACY_ATTESTATION_JWT_TYP: &str = "keyattestation+jwt";
pub const TRUSTED_KEYS_ATTR: &str = "oid4vc.attestation.trusted_keys";
pub const TRUSTED_KEY_IDS_ATTR: &str = "oid4vc.attestation.trusted_key_ids";

/// `FapiConstant.ALLOWED_ALGORITHMS`, in its order.
const ALLOWED: [&str; 6] = ["PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];

/// `KeyAttestationsRequired`: `None` fields accept every level.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Required {
    pub key_storage: Option<Vec<String>>,
    pub user_authentication: Option<Vec<String>>,
}

/// How a validation ends when it does not produce keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `VCIssuerException(message)`.
    Issuer(String),
    /// `VCIssuerException(ErrorType.INVALID_NONCE, message)`.
    InvalidNonce(String),
    /// Any other exception (`JWSInputException`, `VerificationException`, a runtime exception) with its message;
    /// `AttestationProofValidator.validateProof` wraps it in a `VCIssuerException`.
    Other(String),
}

impl Failure {
    /// `e.getMessage()` of what `AttestationProofValidator.validateProof` throws.
    pub fn message(&self) -> String {
        match self {
            Failure::Issuer(m) | Failure::InvalidNonce(m) => m.clone(),
            Failure::Other(m) => format!("Failed to validate attestation proof: {m}"),
        }
    }

    /// Whether `validateProof` rethrows it as the `VCIssuerException` it is (else it wraps it).
    pub fn is_issuer(&self) -> bool {
        !matches!(self, Failure::Other(_))
    }
}

/// `KeyAttestationJwtBody` (unknown members ignored).
#[derive(Debug, Clone, Default)]
pub struct Body {
    pub iat: Option<i64>,
    pub nonce: Option<String>,
    pub attested_keys: Option<Vec<Value>>,
    pub key_storage: Option<Vec<String>>,
    pub user_authentication: Option<Vec<String>>,
}

/// `StaticAttestationKeyResolver`: trusted JWKs by `kid`.
pub type Trusted = HashMap<String, Value>;

fn issuer(message: impl Into<String>) -> Failure {
    Failure::Issuer(message.into())
}

fn strings(v: &Value, name: &str) -> Result<Option<Vec<String>>, ()> {
    match v.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| match i {
                Value::String(s) => Ok(s.clone()),
                Value::Number(n) => Ok(n.to_string()),
                Value::Bool(b) => Ok(b.to_string()),
                _ => Err(()),
            })
            .collect::<Result<Vec<_>, ()>>()
            .map(Some),
        Some(_) => Err(()),
    }
}

/// `JsonSerialization.readValue(content, KeyAttestationJwtBody.class)`.
fn read_body(content: &[u8]) -> Result<Body, Failure> {
    let text = String::from_utf8_lossy(content).into_owned();
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Err(issuer(format!(
            "Invalid JSON in attestation payload: {text}"
        )));
    };
    let invalid = || issuer("Invalid attestation payload format");
    if !value.is_object() {
        return Err(invalid());
    }
    let iat = match value.get("iat") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(
            n.as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .ok_or_else(invalid)?,
        ),
        Some(Value::String(s)) => Some(s.trim().parse::<i64>().map_err(|_| invalid())?),
        Some(_) => return Err(invalid()),
    };
    let nonce = match value.get("nonce") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(_) => return Err(invalid()),
    };
    let attested_keys = match value.get("attested_keys") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => Some(items.clone()),
        Some(_) => return Err(invalid()),
    };
    Ok(Body {
        iat,
        nonce,
        attested_keys,
        key_storage: strings(&value, "key_storage").map_err(|()| invalid())?,
        user_authentication: strings(&value, "user_authentication").map_err(|()| invalid())?,
    })
}

/// `validateResistanceLevel(provided, accepted, type)`.
fn check_levels(
    provided: Option<&Vec<String>>,
    accepted: Option<&Vec<String>>,
    kind: &str,
) -> Result<(), Failure> {
    let Some(accepted) = accepted.filter(|a| !a.is_empty()) else {
        return Ok(());
    };
    let Some(provided) = provided.filter(|p| !p.is_empty()) else {
        return Err(issuer(format!("{kind} is required but was missing.")));
    };
    if provided.iter().any(|p| accepted.contains(p)) {
        return Ok(());
    }
    Err(issuer(format!(
        "{kind} none of the provided levels from '[{}]' did match any of the accepted levels: [{}]",
        provided.join(", "),
        accepted.join(", ")
    )))
}

/// `validateJwsHeader`.
fn check_header(header: &Value) -> Result<(), Failure> {
    let Some(alg) = header.get("alg").and_then(Value::as_str) else {
        return Err(issuer("Missing algorithm in JWS header"));
    };
    if alg.eq_ignore_ascii_case("none") {
        return Err(issuer("'none' algorithm is not allowed"));
    }
    if !ALLOWED.contains(&alg) {
        return Err(issuer(format!(
            "Unsupported algorithm: {alg}. Allowed algorithms: [{}]",
            ALLOWED.join(", ")
        )));
    }
    let Some(typ) = header.get("typ").filter(|t| !t.is_null()) else {
        return Err(issuer("Missing typ in JWS header"));
    };
    let typ = match typ {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if typ != ATTESTATION_JWT_TYP && typ != LEGACY_ATTESTATION_JWT_TYP {
        return Err(issuer(format!(
            "Invalid JWT typ: expected {ATTESTATION_JWT_TYP}"
        )));
    }
    Ok(())
}

/// `verifierFromX5CChain`: the public key of the first certificate as a JWK. Only a self-signed first certificate is
/// accepted (the server validates any other against the JVM's trust store).
fn x5c_key(chain: &[Value]) -> Result<Value, Failure> {
    use x509_cert::der::{Decode, Encode};
    let fail = |cause: String| {
        Failure::Issuer(format!("Failed to validate x5c certificate chain: {cause}"))
    };
    let mut certs = Vec::new();
    for entry in chain {
        let text = entry.as_str().unwrap_or_default();
        // `Base64.getMimeDecoder()` skips characters outside the alphabet.
        let cleaned: String = text
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            .collect();
        let der = crypto::b64_decode(&cleaned).ok_or_else(|| fail("Illegal base64".into()))?;
        let cert = x509_cert::Certificate::from_der(&der)
            .map_err(|e| fail(format!("Could not parse certificate: {e}")))?;
        certs.push((der, cert));
    }
    let Some((der, first)) = certs.first() else {
        return Err(fail("empty chain".into()));
    };
    let tbs = &first.tbs_certificate;
    let self_signed = tbs.subject.to_der().ok() == tbs.issuer.to_der().ok();
    if !self_signed {
        return Err(fail(
            "PKIX path building failed: unable to find valid certification path to requested target"
                .into(),
        ));
    }
    let spki =
        crypto::der::certificate_spki(der).ok_or_else(|| fail("Unsupported public key".into()))?;
    spki_jwk(&spki)
        .ok_or_else(|| Failure::Issuer("Unsupported public key type in certificate".to_owned()))
}

/// The JWK of a `SubjectPublicKeyInfo` (`RSA` or `EC`).
fn spki_jwk(spki: &[u8]) -> Option<Value> {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    if let Some((curve, x, y)) = crypto::ec::from_spki(spki) {
        return Some(serde_json::json!({
            "kty": "EC",
            "crv": curve.name,
            "x": b64(&crypto::ec::fixed(&x, curve.size)),
            "y": b64(&crypto::ec::fixed(&y, curve.size)),
        }));
    }
    None
}

/// `AttestationValidatorUtil.validateAttestationJwt`.
///
/// `nonce` is `CNonceHandler.verifyCNonce` for the credential endpoint's audience and the nonce endpoint as source.
pub fn validate_attestation_jwt(
    jwt: &str,
    required: Option<&Required>,
    nonce: &dyn Fn(&str) -> bool,
    trusted: &Trusted,
) -> Result<Body, Failure> {
    if crate::oidc::authorize::request_jwe::java_split_dot(jwt).len() != 3 {
        return Err(issuer("Invalid JWT format"));
    }
    let jws = Jws::parse(jwt).map_err(Failure::Other)?;
    let body = read_body(&jws.content)?;
    let header: Value = jwt
        .split('.')
        .next()
        .and_then(crypto::b64url_decode)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| Failure::Other("Parsing error".into()))?;
    check_header(&header)?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let x5c = header
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty());
    let kid = header.get("kid").and_then(Value::as_str);
    let jwk = if let Some(chain) = x5c {
        x5c_key(chain)?
    } else if let Some(kid) = kid {
        trusted.get(kid).cloned().ok_or_else(|| {
            issuer(format!(
                "Key with kid '{kid}' not found in trusted key registry"
            ))
        })?
    } else {
        return Err(issuer(
            "Neither x5c nor kid present in attestation JWT header",
        ));
    };
    let mut key = jwk_key(&jwk)
        .ok_or_else(|| Failure::Other("Could not create a verifier for the key".into()))?;
    key.algorithm = None;
    if !verify_asymmetric(&key, &alg, &jws) {
        return Err(issuer("Could not verify signature of attestation JWT"));
    }

    // `validateAttestationPayload`.
    if body.iat.is_none() {
        return Err(issuer("Missing 'iat' claim in attestation"));
    }
    if let Some(required) = required {
        check_levels(
            body.key_storage.as_ref(),
            required.key_storage.as_ref(),
            "key_storage",
        )?;
        check_levels(
            body.user_authentication.as_ref(),
            required.user_authentication.as_ref(),
            "user_authentication",
        )?;
    }
    let Some(n) = &body.nonce else {
        return Err(issuer("Missing 'nonce' in attestation"));
    };
    if !nonce(n) {
        return Err(Failure::InvalidNonce(
            "The key attestation uses an invalid nonce".into(),
        ));
    }
    if body.attested_keys.is_none() {
        return Err(issuer(
            "Missing required attested_keys claim in attestation",
        ));
    }
    Ok(body)
}

/// `AttestationProofValidator.validateProof`: the attestation proofs of a request against a credential
/// configuration. `has_attestation_type` is whether its `proof_types_supported` lists `attestation`; `required` is
/// the `jwt` entry's `key_attestations_required`.
pub fn validate_proof(
    has_attestation_type: bool,
    required: Option<&Required>,
    proofs: &[String],
    nonce: &dyn Fn(&str) -> bool,
    trusted: &Trusted,
) -> Result<Vec<Value>, Failure> {
    if !has_attestation_type {
        return Err(issuer("Attestation proof type not supported"));
    }
    if proofs.is_empty() {
        return Err(issuer("Expected a proof of type attestation: jwt"));
    }
    if proofs.len() > 1 {
        return Err(issuer(
            "Multiple attestation proofs found; only one is allowed",
        ));
    }
    let body = validate_attestation_jwt(&proofs[0], required, nonce, trusted)?;
    match body.attested_keys {
        Some(keys) if !keys.is_empty() => Ok(keys),
        _ => Err(issuer("No valid attested keys found in attestation proof")),
    }
}

/// `AttestationProofValidatorFactory.loadTrustedKeysFromRealm`: the realm's public keys, then the JWK array of
/// [`TRUSTED_KEYS_ATTR`], then the realm keys [`TRUSTED_KEY_IDS_ATTR`] names (the last wins on a shared `kid`).
pub fn trusted_keys(realm: &crate::realm::Realm) -> Trusted {
    let mut out = Trusted::new();
    let session: Vec<Value> = serde_json::from_str::<Value>(&crate::realm::http::jwks_body(realm))
        .ok()
        .and_then(|v| v.get("keys").and_then(Value::as_array).cloned())
        .unwrap_or_default();
    for jwk in &session {
        if let Some(kid) = jwk.get("kid").and_then(Value::as_str) {
            out.entry(kid.to_owned()).or_insert_with(|| jwk.clone());
        }
    }
    let attr = |name: &str| realm.attributes.get(name).map(String::as_str);
    if let Some(text) = attr(TRUSTED_KEYS_ATTR).filter(|t| !t.trim().is_empty())
        && let Ok(Value::Array(keys)) = serde_json::from_str::<Value>(text)
    {
        for jwk in keys {
            match jwk.get("kid").and_then(Value::as_str) {
                Some(kid) if !kid.trim().is_empty() => {
                    out.insert(kid.to_owned(), jwk.clone());
                }
                _ => {}
            }
        }
    }
    if let Some(ids) = attr(TRUSTED_KEY_IDS_ATTR) {
        for id in ids.split(',').map(str::trim).filter(|i| !i.is_empty()) {
            if let Some(jwk) = session
                .iter()
                .find(|j| j.get("kid").and_then(Value::as_str) == Some(id))
            {
                out.insert(id.to_owned(), jwk.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_follow_the_requirements() {
        let accepted = vec!["high".to_owned(), "moderate".to_owned()];
        assert!(check_levels(None, None, "key_storage").is_ok());
        assert_eq!(
            check_levels(None, Some(&accepted), "key_storage"),
            Err(issuer("key_storage is required but was missing."))
        );
        assert_eq!(
            check_levels(
                Some(&vec!["bad".to_owned()]),
                Some(&accepted),
                "key_storage"
            ),
            Err(issuer(
                "key_storage none of the provided levels from '[bad]' did match any of the accepted levels: [high, moderate]"
            ))
        );
        assert!(
            check_levels(
                Some(&vec!["high".to_owned()]),
                Some(&accepted),
                "key_storage"
            )
            .is_ok()
        );
    }

    #[test]
    fn a_payload_that_is_no_attestation_is_refused() {
        assert_eq!(
            read_body(b"not json").unwrap_err(),
            issuer("Invalid JSON in attestation payload: not json")
        );
        assert_eq!(
            read_body(br#"{"iat":"x"}"#).unwrap_err(),
            issuer("Invalid attestation payload format")
        );
        assert_eq!(
            read_body(br#"{"iat":1,"extra":true}"#).unwrap().iat,
            Some(1)
        );
    }
}
