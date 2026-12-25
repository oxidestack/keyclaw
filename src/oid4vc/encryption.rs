//! Credential request and response encryption of `OID4VCIssuerEndpoint.requestCredential` (26.5.3): a JWE request
//! (`validateRequestEncryption`, `decryptCredentialRequest`: the realm `ENC` key the header's `kid` names unwraps the
//! content key, `A256GCM` and optionally `DEF` compression), and a response encrypted to the JWK of the request's
//! `credential_response_encryption` (`validateEncryptionParameters`, `selectKeyManagementAlg`,
//! `encryptCredentialResponse`).

use std::io::{Read, Write};

use super::well_known;
use crate::json::Json;
use crate::oidc::authorize::request_jwe::{ContentEncryption, java_split_dot, unwrap_cek};
use crate::oidc::authorize::response_jwe::encode_jwe;
use crate::oidc::client_jws::java_b64url_decode;
use crate::realm::Realm;

/// `OID4VCIssuerWellKnownProvider.getCredentialRequestEncryption`: present when the realm has an asymmetric `ENC` key.
pub(super) struct RequestMetadata {
    pub required: bool,
    /// `zip_values_supported`: left out when the realm names none.
    pub zip: Option<Vec<String>>,
}

/// `Err` is the uncaught exception's text of `getConfig` (a required request encryption with no key).
pub(super) fn request_metadata(realm: &Realm) -> Result<Option<RequestMetadata>, String> {
    let required = well_known::encryption_required(realm);
    if super::issuer_metadata::encryption_jwks(realm).is_empty() {
        if required {
            return Err("java.lang.IllegalStateException: Missing encryption keys for required credential_request_encryption.".to_owned());
        }
        return Ok(None);
    }
    Ok(Some(RequestMetadata {
        required,
        zip: well_known::zip_algorithms(realm),
    }))
}

/// `CredentialResponseEncryption` of a request.
pub(super) struct Params {
    pub enc: Option<String>,
    pub zip: Option<String>,
    pub jwk: Option<Jwk>,
}

pub(super) struct Jwk {
    raw: Json,
    kty: Option<String>,
    alg: Option<String>,
    usage: Option<String>,
}

/// How an encryption step ends when it is not the credential.
pub(super) enum Failure {
    /// `INVALID_ENCRYPTION_PARAMETERS` with this description.
    Invalid(String),
    /// `WebApplicationException` with an `ErrorResponse` carrying only a description (a 400).
    Description(String),
    /// An uncaught exception (the 500); the text goes to the log.
    Uncaught(String),
}

const INVALID_REQUEST_LOCATION: &str =
    "\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: ";

/// The `line` and `column` Jackson reports for the value at `path` of `src` (the first character of its token).
fn locate(src: &str, path: &[&str]) -> (usize, usize) {
    let chars: Vec<char> = src.chars().collect();
    let skip_ws = |mut i: usize| {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        i
    };
    fn skip_string(chars: &[char], mut i: usize) -> usize {
        i += 1;
        while i < chars.len() && chars[i] != '"' {
            i += if chars[i] == '\\' { 2 } else { 1 };
        }
        i + 1
    }
    fn skip_value(chars: &[char], i: usize) -> usize {
        let skip_ws = |mut i: usize| {
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            i
        };
        match chars.get(i) {
            Some('"') => skip_string(chars, i),
            Some('{') | Some('[') => {
                let object = chars[i] == '{';
                let mut j = skip_ws(i + 1);
                while j < chars.len() && chars[j] != '}' && chars[j] != ']' {
                    if object {
                        j = skip_string(chars, j);
                        j = skip_ws(j) + 1;
                        j = skip_ws(j);
                    }
                    j = skip_value(chars, j);
                    j = skip_ws(j);
                    if chars.get(j) == Some(&',') {
                        j = skip_ws(j + 1);
                    }
                }
                j + 1
            }
            _ => {
                let mut j = i;
                while j < chars.len() && !matches!(chars[j], ',' | '}' | ']') {
                    j += 1;
                }
                j
            }
        }
    }
    let mut i = skip_ws(0);
    for key in path {
        if chars.get(i) != Some(&'{') {
            break;
        }
        let mut j = skip_ws(i + 1);
        let mut found = None;
        while j < chars.len() && chars[j] == '"' {
            let end = skip_string(&chars, j);
            let name: String = chars[j + 1..end - 1].iter().collect();
            let value = skip_ws(skip_ws(end) + 1);
            if name == *key {
                found = Some(value);
                break;
            }
            j = skip_ws(skip_value(&chars, value));
            if chars.get(j) == Some(&',') {
                j = skip_ws(j + 1);
            }
        }
        match found {
            Some(v) => i = v,
            None => break,
        }
    }
    let line = chars[..i.min(chars.len())]
        .iter()
        .filter(|c| **c == '\n')
        .count()
        + 1;
    let line_start = chars[..i.min(chars.len())]
        .iter()
        .rposition(|c| *c == '\n')
        .map_or(0, |p| p + 1);
    (line, i - line_start + 1)
}

/// Jackson's message for a value of the wrong shape: `target` is the Java type, `chain` the reference chain.
fn shape_error(
    src: &str,
    path: &[&str],
    target: &str,
    chain: &[(&str, &str)],
    value: &Json,
) -> String {
    let (line, column) = locate(src, path);
    let head = match value {
        Json::Array(_) | Json::Object(_) => {
            let (what, token) = if matches!(value, Json::Array(_)) {
                ("Array", "START_ARRAY")
            } else {
                ("Object", "START_OBJECT")
            };
            format!(
                "Cannot deserialize value of type `{target}` from {what} value (token `JsonToken.{token}`)"
            )
        }
        _ => {
            let (kind, shown) = match value {
                Json::String(s) => (
                    "String-argument constructor/factory method to deserialize from String value",
                    format!("('{s}')"),
                ),
                Json::Bool(b) => (
                    "boolean/Boolean-argument constructor/factory method to deserialize from boolean value",
                    format!("({b})"),
                ),
                Json::Number(n) if n.contains(['.', 'e', 'E']) => (
                    "double/Double-argument constructor/factory method to deserialize from Number value",
                    format!("({n})"),
                ),
                Json::Number(n) => (
                    "int/Int-argument constructor/factory method to deserialize from Number value",
                    format!("({n})"),
                ),
                _ => ("", String::new()),
            };
            format!(
                "Cannot construct instance of `{target}` (although at least one Creator exists): no {kind} {shown}"
            )
        }
    };
    let chain = chain
        .iter()
        .map(|(class, field)| format!("{class}[\"{field}\"]"))
        .collect::<Vec<_>>()
        .join("->");
    format!(
        "{head}{INVALID_REQUEST_LOCATION}{line}, column: {column}] (through reference chain: {chain})"
    )
}

const REQUEST_CLASS: &str = "org.keycloak.protocol.oid4vc.model.CredentialRequest";
const RESPONSE_ENCRYPTION: &str = "org.keycloak.protocol.oid4vc.model.CredentialResponseEncryption";
const JWK_CLASS: &str = "org.keycloak.jose.jwk.JWK";

/// A `String` property: strings, numbers and booleans as their text.
fn string_property(
    src: &str,
    path: &[&str],
    chain: &[(&str, &str)],
    value: &Json,
) -> Result<Option<String>, String> {
    match value {
        Json::Null => Ok(None),
        Json::String(s) => Ok(Some(s.clone())),
        Json::Number(n) => Ok(Some(n.clone())),
        Json::Bool(b) => Ok(Some(b.to_string())),
        _ => Err(shape_error(src, path, "java.lang.String", chain, value)),
    }
}

/// `credential_response_encryption` as Jackson binds it. `Err` is the exception's message.
pub(super) fn parse_params(value: &Json, src: &str) -> Result<Option<Params>, String> {
    const KEY: &str = "credential_response_encryption";
    let outer = [(REQUEST_CLASS, KEY)];
    let members = match value {
        Json::Null => return Ok(None),
        Json::Object(m) => m,
        other => {
            return Err(shape_error(src, &[KEY], RESPONSE_ENCRYPTION, &outer, other));
        }
    };
    let mut params = Params {
        enc: None,
        zip: None,
        jwk: None,
    };
    for (name, v) in members {
        match name.as_str() {
            "enc" | "zip" => {
                let chain = [(REQUEST_CLASS, KEY), (RESPONSE_ENCRYPTION, name.as_str())];
                let t = string_property(src, &[KEY, name], &chain, v)?;
                if name == "enc" {
                    params.enc = t;
                } else {
                    params.zip = t;
                }
            }
            "jwk" => {
                let chain = [(REQUEST_CLASS, KEY), (RESPONSE_ENCRYPTION, "jwk")];
                let Json::Object(fields) = v else {
                    if matches!(v, Json::Null) {
                        continue;
                    }
                    return Err(shape_error(src, &[KEY, "jwk"], JWK_CLASS, &chain, v));
                };
                let mut jwk = Jwk {
                    raw: v.clone(),
                    kty: None,
                    alg: None,
                    usage: None,
                };
                for (field, fv) in fields {
                    if !matches!(field.as_str(), "kty" | "alg" | "use" | "kid") {
                        continue;
                    }
                    let chain = [
                        (REQUEST_CLASS, KEY),
                        (RESPONSE_ENCRYPTION, "jwk"),
                        (JWK_CLASS, field.as_str()),
                    ];
                    let t = string_property(src, &[KEY, "jwk", field], &chain, fv)?;
                    match field.as_str() {
                        "kty" => jwk.kty = t,
                        "alg" => jwk.alg = t,
                        "use" => jwk.usage = t,
                        _ => {}
                    }
                }
                params.jwk = Some(jwk);
            }
            _ => {}
        }
    }
    Ok(Some(params))
}

/// `selectKeyManagementAlg`: the JWK's `alg` when the realm supports it, `None` when the JWK names none (or the realm
/// has none), `Err` (the uncaught `IllegalArgumentException`) when the realm does not support it.
fn select_alg(realm: &Realm, jwk: &Jwk) -> Result<Option<String>, Failure> {
    let supported = well_known::supported_encryption_algorithms(realm);
    if supported.is_empty() {
        return Ok(None);
    }
    let Some(alg) = &jwk.alg else {
        return Ok(None);
    };
    if supported.contains(alg) {
        return Ok(Some(alg.clone()));
    }
    Err(Failure::Uncaught(format!(
        "java.lang.IllegalArgumentException: JWK algorithm '{alg}' is not supported. Supported algorithms: [{}]",
        supported.join(", ")
    )))
}

/// `validateEncryptionParameters`.
fn validate_parameters(params: &Params) -> Result<&Jwk, Failure> {
    let mut missing = Vec::new();
    if params.enc.is_none() {
        missing.push("enc");
    }
    if params.jwk.is_none() {
        missing.push("jwk");
    }
    if !missing.is_empty() {
        return Err(Failure::Invalid(format!(
            "Missing required parameters: {}",
            missing.join(", ")
        )));
    }
    let jwk = params.jwk.as_ref().expect("checked");
    // `isValidJwkForEncryption`.
    if jwk.usage.as_deref().is_some_and(|u| u != "enc") {
        return Err(Failure::Invalid(
            "Invalid JWK: Not suitable for encryption".to_owned(),
        ));
    }
    Ok(jwk)
}

/// The checks of `requestCredential` once the caller is authenticated, before any credential is made.
pub(super) fn validate_response(realm: &Realm, params: &Params) -> Result<(), Failure> {
    let jwk = validate_parameters(params)?;
    if select_alg(realm, jwk)?.is_none() {
        return Err(Failure::Invalid(format!(
            "No supported key management algorithm (alg) for provided JWK (kty={})",
            jwk.kty.as_deref().unwrap_or("null")
        )));
    }
    let enc = params.enc.as_deref().unwrap_or_default();
    // `CredentialResponseEncryptionMetadata.getEncValuesSupported`.
    if enc != "A256GCM" {
        return Err(Failure::Invalid(format!(
            "Unsupported content encryption algorithm: enc={enc}"
        )));
    }
    if let Some(zip) = &params.zip
        && !well_known::zip_algorithms(realm).is_some_and(|z| z.contains(zip))
    {
        return Err(Failure::Invalid(format!(
            "Unsupported compression parameter: zip={zip}"
        )));
    }
    Ok(())
}

/// `encryptCredentialResponse`: the compact JWE of `body` for the request's JWK.
pub(super) fn encrypt_response(
    realm: &Realm,
    params: &Params,
    body: &str,
) -> Result<String, Failure> {
    let jwk = validate_parameters(params)?;
    let invalid_jwk = || Failure::Invalid("Invalid JWK: Failed to parse public key.".to_owned());
    let alg = select_alg(realm, jwk)?.unwrap_or_default();
    // SunRsaSign takes a modulus of 505 to 511 bits as one of 512 (its length rounded up to whole bytes), and the
    // cipher then finds the block too short for the content key.
    if let Some(block) = rounded_up_modulus(&jwk.raw.value()) {
        let padding = match alg.as_str() {
            "RSA-OAEP" => Some(42),
            "RSA-OAEP-256" => Some(66),
            _ => None,
        };
        if let Some(padding) = padding {
            return Err(Failure::Description(format!(
                "Encryption operation failed: org.keycloak.jose.jwe.JWEException: javax.crypto.IllegalBlockSizeException: Data must not be longer than {} bytes",
                block.saturating_sub(padding)
            )));
        }
    }
    let key = crate::oidc::client_jws::jwk_key(&jwk.raw.value()).ok_or_else(invalid_jwk)?;
    let mut content = body.as_bytes().to_vec();
    if let Some(zip) = &params.zip {
        if zip != "DEF" {
            return Err(Failure::Uncaught(format!(
                "java.lang.IllegalArgumentException: Unsupported compression algorithm: {zip}"
            )));
        }
        // `DeflateUtil.encode`: raw deflate.
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        let _ = encoder.write_all(&content);
        content = encoder.finish().unwrap_or_default();
    }
    let enc = params.enc.as_deref().unwrap_or_default();
    encode_jwe(&alg, enc, params.zip.as_deref(), &key, &content).map_err(|cause| {
        Failure::Description(format!(
            "Encryption operation failed: org.keycloak.jose.jwe.JWEException: {cause}"
        ))
    })
}

/// The block size in bytes (64) of an RSA JWK whose modulus has 505 to 511 bits.
fn rounded_up_modulus(jwk: &serde_json::Value) -> Option<usize> {
    if jwk.get("kty").and_then(serde_json::Value::as_str) != Some("RSA") {
        return None;
    }
    let n = java_b64url_decode(jwk.get("n")?.as_str()?).ok()?;
    let first = n.iter().position(|b| *b != 0)?;
    let bits = (n.len() - first) * 8 - n[first].leading_zeros() as usize;
    (505..512).contains(&bits).then_some(64)
}

/// A message `e.getMessage()` gives for an `IllegalArgumentException`: the text after the class name.
fn message_of(exception: &str) -> String {
    match exception.split_once(": ") {
        Some((class, text)) if class.starts_with("java.") => text.to_owned(),
        _ => exception.to_owned(),
    }
}

/// Jackson's text for content that starts with a token that is no JSON value (`Unrecognized token 'x': was expecting
/// ...`); other syntax errors are not told apart (`None`). The token is the run of Java identifier characters; the column
/// is one past the character the scanner stopped on, and a `byte[]` source has also consumed the delimiter after it.
pub(super) fn json_syntax_error(text: &str, bytes: bool) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let start = chars
        .iter()
        .position(|c| !c.is_whitespace())
        .unwrap_or(chars.len());
    if !chars
        .get(start)
        .is_some_and(|c| c.is_alphabetic() || matches!(c, '_' | '$'))
    {
        return None;
    }
    let mut end = start;
    while end < chars.len() && (chars[end].is_alphanumeric() || matches!(chars[end], '_' | '$')) {
        end += 1;
    }
    let token: String = chars[start..end].iter().collect();
    let line = chars[..end].iter().filter(|c| **c == '\n').count() + 1;
    let line_start = chars[..end]
        .iter()
        .rposition(|c| *c == '\n')
        .map_or(0, |p| p + 1);
    let column = end - line_start + 1 + usize::from(bytes && end < chars.len());
    Some(format!(
        "Unrecognized token '{token}': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false'){INVALID_REQUEST_LOCATION}{line}, column: {column}]"
    ))
}

/// `decryptCredentialRequest` up to the content: the JWE's plain text. `Err` is the `JWEException`'s message.
pub(super) fn decrypt_request(
    realm: &Realm,
    jwe: &str,
    meta: &RequestMetadata,
) -> Result<Vec<u8>, String> {
    use crate::realm::Material;
    let parts = java_split_dot(jwe);
    if parts.len() != 5 {
        return Err("Not a JWE String".into());
    }
    let decode = |s: &str| java_b64url_decode(s).map_err(|e| message_of(&e));
    let iv = decode(parts[2])?;
    let cipher = decode(parts[3])?;
    let tag = decode(parts[4])?;
    let header_text = String::from_utf8_lossy(&decode(parts[0])?).into_owned();
    let header: serde_json::Value = serde_json::from_str(&header_text).map_err(|e| {
        format!(
            "com.fasterxml.jackson.core.JsonParseException: {}",
            json_syntax_error(&header_text, true).unwrap_or_else(|| e.to_string())
        )
    })?;
    let enc = header
        .get("enc")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    // `getEncValuesSupported().contains(enc)`: a null `enc` is an NPE without a message.
    let Some(enc) = enc else {
        return Err("null".into());
    };
    if enc != "A256GCM" {
        return Err("INVALID_ENCRYPTION_PARAMETERS".into());
    }
    let zip = header.get("zip").and_then(|v| v.as_str());
    if let Some(zip) = zip
        && (zip != "DEF"
            || !meta
                .zip
                .as_ref()
                .is_some_and(|z| z.iter().any(|s| s == zip)))
    {
        return Err("INVALID_ENCRYPTION_PARAMETERS".into());
    }
    let Some(kid) = header.get("kid").and_then(|v| v.as_str()) else {
        return Err("Missing kid in JWE header".into());
    };
    let matching: Vec<_> = realm
        .keys
        .iter()
        .filter(|k| k.key_use == "ENC" && k.kid == kid)
        .collect();
    if matching.is_empty() {
        return Err(format!("No encryption key found for kid: {kid}"));
    }
    if matching.len() > 1 {
        return Err(format!("Multiple encryption keys found for kid: {kid}"));
    }
    let key = matching[0];
    if !matches!(key.material, Material::Rsa { .. } | Material::Ec { .. }) {
        return Err("Failed to decrypt JWE: java.lang.IllegalArgumentException: Empty key".into());
    }
    let content = ContentEncryption::A256Gcm;
    let cek = unwrap_cek(&key.material, &header, content, parts[1])
        .map_err(|e| format!("Failed to decrypt JWE: {e}"))?;
    let plain = if cek.len() == content.cek_len() {
        content
            .decrypt(&cek, parts[0].as_bytes(), &iv, &cipher, &tag)
            .ok_or_else(|| {
                "Failed to decrypt JWE: javax.crypto.AEADBadTagException: mac check in GCM failed"
                    .to_owned()
            })?
    } else {
        // `A256GCM`'s provider checks the unwrapped key against `getExpectedCEKLength`.
        return Err(format!(
            "Failed to decrypt JWE: java.lang.IllegalStateException: Length of aes key should be {}, but was {}",
            content.cek_len(),
            cek.len()
        ));
    };
    if zip.is_some() {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(plain.as_slice())
            .read_to_end(&mut out)
            .map_err(|e| {
                // `InflaterInputStream`'s `EOFException` and `Inflater`'s `DataFormatException` texts.
                let why = if e.kind() == std::io::ErrorKind::UnexpectedEof {
                    "Unexpected end of ZLIB input stream"
                } else {
                    "invalid stored block lengths"
                };
                format!("Failed to decompress: {why}")
            })?;
        return Ok(out);
    }
    Ok(plain)
}
