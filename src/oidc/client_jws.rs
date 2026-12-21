//! Client assertions as Keycloak reads them: `JWSInput` (compact JWS split, `Base64Url.decode`, the `JWSHeader` with
//! its `Algorithm` enum), the `JsonWebToken` claims the validators look at, the client's public keys
//! (`ClientPublicKeyLoader`: `jwks.string`, or the `jwt.credential.*` certificate or public key) with
//! `PublicKeysWrapper.getKeyByKidAndAlg`, and signature verification (`ClientSignatureVerifierProvider`s).
//!
//! Parse failures carry the message `JWSInputException(cause)` has: the cause's `toString()`.

use num_bigint_dig::BigUint;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, PublicKey as RsaPublicKey};
use serde_json::Value;
use sha2::Digest;

use crate::crypto::{self, ec::Curve};
use crate::realm::model::Client;

/// `org.keycloak.jose.jws.Algorithm`, in declaration order.
const ALGORITHMS: &[&str] = &[
    "none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "EdDSA", "Ed25519", "Ed448",
];

/// The enum's constants as Jackson lists them in its error message (a `HashMap` key order, fixed for the class).
const JACKSON_ENUM_LIST: &[&str] = &[
    "ES384", "HS384", "ES256", "HS256", "HS512", "PS384", "RS384", "PS256", "RS256", "EdDSA",
    "RS512", "none", "Ed448", "Ed25519", "ES512", "PS512",
];

/// The classes `JWSInput` and `JsonSerialization.readValue` bind assertions and key sets into, for the one Jackson
/// engine (`json::jackson`): properties in the order of the Java classes, with their Java types.
mod models {
    use crate::json::jackson::{Class, Mode, Model};

    const HEADER: &str = "org.keycloak.jose.jws.JWSHeader";
    const TOKEN: &str = "org.keycloak.representations.JsonWebToken";
    const KEYS: &str = "org.keycloak.jose.jwk.JSONWebKeySet";
    const JWK: &str = "org.keycloak.jose.jwk.JWK";
    const ALGORITHM: &str = "org.keycloak.jose.jws.Algorithm";

    const STRING: &str = "java.lang.String";
    const LONG: &str = "java.lang.Long";

    const JWK_CLASS: Class = Class {
        fq: JWK,
        mode: Mode::Ignore,
        from_string: false,
        props: &[
            ("kty", STRING),
            ("kid", STRING),
            ("use", STRING),
            ("alg", STRING),
            ("x5c", "java.lang.String[]"),
        ],
    };

    pub static JWS_HEADER: Model = Model {
        root: HEADER,
        classes: &[
            Class {
                fq: HEADER,
                mode: Mode::Ignore,
                from_string: false,
                props: &[
                    ("alg", ALGORITHM),
                    ("typ", STRING),
                    ("cty", STRING),
                    ("kid", STRING),
                    ("x5c", "java.util.ArrayList<java.lang.String>"),
                    ("jwk", JWK),
                ],
            },
            JWK_CLASS,
        ],
        enums: &[(ALGORITHM, super::JACKSON_ENUM_LIST)],
    };

    pub static JSON_WEB_TOKEN: Model = Model {
        root: TOKEN,
        classes: &[Class {
            fq: TOKEN,
            mode: Mode::Ignore,
            from_string: false,
            props: &[
                ("jti", STRING),
                ("exp", LONG),
                ("nbf", LONG),
                ("iat", LONG),
                ("iss", STRING),
                ("sub", STRING),
                ("typ", STRING),
                ("azp", STRING),
                // `StringOrArrayDeserializer`: any token binds.
                ("aud", "java.lang.Object"),
            ],
        }],
        enums: &[],
    };

    pub static KEY_SET: Model = Model {
        root: KEYS,
        classes: &[
            Class {
                fq: KEYS,
                // A bean without any-setter reads unknown properties on the vanilla path, outside the `try` that wraps
                // failures with the property name.
                mode: Mode::Lenient,
                from_string: false,
                props: &[("keys", "org.keycloak.jose.jwk.JWK[]")],
            },
            JWK_CLASS,
        ],
        enums: &[],
    };
}

/// A parsed compact JWS (`JWSInput`).
#[derive(Debug, Clone)]
pub struct Jws {
    pub signing_input: String,
    pub signature: Option<Vec<u8>>,
    /// `header.getAlgorithm()`: `None` when the header has no `alg`.
    pub alg: Option<String>,
    pub kid: Option<String>,
    /// The header was a JSON `null`.
    pub header_null: bool,
    pub content: Vec<u8>,
}

/// The `JsonWebToken` fields client authentication reads.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    pub jti: Option<String>,
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    pub iss: Option<String>,
    pub sub: Option<String>,
    /// `StringOrArrayDeserializer`: each entry's `textValue()` (null for non-text nodes).
    pub aud: Option<Vec<Option<String>>>,
    /// `getIssuedFor()`.
    pub azp: Option<String>,
}

/// `java.util.Base64.getUrlDecoder().decode(Base64Url.encodeBase64ToBase64Url(s))`; `Err` is the exception's
/// `toString()`.
pub fn java_b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    // `split("=")[0]`: an all-`=` string splits into nothing.
    if !s.is_empty() && s.chars().all(|c| c == '=') {
        return Err(
            "java.lang.ArrayIndexOutOfBoundsException: Index 0 out of bounds for length 0".into(),
        );
    }
    let s = s
        .split('=')
        .next()
        .unwrap_or("")
        .replace('+', "-")
        .replace('/', "_");
    // The decoder works on the ISO-8859-1 bytes of the string (unmappable characters become `?`).
    let bytes: Vec<u32> = s
        .chars()
        .map(|c| if (c as u32) > 0xff { 0x3f } else { c as u32 })
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() < 2 {
        return Err(
            "java.lang.IllegalArgumentException: Input byte[] should at least have 2 bytes for base64 bytes".into(),
        );
    }
    let mut out = Vec::new();
    let (mut bits, mut shift) = (0u32, 18i32);
    for c in bytes {
        let v = match c {
            0x41..=0x5a => c - 0x41,
            0x61..=0x7a => c - 0x61 + 26,
            0x30..=0x39 => c - 0x30 + 52,
            0x2d => 62,
            0x5f => 63,
            _ => {
                // A Java `byte`, printed by `Integer.toString(b, 16)`: negative above 0x7f.
                let b = i32::from(c as u8 as i8);
                let text = if b < 0 {
                    format!("-{:x}", -b)
                } else {
                    format!("{b:x}")
                };
                return Err(format!(
                    "java.lang.IllegalArgumentException: Illegal base64 character {text}"
                ));
            }
        };
        bits |= v << shift;
        shift -= 6;
        if shift < 0 {
            out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            bits = 0;
            shift = 18;
        }
    }
    match shift {
        6 => out.push((bits >> 16) as u8),
        0 => out.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8]),
        12 => {
            return Err(
                "java.lang.IllegalArgumentException: Last unit does not have enough valid bits"
                    .into(),
            );
        }
        _ => {}
    }
    Ok(out)
}

/// `String.split("\\.")`: trailing empty strings removed (an empty input gives one empty string).
fn java_split_dot(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return vec![""];
    }
    let mut parts: Vec<&str> = s.split('.').collect();
    while parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts == [""] {
        return Vec::new();
    }
    parts
}

/// The JSON document Jackson reads as `model`'s root class, or `toString()` of the exception it throws: the one Jackson
/// engine (`json::jackson`) walks the bytes first, so every failure carries Jackson's text and location.
fn read_json(bytes: &[u8], model: &'static crate::json::jackson::Model) -> Result<Value, String> {
    if let Some(text) = crate::json::jackson::exception(bytes, model) {
        return Err(text);
    }
    first_value(bytes)
}

/// [`read_json`] for a body that is already text (a JWKS URL's answer).
fn read_json_text(
    text: &str,
    model: &'static crate::json::jackson::Model,
) -> Result<Value, String> {
    if let Some(found) = crate::json::jackson::exception_of_text(text, model) {
        return Err(found);
    }
    first_value(text.as_bytes())
}

/// The first JSON value of a body the Jackson engine accepted (Jackson ignores what follows it): UTF-16/32 bodies and a
/// leading UTF-8 byte order mark are decoded first. A value nested deeper than serde_json reads keeps its top-level
/// scalars only (the engine already checked the rest).
fn first_value(bytes: &[u8]) -> Result<Value, String> {
    let text: std::borrow::Cow<'_, str> = match crate::json::jackson::decoded(bytes) {
        Some(text) => text.into(),
        None => String::from_utf8_lossy(bytes),
    };
    match serde_json::Deserializer::from_str(&text)
        .into_iter::<Value>()
        .next()
    {
        Some(Ok(value)) => Ok(value),
        Some(Err(e)) if e.to_string().starts_with("recursion limit") => {
            Ok(crate::json::jackson::shallow(&text).unwrap_or(Value::Null))
        }
        Some(Err(e)) => Err(format!(
            "com.fasterxml.jackson.core.JsonParseException: {e}"
        )),
        None => Err("com.fasterxml.jackson.core.JsonParseException: no value".into()),
    }
}

impl Jws {
    /// `new JWSInput(wire)`.
    pub fn parse(wire: &str) -> Result<Jws, String> {
        let parts = java_split_dot(wire);
        if parts.len() < 2 || parts.len() > 3 {
            return Err("java.lang.IllegalArgumentException: Parsing error".into());
        }
        let content = java_b64url_decode(parts[1])?;
        let signature = match parts.get(2) {
            Some(s) => Some(java_b64url_decode(s)?),
            None => None,
        };
        let header_bytes = java_b64url_decode(parts[0])?;
        let header = read_json(&header_bytes, &models::JWS_HEADER)?;
        // A JSON `null` header is a null `JWSHeader`: the NPE comes when its algorithm is read.
        let header_null = header.is_null();
        let alg = match header.get("alg") {
            None | Some(Value::Null) => None,
            Some(Value::String(a)) => Some(a.clone()),
            // An enum read from its ordinal.
            Some(Value::Number(n)) => n
                .as_u64()
                .and_then(|k| ALGORITHMS.get(k as usize))
                .map(|a| (*a).to_owned()),
            Some(_) => None,
        };
        let kid = match header.get("kid") {
            None | Some(Value::Null) => None,
            Some(other) => scalar_text(other),
        };
        Ok(Jws {
            signing_input: format!("{}.{}", parts[0], parts[1]),
            signature,
            alg,
            kid,
            header_null,
            content,
        })
    }

    /// `readJsonContent(JsonWebToken.class)`.
    pub fn claims(&self) -> Result<Claims, String> {
        let v = read_json(&self.content, &models::JSON_WEB_TOKEN)?;
        if v.is_null() {
            return Err("Cannot invoke \"org.keycloak.representations.JsonWebToken.getId()\" because \"token\" is null".into());
        }
        // The engine has accepted every claim's type: the coercions below cannot fail.
        let text = |name: &str| -> Result<Option<String>, String> {
            Ok(v.get(name).filter(|x| !x.is_null()).and_then(scalar_text))
        };
        let long = |name: &str| -> Result<Option<i64>, String> {
            Ok(match v.get(name) {
                Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
                Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
                _ => None,
            })
        };
        let aud = match v.get("aud") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => Some(
                items
                    .iter()
                    .map(|i| i.as_str().map(str::to_owned))
                    .collect(),
            ),
            Some(x) => Some(vec![x.as_str().map(str::to_owned)]),
        };
        Ok(Claims {
            jti: text("jti")?,
            exp: long("exp")?,
            nbf: long("nbf")?,
            iat: long("iat")?,
            iss: text("iss")?,
            sub: text("sub")?,
            aud,
            azp: text("azp")?,
        })
    }
}

/// Jackson's `StringDeserializer` for scalars: numbers and booleans as their text.
fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A client's public key (`KeyWrapper`).
#[derive(Debug, Clone)]
pub struct PublicKey {
    pub kid: Option<String>,
    /// The JWK's `alg`.
    pub algorithm: Option<String>,
    /// `RSA`, `EC` or `OKP`.
    pub key_type: &'static str,
    pub curve: Option<String>,
    pub default_client_certificate: bool,
    pub material: Material,
}

#[derive(Debug, Clone)]
pub enum Material {
    Rsa(RsaPublicKey),
    Ec {
        curve: &'static str,
        x: BigUint,
        y: BigUint,
    },
    /// An OKP key: the curve (`Ed25519` or `Ed448`) and the encoded public point (32 or 57 bytes).
    Okp {
        curve: &'static str,
        x: Vec<u8>,
    },
}

impl PublicKey {
    /// `KeyWrapper.getAlgorithmOrDefault`.
    fn algorithm_or_default(&self) -> Option<&str> {
        if let Some(a) = &self.algorithm {
            return Some(a);
        }
        match self.key_type {
            "EC" => match self.curve.as_deref() {
                Some("P-256" | "secp256r1") => Some("ES256"),
                Some("P-384" | "secp384r1") => Some("ES384"),
                Some("P-512" | "P-521" | "secp521r1") => Some("ES512"),
                // The switch falls through to the RSA case.
                _ => Some("RS256"),
            },
            "RSA" => Some("RS256"),
            "OKP" => Some("EdDSA"),
            _ => None,
        }
    }
}

/// `PublicKeyStorageManager.getClientPublicKeyWrapper(session, client, jws)`: the client's signature key for the JWS's
/// `kid` and `alg`, through the public key storage (`<realm>::client::<uuid>::keyuse::SIG`) with
/// `ClientPublicKeyLoader`. `Err` is the message of the `RuntimeException` the storage throws when the loader fails.
/// The storage's entry is dropped when the client changed since it was loaded (`ClientUpdatedEvent`).
pub fn client_public_key(
    realm_id: &str,
    client: &Client,
    kid: Option<&str>,
    alg: Option<&str>,
) -> Result<Option<PublicKey>, String> {
    use super::key_storage::{self, Found};
    use std::collections::HashMap;
    use std::sync::Mutex;
    static LOADED_FOR: Mutex<Option<HashMap<String, Client>>> = Mutex::new(None);
    let model = format!("{realm_id}::client::{}::keyuse::SIG", client.id);
    {
        let mut seen = LOADED_FOR.lock().unwrap();
        let seen = seen.get_or_insert_with(HashMap::new);
        if seen.get(&model) != Some(client) {
            key_storage::invalidate(&model);
            seen.insert(model.clone(), client.clone());
        }
    }
    let loader = || client_keys(client).map(key_storage::Loaded::keys);
    let found = crate::outgoing::blocking(|| key_storage::public_key(&model, kid, alg, &loader))?;
    Ok(match found {
        Some(Found::Public(key)) => Some(key),
        _ => None,
    })
}

/// `ClientPublicKeyLoader.loadKeys` for signature keys: the keys of the client's JWKS URL (`JWKSHttpUtils`, keys
/// without `use` taken as signature keys), of its `jwks.string`, or its `jwt.credential.*` certificate or public key.
/// `Err` is the `toString()` of the exception `loadKeys` throws.
pub fn client_keys(client: &Client) -> Result<Vec<PublicKey>, String> {
    if client
        .attribute("use.jwks.url")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        // `ResolveRelative.resolveRelativeUri` then `HttpClientProvider.getString`: a missing URL fails in
        // `URI` parsing (recorded from the oracle). Relative URLs are not resolved (docs/divergences.md).
        let Some(url) = client.attribute("jwks.url") else {
            return Err(
                "java.lang.NullPointerException: Cannot invoke \"String.length()\" because \"this.input\" is null".into(),
            );
        };
        // `ee.getMessage()` is the cause's `toString()`, without its own causes.
        let body = crate::outgoing::get_string(url).map_err(|trace| {
            trace
                .split("\nCaused by: ")
                .next()
                .unwrap_or_default()
                .to_owned()
        })?;
        let jwks = read_key_set(&body)?;
        if jwks.get("keys").is_none_or(Value::is_null) {
            // The `for` over `keySet.getKeys()` in `JWKSUtils.getKeyWrappersForUse` (recorded from the oracle).
            return Err(
                "java.lang.NullPointerException: Cannot read the array length because \"<local4>\" is null".into(),
            );
        }
        if jwks
            .get("keys")
            .and_then(Value::as_array)
            .is_some_and(|keys| keys.iter().any(Value::is_null))
        {
            return Err(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.jose.jwk.JWK.getPublicKeyUse()\" because \"jwk\" is null"
                    .into(),
            );
        }
        return Ok(super::key_storage::jwks_keys(&jwks, "sig", true));
    }
    if client
        .attribute("use.jwks.string")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        let Some(jwks) = client
            .attribute("jwks.string")
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
        else {
            return Ok(Vec::new());
        };
        return Ok(super::key_storage::jwks_keys(&jwks, "sig", false));
    }
    // `CertificateInfoHelper.getCertificateFromClient(client, "jwt.credential")`.
    let certificate = client.attribute("jwt.credential.certificate");
    let public_key = client.attribute("jwt.credential.public.key");
    let kid = client.attribute("jwt.credential.kid").map(str::to_owned);
    let (der, default_client_certificate) = match (certificate, public_key) {
        (Some(c), None) => {
            match crypto::b64_decode(&strip_pem(c)).and_then(|d| certificate_spki(&d)) {
                Some(spki) => (spki, true),
                None => return Ok(Vec::new()),
            }
        }
        (None, Some(p)) => match crypto::b64_decode(&strip_pem(p)) {
            Some(d) => (d, false),
            None => return Ok(Vec::new()),
        },
        _ => return Ok(Vec::new()),
    };
    let Some((key_type, curve, material)) = spki_key(&der) else {
        if !default_client_certificate
            && spki_algorithm(&der) == Some(crypto::ec::OID_EC_PUBLIC_KEY)
        {
            return Err(rsa_fallback_failure("1.2.840.10045.2.1"));
        }
        return Ok(Vec::new());
    };
    Ok(vec![PublicKey {
        kid: Some(kid.unwrap_or_else(|| crypto::key_id(&der))),
        algorithm: None,
        key_type,
        curve: curve.map(str::to_owned),
        default_client_certificate,
        material,
    }])
}

/// `JsonSerialization.readValue(text, JSONWebKeySet.class)` as far as a JWKS URL's answer needs it: the first JSON value
/// (Jackson ignores what follows); `Err` is the exception's `toString()` (the Jackson engine's text for a malformed or
/// mistyped document, the NPEs of the callers' loops for a null key set or key).
fn read_key_set(text: &str) -> Result<Value, String> {
    let jwks = read_json_text(text, &models::KEY_SET)?;
    if jwks.is_null() {
        return Err(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.jose.jwk.JSONWebKeySet.getKeys()\" because \"keySet\" is null"
                .into(),
        );
    }
    Ok(jwks)
}

/// The storage provider's message when `KeycloakModelUtils.getPublicKey` fails on a `SubjectPublicKeyInfo` that
/// BouncyCastle's `JcaPEMKeyConverter` refused (for an EC key: a point not on the named curve, such as the P-384 and P-521
/// points Keycloak itself stores under the prime256v1 OID): `BCPemUtilsProvider.decodePublicKey` then retries with the
/// RSA `KeyFactory`, whose refusal of the algorithm OID is what surfaces, wrapped by `PemUtilsProvider`
/// (`PemException(e)`), `KeycloakModelUtils.getPublicKey` (`RuntimeException(e)`) and
/// `InfinispanPublicKeyStorageProvider.reloadKeys` (`"Error when loading public keys: " + ee.getMessage()`).
fn rsa_fallback_failure(algorithm_oid: &str) -> String {
    format!(
        "java.lang.RuntimeException: org.keycloak.common.util.PemException: \
         java.security.spec.InvalidKeySpecException: encoded key spec not recognized: algorithm identifier \
         {algorithm_oid} in key not recognised"
    )
}

/// The algorithm OID (content bytes) of a `SubjectPublicKeyInfo`.
fn spki_algorithm(spki: &[u8]) -> Option<&[u8]> {
    let (_, _, body) = der_element(spki)?;
    let (_, _, algorithm) = der_element(body)?;
    let (tag, _, oid) = der_element(algorithm)?;
    (tag == 0x06).then_some(oid)
}

fn strip_pem(s: &str) -> String {
    s.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// `PemUtils.decodePublicKey`: a PEM (or bare base64) SubjectPublicKeyInfo, or an X.509 certificate's.
pub fn pem_public_key(pem: &str) -> Option<PublicKey> {
    let der = crypto::b64_decode(&strip_pem(pem))?;
    let spki = if pem.contains("CERTIFICATE") {
        certificate_spki(&der)?
    } else {
        der
    };
    let (key_type, curve, material) = spki_key(&spki).or_else(|| {
        let spki = certificate_spki(&spki)?;
        spki_key(&spki)
    })?;
    Some(PublicKey {
        kid: None,
        algorithm: None,
        key_type,
        curve: curve.map(str::to_owned),
        default_client_certificate: false,
        material,
    })
}

/// `JWKParser.toPublicKey` for RSA, EC and OKP keys.
pub(crate) fn jwk_key(jwk: &Value) -> Option<PublicKey> {
    let text = |n: &str| jwk.get(n).and_then(Value::as_str).map(str::to_owned);
    let b = |n: &str| text(n).and_then(|v| crypto::b64url_decode(&v));
    let (key_type, curve, material) = match jwk["kty"].as_str()? {
        "RSA" => {
            let key = crypto::rsa_public_key(&b("n")?, &b("e")?)?;
            ("RSA", None, Material::Rsa(key))
        }
        "EC" => {
            let crv = text("crv")?;
            let curve = Curve::named(&crv)?;
            let (x, y) = (
                BigUint::from_bytes_be(&b("x")?),
                BigUint::from_bytes_be(&b("y")?),
            );
            (
                "EC",
                Some(crv),
                Material::Ec {
                    curve: curve.name,
                    x,
                    y,
                },
            )
        }
        // `OKPPublicKeyParser`: the curve's own point length, else the key fails to load and is skipped.
        "OKP" => {
            let crv = text("crv")?;
            let x = b("x")?;
            let curve = okp_curve(&crv, x.len())?;
            ("OKP", Some(crv), Material::Okp { curve, x })
        }
        _ => return None,
    };
    Some(PublicKey {
        kid: text("kid"),
        algorithm: text("alg"),
        key_type,
        curve,
        default_client_certificate: false,
        material,
    })
}

/// A DER element: (tag, header length, content).
fn der_element(der: &[u8]) -> Option<(u8, usize, &[u8])> {
    let tag = *der.first()?;
    let first = *der.get(1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *der.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    Some((tag, header, der.get(header..header + len)?))
}

/// A DER element: tag, full encoding, content.
type DerChild<'d> = (u8, &'d [u8], &'d [u8]);

/// The elements of a constructed DER value's content, each with its full encoding.
fn der_children(mut content: &[u8]) -> Option<Vec<DerChild<'_>>> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (tag, header, body) = der_element(content)?;
        let whole = &content[..header + body.len()];
        out.push((tag, whole, body));
        content = &content[header + body.len()..];
    }
    Some(out)
}

/// The `SubjectPublicKeyInfo` of an X.509 certificate.
fn certificate_spki(der: &[u8]) -> Option<Vec<u8>> {
    let (_, _, cert) = der_element(der)?;
    let (_, _, tbs) = der_element(cert)?;
    let fields = der_children(tbs)?;
    // [0] version is optional; then serial, signature, issuer, validity, subject, subjectPublicKeyInfo.
    let skip = usize::from(fields.first()?.0 == 0xa0);
    fields.get(skip + 5).map(|(_, whole, _)| whole.to_vec())
}

/// The OKP curve of a JWK `crv` whose public point has the curve's length.
fn okp_curve(crv: &str, len: usize) -> Option<&'static str> {
    match (crv, len) {
        ("Ed25519", 32) => Some("Ed25519"),
        ("Ed448", 57) => Some("Ed448"),
        _ => None,
    }
}

/// The key type, the curve (BouncyCastle's `getAlgorithm()` of an EdDSA key: `Ed25519`, `Ed448`) and the material of a
/// `SubjectPublicKeyInfo`.
fn spki_key(spki: &[u8]) -> Option<(&'static str, Option<&'static str>, Material)> {
    if let Ok(key) = RsaPublicKey::from_public_key_der(spki) {
        return Some(("RSA", None, Material::Rsa(key)));
    }
    // id-Ed25519 (1.3.101.112) and id-Ed448 (1.3.101.113), RFC 8410: no parameters, the point as the BIT STRING.
    let curve = match spki_algorithm(spki)? {
        [0x2b, 0x65, 0x70] => Some("Ed25519"),
        [0x2b, 0x65, 0x71] => Some("Ed448"),
        _ => None,
    };
    if let Some(curve) = curve {
        let (_, _, body) = der_element(spki)?;
        let children = der_children(body)?;
        let [(0x30, _, algorithm), (0x03, _, bits)] = children.as_slice() else {
            return None;
        };
        if der_children(algorithm)?.len() != 1 {
            return None;
        }
        let (&0, x) = bits.split_first()? else {
            return None;
        };
        okp_curve(curve, x.len())?;
        return Some((
            "OKP",
            Some(curve),
            Material::Okp {
                curve,
                x: x.to_vec(),
            },
        ));
    }
    // `JcaPEMKeyConverter`: the named curve's own point length, on the curve.
    let (curve, x, y) = crypto::ec::from_spki(spki)?;
    Some((
        "EC",
        None,
        Material::Ec {
            curve: curve.name,
            x,
            y,
        },
    ))
}

/// `PublicKeysWrapper.getKeyByKidAndAlg`.
pub fn key_by_kid_and_alg<'k>(
    keys: &'k [PublicKey],
    kid: Option<&str>,
    alg: Option<&str>,
) -> Option<&'k PublicKey> {
    let by_kid_and_alg = keys
        .iter()
        .find(|k| k.kid.as_deref() == kid && k.algorithm.as_deref() == alg);
    let by_kid = || keys.iter().find(|k| k.kid.as_deref() == kid);
    let found = by_kid_and_alg.or_else(by_kid);
    if found.is_some() || kid.is_some() {
        return found;
    }
    keys.iter()
        .find(|k| k.algorithm_or_default() == alg)
        .or_else(|| keys.iter().find(|k| k.default_client_certificate))
}

/// Whether a `ClientSignatureVerifierProvider` exists for the algorithm, and whether it is asymmetric.
pub fn verifier_kind(alg: &str) -> Option<bool> {
    match alg {
        "HS256" | "HS384" | "HS512" => Some(false),
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512"
        | "EdDSA" => Some(true),
        _ => None,
    }
}

fn digest(alg: &str, data: &[u8]) -> Vec<u8> {
    match &alg[2..] {
        "256" => sha2::Sha256::digest(data).to_vec(),
        "384" => sha2::Sha384::digest(data).to_vec(),
        _ => sha2::Sha512::digest(data).to_vec(),
    }
}

/// `ClientAsymmetricSignatureVerifierContext` / `ClientECDSASignatureVerifierContext` then `verify`: the key must be of
/// the algorithm's type and, when it names an algorithm, of the JWS's.
pub fn verify_asymmetric(key: &PublicKey, alg: &str, jws: &Jws) -> bool {
    let Some(signature) = jws.signature.as_deref() else {
        return false;
    };
    let data = jws.signing_input.as_bytes();
    // `ClientEdDSASignatureVerifierContext` does not compare the key's algorithm with the JWS's: the key's own
    // (`getAlgorithmOrDefault`) picks the `Signature`, and only `EdDSA` names one (`JavaAlgorithm.getJavaAlgorithm`).
    if let Material::Okp { curve, x } = &key.material {
        return alg == "EdDSA"
            && key.algorithm.as_deref().unwrap_or(alg) == "EdDSA"
            && verify_eddsa(curve, x, data, signature);
    }
    if key.algorithm.as_deref().is_some_and(|a| a != alg) {
        return false;
    }
    match (&key.material, &alg[..2]) {
        (Material::Rsa(k), "RS") => {
            let scheme = match alg {
                "RS256" => Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                "RS384" => Pkcs1v15Sign::new::<rsa::sha2::Sha384>(),
                _ => Pkcs1v15Sign::new::<rsa::sha2::Sha512>(),
            };
            k.verify(scheme, &digest(alg, data), signature).is_ok()
        }
        (Material::Rsa(k), "PS") => {
            let digest = digest(alg, data);
            match alg {
                "PS256" => k.verify(rsa::Pss::<rsa::sha2::Sha256>::new(), &digest, signature),
                "PS384" => k.verify(rsa::Pss::<rsa::sha2::Sha384>::new(), &digest, signature),
                _ => k.verify(rsa::Pss::<rsa::sha2::Sha512>::new(), &digest, signature),
            }
            .is_ok()
        }
        (Material::Ec { curve, x, y }, "ES") => {
            // `ECDSAAlgorithm.getSignatureLength`: the JWS's own length, whatever the key's curve.
            let expected = match alg {
                "ES256" => 64,
                "ES384" => 96,
                _ => 132,
            };
            signature.len() == expected
                && Curve::named(curve)
                    .is_some_and(|c| c.verify(x, y, &digest(alg, data), signature))
        }
        _ => false,
    }
}

/// `Signature.getInstance("Ed25519" | "Ed448")` (RFC 8032 pure EdDSA, no context) then `verify`.
fn verify_eddsa(curve: &str, x: &[u8], data: &[u8], signature: &[u8]) -> bool {
    match curve {
        "Ed25519" => ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, x)
            .verify(data, signature)
            .is_ok(),
        "Ed448" => {
            use ed448_goldilocks_plus::{Signature, VerifyingKey};
            let (Ok(x), Ok(signature)) =
                (<&[u8; 57]>::try_from(x), <&[u8; 114]>::try_from(signature))
            else {
                return false;
            };
            match (
                VerifyingKey::from_bytes(x),
                Signature::from_bytes(signature),
            ) {
                (Ok(key), Ok(signature)) => key.verify_raw(&signature, data).is_ok(),
                _ => false,
            }
        }
        _ => false,
    }
}

/// `ClientMacSignatureVerifierContext` then `verify`: HMAC with the UTF-8 bytes of the secret.
pub fn verify_hmac(secret: &str, alg: &str, jws: &Jws) -> bool {
    verify_hmac_bytes(secret.as_bytes(), alg, jws)
}

/// HMAC verification with a raw key.
pub fn verify_hmac_bytes(key: &[u8], alg: &str, jws: &Jws) -> bool {
    use hmac::{Hmac, Mac};
    let Some(signature) = jws.signature.as_deref() else {
        return false;
    };
    let data = jws.signing_input.as_bytes();
    // `Mac.verify` in Java is `MessageDigest.isEqual` over the computed MAC.
    match alg {
        "HS256" => Hmac::<sha2::Sha256>::new_from_slice(key)
            .map(|mut m| {
                m.update(data);
                m.verify_slice(signature).is_ok()
            })
            .unwrap_or(false),
        "HS384" => Hmac::<sha2::Sha384>::new_from_slice(key)
            .map(|mut m| {
                m.update(data);
                m.verify_slice(signature).is_ok()
            })
            .unwrap_or(false),
        "HS512" => Hmac::<sha2::Sha512>::new_from_slice(key)
            .map(|mut m| {
                m.update(data);
                m.verify_slice(signature).is_ok()
            })
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Messages recorded from the oracle (`Client authentication with signed JWT failed: <message>`).
    #[test]
    fn malformed_assertions_fail_as_jwsinput_does() {
        let hdr = crypto::b64url(br#"{"alg":"RS256"}"#);
        let cases = [
            (
                format!("{hdr}."),
                "java.lang.IllegalArgumentException: Parsing error",
            ),
            (
                "a.b.c.d".into(),
                "java.lang.IllegalArgumentException: Parsing error",
            ),
            (
                "abc".into(),
                "java.lang.IllegalArgumentException: Parsing error",
            ),
            (
                "..".into(),
                "java.lang.IllegalArgumentException: Parsing error",
            ),
            (
                "".into(),
                "java.lang.IllegalArgumentException: Parsing error",
            ),
            (
                "a.b.c".into(),
                "java.lang.IllegalArgumentException: Input byte[] should at least have 2 bytes for base64 bytes",
            ),
            (
                format!("{hdr}.a*b.AAAA"),
                "java.lang.IllegalArgumentException: Illegal base64 character 2a",
            ),
            (
                format!("{hdr}.abcde.AAAA"),
                "java.lang.IllegalArgumentException: Last unit does not have enough valid bits",
            ),
            (
                format!("{hdr}..AAAA"),
                "com.fasterxml.jackson.databind.exc.MismatchedInputException: No content to map due to end-of-input\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1]",
            ),
        ];
        for (wire, message) in cases {
            let got = Jws::parse(&wire).and_then(|j| j.claims().map(|_| ()));
            assert_eq!(got, Err(message.to_owned()), "{wire}");
        }
        let foo = format!(
            "{}.{}.AAAA",
            crypto::b64url(br#"{"alg":"FOO"}"#),
            crypto::b64url(br#"{"sub":"jwt"}"#)
        );
        assert_eq!(
            Jws::parse(&foo).unwrap_err(),
            "com.fasterxml.jackson.databind.exc.InvalidFormatException: Cannot deserialize value of type `org.keycloak.jose.jws.Algorithm` from String \"FOO\": not one of the values accepted for Enum class: [ES384, HS384, ES256, HS256, HS512, PS384, RS384, PS256, RS256, EdDSA, RS512, none, Ed448, Ed25519, ES512, PS512]\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8] (through reference chain: org.keycloak.jose.jws.JWSHeader[\"alg\"])"
        );
        let array = format!("{hdr}.{}.AAAA", crypto::b64url(b"[1]"));
        assert_eq!(
            Jws::parse(&array).unwrap().claims().unwrap_err(),
            "com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type `org.keycloak.representations.JsonWebToken` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]"
        );
        let exp = format!(
            "{hdr}.{}.AAAA",
            crypto::b64url(br#"{"sub":"jwt","iss":"jwt","exp":"x"}"#)
        );
        assert_eq!(
            Jws::parse(&exp).unwrap().claims().unwrap_err(),
            "com.fasterxml.jackson.databind.exc.InvalidFormatException: Cannot deserialize value of type `java.lang.Long` from String \"x\": not a valid `java.lang.Long` value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 32] (through reference chain: org.keycloak.representations.JsonWebToken[\"exp\"])"
        );
    }

    #[test]
    fn claims_coerce_as_jackson_does() {
        let hdr = crypto::b64url(br#"{"alg":"RS256","foo":1}"#);
        let body = crypto::b64url(br#"{"sub":5,"iss":"5","exp":"123","iat":1.9,"aud":["a",2]}"#);
        let c = Jws::parse(&format!("{hdr}.{body}."))
            .unwrap()
            .claims()
            .unwrap();
        assert_eq!(c.sub.as_deref(), Some("5"));
        assert_eq!(c.exp, Some(123));
        assert_eq!(c.iat, Some(1));
        assert_eq!(c.aud, Some(vec![Some("a".into()), None]));
    }

    #[test]
    fn keys_are_chosen_by_kid_then_algorithm() {
        let rsa = crypto::RsaKey::generate(1024).unwrap();
        let k = |kid: Option<&str>, alg: Option<&str>, kty: &'static str, crv: Option<&str>| {
            PublicKey {
                kid: kid.map(str::to_owned),
                algorithm: alg.map(str::to_owned),
                key_type: kty,
                curve: crv.map(str::to_owned),
                default_client_certificate: false,
                material: Material::Rsa(rsa.public()),
            }
        };
        let keys = vec![
            k(Some("r"), None, "RSA", None),
            k(Some("e"), None, "EC", Some("P-256")),
        ];
        assert_eq!(
            key_by_kid_and_alg(&keys, Some("e"), Some("RS256"))
                .unwrap()
                .kid
                .as_deref(),
            Some("e")
        );
        assert!(key_by_kid_and_alg(&keys, Some("x"), Some("RS256")).is_none());
        assert_eq!(
            key_by_kid_and_alg(&keys, None, Some("ES256"))
                .unwrap()
                .kid
                .as_deref(),
            Some("e")
        );
        assert_eq!(
            key_by_kid_and_alg(&keys, None, Some("RS256"))
                .unwrap()
                .kid
                .as_deref(),
            Some("r")
        );
        assert!(key_by_kid_and_alg(&keys, None, Some("PS512")).is_none());
    }
}
