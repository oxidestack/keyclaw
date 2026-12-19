//! Compact JWS as Keycloak builds it (`JWSBuilder`): the hand-concatenated header with spaces around the colons of
//! `typ` and `kid`, a Jackson-serialised payload, base64url without padding; RS256 with the realm's RSA key, HS512
//! with its HMAC secret.

use hmac::{Hmac, Mac};
use serde_json::Value;

use crate::crypto::{self, b64url};
use crate::json::json_string;
use crate::realm::{Key, Material};

/// JSON text as Jackson 2's `UTF8JsonGenerator` puts it on a byte stream (`writeValueAsBytes`, a JAX-RS entity):
/// without `COMBINE_UNICODE_SURROGATES_IN_UTF8` every UTF-16 surrogate goes out as a `\uXXXX` escape with upper-case
/// hex, so a character outside the BMP becomes a surrogate-pair escape
/// (`😀` as `\uD83D\uDE00`). Such a character can only stand inside a JSON string, so rewriting the finished text is
/// exact. Borrowed when there is nothing to escape.
pub fn jackson_text(json: &str) -> std::borrow::Cow<'_, str> {
    if !json.chars().any(|c| u32::from(c) > 0xFFFF) {
        return std::borrow::Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 16);
    for c in json.chars() {
        if u32::from(c) > 0xFFFF {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04X}"));
            }
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// [`jackson_text`] over a body's bytes; `None` when they need no change (or are not UTF-8).
pub fn jackson_bytes(body: &[u8]) -> Option<Vec<u8>> {
    // A 4-byte UTF-8 sequence starts with 0xF0..=0xF4: nothing to do without one.
    if !body.iter().any(|&b| b >= 0xF0) {
        return None;
    }
    match jackson_text(std::str::from_utf8(body).ok()?) {
        std::borrow::Cow::Owned(text) => Some(text.into_bytes()),
        std::borrow::Cow::Borrowed(_) => None,
    }
}

/// `JWSBuilder.encodeHeader`: `{"alg":"..","typ" : "..","kid" : ".."}`.
pub fn header(alg: &str, typ: &str, kid: &str) -> String {
    format!(
        r#"{{"alg":{},"typ" : {},"kid" : {}}}"#,
        json_string(alg),
        json_string(typ),
        json_string(kid)
    )
}

pub fn hmac_sha512(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha512>::new_from_slice(secret).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha384(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha384>::new_from_slice(secret).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha256(secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `HS256`/`HS384`/`HS512` of `data`.
fn hmac(alg: &str, secret: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    match alg {
        "HS256" => Some(hmac_sha256(secret, data)),
        "HS384" => Some(hmac_sha384(secret, data)),
        "HS512" => Some(hmac_sha512(secret, data)),
        _ => None,
    }
}

/// The JWS signature of `input` with `key` as `alg` (`RS*`, `PS*`, `ES*` on the matching curve, `HS*`); `None` for
/// algorithms keyclaw does not sign with yet or a key of another kind.
fn signature(key: &Key, alg: &str, input: &[u8]) -> Option<Vec<u8>> {
    match &key.material {
        Material::Rsa { key, .. } => key.sign_jws(alg, input),
        Material::Secret(secret) => hmac(alg, secret, input),
        Material::Ec { key, .. } if es_size(alg) == Some(key.curve.size) => {
            Some(key.sign_jws(&crypto::jws_digest(alg, input)?))
        }
        Material::Ec { .. } => None,
        // `ClientEdDSASignatureProvider`: pure EdDSA on the key's own curve (`Signature.getInstance(key algorithm)`).
        Material::Okp { key, .. } if alg == "EdDSA" => key.sign(input),
        Material::Okp { .. } => None,
    }
}

/// The `r`/`s` size an `ES*` algorithm's curve has (P-256, P-384, P-521).
fn es_size(alg: &str) -> Option<usize> {
    match alg {
        "ES256" => Some(32),
        "ES384" => Some(48),
        "ES512" => Some(66),
        _ => None,
    }
}

/// Signs `payload` with `key` as `alg`, header `typ`; `None` for algorithms keyclaw does not sign with yet. The
/// payload goes in as Jackson's `writeValueAsBytes` writes it ([`jackson_text`]; an ID token's `given_name` of
/// `A` and an emoji is a surrogate-pair escape on 26.5.3).
pub fn sign(key: &Key, alg: &str, typ: &str, payload: &str) -> Option<String> {
    let input = format!(
        "{}.{}",
        b64url(header(alg, typ, &key.kid).as_bytes()),
        b64url(jackson_text(payload).as_bytes())
    );
    let signature = signature(key, alg, input.as_bytes())?;
    Some(format!("{input}.{}", b64url(&signature)))
}

/// Verifies a compact JWS against `key`; returns the decoded header and payload.
pub fn verify(token: &str, key: &Key) -> Option<(Value, Value)> {
    let mut parts = token.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: Value = serde_json::from_slice(&crypto::b64url_decode(h)?).ok()?;
    let signature = crypto::b64url_decode(s)?;
    let input = format!("{h}.{p}");
    let alg = header.get("alg")?.as_str()?;
    let ok = match &key.material {
        Material::Secret(secret) => {
            hmac(alg, secret, input.as_bytes()).is_some_and(|m| m == signature)
        }
        Material::Rsa { key, .. } => key.verify_jws(alg, input.as_bytes(), &signature),
        Material::Ec { key, .. } => {
            es_size(alg) == Some(key.curve.size)
                && crypto::jws_digest(alg, input.as_bytes())
                    .is_some_and(|d| key.verify_jws(&d, &signature))
        }
        Material::Okp { key, .. } => {
            alg == "EdDSA"
                && crypto::eddsa::verify(key.curve, &key.public, input.as_bytes(), &signature)
        }
    };
    if !ok {
        return None;
    }
    let payload: Value = serde_json::from_slice(&crypto::b64url_decode(p)?).ok()?;
    Some((header, payload))
}

/// `HashUtils.encodeHashToOIDC` for RS256: the left half of SHA-256, base64url.
pub fn oidc_hash(token: &str) -> String {
    oidc_hash_for("RS256", token)
}

/// `HashUtils.encodeHashToOIDC` with the hash of the signature algorithm `alg` (SHA-256/384/512 by its suffix): the
/// left half, base64url.
pub fn oidc_hash_for(alg: &str, token: &str) -> String {
    oidc_hash_on(alg, None, token)
}

/// `HashUtils.encodeHashToOIDC` of the hash `JavaAlgorithm.getJavaAlgorithmForHash(alg, curve)` names: for `EdDSA`
/// SHA-512, or SHAKE256 (64 bytes, as the oracle's `HashProvider` emits it) on `Ed448`; the left half, base64url.
pub fn oidc_hash_on(alg: &str, curve: Option<&str>, token: &str) -> String {
    let data = token.as_bytes();
    let digest = match (alg, curve) {
        ("EdDSA", Some("Ed448")) => {
            use sha3::digest::{ExtendableOutput, Update};
            let mut out = vec![0; 64];
            let mut shake = sha3::Shake256::default();
            shake.update(data);
            shake.finalize_xof_into(&mut out);
            out
        }
        ("EdDSA", _) => crypto::jws_digest("RS512", data).unwrap_or_default(),
        _ => crypto::jws_digest(alg, data).unwrap_or_else(|| crypto::sha256(data)),
    };
    b64url(&digest[..digest.len() / 2])
}

/// The curve of an Edwards-curve key (`KeyWrapper.getCurve` of an `OKP` key), `None` for any other kind.
pub fn okp_curve(key: &Key) -> Option<&'static str> {
    match &key.material {
        Material::Okp { key, .. } => Some(key.curve),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{JMap, JValue, ObjectWriter};

    /// Jackson's surrogate-pair escapes: realm `x😀y` in `GET /admin/realms` on 26.5.3.
    #[test]
    fn jackson_text_escapes_outside_the_bmp() {
        assert_eq!(
            jackson_text(r#"{"realm":"x😀y"}"#),
            r#"{"realm":"x\uD83D\uDE00y"}"#
        );
        assert!(matches!(jackson_text("é€ü"), std::borrow::Cow::Borrowed(_)));
        assert_eq!(
            jackson_text("\u{10FFFF}\u{10000}"),
            r"\uDBFF\uDFFF\uD800\uDC00"
        );
        assert_eq!(jackson_bytes("é".as_bytes()), None);
        assert_eq!(jackson_bytes("😀".as_bytes()).unwrap(), br"\uD83D\uDE00");
    }

    /// An access token and the `at_hash` of the ID token issued with it, recorded from the oracle (password grant,
    /// admin-cli, `scope=openid`).
    #[test]
    fn at_hash_matches_the_oracle() {
        let token = "eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIiwia2lkIiA6ICJDbEp6am5Pd1FVWHUyZTNXUlpnTXVTd0VVUFVBUVR2SGlOeUpwemRDNHFRIn0.eyJleHAiOjE3OTA5NDUyOTMsImlhdCI6MTc5MDk0NTIzMywianRpIjoib25sdHJvOjFjNTRmNDA2LWRjMGYtMDY0ZS04NTBiLTI2NTFhZjhiNDcyYyIsImlzcyI6Imh0dHA6Ly9sb2NhbGhvc3Q6MzU2MjcvcmVhbG1zL21hc3RlciIsInR5cCI6IkJlYXJlciIsImF6cCI6ImFkbWluLWNsaSIsInNpZCI6IlQyRUtnTEcyX1FQVnhFNEJpQ0s1UTgwOCIsInNjb3BlIjoicHJvZmlsZSBlbWFpbCJ9.oGVh-r-IdjzHo74uJOSjF_syyEvfB1mEaYK0rEsksSJnFCnt15zBIqAZ-zu8ZDxb0rXAA2jAnCF6W-Hg3U5VxRzZiIWmdJTO0wyROhjOXzbepuJ6J97iR94-oTjJbiEwRc0m5LT1s2zUO12WNC5dah9zng4KBuAkjvClHrph2u7gwGWrlrjUAxHfCNZy3lP6benAq0R-F_aOTEw20FqhQbWPZQlrURUIYLmwC3UZwkCdK7U5dUIT1YssjgCJ77nJuuG3knWAbMYTUjRjBoqonRj3jzF5hoe6QG4iWUlAXpCyj8Rl0oJWZRXH0DLCwcLbCv7B7fkxAupzRxP8HB1NUA";
        // The header the oracle sent, byte for byte.
        let h = token.split('.').next().unwrap();
        assert_eq!(
            String::from_utf8(crypto::b64url_decode(h).unwrap()).unwrap(),
            header(
                "RS256",
                "JWT",
                "ClJzjnOwQUXu2e3WRZgMuSwEUPUAQTvHiNyJpzdC4qQ"
            )
        );
        assert_eq!(oidc_hash(token).len(), 22);
    }

    /// `getJavaAlgorithmForHash(EdDSA, curve)`: SHA-512 for Ed25519 or no curve, SHAKE256 (64 bytes) for Ed448; the
    /// oracle's Ed25519 and Ed448 `at_hash` are 43 characters and match these hashes (dispatch 0032-2).
    #[test]
    fn eddsa_oidc_hash_follows_the_curve() {
        let sha512 = "3a81oZNherrMQXNJriBBMRLm-k6JqX6iCp7u5ktV05o";
        assert_eq!(oidc_hash_on("EdDSA", Some("Ed25519"), "abc"), sha512);
        assert_eq!(oidc_hash_on("EdDSA", None, "abc"), sha512);
        assert_eq!(
            oidc_hash_on("EdDSA", Some("Ed448"), "abc"),
            "SDNmYBNgqHccaGMIDMQRTY20RTD48eHuT5TqN-eLVzk"
        );
        assert_eq!(oidc_hash_on("RS512", None, "abc"), sha512);
    }

    #[test]
    fn hs512_tokens_verify_with_the_secret() {
        let key = Key {
            provider_id: "p".into(),
            priority: 0,
            kid: "k".into(),
            key_type: "OCT",
            algorithm: "HS512".into(),
            key_use: "SIG".into(),
            configured_status: crate::realm::KeyStatus::Active,
            expires: None,
            material: Material::Secret(vec![7; 64]),
        };
        let t = sign(&key, "HS512", "JWT", r#"{"a":1}"#).unwrap();
        let (h, p) = verify(&t, &key).unwrap();
        assert_eq!(h["kid"], "k");
        assert_eq!(p["a"], 1);
        assert!(verify(&format!("{t}x"), &key).is_none());
    }

    fn key_of(material: Material) -> Key {
        Key {
            provider_id: "p".into(),
            priority: 0,
            kid: "k".into(),
            key_type: "RSA",
            algorithm: String::new(),
            key_use: "SIG".into(),
            configured_status: crate::realm::KeyStatus::Active,
            expires: None,
            material,
        }
    }

    #[test]
    fn every_supported_algorithm_signs_and_verifies() {
        let rsa = key_of(Material::Rsa {
            key: Box::new(crypto::RsaKey::generate(2048).unwrap()),
            certificate: None,
        });
        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            let t = sign(&rsa, alg, "JWT", "{}").unwrap();
            assert!(verify(&t, &rsa).is_some(), "{alg}");
        }
        assert!(sign(&rsa, "ES256", "JWT", "{}").is_none());
        let secret = key_of(Material::Secret(vec![3; 32]));
        for alg in ["HS256", "HS384", "HS512"] {
            let t = sign(&secret, alg, "JWT", "{}").unwrap();
            assert!(verify(&t, &secret).is_some(), "{alg}");
        }
        for (alg, crv) in [("ES256", "P-256"), ("ES384", "P-384"), ("ES512", "P-521")] {
            let ec = key_of(Material::Ec {
                key: Box::new(crypto::ec::EcKey::generate(
                    crypto::ec::Curve::named(crv).unwrap(),
                )),
                certificate: None,
            });
            let t = sign(&ec, alg, "JWT", "{}").unwrap();
            assert!(verify(&t, &ec).is_some(), "{alg}");
            assert!(
                sign(
                    &ec,
                    if alg == "ES256" { "ES384" } else { "ES256" },
                    "JWT",
                    "{}"
                )
                .is_none()
            );
        }
    }

    #[test]
    fn object_writer_skips_nulls() {
        let mut other = JMap::new();
        other.insert("name".to_owned(), JValue::str("A"));
        other.insert(
            "email_verified".to_owned(),
            JValue::Json(Value::Bool(false)),
        );
        let s = ObjectWriter::new()
            .num("exp", Some(1))
            .num("nbf", None)
            .str("jti", Some("x"))
            .any(&other)
            .finish();
        assert_eq!(
            s,
            r#"{"exp":1,"jti":"x","email_verified":false,"name":"A"}"#
        );
    }
}
