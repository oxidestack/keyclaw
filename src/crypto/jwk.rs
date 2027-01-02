//! A JSON Web Key Set's signing key as Keycloak reads one: `JsonSerialization.readValue(text, JSONWebKeySet.class)`,
//! `JWKSUtils.getKeyForUse(keySet, SIG)` and `JWKParser.toPublicKey(jwk).getEncoded()` (the key's
//! `SubjectPublicKeyInfo`, as the default crypto provider builds it).

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use num_bigint_dig::BigUint;
use serde_json::{Map, Value};

/// Why a key set yields no signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySetError {
    /// Not well-formed JSON: Jackson's `JsonParseException`.
    Syntax,
    /// Well-formed but not a `JSONWebKeySet` (a root that is not an object, `keys` or a typed `JWK` member of the
    /// wrong shape, no content at all): Jackson's `JsonMappingException`.
    Mapping,
    /// `keySet == null || keySet.getKeys() == null`: "Certificate not found".
    NoKeys,
    /// A `null` element of `keys`: `getKeyForUse` dereferences it (a `NullPointerException`, not an
    /// `IllegalStateException`).
    NullKey,
    /// No key with `use` `sig` of a supported type: "Certificate not found for use sig".
    NoSigKey,
}

/// Why `toPublicKey` failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The key's members do not make a public key (a `RuntimeException` upstream).
    Invalid(String),
}

/// The `JWK` members Jackson binds to `String` properties; any other member goes to the any-setter untyped.
const TYPED: [&str; 6] = ["kid", "kty", "alg", "use", "x5t", "x5t#S256"];

/// `JWKParser.isKeyTypeSupported` (EdDSA is supported on the oracle's JDK).
fn supported(kty: &str) -> bool {
    matches!(kty, "RSA" | "EC" | "OKP" | "AKP")
}

/// A scalar as Jackson coerces it into a `String` property; `None` for `null`.
pub fn text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn scalar(v: &Value) -> bool {
    !matches!(v, Value::Object(_) | Value::Array(_))
}

/// The first signing key of a key set text, as `jwksStringToSigCertificateRepresentation` selects it. Content after
/// the first JSON value is ignored, as Jackson ignores trailing tokens.
pub fn sig_key(text: &str) -> Result<Map<String, Value>, KeySetError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        // "No content to map due to end-of-input".
        return Err(KeySetError::Mapping);
    }
    let root = match serde_json::Deserializer::from_str(text)
        .into_iter::<Value>()
        .next()
    {
        Some(Ok(v)) => v,
        _ => return Err(KeySetError::Syntax),
    };
    let keys = match root {
        Value::Null => return Err(KeySetError::NoKeys),
        Value::Object(mut set) => match set.remove("keys") {
            None | Some(Value::Null) => return Err(KeySetError::NoKeys),
            Some(Value::Array(keys)) => keys,
            Some(_) => return Err(KeySetError::Mapping),
        },
        _ => return Err(KeySetError::Mapping),
    };
    // The whole set binds before any key is looked at.
    for key in &keys {
        match key {
            Value::Null => {}
            Value::Object(jwk) => {
                let typed_ok = TYPED.iter().all(|name| jwk.get(*name).is_none_or(scalar));
                let chain_ok = match jwk.get("x5c") {
                    None | Some(Value::Null) => true,
                    Some(Value::Array(items)) => items.iter().all(scalar),
                    Some(_) => false,
                };
                if !typed_ok || !chain_ok {
                    return Err(KeySetError::Mapping);
                }
            }
            _ => return Err(KeySetError::Mapping),
        }
    }
    for key in keys {
        let Value::Object(jwk) = key else {
            return Err(KeySetError::NullKey);
        };
        let Some(key_use) = self::text(jwk.get("use")) else {
            continue;
        };
        if key_use == "sig" && self::text(jwk.get("kty")).as_deref().is_some_and(supported) {
            return Ok(jwk);
        }
    }
    Err(KeySetError::NoSigKey)
}

/// `Base64Url.decode`: `java.util.Base64`'s URL decoder over the text with `+`/`/` mapped to the URL alphabet and
/// everything from the first `=` dropped; trailing bits are not checked.
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    let text = text
        .split('=')
        .next()
        .unwrap_or_default()
        .replace('+', "-")
        .replace('/', "_");
    ENGINE.decode(text).ok()
}

/// `java.util.Base64.getUrlDecoder()`: the URL-safe alphabet, optional padding, no `+` or `/`.
fn base64url_strict(text: &str) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    ENGINE.decode(text).ok()
}

/// 1.2.840.113549.1.1.1
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// 1.2.840.10045.3.1.7 (prime256v1)
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// `JWKParser.toPublicKey(jwk).getEncoded()`: the key's `SubjectPublicKeyInfo` (DER).
///
/// EC keys of every curve name the prime256v1 curve: `DefaultCryptoProvider.createECParams` builds an
/// `ECNamedCurveSpec("prime256v1", ...)` over the requested curve's parameters, and BouncyCastle encodes that name
/// (oracle, 2026-10-05: P-384 and P-521 keys come back with the prime256v1 OID and their own point size).
pub fn public_key_spki(jwk: &Map<String, Value>) -> Result<Vec<u8>, KeyError> {
    use super::der::{bit_string, integer_unsigned, null, oid, sequence};
    let invalid = |m: &str| KeyError::Invalid(m.to_owned());
    let part = |name: &str| -> Result<Vec<u8>, KeyError> {
        let v = text(jwk.get(name)).ok_or_else(|| invalid(&format!("JWK without {name}")))?;
        base64url_decode(&v)
            .ok_or_else(|| invalid(&format!("Illegal base64url character in {name}")))
    };
    match text(jwk.get("kty")).as_deref() {
        Some("RSA") => {
            let (n, e) = (part("n")?, part("e")?);
            let (modulus, exponent) = (BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e));
            // SunRsaSign's `RSAKeyFactory.checkKeyLengths(bits, e, 512, 64 * 1024)` and `checkExponentRange`.
            let bits = modulus.bits();
            if bits < 512 {
                return Err(invalid("RSA keys must be at least 512 bits long"));
            }
            if bits > 64 * 1024 {
                return Err(invalid("RSA keys must be no longer than 65536 bits"));
            }
            if bits > 3072 && exponent.bits() > 64 {
                return Err(invalid(
                    "RSA exponents can be no more than 64 bits if modulus is greater than 3072 bits",
                ));
            }
            if exponent >= modulus {
                return Err(invalid("exponent is larger than modulus"));
            }
            if exponent < BigUint::from(3u8) {
                return Err(invalid("exponent is smaller than 3"));
            }
            let key = sequence(&[integer_unsigned(&n), integer_unsigned(&e)]);
            Ok(sequence(&[
                sequence(&[oid(OID_RSA_ENCRYPTION), null()]),
                bit_string(&key),
            ]))
        }
        Some("EC") => {
            let crv = text(jwk.get("crv"));
            let (x, y) = (part("x")?, part("y")?);
            let crv = crv.ok_or_else(|| {
                invalid("Fail to retrieve ECPublicJWK.CRV, ECPublicJWK.X or ECPublicJWK.Y field.")
            })?;
            let curve =
                super::ec::Curve::named(&crv).ok_or_else(|| invalid("Unsupported curve"))?;
            let (x, y) = (BigUint::from_bytes_be(&x), BigUint::from_bytes_be(&y));
            // BouncyCastle validates the point when the key is built.
            if !curve.contains(&x, &y) {
                return Err(invalid("Invalid point coordinates"));
            }
            let mut point = vec![0x04];
            point.extend(super::ec::fixed(&x, curve.size));
            point.extend(super::ec::fixed(&y, curve.size));
            Ok(sequence(&[
                sequence(&[oid(super::ec::OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)]),
                bit_string(&point),
            ]))
        }
        Some("OKP") => {
            // `EdECUtilsImpl.createOKPPublicKey`: the curve, then `x` of exactly the curve's length.
            let (algorithm, length): (&[u8], usize) = match text(jwk.get("crv")).as_deref() {
                Some("Ed25519") => (&[0x2b, 0x65, 0x70], 32),
                Some("Ed448") => (&[0x2b, 0x65, 0x71], 57),
                _ => return Err(invalid("Invalid JWK representation of OKP type algorithm")),
            };
            let x = part("x")?;
            if x.len() != length {
                return Err(invalid("Invalid JWK representation of OKP type public key"));
            }
            Ok(sequence(&[sequence(&[oid(algorithm)]), bit_string(&x)]))
        }
        Some("AKP") => {
            // `JWKParser.createAPKPublicKey`: `AKPUtils.fromEncodedPub(pub, alg)` puts the `pub` bytes behind the
            // algorithm's fixed `SubjectPublicKeyInfo` prefix, and the JDK's key factory parses the result: an
            // unknown algorithm (no prefix, a `NullPointerException`) or a `pub` of another length fails.
            let algorithm = text(jwk.get("alg")).unwrap_or_default();
            let (oid_last, length): (u8, usize) = match algorithm.as_str() {
                "ML-DSA-44" => (0x11, 1312),
                "ML-DSA-65" => (0x12, 1952),
                "ML-DSA-87" => (0x13, 2592),
                _ => {
                    return Err(invalid(
                        "Cannot invoke \"byte[].length\" because \"first\" is null",
                    ));
                }
            };
            // `Base64.getUrlDecoder()`: the URL alphabet only, padding optional.
            let pub_text = text(jwk.get("pub")).unwrap_or_default();
            let key = base64url_strict(&pub_text)
                .ok_or_else(|| invalid("Illegal base64 character in pub"))?;
            if key.len() != length {
                return Err(invalid("Invalid AKP public key"));
            }
            const OID_PREFIX: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
            let mut algorithm_oid = OID_PREFIX.to_vec();
            algorithm_oid.push(oid_last);
            Ok(sequence(&[
                sequence(&[oid(&algorithm_oid)]),
                bit_string(&key),
            ]))
        }
        other => Err(invalid(&format!(
            "Unsupported keyType {}",
            other.unwrap_or("null")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_sig_key_of_a_supported_type_is_selected() {
        let set = r#"{"keys":[{"kty":"RSA","use":"enc","kid":"a"},{"kty":"EC","kid":"b"},{"kty":"oct","use":"sig"},
            {"kty":"OKP","use":"sig","kid":5}]} trailing"#;
        let jwk = sig_key(set).unwrap();
        assert_eq!(text(jwk.get("kid")).as_deref(), Some("5"));
    }

    #[test]
    fn key_sets_fail_as_jackson_and_get_key_for_use_fail() {
        assert_eq!(sig_key("{\"keys\":[ not json"), Err(KeySetError::Syntax));
        assert_eq!(sig_key(""), Err(KeySetError::Mapping));
        assert_eq!(sig_key("[]"), Err(KeySetError::Mapping));
        assert_eq!(sig_key("{\"keys\":\"x\"}"), Err(KeySetError::Mapping));
        assert_eq!(sig_key("{\"keys\":[1]}"), Err(KeySetError::Mapping));
        assert_eq!(
            sig_key("{\"keys\":[{\"kid\":{}}]}"),
            Err(KeySetError::Mapping)
        );
        assert_eq!(
            sig_key("{\"keys\":[{\"x5c\":\"abc\"}]}"),
            Err(KeySetError::Mapping)
        );
        assert_eq!(sig_key("null"), Err(KeySetError::NoKeys));
        assert_eq!(sig_key("{}"), Err(KeySetError::NoKeys));
        assert_eq!(sig_key("{\"keys\":[null]}"), Err(KeySetError::NullKey));
        assert_eq!(sig_key("{\"keys\":[]}"), Err(KeySetError::NoSigKey));
        assert_eq!(
            sig_key("{\"keys\":[{\"kty\":\"EC\",\"use\":\"SIG\"}]}"),
            Err(KeySetError::NoSigKey)
        );
    }

    #[test]
    fn base64url_takes_both_alphabets_and_padding() {
        assert_eq!(base64url_decode("_-8"), Some(vec![0xff, 0xef]));
        assert_eq!(base64url_decode("/+8="), Some(vec![0xff, 0xef]));
        assert_eq!(base64url_decode("A"), None);
        for text in crate::crypto::damaged::variants("eyJhbGciOiJSUzI1NiJ9_-8=") {
            base64url_decode(&text);
            base64url_strict(&text);
            crate::crypto::b64_decode(&text);
            crate::crypto::b64url_decode(&text);
        }
    }

    #[test]
    fn okp_keys_need_the_curve_length() {
        let jwk = |x: &str| {
            serde_json::from_str::<Map<String, Value>>(&format!(
                r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}"#
            ))
            .unwrap()
        };
        let spki = public_key_spki(&jwk("LMTdGscLnprSVuAMy1S0nRzqIrEAmi6YIos19kZV9x8")).unwrap();
        assert_eq!(
            super::super::b64(&spki),
            "MCowBQYDK2VwAyEALMTdGscLnprSVuAMy1S0nRzqIrEAmi6YIos19kZV9x8="
        );
        assert!(matches!(
            public_key_spki(&jwk("LMTdGscLnprSVuAMy1S0nRzqIrEAmi6YIos19kZV9")),
            Err(KeyError::Invalid(_))
        ));
    }
}
