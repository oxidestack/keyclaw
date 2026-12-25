//! Encrypted authorization responses: `DefaultTokenManager.encodeAndEncrypt` for
//! `TokenCategory.AUTHORIZATION_RESPONSE`. A client with both `authorization.encrypted.response.alg` and
//! `authorization.encrypted.response.enc` (no default for either) gets the signed response JWT as the content of a JWE
//! (`getEncryptedToken`): the key management provider of the `alg`, the content encryption provider of the `enc`, then
//! the client's first public `enc` key of that algorithm (`PublicKeyStorageManager.getClientPublicKeyWrapper(session,
//! client, ENCRYPTION, alg)`, `ClientPublicKeyLoader` with `JWK.Use.ENCRYPTION`) and `TokenUtil.jweKeyEncryptionEncode`
//! (header `alg`, `enc`, `cty` `JWT`, the key's `kid`). The CEK is wrapped with RSA (`RSA1_5`, `RSA-OAEP`,
//! `RSA-OAEP-256`) or agreed with an ephemeral EC key (`ECDH-ES`, `ECDH-ES+A128KW/A192KW/A256KW`,
//! `BCEcdhEsAlgorithmProvider.encodeCek`, its public key the header's `epk`).

use std::collections::HashMap;
use std::sync::Mutex;

use num_bigint_dig::BigUint;
use serde_json::Value;

use super::request_jwe::{ContentEncryption, concat_kdf};
use crate::oidc::client_jws::{Material, PublicKey};
use crate::oidc::key_storage::{self, Found};
use crate::realm::model::Client;

/// `OIDCConfigAttributes.AUTHORIZATION_ENCRYPTED_RESPONSE_ALG`.
pub const ALG: &str = "authorization.encrypted.response.alg";
/// `OIDCConfigAttributes.AUTHORIZATION_ENCRYPTED_RESPONSE_ENC`.
pub const ENC: &str = "authorization.encrypted.response.enc";

/// `getCekManagementAlgorithm` / `getEncryptAlgorithm`: a non-empty client attribute.
fn attribute<'c>(client: &'c Client, name: &str) -> Option<&'c str> {
    client.attribute(name).filter(|v| !v.is_empty())
}

/// `encodeAndEncrypt`: `signed` as it is when the client asks for no encryption (`isTokenEncryptRequired`), else the
/// JWE. `Err` is the `toString()` of the exception `getEncryptedToken` throws.
pub fn encode_and_encrypt(
    realm_id: &str,
    client: &Client,
    signed: String,
) -> Result<String, String> {
    encrypt_by(
        realm_id,
        client,
        &AUTHORIZATION_RESPONSE,
        Some("JWT"),
        signed,
    )
}

/// What differs between the `TokenCategory`s `DefaultTokenManager` encrypts: the client attributes
/// `cekManagementAlgorithm` / `encryptAlgorithm` read, and the `enc` used when the client sets none.
pub struct Category {
    alg: &'static str,
    enc: &'static str,
    enc_default: Option<&'static str>,
}

/// `TokenCategory.AUTHORIZATION_RESPONSE`: no `enc` default.
pub const AUTHORIZATION_RESPONSE: Category = Category {
    alg: ALG,
    enc: ENC,
    enc_default: None,
};
/// `TokenCategory.ID`: `id.token.encrypted.response.*`, `A128CBC-HS256` without an `enc`.
pub const ID: Category = Category {
    alg: "id.token.encrypted.response.alg",
    enc: "id.token.encrypted.response.enc",
    enc_default: Some("A128CBC-HS256"),
};
/// `TokenCategory.USERINFO`: `user.info.encrypted.response.*`, `A128CBC-HS256` without an `enc`.
pub const USERINFO: Category = Category {
    alg: "user.info.encrypted.response.alg",
    enc: "user.info.encrypted.response.enc",
    enc_default: Some("A128CBC-HS256"),
};

/// `isTokenEncryptRequired` for the category: the client has a `cekManagementAlgorithm` and an `encryptAlgorithm`.
pub fn encrypt_required(client: &Client, category: &Category) -> bool {
    attribute(client, category.alg).is_some()
        && (attribute(client, category.enc).is_some() || category.enc_default.is_some())
}

/// `getEncryptedToken` for any category; `cty` is the JWE's content type (`jweKeyEncryptionEncode`'s last argument,
/// `JWT` for a signed token, none for the userinfo claims as JSON). `content` as it is when no encryption is required.
pub fn encrypt_by(
    realm_id: &str,
    client: &Client,
    category: &Category,
    cty: Option<&str>,
    content: String,
) -> Result<String, String> {
    if !encrypt_required(client, category) {
        return Ok(content);
    }
    let alg = attribute(client, category.alg).unwrap_or_default();
    let enc = attribute(client, category.enc)
        .or(category.enc_default)
        .unwrap_or_default();
    // `session.getProvider(CekManagementProvider.class, alg).jweAlgorithmProvider()`: no provider is a null.
    let key_management = KeyManagement::named(alg).ok_or(
        "java.lang.NullPointerException: Cannot invoke \"org.keycloak.crypto.CekManagementProvider.jweAlgorithmProvider()\" because \"cekManagementProvider\" is null",
    )?;
    let content_enc = ContentEncryption::named(enc).ok_or(
        "java.lang.NullPointerException: Cannot invoke \"org.keycloak.crypto.ContentEncryptionProvider.jweEncryptionProvider()\" because \"contentEncryptionProvider\" is null",
    )?;
    let key = encryption_key(realm_id, client, alg)?.ok_or(KEK_MISSING)?;
    encode(
        key_management,
        content_enc,
        &key,
        None,
        cty,
        content.as_bytes(),
    )
    .ok_or_else(|| "java.lang.RuntimeException: org.keycloak.jose.jwe.JWEException".to_owned())
}

/// The `toString()` of the `RuntimeException` `getEncryptedToken` throws without an encryption key;
/// `OAuth2GrantTypeBase.createTokenResponse` turns its message into an `invalid_request`.
pub const KEK_MISSING: &str = "java.lang.RuntimeException: can not get encryption KEK";

/// The `CekManagementProvider`s 26.5.3 registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyManagement {
    Rsa1_5,
    RsaOaep,
    RsaOaep256,
    EcdhEs,
    EcdhEsKw(usize),
}

impl KeyManagement {
    fn named(alg: &str) -> Option<KeyManagement> {
        Some(match alg {
            "RSA1_5" => KeyManagement::Rsa1_5,
            "RSA-OAEP" => KeyManagement::RsaOaep,
            "RSA-OAEP-256" => KeyManagement::RsaOaep256,
            "ECDH-ES" => KeyManagement::EcdhEs,
            "ECDH-ES+A128KW" => KeyManagement::EcdhEsKw(128),
            "ECDH-ES+A192KW" => KeyManagement::EcdhEsKw(192),
            "ECDH-ES+A256KW" => KeyManagement::EcdhEsKw(256),
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            KeyManagement::Rsa1_5 => "RSA1_5",
            KeyManagement::RsaOaep => "RSA-OAEP",
            KeyManagement::RsaOaep256 => "RSA-OAEP-256",
            KeyManagement::EcdhEs => "ECDH-ES",
            KeyManagement::EcdhEsKw(128) => "ECDH-ES+A128KW",
            KeyManagement::EcdhEsKw(192) => "ECDH-ES+A192KW",
            KeyManagement::EcdhEsKw(_) => "ECDH-ES+A256KW",
        }
    }
}

/// `getClientPublicKeyWrapper(session, client, ENCRYPTION, alg)`: `getFirstPublicKey(modelKey, alg, loader)` on
/// `<realm>::client::<uuid>::keyuse::ENCRYPTION`, the entry dropped when the client changed since it was loaded
/// (`ClientUpdatedEvent`).
fn encryption_key(realm_id: &str, client: &Client, alg: &str) -> Result<Option<PublicKey>, String> {
    static LOADED_FOR: Mutex<Option<HashMap<String, Client>>> = Mutex::new(None);
    let model = format!("{realm_id}::client::{}::keyuse::ENCRYPTION", client.id);
    {
        let mut seen = LOADED_FOR.lock().unwrap();
        let seen = seen.get_or_insert_with(HashMap::new);
        if seen.get(&model) != Some(client) {
            key_storage::invalidate(&model);
            seen.insert(model.clone(), client.clone());
        }
    }
    let loader = || client_encryption_keys(client).map(key_storage::Loaded::keys);
    let found =
        crate::outgoing::blocking(|| key_storage::public_key(&model, None, Some(alg), &loader))?;
    Ok(match found {
        Some(Found::Public(key)) => Some(key),
        _ => None,
    })
}

/// `ClientPublicKeyLoader.loadKeys` with `JWK.Use.ENCRYPTION`: the `enc` keys of the client's JWKS URL (keys without
/// `use` taken as `enc` keys) or of its `jwks.string`; nothing otherwise (a WARN).
fn client_encryption_keys(client: &Client) -> Result<Vec<PublicKey>, String> {
    let flag = |name: &str| {
        client
            .attribute(name)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    };
    if flag("use.jwks.url") {
        let url = client.attribute("jwks.url").ok_or(
            "java.lang.NullPointerException: Cannot invoke \"String.length()\" because \"this.input\" is null",
        )?;
        let body = crate::outgoing::get_string(url).map_err(|trace| {
            trace
                .split("\nCaused by: ")
                .next()
                .unwrap_or_default()
                .to_owned()
        })?;
        let jwks: Value = serde_json::Deserializer::from_str(&body)
            .into_iter::<Value>()
            .next()
            .and_then(Result::ok)
            .ok_or("com.fasterxml.jackson.core.JsonParseException: not a JSON Web Key Set")?;
        return Ok(key_storage::jwks_keys(&jwks, "enc", true));
    }
    if flag("use.jwks.string") {
        return Ok(client
            .attribute("jwks.string")
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|jwks| key_storage::jwks_keys(&jwks, "enc", false))
            .unwrap_or_default());
    }
    key_storage::warn(&format!(
        "Unable to retrieve publicKey of client '{}' for the specified purpose other than verifying signature",
        client.client_id
    ));
    Ok(Vec::new())
}

/// `TokenUtil.jweKeyEncryptionEncode` (`JWE.encodeJwe`): the header, the encoded CEK, IV, cipher text and tag, each
/// base64url without padding. `None` for a key of the wrong kind or a provider failure (`JWEException`).
fn encode(
    key_management: KeyManagement,
    content: ContentEncryption,
    key: &PublicKey,
    zip: Option<&str>,
    cty: Option<&str>,
    plain: &[u8],
) -> Option<String> {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let q = crate::json::json_string;
    // `JWEHeader(alg, enc, null, kid, "JWT")`, Jackson's field order (alg, enc, zip, typ, cty, kid, epk) without nulls.
    let mut header = format!(
        r#"{{"alg":{},"enc":{}"#,
        q(key_management.name()),
        q(content.name())
    );
    if let Some(zip) = zip {
        header.push_str(&format!(",\"zip\":{}", q(zip)));
    }
    if let Some(cty) = cty {
        header.push_str(&format!(",\"cty\":{}", q(cty)));
    }
    if let Some(kid) = &key.kid {
        header.push_str(&format!(",\"kid\":{}", q(kid)));
    }
    // `keyStorage.getCEKKey(ENCRYPTION, true)`: a random CEK of the content encryption's length.
    let (cek, encrypted_key) = match (key_management, &key.material) {
        (
            KeyManagement::Rsa1_5 | KeyManagement::RsaOaep | KeyManagement::RsaOaep256,
            Material::Rsa(public),
        ) => {
            let cek = crate::crypto::random_bytes(content.cek_len());
            let mut rng = rand_0_10::rngs::SysRng;
            let wrapped = match key_management {
                KeyManagement::Rsa1_5 => public.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &cek),
                KeyManagement::RsaOaep => {
                    public.encrypt(&mut rng, rsa::Oaep::<sha1_0_11::Sha1>::new(), &cek)
                }
                _ => public.encrypt(&mut rng, rsa::Oaep::<rsa::sha2::Sha256>::new(), &cek),
            }
            .ok()?;
            (cek, wrapped)
        }
        (KeyManagement::EcdhEs | KeyManagement::EcdhEsKw(_), Material::Ec { curve, x, y }) => {
            let curve = crate::crypto::ec::Curve::named(curve)?;
            let ephemeral = crate::crypto::ec::EcKey::generate(curve);
            // `toECPublicJWK`: `P-<field size>`, the coordinates at the field size.
            let len = curve.field_bits().div_ceil(8);
            header.push_str(&format!(
                r#","epk":{{"kty":"EC","crv":{},"x":{},"y":{}}}"#,
                q(&format!("P-{}", curve.field_bits())),
                q(&b64(&fixed(&ephemeral.x, len))),
                q(&b64(&fixed(&ephemeral.y, len)))
            ));
            let z = ephemeral.ecdh(x, y)?;
            match key_management {
                KeyManagement::EcdhEs => {
                    // The derived key is the CEK; the encrypted key is empty.
                    let cek = concat_kdf(
                        &z,
                        content.cek_len() * 8,
                        content.name().as_bytes(),
                        &[],
                        &[],
                    );
                    (cek, Vec::new())
                }
                KeyManagement::EcdhEsKw(bits) => {
                    let kek = concat_kdf(&z, bits, key_management.name().as_bytes(), &[], &[]);
                    let cek = crate::crypto::random_bytes(content.cek_len());
                    let wrapped = match bits {
                        128 => aes_kw::KekAes128::try_from(&kek[..]).ok()?.wrap_vec(&cek),
                        192 => aes_kw::KekAes192::try_from(&kek[..]).ok()?.wrap_vec(&cek),
                        _ => aes_kw::KekAes256::try_from(&kek[..]).ok()?.wrap_vec(&cek),
                    }
                    .ok()?;
                    (cek, wrapped)
                }
                _ => unreachable!("ECDH key management"),
            }
        }
        _ => return None,
    };
    header.push('}');
    let header = b64(header.as_bytes());
    let sealed = content.encrypt(&cek, header.as_bytes(), plain)?;
    Some(format!(
        "{header}.{}.{}.{}.{}",
        b64(&encrypted_key),
        b64(&sealed.iv),
        b64(&sealed.cipher),
        b64(&sealed.tag)
    ))
}

/// `JWE.encodeJwe` of the OID4VCI credential response: the `alg` and `enc` names as the request gave them, the optional
/// `zip` in the header, the JWK's `kid`, `plain` as the content (already compressed when `zip` asks for it). `Err` is the
/// `toString()` of the cause the `JWEException` wraps (`java.lang.IllegalArgumentException` for a name no provider has).
pub(crate) fn encode_jwe(
    alg: &str,
    enc: &str,
    zip: Option<&str>,
    key: &PublicKey,
    plain: &[u8],
) -> Result<String, String> {
    let no_provider = |kind: &str, name: &str| {
        format!("java.lang.IllegalArgumentException: No provider for {kind} '{name}'")
    };
    let key_management = KeyManagement::named(alg).ok_or_else(|| no_provider("alg", alg))?;
    let content = ContentEncryption::named(enc).ok_or_else(|| no_provider("enc", enc))?;
    // `RSA/ECB/...` refuses a CEK longer than the block less the padding.
    if let (Material::Rsa(public), true) = (
        &key.material,
        matches!(
            key_management,
            KeyManagement::Rsa1_5 | KeyManagement::RsaOaep | KeyManagement::RsaOaep256
        ),
    ) {
        use rsa::traits::PublicKeyParts;
        let block = public.size();
        let padding = match key_management {
            KeyManagement::Rsa1_5 => 11,
            KeyManagement::RsaOaep => 42,
            _ => 66,
        };
        let room = block.saturating_sub(padding);
        if content.cek_len() > room {
            return Err(format!(
                "javax.crypto.IllegalBlockSizeException: Data must not be longer than {room} bytes"
            ));
        }
    }
    encode(key_management, content, key, zip, None, plain).ok_or_else(|| {
        match (key_management, &key.material) {
            (
                KeyManagement::Rsa1_5 | KeyManagement::RsaOaep | KeyManagement::RsaOaep256,
                Material::Ec { .. } | Material::Okp { .. },
            ) => "java.security.InvalidKeyException: unknown key type passed to RSA".to_owned(),
            _ => "java.security.InvalidKeyException: the JWK is not a key of the algorithm"
                .to_owned(),
        }
    })
}

/// `JWKUtil.toIntegerBytes`: big-endian, left-padded to `len` bytes.
fn fixed(n: &BigUint, len: usize) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    let mut out = vec![0u8; len.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::client_jws::java_b64url_decode;

    /// The header as written, the other parts decoded, and the encoded header (the AAD).
    fn parts(jwe: &str) -> (String, Vec<Vec<u8>>, String) {
        let p: Vec<&str> = jwe.split('.').collect();
        assert_eq!(p.len(), 5, "{jwe}");
        let header = String::from_utf8(java_b64url_decode(p[0]).unwrap()).unwrap();
        let rest = p[1..]
            .iter()
            .map(|s| java_b64url_decode(s).unwrap())
            .collect();
        (header, rest, p[0].to_owned())
    }

    fn rsa_key() -> (rsa::PrivateKey, PublicKey) {
        let private = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).unwrap();
        let public = PublicKey {
            kid: Some("rsa-enc".into()),
            algorithm: Some("RSA-OAEP".into()),
            key_type: "RSA",
            curve: None,
            default_client_certificate: false,
            material: Material::Rsa(private.to_public_key()),
        };
        (private, public)
    }

    #[test]
    fn rsa_wrapped_responses_decrypt_with_the_private_key() {
        let (private, public) = rsa_key();
        for (km, enc) in [
            (KeyManagement::RsaOaep, ContentEncryption::A128CbcHs256),
            (KeyManagement::RsaOaep256, ContentEncryption::A256Gcm),
            (KeyManagement::Rsa1_5, ContentEncryption::A192Gcm),
            (KeyManagement::RsaOaep, ContentEncryption::A192CbcHs384),
            (KeyManagement::RsaOaep, ContentEncryption::A256CbcHs512),
            (KeyManagement::RsaOaep, ContentEncryption::A128Gcm),
        ] {
            let jwe = encode(km, enc, &public, None, Some("JWT"), b"eyJ.signed.jwt").unwrap();
            let (header, rest, aad) = parts(&jwe);
            assert_eq!(
                header,
                format!(
                    r#"{{"alg":"{}","enc":"{}","cty":"JWT","kid":"rsa-enc"}}"#,
                    km.name(),
                    enc.name()
                )
            );
            let cek = match km {
                KeyManagement::Rsa1_5 => private.decrypt(rsa::Pkcs1v15Encrypt, &rest[0]),
                KeyManagement::RsaOaep => {
                    private.decrypt(rsa::Oaep::<sha1_0_11::Sha1>::new(), &rest[0])
                }
                _ => private.decrypt(rsa::Oaep::<rsa::sha2::Sha256>::new(), &rest[0]),
            }
            .unwrap();
            assert_eq!(
                enc.decrypt(&cek, aad.as_bytes(), &rest[1], &rest[2], &rest[3])
                    .as_deref(),
                Some(&b"eyJ.signed.jwt"[..]),
                "{km:?} {enc:?}"
            );
            // The tag covers the header.
            assert_eq!(
                enc.decrypt(&cek, b"eyJ", &rest[1], &rest[2], &rest[3]),
                None
            );
        }
    }

    #[test]
    fn ecdh_responses_carry_the_ephemeral_key_and_decrypt() {
        for crv in ["P-256", "P-384", "P-521"] {
            let curve = crate::crypto::ec::Curve::named(crv).unwrap();
            let recipient = crate::crypto::ec::EcKey::generate(curve);
            let public = PublicKey {
                kid: None,
                algorithm: Some("ECDH-ES".into()),
                key_type: "EC",
                curve: Some(crv.into()),
                default_client_certificate: false,
                material: Material::Ec {
                    curve: curve.name,
                    x: recipient.x.clone(),
                    y: recipient.y.clone(),
                },
            };
            for (km, enc) in [
                (KeyManagement::EcdhEs, ContentEncryption::A256CbcHs512),
                (KeyManagement::EcdhEsKw(128), ContentEncryption::A128Gcm),
                (KeyManagement::EcdhEsKw(256), ContentEncryption::A192Gcm),
            ] {
                let jwe = encode(km, enc, &public, None, Some("JWT"), b"payload").unwrap();
                let (header, rest, aad) = parts(&jwe);
                let prefix = format!(
                    r#"{{"alg":"{}","enc":"{}","cty":"JWT","epk":{{"kty":"EC","crv":"{crv}","x":""#,
                    km.name(),
                    enc.name()
                );
                assert!(header.starts_with(&prefix), "{header}");
                let header: Value = serde_json::from_str(&header).unwrap();
                let x = java_b64url_decode(header["epk"]["x"].as_str().unwrap()).unwrap();
                assert_eq!(x.len(), curve.field_bits().div_ceil(8));
                let y = java_b64url_decode(header["epk"]["y"].as_str().unwrap()).unwrap();
                let z = recipient
                    .ecdh(&BigUint::from_bytes_be(&x), &BigUint::from_bytes_be(&y))
                    .unwrap();
                let cek = match km {
                    KeyManagement::EcdhEs => {
                        assert!(rest[0].is_empty());
                        concat_kdf(&z, enc.cek_len() * 8, enc.name().as_bytes(), &[], &[])
                    }
                    KeyManagement::EcdhEsKw(bits) => {
                        let kek = concat_kdf(&z, bits, km.name().as_bytes(), &[], &[]);
                        match bits {
                            128 => aes_kw::KekAes128::try_from(&kek[..])
                                .unwrap()
                                .unwrap_vec(&rest[0]),
                            _ => aes_kw::KekAes256::try_from(&kek[..])
                                .unwrap()
                                .unwrap_vec(&rest[0]),
                        }
                        .unwrap()
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    enc.decrypt(&cek, aad.as_bytes(), &rest[1], &rest[2], &rest[3])
                        .as_deref(),
                    Some(&b"payload"[..]),
                    "{crv} {km:?} {enc:?}"
                );
            }
        }
    }

    #[test]
    fn a_key_of_the_other_kind_fails_the_provider() {
        let (_, public) = rsa_key();
        assert_eq!(
            encode(
                KeyManagement::EcdhEs,
                ContentEncryption::A128Gcm,
                &public,
                None,
                Some("JWT"),
                b"x"
            ),
            None
        );
    }
}
