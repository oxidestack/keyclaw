//! Decryption of `EncryptedAssertion` and `EncryptedID` elements of a SAML response the broker receives
//! (`AssertionUtil.decryptAssertion` / `decryptId`, `XMLEncryptionUtil.decryptElementInDocument`) with the realm's
//! `ENC` keys picked by `SAMLDecryptionKeysLocator`: enabled keys of use `ENC`, narrowed by the provider's
//! `encryptionAlgorithm`, by the `ds:KeyName`s of the `KeyInfo` (the key's kid) and by the algorithm of the
//! `EncryptedKey` (`RSA-OAEP` for `rsa-oaep-mgf1p` and `xmlenc11#rsa-oaep`, `RSA1_5` for `rsa-1_5`). Each candidate key is
//! tried in turn.
//!
//! The mirror of [`super::encrypt`]: content algorithms `aes{128,192,256}-cbc` (IV first, ISO 10126 padding) and
//! `aes{128,192,256}-gcm` (12-byte IV first, tag last); OAEP with the `DigestMethod` (SHA-1 by default) and the
//! `xenc11:MGF` of the key transport. Not ported: Triple DES content, RIPEMD-160 OAEP digests, `OAEPparams`.

use super::xml::{ASSERTION_NS, DSIG_NS};
use crate::realm::{Key, KeyStatus, Material, Realm};
use roxmltree::Node;

const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
const RSA_V15: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const RSA_OAEP: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const RSA_OAEP_11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";

/// Why an element could not be decrypted.
#[derive(Debug)]
pub enum Failure {
    /// A `ProcessingException` (`SAMLEndpoint` answers `400`).
    Processing(String),
    /// Any other exception (`500`).
    Other(String),
}

fn child<'a, 'i>(n: Node<'a, 'i>, ns: &str, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| {
        c.is_element() && c.tag_name().namespace() == Some(ns) && c.tag_name().name() == name
    })
}

fn algorithm(n: Node) -> Option<String> {
    child(n, XENC_NS, "EncryptionMethod")
        .and_then(|m| m.attribute("Algorithm"))
        .map(str::to_owned)
}

fn cipher_value(n: Node) -> Result<Vec<u8>, Failure> {
    let value = child(n, XENC_NS, "CipherData")
        .and_then(|d| child(d, XENC_NS, "CipherValue"))
        .ok_or_else(|| Failure::Processing("no CipherValue".into()))?;
    let text: String = value
        .descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect();
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    crate::crypto::b64_decode(&compact)
        .ok_or_else(|| Failure::Processing("CipherValue is not base64".into()))
}

/// `SAMLEncryptionAlgorithms.forXMLEncIdentifier(..).getKeycloakIdentifier()`.
fn keycloak_identifier(xml_enc: &str) -> Option<&'static str> {
    match xml_enc {
        RSA_V15 => Some("RSA1_5"),
        RSA_OAEP | RSA_OAEP_11 => Some("RSA-OAEP"),
        _ => None,
    }
}

/// `SAMLDecryptionKeysLocator.getKeys`.
fn locate<'a>(
    realm: &'a Realm,
    requested: Option<&str>,
    key_info: Node,
    key_algorithm: Option<&str>,
) -> Result<Vec<&'a Key>, Failure> {
    let mut keys: Vec<&Key> = realm
        .keys
        .iter()
        .filter(|k| k.status() != KeyStatus::Disabled && k.key_use == "ENC")
        .collect();
    if let Some(r) = requested.filter(|r| !r.trim().is_empty()) {
        keys.retain(|k| k.algorithm == r);
    }
    let names: Vec<String> = key_info
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(DSIG_NS)
                && c.tag_name().name() == "KeyName"
        })
        .map(|c| c.text().unwrap_or_default().to_owned())
        .collect();
    if !names.is_empty() {
        keys.retain(|k| names.contains(&k.kid));
    }
    if let Some(a) = key_algorithm {
        let wanted = keycloak_identifier(a).ok_or_else(|| {
            Failure::Other(format!(
                "java.lang.IllegalStateException: Keycloak does not support encryption keys for given algorithm: {a}"
            ))
        })?;
        keys.retain(|k| k.algorithm == wanted);
    }
    Ok(keys)
}

/// The plaintext of the encrypted element `enc` (an `EncryptedAssertion` or `EncryptedID`): the text of the element
/// it held, namespace declarations included.
pub fn decrypt(realm: &Realm, requested: Option<&str>, enc: Node) -> Result<String, Failure> {
    let data = enc.children().find(Node::is_element).ok_or_else(|| {
        Failure::Processing("No element representing the encrypted data found".into())
    })?;
    if data.tag_name().namespace() != Some(XENC_NS) || data.tag_name().name() != "EncryptedData" {
        return Err(Failure::Processing(
            "No element representing the encrypted data found".into(),
        ));
    }
    let data_algorithm = algorithm(data)
        .ok_or_else(|| Failure::Processing("EncryptedData has no EncryptionMethod".into()))?;
    let key_info = child(data, DSIG_NS, "KeyInfo").ok_or_else(|| {
        Failure::Processing("No element representing KeyInfo found in the EncryptedData".into())
    })?;
    // The key is in the `KeyInfo`, or beside the data in the encrypted element.
    let encrypted_key = child(key_info, XENC_NS, "EncryptedKey")
        .or_else(|| child(enc, XENC_NS, "EncryptedKey"))
        .ok_or_else(|| Failure::Processing("No EncryptedKey found".into()))?;
    let transport = algorithm(encrypted_key);
    let candidates = locate(realm, requested, key_info, transport.as_deref())?;
    if candidates.is_empty() {
        return Err(Failure::Processing(
            "Key for EncryptedData not found.".into(),
        ));
    }
    let wrapped = cipher_value(encrypted_key)?;
    let content = cipher_value(data)?;
    let transport = transport.unwrap_or_default();
    let digest = child(encrypted_key, XENC_NS, "EncryptionMethod")
        .and_then(|m| child(m, DSIG_NS, "DigestMethod"))
        .and_then(|d| d.attribute("Algorithm"))
        .map(str::to_owned);
    let mgf = child(encrypted_key, XENC_NS, "EncryptionMethod")
        .and_then(|m| child(m, XENC11_NS, "MGF"))
        .and_then(|d| d.attribute("Algorithm"))
        .map(str::to_owned);
    for key in candidates {
        let Material::Rsa { key: rsa, .. } = &key.material else {
            continue;
        };
        let Some(content_key) =
            unwrap_key(rsa, &transport, digest.as_deref(), mgf.as_deref(), &wrapped)
        else {
            continue;
        };
        if let Some(plain) = decrypt_content(&data_algorithm, &content_key, &content)
            && let Ok(text) = String::from_utf8(plain)
        {
            return Ok(text);
        }
    }
    Err(Failure::Processing(
        "Cannot decrypt element in document".into(),
    ))
}

fn unwrap_key(
    key: &crate::crypto::RsaKey,
    transport: &str,
    digest: Option<&str>,
    mgf: Option<&str>,
    wrapped: &[u8],
) -> Option<Vec<u8>> {
    use rsa::Oaep;
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let der = crate::crypto::b64_decode(&key.stored_private_key())?;
    let private = rsa::PrivateKey::from_pkcs1_der(&der).ok()?;
    if transport == RSA_V15 {
        return private.decrypt(rsa::Pkcs1v15Encrypt, wrapped).ok();
    }
    if transport != RSA_OAEP && transport != RSA_OAEP_11 {
        return None;
    }
    // `rsa-oaep-mgf1p` is MGF1 with SHA-1.
    let mgf = if transport == RSA_OAEP { None } else { mgf };
    macro_rules! with_mgf {
        ($d:ty) => {
            match mgf.unwrap_or("") {
                "http://www.w3.org/2009/xmlenc11#mgf1sha224" => {
                    private.decrypt(Oaep::<$d, rsa::sha2::Sha224>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha256" => {
                    private.decrypt(Oaep::<$d, rsa::sha2::Sha256>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha384" => {
                    private.decrypt(Oaep::<$d, rsa::sha2::Sha384>::new_with_mgf_hash(), wrapped)
                }
                "http://www.w3.org/2009/xmlenc11#mgf1sha512" => {
                    private.decrypt(Oaep::<$d, rsa::sha2::Sha512>::new_with_mgf_hash(), wrapped)
                }
                _ => private.decrypt(Oaep::<$d, sha1_0_11::Sha1>::new_with_mgf_hash(), wrapped),
            }
        };
    }
    match digest.unwrap_or("") {
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => with_mgf!(rsa::sha2::Sha224),
        "http://www.w3.org/2001/04/xmlenc#sha256" => with_mgf!(rsa::sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => with_mgf!(rsa::sha2::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => with_mgf!(rsa::sha2::Sha512),
        _ => with_mgf!(sha1_0_11::Sha1),
    }
    .ok()
}

fn decrypt_content(data: &str, key: &[u8], content: &[u8]) -> Option<Vec<u8>> {
    let expected = if data.contains("aes128") {
        16
    } else if data.contains("aes192") {
        24
    } else if data.contains("aes256") {
        32
    } else {
        return None;
    };
    if key.len() != expected {
        return None;
    }
    if data.ends_with("-gcm") {
        use aes_gcm::aead::{Aead, KeyInit, generic_array::GenericArray};
        if content.len() < 12 + 16 {
            return None;
        }
        let (iv, sealed) = content.split_at(12);
        let nonce = GenericArray::from_slice(iv);
        match key.len() {
            16 => aes_gcm::Aes128Gcm::new_from_slice(key)
                .ok()?
                .decrypt(nonce, sealed)
                .ok(),
            24 => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(key)
                .ok()?
                .decrypt(nonce, sealed)
                .ok(),
            _ => aes_gcm::Aes256Gcm::new_from_slice(key)
                .ok()?
                .decrypt(nonce, sealed)
                .ok(),
        }
    } else {
        use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
        if content.len() < 32 || !content.len().is_multiple_of(16) {
            return None;
        }
        let (iv, sealed) = content.split_at(16);
        let mut plain = match key.len() {
            16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_vec_mut::<NoPadding>(sealed)
                .ok()?,
            24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_vec_mut::<NoPadding>(sealed)
                .ok()?,
            _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .ok()?
                .decrypt_padded_vec_mut::<NoPadding>(sealed)
                .ok()?,
        };
        // ISO 10126: the last byte is the padding's length, the rest of it is random.
        let pad = usize::from(*plain.last()?);
        if pad == 0 || pad > 16 || pad > plain.len() {
            return None;
        }
        plain.truncate(plain.len() - pad);
        Some(plain)
    }
}

/// `document` with the element of `range` replaced by `plain`, which must be one `name` element of the assertion
/// namespace: the element that is read there is the decrypted one and nothing beside it.
pub fn replace(
    document: &str,
    range: std::ops::Range<usize>,
    plain: &str,
    name: &str,
) -> Result<String, Failure> {
    let plain = plain.trim();
    let text = format!(
        "{}{plain}{}",
        &document[..range.start],
        &document[range.end..]
    );
    let element = range.start..range.start + plain.len();
    let parsed =
        roxmltree::Document::parse(&text).map_err(|e| Failure::Processing(e.to_string()))?;
    if !parsed.descendants().any(|n| {
        n.is_element()
            && n.range() == element
            && n.tag_name().namespace() == Some(ASSERTION_NS)
            && n.tag_name().name() == name
    }) {
        return Err(Failure::Processing(format!(
            "The encrypted element does not hold one {name}"
        )));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::DecodeRsaPrivateKey;

    /// What replaces an encrypted element is the one element it held.
    #[test]
    fn a_decrypted_element_takes_the_place_of_the_encrypted_one() {
        let document = format!(r#"<r xmlns:saml="{ASSERTION_NS}"><e/><saml:NameID/></r>"#);
        let at = document.find("<e/>").unwrap();
        let replaced = |plain: &str| replace(&document, at..at + 4, plain, "NameID").ok();
        assert_eq!(
            replaced(" <saml:NameID>a</saml:NameID>\n").as_deref(),
            Some(
                document
                    .replace("<e/>", "<saml:NameID>a</saml:NameID>")
                    .as_str()
            )
        );
        for other in [
            "",
            "text",
            "<saml:NameID/><saml:NameID/>",
            "<saml:NameID/>text",
            "<saml:Assertion/>",
            "<NameID/>",
            "<saml:NameID>",
            "</r><r>",
        ] {
            assert_eq!(replaced(other), None, "{other}");
        }
    }

    /// Every content algorithm and key transport [`super::super::encrypt`] writes opens again.
    #[test]
    fn what_encrypt_writes_decrypts() {
        let key = crate::crypto::RsaKey::generate(2048).unwrap();
        let der = crate::crypto::b64_decode(&key.stored_private_key()).unwrap();
        let public = rsa::PrivateKey::from_pkcs1_der(&der)
            .unwrap()
            .to_public_key();
        let sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
        let mgf256 = "http://www.w3.org/2009/xmlenc11#mgf1sha256";
        for data in [
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
            "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
            "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
            "http://www.w3.org/2009/xmlenc11#aes128-gcm",
            "http://www.w3.org/2009/xmlenc11#aes256-gcm",
        ] {
            let content_key = vec![7u8; super::super::encrypt::key_size(data)];
            let sealed =
                super::super::encrypt::encrypt_content(data, &content_key, b"<a>plain</a>")
                    .unwrap();
            assert_eq!(
                decrypt_content(data, &content_key, &sealed).as_deref(),
                Some(&b"<a>plain</a>"[..]),
                "{data}"
            );
            assert_eq!(decrypt_content(data, &[1u8; 16][..0], &sealed), None);
        }
        let secret = [9u8; 16];
        let oaep = |digest, mgf| {
            super::super::encrypt::oaep_encrypt(&public, digest, mgf, &secret).unwrap()
        };
        assert_eq!(
            unwrap_key(&key, RSA_OAEP, None, None, &oaep(None, None)).as_deref(),
            Some(&secret[..])
        );
        assert_eq!(
            unwrap_key(
                &key,
                RSA_OAEP_11,
                Some(sha256),
                Some(mgf256),
                &oaep(Some(sha256), Some(mgf256))
            )
            .as_deref(),
            Some(&secret[..])
        );
        assert_eq!(
            unwrap_key(
                &key,
                RSA_OAEP_11,
                None,
                None,
                &oaep(Some(sha256), Some(mgf256))
            ),
            None
        );
        let v15 = public
            .encrypt(&mut rand_0_10::rngs::SysRng, rsa::Pkcs1v15Encrypt, &secret)
            .unwrap();
        assert_eq!(
            unwrap_key(&key, RSA_V15, None, None, &v15).as_deref(),
            Some(&secret[..])
        );
    }
}
