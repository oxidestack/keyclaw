//! Assertion encryption for a client with `saml.encrypt`: `SamlProtocolUtils.setupEncryption` (the
//! client's `saml.encryption.*` attributes on the binding builder) and `BaseSAML2BindingBuilder.encryptDocument` /
//! `XMLEncryptionUtil.encryptElement`: the first `Assertion` of the document is serialized, encrypted with a fresh
//! content key and replaced by an `EncryptedAssertion` (same prefix) holding `xenc:EncryptedData`, the content key
//! wrapped with the client's encryption certificate in `ds:KeyInfo/xenc:EncryptedKey`.
//!
//! As Santuario writes it: the content algorithms `xmlenc#aes{128,192,256}-cbc` (IV first, ISO 10126 padding, which
//! PKCS#7 padding satisfies) and `xmlenc11#aes{128,192,256}-gcm` (12-byte IV first, 128-bit tag last); the key
//! transports `xmlenc#rsa-1_5`, `xmlenc#rsa-oaep-mgf1p` and `xmlenc11#rsa-oaep`, an OAEP `EncryptionMethod` with its
//! `ds:DigestMethod` (none for SHA-1, the spec's default) and always its `xenc11:MGF` (MGF1 with SHA-1 unless
//! `xmlenc11#rsa-oaep` names another). The plaintext is the assertion as Santuario's serializer writes an element:
//! the declarations of its DOM element (the default and the `saml` binding of the assertion namespace), namespaces
//! before attributes, empty elements as start and end tags, canonical escaping.
//!
//! Not ported: Triple DES content encryption, RIPEMD-160 OAEP digests.

use super::xml::{ASSERTION_NS, DSIG_NS, El, el};
use crate::realm::model::Client;

pub const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
pub const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
const ELEMENT_TYPE: &str = "http://www.w3.org/2001/04/xmlenc#Element";
/// `XMLCipher.RSA_OAEP`, `RSA_OAEP_11`, `RSA_v1dot5`.
const RSA_OAEP: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const RSA_OAEP_11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const RSA_V15: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
const AES_256_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
const AES_256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const MGF1_SHA1: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
const MGF1_SHA256: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";

/// The binding builder's encryption settings, resolved as `encryptElement` resolves its defaults.
pub struct Encryption {
    key: rsa::PublicKey,
    /// The content algorithm URI.
    data: &'static str,
    /// The key transport URI.
    transport: &'static str,
    /// OAEP's digest URI (`None`: SHA-1, the spec's default, not written).
    digest: Option<&'static str>,
    /// OAEP's MGF URI (`None`: MGF1 with SHA-1).
    mgf: Option<&'static str>,
}

const DATA: &[&str] = &[
    "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
    "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
    AES_256_CBC,
    "http://www.w3.org/2009/xmlenc11#aes128-gcm",
    "http://www.w3.org/2009/xmlenc11#aes192-gcm",
    AES_256_GCM,
];
const TRANSPORTS: &[&str] = &[RSA_V15, RSA_OAEP, RSA_OAEP_11];
const DIGESTS: &[&str] = &[
    SHA1,
    "http://www.w3.org/2001/04/xmldsig-more#sha224",
    SHA256,
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
];
const MGFS: &[&str] = &[
    MGF1_SHA1,
    "http://www.w3.org/2009/xmlenc11#mgf1sha224",
    MGF1_SHA256,
    "http://www.w3.org/2009/xmlenc11#mgf1sha384",
    "http://www.w3.org/2009/xmlenc11#mgf1sha512",
];

fn known(list: &[&'static str], uri: &str) -> Result<&'static str, String> {
    list.iter()
        .find(|u| **u == uri)
        .copied()
        .ok_or_else(|| format!("unsupported algorithm {uri}"))
}

/// `SamlClient.requiresEncryption` and `SamlProtocolUtils.setupEncryption`: `None` when the client does not encrypt;
/// `Err` when its certificate is missing, invalid or not RSA (`VerificationException`) or an algorithm is unknown.
pub fn setup(realm_id: &str, client: &Client) -> Result<Option<Encryption>, String> {
    if client.attribute("saml.encrypt") != Some("true") {
        return Ok(None);
    }
    // `getEncryptionKey`: the first RSA key of the client's keys of use `ENC`: those of its metadata descriptor
    // (`saml.useMetadataDescriptorUrl`), else its encryption certificate.
    let metadata = client
        .attribute("saml.metadataDescriptorUrl")
        .filter(|u| !u.trim().is_empty())
        .filter(|_| {
            client
                .attribute("saml.useMetadataDescriptorUrl")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        });
    let key = if let Some(url) = metadata {
        let locator = super::signature::Locator::Metadata {
            model: super::metadata_keys::model_key(realm_id, &client.client_id),
            url: url.to_owned(),
            for_idp: false,
        };
        locator
            .all_for(super::metadata_keys::Use::Enc)?
            .into_iter()
            .find_map(|k| match k {
                super::signature::PublicKey::Rsa(k) => Some(k),
                _ => None,
            })
            .ok_or("Client does not have a public key for encryption")?
    } else {
        let Some(pem) = client.attribute("saml.encryption.certificate") else {
            return Err("Client does not have a public key.".into());
        };
        match super::signature::certificate_key(pem, crate::clock::current_time_millis())? {
            super::signature::PublicKey::Rsa(k) => k,
            super::signature::PublicKey::Ec(..) | super::signature::PublicKey::Dsa(_) => {
                return Err("Client does not have a public key for encryption".into());
            }
        }
    };
    let attribute = |name: &str| client.attribute(&format!("saml.encryption.{name}"));
    // `encryptionAlgorithm`: "AES" is AES-CBC of the key size (256).
    let data = match attribute("algorithm") {
        None => AES_256_GCM,
        Some("AES") => AES_256_CBC,
        Some(uri) => known(DATA, uri)?,
    };
    let configured = attribute("keyAlgorithm");
    let oaep = |t: Option<&str>| matches!(t, Some(RSA_OAEP | RSA_OAEP_11));
    let digest = attribute("digestMethod").filter(|_| oaep(configured));
    let mgf = attribute("maskGenerationFunction").filter(|_| configured == Some(RSA_OAEP_11));
    // `encryptElement`'s defaults.
    let transport = match configured {
        None => RSA_OAEP_11,
        Some(uri) => known(TRANSPORTS, uri)?,
    };
    let digest = if transport == RSA_V15 {
        None
    } else {
        match digest {
            None => Some(SHA256),
            Some(SHA1) => None,
            Some(uri) => Some(known(DIGESTS, uri)?),
        }
    };
    let mgf = if transport == RSA_OAEP_11 {
        match mgf {
            None => Some(MGF1_SHA256),
            Some(MGF1_SHA1) => None,
            Some(uri) => Some(known(MGFS, uri)?),
        }
    } else {
        None
    };
    Ok(Some(Encryption {
        key,
        data,
        transport,
        digest,
        mgf,
    }))
}

/// `Cipher.getInstance("RSA/ECB/OAEPPadding")` with the digest and MGF1 hash the `EncryptionMethod` names.
pub(super) fn oaep_encrypt(
    key: &rsa::PublicKey,
    digest: Option<&str>,
    mgf: Option<&str>,
    plain: &[u8],
) -> rsa::Result<Vec<u8>> {
    use rsa::Oaep;
    let mut rng = rand_0_10::rngs::SysRng;
    macro_rules! with_mgf {
        ($d:ty) => {
            match mgf.unwrap_or(MGF1_SHA1) {
                "http://www.w3.org/2009/xmlenc11#mgf1sha224" => key.encrypt(
                    &mut rng,
                    Oaep::<$d, rsa::sha2::Sha224>::new_with_mgf_hash(),
                    plain,
                ),
                MGF1_SHA256 => key.encrypt(
                    &mut rng,
                    Oaep::<$d, rsa::sha2::Sha256>::new_with_mgf_hash(),
                    plain,
                ),
                "http://www.w3.org/2009/xmlenc11#mgf1sha384" => key.encrypt(
                    &mut rng,
                    Oaep::<$d, rsa::sha2::Sha384>::new_with_mgf_hash(),
                    plain,
                ),
                "http://www.w3.org/2009/xmlenc11#mgf1sha512" => key.encrypt(
                    &mut rng,
                    Oaep::<$d, rsa::sha2::Sha512>::new_with_mgf_hash(),
                    plain,
                ),
                _ => key.encrypt(
                    &mut rng,
                    Oaep::<$d, sha1_0_11::Sha1>::new_with_mgf_hash(),
                    plain,
                ),
            }
        };
    }
    match digest.unwrap_or(SHA1) {
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => with_mgf!(rsa::sha2::Sha224),
        SHA256 => with_mgf!(rsa::sha2::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => with_mgf!(rsa::sha2::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => with_mgf!(rsa::sha2::Sha512),
        _ => with_mgf!(sha1_0_11::Sha1),
    }
}

/// The content key size in bytes of a content algorithm URI.
pub(super) fn key_size(data: &str) -> usize {
    if data.contains("aes128") {
        16
    } else if data.contains("aes192") {
        24
    } else {
        32
    }
}

pub(super) fn encrypt_content(data: &str, key: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    if data.ends_with("-gcm") {
        use aes_gcm::aead::{Aead, KeyInit, generic_array::GenericArray};
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut iv);
        let nonce = GenericArray::from_slice(&iv);
        let sealed = match key.len() {
            16 => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce, plain),
            24 => aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce, plain),
            _ => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce, plain),
        }
        .map_err(|e| e.to_string())?;
        Ok([&iv[..], &sealed].concat())
    } else {
        use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut iv);
        let sealed = match key.len() {
            16 => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, &iv)
                .map_err(|e| e.to_string())?
                .encrypt_padded_vec_mut::<Pkcs7>(plain),
            24 => cbc::Encryptor::<aes::Aes192>::new_from_slices(key, &iv)
                .map_err(|e| e.to_string())?
                .encrypt_padded_vec_mut::<Pkcs7>(plain),
            _ => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &iv)
                .map_err(|e| e.to_string())?
                .encrypt_padded_vec_mut::<Pkcs7>(plain),
        };
        Ok([&iv[..], &sealed].concat())
    }
}

impl Encryption {
    /// `setupEncryption`'s defaults for `key` (aes256-gcm, xenc11 rsa-oaep with SHA-256 and MGF1 SHA-256).
    #[cfg(test)]
    pub fn with_defaults(key: rsa::PublicKey) -> Encryption {
        Encryption {
            key,
            data: AES_256_GCM,
            transport: RSA_OAEP_11,
            digest: Some(SHA256),
            mgf: Some(MGF1_SHA256),
        }
    }

    /// `encryptElement` of `assertion`: its `EncryptedAssertion`.
    pub fn encrypt(&self, assertion: &El) -> Result<El, String> {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut content_key = vec![0u8; key_size(self.data)];
        rng.fill_bytes(&mut content_key);
        let mut text = String::new();
        plaintext(assertion, true, &mut text);
        let cipher = encrypt_content(self.data, &content_key, text.as_bytes())?;
        let wrapped = if self.transport == RSA_V15 {
            self.key.encrypt(
                &mut rand_0_10::rngs::SysRng,
                rsa::Pkcs1v15Encrypt,
                &content_key,
            )
        } else {
            let mgf = if self.transport == RSA_OAEP_11 {
                self.mgf
            } else {
                None
            };
            oaep_encrypt(&self.key, self.digest, mgf, &content_key)
        }
        .map_err(|e| e.to_string())?;
        let mut method = el("xenc", "EncryptionMethod").attr("Algorithm", self.transport);
        if self.transport != RSA_V15 {
            if let Some(d) = self.digest {
                method = method.child(el("ds", "DigestMethod").attr("Algorithm", d));
            }
            method = method.child(
                el("xenc11", "MGF")
                    .declare("xenc11", XENC11_NS)
                    .attr("Algorithm", self.mgf.unwrap_or(MGF1_SHA1)),
            );
        }
        let cipher_data = |bytes: &[u8]| {
            el("xenc", "CipherData")
                .child(el("xenc", "CipherValue").text(crate::crypto::b64(bytes)))
        };
        let data = el("xenc", "EncryptedData")
            .declare("xenc", XENC_NS)
            .attr("Type", ELEMENT_TYPE)
            .child(el("xenc", "EncryptionMethod").attr("Algorithm", self.data))
            .child(
                el("ds", "KeyInfo").declare("ds", DSIG_NS).child(
                    el("xenc", "EncryptedKey")
                        .child(method)
                        .child(cipher_data(&wrapped)),
                ),
            )
            .child(cipher_data(&cipher));
        Ok(El {
            ns: ASSERTION_NS,
            ..el(assertion.prefix, "EncryptedAssertion")
        }
        .child(data))
    }

    /// `encryptDocument`: the first assertion under `root` (depth first) replaced by its `EncryptedAssertion`.
    /// `Err` when there is none or encryption fails.
    pub fn encrypt_document(&self, root: &mut El) -> Result<(), String> {
        fn first(e: &mut El) -> Option<&mut El> {
            for c in &mut e.children {
                if c.name == "Assertion" && c.ns == ASSERTION_NS {
                    return Some(c);
                }
                if let Some(found) = first(c) {
                    return Some(found);
                }
            }
            None
        }
        let assertion = first(root).ok_or("Unable to find assertion in saml response document")?;
        *assertion = self.encrypt(assertion)?;
        Ok(())
    }
}

/// Santuario's serialization of the element to encrypt (see the module header). At the `apex` (the assertion) the
/// declarations are the ones its DOM element carries as `SAMLAssertionWriter` wrote it: the assertion namespace as
/// the default one and under the element's prefix, whatever the document's writer left out as redundant.
fn plaintext(e: &El, apex: bool, out: &mut String) {
    let mut declares: Vec<(&str, &str)> = e.declares.clone();
    if apex {
        for (p, ns) in [("", ASSERTION_NS), (e.prefix, e.ns)] {
            if !declares.iter().any(|(q, _)| *q == p) {
                declares.push((p, ns));
            }
        }
    }
    declares.sort_by_key(|(p, _)| *p);
    let qname = |p: &str, n: &str| {
        if p.is_empty() {
            n.to_owned()
        } else {
            format!("{p}:{n}")
        }
    };
    out.push('<');
    out.push_str(&qname(e.prefix, e.name));
    for (p, ns) in declares {
        let name = if p.is_empty() {
            "xmlns".to_owned()
        } else {
            format!("xmlns:{p}")
        };
        out.push_str(&format!(" {name}=\"{}\"", escape_attr(ns)));
    }
    let mut attrs: Vec<_> = e.attrs.iter().collect();
    attrs.sort_by_key(|a| qname(a.prefix, a.name));
    for a in attrs {
        out.push_str(&format!(
            " {}=\"{}\"",
            qname(a.prefix, a.name),
            escape_attr(&a.value)
        ));
    }
    out.push('>');
    if let Some(t) = &e.text {
        out.push_str(
            &t.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('\r', "&#xD;"),
        );
    }
    for c in &e.children {
        plaintext(c, false, out);
    }
    out.push_str(&format!("</{}>", qname(e.prefix, e.name)));
}

fn escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('\t', "&#x9;")
        .replace('\n', "&#xA;")
        .replace('\r', "&#xD;")
}
