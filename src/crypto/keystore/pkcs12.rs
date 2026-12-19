//! PKCS #12 (RFC 7292) as SUN's `PKCS12KeyStore` reads it: password-based MAC, `encryptedData` and `data` safe
//! contents, shrouded key bags, certificate bags and secret bags. The ciphers are the ones BouncyCastle and the JDK
//! write: PBE-SHA1-3DES, PBE-SHA1-RC2, and PBES2 (PBKDF2, AES-CBC or 3DES-CBC).

use super::ber::{self, Node};
use super::{Entry, Error, private_key, secret_key_algorithm};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, InnerIvInit, KeyInit, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const OID_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_SECRET_BAG: &str = "1.2.840.113549.1.12.10.1.5";
const OID_X509_CERTIFICATE: &str = "1.2.840.113549.1.9.22.1";
const OID_FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
const OID_LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";

/// The digests PKCS #12 and PBKDF2 use here.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// By digest OID (MAC) or HMAC OID (PBKDF2 PRF).
    fn from_oid(oid: &str) -> Option<Hash> {
        Some(match oid {
            "1.3.14.3.2.26" | "1.2.840.113549.2.7" => Hash::Sha1,
            "2.16.840.1.101.3.4.2.4" | "1.2.840.113549.2.8" => Hash::Sha224,
            "2.16.840.1.101.3.4.2.1" | "1.2.840.113549.2.9" => Hash::Sha256,
            "2.16.840.1.101.3.4.2.2" | "1.2.840.113549.2.10" => Hash::Sha384,
            "2.16.840.1.101.3.4.2.3" | "1.2.840.113549.2.11" => Hash::Sha512,
            _ => return None,
        })
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha224 => Sha224::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn output_len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Hash::Sha384 | Hash::Sha512 => 128,
            _ => 64,
        }
    }

    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
            let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Hash::Sha1 => run::<Hmac<Sha1>>(key, data),
            Hash::Sha224 => run::<Hmac<Sha224>>(key, data),
            Hash::Sha256 => run::<Hmac<Sha256>>(key, data),
            Hash::Sha384 => run::<Hmac<Sha384>>(key, data),
            Hash::Sha512 => run::<Hmac<Sha512>>(key, data),
        }
    }

    pub(crate) fn pbkdf2(self, password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        match self {
            Hash::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, &mut out),
            Hash::Sha224 => pbkdf2::pbkdf2_hmac::<Sha224>(password, salt, rounds, &mut out),
            Hash::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut out),
            Hash::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(password, salt, rounds, &mut out),
            Hash::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, rounds, &mut out),
        }
        out
    }
}

/// RFC 7292 appendix B.2: `n` bytes of key material for `id` (1 key, 2 IV, 3 MAC key).
fn kdf(hash: Hash, id: u8, password: &[u8], salt: &[u8], iterations: u64, n: usize) -> Vec<u8> {
    let v = hash.block_len();
    let u = hash.output_len();
    let fill = |s: &[u8]| -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        let len = v * s.len().div_ceil(v);
        s.iter().copied().cycle().take(len).collect()
    };
    let mut i: Vec<u8> = fill(salt);
    i.extend(fill(password));
    let d = vec![id; v];
    let mut out = Vec::with_capacity(n + u);
    while out.len() < n {
        let mut a = hash.digest(&[d.as_slice(), &i].concat());
        for _ in 1..iterations.max(1) {
            a = hash.digest(&a);
        }
        out.extend_from_slice(&a);
        if out.len() >= n {
            break;
        }
        let b: Vec<u8> = a.iter().copied().cycle().take(v).collect();
        for block in i.chunks_mut(v) {
            // block = (block + b + 1) mod 2^(8v)
            let mut carry = 1u16;
            for k in (0..v).rev() {
                let sum = u16::from(block[k]) + u16::from(b[k]) + carry;
                block[k] = sum as u8;
                carry = sum >> 8;
            }
        }
    }
    out.truncate(n);
    out
}

fn oid_of(node: &Node) -> Option<String> {
    node.oid().map(ber::oid_string)
}

/// Decrypts `data` with the password-based scheme `algorithm` (an `AlgorithmIdentifier`); a JCE-like message on failure.
pub(crate) fn decrypt(algorithm: &Node, password: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let alg = algorithm.sequence().ok_or("Invalid algorithm identifier")?;
    let oid = alg
        .first()
        .and_then(oid_of)
        .ok_or("Invalid algorithm identifier")?;
    let params = alg.get(1);
    let bad_padding = || {
        "Given final block not properly padded. Such issues can arise if a bad key is used during decryption.".to_owned()
    };
    let pbes1 = || -> Result<(Vec<u8>, u64), String> {
        let p = params
            .and_then(|p| p.sequence())
            .ok_or("Invalid PBE parameters")?;
        let salt = p
            .first()
            .and_then(|s| s.octets())
            .ok_or("Invalid PBE parameters")?;
        let iterations = p
            .get(1)
            .and_then(|i| i.uint())
            .ok_or("Invalid PBE parameters")?;
        Ok((salt, iterations))
    };
    let bmp = super::pkcs12_password_bytes(password);
    match oid.as_str() {
        // pbeWithSHAAnd3-KeyTripleDES-CBC, pbeWithSHAAnd2-KeyTripleDES-CBC
        "1.2.840.113549.1.12.1.3" | "1.2.840.113549.1.12.1.4" => {
            let (salt, iterations) = pbes1()?;
            let key_len = if oid.ends_with(".3") { 24 } else { 16 };
            let mut key = kdf(Hash::Sha1, 1, &bmp, &salt, iterations, key_len);
            if key_len == 16 {
                let first = key[..8].to_vec();
                key.extend(first);
            }
            let iv = kdf(Hash::Sha1, 2, &bmp, &salt, iterations, 8);
            cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
                .map_err(|e| e.to_string())?
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| bad_padding())
        }
        // pbeWithSHAAnd128BitRC2-CBC, pbeWithSHAAnd40BitRC2-CBC
        "1.2.840.113549.1.12.1.5" | "1.2.840.113549.1.12.1.6" => {
            let (salt, iterations) = pbes1()?;
            let bits = if oid.ends_with(".5") { 128 } else { 40 };
            let key = kdf(Hash::Sha1, 1, &bmp, &salt, iterations, bits / 8);
            let iv = kdf(Hash::Sha1, 2, &bmp, &salt, iterations, 8);
            let cipher = rc2::Rc2::new_with_eff_key_len(&key, bits);
            cbc::Decryptor::<rc2::Rc2>::inner_iv_slice_init(cipher, &iv)
                .map_err(|e| e.to_string())?
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| bad_padding())
        }
        // PBES2
        "1.2.840.113549.1.5.13" => {
            let p = params
                .and_then(|p| p.sequence())
                .ok_or("Invalid PBES2 parameters")?;
            let kdf_alg = p
                .first()
                .and_then(|k| k.sequence())
                .ok_or("Invalid PBES2 parameters")?;
            if kdf_alg.first().and_then(oid_of).as_deref() != Some("1.2.840.113549.1.5.12") {
                return Err("Unsupported PBES2 key derivation function".into());
            }
            let kp = kdf_alg
                .get(1)
                .and_then(|k| k.sequence())
                .ok_or("Invalid PBKDF2 parameters")?;
            let salt = kp
                .first()
                .and_then(|s| s.octets())
                .ok_or("Invalid PBKDF2 parameters")?;
            let rounds = kp
                .get(1)
                .and_then(|i| i.uint())
                .ok_or("Invalid PBKDF2 parameters")?;
            let mut rest = kp[2..].iter();
            let mut key_len = None;
            let mut prf = Hash::Sha1;
            for n in rest.by_ref() {
                if n.tag == ber::INTEGER {
                    key_len = n.uint();
                } else if let Some(seq) = n.sequence() {
                    prf = seq
                        .first()
                        .and_then(oid_of)
                        .and_then(|o| Hash::from_oid(&o))
                        .ok_or("Unsupported PBKDF2 PRF")?;
                }
            }
            let scheme = p
                .get(1)
                .and_then(|s| s.sequence())
                .ok_or("Invalid PBES2 parameters")?;
            let enc = scheme
                .first()
                .and_then(oid_of)
                .ok_or("Invalid PBES2 parameters")?;
            let iv = scheme
                .get(1)
                .and_then(|i| i.octets())
                .ok_or("Invalid PBES2 parameters")?;
            let len = match enc.as_str() {
                "2.16.840.1.101.3.4.1.2" => 16,
                "2.16.840.1.101.3.4.1.22" => 24,
                "2.16.840.1.101.3.4.1.42" => 32,
                "1.2.840.113549.3.7" => 24,
                other => return Err(format!("Unsupported PBES2 encryption scheme {other}")),
            };
            let len = key_len.map_or(len, |l| l as usize);
            let key = prf.pbkdf2(password.as_bytes(), &salt, rounds as u32, len);
            let out = match enc.as_str() {
                "2.16.840.1.101.3.4.1.2" => {
                    cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv)
                        .map_err(|e| e.to_string())?
                        .decrypt_padded_vec_mut::<Pkcs7>(data)
                }
                "2.16.840.1.101.3.4.1.22" => {
                    cbc::Decryptor::<aes::Aes192>::new_from_slices(&key, &iv)
                        .map_err(|e| e.to_string())?
                        .decrypt_padded_vec_mut::<Pkcs7>(data)
                }
                "2.16.840.1.101.3.4.1.42" => {
                    cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv)
                        .map_err(|e| e.to_string())?
                        .decrypt_padded_vec_mut::<Pkcs7>(data)
                }
                _ => cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
                    .map_err(|e| e.to_string())?
                    .decrypt_padded_vec_mut::<Pkcs7>(data),
            };
            out.map_err(|_| bad_padding())
        }
        other => Err(format!("Algorithm {other} not available")),
    }
}

enum Bag {
    /// A shrouded key bag (`EncryptedPrivateKeyInfo` DER) or a plain key bag (PKCS#8 DER).
    Key {
        encrypted: bool,
        der: Vec<u8>,
    },
    /// A secret bag holding an `EncryptedPrivateKeyInfo` whose plaintext is the key as PKCS#8.
    Secret(Vec<u8>),
    Certificate(Vec<u8>),
}

struct Item {
    bag: Bag,
    friendly_name: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

pub struct Store {
    items: Vec<Item>,
}

fn io(message: &str) -> Error {
    Error::Io(message.to_owned())
}

/// `PKCS12KeyStore.engineLoad(stream, password)`.
pub fn load(bytes: &[u8], password: &str) -> Result<Store, Error> {
    load_as(bytes, Some(password), false)
}

/// `PKCS12KeyStore.engineLoad(stream, null)`, as `TruststoreBuilder.loadStore(file, PKCS12, null)` loads every
/// truststore file: with no password the MAC is not checked and `encryptedData` safes are skipped, so a store MACed
/// under any password gives its unencrypted certificates (`TruststoreDistTest`).
pub fn load_unprotected(bytes: &[u8]) -> Result<Store, Error> {
    load_as(bytes, None, false)
}

/// BouncyCastle's `PKCS12KeyStoreSpi.engineLoad(stream, password)`: the first byte must open a SEQUENCE, and the MAC
/// is checked before any safe is decrypted. A malformed file fails as `ASN1InputStream.readObject` fails on it
/// ([`super::bc_asn1`]); where that is not modelled, SUN's messages stand in.
pub fn load_bouncy(bytes: &[u8], password: &str) -> Result<Store, Error> {
    match bytes.first() {
        None => return Err(io("EOF")),
        Some(0x30) => {}
        Some(_) => return Err(io("stream does not represent a PKCS12 key store")),
    }
    if let Some(message) = super::bc_asn1::failure(bytes) {
        return Err(Error::Io(message));
    }
    load_as(bytes, Some(password), true)
}

fn load_as(bytes: &[u8], password: Option<&str>, bouncy: bool) -> Result<Store, Error> {
    let invalid = || io("DerInputStream.getLength(): lengthTag=127, too big.");
    if !bouncy {
        der_header(bytes)?;
    }
    let pfx = ber::parse(bytes)
        .and_then(|n| n.sequence())
        .ok_or_else(invalid)?;
    if pfx.first().and_then(|v| v.uint()) != Some(3) {
        if !bouncy && let Some(first) = pfx.first().filter(|v| v.tag != ber::INTEGER) {
            // SUN `PKCS12KeyStore.engineLoad` reads the version with `DerValue.getInteger`; a first element that
            // is not an INTEGER fails in `DerValue.getBigIntegerInternal` (JDK `DerValue.java`; oracle).
            return Err(io(&format!(
                "DerValue.getBigIntegerInternal, not expected {}",
                first.tag
            )));
        }
        // `Pfx.getInstance` in BouncyCastle (oracle).
        return Err(io(if bouncy {
            "wrong version for PFX PDU"
        } else {
            "PKCS12 keystore not in version 3 format"
        }));
    }
    let auth_safe = pfx.get(1).and_then(|a| a.sequence()).ok_or_else(invalid)?;
    if auth_safe.first().and_then(oid_of).as_deref() != Some(OID_DATA) {
        return Err(io("public key protected PKCS12 not supported"));
    }
    let content = auth_safe
        .get(1)
        .and_then(|c| c.explicit(0))
        .and_then(|c| c.octets())
        .ok_or_else(invalid)?;
    if bouncy && password.is_some_and(|p| !mac_verifies(&pfx, &content, p)) {
        // BouncyCastle 1.82: no `UnrecoverableKeyException` cause (oracle).
        return Err(io(
            "PKCS12 key store mac invalid - wrong password or corrupted file.",
        ));
    }
    let infos = ber::parse(&content)
        .and_then(|n| n.sequence())
        .ok_or_else(invalid)?;
    let mut items = Vec::new();
    for info in infos {
        let info = info.sequence().ok_or_else(invalid)?;
        let kind = info.first().and_then(oid_of).ok_or_else(invalid)?;
        let safe_contents = match kind.as_str() {
            OID_DATA => info
                .get(1)
                .and_then(|c| c.explicit(0))
                .and_then(|c| c.octets())
                .ok_or_else(invalid)?,
            OID_ENCRYPTED_DATA => {
                let encrypted = info
                    .get(1)
                    .and_then(|c| c.explicit(0))
                    .and_then(|c| c.sequence())
                    .ok_or_else(invalid)?;
                let eci = encrypted
                    .get(1)
                    .and_then(|e| e.sequence())
                    .ok_or_else(invalid)?;
                let algorithm = eci.get(1).ok_or_else(invalid)?;
                let data = eci
                    .get(2)
                    .and_then(|d| d.octets_as(0x80))
                    .ok_or_else(invalid)?;
                let Some(password) = password else {
                    // "Warning: skipping PKCS#7 encryptedData - no password was supplied".
                    continue;
                };
                // The cause (`failed to decrypt safe contents entry: ...`) is not part of the message.
                decrypt(algorithm, password, &data)
                    .map_err(|_| io("keystore password was incorrect"))?
            }
            _ => continue,
        };
        let bags = ber::parse(&safe_contents)
            .and_then(|n| n.sequence())
            .ok_or_else(invalid)?;
        for bag in bags {
            if let Some(item) = read_bag(&bag) {
                items.push(item);
            }
        }
    }
    if !bouncy && password.is_some_and(|p| !mac_verifies(&pfx, &content, p)) {
        return Err(io(
            "Integrity check failed: java.security.UnrecoverableKeyException: Failed PKCS12 integrity checking",
        ));
    }
    Ok(Store { items })
}

/// The PFX's `MacData` (if any) verifies `content` under `password`.
fn mac_verifies(pfx: &[Node], content: &[u8], password: &str) -> bool {
    let Some(mac) = pfx.get(2).and_then(|m| m.sequence()) else {
        return true;
    };
    let check = || -> Option<bool> {
        let digest_info = mac.first()?.sequence()?;
        let hash = Hash::from_oid(&oid_of(&digest_info.first()?.sequence()?[0])?)?;
        let expected = digest_info.get(1)?.octets()?;
        let salt = mac.get(1)?.octets()?;
        let iterations = mac.get(2).and_then(|i| i.uint()).unwrap_or(1);
        let key = kdf(
            hash,
            3,
            &super::pkcs12_password_bytes(password),
            &salt,
            iterations,
            hash.output_len(),
        );
        Some(hash.hmac(&key, content) == expected)
    };
    check() == Some(true)
}

/// `new DerValue(stream).toDerInputStream()`, the first thing `engineLoad` does: the length octets are read before
/// the tag is checked to be a SEQUENCE (the tag printed as a signed Java `byte`). a corrupt
/// `https-key-store-file`.
fn der_header(bytes: &[u8]) -> Result<(), Error> {
    let (Some(&tag), Some(&length)) = (bytes.first(), bytes.get(1)) else {
        return Ok(());
    };
    if length & 0x80 != 0 {
        let n = length & 0x7f;
        if n > 4 {
            return Err(io(&format!(
                "DerInputStream.getLength(): lengthTag={n}, too big."
            )));
        }
    }
    if tag != 0x30 {
        return Err(io(&format!(
            "toDerInputStream rejects tag type {}",
            tag as i8
        )));
    }
    Ok(())
}

fn read_bag(bag: &Node) -> Option<Item> {
    let fields = bag.sequence()?;
    let kind = oid_of(fields.first()?)?;
    let value = fields.get(1)?.explicit(0)?;
    let bag = match kind.as_str() {
        OID_SHROUDED_KEY_BAG => Bag::Key {
            encrypted: true,
            der: value.raw.to_vec(),
        },
        OID_KEY_BAG => Bag::Key {
            encrypted: false,
            der: value.raw.to_vec(),
        },
        OID_CERT_BAG => {
            let cert = value.sequence()?;
            if oid_of(cert.first()?)? != OID_X509_CERTIFICATE {
                return None;
            }
            Bag::Certificate(cert.get(1)?.explicit(0)?.octets()?)
        }
        OID_SECRET_BAG => {
            let secret = value.sequence()?;
            let inner = secret.get(1)?.explicit(0)?;
            let der = match inner.octets() {
                Some(o) => o,
                None => inner.raw.to_vec(),
            };
            Bag::Secret(der)
        }
        _ => return None,
    };
    let mut friendly_name = None;
    let mut local_key_id = None;
    if let Some(attributes) = fields.get(2).and_then(|a| a.sequence()) {
        for attribute in attributes {
            let Some(a) = attribute.sequence() else {
                continue;
            };
            let (Some(oid), Some(values)) = (
                a.first().and_then(oid_of),
                a.get(1).and_then(|v| v.sequence()),
            ) else {
                continue;
            };
            let Some(v) = values.first() else { continue };
            match oid.as_str() {
                OID_FRIENDLY_NAME if v.tag == 0x1e => {
                    let units: Vec<u16> = v
                        .body
                        .chunks(2)
                        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                        .collect();
                    friendly_name = Some(String::from_utf16_lossy(&units));
                }
                OID_LOCAL_KEY_ID => local_key_id = v.octets(),
                _ => {}
            }
        }
    }
    Some(Item {
        bag,
        friendly_name,
        local_key_id,
    })
}

/// The DER `issuer` and `subject` of a certificate.
fn names(cert: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let c = ber::parse(cert)?.sequence()?;
    let tbs = c.first()?.sequence()?;
    let offset = usize::from(tbs.first()?.tag == 0xa0);
    Some((
        tbs.get(offset + 2)?.raw.to_vec(),
        tbs.get(offset + 4)?.raw.to_vec(),
    ))
}

impl Store {
    /// SUN keys entries by lower-cased friendly name.
    fn alias_of(item: &Item) -> Option<String> {
        item.friendly_name.as_ref().map(|n| n.to_lowercase())
    }

    pub fn aliases(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|i| !matches!(i.bag, Bag::Certificate(_)) || i.local_key_id.is_none())
            .filter_map(Self::alias_of)
            .collect()
    }

    fn certificates(&self) -> impl Iterator<Item = (&Item, &Vec<u8>)> {
        self.items.iter().filter_map(|i| match &i.bag {
            Bag::Certificate(c) => Some((i, c)),
            _ => None,
        })
    }

    /// The chain of a key: its certificate (same local key id), then issuers by name.
    fn chain(&self, key: &Item) -> Vec<Vec<u8>> {
        let leaf = self
            .certificates()
            .find(|(i, _)| i.local_key_id.is_some() && i.local_key_id == key.local_key_id)
            .or_else(|| {
                self.certificates().find(|(i, _)| {
                    i.friendly_name.is_some() && i.friendly_name == key.friendly_name
                })
            });
        let Some((_, leaf)) = leaf else {
            return Vec::new();
        };
        let mut chain = vec![leaf.clone()];
        while chain.len() < 10 {
            let Some((issuer, subject)) = names(chain.last().unwrap()) else {
                break;
            };
            if issuer == subject {
                break;
            }
            match self
                .certificates()
                .find(|(_, c)| names(c).is_some_and(|(_, s)| s == issuer))
            {
                Some((_, c)) if !chain.contains(c) => chain.push(c.clone()),
                _ => break,
            }
        }
        chain
    }

    /// `engineGetCertificate(alias)`: certificate bags are readable once the store is loaded.
    pub fn certificate(&self, alias: &str) -> Option<Vec<u8>> {
        let alias = alias.to_lowercase();
        let item = self.items.iter().find(|i| {
            Self::alias_of(i).as_deref() == Some(alias.as_str())
                && (!matches!(i.bag, Bag::Certificate(_)) || i.local_key_id.is_none())
        })?;
        match &item.bag {
            Bag::Certificate(c) => Some(c.clone()),
            Bag::Key { .. } => self.chain(item).into_iter().next(),
            Bag::Secret(_) => None,
        }
    }

    pub fn entry(&self, alias: &str, password: &str) -> Result<Option<Entry>, Error> {
        let alias = alias.to_lowercase();
        let Some(item) = self.items.iter().find(|i| {
            Self::alias_of(i).as_deref() == Some(alias.as_str())
                && (!matches!(i.bag, Bag::Certificate(_)) || i.local_key_id.is_none())
        }) else {
            return Ok(None);
        };
        let get_key_failed = |e: String| Error::UnrecoverableKey(format!("Get Key failed: {e}"));
        let unwrap_epki = |der: &[u8]| -> Result<Vec<u8>, Error> {
            let epki = ber::parse(der)
                .and_then(|n| n.sequence())
                .ok_or_else(|| get_key_failed("Invalid encrypted key".into()))?;
            let data = epki
                .get(1)
                .and_then(|d| d.octets())
                .ok_or_else(|| get_key_failed("Invalid encrypted key".into()))?;
            decrypt(&epki[0], password, &data).map_err(get_key_failed)
        };
        Ok(Some(match &item.bag {
            Bag::Certificate(c) => Entry::TrustedCertificate(c.clone()),
            Bag::Key { encrypted, der } => {
                let pkcs8 = if *encrypted {
                    unwrap_epki(der)?
                } else {
                    der.clone()
                };
                let key = private_key(pkcs8, false)
                    .ok_or_else(|| get_key_failed("Invalid PKCS#8 key".into()))?;
                Entry::PrivateKey {
                    key,
                    chain: self.chain(item),
                }
            }
            Bag::Secret(der) => {
                let pkcs8 = unwrap_epki(der)?;
                let info = ber::parse(&pkcs8)
                    .and_then(|n| n.sequence())
                    .ok_or_else(|| get_key_failed("Invalid secret key".into()))?;
                let algorithm = info
                    .get(1)
                    .and_then(|a| a.sequence())
                    .and_then(|a| a.first().and_then(|o| o.oid()))
                    .map(secret_key_algorithm)
                    .ok_or_else(|| get_key_failed("Invalid secret key".into()))?;
                let key = info
                    .get(2)
                    .and_then(|k| k.octets())
                    .ok_or_else(|| get_key_failed("Invalid secret key".into()))?;
                Entry::SecretKey { algorithm, key }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures;
    use super::*;

    /// A DER SEQUENCE whose first element is not the version INTEGER fails as the JDK's `DerValue.getInteger` does
    /// (the oracle's `trust-ca.bcfks` as a PKCS12 truststore: tag 48).
    #[test]
    fn a_non_integer_version_fails_as_the_jdk_words_it() {
        let e = load(&[0x30, 0x04, 0x30, 0x02, 0x05, 0x00], "x")
            .err()
            .unwrap();
        assert_eq!(
            e.message(),
            "DerValue.getBigIntegerInternal, not expected 48"
        );
        let e = load(&[0x30, 0x03, 0x02, 0x01, 0x02], "x").err().unwrap();
        assert_eq!(e.message(), "PKCS12 keystore not in version 3 format");
    }

    #[test]
    fn a_wrong_store_password_fails_the_integrity_check_or_the_decryption() {
        let e = load(&fixtures::bytes("pkcs12-hmac.p12"), "nope")
            .err()
            .unwrap();
        assert!(e.message().starts_with("Integrity check failed"), "{e:?}");
        let e = load(&fixtures::bytes("pkcs12-rsa.p12"), "nope")
            .err()
            .unwrap();
        assert!(matches!(e, Error::Io(_)), "{e:?}");
    }

    /// `TruststoreDistTest`'s `keycloak-truststore.p12` (upstream quarkus/tests/integration test resource, verbatim
    /// under `tests/fixtures/truststore/`): MACed under a password the server never has, its certificates in plain
    /// safes. With an empty password the MAC fails as on the JDK; with none it loads.
    #[test]
    fn a_truststore_loaded_without_a_password_skips_the_integrity_check() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/truststore/keycloak-truststore.p12"),
        )
        .unwrap();
        let e = load(&bytes, "").err().unwrap();
        assert!(e.message().starts_with("Integrity check failed"), "{e:?}");
        let store = load_unprotected(&bytes).unwrap();
        let aliases = store.aliases();
        assert!(!aliases.is_empty());
        for alias in aliases {
            assert!(
                matches!(
                    store.entry(&alias, ""),
                    Ok(Some(Entry::TrustedCertificate(_)))
                ),
                "{alias}"
            );
        }
    }
}
