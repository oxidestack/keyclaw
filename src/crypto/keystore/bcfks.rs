//! BouncyCastle's `BCFKS` key store (`BcFKSKeyStoreSpi`, BC 1.82): an `ObjectStore` whose store data is encrypted
//! with AES-256-CCM under a PBKDF2-HMAC-SHA512 key and checked with HMAC-SHA512, and whose key entries are encrypted
//! the same way under the entry password. Each key derivation mixes a purpose string into the password.

use super::ber::{self, Node};
use super::pkcs12::Hash;
use super::{Entry, Error, pkcs12_password_bytes, private_key, secret_key_algorithm};
use ccm::aead::{Aead, KeyInit};
use ccm::consts::{U4, U6, U7, U8, U10, U11, U12, U13, U14, U16};

const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_HMAC_SHA512: &str = "1.2.840.113549.2.11";
const OID_AES256_CCM: &str = "2.16.840.1.101.3.4.1.47";

const PRIVATE_KEY: u64 = 1;
const SECRET_KEY: u64 = 2;
const PROTECTED_PRIVATE_KEY: u64 = 3;
const PROTECTED_SECRET_KEY: u64 = 4;
const CERTIFICATE: u64 = 0;
const TRUSTED_CERTIFICATE: u64 = 5;

struct Object {
    kind: u64,
    alias: String,
    data: Vec<u8>,
}

pub struct Store {
    objects: Vec<Object>,
}

fn io(message: impl Into<String>) -> Error {
    Error::Io(message.into())
}

fn oid_of(node: &Node) -> Option<String> {
    node.oid().map(ber::oid_string)
}

/// `generateKey(pbkdAlgorithm, purpose, password, defKeySize)`.
fn generate_key(
    kdf: &Node,
    purpose: &str,
    password: &str,
    default_len: Option<usize>,
) -> Result<Vec<u8>, Error> {
    let alg = kdf
        .sequence()
        .ok_or_else(|| io("BCFKS KeyStore: unrecognized MAC PBKD."))?;
    if alg.first().and_then(oid_of).as_deref() != Some(OID_PBKDF2) {
        return Err(io("BCFKS KeyStore: unrecognized MAC PBKD."));
    }
    let p = alg
        .get(1)
        .and_then(|p| p.sequence())
        .ok_or_else(|| io("BCFKS KeyStore: unrecognized MAC PBKD."))?;
    let salt = p
        .first()
        .and_then(|s| s.octets())
        .ok_or_else(|| io("invalid PBKDF2 parameters"))?;
    let rounds = p
        .get(1)
        .and_then(|i| i.uint())
        .ok_or_else(|| io("invalid PBKDF2 parameters"))?;
    let mut key_len = None;
    let mut prf = None;
    for n in &p[2..] {
        if n.tag == ber::INTEGER {
            key_len = n.uint().map(|l| l as usize);
        } else if let Some(seq) = n.sequence() {
            prf = seq.first().and_then(oid_of);
        }
    }
    let len = key_len
        .or(default_len)
        .ok_or_else(|| io("no keyLength found in PBKDF2Params"))?;
    // The PRF defaults to HMAC-SHA1 in PBKDF2-params; BCFKS only accepts HMAC-SHA512 (and SHA3-512).
    let prf = prf.unwrap_or_else(|| "1.2.840.113549.2.7".into());
    if prf != OID_HMAC_SHA512 {
        return Err(io(format!(
            "BCFKS KeyStore: unrecognized MAC PBKD PRF: {prf}"
        )));
    }
    let mut secret = pkcs12_password_bytes(password);
    secret.extend(pkcs12_password_bytes(purpose));
    Ok(Hash::Sha512.pbkdf2(&secret, &salt, rounds as u32, len))
}

/// AES-256-CCM decryption with the nonce and tag length of `CCMParameters`.
fn ccm_decrypt(key: &[u8], nonce: &[u8], tag_len: usize, data: &[u8]) -> Result<Vec<u8>, ()> {
    macro_rules! run {
        ($n:ty, $($t:literal => $tt:ty),*) => {
            match tag_len {
                $($t => ccm::Ccm::<aes::Aes256, $tt, $n>::new_from_slice(key)
                    .map_err(|_| ())?
                    .decrypt(nonce.into(), data)
                    .map_err(|_| ()),)*
                _ => Err(()),
            }
        };
    }
    macro_rules! by_nonce {
        ($($n:literal => $nt:ty),*) => {
            match nonce.len() {
                $($n => run!($nt, 4 => U4, 6 => U6, 8 => U8, 10 => U10, 12 => U12, 14 => U14, 16 => U16),)*
                _ => Err(()),
            }
        };
    }
    by_nonce!(7 => U7, 8 => U8, 10 => U10, 11 => U11, 12 => U12, 13 => U13)
}

/// `decryptData(purpose, protectAlgId, password, encryptedData)`; the message is BC's `IOException` text.
fn decrypt_data(
    purpose: &str,
    algorithm: &Node,
    password: &str,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let alg = algorithm
        .sequence()
        .ok_or_else(|| io("BCFKS KeyStore cannot recognize protection algorithm."))?;
    if alg.first().and_then(oid_of).as_deref() != Some(OID_PBES2) {
        return Err(io("BCFKS KeyStore cannot recognize protection algorithm."));
    }
    let params = alg
        .get(1)
        .and_then(|p| p.sequence())
        .ok_or_else(|| io("BCFKS KeyStore cannot recognize protection algorithm."))?;
    let scheme = params
        .get(1)
        .and_then(|s| s.sequence())
        .ok_or_else(|| io("BCFKS KeyStore cannot recognize protection encryption algorithm."))?;
    if scheme.first().and_then(oid_of).as_deref() != Some(OID_AES256_CCM) {
        return Err(io(
            "BCFKS KeyStore cannot recognize protection encryption algorithm.",
        ));
    }
    let ccm = scheme
        .get(1)
        .and_then(|c| c.sequence())
        .ok_or_else(|| io("invalid CCM parameters"))?;
    let nonce = ccm
        .first()
        .and_then(|n| n.octets())
        .ok_or_else(|| io("invalid CCM parameters"))?;
    let tag_len = ccm.get(1).and_then(|t| t.uint()).unwrap_or(12) as usize;
    let key = generate_key(&params[0], purpose, password, Some(32))?;
    ccm_decrypt(&key, &nonce, tag_len, data)
        .map_err(|_| io("javax.crypto.AEADBadTagException: mac check in CCM failed"))
}

/// `BcFKSKeyStoreSpi.engineLoad(stream, password)`.
pub fn load(bytes: &[u8], password: &str) -> Result<Store, Error> {
    if let Some(message) = super::bc_asn1::failure(bytes) {
        return Err(io(message));
    }
    let store = ber::parse(bytes)
        .and_then(|n| n.sequence())
        .filter(|s| s.len() == 2)
        .ok_or_else(|| {
            io(if bytes.first() == Some(&0x30) {
                // A SEQUENCE that is not the 2-element ObjectStore: `ASN1Sequence.getInstance` ->
                // `ObjectStore.getInstance` (bc-java `ObjectStore`): "malformed sequence" (oracle).
                "malformed sequence"
            } else {
                // `ASN1InputStream.readObject` on what is not DER (the oracle answers a JKS file so).
                "long form definite-length more than 31 bits"
            })
        })?;
    let (data, integrity) = (&store[0], &store[1]);
    // PbkdMacIntegrityCheck (a SEQUENCE; a [0]-tagged SignatureCheck needs a verification key Keycloak never sets).
    let check = integrity
        .sequence()
        .ok_or_else(|| io("BCFKS KeyStore unable to recognize integrity check."))?;
    let mac_alg = check
        .first()
        .ok_or_else(|| io("BCFKS KeyStore unable to recognize integrity check."))?;
    let mac_oid = mac_alg.sequence().and_then(|a| a.first().and_then(oid_of));
    let kdf = check
        .get(1)
        .ok_or_else(|| io("BCFKS KeyStore unable to recognize integrity check."))?;
    let mac = check
        .get(2)
        .and_then(|m| m.octets())
        .ok_or_else(|| io("BCFKS KeyStore unable to recognize integrity check."))?;
    let key = generate_key(kdf, "INTEGRITY_CHECK", password, None)?;
    let calculated = match mac_oid.as_deref() {
        Some(OID_HMAC_SHA512) => Hash::Sha512.hmac(&key, data.raw),
        Some("1.2.840.113549.2.9") => Hash::Sha256.hmac(&key, data.raw),
        other => {
            return Err(Error::NoSuchAlgorithm(format!(
                "no such algorithm: {} for provider BC",
                other.unwrap_or("")
            )));
        }
    };
    if calculated != mac {
        return Err(io("BCFKS KeyStore corrupted: MAC calculation failed"));
    }
    // EncryptedObjectStoreData { encryptionAlgorithm, encryptedContent }
    let encrypted = data
        .sequence()
        .ok_or_else(|| io("BCFKS KeyStore: unable to parse store data"))?;
    let plain = if encrypted.len() == 2 && encrypted[1].tag == ber::OCTET_STRING {
        let content = encrypted[1].octets().unwrap_or_default();
        decrypt_data("STORE_ENCRYPTION", &encrypted[0], password, &content)?
    } else {
        data.raw.to_vec()
    };
    // ObjectStoreData { version, integrityAlgorithm, creationDate, lastModifiedDate, objectDataSequence, comment? }
    let store_data = ber::parse(&plain)
        .and_then(|n| n.sequence())
        .ok_or_else(|| io("BCFKS KeyStore unable to parse store data information."))?;
    let objects = store_data
        .get(4)
        .and_then(|s| s.sequence())
        .ok_or_else(|| io("BCFKS KeyStore unable to parse store data information."))?;
    let mut out = Vec::new();
    for o in objects {
        let f = o
            .sequence()
            .ok_or_else(|| io("BCFKS KeyStore unable to parse object data."))?;
        let kind = f.first().and_then(|k| k.uint()).unwrap_or(u64::MAX);
        let alias = f
            .get(1)
            .filter(|a| a.tag == 0x0c)
            .map(|a| String::from_utf8_lossy(a.body).into_owned())
            .unwrap_or_default();
        let data = f.get(4).and_then(|d| d.octets()).unwrap_or_default();
        out.push(Object { kind, alias, data });
    }
    Ok(Store { objects: out })
}

impl Store {
    pub fn aliases(&self) -> Vec<String> {
        self.objects.iter().map(|o| o.alias.clone()).collect()
    }

    pub fn entry(&self, alias: &str, password: &str) -> Result<Option<Entry>, Error> {
        let Some(o) = self.objects.iter().find(|o| o.alias == alias) else {
            return Ok(None);
        };
        let parsed = ber::parse(&o.data).and_then(|n| n.sequence());
        Ok(Some(match o.kind {
            PRIVATE_KEY | PROTECTED_PRIVATE_KEY => {
                let fail = |m: &str| {
                    Error::UnrecoverableKey(format!(
                        "BCFKS KeyStore unable to recover private key ({alias}): {m}"
                    ))
                };
                // EncryptedPrivateKeyData { EncryptedPrivateKeyInfo, SEQUENCE OF Certificate }
                let fields = parsed.ok_or_else(|| fail("invalid entry"))?;
                let epki = fields
                    .first()
                    .and_then(|e| e.sequence())
                    .ok_or_else(|| fail("invalid entry"))?;
                let encrypted = epki
                    .get(1)
                    .and_then(|d| d.octets())
                    .ok_or_else(|| fail("invalid entry"))?;
                let pkcs8 = decrypt_data("PRIVATE_KEY_ENCRYPTION", &epki[0], password, &encrypted)
                    .map_err(|e| fail(e.message()))?;
                let key = private_key(pkcs8, true).ok_or_else(|| fail("invalid key"))?;
                let chain = fields
                    .get(1)
                    .and_then(|c| c.sequence())
                    .map(|certs| certs.iter().map(|c| c.raw.to_vec()).collect())
                    .unwrap_or_default();
                Entry::PrivateKey { key, chain }
            }
            SECRET_KEY | PROTECTED_SECRET_KEY => {
                let fail = |m: &str| {
                    Error::UnrecoverableKey(format!(
                        "BCFKS KeyStore unable to recover secret key ({alias}): {m}"
                    ))
                };
                // EncryptedSecretKeyData { keyEncryptionAlgorithm, encryptedKeyData }
                let fields = parsed.ok_or_else(|| fail("invalid entry"))?;
                let encrypted = fields
                    .get(1)
                    .and_then(|d| d.octets())
                    .ok_or_else(|| fail("invalid entry"))?;
                let plain = decrypt_data("SECRET_KEY_ENCRYPTION", &fields[0], password, &encrypted)
                    .map_err(|e| fail(e.message()))?;
                // SecretKeyData { keyAlgorithm OID, keyBytes }
                let data = ber::parse(&plain)
                    .and_then(|n| n.sequence())
                    .ok_or_else(|| fail("invalid key"))?;
                let algorithm = data
                    .first()
                    .and_then(|a| a.oid())
                    .map(secret_key_algorithm)
                    .ok_or_else(|| fail("invalid key"))?;
                let key = data
                    .get(1)
                    .and_then(|k| k.octets())
                    .ok_or_else(|| fail("invalid key"))?;
                Entry::SecretKey { algorithm, key }
            }
            CERTIFICATE | TRUSTED_CERTIFICATE => Entry::TrustedCertificate(o.data.clone()),
            _ => {
                return Err(Error::UnrecoverableKey(format!(
                    "BCFKS KeyStore unable to recover secret key ({alias}): type not recognized"
                )));
            }
        }))
    }
}

impl Store {
    /// `engineGetCertificate(alias)`: a certificate entry's certificate, or a key entry's first certificate (the chain
    /// is stored next to the encrypted key, so no password is needed).
    pub fn certificate(&self, alias: &str) -> Option<Vec<u8>> {
        let o = self.objects.iter().find(|o| o.alias == alias)?;
        match o.kind {
            CERTIFICATE | TRUSTED_CERTIFICATE => Some(o.data.clone()),
            PRIVATE_KEY | PROTECTED_PRIVATE_KEY => {
                let fields = ber::parse(&o.data).and_then(|n| n.sequence())?;
                let chain = fields.get(1).and_then(|c| c.sequence())?;
                chain.first().map(|c| c.raw.to_vec())
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Writer: `BcFKSKeyStoreSpi.engineStore` as BC 1.82 writes it (checked against the oracle's client key store
// downloads, 2026-10-05): PBKDF2-HMAC-SHA512 with 51200 rounds and 64-byte salts, AES-256-CCM with a 12-byte nonce and
// an 8-byte tag, a PbkdMacIntegrityCheck with HMAC-SHA512 under a 64-byte derived key.
// ---------------------------------------------------------------------------------------------------------------

const ROUNDS: u32 = 51_200;
const SALT_LEN: usize = 64;
const NONCE_LEN: usize = 12;

fn oid_bytes(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|a| a.parse().expect("OID arc"))
        .collect();
    let mut out = Vec::new();
    let mut push = |mut v: u64| {
        let mut chunk = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            chunk.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        chunk.reverse();
        out.extend(chunk);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    crate::crypto::der::oid(&out)
}

fn hmac_sha512_algorithm() -> Vec<u8> {
    use crate::crypto::der::{null, sequence};
    sequence(&[oid_bytes(OID_HMAC_SHA512), null()])
}

/// `generatePkbdAlgorithmIdentifier`: PBKDF2 with a fresh salt, and the key it derives for `purpose`.
fn new_kdf(purpose: &str, password: &str, key_len: usize) -> (Vec<u8>, Vec<u8>) {
    use crate::crypto::der::{integer_unsigned, sequence, tlv};
    let salt = crate::crypto::random_bytes(SALT_LEN);
    let algorithm = sequence(&[
        oid_bytes(OID_PBKDF2),
        sequence(&[
            tlv(ber::OCTET_STRING, &salt),
            integer_unsigned(&ROUNDS.to_be_bytes()),
            integer_unsigned(&(key_len as u32).to_be_bytes()),
            hmac_sha512_algorithm(),
        ]),
    ]);
    let mut secret = pkcs12_password_bytes(password);
    secret.extend(pkcs12_password_bytes(purpose));
    (
        algorithm,
        Hash::Sha512.pbkdf2(&secret, &salt, ROUNDS, key_len),
    )
}

/// The PBES2 / AES-256-CCM encryption of `data` for `purpose`: (AlgorithmIdentifier, ciphertext with its tag).
fn encrypt_data(purpose: &str, password: &str, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use crate::crypto::der::{integer_unsigned, sequence, tlv};
    let (kdf, key) = new_kdf(purpose, password, 32);
    let nonce = crate::crypto::random_bytes(NONCE_LEN);
    let encrypted = ccm::Ccm::<aes::Aes256, U8, U12>::new_from_slice(&key)
        .expect("a 32-byte key")
        .encrypt(nonce.as_slice().into(), data)
        .expect("CCM takes any message this size");
    let algorithm = sequence(&[
        oid_bytes(OID_PBES2),
        sequence(&[
            kdf,
            sequence(&[
                oid_bytes(OID_AES256_CCM),
                sequence(&[tlv(ber::OCTET_STRING, &nonce), integer_unsigned(&[8])]),
            ]),
        ]),
    ]);
    (algorithm, encrypted)
}

/// An entry of a BCFKS store to write.
pub enum NewEntry<'a> {
    /// `setKeyEntry(alias, key, keyPassword, chain)`: a PKCS #8 private key and its chain (DER, end entity first).
    PrivateKey {
        alias: &'a str,
        pkcs8: &'a [u8],
        chain: Vec<&'a [u8]>,
    },
    /// `setCertificateEntry(alias, certificate)`.
    Certificate { alias: &'a str, der: &'a [u8] },
}

/// `engineStore(stream, storePassword)` of a store holding `entries`, their private keys protected with `key_password`.
pub fn write(entries: &[NewEntry], store_password: &str, key_password: &str) -> Vec<u8> {
    use crate::crypto::der::{integer_unsigned, sequence, tlv, utf8_string};
    let now = crate::clock::current_time_millis().div_euclid(1000);
    let t = crate::crypto::civil(now);
    let date = tlv(
        0x18,
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        )
        .as_bytes(),
    );
    let objects: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| {
            let (kind, alias, data) = match entry {
                NewEntry::PrivateKey {
                    alias,
                    pkcs8,
                    chain,
                } => {
                    let (algorithm, encrypted) =
                        encrypt_data("PRIVATE_KEY_ENCRYPTION", key_password, pkcs8);
                    let epki = sequence(&[algorithm, tlv(ber::OCTET_STRING, &encrypted)]);
                    let certs: Vec<Vec<u8>> = chain.iter().map(|c| c.to_vec()).collect();
                    (PRIVATE_KEY, *alias, sequence(&[epki, sequence(&certs)]))
                }
                NewEntry::Certificate { alias, der } => (CERTIFICATE, *alias, der.to_vec()),
            };
            // ObjectData { type, identifier, creationDate, lastModifiedDate, data }
            sequence(&[
                integer_unsigned(&kind.to_be_bytes()),
                utf8_string(alias),
                date.clone(),
                date.clone(),
                tlv(ber::OCTET_STRING, &data),
            ])
        })
        .collect();
    // ObjectStoreData { version 1, integrityAlgorithm, creationDate, lastModifiedDate, objectDataSequence }
    let store_data = sequence(&[
        integer_unsigned(&[1]),
        hmac_sha512_algorithm(),
        date.clone(),
        date,
        sequence(&objects),
    ]);
    let (algorithm, encrypted) = encrypt_data("STORE_ENCRYPTION", store_password, &store_data);
    let data = sequence(&[algorithm, tlv(ber::OCTET_STRING, &encrypted)]);
    let (kdf, mac_key) = new_kdf("INTEGRITY_CHECK", store_password, 64);
    let mac = Hash::Sha512.hmac(&mac_key, &data);
    let integrity = sequence(&[hmac_sha512_algorithm(), kdf, tlv(ber::OCTET_STRING, &mac)]);
    sequence(&[data, integrity])
}

#[cfg(test)]
mod tests {
    use super::super::fixtures;
    use super::*;

    #[test]
    fn a_sequence_that_is_not_an_object_store_is_malformed() {
        // A PKCS12 file's outer SEQUENCE (version, authSafe, macData) has 3 elements, not 2.
        let e = load(
            &[
                0x30, 0x09, 0x02, 0x01, 0x03, 0x30, 0x00, 0x30, 0x00, 0x05, 0x00,
            ],
            "x",
        )
        .err()
        .unwrap();
        assert_eq!(e.message(), "malformed sequence");
        let e = load(&[0x04, 0x00], "x").err().unwrap();
        assert_eq!(e.message(), "long form definite-length more than 31 bits");
    }

    /// A `generate-and-download` answer of the oracle (`format` BCFKS, `keyAlias` gen, `keyPassword` k,
    /// `storePassword` s, realm master, 2026-10-05).
    #[test]
    fn the_oracles_client_key_store_download_reads() {
        let store = load(&fixtures::bytes("bcfks-client-download.bcfks"), "s").unwrap();
        let mut aliases = store.aliases();
        aliases.sort();
        assert_eq!(aliases, ["gen", "master"]);
        let Some(Entry::PrivateKey { key, chain }) = store.entry("gen", "k").unwrap() else {
            panic!("no key entry");
        };
        assert_eq!(key.algorithm, "RSA");
        assert_eq!(chain.len(), 1);
        assert_eq!(store.certificate("gen"), Some(chain[0].clone()));
        assert!(matches!(
            store.entry("master", ""),
            Ok(Some(Entry::TrustedCertificate(_)))
        ));
    }

    #[test]
    fn a_written_store_reads_back() {
        let bytes = fixtures::bytes("bcfks-rsa-keypw.bcfks");
        let source = load(&bytes, "password").unwrap();
        let Some(Entry::PrivateKey { key, chain }) =
            source.entry("keyalias", "keypassword").unwrap()
        else {
            panic!("no key entry");
        };
        let chain_refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let written = write(
            &[
                NewEntry::PrivateKey {
                    alias: "Key",
                    pkcs8: &key.pkcs8,
                    chain: chain_refs,
                },
                NewEntry::Certificate {
                    alias: "realm",
                    der: &chain[0],
                },
            ],
            "storepass",
            "keypass",
        );
        assert_eq!(
            load(&written, "nope").err(),
            Some(io("BCFKS KeyStore corrupted: MAC calculation failed"))
        );
        let store = load(&written, "storepass").unwrap();
        assert_eq!(store.aliases(), ["Key", "realm"]);
        match store.entry("Key", "keypass").unwrap() {
            Some(Entry::PrivateKey { key: k, chain: c }) => {
                assert_eq!(k.pkcs8, key.pkcs8);
                assert_eq!(c, chain);
            }
            other => panic!("{other:?}"),
        }
        assert!(store.entry("Key", "storepass").is_err());
        assert!(
            matches!(store.entry("realm", ""), Ok(Some(Entry::TrustedCertificate(c))) if c == chain[0])
        );
        assert_eq!(store.certificate("Key"), Some(chain[0].clone()));
        assert_eq!(store.certificate("key"), None);
    }

    #[test]
    fn wrong_passwords_fail_as_in_bouncycastle() {
        let bytes = fixtures::bytes("bcfks-rsa-keypw.bcfks");
        assert_eq!(
            load(&bytes, "nope").err(),
            Some(io("BCFKS KeyStore corrupted: MAC calculation failed"))
        );
        let store = load(&bytes, "password").unwrap();
        assert_eq!(
            store.entry("keyalias", "invalid").err(),
            Some(Error::UnrecoverableKey(
                "BCFKS KeyStore unable to recover private key (keyalias): javax.crypto.AEADBadTagException: mac \
                 check in CCM failed"
                    .into()
            ))
        );
        // BCFKS aliases are case-sensitive.
        assert!(store.entry("KEYALIAS", "keypassword").unwrap().is_none());
    }
}
