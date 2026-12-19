//! Edwards-curve key pairs (`KeyUtils.generateEddsaKeyPair`): Ed25519 through `ring`, Ed448 through
//! `ed448-goldilocks-plus`, in SunEC's encodings (RFC 8410), as the `eddsa-generated` provider stores them.

use super::der;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];

/// An EdDSA key pair: the RFC 8032 private key (seed) and the encoded public point.
#[derive(Clone)]
pub struct EdKey {
    /// `Ed25519` or `Ed448`: `EdECPublicKey.getParams().getName()`.
    pub curve: &'static str,
    pub seed: Vec<u8>,
    pub public: Vec<u8>,
}

fn oid_of(curve: &str) -> &'static [u8] {
    if curve == "Ed448" {
        OID_ED448
    } else {
        OID_ED25519
    }
}

fn ed448_key(seed: &[u8]) -> Option<ed448_goldilocks_plus::SigningKey> {
    let mut secret = ed448_goldilocks_plus::SecretKey::default();
    if seed.len() != secret.len() {
        return None;
    }
    secret.copy_from_slice(seed);
    Some(ed448_goldilocks_plus::SigningKey::from_bytes(&secret))
}

impl EdKey {
    /// A new key pair on `Ed25519` or `Ed448`; `None` for any other name.
    pub fn generate(curve: &str) -> Option<Self> {
        match curve {
            "Ed25519" => {
                let seed = super::random_bytes(32);
                let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).ok()?;
                let public = ring::signature::KeyPair::public_key(&pair)
                    .as_ref()
                    .to_vec();
                Some(Self {
                    curve: "Ed25519",
                    seed,
                    public,
                })
            }
            "Ed448" => {
                let key = ed448_key(&super::random_bytes(57))?;
                Some(Self {
                    curve: "Ed448",
                    seed: key.to_bytes().to_vec(),
                    public: key.verifying_key().to_bytes().to_vec(),
                })
            }
            _ => None,
        }
    }

    /// SubjectPublicKeyInfo: the algorithm without parameters, the point as the BIT STRING.
    pub fn spki_der(&self) -> Vec<u8> {
        let mut bits = vec![0];
        bits.extend_from_slice(&self.public);
        der::sequence(&[
            der::sequence(&[der::oid(oid_of(self.curve))]),
            der::tlv(0x03, &bits),
        ])
    }

    /// SunEC's PKCS#8 v1: the seed as an OCTET STRING in the OCTET STRING.
    pub fn pkcs8_der(&self) -> Vec<u8> {
        der::sequence(&[
            der::tlv(0x02, &[0]),
            der::sequence(&[der::oid(oid_of(self.curve))]),
            der::tlv(0x04, &der::tlv(0x04, &self.seed)),
        ])
    }
}

/// The curve name and the raw point of an Edwards-curve SubjectPublicKeyInfo.
pub fn from_spki(spki: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let seq = super::keystore::ber::parse(spki)?.sequence()?;
    let algorithm = seq.first()?.sequence()?;
    let oid = algorithm.first()?;
    let curve = match oid.body {
        b if b == OID_ED25519 => "Ed25519",
        b if b == OID_ED448 => "Ed448",
        _ => return None,
    };
    let bits = seq.get(1)?;
    let x = (bits.tag == 0x03 && bits.body.first() == Some(&0)).then(|| bits.body[1..].to_vec())?;
    Some((curve, x))
}

/// The RFC 8032 seed of an Edwards-curve PKCS#8 private key (SunEC's or BouncyCastle's v1/v2 encoding).
fn seed_of(pkcs8: &[u8]) -> Option<Vec<u8>> {
    let seq = super::keystore::ber::parse(pkcs8)?.sequence()?;
    let octets = seq.get(2).filter(|n| n.tag == 0x04)?;
    let inner = super::keystore::ber::parse(&octets.body).filter(|n| n.tag == 0x04)?;
    Some(inner.body.to_vec())
}

/// Whether `pkcs8` is an Edwards-curve private key of `curve` whose seed gives the public point `x`.
pub fn private_matches(pkcs8: &[u8], curve: &str, x: &[u8]) -> bool {
    EdKey::from_pkcs8(pkcs8, curve).is_some_and(|k| k.public == x)
}

/// The pure EdDSA (RFC 8032, no context) verification of `signature` over `data` by the public point `x`.
pub fn verify(curve: &str, x: &[u8], data: &[u8], signature: &[u8]) -> bool {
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

impl EdKey {
    /// The key of `curve` from an Edwards-curve PKCS#8 private key.
    pub fn from_pkcs8(pkcs8: &[u8], curve: &str) -> Option<Self> {
        Self::from_seed(curve, &seed_of(pkcs8)?)
    }

    /// `Signature.getInstance("Ed25519" | "Ed448").sign`: pure EdDSA (RFC 8032), no context.
    pub fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.curve == "Ed448" {
            Some(ed448_key(&self.seed)?.sign_raw(data).to_bytes().to_vec())
        } else {
            let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&self.seed).ok()?;
            Some(pair.sign(data).as_ref().to_vec())
        }
    }

    pub fn from_seed(curve: &str, seed: &[u8]) -> Option<Self> {
        match curve {
            "Ed25519" => {
                let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
                let public = ring::signature::KeyPair::public_key(&pair)
                    .as_ref()
                    .to_vec();
                Some(Self {
                    curve: "Ed25519",
                    seed: seed.to_vec(),
                    public,
                })
            }
            "Ed448" => {
                let key = ed448_key(seed)?;
                Some(Self {
                    curve: "Ed448",
                    seed: seed.to_vec(),
                    public: key.verifying_key().to_bytes().to_vec(),
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_round_trip_through_their_encodings() {
        for (curve, len) in [("Ed25519", 32), ("Ed448", 57)] {
            let key = EdKey::generate(curve).unwrap();
            let (c, x) = from_spki(&key.spki_der()).unwrap();
            assert_eq!((c, x.len()), (curve, len));
            assert!(private_matches(&key.pkcs8_der(), curve, &x));
            let other = EdKey::generate(curve).unwrap();
            assert!(!private_matches(&other.pkcs8_der(), curve, &x));
        }
        assert!(EdKey::generate("Ed521").is_none());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 7.4 "Blank" (Ed448, empty context) and 7.1 TEST 1 (Ed25519): pure EdDSA as Keycloak signs.
    #[test]
    fn signs_rfc_8032_vectors() {
        let cases = [
            (
                "Ed448",
                "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
                "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
                "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
            ),
            (
                "Ed25519",
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        ];
        for (curve, seed, public, signature) in cases {
            let key = EdKey::from_seed(curve, &hex(seed)).unwrap();
            assert_eq!(key.public, hex(public), "{curve}");
            assert_eq!(key.sign(b"").unwrap(), hex(signature), "{curve}");
            assert!(verify(curve, &key.public, b"", &hex(signature)));
            assert!(!verify(curve, &key.public, b"x", &hex(signature)));
        }
    }
}
