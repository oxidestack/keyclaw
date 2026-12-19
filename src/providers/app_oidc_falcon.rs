//! BouncyCastle 1.82's Falcon (round 3) key pair generators and `Signature`s, as the test app reaches them through
//! `generate-keys?jwaAlgorithm=EdDSA&crv=FALCON-512` and `set-oidc-request`, over the `falcon-rust`
//! crate.
//!
//! BouncyCastle's encodings: the public key is the reference encoding (header `logn`, then `h` at 14 bits per
//! coefficient) as the SubjectPublicKeyInfo's bits; the private key's PKCS#8 holds `SEQUENCE { 0, f, g, F,
//! SEQUENCE { h } }`, with `f`, `g`, `F` in the reference's trimmed encodings and `h` without its header. A signature
//! is the reference's compressed format: header `0x30 + logn`, the 40-byte nonce, the compressed `s2` at its own
//! length (`falcon-rust` writes header `0x50 + logn` and pads `s2` to the maximum; the padding is zero bytes after the
//! last coefficient, whose encoding ends in a 1 bit).

use crate::crypto::der;

/// `BCObjectIdentifiers.falcon_512` / `falcon_1024` (1.3.9999.3.11, 1.3.9999.3.14).
fn oid(logn: u8) -> [u8; 5] {
    [0x2b, 0xce, 0x0f, 0x03, if logn == 9 { 0x0b } else { 0x0e }]
}

/// A Falcon private key.
pub(super) enum FalconKey {
    F512(falcon_rust::falcon512::SecretKey),
    F1024(falcon_rust::falcon1024::SecretKey),
}

impl FalconKey {
    /// `FalconKeyPairGenerator.generateKeyPair` with `logn` 9 (Falcon-512, the default) or 10.
    ///
    /// `falcon-rust` 0.3.1 (the latest release) panics on an occasional seed: `NTRUSolve`'s big-integer
    /// conversion asserts "MultiwordInt too narrow" (the assertion is a `debug_assert!`, so only builds
    /// with debug assertions, the tests' included, see it). BouncyCastle's generator redraws `f`, `g` whenever the
    /// solve fails, so a failed seed is dropped and a fresh one drawn; the panic never reaches the request.
    pub(super) fn generate(logn: u8) -> Self {
        for _ in 0..Self::ATTEMPTS {
            if let Some(key) = Self::try_generate(logn) {
                return key;
            }
        }
        panic!(
            "Falcon key generation failed {} times in a row",
            Self::ATTEMPTS
        );
    }

    /// Seeds drawn before giving up; the failure rate is a small fraction of a percent, so only a systematic failure
    /// gets here.
    const ATTEMPTS: usize = 16;

    /// One key from a fresh seed, or `None` when `falcon-rust` panicked on it.
    fn try_generate(logn: u8) -> Option<Self> {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&crate::crypto::random_bytes(32));
        std::panic::catch_unwind(|| {
            if logn == 9 {
                FalconKey::F512(falcon_rust::falcon512::SecretKey::generate_from_seed(seed))
            } else {
                FalconKey::F1024(falcon_rust::falcon1024::SecretKey::generate_from_seed(seed))
            }
        })
        .ok()
    }

    /// The reference encodings: the private key (header, `f`, `g`, `F`) and the public key (header, `h`).
    fn reference(&self) -> (u8, Vec<u8>, Vec<u8>) {
        match self {
            FalconKey::F512(sk) => (
                9,
                sk.to_bytes(),
                falcon_rust::falcon512::PublicKey::from_secret_key(sk).to_bytes(),
            ),
            FalconKey::F1024(sk) => (
                10,
                sk.to_bytes(),
                falcon_rust::falcon1024::PublicKey::from_secret_key(sk).to_bytes(),
            ),
        }
    }

    fn algorithm(logn: u8) -> Vec<u8> {
        der::sequence(&[der::oid(&oid(logn))])
    }

    pub(super) fn spki(&self) -> Vec<u8> {
        let (logn, _, public) = self.reference();
        super::spki(Self::algorithm(logn), &public)
    }

    pub(super) fn pkcs8(&self) -> Vec<u8> {
        let (logn, private, public) = self.reference();
        // f and g at 6 (Falcon-512) or 5 (Falcon-1024) bits per coefficient, F at 8.
        let n = 1usize << logn;
        let small = n * if logn == 9 { 6 } else { 5 } / 8;
        let (f, rest) = private[1..].split_at(small);
        let (g, capital_f) = rest.split_at(small);
        let inner = der::sequence(&[
            der::tlv(0x02, &[0]),
            der::tlv(0x04, f),
            der::tlv(0x04, g),
            der::tlv(0x04, capital_f),
            der::sequence(&[der::tlv(0x04, &public[1..])]),
        ]);
        super::pkcs8(Self::algorithm(logn), &inner)
    }

    /// `Signature.getInstance("FALCON*").sign()`: a random nonce, the compressed signature at its own length.
    pub(super) fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut sig = match self {
            FalconKey::F512(sk) => falcon_rust::falcon512::sign(data, sk).to_bytes(),
            FalconKey::F1024(sk) => falcon_rust::falcon1024::sign(data, sk).to_bytes(),
        };
        while sig.last() == Some(&0) {
            sig.pop();
        }
        // The reference's header for the compressed format, `0x30 + logn` (`falcon-rust` writes `0x50 + logn`).
        sig[0] = 0x30 | (sig[0] & 0x0f);
        sig
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of a BouncyCastle PKCS#8 encoding.
    fn from_pkcs8(pkcs8: &[u8]) -> FalconKey {
        let body = der::Reader::new(pkcs8).sequence().unwrap();
        let mut r = der::Reader::new(body);
        r.read().unwrap();
        let (_, _, algorithm) = r.read().unwrap();
        let logn = if algorithm.last() == Some(&0x0b) {
            9
        } else {
            10
        };
        let (_, _, outer) = r.read().unwrap();
        let inner = der::Reader::new(outer).sequence().unwrap();
        let mut r = der::Reader::new(inner);
        r.read().unwrap();
        let mut reference = vec![0x50 | logn];
        for _ in 0..3 {
            reference.extend_from_slice(r.read().unwrap().2);
        }
        if logn == 9 {
            FalconKey::F512(falcon_rust::falcon512::SecretKey::from_bytes(&reference).unwrap())
        } else {
            FalconKey::F1024(falcon_rust::falcon1024::SecretKey::from_bytes(&reference).unwrap())
        }
    }

    /// Verifies a compressed signature of BouncyCastle's form against an SPKI.
    fn verify(spki: &[u8], data: &[u8], sig: &[u8]) -> bool {
        let body = der::Reader::new(spki).sequence().unwrap();
        let mut r = der::Reader::new(body);
        r.read().unwrap();
        let public = &r.read().unwrap().2[1..];
        let mut padded = sig.to_vec();
        padded[0] = 0x50 | (padded[0] & 0x0f);
        if public[0] == 9 {
            padded.resize(666, 0);
            let pk = falcon_rust::falcon512::PublicKey::from_bytes(public).unwrap();
            let sig = falcon_rust::falcon512::Signature::from_bytes(&padded).unwrap();
            falcon_rust::falcon512::verify(data, &sig, &pk)
        } else {
            padded.resize(1280, 0);
            let pk = falcon_rust::falcon1024::PublicKey::from_bytes(public).unwrap();
            let sig = falcon_rust::falcon1024::Signature::from_bytes(&padded).unwrap();
            falcon_rust::falcon1024::verify(data, &sig, &pk)
        }
    }

    /// BouncyCastle's keys re-encode byte for byte (the public key derived from `f`, `g`); BouncyCastle's
    /// signatures verify; keyclaw's signatures with BouncyCastle's key verify against BouncyCastle's public key.
    #[test]
    fn bouncycastle_keys_and_signatures() {
        for name in ["FALCON", "FALCON-512", "FALCON-1024"] {
            let v = super::super::vector(name);
            let key = from_pkcs8(&v["pkcs8"]);
            assert_eq!(key.pkcs8(), v["pkcs8"], "{name}");
            assert_eq!(key.spki(), v["spki"], "{name}");
            assert!(verify(&v["spki"], &v["msg"], &v["sig"]), "{name}");
            assert!(verify(&v["spki"], &v["msg"], &v["sig2"]), "{name}");
            let sig = key.sign(b"payload");
            assert_eq!(sig[0], v["sig"][0]);
            assert!(verify(&v["spki"], b"payload", &sig), "{name}");
        }
    }

    #[test]
    fn generated_keys_have_bouncycastle_sizes() {
        let key = FalconKey::generate(9);
        assert_eq!((key.pkcs8().len(), key.spki().len()), (2223, 915));
        assert!(verify(&key.spki(), b"m", &key.sign(b"m")));
    }

    /// Raw `falcon-rust` FALCON-1024 key generations from fresh seeds across threads: how many panic.
    /// measured the rate with `FALCON_LOOP=<n> cargo test --lib falcon_loop_failure_rate -- --ignored --nocapture`.
    #[test]
    #[ignore = "measures the crate's failure rate; minutes"]
    fn falcon_loop_failure_rate() {
        let total: usize = std::env::var("FALCON_LOOP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let threads = 8;
        let failed: usize = (0..threads)
            .map(|_| {
                std::thread::spawn(move || {
                    (0..total / threads)
                        .filter(|_| {
                            let mut seed = [0u8; 32];
                            seed.copy_from_slice(&crate::crypto::random_bytes(32));
                            std::panic::catch_unwind(|| {
                                falcon_rust::falcon1024::SecretKey::generate_from_seed(seed)
                            })
                            .is_err()
                        })
                        .count()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        eprintln!(
            "FALCON-1024 raw keygen panics: {failed}/{}",
            total / threads * threads
        );
    }

    /// `FalconKey::generate` never panics and always yields a usable key (the retry absorbs the crate's seed panics).
    #[test]
    fn falcon_1024_generate_loop_never_fails() {
        let total: usize = std::env::var("FALCON_LOOP_GENERATE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        for _ in 0..total {
            let started = std::time::Instant::now();
            let key = FalconKey::generate(10);
            // the debug binary's keygen time, read with `--nocapture`.
            eprintln!("FALCON-1024 keygen {:?}", started.elapsed());
            assert!(!key.spki().is_empty() && !key.pkcs8().is_empty());
        }
    }
}
