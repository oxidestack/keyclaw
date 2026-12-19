//! BouncyCastle 1.82's own `KeyPairGenerator`s, as the old-suite test app reaches them:
//! `generate-keys?jwaAlgorithm=EdDSA&crv=<name>` hands `crv` to `KeyPairGenerator.getInstance`, and the oracle
//! registers BouncyCastle as a JCA provider after the JDK's, so a name only BouncyCastle serves makes BouncyCastle's
//! key at its defaults, with BouncyCastle's encodings. `set-oidc-request` then signs through
//! `Signature.getInstance(crv)`, which BouncyCastle serves for some of those names.
//!
//! Ported: the EC generators on BouncyCastle's default curve prime239v1 (`ECDSA`, `ECDH`, `ECDHC`, `ECMQV`, `ECIES`,
//! `ECDHWITHSHA1KDF`, `SM2`, the SEC and X9.63 scheme OIDs), `ELGAMAL`, `GOST3410` (GOST R 34.10-94, CryptoPro A),
//! the DSA, RSA and X9.42 DH generators behind BouncyCastle-only OID aliases, ML-DSA (pure and HashML-DSA with
//! SHA-512), ML-KEM, SLH-DSA (pure and pre-hash) and SPHINCS+ keys with BouncyCastle's round 3.1 signatures
//! (`app_oidc_sphincs.rs`). The names and aliases, and which of them also name a
//! `Signature`, were listed from BouncyCastle 1.82 and probed on 26.5.3.

use std::sync::OnceLock;

use num_bigint_dig::{BigUint, ModInverse, RandBigInt};

use super::{big, big_der, rsa_pkcs8};
use crate::crypto::{self, RsaKey, der};

#[path = "app_oidc_sphincs.rs"]
mod sphincs;

#[path = "app_oidc_composite.rs"]
mod composite;

#[path = "app_oidc_lms.rs"]
mod lms;

#[path = "app_oidc_ntru.rs"]
mod ntru;

#[path = "app_oidc_falcon.rs"]
mod falcon;

/// A BouncyCastle 1.82 vector (`tests/fixtures/bc-1.82/<name>.txt`, written by `V.java` there): the key's
/// encodings, a message, two signatures and the private key's encoding after them.
#[cfg(test)]
fn vector(name: &str) -> std::collections::HashMap<String, Vec<u8>> {
    let path = format!(
        "{}/tests/fixtures/bc-1.82/{name}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path)
        .expect("vector")
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(k, v)| Some((k.to_string(), hex::decode(v).ok()?)))
        .collect()
}

/// A BouncyCastle key as the test app holds it (`keyType` OKP): its encodings and, for some `crv`, a signer.
pub(super) struct BcKey {
    /// `PemUtils.encodeKey(private)`: PKCS#1 for RSA, OpenSSL's `DSAPrivateKey` for DSA, the inner `ECPrivateKey` for
    /// EC, PKCS#8 for the others (see [`BcKey::pem`]).
    pem: Vec<u8>,
    /// `getEncoded()`: PKCS#8 (see [`BcKey::pkcs8`]).
    pkcs8: Vec<u8>,
    /// SubjectPublicKeyInfo.
    pub(super) spki: Vec<u8>,
    /// The public key's class, which `JWKBuilder.okp` fails to cast to `EdECPublicKey`.
    pub(super) class: &'static str,
    signer: Signer,
}

/// The private half a `Signature.getInstance(crv)` of the generator's own name signs with.
enum Signer {
    /// The name is no `Signature`.
    None,
    /// `ECDSA`: BouncyCastle's `SHA1withECDSA` on prime239v1.
    Ecdsa(BigUint),
    /// `SHA1withDSA` over the generated domain parameters.
    Dsa(&'static DsaParams, BigUint),
    /// `GOST3411withGOST3410`.
    Gost(BigUint),
    MlDsa {
        level: MlDsaLevel,
        prehash: bool,
        seed: [u8; 32],
    },
    SlhDsa {
        set: SlhSet,
        prehash: bool,
        sk: Vec<u8>,
    },
    /// BouncyCastle's SPHINCS+ round 3.1 `Signature` (`SPHINCSPLUS`, `SPHINCS+`, the `1.3.9999.6.*` OIDs).
    Sphincs { set: SlhSet, sk: Vec<u8> },
    /// A composite ML-DSA `Signature` of the generator's own name (`app_oidc_composite.rs`).
    Composite(composite::CompositeKey),
    /// BouncyCastle's stateful `LMS` key and `Signature` (`app_oidc_lms.rs`).
    Lms(lms::LmsKey),
    /// BouncyCastle's `FALCON*` `Signature` (`app_oidc_falcon.rs`).
    Falcon(falcon::FalconKey),
    /// BouncyCastle's `DILITHIUM*` `Signature`: ML-DSA's signing algorithm over the message itself, deterministic.
    Dilithium { level: MlDsaLevel, seed: [u8; 32] },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum MlDsaLevel {
    L44,
    L65,
    L87,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum MlKemLevel {
    L512,
    L768,
    L1024,
}

/// The twelve FIPS 205 parameter sets, in OID order (2.16.840.1.101.3.4.3.20 to .31).
#[derive(Clone, Copy, Debug, PartialEq)]
enum SlhSet {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

const SLH_SETS: [SlhSet; 12] = [
    SlhSet::Sha2_128s,
    SlhSet::Sha2_128f,
    SlhSet::Sha2_192s,
    SlhSet::Sha2_192f,
    SlhSet::Sha2_256s,
    SlhSet::Sha2_256f,
    SlhSet::Shake128s,
    SlhSet::Shake128f,
    SlhSet::Shake192s,
    SlhSet::Shake192f,
    SlhSet::Shake256s,
    SlhSet::Shake256f,
];

impl SlhSet {
    /// `n`, the security parameter in bytes.
    fn n(self) -> usize {
        match self {
            Self::Sha2_128s | Self::Sha2_128f | Self::Shake128s | Self::Shake128f => 16,
            Self::Sha2_192s | Self::Sha2_192f | Self::Shake192s | Self::Shake192f => 24,
            _ => 32,
        }
    }

    /// The set's SPHINCS+ round 3.1 parameters (`n`, `h`, `d`, `a`, `k`).
    fn sphincs_params(self) -> sphincs::Params {
        let (n, h, d, a, k) = match self {
            Self::Sha2_128s | Self::Shake128s => (16, 63, 7, 12, 14),
            Self::Sha2_128f | Self::Shake128f => (16, 66, 22, 6, 33),
            Self::Sha2_192s | Self::Shake192s => (24, 63, 7, 14, 17),
            Self::Sha2_192f | Self::Shake192f => (24, 66, 22, 8, 33),
            Self::Sha2_256s | Self::Shake256s => (32, 64, 8, 14, 22),
            Self::Sha2_256f | Self::Shake256f => (32, 68, 17, 9, 35),
        };
        sphincs::Params {
            n,
            h,
            d,
            a,
            k,
            sha2: self.index() < 6,
        }
    }

    /// BouncyCastle's SPHINCS+ OID, 1.3.9999.6.`level`.`variant`.
    fn sphincs_oid(self) -> Vec<u8> {
        let i = self.index();
        let (shake, size, fast) = (i >= 6, (i % 6) / 2, i % 2 == 1);
        let level = 4 + size + if shake { 3 } else { 0 };
        let variant = match (size, fast) {
            (0, true) => 13,
            (0, false) => 16,
            (_, true) => 10,
            (_, false) => 12,
        };
        vec![0x2b, 0xce, 0x0f, 0x06, level, variant]
    }

    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "SHA2-128S" => SlhSet::Sha2_128s,
            "SHA2-128F" => SlhSet::Sha2_128f,
            "SHA2-192S" => SlhSet::Sha2_192s,
            "SHA2-192F" => SlhSet::Sha2_192f,
            "SHA2-256S" => SlhSet::Sha2_256s,
            "SHA2-256F" => SlhSet::Sha2_256f,
            "SHAKE-128S" => SlhSet::Shake128s,
            "SHAKE-128F" => SlhSet::Shake128f,
            "SHAKE-192S" => SlhSet::Shake192s,
            "SHAKE-192F" => SlhSet::Shake192f,
            "SHAKE-256S" => SlhSet::Shake256s,
            "SHAKE-256F" => SlhSet::Shake256f,
            _ => return None,
        })
    }

    fn index(self) -> u8 {
        SLH_SETS.iter().position(|s| *s == self).unwrap_or_default() as u8
    }

    /// The last OID arc: pure SLH-DSA from 20, HashSLH-DSA from 35.
    fn oid(self, prehash: bool) -> Vec<u8> {
        let arc = if prehash { 35 } else { 20 } + self.index();
        nist_oid(3, arc)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Family {
    /// prime239v1; `true`: the name is also BouncyCastle's `Signature` `ECDSA`.
    Ec,
    ElGamal,
    Gost,
    Dsa,
    Rsa,
    Dh,
    MlDsa(MlDsaLevel, bool),
    MlKem(MlKemLevel),
    SlhDsa(SlhSet, bool),
    /// SPHINCS+ round 3.1 (`SPHINCSPlus`), whose key generation is FIPS 205's.
    Sphincs(SlhSet),
    /// Composite ML-DSA (`MLDSA44-Ed25519-SHA512`, ...): the index in `composite::DEFS`.
    Composite(usize),
    /// LMS (`LMS_SHA256_M32_H10`, `LMOTS_SHA256_N32_W2`), held as a one-level HSS key.
    Lms,
    /// BouncyCastle 1.82's `Dilithium` (2, 3, 5), which is ML-DSA's internal algorithm with its own encodings.
    Dilithium(MlDsaLevel),
    /// The NTRU KEM at `ntruhps2048509`.
    Ntru,
    /// Falcon (round 3) with this `logn` (9: Falcon-512, 10: Falcon-1024).
    Falcon(u8),
}

/// `KeyPairGenerator.getInstance(name)` among BouncyCastle's generators the JDK's providers do not already serve
/// (case-insensitive), and whether `Signature.getInstance(name)` then signs with that key.
fn family(name: &str) -> Option<(Family, bool)> {
    let upper = name.to_ascii_uppercase();
    let n = upper.as_str();
    // The FIPS OIDs, with or without `OID.`.
    if let Some(arc) = n
        .strip_prefix("OID.")
        .unwrap_or(n)
        .strip_prefix("2.16.840.1.101.3.4.")
    {
        let (kind, last) = arc.split_once('.')?;
        let last: u8 = last.parse().ok()?;
        return match (kind, last) {
            ("3", 17) => Some((Family::MlDsa(MlDsaLevel::L44, false), true)),
            ("3", 18) => Some((Family::MlDsa(MlDsaLevel::L65, false), true)),
            ("3", 19) => Some((Family::MlDsa(MlDsaLevel::L87, false), true)),
            ("3", 32) => Some((Family::MlDsa(MlDsaLevel::L44, true), true)),
            ("3", 33) => Some((Family::MlDsa(MlDsaLevel::L65, true), true)),
            ("3", 34) => Some((Family::MlDsa(MlDsaLevel::L87, true), true)),
            ("3", 20..=31) => Some((Family::SlhDsa(SLH_SETS[(last - 20) as usize], false), true)),
            ("3", 35..=46) => Some((Family::SlhDsa(SLH_SETS[(last - 35) as usize], true), true)),
            ("4", 1) => Some((Family::MlKem(MlKemLevel::L512), false)),
            ("4", 2) => Some((Family::MlKem(MlKemLevel::L768), false)),
            ("4", 3) => Some((Family::MlKem(MlKemLevel::L1024), false)),
            _ => None,
        };
    }
    if let Some(rest) = n.strip_prefix("SLH-DSA-") {
        let (set, hash) = match rest.split_once("-WITH-") {
            Some((set, hash)) => (set, Some(hash)),
            None => (rest, None),
        };
        let set = SlhSet::named(set)?;
        return match hash {
            None => Some((Family::SlhDsa(set, false), true)),
            Some(h) if h == slh_prehash(set).0 => Some((Family::SlhDsa(set, true), true)),
            Some(_) => None,
        };
    }
    if let Some(def) = composite::named(n) {
        // Every composite generator name and OID alias is also its `Signature`'s.
        let index = composite::DEFS.iter().position(|d| std::ptr::eq(d, def))?;
        return Some((Family::Composite(index), true));
    }
    if let Some(set) = n.strip_prefix("SPHINCS+-") {
        return Some((Family::Sphincs(SlhSet::named(set)?), false));
    }
    if let Some(arcs) = n
        .strip_prefix("OID.")
        .unwrap_or(n)
        .strip_prefix("1.3.9999.6.")
    {
        let arcs = arc_bytes(arcs)?;
        let set = SLH_SETS
            .into_iter()
            .find(|s| s.sphincs_oid()[4..] == arcs[..])?;
        // The OIDs also name BouncyCastle's SPHINCS+ round 3.1 `Signature`s.
        return Some((Family::Sphincs(set), true));
    }
    Some(match n {
        // The default SHA2-256S; also BouncyCastle's SPHINCS+ round 3.1 `Signature`.
        "SPHINCSPLUS" | "SPHINCS+" => (Family::Sphincs(SlhSet::Sha2_256s), true),
        "ECDSA" => (Family::Ec, true),
        "ECDH" | "ECDHC" | "ECMQV" | "ECIES" | "ECDHWITHSHA1KDF" | "SM2" => (Family::Ec, false),
        // dhSinglePass and mqvSinglePass schemes (SEC 1, X9.63): BouncyCastle's `EC` and `ECMQV`.
        "1.3.132.1.11.0"
        | "1.3.132.1.11.1"
        | "1.3.132.1.11.2"
        | "1.3.132.1.11.3"
        | "1.3.132.1.14.0"
        | "1.3.132.1.14.1"
        | "1.3.132.1.14.2"
        | "1.3.132.1.14.3"
        | "1.3.133.16.840.63.0.2"
        | "1.3.133.16.840.63.0.3"
        | "1.3.132.1.15.0"
        | "1.3.132.1.15.1"
        | "1.3.132.1.15.2"
        | "1.3.132.1.15.3"
        | "1.3.133.16.840.63.0.16" => (Family::Ec, false),
        "ELGAMAL" | "1.3.14.7.2.1.1" => (Family::ElGamal, false),
        // `DILITHIUM` is Dilithium3; every name and OID alias is also the `Signature`'s.
        "DILITHIUM"
        | "DILITHIUM3"
        | "1.3.6.1.4.1.2.267.12.6.5"
        | "OID.1.3.6.1.4.1.2.267.12.6.5" => (Family::Dilithium(MlDsaLevel::L65), true),
        "DILITHIUM2" | "1.3.6.1.4.1.2.267.12.4.4" | "OID.1.3.6.1.4.1.2.267.12.4.4" => {
            (Family::Dilithium(MlDsaLevel::L44), true)
        }
        "DILITHIUM5" | "1.3.6.1.4.1.2.267.12.8.7" | "OID.1.3.6.1.4.1.2.267.12.8.7" => {
            (Family::Dilithium(MlDsaLevel::L87), true)
        }
        // `FALCON` is Falcon-512; every name and OID alias is also the `Signature`'s.
        "FALCON" | "FALCON-512" | "1.3.9999.3.11" | "OID.1.3.9999.3.11" => {
            (Family::Falcon(9), true)
        }
        "FALCON-1024" | "1.3.9999.3.14" | "OID.1.3.9999.3.14" => (Family::Falcon(10), true),
        // The NTRU parameter set OIDs are generator aliases; all make the default ntruhps2048509 key.
        "NTRU"
        | "1.3.6.1.4.1.22554.5.5"
        | "1.3.6.1.4.1.22554.5.5.1"
        | "1.3.6.1.4.1.22554.5.5.2"
        | "1.3.6.1.4.1.22554.5.5.3"
        | "1.3.6.1.4.1.22554.5.5.4"
        | "1.3.6.1.4.1.22554.5.5.5"
        | "1.3.6.1.4.1.22554.5.5.6" => (Family::Ntru, false),
        // id-alg-hss-lms-hashsig is a generator alias only, not a `Signature` one.
        "LMS" => (Family::Lms, true),
        "1.2.840.113549.1.9.16.3.17" => (Family::Lms, false),
        "GOST3410" | "GOST-3410" | "GOST-3410-94" => (Family::Gost, true),
        "1.2.643.2.2.20" => (Family::Gost, false),
        // dsaWithSHA1 (X9.57) and OIW's dsaWithSHA1: SHA1withDSA's own OIDs.
        "1.2.840.10040.4.3" | "1.3.14.3.2.27" => (Family::Dsa, true),
        // RSAES-OAEP and X.509's `rsa`.
        "1.2.840.113549.1.1.7" | "2.5.8.1.1" => (Family::Rsa, false),
        "1.2.840.10046.2.1" => (Family::Dh, false),
        "ML-DSA" | "MLDSA" => (Family::MlDsa(MlDsaLevel::L87, false), true),
        "ML-DSA-44" => (Family::MlDsa(MlDsaLevel::L44, false), true),
        "ML-DSA-65" => (Family::MlDsa(MlDsaLevel::L65, false), true),
        "ML-DSA-87" => (Family::MlDsa(MlDsaLevel::L87, false), true),
        "HASH-ML-DSA" | "SHA512WITHMLDSA" => (Family::MlDsa(MlDsaLevel::L87, true), true),
        "ML-DSA-44-WITH-SHA512" => (Family::MlDsa(MlDsaLevel::L44, true), true),
        "ML-DSA-65-WITH-SHA512" => (Family::MlDsa(MlDsaLevel::L65, true), true),
        "ML-DSA-87-WITH-SHA512" => (Family::MlDsa(MlDsaLevel::L87, true), true),
        "ML-KEM" | "MLKEM" => (Family::MlKem(MlKemLevel::L768), false),
        "ML-KEM-512" => (Family::MlKem(MlKemLevel::L512), false),
        "ML-KEM-768" => (Family::MlKem(MlKemLevel::L768), false),
        "ML-KEM-1024" => (Family::MlKem(MlKemLevel::L1024), false),
        "SLH-DSA" => (Family::SlhDsa(SlhSet::Sha2_128f, false), true),
        "HASH-SLH-DSA" => (Family::SlhDsa(SlhSet::Sha2_128f, true), true),
        _ => return None,
    })
}

/// Dotted small arcs (each below 128) as their OID bytes.
fn arc_bytes(arcs: &str) -> Option<Vec<u8>> {
    arcs.split('.')
        .map(|a| a.parse::<u8>().ok().filter(|v| *v < 128))
        .collect()
}

/// 2.16.840.1.101.3.4.`kind`.`arc` (NIST algorithms: 2 hashes, 3 signatures, 4 KEMs).
fn nist_oid(kind: u8, arc: u8) -> Vec<u8> {
    vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, kind, arc]
}

/// id-ecPublicKey (1.2.840.10045.2.1), prime239v1 (1.2.840.10045.3.1.4).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME239V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x04];
/// elGamalAlgorithm (1.3.14.7.2.1.1).
const OID_ELGAMAL: &[u8] = &[0x2b, 0x0e, 0x07, 0x02, 0x01, 0x01];
/// GOST R 34.10-94 (1.2.643.2.2.20), its CryptoPro-A parameter set (1.2.643.2.2.32.2), the GOST R 34.11-94
/// CryptoPro parameter set (1.2.643.2.2.30.1).
const OID_GOST3410_94: &[u8] = &[0x2a, 0x85, 0x03, 0x02, 0x02, 0x14];
const OID_GOST_CRYPTOPRO_A: &[u8] = &[0x2a, 0x85, 0x03, 0x02, 0x02, 0x20, 0x02];
const OID_GOST3411_CRYPTOPRO: &[u8] = &[0x2a, 0x85, 0x03, 0x02, 0x02, 0x1e, 0x01];
/// id-dsa (1.2.840.10040.4.1), dhpublicnumber (1.2.840.10046.2.1).
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const OID_X942_DH: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3e, 0x02, 0x01];

/// X9.62 prime239v1, BouncyCastle's default EC curve (`KeyPairGeneratorSpi.EC`, strength 239).
const P239_P: &str = "7fffffffffffffffffffffff7fffffffffff8000000000007fffffffffff";
const P239_A: &str = "7fffffffffffffffffffffff7fffffffffff8000000000007ffffffffffc";
const P239_GX: &str = "0ffa963cdca8816ccc33b8642bedf905c3d358573d3f27fbbd3b3cb9aaaf";
const P239_GY: &str = "7debe8e4e90a5dae6e4054ca530ba04654b36818ce226b39fccb7b02f1ae";
const P239_N: &str = "7fffffffffffffffffffffff7fffff9e5e9a9f5d9071fbd1522688909d0b";
/// Field and order size in bytes.
const P239_LEN: usize = 30;

/// GOST R 34.10-94 CryptoPro-A (`GOST3410NamedParameters`), BouncyCastle's default.
const GOST_P: &str = "b4e25efb018e3c8b87505e2a67553c5edc56c2914b7e4f89d23f03f03377e70a2903489dd60e78418d3d851edb5317c4871e40b04228c3b7902963c4b7d85d52b9aa88f2afdbeb28da8869d6df846a1d98924e925561bd69300b9ddd05d247b5922d967cbb02671881c57d10e5ef72d3e6dad4223dc82aa1f7d0294651a480df";
const GOST_Q: &str = "972432a437178b30bd96195b773789ab2fff15594b176dd175b63256ee5af2cf";
const GOST_A: &str = "8fd36731237654bbe41f5f1f8453e71ca414ffc22c25d915309e5d2e62a2a26c7111f3fc79568dafa028042fe1a52a0489805c0de9a1a469c844c7cabbee625c3078888c1d85eea883f1ad5bc4e6776e8e1a0750912df64f79956499f1e182475b0b60e2632adcd8cf94e9c54fd1f3b109d81f00bf2ab8cb862adf7d40b9369a";

/// ElGamal's default 1024-bit group (`CryptoServicesRegistrar` `DH_DEFAULT_PARAMS`, its `q` dropped).
const ELGAMAL_P: &str = "fd7f53811d75122952df4a9c2eece4e7f611b7523cef4400c31e3f80b6512669455d402251fb593d8d58fabfc5f5ba30f6cb9b556cd7813b801d346ff26660b76b9950a5a49f9fe8047b1022c24fbba9d7feb7c61bf83b57e7c6a8a6150f04fb83f6d3c51ec3023554135a169132f675f3ae2b61d72aeff22203199dd14801c7";
const ELGAMAL_G: &str = "f7e1a085d69b3ddecbbcab5c36b857b97994afbbfa3aea82f9574c0b3d0782675159578ebad4594fe67107108180b449167123e84c281613b7cf09328cc8a6e13c167a8b547c8d28e0a3ae1e2bb3a675916ea37f0bfa213562f1fb627a01243bcca4f1bea8519089a883dfe15ae59f06928b665e807b552564014c3bfecf492a";

/// The default 2048-bit X9.42 group (`CryptoServicesRegistrar` `DH_DEFAULT_PARAMS`, RFC 5114-style with its FIPS
/// 186 validation parameters, `m` 224).
const DH_P: &str = "95475cf5d93e596c3fcd1d902add02f427f5f3c7210313bb45fb4d5bb2e5fe1cbd678cd4bbdd84c9836be1f31c0777725aeb6c2fc38b85f48076fa76bcd8146cc89a6fb2f706dd719898c2083dc8d896f84062e2c9c94d137b054a8d8096adb8d51952398eeca852a0af12df83e475aa65d4ec0c38a9560d5661186ff98b9fc9eb60eee8b030376b236bc73be3acdbd74fd61c1d2475fa3077b8f080467881ff7e1ca56fee066d79506ade51edbb5443a563927dbc4ba520086746175c8885925ebc64c6147906773496990cb714ec667304e261faee33b3cbdf008e0c3fa90650d97d3909c9275bf4ac86ffcb3d03e6dfc8ada5934242dd6d3bcca2a406cb0b";
const DH_G: &str = "42debb9da5b3d88cc956e08787ec3f3a09bba5f48b889a74aaf53174aa0fbe7e3c5b8fcd7a53bef563b0e98560328960a9517f4014d3325fc7962bf1e049370d76d1314a76137e792f3f0db859d095e4a5b932024f079ecf2ef09c797452b0770e1350782ed57ddf794979dcef23cb96f183061965c4ebc93c9c71c56b925955a75f94cccf1449ac43d586d0beee43251b0b2287349d68de0d144403f13e802f4146d882e057af19b6f6275c6676c8fa0e3ca2713a3257fd1b27d0639f695e347d8d1cf9ac819a26ca9b04cb0eb9b7b035988d15bbac65212a55239cfc7e58fae38d7250ab9991ffbc97134025fe8ce04c4399ad96569be91a546f4978693c7a";
const DH_Q: &str = "f8183668ba5fc5bb06b5981e6d8b795d30b8978d43ca0ec572e37e09939a9773";
const DH_SEED: &str = "b0b4417601b59cbc9d8ac8f935cadaec4f5fbb2f23785609ae466748d9b5a536";
const DH_COUNTER: u16 = 497;
const DH_M: usize = 224;

fn uint(n: u64) -> BigUint {
    BigUint::from(n)
}

/// `WNafUtil.getNafWeight`: the non-zero digits of `k`'s NAF.
fn naf_weight(k: &BigUint) -> u32 {
    if k.bits() == 0 {
        return 0;
    }
    let three_k = (k << 1usize) + k;
    (three_k ^ k)
        .to_bytes_be()
        .iter()
        .map(|b| b.count_ones())
        .sum()
}

/// `BigIntegers.createRandomBigInteger(bits)`.
fn random_bits(bits: usize) -> BigUint {
    rand::rngs::OsRng.gen_biguint(bits)
}

/// `BigIntegers.createRandomInRange(min, max)`: uniform in `[min, max]`.
fn random_in_range(min: &BigUint, max: &BigUint) -> BigUint {
    rand::rngs::OsRng.gen_biguint_range(min, &(max + 1u8))
}

/// `DHKeyGeneratorHelper.calculatePrivate` without `l`: uniform in `[min, q - 2]` until its NAF weight reaches a
/// quarter of `q - 2`'s length.
fn dh_private(min: &BigUint, q: &BigUint) -> BigUint {
    let max = q - 2u8;
    let min_weight = (max.bits() >> 2) as u32;
    loop {
        let x = random_in_range(min, &max);
        if naf_weight(&x) >= min_weight {
            return x;
        }
    }
}

/// Magnitude bytes, left-padded to `len`.
fn fixed(n: &BigUint, len: usize) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    let mut out = vec![0; len.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes);
    out
}

/// PKCS#8 v1 (no public key).
fn pkcs8(algorithm: Vec<u8>, private: &[u8]) -> Vec<u8> {
    der::sequence(&[der::tlv(0x02, &[0]), algorithm, der::tlv(0x04, private)])
}

fn spki(algorithm: Vec<u8>, public: &[u8]) -> Vec<u8> {
    der::sequence(&[algorithm, der::bit_string(public)])
}

// ----- prime239v1 -----------------------------------------------------------------------------------------------

struct Curve {
    p: BigUint,
    a: BigUint,
    n: BigUint,
    g: (BigUint, BigUint),
}

fn p239() -> &'static Curve {
    static CURVE: OnceLock<Curve> = OnceLock::new();
    CURVE.get_or_init(|| Curve {
        p: big(P239_P),
        a: big(P239_A),
        n: big(P239_N),
        g: (big(P239_GX), big(P239_GY)),
    })
}

type Point = Option<(BigUint, BigUint)>;

impl Curve {
    fn inv(&self, v: &BigUint) -> Option<BigUint> {
        v.mod_inverse(&self.p).and_then(|i| i.to_biguint())
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a + &self.p) - (b % &self.p)) % &self.p
    }

    /// Affine addition (doubling when the points are equal).
    fn add(&self, l: &Point, r: &Point) -> Point {
        let (Some((x1, y1)), Some((x2, y2))) = (l, r) else {
            return l.clone().or_else(|| r.clone());
        };
        let p = &self.p;
        let lambda = if x1 == x2 {
            if (y1 + y2) % p == uint(0) {
                return None;
            }
            let num = (uint(3) * x1 * x1 + &self.a) % p;
            num * self.inv(&((uint(2) * y1) % p))? % p
        } else {
            self.sub(y2, y1) * self.inv(&self.sub(x2, x1))? % p
        };
        let x3 = self.sub(&self.sub(&(&lambda * &lambda % p), x1), x2);
        let y3 = self.sub(&(lambda * self.sub(x1, &x3) % p), y1);
        Some((x3, y3))
    }

    fn mul(&self, k: &BigUint, point: &Point) -> Point {
        let mut acc: Point = None;
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if (k >> i) & uint(1) == uint(1) {
                acc = self.add(&acc, point);
            }
        }
        acc
    }

    /// The uncompressed encoding.
    fn encode(&self, point: &Point) -> Vec<u8> {
        let mut out = vec![4];
        if let Some((x, y)) = point {
            out.extend(fixed(x, P239_LEN));
            out.extend(fixed(y, P239_LEN));
        }
        out
    }
}

/// `ECKeyPairGenerator`: `d` of the order's bit length, in `[1, n)`, NAF weight at least a quarter of it.
fn ec_key() -> BcKey {
    let curve = p239();
    let min_weight = (curve.n.bits() >> 2) as u32;
    let d = loop {
        let d = random_bits(curve.n.bits());
        if d >= uint(1) && d < curve.n && naf_weight(&d) >= min_weight {
            break d;
        }
    };
    let public = curve.encode(&curve.mul(&d, &Some(curve.g.clone())));
    let params = der::oid(OID_PRIME239V1);
    // `ECPrivateKey` with the order's length for `d`, the named curve and the public point.
    let inner = der::sequence(&[
        der::tlv(0x02, &[1]),
        der::tlv(0x04, &fixed(&d, P239_LEN)),
        der::tlv(0xa0, &params),
        der::tlv(0xa1, &der::bit_string(&public)),
    ]);
    let algorithm = der::sequence(&[der::oid(OID_EC_PUBLIC_KEY), params]);
    BcKey {
        pkcs8: pkcs8(algorithm.clone(), &inner),
        pem: inner,
        spki: spki(algorithm, &public),
        class: "org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey",
        signer: Signer::Ecdsa(d),
    }
}

/// BouncyCastle's `SHA1withECDSA`: `ECDSASigner` with a random `k`, `(r, s)` as a DER SEQUENCE.
fn ecdsa_sha1(d: &BigUint, data: &[u8]) -> Vec<u8> {
    use sha1::Digest;
    let curve = p239();
    let n = &curve.n;
    // The 160-bit digest is shorter than the order, so it is used whole.
    let e = BigUint::from_bytes_be(&sha1::Sha1::digest(data));
    loop {
        let k = random_in_range(&uint(1), &(n - 1u8));
        let Some((x, _)) = curve.mul(&k, &Some(curve.g.clone())) else {
            continue;
        };
        let r = x % n;
        if r == uint(0) {
            continue;
        }
        let Some(k_inv) = (&k).mod_inverse(n).and_then(|v| v.to_biguint()) else {
            continue;
        };
        let s = k_inv * ((&e + d * &r) % n) % n;
        if s != uint(0) {
            return der::sequence(&[big_der(&r), big_der(&s)]);
        }
    }
}

// ----- ElGamal, GOST R 34.10-94, DSA, RSA, DH ---------------------------------------------------------------------

/// `ElGamalKeyPairGenerator` on the default group: `x` in `[2, p - 2]`.
fn elgamal_key() -> BcKey {
    let (p, g) = (big(ELGAMAL_P), big(ELGAMAL_G));
    let x = dh_private(&uint(2), &p);
    let y = g.modpow(&x, &p);
    let algorithm = der::sequence(&[
        der::oid(OID_ELGAMAL),
        der::sequence(&[big_der(&p), big_der(&g)]),
    ]);
    let pkcs8 = pkcs8(algorithm.clone(), &big_der(&x));
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &big_der(&y)),
        class: "org.bouncycastle.jcajce.provider.asymmetric.elgamal.BCElGamalPublicKey",
        signer: Signer::None,
    }
}

/// A non-negative value's minimal little-endian bytes (`toByteArray()` without its sign byte, reversed), as
/// BouncyCastle's GOST R 34.10-94 keys store `x` and `y`.
fn little_endian(n: &BigUint) -> Vec<u8> {
    let mut bytes = n.to_bytes_be();
    bytes.reverse();
    bytes
}

/// `GOST3410KeyPairGenerator`: a 256-bit `x` below `q` with NAF weight at least 64, `y = a^x mod p`.
fn gost_key() -> BcKey {
    let (p, q, a) = (big(GOST_P), big(GOST_Q), big(GOST_A));
    let x = loop {
        let x = random_bits(256);
        if x >= uint(1) && x < q && naf_weight(&x) >= 64 {
            break x;
        }
    };
    let y = a.modpow(&x, &p);
    let algorithm = der::sequence(&[
        der::oid(OID_GOST3410_94),
        der::sequence(&[
            der::oid(OID_GOST_CRYPTOPRO_A),
            der::oid(OID_GOST3411_CRYPTOPRO),
        ]),
    ]);
    let pkcs8 = pkcs8(algorithm.clone(), &der::tlv(0x04, &little_endian(&x)));
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &der::tlv(0x04, &little_endian(&y))),
        class: "org.bouncycastle.jcajce.provider.asymmetric.gost.BCGOST3410PublicKey",
        signer: Signer::Gost(x),
    }
}

/// `GOST3411withGOST3410`: `GOST3410Signer` over the GOST R 34.11-94 digest read little-endian; 64 bytes, `s` then
/// `r`, each right-aligned in 32.
fn gost_sign(x: &BigUint, data: &[u8]) -> Vec<u8> {
    use gost94::Digest;
    let (p, q, a) = (big(GOST_P), big(GOST_Q), big(GOST_A));
    let mut hash = gost94::Gost94CryptoPro::digest(data).to_vec();
    hash.reverse();
    let m = BigUint::from_bytes_be(&hash);
    let k = loop {
        let k = random_bits(q.bits());
        if k < q {
            break k;
        }
    };
    let r = a.modpow(&k, &p) % &q;
    let s = (k * m + x * &r) % &q;
    let mut out = fixed(&s, 32);
    out.extend(fixed(&r, 32));
    out
}

/// DSA domain parameters.
struct DsaParams {
    p: BigUint,
    q: BigUint,
    g: BigUint,
}

/// BouncyCastle's DSA `KeyPairGeneratorSpi` at its default 2048 bits generates its parameters once per process
/// (FIPS 186-3 A.1.1.2 with SHA-256, N = 256; `g` unverifiable) and keeps them for every later key.
fn dsa_params() -> &'static DsaParams {
    static PARAMS: OnceLock<DsaParams> = OnceLock::new();
    PARAMS.get_or_init(|| generate_dsa_params(2048, 256))
}

/// `DSAParametersGenerator.generateParameters_FIPS186_3`.
fn generate_dsa_params(l: usize, n: usize) -> DsaParams {
    use sha2::Digest;
    let prime = |v: &BigUint| num_bigint_dig::prime::probably_prime(v, 20);
    let outlen = 32;
    let blocks = (l - 1) / (outlen * 8);
    loop {
        let seed = crypto::random_bytes(n / 8);
        let u = BigUint::from_bytes_be(&sha2::Sha256::digest(&seed)) % (uint(1) << (n - 1));
        let q = u | uint(1) | (uint(1) << (n - 1));
        if !prime(&q) {
            continue;
        }
        let mut offset = seed.clone();
        let inc = |v: &mut Vec<u8>| {
            for b in v.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        };
        for _ in 0..4 * l {
            let mut w = vec![0u8; l / 8];
            for j in 1..=blocks {
                inc(&mut offset);
                let start = w.len() - j * outlen;
                w[start..start + outlen].copy_from_slice(&sha2::Sha256::digest(&offset));
            }
            let remaining = w.len() - blocks * outlen;
            inc(&mut offset);
            let last = sha2::Sha256::digest(&offset);
            w[..remaining].copy_from_slice(&last[outlen - remaining..]);
            w[0] |= 0x80;
            let x = BigUint::from_bytes_be(&w);
            let c = &x % (&q << 1usize);
            let p = x - (c - 1u8);
            if p.bits() != l || !prime(&p) {
                continue;
            }
            // `calculateGenerator_FIPS186_2`: `h^((p-1)/q)` for a random `h` in `[2, p - 2]`.
            let e = (&p - 1u8) / &q;
            let g = loop {
                let h = random_in_range(&uint(2), &(&p - 2u8));
                let g = h.modpow(&e, &p);
                if g.bits() > 1 {
                    break g;
                }
            };
            return DsaParams { p, q, g };
        }
    }
}

/// `DSAKeyPairGenerator`: `x` in `[1, q - 1]` with NAF weight at least a quarter of `q`'s length.
fn dsa_key() -> BcKey {
    let params = dsa_params();
    let DsaParams { p, q, g } = params;
    let min_weight = (q.bits() >> 2) as u32;
    let x = loop {
        let x = random_in_range(&uint(1), &(q - 1u8));
        if naf_weight(&x) >= min_weight {
            break x;
        }
    };
    let y = g.modpow(&x, p);
    let algorithm = der::sequence(&[
        der::oid(OID_DSA),
        der::sequence(&[big_der(p), big_der(q), big_der(g)]),
    ]);
    BcKey {
        pem: der::sequence(&[
            der::tlv(0x02, &[0]),
            big_der(p),
            big_der(q),
            big_der(g),
            big_der(&y),
            big_der(&x),
        ]),
        pkcs8: pkcs8(algorithm.clone(), &big_der(&x)),
        spki: spki(algorithm, &big_der(&y)),
        class: "org.bouncycastle.jcajce.provider.asymmetric.dsa.BCDSAPublicKey",
        signer: Signer::Dsa(params, x),
    }
}

/// BouncyCastle's RSA `KeyPairGeneratorSpi`: 2048 bits, exponent 65537.
fn rsa_key() -> Option<BcKey> {
    let key = RsaKey::generate(2048).ok()?;
    let pkcs1 = crypto::b64_decode(&key.stored_private_key())?;
    Some(BcKey {
        pkcs8: rsa_pkcs8(&pkcs1),
        pem: pkcs1,
        spki: key.spki_der(),
        class: "org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPublicKey",
        signer: Signer::None,
    })
}

/// BouncyCastle's DH `KeyPairGeneratorSpi` at 2048 bits: the default X9.42 group (with `q`, so X9.42 encodings), `x`
/// in `[2^(m-1), q - 2]`.
fn dh_key() -> BcKey {
    let (p, g, q) = (big(DH_P), big(DH_G), big(DH_Q));
    let x = dh_private(&(uint(1) << (DH_M - 1)), &q);
    let y = g.modpow(&x, &p);
    let algorithm = der::sequence(&[
        der::oid(OID_X942_DH),
        der::sequence(&[
            big_der(&p),
            big_der(&g),
            big_der(&q),
            der::sequence(&[
                der::bit_string(&big(DH_SEED).to_bytes_be()),
                der::integer_unsigned(&DH_COUNTER.to_be_bytes()),
            ]),
        ]),
    ]);
    let pkcs8 = pkcs8(algorithm.clone(), &big_der(&x));
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &big_der(&y)),
        class: "org.bouncycastle.jcajce.provider.asymmetric.dh.BCDHPublicKey",
        signer: Signer::None,
    }
}

// ----- ML-DSA, ML-KEM, SLH-DSA ------------------------------------------------------------------------------------

fn seed32() -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&crypto::random_bytes(32));
    seed
}

fn mldsa_expanded<P: ml_dsa::MlDsaParams>(seed: &[u8; 32]) -> ml_dsa::ExpandedSigningKey<P> {
    ml_dsa::ExpandedSigningKey::<P>::from_seed(&ml_dsa::B32::from(*seed))
}

/// The expanded private key and the public key of `seed`.
#[allow(deprecated)]
fn mldsa_encodings<P: ml_dsa::MlDsaParams>(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let key = mldsa_expanded::<P>(seed);
    (
        key.to_expanded().to_vec(),
        key.verifying_key().encode().to_vec(),
    )
}

/// ML-DSA (FIPS 204) from a random seed. BouncyCastle writes the private key in the `both` form of
/// draft-ietf-lamps-dilithium-certificates: the seed and the expanded key.
fn mldsa_key(level: MlDsaLevel, prehash: bool) -> BcKey {
    let seed = seed32();
    let (expanded, public) = match level {
        MlDsaLevel::L44 => mldsa_encodings::<ml_dsa::MlDsa44>(&seed),
        MlDsaLevel::L65 => mldsa_encodings::<ml_dsa::MlDsa65>(&seed),
        MlDsaLevel::L87 => mldsa_encodings::<ml_dsa::MlDsa87>(&seed),
    };
    let arc = match level {
        MlDsaLevel::L44 => 17,
        MlDsaLevel::L65 => 18,
        MlDsaLevel::L87 => 19,
    } + if prehash { 15 } else { 0 };
    let algorithm = der::sequence(&[der::oid(&nist_oid(3, arc))]);
    let both = der::sequence(&[der::tlv(0x04, &seed), der::tlv(0x04, &expanded)]);
    let pkcs8 = pkcs8(algorithm.clone(), &both);
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &public),
        class: "org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey",
        signer: Signer::MlDsa {
            level,
            prehash,
            seed,
        },
    }
}

/// The arcs of BouncyCastle's Dilithium OIDs below `1.3.6.1.4.1.2.267.12` (`BCObjectIdentifiers.dilithium2/3/5`).
fn dilithium_oid(level: MlDsaLevel) -> Vec<u8> {
    let mut oid = vec![0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x0c];
    oid.extend_from_slice(match level {
        MlDsaLevel::L44 => &[4, 4],
        MlDsaLevel::L65 => &[6, 5],
        MlDsaLevel::L87 => &[8, 7],
    });
    oid
}

/// BouncyCastle 1.82's `DilithiumKeyPairGenerator`: since FIPS 204, its key generation from a random seed is
/// ML-DSA's (`H(seed || k || l)`), and so are its key sizes. The private key is the expanded key in BouncyCastle's
/// PKCS#8 v2 (an OCTET STRING in the OCTET STRING, the public key as `[1]`); the public key is the raw key in the
/// SubjectPublicKeyInfo.
fn dilithium_key(level: MlDsaLevel) -> BcKey {
    let seed = seed32();
    let (pkcs8, spki) = dilithium_encodings(level, &seed);
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki,
        class: "org.bouncycastle.pqc.jcajce.provider.dilithium.BCDilithiumPublicKey",
        signer: Signer::Dilithium { level, seed },
    }
}

fn dilithium_encodings(level: MlDsaLevel, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (expanded, public) = match level {
        MlDsaLevel::L44 => mldsa_encodings::<ml_dsa::MlDsa44>(seed),
        MlDsaLevel::L65 => mldsa_encodings::<ml_dsa::MlDsa65>(seed),
        MlDsaLevel::L87 => mldsa_encodings::<ml_dsa::MlDsa87>(seed),
    };
    dilithium_der(level, &expanded, &public)
}

fn dilithium_der(level: MlDsaLevel, expanded: &[u8], public: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let algorithm = der::sequence(&[der::oid(&dilithium_oid(level))]);
    let mut bits = vec![0];
    bits.extend_from_slice(public);
    let pkcs8 = der::sequence(&[
        der::tlv(0x02, &[1]),
        algorithm.clone(),
        der::tlv(0x04, &der::tlv(0x04, expanded)),
        der::tlv(0x81, &bits),
    ]);
    (pkcs8, spki(algorithm, public))
}

/// `DilithiumSigner.generateSignature`: `signSignatureInternal(M)` with `rnd` all zeros (the `Signature` is
/// initialised without a `SecureRandom`), so ML-DSA's deterministic variant over `M` itself, without FIPS 204's
/// context prefix.
fn dilithium_sign(level: MlDsaLevel, seed: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let rnd = ml_dsa::B32::default();
    match level {
        MlDsaLevel::L44 => mldsa_expanded::<ml_dsa::MlDsa44>(seed)
            .sign_internal(&[data], &rnd)
            .encode()
            .to_vec(),
        MlDsaLevel::L65 => mldsa_expanded::<ml_dsa::MlDsa65>(seed)
            .sign_internal(&[data], &rnd)
            .encode()
            .to_vec(),
        MlDsaLevel::L87 => mldsa_expanded::<ml_dsa::MlDsa87>(seed)
            .sign_internal(&[data], &rnd)
            .encode()
            .to_vec(),
    }
}

/// ML-DSA.Sign with an empty context and fresh randomness (hedged), pure or HashML-DSA with SHA-512.
fn mldsa_sign(level: MlDsaLevel, prehash: bool, seed: &[u8; 32], data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let digest;
    let oid = der::oid(&nist_oid(2, 3));
    let parts: Vec<&[u8]> = if prehash {
        digest = sha2::Sha512::digest(data);
        vec![&[1, 0], &oid, &digest]
    } else {
        vec![&[0, 0], data]
    };
    let rnd = ml_dsa::B32::from(seed32());
    match level {
        MlDsaLevel::L44 => mldsa_expanded::<ml_dsa::MlDsa44>(seed)
            .sign_internal(&parts, &rnd)
            .encode()
            .to_vec(),
        MlDsaLevel::L65 => mldsa_expanded::<ml_dsa::MlDsa65>(seed)
            .sign_internal(&parts, &rnd)
            .encode()
            .to_vec(),
        MlDsaLevel::L87 => mldsa_expanded::<ml_dsa::MlDsa87>(seed)
            .sign_internal(&parts, &rnd)
            .encode()
            .to_vec(),
    }
}

/// The expanded decapsulation key and the encapsulation key of `seed` (`d || z`), for one parameter set (the crate
/// keeps its parameter trait private, hence a macro).
macro_rules! mlkem_encodings {
    ($p:ty, $seed:expr) => {{
        #[allow(deprecated)]
        use ml_kem::{ExpandedKeyEncoding, KeyExport};
        let mut s = ml_kem::Seed::default();
        s.copy_from_slice($seed);
        let key = ml_kem::DecapsulationKey::<$p>::from_seed(s);
        #[allow(deprecated)]
        let expanded = key.to_expanded_bytes().to_vec();
        (expanded, key.encapsulation_key().to_bytes().to_vec())
    }};
}

/// ML-KEM (FIPS 203) from a random 64-byte seed, the private key in the `both` form (seed, expanded key).
fn mlkem_key(level: MlKemLevel) -> BcKey {
    let seed = crypto::random_bytes(64);
    let (expanded, public, arc) = match level {
        MlKemLevel::L512 => {
            let (e, p) = mlkem_encodings!(ml_kem::MlKem512, &seed);
            (e, p, 1)
        }
        MlKemLevel::L768 => {
            let (e, p) = mlkem_encodings!(ml_kem::MlKem768, &seed);
            (e, p, 2)
        }
        MlKemLevel::L1024 => {
            let (e, p) = mlkem_encodings!(ml_kem::MlKem1024, &seed);
            (e, p, 3)
        }
    };
    let algorithm = der::sequence(&[der::oid(&nist_oid(4, arc))]);
    let both = der::sequence(&[der::tlv(0x04, &seed), der::tlv(0x04, &expanded)]);
    let pkcs8 = pkcs8(algorithm.clone(), &both);
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &public),
        class: "org.bouncycastle.jcajce.provider.asymmetric.mlkem.BCMLKEMPublicKey",
        signer: Signer::None,
    }
}

/// Runs `$body` with `$p` bound to the slh-dsa parameter set type of `$set`.
macro_rules! with_slh_set {
    ($set:expr, $p:ident => $body:expr) => {
        match $set {
            SlhSet::Sha2_128s => {
                type $p = slh_dsa::Sha2_128s;
                $body
            }
            SlhSet::Sha2_128f => {
                type $p = slh_dsa::Sha2_128f;
                $body
            }
            SlhSet::Sha2_192s => {
                type $p = slh_dsa::Sha2_192s;
                $body
            }
            SlhSet::Sha2_192f => {
                type $p = slh_dsa::Sha2_192f;
                $body
            }
            SlhSet::Sha2_256s => {
                type $p = slh_dsa::Sha2_256s;
                $body
            }
            SlhSet::Sha2_256f => {
                type $p = slh_dsa::Sha2_256f;
                $body
            }
            SlhSet::Shake128s => {
                type $p = slh_dsa::Shake128s;
                $body
            }
            SlhSet::Shake128f => {
                type $p = slh_dsa::Shake128f;
                $body
            }
            SlhSet::Shake192s => {
                type $p = slh_dsa::Shake192s;
                $body
            }
            SlhSet::Shake192f => {
                type $p = slh_dsa::Shake192f;
                $body
            }
            SlhSet::Shake256s => {
                type $p = slh_dsa::Shake256s;
                $body
            }
            SlhSet::Shake256f => {
                type $p = slh_dsa::Shake256f;
                $body
            }
        }
    };
}

/// SLH-DSA (FIPS 205) from random seeds: the private key is `SK.seed || SK.prf || PK.seed || PK.root` as is.
fn slhdsa_key(set: SlhSet, prehash: bool) -> BcKey {
    let n = set.n();
    let seeds = crypto::random_bytes(3 * n);
    // PK.root from sphincs.rs's threaded tree (`public_root_matches_slh_dsa`), as `sphincs_key` does: slh-dsa's
    // single-threaded key generation of the `s` sets takes seconds.
    let root = sphincs::public_root(set.sphincs_params(), &seeds[..n], &seeds[2 * n..]);
    let mut sk = seeds.clone();
    sk.extend_from_slice(&root);
    let mut pk = seeds[2 * n..].to_vec();
    pk.extend_from_slice(&root);
    let algorithm = der::sequence(&[der::oid(&set.oid(prehash))]);
    let pkcs8 = pkcs8(algorithm.clone(), &sk);
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &pk),
        class: "org.bouncycastle.jcajce.provider.asymmetric.slhdsa.BCSLHDSAPublicKey",
        signer: Signer::SlhDsa { set, prehash, sk },
    }
}

/// SPHINCS+ round 3.1 (BouncyCastle's `SPHINCSPlus`): FIPS 205's key generation, BouncyCastle's PKCS#8 v2 with the
/// key in an inner OCTET STRING and the public key as `[1]`.
fn sphincs_key(set: SlhSet) -> BcKey {
    let n = set.n();
    let seeds = crypto::random_bytes(3 * n);
    // PK.root from sphincs.rs, which splits the top tree across threads: slh-dsa's single-threaded key generation of
    // the `s` sets takes seconds, longer than a loaded host answers within the harness's step timeout.
    let root = sphincs::public_root(set.sphincs_params(), &seeds[..n], &seeds[2 * n..]);
    let mut sk = seeds.clone();
    sk.extend_from_slice(&root);
    let mut pk = seeds[2 * n..].to_vec();
    pk.extend_from_slice(&root);
    let algorithm = der::sequence(&[der::oid(&set.sphincs_oid())]);
    let mut public = vec![0];
    public.extend_from_slice(&pk);
    let pkcs8 = der::sequence(&[
        der::tlv(0x02, &[1]),
        algorithm.clone(),
        der::tlv(0x04, &der::tlv(0x04, &sk)),
        der::tlv(0x81, &public),
    ]);
    BcKey {
        pem: pkcs8.clone(),
        pkcs8,
        spki: spki(algorithm, &pk),
        class: "org.bouncycastle.pqc.jcajce.provider.sphincsplus.BCSPHINCSPlusPublicKey",
        signer: Signer::Sphincs { set, sk },
    }
}

/// HashSLH-DSA's pre-hash for `set` (BouncyCastle's name, the OID's last arc, the digest).
fn slh_prehash(set: SlhSet) -> (&'static str, u8, fn(&[u8]) -> Vec<u8>) {
    use sha2::Digest;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    fn shake<X: Default + Update + ExtendableOutput>(data: &[u8], len: usize) -> Vec<u8> {
        let mut xof = X::default();
        xof.update(data);
        let mut out = vec![0; len];
        xof.finalize_xof().read(&mut out);
        out
    }
    match set {
        SlhSet::Sha2_128s | SlhSet::Sha2_128f => {
            ("SHA256", 1, |d| sha2::Sha256::digest(d).to_vec())
        }
        SlhSet::Shake128s | SlhSet::Shake128f => {
            ("SHAKE128", 11, |d| shake::<sha3::Shake128>(d, 32))
        }
        SlhSet::Shake192s | SlhSet::Shake192f | SlhSet::Shake256s | SlhSet::Shake256f => {
            ("SHAKE256", 12, |d| shake::<sha3::Shake256>(d, 64))
        }
        _ => ("SHA512", 3, |d| sha2::Sha512::digest(d).to_vec()),
    }
}

/// SLH-DSA.Sign with an empty context and a random `opt_rand`, pure or HashSLH-DSA.
fn slhdsa_sign(set: SlhSet, prehash: bool, sk: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (_, arc, digest) = slh_prehash(set);
    let oid = der::oid(&nist_oid(2, arc));
    let hashed;
    let parts: Vec<&[u8]> = if prehash {
        hashed = digest(data);
        vec![&[1, 0], &oid, &hashed]
    } else {
        vec![&[0, 0], data]
    };
    let rand = crypto::random_bytes(set.n());
    if sk.len() != 4 * set.n() {
        return None;
    }
    // sphincs.rs's threaded signer in FIPS 205's index order: slh-dsa's signature byte for byte, but the `s` sets take
    // it 10-50 s single-threaded on a loaded host.
    Some(sphincs::sign_fips205(
        set.sphincs_params(),
        sk,
        &parts.concat(),
        &rand,
    ))
}

impl BcKey {
    pub(super) fn generate(name: &str) -> Option<Self> {
        let (family, _) = family(name)?;
        Some(match family {
            Family::Ec => ec_key(),
            Family::ElGamal => elgamal_key(),
            Family::Gost => gost_key(),
            Family::Dsa => dsa_key(),
            Family::Rsa => rsa_key()?,
            Family::Dh => dh_key(),
            Family::MlDsa(level, prehash) => mldsa_key(level, prehash),
            Family::MlKem(level) => mlkem_key(level),
            Family::SlhDsa(set, prehash) => slhdsa_key(set, prehash),
            Family::Sphincs(set) => sphincs_key(set),
            Family::Composite(index) => {
                let key = composite::CompositeKey::generate(&composite::DEFS[index])?;
                let pkcs8 = key.pkcs8();
                BcKey {
                    pem: pkcs8.clone(),
                    pkcs8,
                    spki: key.spki(),
                    class: "org.bouncycastle.jcajce.CompositePublicKey",
                    signer: Signer::Composite(key),
                }
            }
            Family::Dilithium(level) => dilithium_key(level),
            Family::Falcon(logn) => {
                let key = falcon::FalconKey::generate(logn);
                let pkcs8 = key.pkcs8();
                BcKey {
                    pem: pkcs8.clone(),
                    pkcs8,
                    spki: key.spki(),
                    class: "org.bouncycastle.pqc.jcajce.provider.falcon.BCFalconPublicKey",
                    signer: Signer::Falcon(key),
                }
            }
            Family::Ntru => {
                let (pkcs8, spki) = ntru::generate();
                BcKey {
                    pem: pkcs8.clone(),
                    pkcs8,
                    spki,
                    class: "org.bouncycastle.pqc.jcajce.provider.ntru.BCNTRUPublicKey",
                    signer: Signer::None,
                }
            }
            Family::Lms => {
                let key = lms::LmsKey::generate();
                BcKey {
                    // Computed from the key's state on every read (`pkcs8()`).
                    pem: Vec::new(),
                    pkcs8: Vec::new(),
                    spki: key.spki(),
                    class: "org.bouncycastle.pqc.jcajce.provider.lms.BCLMSPublicKey",
                    signer: Signer::Lms(key),
                }
            }
        })
    }

    /// `PemUtils.encodeKey(private)` now: a stateful key's encoding moves on with each signature.
    pub(super) fn pem(&self) -> Vec<u8> {
        match &self.signer {
            Signer::Lms(key) => key.pkcs8(),
            _ => self.pem.clone(),
        }
    }

    /// `getEncoded()` now.
    pub(super) fn pkcs8(&self) -> Vec<u8> {
        match &self.signer {
            Signer::Lms(key) => key.pkcs8(),
            _ => self.pkcs8.clone(),
        }
    }

    /// `ServerEdDSASignatureSignerContext.sign`: `Signature.getInstance(curve)` with this private key. `Err` is the
    /// exception Keycloak's error handler reports.
    pub(super) fn sign(&self, curve: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let failed = |cause: &str| {
            format!(
                "java.lang.RuntimeException: org.keycloak.crypto.SignatureException: Signing failed: {cause}"
            )
        };
        if family(curve).is_none_or(|(_, signs)| !signs) {
            return Err(failed(&format!(
                "java.security.NoSuchAlgorithmException: {curve} Signature not available"
            )));
        }
        match &self.signer {
            Signer::Ecdsa(d) => Ok(ecdsa_sha1(d, data)),
            Signer::Dsa(params, x) => Ok(super::dsa_sha1_sign(
                &params.p, &params.q, &params.g, x, data,
            )),
            Signer::Gost(x) => Ok(gost_sign(x, data)),
            Signer::MlDsa {
                level,
                prehash,
                seed,
            } => Ok(mldsa_sign(*level, *prehash, seed, data)),
            Signer::SlhDsa { set, prehash, sk } => slhdsa_sign(*set, *prehash, sk, data)
                .ok_or_else(|| failed("java.security.InvalidKeyException")),
            Signer::Sphincs { set, sk } => Ok(sphincs::sign(set.sphincs_params(), sk, data)),
            Signer::Composite(key) => key
                .sign(data)
                .ok_or_else(|| failed("java.security.InvalidKeyException")),
            Signer::Falcon(key) => Ok(key.sign(data)),
            Signer::Dilithium { level, seed } => Ok(dilithium_sign(*level, seed, data)),
            Signer::Lms(key) => key.sign(data).ok_or_else(|| {
                failed("org.bouncycastle.pqc.crypto.lms.ExhaustedPrivateKeyException: ots private key exhausted")
            }),
            Signer::None => Err(failed("java.security.InvalidKeyException")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_dsa_like(sig: &[u8]) -> (BigUint, BigUint) {
        let body = der::Reader::new(sig).sequence().unwrap();
        let mut r = der::Reader::new(body);
        let (_, _, a) = r.read().unwrap();
        let (_, _, b) = r.read().unwrap();
        (BigUint::from_bytes_be(a), BigUint::from_bytes_be(b))
    }

    /// BouncyCastle's Dilithium keys are ML-DSA's expanded keys: they re-encode byte for byte, and keyclaw's signature
    /// with the expanded key is BouncyCastle's, byte for byte (deterministic).
    #[test]
    #[allow(deprecated)]
    fn dilithium_reproduces_bouncycastle() {
        fn check<P: ml_dsa::MlDsaParams>(level: MlDsaLevel, name: &str) {
            let v = vector(name);
            let body = der::Reader::new(&v["pkcs8"]).sequence().unwrap();
            let mut r = der::Reader::new(body);
            r.read().unwrap();
            r.read().unwrap();
            let (_, _, outer) = r.read().unwrap();
            let (_, _, expanded) = der::Reader::new(outer).read().unwrap();
            let key = ml_dsa::ExpandedSigningKey::<P>::from_expanded(expanded.try_into().unwrap());
            let public = key.verifying_key().encode().to_vec();
            let (pkcs8, spki) = dilithium_der(level, expanded, &public);
            assert_eq!(pkcs8, v["pkcs8"], "{name}");
            assert_eq!(spki, v["spki"], "{name}");
            let sig = key
                .sign_internal(&[&v["msg"]], &ml_dsa::B32::default())
                .encode()
                .to_vec();
            assert_eq!(sig, v["sig"], "{name}");
        }
        check::<ml_dsa::MlDsa44>(MlDsaLevel::L44, "DILITHIUM2");
        check::<ml_dsa::MlDsa65>(MlDsaLevel::L65, "DILITHIUM3");
        check::<ml_dsa::MlDsa65>(MlDsaLevel::L65, "DILITHIUM");
        check::<ml_dsa::MlDsa87>(MlDsaLevel::L87, "DILITHIUM5");
        // A generated key signs through the same path.
        let key = dilithium_key(MlDsaLevel::L44);
        assert_eq!(key.pkcs8.len(), 3907);
        assert_eq!(key.sign("DILITHIUM2", b"m").unwrap().len(), 2420);
    }

    #[test]
    fn names_resolve_case_insensitively_with_their_signature() {
        assert_eq!(family("ecdsa"), Some((Family::Ec, true)));
        assert_eq!(family("Sm2"), Some((Family::Ec, false)));
        assert_eq!(family("gost-3410-94"), Some((Family::Gost, true)));
        assert_eq!(family("1.2.643.2.2.20"), Some((Family::Gost, false)));
        assert_eq!(
            family("OID.2.16.840.1.101.3.4.3.34"),
            Some((Family::MlDsa(MlDsaLevel::L87, true), true))
        );
        assert_eq!(
            family("slh-dsa-shake-192f-with-shake256"),
            Some((Family::SlhDsa(SlhSet::Shake192f, true), true))
        );
        assert_eq!(family("SLH-DSA-SHAKE-192F-WITH-SHA512"), None);
        assert_eq!(
            family("2.16.840.1.101.3.4.3.31"),
            Some((Family::SlhDsa(SlhSet::Shake256f, false), true))
        );
        assert_eq!(
            family("mlkem"),
            Some((Family::MlKem(MlKemLevel::L768), false))
        );
        // Served by the JDK's providers first, or by nobody.
        assert_eq!(family("EC"), None);
        assert_eq!(family("DSTU4145"), None);
        assert_eq!(family("OID.1.3.14.3.2.27"), None);
    }

    #[test]
    fn ec_key_is_on_prime239v1_and_ecdsa_verifies() {
        let key = ec_key();
        // The oracle's prefixes (base64 `MIGNAgEAMBMGByqGSM49AgEGCCqGSM49AwEEBHMw`, `MFUwEwYHKoZIzj0CAQYIKoZIzj0DAQQDPgAE`).
        assert_eq!(key.pkcs8.len(), 144);
        assert_eq!(key.pem.len(), 115);
        assert_eq!(
            crypto::b64(&key.spki[..27]),
            "MFUwEwYHKoZIzj0CAQYIKoZIzj0DAQQDPgAE"
        );
        let curve = p239();
        let public = &key.spki[27..];
        let q: Point = Some((
            BigUint::from_bytes_be(&public[..30]),
            BigUint::from_bytes_be(&public[30..]),
        ));
        let sig = key.sign("ECDSA", b"payload").unwrap();
        let (r, s) = verify_dsa_like(&sig);
        use sha1::Digest;
        let e = BigUint::from_bytes_be(&sha1::Sha1::digest(b"payload"));
        let w = s.mod_inverse(&curve.n).unwrap().to_biguint().unwrap();
        let u1 = e * &w % &curve.n;
        let u2 = &r * &w % &curve.n;
        let x = curve.add(&curve.mul(&u1, &Some(curve.g.clone())), &curve.mul(&u2, &q));
        assert_eq!(x.unwrap().0 % &curve.n, r);
        assert!(key.sign("ECDH", b"payload").is_err());
    }

    #[test]
    fn gost_signature_verifies() {
        use gost94::Digest;
        let key = gost_key();
        let sig = key.sign("GOST3410", b"payload").unwrap();
        assert_eq!(sig.len(), 64);
        let (p, q, a) = (big(GOST_P), big(GOST_Q), big(GOST_A));
        let Signer::Gost(x) = &key.signer else {
            panic!()
        };
        let y = a.modpow(x, &p);
        let s = BigUint::from_bytes_be(&sig[..32]);
        let r = BigUint::from_bytes_be(&sig[32..]);
        let mut hash = gost94::Gost94CryptoPro::digest(b"payload").to_vec();
        hash.reverse();
        let m = BigUint::from_bytes_be(&hash);
        let v = m.modpow(&(&q - 2u8), &q);
        let z1 = &s * &v % &q;
        let z2 = ((&q - &r) * &v) % &q;
        let u = (a.modpow(&z1, &p) * y.modpow(&z2, &p) % &p) % &q;
        assert_eq!(u, r);
        assert!(key.sign("1.2.643.2.2.20", b"payload").is_err());
    }

    #[test]
    fn pqc_encodings_have_the_oracle_sizes() {
        // (private PKCS#8, SubjectPublicKeyInfo) lengths from the oracle.
        let key = mldsa_key(MlDsaLevel::L44, false);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (2626, 1334));
        assert_eq!(
            crypto::b64(&key.pkcs8)[..40].to_owned(),
            "MIIKPgIBADALBglghkgBZQMEAxEEggoqMIIKJgQg"
        );
        let key = mldsa_key(MlDsaLevel::L87, true);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (4962, 2614));
        assert_eq!(
            crypto::b64(&key.pkcs8)[..40].to_owned(),
            "MIITXgIBADALBglghkgBZQMEAyIEghNKMIITRgQg"
        );
        let key = mlkem_key(MlKemLevel::L512);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (1730, 822));
        assert_eq!(
            crypto::b64(&key.pkcs8)[..40].to_owned(),
            "MIIGvgIBADALBglghkgBZQMEBAEEggaqMIIGpgRA"
        );
        let key = slhdsa_key(SlhSet::Sha2_128f, false);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (84, 50));
        assert_eq!(
            crypto::b64(&key.pkcs8)[..24].to_owned(),
            "MFICAQAwCwYJYIZIAWUDBAMV"
        );
        let key = slhdsa_key(SlhSet::Shake256f, true);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (150, 82));
        assert_eq!(
            crypto::b64(&key.pkcs8)[..24].to_owned(),
            "MIGTAgEAMAsGCWCGSAFlAwQD"
        );
    }

    #[test]
    fn mldsa_and_slhdsa_signatures_verify() {
        let key = mldsa_key(MlDsaLevel::L44, false);
        let sig = key.sign("ML-DSA-44", b"payload").unwrap();
        let Signer::MlDsa { seed, .. } = &key.signer else {
            panic!()
        };
        let vk = mldsa_expanded::<ml_dsa::MlDsa44>(seed).verifying_key();
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(&sig[..]).unwrap();
        assert!(vk.verify_with_context(b"payload", &[], &sig));

        let key = slhdsa_key(SlhSet::Sha2_128f, false);
        let sig = key.sign("SLH-DSA", b"payload").unwrap();
        assert_eq!(sig.len(), 17088);
        let Signer::SlhDsa { sk, .. } = &key.signer else {
            panic!()
        };
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128f>::try_from(&sk[..]).unwrap();
        let sig = slh_dsa::Signature::<slh_dsa::Sha2_128f>::try_from(&sig[..]).unwrap();
        assert!(
            sk.as_ref()
                .try_verify_with_context(b"payload", &[], &sig)
                .is_ok()
        );
        assert!(key.sign("ML-KEM", b"payload").is_err());
    }

    #[test]
    fn slh_dsa_key_generation_matches_bouncycastle() {
        // BouncyCastle 1.82's SLH-DSA and SPHINCS+ generators (sha2-128f) on the seeds 00..2f give this PK.root.
        let seeds: Vec<u8> = (0u8..48).collect();
        let key = slh_dsa::SigningKey::<slh_dsa::Sha2_128f>::slh_keygen_internal(
            &seeds[..16],
            &seeds[16..32],
            &seeds[32..],
        );
        assert_eq!(
            hex::encode(&key.to_vec()[48..]),
            "3b56e816847f000386aeec2e2bb9e1b5"
        );
    }

    #[test]
    fn sphincs_encodings() {
        assert_eq!(
            family("oid.1.3.9999.6.4.13"),
            Some((Family::Sphincs(SlhSet::Sha2_128f), true))
        );
        assert_eq!(
            family("SPHINCS+-SHAKE-256S"),
            Some((Family::Sphincs(SlhSet::Shake256s), false))
        );
        assert_eq!(
            family("1.3.9999.6.7.16"),
            Some((Family::Sphincs(SlhSet::Shake128s), true))
        );
        let key = sphincs_key(SlhSet::Sha2_128f);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (118, 47));
        assert_eq!(&crypto::b64(&key.pkcs8)[..20], "MHQCAQEwCAYGK84PBgQN");
        assert_eq!(key.sign("1.3.9999.6.4.13", b"x").unwrap().len(), 17088);
        assert!(key.sign("SPHINCS+-SHA2-128F", b"x").is_err());
        let key = sphincs_key(SlhSet::Shake256s);
        assert_eq!((key.pkcs8.len(), key.spki.len()), (217, 79));
        assert_eq!(&crypto::b64(&key.spki)[..20], "ME0wCAYGK84PBgkMA0EA");
    }

    #[test]
    fn dsa_dh_elgamal_encodings() {
        let params = generate_dsa_params(1024, 160);
        assert_eq!(params.p.bits(), 1024);
        assert_eq!(params.q.bits(), 160);
        assert_eq!(((&params.p - 1u8) % &params.q), uint(0));
        assert_eq!(params.g.modpow(&params.q, &params.p), uint(1));
        // After the outer SEQUENCE's header, whose length follows the random private and public values.
        let dh = dh_key();
        assert_eq!(
            crypto::b64(&dh.pkcs8[4..])[..32].to_owned(),
            "AgEAMIICYgYHKoZIzj4CATCCAlUCggEB"
        );
        let elgamal = elgamal_key();
        assert_eq!(
            crypto::b64(&elgamal.spki[4..])[..32].to_owned(),
            "MIIBFAYGKw4HAgEBMIIBCAKBgQD9f1OB"
        );
    }

    /// An `s` set, whose key and signature come from the threaded code: slh-dsa verifies the signature
    /// against the public key that code produced, so its root and its signing agree with slh-dsa's.
    #[test]
    fn slhdsa_s_set_signature_verifies_with_slh_dsa() {
        let key = slhdsa_key(SlhSet::Sha2_128s, false);
        let sig = key.sign("SLH-DSA", b"payload").unwrap();
        assert_eq!(sig.len(), 7856);
        let Signer::SlhDsa { sk, .. } = &key.signer else {
            panic!()
        };
        let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::try_from(&sk[..]).unwrap();
        let sig = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(&sig[..]).unwrap();
        assert!(
            sk.as_ref()
                .try_verify_with_context(b"payload", &[], &sig)
                .is_ok()
        );
    }
}
