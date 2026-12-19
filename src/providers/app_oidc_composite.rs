//! BouncyCastle 1.82's composite ML-DSA keys and signatures (`compositesignatures`, draft-ietf-lamps-pq-composite-sigs
//! with Entrust's prototype OIDs `2.16.840.1.114027.80.9.1.*`), as the test app reaches them through
//! `generate-keys?jwaAlgorithm=EdDSA&crv=MLDSA44-Ed25519-SHA512` and `set-oidc-request`.
//!
//! A key is an ML-DSA key and a traditional one (RSA, ECDSA, Ed25519, Ed448). BouncyCastle encodes the private key as
//! the ML-DSA seed followed by the traditional key's PKCS#8 content (`CompositePrivateKey.getEncoded`), the public key
//! as the ML-DSA public key followed by the traditional key's SubjectPublicKeyInfo bits. A signature is a random `r`,
//! then ML-DSA over `M'` with the domain separator as its context, then the traditional signature over `M'`, where
//! `M' = "CompositeAlgorithmSignatures2025" || domain || 0 || r || PH(M)` (`SignatureSpi.processPreHashedMessage`).

use num_bigint_dig::BigUint;

use super::{Curve, MlDsaLevel, Point, fixed, naf_weight, random_bits, random_in_range, uint};
use crate::crypto::{self, RsaKey, der};

/// `CompositeAlgorithmSignatures2025`.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The arc below `2.16.840.1.114027.80.9.1` (Entrust's composite signature prototypes).
const OID_ARC: [u8; 10] = [0x60, 0x86, 0x48, 0x01, 0x86, 0xfa, 0x6b, 0x50, 0x09, 0x01];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
    /// SHAKE256 with BouncyCastle's `SHAKEDigest(256)` size, 64 bytes.
    Shake256,
}

impl Hash {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        match self {
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
            Hash::Shake256 => {
                let mut xof = sha3::Shake256::default();
                xof.update(data);
                let mut out = vec![0; 64];
                xof.finalize_xof().read(&mut out);
                out
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum EcCurve {
    P256,
    P384,
    P521,
    BrainpoolP256r1,
    BrainpoolP384r1,
}

/// The traditional half: its generator's parameters and its `Signature`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Trad {
    /// RSA of this size, exponent 65537; `RSASSA-PSS` (MGF1 with the same hash, salt as long as the hash, trailer 1)
    /// or `<hash>WithRSAEncryption`.
    Rsa {
        bits: usize,
        pss: bool,
        hash: Hash,
    },
    /// `<hash>withECDSA` on the named curve.
    Ec(EcCurve, Hash),
    Ed25519,
    Ed448,
}

/// One composite algorithm: `CompositeIndex` and `SignatureSpi`'s tables.
#[derive(Debug, PartialEq)]
pub(super) struct Def {
    name: &'static str,
    /// The OID's last arc, also the domain separator's.
    arc: u8,
    level: MlDsaLevel,
    trad: Trad,
    /// The pre-hash of `M`.
    ph: Hash,
}

const fn rsa(bits: usize, pss: bool, hash: Hash) -> Trad {
    Trad::Rsa { bits, pss, hash }
}

/// The 18 composites BouncyCastle 1.82 registers as `KeyPairGenerator` and `Signature`. The PSS parameters and the
/// RSA PKCS#1 v1.5 digests are `SignatureSpi.algorithmsParameterSpecs` and `CompositeIndex.pairings`, which differ
/// from the names in places (MLDSA65-RSA3072-PSS-SHA512 signs RSA with SHA-256).
pub(super) static DEFS: [Def; 18] = {
    use EcCurve::*;
    use Hash::*;
    use MlDsaLevel::*;
    [
        Def {
            name: "MLDSA44-RSA2048-PSS-SHA256",
            arc: 0,
            level: L44,
            trad: rsa(2048, true, Sha256),
            ph: Sha256,
        },
        Def {
            name: "MLDSA44-RSA2048-PKCS15-SHA256",
            arc: 1,
            level: L44,
            trad: rsa(2048, false, Sha256),
            ph: Sha256,
        },
        Def {
            name: "MLDSA44-Ed25519-SHA512",
            arc: 2,
            level: L44,
            trad: Trad::Ed25519,
            ph: Sha512,
        },
        Def {
            name: "MLDSA44-ECDSA-P256-SHA256",
            arc: 3,
            level: L44,
            trad: Trad::Ec(P256, Sha256),
            ph: Sha256,
        },
        Def {
            name: "MLDSA65-RSA3072-PSS-SHA512",
            arc: 4,
            level: L65,
            trad: rsa(3072, true, Sha256),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-RSA3072-PKCS15-SHA512",
            arc: 5,
            level: L65,
            trad: rsa(3072, false, Sha256),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-RSA4096-PSS-SHA512",
            arc: 6,
            level: L65,
            trad: rsa(4096, true, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-RSA4096-PKCS15-SHA512",
            arc: 7,
            level: L65,
            trad: rsa(4096, false, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-ECDSA-P256-SHA512",
            arc: 8,
            level: L65,
            trad: Trad::Ec(P256, Sha256),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-ECDSA-P384-SHA512",
            arc: 9,
            level: L65,
            trad: Trad::Ec(P384, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            arc: 10,
            level: L65,
            trad: Trad::Ec(BrainpoolP256r1, Sha256),
            ph: Sha512,
        },
        Def {
            name: "MLDSA65-Ed25519-SHA512",
            arc: 11,
            level: L65,
            trad: Trad::Ed25519,
            ph: Sha512,
        },
        Def {
            name: "MLDSA87-ECDSA-P384-SHA512",
            arc: 12,
            level: L87,
            trad: Trad::Ec(P384, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            arc: 13,
            level: L87,
            trad: Trad::Ec(BrainpoolP384r1, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA87-Ed448-SHAKE256",
            arc: 14,
            level: L87,
            trad: Trad::Ed448,
            ph: Shake256,
        },
        Def {
            name: "MLDSA87-RSA3072-PSS-SHA512",
            arc: 15,
            level: L87,
            trad: rsa(3072, true, Sha256),
            ph: Sha512,
        },
        Def {
            name: "MLDSA87-RSA4096-PSS-SHA512",
            arc: 16,
            level: L87,
            trad: rsa(4096, true, Sha384),
            ph: Sha512,
        },
        Def {
            name: "MLDSA87-ECDSA-P521-SHA512",
            arc: 17,
            level: L87,
            trad: Trad::Ec(P521, Sha512),
            ph: Sha512,
        },
    ]
};

/// The composite a generator or `Signature` name (case-insensitive) or OID (with or without `OID.`) names.
pub(super) fn named(upper: &str) -> Option<&'static Def> {
    if let Some(arc) = upper
        .strip_prefix("OID.")
        .unwrap_or(upper)
        .strip_prefix("2.16.840.1.114027.80.9.1.")
    {
        let arc: u8 = arc.parse().ok()?;
        // No leading zeros or signs: the alias is the OID's dotted form.
        if arc.to_string() != upper.rsplit('.').next()? {
            return None;
        }
        return DEFS.iter().find(|d| d.arc == arc);
    }
    DEFS.iter().find(|d| d.name.eq_ignore_ascii_case(upper))
}

impl Def {
    fn oid(&self) -> Vec<u8> {
        let mut oid = OID_ARC.to_vec();
        oid.push(self.arc);
        oid
    }

    /// The domain separator: the OID's DER encoding.
    fn domain(&self) -> Vec<u8> {
        der::oid(&self.oid())
    }
}

// ----- the traditional keys ---------------------------------------------------------------------------------------

/// A named curve: its arithmetic (`super::Curve`), OID and field size.
struct NamedCurve {
    curve: Curve,
    oid: &'static [u8],
    len: usize,
}

fn named_curve(which: EcCurve) -> &'static NamedCurve {
    use std::sync::OnceLock;
    static CURVES: OnceLock<[NamedCurve; 5]> = OnceLock::new();
    let curves = CURVES.get_or_init(|| {
        let big = super::big;
        let nist = |p: &str, n: &str, gx: &str, gy: &str, oid, len| {
            let p = big(p);
            NamedCurve {
                curve: Curve {
                    a: &p - uint(3),
                    p,
                    n: big(n),
                    g: (big(gx), big(gy)),
                },
                oid,
                len,
            }
        };
        let brainpool = |p: &str, a: &str, n: &str, g: &str, oid, len: usize| NamedCurve {
            curve: Curve {
                p: big(p),
                a: big(a),
                n: big(n),
                g: (big(&g[2..2 + 2 * len]), big(&g[2 + 2 * len..])),
            },
            oid,
            len,
        };
        [
            nist(
                "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
                32,
            ),
            nist(
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                &[0x2b, 0x81, 0x04, 0x00, 0x22][..],
                48,
            ),
            nist(
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
                "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                &[0x2b, 0x81, 0x04, 0x00, 0x23][..],
                66,
            ),
            // TeleTrusTNamedCurves (RFC 5639).
            brainpool(
                "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
                "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
                "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
                "048bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
                &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07][..],
                32,
            ),
            brainpool(
                "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
                "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
                "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
                "041d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
                &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b][..],
                48,
            ),
        ]
    });
    &curves[match which {
        EcCurve::P256 => 0,
        EcCurve::P384 => 1,
        EcCurve::P521 => 2,
        EcCurve::BrainpoolP256r1 => 3,
        EcCurve::BrainpoolP384r1 => 4,
    }]
}

impl NamedCurve {
    fn encode(&self, point: &Point) -> Vec<u8> {
        let mut out = vec![4];
        if let Some((x, y)) = point {
            out.extend(fixed(x, self.len));
            out.extend(fixed(y, self.len));
        }
        out
    }

    fn public(&self, d: &BigUint) -> Vec<u8> {
        self.encode(&self.curve.mul(d, &Some(self.curve.g.clone())))
    }

    /// `ECKeyPairGenerator`: `d` of the order's bit length, in `[1, n)`, NAF weight at least a quarter of it.
    fn generate(&self) -> BigUint {
        let n = &self.curve.n;
        let min_weight = (n.bits() >> 2) as u32;
        loop {
            let d = random_bits(n.bits());
            if d >= uint(1) && &d < n && naf_weight(&d) >= min_weight {
                return d;
            }
        }
    }

    /// BouncyCastle's `ECPrivateKey` (SEC 1) for a named curve: `d` at the order's length, the curve and the point.
    fn private_der(&self, d: &BigUint) -> Vec<u8> {
        der::sequence(&[
            der::tlv(0x02, &[1]),
            der::tlv(0x04, &fixed(d, self.curve.n.bits().div_ceil(8))),
            der::tlv(0xa0, &der::oid(self.oid)),
            der::tlv(0xa1, &der::bit_string(&self.public(d))),
        ])
    }

    /// `ECDSASigner` with a random `k`: `(r, s)` as a DER SEQUENCE. Every pairing's digest is no longer than the
    /// order, so the digest is used whole.
    fn sign(&self, d: &BigUint, digest: &[u8]) -> Vec<u8> {
        let n = &self.curve.n;
        let e = BigUint::from_bytes_be(digest);
        loop {
            let k = random_in_range(&uint(1), &(n - 1u8));
            let Some((x, _)) = self.curve.mul(&k, &Some(self.curve.g.clone())) else {
                continue;
            };
            let r = x % n;
            if r == uint(0) {
                continue;
            }
            let Some(k_inv) =
                num_bigint_dig::ModInverse::mod_inverse(&k, n).and_then(|v| v.to_biguint())
            else {
                continue;
            };
            let s = k_inv * ((&e + d * &r) % n) % n;
            if s != uint(0) {
                return der::sequence(&[super::big_der(&r), super::big_der(&s)]);
            }
        }
    }
}

/// The traditional private key.
enum TradKey {
    Rsa(RsaKey),
    Ec(BigUint),
    /// Ed25519 or Ed448: the RFC 8032 private key.
    Ed(super::super::OkpKey),
}

// ----- the composite --------------------------------------------------------------------------------------------

/// A composite key pair: the ML-DSA seed and the traditional key.
pub(super) struct CompositeKey {
    def: &'static Def,
    seed: [u8; 32],
    trad: TradKey,
}

impl CompositeKey {
    /// `KeyPairGeneratorSpi.generateKeyPair`: BouncyCastle's ML-DSA key, then its traditional generator's.
    pub(super) fn generate(def: &'static Def) -> Option<Self> {
        let seed = super::seed32();
        let trad = match def.trad {
            Trad::Rsa { bits, .. } => TradKey::Rsa(RsaKey::generate(bits).ok()?),
            Trad::Ec(curve, _) => TradKey::Ec(named_curve(curve).generate()),
            Trad::Ed25519 => TradKey::Ed(super::super::OkpKey::generate("Ed25519")?),
            Trad::Ed448 => TradKey::Ed(super::super::OkpKey::generate("Ed448")?),
        };
        Some(Self { def, seed, trad })
    }

    fn mldsa_public(&self) -> Vec<u8> {
        match self.def.level {
            MlDsaLevel::L44 => super::mldsa_encodings::<ml_dsa::MlDsa44>(&self.seed).1,
            MlDsaLevel::L65 => super::mldsa_encodings::<ml_dsa::MlDsa65>(&self.seed).1,
            MlDsaLevel::L87 => super::mldsa_encodings::<ml_dsa::MlDsa87>(&self.seed).1,
        }
    }

    fn algorithm(&self) -> Vec<u8> {
        der::sequence(&[der::oid(&self.def.oid())])
    }

    /// `CompositePublicKey.getEncoded`: the ML-DSA public key, then the traditional SubjectPublicKeyInfo's bits.
    pub(super) fn spki(&self) -> Vec<u8> {
        let mut public = self.mldsa_public();
        match &self.trad {
            TradKey::Rsa(key) => {
                let spki = key.spki_der();
                let bits = der::Reader::new(&spki)
                    .sequence()
                    .and_then(|body| {
                        let mut r = der::Reader::new(body);
                        r.read()?;
                        r.read().map(|(_, _, bits)| bits)
                    })
                    .unwrap_or_default();
                public.extend_from_slice(bits.get(1..).unwrap_or_default());
            }
            TradKey::Ec(d) => {
                let Trad::Ec(curve, _) = self.def.trad else {
                    unreachable!("EC key of a non-EC composite")
                };
                public.extend(named_curve(curve).public(d));
            }
            TradKey::Ed(key) => public.extend_from_slice(&key.public),
        }
        super::spki(self.algorithm(), &public)
    }

    /// `CompositePrivateKey.getEncoded`: PKCS#8 v1 whose key is the ML-DSA seed, then the traditional PKCS#8's key.
    pub(super) fn pkcs8(&self) -> Vec<u8> {
        let mut private = self.seed.to_vec();
        match &self.trad {
            TradKey::Rsa(key) => {
                private.extend(crypto::b64_decode(&key.stored_private_key()).unwrap_or_default())
            }
            TradKey::Ec(d) => {
                let Trad::Ec(curve, _) = self.def.trad else {
                    unreachable!("EC key of a non-EC composite")
                };
                private.extend(named_curve(curve).private_der(d));
            }
            TradKey::Ed(key) => private.extend(der::tlv(0x04, &key.seed)),
        }
        super::pkcs8(self.algorithm(), &private)
    }

    /// `M'` for the random `r`.
    fn message(&self, r: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = PREFIX.to_vec();
        m.extend(self.def.domain());
        m.push(0);
        m.extend_from_slice(r);
        m.extend(self.def.ph.digest(data));
        m
    }

    /// `Signature.getInstance(<name>).sign()`: `r || ML-DSA(M', ctx = domain) || trad(M')`.
    pub(super) fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        let r = crypto::random_bytes(32);
        let m = self.message(&r, data);
        let domain = self.def.domain();
        let rnd = ml_dsa::B32::from(super::seed32());
        let parts: [&[u8]; 3] = [&[0, domain.len() as u8], &domain, &m];
        let mldsa = match self.def.level {
            MlDsaLevel::L44 => super::mldsa_expanded::<ml_dsa::MlDsa44>(&self.seed)
                .sign_internal(&parts, &rnd)
                .encode()
                .to_vec(),
            MlDsaLevel::L65 => super::mldsa_expanded::<ml_dsa::MlDsa65>(&self.seed)
                .sign_internal(&parts, &rnd)
                .encode()
                .to_vec(),
            MlDsaLevel::L87 => super::mldsa_expanded::<ml_dsa::MlDsa87>(&self.seed)
                .sign_internal(&parts, &rnd)
                .encode()
                .to_vec(),
        };
        let trad = match (&self.trad, self.def.trad) {
            (TradKey::Rsa(key), Trad::Rsa { pss, hash, .. }) => {
                let alg = match (pss, hash) {
                    (true, Hash::Sha256) => "PS256",
                    (true, _) => "PS384",
                    (false, Hash::Sha256) => "RS256",
                    (false, _) => "RS384",
                };
                key.sign_jws(alg, &m)?
            }
            (TradKey::Ec(d), Trad::Ec(curve, hash)) => named_curve(curve).sign(d, &hash.digest(&m)),
            (TradKey::Ed(key), _) => key.sign(&m)?,
            _ => return None,
        };
        let mut out = r;
        out.extend(mldsa);
        out.extend(trad);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::vector;

    /// The composite key of a BouncyCastle PKCS#8 encoding.
    fn from_pkcs8(def: &'static Def, pkcs8: &[u8]) -> CompositeKey {
        let body = der::Reader::new(pkcs8).sequence().unwrap();
        let mut r = der::Reader::new(body);
        r.read().unwrap();
        r.read().unwrap();
        let (_, _, key) = r.read().unwrap();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&key[..32]);
        let rest = &key[32..];
        let trad = match def.trad {
            Trad::Rsa { .. } => TradKey::Rsa(RsaKey::from_stored(&crypto::b64(rest)).unwrap()),
            Trad::Ec(..) => {
                let body = der::Reader::new(rest).sequence().unwrap();
                let mut r = der::Reader::new(body);
                r.read().unwrap();
                let (_, _, d) = r.read().unwrap();
                TradKey::Ec(BigUint::from_bytes_be(d))
            }
            Trad::Ed25519 | Trad::Ed448 => {
                let (_, _, seed) = der::Reader::new(rest).read().unwrap();
                let curve = if def.trad == Trad::Ed448 {
                    "Ed448"
                } else {
                    "Ed25519"
                };
                let public = if curve == "Ed448" {
                    super::super::super::ed448_signing_key(seed)
                        .unwrap()
                        .verifying_key()
                        .to_bytes()
                        .to_vec()
                } else {
                    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
                    ring::signature::KeyPair::public_key(&pair)
                        .as_ref()
                        .to_vec()
                };
                TradKey::Ed(super::super::super::OkpKey {
                    curve,
                    seed: seed.to_vec(),
                    public,
                })
            }
        };
        CompositeKey { def, seed, trad }
    }

    fn mldsa_verify(level: MlDsaLevel, public: &[u8], parts: &[&[u8]], sig: &[u8]) -> bool {
        fn check<P: ml_dsa::MlDsaParams>(public: &[u8], m: &[u8], sig: &[u8]) -> bool {
            let vk = ml_dsa::VerifyingKey::<P>::decode(public.try_into().unwrap());
            let sig = ml_dsa::Signature::<P>::decode(sig.try_into().unwrap()).unwrap();
            vk.verify_internal(m, &sig)
        }
        let m = parts.concat();
        match level {
            MlDsaLevel::L44 => check::<ml_dsa::MlDsa44>(public, &m, sig),
            MlDsaLevel::L65 => check::<ml_dsa::MlDsa65>(public, &m, sig),
            MlDsaLevel::L87 => check::<ml_dsa::MlDsa87>(public, &m, sig),
        }
    }

    fn mldsa_lengths(level: MlDsaLevel) -> (usize, usize) {
        match level {
            MlDsaLevel::L44 => (1312, 2420),
            MlDsaLevel::L65 => (1952, 3309),
            MlDsaLevel::L87 => (2592, 4627),
        }
    }

    /// Verifies a composite signature component by component, with `M'` as this module builds it.
    fn verify(key: &CompositeKey, spki: &[u8], data: &[u8], sig: &[u8]) {
        let def = key.def;
        let (pk_len, sig_len) = mldsa_lengths(def.level);
        let body = der::Reader::new(spki).sequence().unwrap();
        let mut r = der::Reader::new(body);
        r.read().unwrap();
        let (_, _, bits) = r.read().unwrap();
        let public = &bits[1..];
        let (r, rest) = sig.split_at(32);
        let (mldsa, trad) = rest.split_at(sig_len);
        let m = key.message(r, data);
        let domain = def.domain();
        assert!(
            mldsa_verify(
                def.level,
                &public[..pk_len],
                &[&[0, domain.len() as u8], &domain, &m],
                mldsa
            ),
            "{}: ML-DSA component",
            def.name
        );
        let ok = match (&key.trad, def.trad) {
            (TradKey::Rsa(k), Trad::Rsa { pss, hash, .. }) => {
                let alg = match (pss, hash) {
                    (true, Hash::Sha256) => "PS256",
                    (true, _) => "PS384",
                    (false, Hash::Sha256) => "RS256",
                    (false, _) => "RS384",
                };
                k.verify_jws(alg, &m, trad)
            }
            (TradKey::Ec(_), Trad::Ec(curve, hash)) => {
                let nc = named_curve(curve);
                let point = &public[pk_len + 1..];
                let q = Some((
                    BigUint::from_bytes_be(&point[..nc.len]),
                    BigUint::from_bytes_be(&point[nc.len..]),
                ));
                let body = der::Reader::new(trad).sequence().unwrap();
                let mut rd = der::Reader::new(body);
                let (_, _, rr) = rd.read().unwrap();
                let (_, _, ss) = rd.read().unwrap();
                let (rr, ss) = (BigUint::from_bytes_be(rr), BigUint::from_bytes_be(ss));
                let n = &nc.curve.n;
                let e = BigUint::from_bytes_be(&hash.digest(&m));
                let w = num_bigint_dig::ModInverse::mod_inverse(&ss, n)
                    .and_then(|v| v.to_biguint())
                    .unwrap();
                let u1 = &e * &w % n;
                let u2 = &rr * &w % n;
                let p = nc.curve.add(
                    &nc.curve.mul(&u1, &Some(nc.curve.g.clone())),
                    &nc.curve.mul(&u2, &q),
                );
                p.is_some_and(|(x, _)| x % n == rr)
            }
            (TradKey::Ed(k), Trad::Ed25519) => {
                ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &k.public)
                    .verify(&m, trad)
                    .is_ok()
            }
            (TradKey::Ed(k), Trad::Ed448) => {
                let vk = ed448_goldilocks_plus::VerifyingKey::from_bytes(
                    &k.public.as_slice().try_into().unwrap(),
                )
                .unwrap();
                let sig = ed448_goldilocks_plus::Signature::from_slice(trad).unwrap();
                vk.verify_raw(&sig, &m).is_ok()
            }
            _ => false,
        };
        assert!(ok, "{}: traditional component", def.name);
    }

    #[test]
    fn names_and_oids_resolve() {
        assert_eq!(named("MLDSA44-ED25519-SHA512").unwrap().arc, 2);
        assert_eq!(
            named("2.16.840.1.114027.80.9.1.17").unwrap().name,
            "MLDSA87-ECDSA-P521-SHA512"
        );
        assert_eq!(named("OID.2.16.840.1.114027.80.9.1.0").unwrap().arc, 0);
        assert!(named("2.16.840.1.114027.80.9.1.18").is_none());
        assert!(named("2.16.840.1.114027.80.9.1.01").is_none());
    }

    /// Every composite: BouncyCastle's key re-encodes byte for byte (public key derived from the private one), and
    /// BouncyCastle's signature verifies component by component over this module's `M'`.
    #[test]
    fn bouncycastle_keys_reencode_and_signatures_verify() {
        for def in &DEFS {
            let v = vector(def.name);
            let key = from_pkcs8(def, &v["pkcs8"]);
            assert_eq!(key.pkcs8(), v["pkcs8"], "{}: PKCS#8", def.name);
            assert_eq!(key.spki(), v["spki"], "{}: SPKI", def.name);
            verify(&key, &v["spki"], &v["msg"], &v["sig"]);
            verify(&key, &v["spki"], &v["msg"], &v["sig2"]);
        }
    }

    /// A key keyclaw generates signs as BouncyCastle does (lengths and component verification).
    #[test]
    fn generated_keys_sign() {
        for name in [
            "MLDSA44-Ed25519-SHA512",
            "MLDSA87-Ed448-SHAKE256",
            "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        ] {
            let def = named(name).unwrap();
            let key = CompositeKey::generate(def).unwrap();
            let v = vector(name);
            assert_eq!(key.pkcs8().len(), v["pkcs8"].len());
            assert_eq!(key.spki()[..24], v["spki"][..24]);
            let sig = key.sign(b"payload").unwrap();
            verify(&key, &key.spki(), b"payload", &sig);
        }
    }
}
