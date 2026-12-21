//! ECDSA over the NIST prime curves P-256, P-384 and P-521, as the JCA `SHA*withECDSA` signatures Keycloak verifies
//! client assertions with (`ES256`, `ES384`, `ES512`), and the EC key pairs the `ecdsa-generated` / `ecdh-generated`
//! key providers generate and store (SunEC's PKCS#8 and X.509 encodings). Arithmetic over `num_bigint_dig::BigUint`, scalar
//! multiplication in Jacobian coordinates; it is not constant-time.

use num_bigint_dig::BigUint;

/// A short Weierstrass curve `y^2 = x^3 - 3x + b` over the prime field `p`, with base point `g` of order `n`.
pub struct Curve {
    pub name: &'static str,
    /// The named curve's OID content bytes.
    pub oid: &'static [u8],
    p: BigUint,
    b: BigUint,
    g: (BigUint, BigUint),
    n: BigUint,
    /// Field element size in bytes (the JWS `r || s` halves).
    pub size: usize,
}

fn hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).expect("curve constant")
}

impl Curve {
    /// The curve of a JWK `crv` name.
    pub fn named(crv: &str) -> Option<&'static Curve> {
        static CURVES: std::sync::OnceLock<[Curve; 3]> = std::sync::OnceLock::new();
        let curves = CURVES.get_or_init(|| {
            [
                Curve {
                    name: "P-256",
                    oid: &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
                    p: hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
                    b: hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
                    g: (
                        hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
                        hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
                    ),
                    n: hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
                    size: 32,
                },
                Curve {
                    name: "P-384",
                    oid: &[0x2b, 0x81, 0x04, 0x00, 0x22],
                    p: hex(
                        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                    ),
                    b: hex(
                        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                    ),
                    g: (
                        hex(
                            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                        ),
                        hex(
                            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                        ),
                    ),
                    n: hex(
                        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                    ),
                    size: 48,
                },
                Curve {
                    name: "P-521",
                    oid: &[0x2b, 0x81, 0x04, 0x00, 0x23],
                    p: (BigUint::from(1u8) << 521usize) - BigUint::from(1u8),
                    b: hex(
                        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                    ),
                    g: (
                        hex(
                            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                        ),
                        hex(
                            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                        ),
                    ),
                    n: hex(
                        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
                    ),
                    size: 66,
                },
            ]
        });
        curves.iter().find(|c| c.name == crv)
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a % &self.p) + &self.p - (b % &self.p)) % &self.p
    }

    fn inv(&self, a: &BigUint, m: &BigUint) -> BigUint {
        a.modpow(&(m - BigUint::from(2u8)), m)
    }

    /// Whether `(x, y)` is a point of the curve.
    pub fn contains(&self, x: &BigUint, y: &BigUint) -> bool {
        if x >= &self.p || y >= &self.p {
            return false;
        }
        let lhs = (y * y) % &self.p;
        let x3 = (x * x % &self.p) * x % &self.p;
        let three_x = (x * BigUint::from(3u8)) % &self.p;
        let rhs = (self.sub(&x3, &three_x) + &self.b) % &self.p;
        lhs == rhs
    }

    fn add(
        &self,
        a: &Option<(BigUint, BigUint)>,
        b: &Option<(BigUint, BigUint)>,
    ) -> Option<(BigUint, BigUint)> {
        let (Some((x1, y1)), Some((x2, y2))) = (a, b) else {
            return a.clone().or_else(|| b.clone());
        };
        let lambda = if x1 == x2 {
            if (y1 + y2) % &self.p == BigUint::from(0u8) {
                return None;
            }
            // Doubling: (3x^2 - 3) / 2y.
            let num = self.sub(&(x1 * x1 * BigUint::from(3u8)), &BigUint::from(3u8));
            num * self.inv(&((y1 * BigUint::from(2u8)) % &self.p), &self.p) % &self.p
        } else {
            self.sub(y2, y1) * self.inv(&self.sub(x2, x1), &self.p) % &self.p
        };
        let x3 = self.sub(&self.sub(&(&lambda * &lambda), x1), x2);
        let y3 = self.sub(&(&lambda * self.sub(x1, &x3)), y1);
        Some((x3, y3))
    }

    /// `k * point` in Jacobian coordinates (`a = -3`), one inversion at the end; `None` is the point at infinity.
    fn mul(&self, k: &BigUint, point: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
        let p = &self.p;
        let zero = BigUint::from(0u8);
        let m = |a: &BigUint, b: &BigUint| (a * b) % p;
        let (x2, y2) = point;
        // (X, Y, Z) with Z = 0 for infinity.
        let mut acc = (zero.clone(), zero.clone(), zero.clone());
        for i in (0..k.bits()).rev() {
            // Doubling (dbl-2001-b).
            if acc.2 != zero {
                let (x, y, z) = &acc;
                let delta = m(z, z);
                let gamma = m(y, y);
                let beta = m(x, &gamma);
                let alpha = m(
                    &(self.sub(x, &delta) * BigUint::from(3u8)),
                    &((x + &delta) % p),
                );
                let x3 = self.sub(&m(&alpha, &alpha), &((&beta * BigUint::from(8u8)) % p));
                let yz = (y + z) % p;
                let z3 = self.sub(&self.sub(&m(&yz, &yz), &gamma), &delta);
                let y3 = self.sub(
                    &m(&alpha, &self.sub(&((&beta * BigUint::from(4u8)) % p), &x3)),
                    &((m(&gamma, &gamma) * BigUint::from(8u8)) % p),
                );
                acc = (x3, y3, z3);
            }
            if (k >> i) & BigUint::from(1u8) == BigUint::from(1u8) {
                if acc.2 == zero {
                    acc = (x2.clone(), y2.clone(), BigUint::from(1u8));
                    continue;
                }
                // Mixed addition with an affine point (madd-2007-bl).
                let (x1, y1, z1) = &acc;
                let z1z1 = m(z1, z1);
                let u2 = m(x2, &z1z1);
                let s2 = m(&m(y2, z1), &z1z1);
                let h = self.sub(&u2, x1);
                let r = (self.sub(&s2, y1) * BigUint::from(2u8)) % p;
                if h == zero {
                    if r == zero {
                        // Same point: double the affine point instead.
                        let doubled = self.add(&Some(point.clone()), &Some(point.clone()));
                        acc = match doubled {
                            Some((x, y)) => (x, y, BigUint::from(1u8)),
                            None => (zero.clone(), zero.clone(), zero.clone()),
                        };
                    } else {
                        acc = (zero.clone(), zero.clone(), zero.clone());
                    }
                    continue;
                }
                let hh = m(&h, &h);
                let ii = (&hh * BigUint::from(4u8)) % p;
                let j = m(&h, &ii);
                let v = m(x1, &ii);
                let x3 = self.sub(&self.sub(&m(&r, &r), &j), &((&v * BigUint::from(2u8)) % p));
                let y3 = self.sub(
                    &m(&r, &self.sub(&v, &x3)),
                    &((m(y1, &j) * BigUint::from(2u8)) % p),
                );
                let zh = (z1 + &h) % p;
                let z3 = self.sub(&self.sub(&m(&zh, &zh), &z1z1), &hh);
                acc = (x3, y3, z3);
            }
        }
        let (x, y, z) = acc;
        if z == zero {
            return None;
        }
        let zi = self.inv(&z, p);
        let zi2 = m(&zi, &zi);
        Some((m(&x, &zi2), m(&y, &m(&zi2, &zi))))
    }

    /// The JCA's hash-to-integer: the leftmost `n.bits()` bits of the digest.
    fn hash_int(&self, digest: &[u8]) -> BigUint {
        let e = BigUint::from_bytes_be(digest);
        let excess = (digest.len() * 8).saturating_sub(self.n.bits());
        e >> excess
    }

    /// Verifies a JWS signature (`r || s`, big-endian, `size` bytes each) over `digest` with the public key
    /// `(x, y)`.
    pub fn verify(&self, x: &BigUint, y: &BigUint, digest: &[u8], signature: &[u8]) -> bool {
        if !signature.len().is_multiple_of(2) || !self.contains(x, y) {
            return false;
        }
        let (r, s) = signature.split_at(signature.len() / 2);
        let (r, s) = (BigUint::from_bytes_be(r), BigUint::from_bytes_be(s));
        let zero = BigUint::from(0u8);
        if r == zero || s == zero || r >= self.n || s >= self.n {
            return false;
        }
        let w = self.inv(&s, &self.n);
        let u1 = self.hash_int(digest) * &w % &self.n;
        let u2 = &r * &w % &self.n;
        let point = self.add(
            &self.mul(&u1, &self.g),
            &self.mul(&u2, &(x.clone(), y.clone())),
        );
        match point {
            Some((px, _)) => px % &self.n == r,
            None => false,
        }
    }

    /// The public point of the private scalar `d`.
    pub fn public_key(&self, d: &BigUint) -> Option<(BigUint, BigUint)> {
        self.mul(d, &self.g)
    }

    /// Signs `digest` with the private scalar `d`, as JWS `r || s`.
    pub fn sign(&self, d: &BigUint, digest: &[u8]) -> Vec<u8> {
        let e = self.hash_int(digest);
        loop {
            let k = BigUint::from_bytes_be(&super::random_bytes(self.size + 8)) % &self.n;
            if k == BigUint::from(0u8) {
                continue;
            }
            let Some((x, _)) = self.mul(&k, &self.g) else {
                continue;
            };
            let r = x % &self.n;
            if r == BigUint::from(0u8) {
                continue;
            }
            let s = self.inv(&k, &self.n) * ((&e + &r * d) % &self.n) % &self.n;
            if s == BigUint::from(0u8) {
                continue;
            }
            let mut out = fixed(&r, self.size);
            out.extend(fixed(&s, self.size));
            return out;
        }
    }
}

/// Big-endian, left-padded to `size` bytes.
pub fn fixed(v: &BigUint, size: usize) -> Vec<u8> {
    let bytes = v.to_bytes_be();
    let mut out = vec![0u8; size.saturating_sub(bytes.len())];
    out.extend(bytes);
    out
}

/// 1.2.840.10045.2.1
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// 1.2.840.10045.4.3.2
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

impl Curve {
    /// The curve of a named-curve OID (content bytes).
    pub fn by_oid(oid: &[u8]) -> Option<&'static Curve> {
        ["P-256", "P-384", "P-521"]
            .iter()
            .filter_map(|n| Curve::named(n))
            .find(|c| c.oid == oid)
    }

    /// The field size in bits (`ECParameterSpec.getCurve().getField().getFieldSize()`).
    pub fn field_bits(&self) -> usize {
        self.p.bits()
    }
}

/// An EC key pair on a named curve.
#[derive(Clone)]
pub struct EcKey {
    pub curve: &'static Curve,
    d: BigUint,
    pub x: BigUint,
    pub y: BigUint,
}

impl std::fmt::Debug for EcKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcKey")
            .field("curve", &self.curve.name)
            .finish_non_exhaustive()
    }
}

/// `SubjectPublicKeyInfo` of a public point.
pub fn spki(curve: &Curve, x: &BigUint, y: &BigUint) -> Vec<u8> {
    use super::der::*;
    let mut point = vec![0x04];
    point.extend(fixed(x, curve.size));
    point.extend(fixed(y, curve.size));
    sequence(&[
        sequence(&[oid(OID_EC_PUBLIC_KEY), oid(curve.oid)]),
        bit_string(&point),
    ])
}

/// The curve and point of an EC `SubjectPublicKeyInfo` (uncompressed point, named curve).
pub fn from_spki(der: &[u8]) -> Option<(&'static Curve, BigUint, BigUint)> {
    use super::der::Reader;
    let body = Reader::new(der).sequence()?;
    let mut fields = Reader::new(body);
    let algorithm = fields.sequence()?;
    let mut alg = Reader::new(algorithm);
    let (t1, _, key_oid) = alg.read()?;
    let (t2, _, curve_oid) = alg.read()?;
    if t1 != 0x06 || t2 != 0x06 || key_oid != OID_EC_PUBLIC_KEY {
        return None;
    }
    let curve = Curve::by_oid(curve_oid)?;
    let (t3, _, bits) = fields.read()?;
    if t3 != 0x03 || bits.len() != 2 + 2 * curve.size || bits[0] != 0 || bits[1] != 0x04 {
        return None;
    }
    let point = &bits[2..];
    let x = BigUint::from_bytes_be(&point[..curve.size]);
    let y = BigUint::from_bytes_be(&point[curve.size..]);
    curve.contains(&x, &y).then_some((curve, x, y))
}

impl EcKey {
    /// `KeyPairGenerator.getInstance("EC")` with `ECGenParameterSpec`: a private scalar uniform in `[1, n-1]`.
    pub fn generate(curve: &'static Curve) -> EcKey {
        loop {
            let one = BigUint::from(1u8);
            let d = BigUint::from_bytes_be(&super::random_bytes(curve.size + 8))
                % (&curve.n - &one)
                + &one;
            if let Some((x, y)) = curve.public_key(&d) {
                return EcKey { curve, d, x, y };
            }
        }
    }

    /// SunEC's `ECPrivateKeyImpl.getEncoded()`: PKCS#8 with the named curve, the inner `ECPrivateKey` holding only
    /// version 1 and the fixed-size scalar.
    pub fn pkcs8_der(&self) -> Vec<u8> {
        use super::der::*;
        let inner = sequence(&[tlv(0x02, &[1]), tlv(0x04, &fixed(&self.d, self.curve.size))]);
        sequence(&[
            tlv(0x02, &[0]),
            sequence(&[oid(OID_EC_PUBLIC_KEY), oid(self.curve.oid)]),
            tlv(0x04, &inner),
        ])
    }

    /// A PKCS#8 EC private key (named curve), with or without the optional parameters and public key inside.
    pub fn from_pkcs8(der: &[u8]) -> Option<EcKey> {
        use super::der::Reader;
        let body = Reader::new(der).sequence()?;
        let mut fields = Reader::new(body);
        let (t, _, version) = fields.read()?;
        if t != 0x02 || version != [0] {
            return None;
        }
        let algorithm = fields.sequence()?;
        let mut alg = Reader::new(algorithm);
        let (_, _, key_oid) = alg.read()?;
        let (t2, _, curve_oid) = alg.read()?;
        if key_oid != OID_EC_PUBLIC_KEY || t2 != 0x06 {
            return None;
        }
        let curve = Curve::by_oid(curve_oid)?;
        let (t3, _, octets) = fields.read()?;
        if t3 != 0x04 {
            return None;
        }
        let inner = Reader::new(octets).sequence()?;
        let mut inner = Reader::new(inner);
        inner.read()?; // version 1
        let (t4, _, scalar) = inner.read()?;
        if t4 != 0x04 {
            return None;
        }
        let d = BigUint::from_bytes_be(scalar);
        if d == BigUint::from(0u8) || d >= curve.n {
            return None;
        }
        let (x, y) = curve.public_key(&d)?;
        Some(EcKey { curve, d, x, y })
    }

    pub fn spki_der(&self) -> Vec<u8> {
        spki(self.curve, &self.x, &self.y)
    }

    /// A JWS signature (`r || s`) over `digest`.
    pub fn sign_jws(&self, digest: &[u8]) -> Vec<u8> {
        self.curve.sign(&self.d, digest)
    }

    /// Verifies a JWS signature (`r || s`) over `digest` with this key's public point.
    pub fn verify_jws(&self, digest: &[u8], signature: &[u8]) -> bool {
        self.curve.verify(&self.x, &self.y, digest, signature)
    }

    /// `KeyAgreement.getInstance("ECDH")` with this private key and the peer's public point `(x, y)`: the shared
    /// point's x coordinate, big-endian at the field size. `None` for a point off this curve or at infinity.
    pub fn ecdh(&self, x: &BigUint, y: &BigUint) -> Option<Vec<u8>> {
        if !self.curve.contains(x, y) {
            return None;
        }
        let (sx, _) = self.curve.mul(&self.d, &(x.clone(), y.clone()))?;
        Some(fixed(&sx, self.curve.size))
    }

    /// `SHA256withECDSA`: the DER `ECDSA-Sig-Value` over `data`.
    pub fn sign_sha256_der(&self, data: &[u8]) -> Vec<u8> {
        use super::der::*;
        let jws = self.sign_jws(&super::sha256(data));
        let (r, s) = jws.split_at(self.curve.size);
        sequence(&[integer_unsigned(r), integer_unsigned(s)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn b(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Signatures made by OpenSSL (Python `cryptography`) over `keycloak-rs`.
    #[test]
    fn verifies_openssl_signatures_on_each_curve() {
        let cases = [
            (
                "P-256",
                sha2::Sha256::digest(b"keycloak-rs").to_vec(),
                "1790fc50e94efb1fcaf75f701442900cbf43ea4bce96ef",
                "ff6f69e81e9565b7af250f0aa4568bd288c1d1090315778f26ef7c17dc4428b2",
                "469131f87dc058fe502f6c84709ba29530e8faab7ee2f1c7f057054948856356",
                "8f977055902a7f5b280a621991e279d4d495433dda9f035df2cb4f8b77c2d9049b4ee945dc4dcb25b52c870a17b441b33e8f97694d25f0f6b194bcc71d05a72b",
            ),
            (
                "P-384",
                sha2::Sha384::digest(b"keycloak-rs").to_vec(),
                "1790fc50e94efb1fcaf75f701442900cbf43ea4bce96ff",
                "515255be731fdc964f5587361e1dff42ab03d3adceb09ee58111802224c14ceee9c4efcecb38ec0d965609ca8ce5342d",
                "f26f3193b8af0e60a1fa0f76f51a2e231eb9b88a72e72b937a561ad0af71226f9ee624d3788d55d5f965448fac28db9a",
                "af8ba6f416facdc80333ba70319263d2f873c2d26903b6f412338252a08059af9724fa3e5df26dffeaed37163b22227ae0c70eccd7cc666c3f71ac555c31e21fa1078f42cbeefbfa2b71662ffc4d6521c59874a303c4f8d3164ef2aaeeee0dad",
            ),
            (
                "P-521",
                sha2::Sha512::digest(b"keycloak-rs").to_vec(),
                "1790fc50e94efb1fcaf75f701442900cbf43ea4bce9711",
                "019d02b21cfa156d6b5e6e302fa68f94c3de80189c18c6108e009324564190f170616ffbcc8069d0b3d2d01c9194201b9231219725ca2fe52376f387dd85d78c3d37",
                "01c359d0ef7ecdf14e67d49f5858754a413ddc50a194bf4c6e95e12f5827be7a24c7ca2675c2d1ff01e7b14cbe622044c5de2fb5e53f6c5dfcd2b07be103afbee3a1",
                "000750699bc5cfcf5f716fbdb94c3cb1a069f75ccd97f1a94a5c606995cac916b702a10b3b2b18085289ea1aea3bf42e54bdd343c5f4149a1e7210d6ae7044cf6d7401856f60f81145f6a0233fedf9456d70b77919b939c6beba735276b501a3258de82d882413cfcb929c91ffaa2b6f8fe5d2d7efb0b7187f65931fc2f999e65085d90d",
            ),
        ];
        for (crv, digest, d, x, y, sig) in cases {
            let curve = Curve::named(crv).unwrap();
            let (x, y) = (BigUint::from_bytes_be(&b(x)), BigUint::from_bytes_be(&b(y)));
            assert!(curve.contains(&x, &y), "{crv}");
            assert!(curve.contains(&curve.g.0, &curve.g.1), "{crv} base point");
            assert_eq!(curve.mul(&curve.n, &curve.g), None, "{crv} order");
            let d = BigUint::from_bytes_be(&b(d));
            assert_eq!(
                curve.public_key(&d),
                Some((x.clone(), y.clone())),
                "{crv} public key"
            );
            let sig = b(sig);
            assert!(curve.verify(&x, &y, &digest, &sig), "{crv}");
            let mut bad = sig.clone();
            bad[3] ^= 1;
            assert!(!curve.verify(&x, &y, &digest, &bad), "{crv} tampered");
            let own = curve.sign(&d, &digest);
            assert_eq!(own.len(), curve.size * 2);
            assert!(curve.verify(&x, &y, &digest, &own), "{crv} own signature");
        }
    }
}
