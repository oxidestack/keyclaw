//! BouncyCastle 1.82's `NTRU` key pair generator (the NTRU round 3 KEM), as the test app reaches it through
//! `generate-keys?jwaAlgorithm=EdDSA&crv=NTRU`. NTRU is a KEM: there is no `Signature`.
//!
//! The generator's default parameter set is `ntruhps2048509`. The port follows BouncyCastle's `NTRUOWCPA.keypair`,
//! `NTRUSampling` and `Polynomial` (the reference implementation's `owcpa_keypair`) operation for operation, with
//! Java's 16-bit wrapping `short` arithmetic, including BouncyCastle's own `sampleFixedType`, which reads two bytes
//! of each 15-byte group from other offsets than the reference (`uniformBytes[15 + i * 3]`, `[15 + i * 7]`) and sorts
//! the values as signed integers.

use crate::crypto::{self, der};

/// ntruhps2048509.
const N: usize = 509;
const Q: u16 = 2048;
const LOG_Q: usize = 11;
/// `packDegree`: `n - 1`.
const DEGREE: usize = N - 1;
/// HPS weight: `q / 8 - 2`.
const WEIGHT: usize = Q as usize / 8 - 2;
const SAMPLE_IID_BYTES: usize = N - 1;
const SAMPLE_FIXED_TYPE_BYTES: usize = (30 * (N - 1)).div_ceil(8);
const PACK_TRINARY_BYTES: usize = DEGREE.div_ceil(5);
const PUBLIC_KEY_BYTES: usize = (LOG_Q * DEGREE).div_ceil(8);
const OWCPA_SECRET_KEY_BYTES: usize = 2 * PACK_TRINARY_BYTES + PUBLIC_KEY_BYTES;
const PRF_KEY_BYTES: usize = 32;

/// `BCObjectIdentifiers.ntruhps2048509` (1.3.6.1.4.1.22554.5.5.1).
const OID_NTRUHPS2048509: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xb0, 0x1a, 0x05, 0x05, 0x01,
];

type Poly = [u16; N];

/// `mod3(short)`: the unsigned 16-bit value modulo 3.
fn mod3(a: u16) -> u16 {
    a % 3
}

/// `mod3(byte)`: the low byte, unsigned, modulo 3.
fn mod3_byte(a: u16) -> u16 {
    (a & 0xff) % 3
}

/// `bothNegativeMask`: all ones when both values are negative as `short`s.
fn both_negative(x: u16, y: u16) -> u16 {
    if (x & y) & 0x8000 != 0 { 0xffff } else { 0 }
}

/// `rqMul`: the product in `Z[x]/(x^n - 1)`, wrapping at 16 bits.
fn rq_mul(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0u16; N];
    for (k, out) in r.iter_mut().enumerate() {
        let mut acc = 0u16;
        for i in 1..N - k {
            acc = acc.wrapping_add(a[k + i].wrapping_mul(b[N - i]));
        }
        for i in 0..=k {
            acc = acc.wrapping_add(a[k - i].wrapping_mul(b[i]));
        }
        *out = acc;
    }
    r
}

/// `sqMul`: `rqMul`, then reduction modulo `Phi_n` (`modQPhiN`).
fn sq_mul(a: &Poly, b: &Poly) -> Poly {
    let mut r = rq_mul(a, b);
    let last = r[N - 1];
    for c in r.iter_mut() {
        *c = c.wrapping_sub(last);
    }
    r
}

/// `r2Inv`: the inverse modulo `(2, Phi_n)` (constant-time divstep loop).
fn r2_inv(a: &Poly) -> Poly {
    let (mut f, mut g, mut v, mut w) = ([1u16; N], [0u16; N], [0u16; N], [0u16; N]);
    w[0] = 1;
    for i in 0..N - 1 {
        g[N - 2 - i] = (a[i] ^ a[N - 1]) & 1;
    }
    let mut delta: u16 = 1;
    for _ in 0..2 * (N - 1) - 1 {
        v.copy_within(0..N - 1, 1);
        v[0] = 0;
        let sign = g[0] & f[0];
        let swap = both_negative(delta.wrapping_neg(), g[0].wrapping_neg());
        delta ^= swap & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        for i in 0..N {
            let t = swap & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = swap & (v[i] ^ w[i]);
            v[i] ^= t;
            w[i] ^= t;
        }
        for i in 0..N {
            g[i] ^= sign & f[i];
        }
        for i in 0..N {
            w[i] ^= sign & v[i];
        }
        g.copy_within(1..N, 0);
        g[N - 1] = 0;
    }
    let mut r = [0u16; N];
    for i in 0..N - 1 {
        r[i] = v[N - 2 - i];
    }
    r
}

/// `rqInv`: the inverse modulo `(2, Phi_n)` lifted to `q` by four Newton steps (`r2InvToRqInv`).
fn rq_inv(a: &Poly) -> Poly {
    let ai = r2_inv(a);
    let mut b = [0u16; N];
    for i in 0..N {
        b[i] = a[i].wrapping_neg();
    }
    let mut r = ai;
    for _ in 0..2 {
        let mut c = rq_mul(&r, &b);
        c[0] = c[0].wrapping_add(2);
        let s = rq_mul(&c, &r);
        let mut c = rq_mul(&s, &b);
        c[0] = c[0].wrapping_add(2);
        r = rq_mul(&c, &s);
    }
    r
}

/// `s3Inv`: the inverse modulo `(3, Phi_n)`.
fn s3_inv(a: &Poly) -> Poly {
    let (mut f, mut g, mut v, mut w) = ([1u16; N], [0u16; N], [0u16; N], [0u16; N]);
    w[0] = 1;
    for i in 0..N - 1 {
        g[N - 2 - i] = mod3((a[i] & 3) + 2 * (a[N - 1] & 3));
    }
    let mut delta: u16 = 1;
    for _ in 0..2 * (N - 1) - 1 {
        v.copy_within(0..N - 1, 1);
        v[0] = 0;
        let sign = mod3_byte(2 * g[0] * f[0]);
        let swap = both_negative(delta.wrapping_neg(), g[0].wrapping_neg());
        delta ^= swap & (delta ^ delta.wrapping_neg());
        delta = delta.wrapping_add(1);
        for i in 0..N {
            let t = swap & (f[i] ^ g[i]);
            f[i] ^= t;
            g[i] ^= t;
            let t = swap & (v[i] ^ w[i]);
            v[i] ^= t;
            w[i] ^= t;
        }
        for i in 0..N {
            g[i] = mod3_byte(g[i].wrapping_add(sign.wrapping_mul(f[i])));
        }
        for i in 0..N {
            w[i] = mod3_byte(w[i].wrapping_add(sign.wrapping_mul(v[i])));
        }
        g.copy_within(1..N, 0);
        g[N - 1] = 0;
    }
    let sign = f[0];
    let mut r = [0u16; N];
    for i in 0..N - 1 {
        r[i] = mod3_byte(sign.wrapping_mul(v[N - 2 - i]));
    }
    r
}

/// `z3ToZq`: `{0, 1, 2}` to `{0, 1, q - 1}`.
fn z3_to_zq(a: &mut Poly) {
    for c in a.iter_mut() {
        *c |= (*c >> 1).wrapping_neg() & (Q - 1);
    }
}

/// `s3ToBytes`: five trits per byte.
fn s3_to_bytes(a: &Poly, out: &mut Vec<u8>) {
    let mut i = 0;
    while i + 5 <= DEGREE {
        let c = (a[i] & 0xff)
            + (a[i + 1] & 0xff) * 3
            + (a[i + 2] & 0xff) * 9
            + (a[i + 3] & 0xff) * 27
            + (a[i + 4] & 0xff) * 81;
        out.push(c as u8);
        i += 5;
    }
    if i < DEGREE {
        let mut j = DEGREE - 1;
        let mut c = u32::from(a[j] & 0xff);
        while j > i {
            j -= 1;
            c = c * 3 + u32::from(a[j] & 0xff);
        }
        out.push(c as u8);
    }
}

/// `HPSPolynomial.sqToBytes`: eleven bits per coefficient, little-endian, `packDegree` coefficients.
fn sq_to_bytes(a: &Poly) -> Vec<u8> {
    let mut bits = 0u32;
    let mut used = 0;
    let mut out = Vec::with_capacity(PUBLIC_KEY_BYTES);
    for &c in &a[..DEGREE] {
        bits |= u32::from(c % Q) << used;
        used += LOG_Q;
        while used >= 8 {
            out.push(bits as u8);
            bits >>= 8;
            used -= 8;
        }
    }
    if used > 0 {
        out.push(bits as u8);
    }
    out.resize(PUBLIC_KEY_BYTES, 0);
    out
}

/// `sampleIid`: each byte modulo 3, the last coefficient 0.
fn sample_iid(bytes: &[u8]) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N - 1 {
        r[i] = u16::from(bytes[i]) % 3;
    }
    r
}

/// BouncyCastle's `sampleFixedType`: 30 bits per coefficient (with its two offsets), the low two bits marking
/// `weight / 2` ones and `weight / 2` twos, sorted as Java `int`s.
fn sample_fixed_type(u: &[u8]) -> Poly {
    let b = |i: usize| i32::from(u[i]);
    let mut s = vec![0i32; N - 1];
    let groups = (N - 1) / 4;
    for i in 0..groups {
        s[4 * i] = (b(15 * i) << 2)
            .wrapping_add(b(15 * i + 1) << 10)
            .wrapping_add(b(15 * i + 2) << 18)
            .wrapping_add(b(15 * i + 3).wrapping_shl(26));
        s[4 * i + 1] = ((b(15 + i * 3) & 0xc0) >> 4)
            .wrapping_add(b(15 * i + 4) << 4)
            .wrapping_add(b(15 * i + 5) << 12)
            .wrapping_add(b(15 * i + 6) << 20)
            .wrapping_add(b(15 * i + 7).wrapping_shl(28));
        s[4 * i + 2] = ((b(15 + i * 7) & 0xf0) >> 2)
            .wrapping_add(b(15 * i + 8) << 6)
            .wrapping_add(b(15 * i + 9) << 14)
            .wrapping_add(b(15 * i + 10) << 22)
            .wrapping_add(b(15 * i + 11).wrapping_shl(30));
        s[4 * i + 3] = (b(15 * i + 11) & 0xfc)
            .wrapping_add(b(15 * i + 12) << 8)
            .wrapping_add(b(15 * i + 13) << 16)
            .wrapping_add(b(15 * i + 14).wrapping_shl(24));
    }
    // n - 1 = 508 is a multiple of 4: no partial group.
    for v in &mut s[..WEIGHT / 2] {
        *v |= 1;
    }
    for v in &mut s[WEIGHT / 2..WEIGHT] {
        *v |= 2;
    }
    s.sort_unstable();
    let mut r = [0u16; N];
    for i in 0..N - 1 {
        r[i] = (s[i] & 3) as u16;
    }
    r
}

/// `NTRUOWCPA.keypair(seed)`: the OW-CPA public key and private key (`f`, `f^-1 mod 3`, `h^-1 mod q`).
fn owcpa_keypair(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut f = sample_iid(&seed[..SAMPLE_IID_BYTES]);
    let mut g = sample_fixed_type(&seed[SAMPLE_IID_BYTES..]);
    let finv3 = s3_inv(&f);
    let mut private = Vec::with_capacity(OWCPA_SECRET_KEY_BYTES);
    s3_to_bytes(&f, &mut private);
    s3_to_bytes(&finv3, &mut private);
    z3_to_zq(&mut f);
    z3_to_zq(&mut g);
    for c in g.iter_mut() {
        *c = c.wrapping_mul(3);
    }
    let gf = rq_mul(&g, &f);
    let invgf = rq_inv(&gf);
    let tmp = rq_mul(&invgf, &f);
    let invh = sq_mul(&tmp, &f);
    private.extend(sq_to_bytes(&invh));
    let tmp = rq_mul(&invgf, &g);
    let h = rq_mul(&tmp, &g);
    (sq_to_bytes(&h), private)
}

/// The key's encodings from the generator's random bytes (`sampleFgBytes` of seed, then the PRF key): PKCS#8 v1
/// with the key in an inner OCTET STRING, and the raw public key in the SubjectPublicKeyInfo.
fn encodings(random: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (public, mut private) =
        owcpa_keypair(&random[..SAMPLE_IID_BYTES + SAMPLE_FIXED_TYPE_BYTES]);
    private
        .extend_from_slice(&random[SAMPLE_IID_BYTES + SAMPLE_FIXED_TYPE_BYTES..][..PRF_KEY_BYTES]);
    let algorithm = der::sequence(&[der::oid(OID_NTRUHPS2048509)]);
    (
        super::pkcs8(algorithm.clone(), &der::tlv(0x04, &private)),
        super::spki(algorithm, &public),
    )
}

/// `NTRUKeyPairGenerator.generateKeyPair` at the default parameter set: PKCS#8 and SubjectPublicKeyInfo.
pub(super) fn generate() -> (Vec<u8>, Vec<u8>) {
    encodings(&crypto::random_bytes(
        SAMPLE_IID_BYTES + SAMPLE_FIXED_TYPE_BYTES + PRF_KEY_BYTES,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BouncyCastle's generator fed recorded random bytes: the same bytes make the same key, byte for byte.
    #[test]
    fn reproduces_bouncycastle_from_its_random_bytes() {
        let v = super::super::vector("NTRU-fixed");
        let (pkcs8, spki) = encodings(&v["random"]);
        assert_eq!(spki, v["spki"]);
        assert_eq!(pkcs8, v["pkcs8"]);
    }

    /// `h` and `h^-1` in the private key are inverses modulo `(q, Phi_n)`.
    #[test]
    fn generated_key_is_consistent() {
        let random =
            crypto::random_bytes(SAMPLE_IID_BYTES + SAMPLE_FIXED_TYPE_BYTES + PRF_KEY_BYTES);
        let (public, private) =
            owcpa_keypair(&random[..SAMPLE_IID_BYTES + SAMPLE_FIXED_TYPE_BYTES]);
        let unpack = |bytes: &[u8]| {
            let mut p = [0u16; N];
            for (i, c) in p.iter_mut().take(DEGREE).enumerate() {
                let bit = i * LOG_Q;
                let word = u32::from(bytes[bit / 8])
                    | u32::from(*bytes.get(bit / 8 + 1).unwrap_or(&0)) << 8
                    | u32::from(*bytes.get(bit / 8 + 2).unwrap_or(&0)) << 16;
                *c = ((word >> (bit % 8)) & 0x7ff) as u16;
            }
            p
        };
        let mut h = unpack(&public);
        // Rq0: the last coefficient makes the sum zero.
        h[N - 1] = h[..DEGREE].iter().fold(0u16, |acc, c| acc.wrapping_sub(*c));
        let invh = unpack(&private[2 * PACK_TRINARY_BYTES..]);
        let one = sq_mul(&h, &invh);
        assert_eq!(one[0] % Q, 1);
        assert!(one[1..DEGREE].iter().all(|c| c % Q == 0));
    }
}
