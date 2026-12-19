//! BouncyCastle 1.82's `LMS` key pair generator and `Signature` (RFC 8554), as the test app reaches them through
//! `generate-keys?jwaAlgorithm=EdDSA&crv=LMS` and `set-oidc-request`.
//!
//! The generator's default is one LMS tree, `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W2`: a random `I` and
//! master secret, the one-time keys derived from them as RFC 8554 Appendix A (BouncyCastle's `SeedDerive`), and the
//! message randomiser `C` derived the same way with `j = 0xfffd`, so a signature is a function of the key and its
//! index. BouncyCastle holds the key as an HSS key of one level and encodes it in its own layout
//! (`HSSPrivateKeyParameters.getEncoded`), which carries the next index: the key is stateful, and each signature
//! moves the encoding on.

use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::crypto::{self, der};

/// `LMS_SHA256_M32_H10`.
const LMS_TYPE: u32 = 6;
/// `LMOTS_SHA256_N32_W2`.
const OTS_TYPE: u32 = 2;
const H: u32 = 10;
const N: usize = 32;
const W: u32 = 2;
/// Hash chains of a W2 one-time signature (RFC 8554 4.1: `u + v`).
const P: usize = 133;
/// The checksum's left shift.
const LS: u32 = 6;
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];
/// `LM_OTS.SEED_RANDOMISER_INDEX` (`~2`) as SeedDerive's 16-bit `j`.
const J_RANDOMISER: u16 = 0xfffd;

/// id-alg-hss-lms-hashsig (1.2.840.113549.1.9.16.3.17).
pub(super) const OID_HSS_LMS: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x11,
];

/// An LMS private key: `I`, the master secret, the next index and the tree (computed once).
pub(super) struct LmsKey {
    i: [u8; 16],
    seed: [u8; N],
    q: Mutex<u32>,
    /// `T[1..2^(h+1)]`, index 0 unused.
    tree: Vec<[u8; N]>,
}

/// `SeedDerive.deriveSeed`: `H(I || u32(q) || u16(j) || 0xff || seed)`.
fn derive(i: &[u8; 16], seed: &[u8; N], q: u32, j: u16) -> [u8; N] {
    Sha256::new()
        .chain_update(i)
        .chain_update(q.to_be_bytes())
        .chain_update(j.to_be_bytes())
        .chain_update([0xff])
        .chain_update(seed)
        .finalize()
        .into()
}

/// `coef(S, i, w)` of RFC 8554 3.1.3.
fn coef(s: &[u8], i: usize) -> u32 {
    let digits_per_byte = 8 / W as usize;
    let shift = W as usize * (!i & (digits_per_byte - 1));
    u32::from((s[i * W as usize / 8] >> shift) & ((1 << W) - 1))
}

/// `Q || Cksm(Q)`.
fn with_checksum(q: &[u8; N]) -> Vec<u8> {
    let max = (1 << W) - 1;
    let sum: u32 = (0..N * 8 / W as usize).map(|i| max - coef(q, i)).sum();
    let mut out = q.to_vec();
    out.extend_from_slice(&((sum << LS) as u16).to_be_bytes());
    out
}

/// Runs the chain of one-time key element `index` from step `from` to `to` (exclusive).
fn chain(i: &[u8; 16], q: u32, index: usize, mut tmp: [u8; N], from: u32, to: u32) -> [u8; N] {
    for j in from..to {
        tmp = Sha256::new()
            .chain_update(i)
            .chain_update(q.to_be_bytes())
            .chain_update((index as u16).to_be_bytes())
            .chain_update([j as u8])
            .chain_update(tmp)
            .finalize()
            .into();
    }
    tmp
}

impl LmsKey {
    /// `LMSKeyPairGenerator.generateKeyPair`: `I` then the master secret from the random source.
    pub(super) fn generate() -> Self {
        let mut i = [0u8; 16];
        i.copy_from_slice(&crypto::random_bytes(16));
        let mut seed = [0u8; N];
        seed.copy_from_slice(&crypto::random_bytes(N));
        Self::from_parts(i, seed, 0)
    }

    fn from_parts(i: [u8; 16], seed: [u8; N], q: u32) -> Self {
        let leaves = 1usize << H;
        let mut tree = vec![[0u8; N]; 2 * leaves];
        // The 1024 one-time public keys (133 chains each, half a million hashes) across one thread per core: on one
        // thread a debug build took 1.4 s at load 35, twice the oracle's key generation.
        let workers = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
        let per = leaves.div_ceil(workers);
        std::thread::scope(|s| {
            for (w, slots) in tree[leaves..].chunks_mut(per).enumerate() {
                s.spawn(move || {
                    for (k, slot) in slots.iter_mut().enumerate() {
                        let leaf = w * per + k;
                        let r = (leaves + leaf) as u32;
                        let k = Self::ots_public(&i, &seed, leaf as u32);
                        *slot = Sha256::new()
                            .chain_update(i)
                            .chain_update(r.to_be_bytes())
                            .chain_update(D_LEAF)
                            .chain_update(k)
                            .finalize()
                            .into();
                    }
                });
            }
        });
        for r in (1..leaves).rev() {
            tree[r] = Sha256::new()
                .chain_update(i)
                .chain_update((r as u32).to_be_bytes())
                .chain_update(D_INTR)
                .chain_update(tree[2 * r])
                .chain_update(tree[2 * r + 1])
                .finalize()
                .into();
        }
        Self {
            i,
            seed,
            q: Mutex::new(q),
            tree,
        }
    }

    /// The LM-OTS public key `K` of leaf `q`.
    fn ots_public(i: &[u8; 16], seed: &[u8; N], q: u32) -> [u8; N] {
        let mut hash = Sha256::new()
            .chain_update(i)
            .chain_update(q.to_be_bytes())
            .chain_update(D_PBLC);
        for index in 0..P {
            let x = derive(i, seed, q, index as u16);
            hash.update(chain(i, q, index, x, 0, (1 << W) - 1));
        }
        hash.finalize().into()
    }

    /// The LMS public key: `u32(type) || u32(otstype) || I || T[1]`.
    fn lms_public(&self) -> Vec<u8> {
        let mut out = LMS_TYPE.to_be_bytes().to_vec();
        out.extend_from_slice(&OTS_TYPE.to_be_bytes());
        out.extend_from_slice(&self.i);
        out.extend_from_slice(&self.tree[1]);
        out
    }

    /// BouncyCastle's HSS public key: `u32(L = 1) || ` the LMS public key.
    fn hss_public(&self) -> Vec<u8> {
        let mut out = 1u32.to_be_bytes().to_vec();
        out.extend(self.lms_public());
        out
    }

    pub(super) fn spki(&self) -> Vec<u8> {
        super::spki(der::sequence(&[der::oid(OID_HSS_LMS)]), &self.hss_public())
    }

    /// `PrivateKeyInfoFactory` for an HSS key: PKCS#8 v2 with `u32(L) || HSSPrivateKeyParameters.getEncoded()` and
    /// the HSS public key as `[1]`. The HSS encoding is version, `L`, the index and its limit (u64), `isShard`, then
    /// the LMS key: version, types, `I`, `q`, `maxQ`, the secret's length and the secret.
    pub(super) fn pkcs8(&self) -> Vec<u8> {
        let q = *self.q.lock().unwrap_or_else(|e| e.into_inner());
        let limit = 1u64 << H;
        let mut key = Vec::new();
        key.extend_from_slice(&1u32.to_be_bytes());
        key.extend_from_slice(&0u32.to_be_bytes());
        key.extend_from_slice(&1u32.to_be_bytes());
        key.extend_from_slice(&u64::from(q).to_be_bytes());
        key.extend_from_slice(&limit.to_be_bytes());
        key.push(0);
        key.extend_from_slice(&0u32.to_be_bytes());
        key.extend_from_slice(&LMS_TYPE.to_be_bytes());
        key.extend_from_slice(&OTS_TYPE.to_be_bytes());
        key.extend_from_slice(&self.i);
        key.extend_from_slice(&q.to_be_bytes());
        key.extend_from_slice(&(limit as u32).to_be_bytes());
        key.extend_from_slice(&(N as u32).to_be_bytes());
        key.extend_from_slice(&self.seed);
        let mut public = vec![0];
        public.extend(self.hss_public());
        der::sequence(&[
            der::tlv(0x02, &[1]),
            der::sequence(&[der::oid(OID_HSS_LMS)]),
            der::tlv(0x04, &der::tlv(0x04, &key)),
            der::tlv(0x81, &public),
        ])
    }

    /// `Signature.getInstance("LMS").sign()`: the HSS signature of one level (`u32(Nspk = 0)`, the LMS signature) at
    /// the next index, which it consumes. `None` once the 1024 one-time keys are used (`ExhaustedPrivateKeyException`).
    pub(super) fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        let q = {
            let mut next = self.q.lock().unwrap_or_else(|e| e.into_inner());
            if *next >= 1 << H {
                return None;
            }
            *next += 1;
            *next - 1
        };
        Some(self.sign_at(q, data))
    }

    fn sign_at(&self, q: u32, data: &[u8]) -> Vec<u8> {
        let i = &self.i;
        let c = derive(i, &self.seed, q, J_RANDOMISER);
        let digest: [u8; N] = Sha256::new()
            .chain_update(i)
            .chain_update(q.to_be_bytes())
            .chain_update(D_MESG)
            .chain_update(c)
            .chain_update(data)
            .finalize()
            .into();
        let digits = with_checksum(&digest);
        let mut out = 0u32.to_be_bytes().to_vec();
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&OTS_TYPE.to_be_bytes());
        out.extend_from_slice(&c);
        for index in 0..P {
            let x = derive(i, &self.seed, q, index as u16);
            out.extend_from_slice(&chain(i, q, index, x, 0, coef(&digits, index)));
        }
        out.extend_from_slice(&LMS_TYPE.to_be_bytes());
        let mut node = (1usize << H) + q as usize;
        for _ in 0..H {
            out.extend_from_slice(&self.tree[node ^ 1]);
            node >>= 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BouncyCastle's key, from the master secret and `I` of its encoding, re-encodes byte for byte, before and after
    /// two signatures, and both signatures are BouncyCastle's own.
    #[test]
    fn bouncycastle_key_and_signatures_reproduce() {
        let v = super::super::vector("LMS");
        let pkcs8 = &v["pkcs8"];
        // The LMS key's `I` and secret sit at fixed offsets of the 189-byte encoding.
        let key_start = pkcs8.len() - 63 - 101;
        let lms = &pkcs8[key_start + 29..];
        let mut i = [0u8; 16];
        i.copy_from_slice(&lms[12..28]);
        let mut seed = [0u8; N];
        seed.copy_from_slice(&lms[40..72]);
        let key = LmsKey::from_parts(i, seed, 0);
        assert_eq!(&key.pkcs8(), pkcs8);
        assert_eq!(key.spki(), v["spki"]);
        assert_eq!(key.sign(&v["msg"]).unwrap(), v["sig"]);
        assert_eq!(key.sign(&v["msg"]).unwrap(), v["sig2"]);
        assert_eq!(key.pkcs8(), v["pkcs8after"]);
    }

    #[test]
    fn exhausted_key_refuses() {
        let key = LmsKey::from_parts([1; 16], [2; N], (1 << H) - 1);
        assert!(key.sign(b"x").is_some());
        assert!(key.sign(b"x").is_none());
    }
}
