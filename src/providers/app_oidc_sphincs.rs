//! SPHINCS+ round 3.1 signing, as BouncyCastle 1.82's `SPHINCSPlus` `Signature` signs: the "simple"
//! SHA2 and SHAKE parameter sets with w = 16.
//!
//! BouncyCastle's round 3.1 engine (`org.bouncycastle.pqc.crypto.sphincsplus`) computes PRF, PRF_msg, F, H, T_l,
//! H_msg, WOTS+ and the hypertree as FIPS 205 does; the one difference is FORS's `message_to_idxs`, which reads the
//! message digest's bits least significant first where FIPS 205's `base_2b` reads them most significant first. The
//! message is signed as is (no FIPS 205 `M'` prefix). No crate exposes FORS with that bit order (slh-dsa keeps its
//! hash suites and FORS crate-private), so the scheme is written out here and checked against slh-dsa with FIPS
//! 205's order and against a 26.5.3 oracle signature with round 3.1's.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// A parameter set: `n`, the hypertree height `h`, its layers `d`, the FORS tree height `a` and tree count `k`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Params {
    pub(super) n: usize,
    pub(super) h: usize,
    pub(super) d: usize,
    pub(super) a: usize,
    pub(super) k: usize,
    /// SHA2 (`true`) or SHAKE.
    pub(super) sha2: bool,
}

impl Params {
    fn hp(&self) -> usize {
        self.h / self.d
    }

    fn len1(&self) -> usize {
        2 * self.n
    }

    fn len(&self) -> usize {
        self.len1() + 3
    }
}

/// How FORS reads its indices from the message digest.
#[derive(Clone, Copy, Debug, PartialEq)]
enum IndexOrder {
    /// SPHINCS+ round 3.1 (BouncyCastle's `SPHINCSPlus`): least significant bit first.
    Round3,
    /// FIPS 205 `base_2b`: most significant bit first.
    #[cfg_attr(not(test), allow(dead_code))]
    Fips205,
}

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_PK: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// The 32-byte address.
#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    fn word(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn layer(&mut self, v: u32) {
        self.word(0, v);
    }
    fn tree(&mut self, v: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&v.to_be_bytes());
    }
    /// Sets the type and clears the words after it.
    fn kind(&mut self, v: u32) {
        self.word(16, v);
        self.0[20..].fill(0);
    }
    fn key_pair(&mut self, v: u32) {
        self.word(20, v);
    }
    fn chain(&mut self, v: u32) {
        self.word(24, v);
    }
    fn hash(&mut self, v: u32) {
        self.word(28, v);
    }
    fn height(&mut self, v: u32) {
        self.word(24, v);
    }
    fn index(&mut self, v: u32) {
        self.word(28, v);
    }
    /// The SHA2 sets' 22-byte compressed form.
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..].copy_from_slice(&self.0[20..]);
        c
    }
}

/// The tweakable hashes, keyed with PK.seed.
struct Hasher {
    p: Params,
    seed: Vec<u8>,
    /// SHA-256 and SHA-512 after the padded PK.seed block, as digests and as raw chaining values.
    sha256: Sha256,
    sha512: Sha512,
    state256: [u32; 8],
    state512: [u64; 8],
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// `parts` concatenated into `block` from `at`; `None` when they overflow it.
fn fill(block: &mut [u8], mut at: usize, parts: &[&[u8]]) -> Option<usize> {
    for part in parts {
        block.get_mut(at..at + part.len())?.copy_from_slice(part);
        at += part.len();
    }
    Some(at)
}

impl Hasher {
    fn new(p: Params, seed: &[u8]) -> Self {
        use sha2::digest::generic_array::GenericArray;
        let mut sha256 = Sha256::new();
        Digest::update(&mut sha256, seed);
        Digest::update(&mut sha256, vec![0; 64 - p.n]);
        let mut sha512 = Sha512::new();
        Digest::update(&mut sha512, seed);
        Digest::update(&mut sha512, vec![0; 128 - p.n]);
        let mut block = [0; 128];
        block[..p.n].copy_from_slice(seed);
        let mut state256 = SHA256_IV;
        sha2::compress256(&mut state256, &[*GenericArray::from_slice(&block[..64])]);
        let mut state512 = SHA512_IV;
        sha2::compress512(&mut state512, &[*GenericArray::from_slice(&block)]);
        Self {
            p,
            seed: seed.to_vec(),
            sha256,
            sha512,
            state256,
            state512,
        }
    }

    /// SHA-256 of the seed block, `head` and `m` when they fit one more block: one compression, none of the digest's
    /// generic code (which a debug build leaves unoptimised).
    fn sha256_fast(&self, head: &[u8], m: &[&[u8]]) -> Option<Vec<u8>> {
        use sha2::digest::generic_array::GenericArray;
        let mut block = [0u8; 64];
        let at = fill(&mut block, 0, &[head])?;
        let len = fill(&mut block, at, m)?;
        if len + 9 > 64 {
            return None;
        }
        block[len] = 0x80;
        block[56..].copy_from_slice(&(((64 + len) as u64) * 8).to_be_bytes());
        let mut state = self.state256;
        sha2::compress256(&mut state, &[*GenericArray::from_slice(&block)]);
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        Some(out[..self.p.n].to_vec())
    }

    fn sha512_fast(&self, head: &[u8], m: &[&[u8]]) -> Option<Vec<u8>> {
        use sha2::digest::generic_array::GenericArray;
        let mut block = [0u8; 128];
        let at = fill(&mut block, 0, &[head])?;
        let len = fill(&mut block, at, m)?;
        if len + 17 > 128 {
            return None;
        }
        block[len] = 0x80;
        block[112..].copy_from_slice(&(((128 + len) as u128) * 8).to_be_bytes());
        let mut state = self.state512;
        sha2::compress512(&mut state, &[*GenericArray::from_slice(&block)]);
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(8).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        Some(out[..self.p.n].to_vec())
    }

    /// SHAKE256(PK.seed || ADRS || `m`) when it fits one rate block (136 bytes): one Keccak-f[1600].
    fn shake_fast(&self, adrs: &Adrs, m: &[&[u8]]) -> Option<Vec<u8>> {
        let mut block = [0u8; 136];
        let at = fill(&mut block, 0, &[&self.seed, &adrs.0])?;
        let len = fill(&mut block, at, m)?;
        if len >= 136 {
            return None;
        }
        block[len] ^= 0x1f;
        block[135] ^= 0x80;
        let mut state = [0u64; 25];
        for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
            let mut word = [0u8; 8];
            word.copy_from_slice(bytes);
            *lane = u64::from_le_bytes(word);
        }
        keccak::f1600(&mut state);
        let mut out = [0u8; 32];
        for (chunk, lane) in out.chunks_exact_mut(8).zip(state) {
            chunk.copy_from_slice(&lane.to_le_bytes());
        }
        Some(out[..self.p.n].to_vec())
    }

    fn shake(&self, parts: &[&[u8]], len: usize) -> Vec<u8> {
        let mut x = Shake256::default();
        for part in parts {
            x.update(part);
        }
        let mut out = vec![0; len];
        x.finalize_xof().read(&mut out);
        out
    }

    /// F and PRF: SHA-256 for every SHA2 set.
    fn f(&self, adrs: &Adrs, m: &[&[u8]]) -> Vec<u8> {
        let n = self.p.n;
        if !self.p.sha2 {
            if let Some(out) = self.shake_fast(adrs, m) {
                return out;
            }
            let mut parts: Vec<&[u8]> = vec![&self.seed, &adrs.0];
            parts.extend_from_slice(m);
            return self.shake(&parts, n);
        }
        let c = adrs.compressed();
        if let Some(out) = self.sha256_fast(&c, m) {
            return out;
        }
        let mut d = self.sha256.clone();
        Digest::update(&mut d, c);
        for part in m {
            Digest::update(&mut d, part);
        }
        d.finalize()[..n].to_vec()
    }

    /// H and T_l: SHA-512 for the SHA2 sets above n = 16.
    fn h(&self, adrs: &Adrs, m: &[&[u8]]) -> Vec<u8> {
        if !self.p.sha2 || self.p.n == 16 {
            return self.f(adrs, m);
        }
        let c = adrs.compressed();
        if let Some(out) = self.sha512_fast(&c, m) {
            return out;
        }
        let mut d = self.sha512.clone();
        Digest::update(&mut d, c);
        for part in m {
            Digest::update(&mut d, part);
        }
        d.finalize()[..self.p.n].to_vec()
    }

    /// H_msg(R, PK.seed, PK.root, M), `out` bytes.
    fn h_msg(&self, r: &[u8], root: &[u8], msg: &[u8], out: usize) -> Vec<u8> {
        if !self.p.sha2 {
            return self.shake(&[r, &self.seed, root, msg], out);
        }
        fn mgf1<D: Digest>(seed: &[u8], len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(len + 64);
            let mut counter = 0u32;
            while out.len() < len {
                let mut d = D::new();
                d.update(seed);
                d.update(counter.to_be_bytes());
                out.extend_from_slice(&d.finalize());
                counter += 1;
            }
            out.truncate(len);
            out
        }
        fn run<D: Digest>(r: &[u8], seed: &[u8], root: &[u8], msg: &[u8], out: usize) -> Vec<u8> {
            let mut d = D::new();
            for part in [r, seed, root, msg] {
                d.update(part);
            }
            let dig = d.finalize();
            mgf1::<D>(&[r, seed, &dig].concat(), out)
        }
        if self.p.n == 16 {
            run::<Sha256>(r, &self.seed, root, msg, out)
        } else {
            run::<Sha512>(r, &self.seed, root, msg, out)
        }
    }

    /// F iterated `steps` times on `x` under `adrs` (a WOTS_HASH address with its chain set), hash addresses
    /// `start..start + steps`. The one-block input is built once and only the hash address and the chaining value
    /// change per step: no allocation per hash, so even a debug build spends its time in the optimised compression
    /// functions (WOTS+ chains are nearly all of a signature's hashes).
    fn chain(&self, x: &[u8], start: u32, steps: u32, adrs: &Adrs) -> Vec<u8> {
        use sha2::digest::generic_array::GenericArray;
        let n = self.p.n;
        let mut v = [0u8; 32];
        v[..n].copy_from_slice(x);
        if self.p.sha2 {
            // compressed ADRS (22 bytes, the hash address last) || x, padded: 22 + n + 9 <= 64.
            let len = 22 + n;
            let mut block = [0u8; 64];
            block[..22].copy_from_slice(&adrs.compressed());
            block[len] = 0x80;
            block[56..].copy_from_slice(&(((64 + len) as u64) * 8).to_be_bytes());
            for j in start..start + steps {
                block[18..22].copy_from_slice(&j.to_be_bytes());
                block[22..len].copy_from_slice(&v[..n]);
                let mut state = self.state256;
                sha2::compress256(&mut state, &[*GenericArray::from_slice(&block)]);
                for w in 0..n / 4 {
                    v[4 * w..4 * w + 4].copy_from_slice(&state[w].to_be_bytes());
                }
            }
        } else {
            // PK.seed || ADRS || x in one SHAKE256 rate block: 2n + 32 <= 96 < 136.
            let len = 2 * n + 32;
            let mut block = [0u8; 136];
            block[..n].copy_from_slice(&self.seed);
            block[n..n + 32].copy_from_slice(&adrs.0);
            block[len] ^= 0x1f;
            block[135] ^= 0x80;
            for j in start..start + steps {
                block[n + 28..n + 32].copy_from_slice(&j.to_be_bytes());
                block[n + 32..len].copy_from_slice(&v[..n]);
                let mut state = [0u64; 25];
                for (l, lane) in state.iter_mut().take(17).enumerate() {
                    let mut word = [0u8; 8];
                    word.copy_from_slice(&block[8 * l..8 * l + 8]);
                    *lane = u64::from_le_bytes(word);
                }
                keccak::f1600(&mut state);
                for l in 0..n / 8 {
                    v[8 * l..8 * l + 8].copy_from_slice(&state[l].to_le_bytes());
                }
            }
        }
        v[..n].to_vec()
    }

    /// PRF_msg(SK.prf, opt_rand, M).
    fn prf_msg(&self, prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
        let n = self.p.n;
        if !self.p.sha2 {
            return self.shake(&[prf, opt_rand, msg], n);
        }
        fn run<M: Mac + hmac::digest::KeyInit>(prf: &[u8], opt_rand: &[u8], msg: &[u8]) -> Vec<u8> {
            let mut mac =
                <M as hmac::digest::KeyInit>::new_from_slice(prf).expect("HMAC takes any key");
            mac.update(opt_rand);
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        let mut out = if n == 16 {
            run::<Hmac<Sha256>>(prf, opt_rand, msg)
        } else {
            run::<Hmac<Sha512>>(prf, opt_rand, msg)
        };
        out.truncate(n);
        out
    }
}

/// The signing state: hashes plus SK.seed.
struct Signer<'a> {
    p: Params,
    hs: Hasher,
    sk_seed: &'a [u8],
}

/// A subtree whose root a key or signature needs: node `i` at height `z` of an XMSS tree (`adrs`: its layer and tree
/// set) or of FORS (`adrs`: a FORS_TREE address with its key pair set).
#[derive(Clone, Copy)]
struct Subtree {
    fors: bool,
    adrs: Adrs,
    i: u32,
    z: u32,
}

/// Heights of the subtrees one worker computes at a time: an XMSS leaf is a WOTS+ public key (`len` chains of 16
/// hashes), a FORS leaf two hashes, so both chunks are a few thousand hashes.
const XMSS_CHUNK: u32 = 2;
const FORS_CHUNK: u32 = 6;

impl Subtree {
    fn chunk(&self) -> u32 {
        self.z.min(if self.fors { FORS_CHUNK } else { XMSS_CHUNK })
    }

    /// The subtrees of chunk height under this one, in index order.
    fn chunks(&self) -> impl Iterator<Item = Subtree> + '_ {
        let (c, shift) = (self.chunk(), self.z - self.chunk());
        (0..1u32 << shift).map(move |m| Subtree {
            i: (self.i << shift) + m,
            z: c,
            ..*self
        })
    }
}

impl Signer<'_> {
    fn prf(&self, adrs: &Adrs) -> Vec<u8> {
        self.hs.f(adrs, &[self.sk_seed])
    }

    /// The WOTS+ secret of chain `i` under `adrs` (a WOTS_HASH address with its key pair set).
    fn wots_sk(&self, adrs: &Adrs, i: u32) -> Vec<u8> {
        let mut sk_adrs = *adrs;
        sk_adrs.kind(WOTS_PRF);
        sk_adrs.0[20..24].copy_from_slice(&adrs.0[20..24]);
        sk_adrs.chain(i);
        self.prf(&sk_adrs)
    }

    fn wots_pk(&self, adrs: &Adrs, tips: &[Vec<u8>]) -> Vec<u8> {
        let mut pk_adrs = *adrs;
        pk_adrs.kind(WOTS_PK);
        pk_adrs.0[20..24].copy_from_slice(&adrs.0[20..24]);
        let parts: Vec<&[u8]> = tips.iter().map(Vec::as_slice).collect();
        self.hs.h(&pk_adrs, &parts)
    }

    fn wots_pk_gen(&self, adrs: &Adrs) -> Vec<u8> {
        let tips: Vec<Vec<u8>> = (0..self.p.len() as u32)
            .map(|i| {
                let mut a = *adrs;
                a.chain(i);
                self.hs.chain(&self.wots_sk(adrs, i), 0, 15, &a)
            })
            .collect();
        self.wots_pk(adrs, &tips)
    }

    /// The base-16 digits of `m` followed by those of its checksum.
    fn wots_digits(&self, m: &[u8]) -> Vec<u32> {
        let mut digits: Vec<u32> = m
            .iter()
            .flat_map(|b| [u32::from(b >> 4), u32::from(b & 15)])
            .collect();
        let csum: u32 = digits.iter().map(|d| 15 - d).sum::<u32>() << 4;
        let c = csum.to_be_bytes();
        digits.extend([
            u32::from(c[2] >> 4),
            u32::from(c[2] & 15),
            u32::from(c[3] >> 4),
        ]);
        digits
    }

    fn wots_sign(&self, m: &[u8], adrs: &Adrs) -> Vec<u8> {
        let mut sig = Vec::with_capacity(self.p.len() * self.p.n);
        for (i, d) in self.wots_digits(m).into_iter().enumerate() {
            let mut a = *adrs;
            a.chain(i as u32);
            sig.extend(self.hs.chain(&self.wots_sk(adrs, i as u32), 0, d, &a));
        }
        sig
    }

    fn wots_pk_from_sig(&self, sig: &[u8], m: &[u8], adrs: &Adrs) -> Vec<u8> {
        let n = self.p.n;
        let tips: Vec<Vec<u8>> = self
            .wots_digits(m)
            .into_iter()
            .enumerate()
            .map(|(i, d)| {
                let mut a = *adrs;
                a.chain(i as u32);
                self.hs.chain(&sig[i * n..(i + 1) * n], d, 15 - d, &a)
            })
            .collect();
        self.wots_pk(adrs, &tips)
    }

    /// XMSS node `i` at height `z` of the tree `adrs` names (layer and tree set), on this thread.
    fn xmss_node(&self, i: u32, z: u32, adrs: &Adrs) -> Vec<u8> {
        let mut a = *adrs;
        if z == 0 {
            a.kind(WOTS_HASH);
            a.key_pair(i);
            return self.wots_pk_gen(&a);
        }
        let left = self.xmss_node(2 * i, z - 1, adrs);
        let right = self.xmss_node(2 * i + 1, z - 1, adrs);
        self.xmss_parent(&left, &right, i, z, adrs)
    }

    fn xmss_parent(&self, left: &[u8], right: &[u8], i: u32, z: u32, adrs: &Adrs) -> Vec<u8> {
        let mut a = *adrs;
        a.kind(TREE);
        a.height(z);
        a.index(i);
        self.hs.h(&a, &[left, right])
    }

    /// FORS node `i` at height `z` (`adrs`: a FORS_TREE address with its key pair set), on this thread.
    fn fors_node(&self, i: u32, z: u32, adrs: &Adrs) -> Vec<u8> {
        if z == 0 {
            return self.fors_leaf(i, adrs).1;
        }
        let left = self.fors_node(2 * i, z - 1, adrs);
        let right = self.fors_node(2 * i + 1, z - 1, adrs);
        self.fors_parent(&left, &right, i, z, adrs)
    }

    fn fors_parent(&self, left: &[u8], right: &[u8], i: u32, z: u32, adrs: &Adrs) -> Vec<u8> {
        let mut a = *adrs;
        a.height(z);
        a.index(i);
        self.hs.h(&a, &[left, right])
    }

    /// FORS secret `i` and its leaf.
    fn fors_leaf(&self, i: u32, adrs: &Adrs) -> (Vec<u8>, Vec<u8>) {
        let mut s = *adrs;
        s.kind(FORS_PRF);
        s.0[20..24].copy_from_slice(&adrs.0[20..24]);
        s.index(i);
        let sk = self.prf(&s);
        let mut a = *adrs;
        a.height(0);
        a.index(i);
        let leaf = self.hs.f(&a, &[&sk]);
        (sk, leaf)
    }

    fn subtree(&self, t: &Subtree) -> Vec<u8> {
        if t.fors {
            self.fors_node(t.i, t.z, &t.adrs)
        } else {
            self.xmss_node(t.i, t.z, &t.adrs)
        }
    }

    /// The roots of `trees`. Every tree is cut into chunks ([`XMSS_CHUNK`], [`FORS_CHUNK`]) that one thread per core
    /// takes off a shared counter; the few levels above the chunks are hashed here. All of a signature's trees are
    /// known from its message digest before any is signed (only the cheap WOTS+ signatures chain the layers), so the
    /// whole hypertree and FORS run at once: the slow (`s`) sets take seconds of hashing, and the test app's callers
    /// wait on the answer within a step timeout.
    fn roots(&self, trees: &[Subtree]) -> Vec<Vec<u8>> {
        let chunks: Vec<Subtree> = trees.iter().flat_map(Subtree::chunks).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(chunks.len())
            .max(1);
        let mut done: Vec<Vec<u8>> = vec![Vec::new(); chunks.len()];
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    s.spawn(|| {
                        let mut out = Vec::new();
                        loop {
                            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(chunk) = chunks.get(k) else {
                                return out;
                            };
                            out.push((k, self.subtree(chunk)));
                        }
                    })
                })
                .collect();
            for handle in handles {
                for (k, root) in handle.join().expect("SPHINCS+ worker") {
                    done[k] = root;
                }
            }
        });
        let mut done = done.into_iter();
        trees
            .iter()
            .map(|t| {
                let c = t.chunk();
                let mut level: Vec<Vec<u8>> = done.by_ref().take(1 << (t.z - c)).collect();
                for z in c + 1..=t.z {
                    let first = t.i << (t.z - z);
                    level = level
                        .chunks_exact(2)
                        .zip(first..)
                        .map(|(pair, i)| {
                            if t.fors {
                                self.fors_parent(&pair[0], &pair[1], i, z, &t.adrs)
                            } else {
                                self.xmss_parent(&pair[0], &pair[1], i, z, &t.adrs)
                            }
                        })
                        .collect();
                }
                level.pop().expect("a subtree has a root")
            })
            .collect()
    }
}

/// `k` indices of `a` bits from `md`.
fn fors_indices(md: &[u8], k: usize, a: usize, order: IndexOrder) -> Vec<u32> {
    let bit = |o: usize| match order {
        IndexOrder::Round3 => u32::from(md[o >> 3] >> (o & 7)) & 1,
        IndexOrder::Fips205 => u32::from(md[o >> 3] >> (7 - (o & 7))) & 1,
    };
    (0..k)
        .map(|i| {
            (0..a).fold(0, |acc, j| match order {
                IndexOrder::Round3 => acc | bit(i * a + j) << j,
                IndexOrder::Fips205 => acc << 1 | bit(i * a + j),
            })
        })
        .collect()
}

/// PK.root of the key `SK.seed`, `PK.seed` name: the root of the top layer's XMSS tree (FIPS 205 `slh_keygen_internal`).
pub(super) fn public_root(p: Params, sk_seed: &[u8], pk_seed: &[u8]) -> Vec<u8> {
    let signer = Signer {
        p,
        hs: Hasher::new(p, pk_seed),
        sk_seed,
    };
    let mut adrs = Adrs::default();
    adrs.layer(p.d as u32 - 1);
    let top = Subtree {
        fors: false,
        adrs,
        i: 0,
        z: p.hp() as u32,
    };
    signer.roots(&[top]).pop().expect("one root")
}

/// BouncyCastle's `SPHINCSPlus` signature of `msg` with `sk = SK.seed || SK.prf || PK.seed || PK.root`. Keycloak's
/// signer calls `Signature.initSign(key)` without a `SecureRandom`, so BouncyCastle's `SPHINCSPlusSigner` takes
/// PK.seed as `opt_rand`: the signature is deterministic (two `set-oidc-request` calls on 26.5.3 sign identically).
pub(super) fn sign(p: Params, sk: &[u8], msg: &[u8]) -> Vec<u8> {
    sign_randomised(p, sk, msg, &sk[2 * p.n..3 * p.n], IndexOrder::Round3)
}

/// FIPS 205 `slh_sign_internal` of `msg` (the already built `M'`) with `sk = SK.seed || SK.prf || PK.seed || PK.root`
/// and randomiser `opt_rand`: slh-dsa's signature byte for byte (`fips_order_matches_slh_dsa`), with the hypertree and
/// FORS computed across threads instead of slh-dsa's single-threaded loop.
pub(super) fn sign_fips205(p: Params, sk: &[u8], msg: &[u8], opt_rand: &[u8]) -> Vec<u8> {
    sign_randomised(p, sk, msg, opt_rand, IndexOrder::Fips205)
}

/// Signs `msg` with `sk` and randomiser `opt_rand`, FORS reading its indices in `order`.
fn sign_randomised(
    p: Params,
    sk: &[u8],
    msg: &[u8],
    opt_rand: &[u8],
    order: IndexOrder,
) -> Vec<u8> {
    let n = p.n;
    let hs = Hasher::new(p, &sk[2 * n..3 * n]);
    let r = hs.prf_msg(&sk[n..2 * n], opt_rand, msg);
    sign_with_r(p, sk, msg, &r, order)
}

/// The signature with randomness `R` given: everything after `R` is deterministic.
fn sign_with_r(p: Params, sk: &[u8], msg: &[u8], r: &[u8], order: IndexOrder) -> Vec<u8> {
    let n = p.n;
    let signer = Signer {
        p,
        hs: Hasher::new(p, &sk[2 * n..3 * n]),
        sk_seed: &sk[..n],
    };
    let hp = p.hp();
    let md_len = (p.k * p.a).div_ceil(8);
    let tree_bits = p.h - hp;
    let (tree_len, leaf_len) = (tree_bits.div_ceil(8), hp.div_ceil(8));
    let digest = signer
        .hs
        .h_msg(r, &sk[3 * n..4 * n], msg, md_len + tree_len + leaf_len);
    let be = |b: &[u8]| b.iter().fold(0u64, |acc, &x| acc << 8 | u64::from(x));
    let mut idx_tree = be(&digest[md_len..md_len + tree_len]);
    if tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }
    let idx_leaf = be(&digest[md_len + tree_len..]) as u32 & ((1u32 << hp) - 1);

    let mut fors_adrs = Adrs::default();
    fors_adrs.tree(idx_tree);
    fors_adrs.kind(FORS_TREE);
    fors_adrs.key_pair(idx_leaf);
    let idxs = fors_indices(&digest[..md_len], p.k, p.a, order);

    // Every layer's tree and leaf: layer 0 signs FORS's key with the digest's leaf, each layer above the root below
    // with the next bits of the tree index.
    let mut layers = Vec::with_capacity(p.d);
    let (mut tree, mut leaf) = (idx_tree, idx_leaf);
    for layer in 0..p.d as u32 {
        let mut a = Adrs::default();
        a.layer(layer);
        a.tree(tree);
        layers.push((a, leaf));
        leaf = (tree & ((1 << hp) - 1)) as u32;
        tree >>= hp;
    }

    // Every authentication path's siblings at once: FORS's (tree t's leaf base + idx) and each layer's.
    let fors_leaf = |t: usize, idx: u32| t as u32 * (1u32 << p.a) + idx;
    let mut trees = Vec::with_capacity(p.k * p.a + p.d * hp);
    for (t, &idx) in idxs.iter().enumerate() {
        for j in 0..p.a as u32 {
            trees.push(Subtree {
                fors: true,
                adrs: fors_adrs,
                i: (fors_leaf(t, idx) >> j) ^ 1,
                z: j,
            });
        }
    }
    for &(adrs, leaf) in &layers {
        for j in 0..hp as u32 {
            trees.push(Subtree {
                fors: false,
                adrs,
                i: (leaf >> j) ^ 1,
                z: j,
            });
        }
    }
    let mut siblings = signer.roots(&trees).into_iter();

    let mut sig = r.to_vec();
    let mut fors_roots = Vec::with_capacity(p.k);
    for (t, &idx) in idxs.iter().enumerate() {
        let leaf = fors_leaf(t, idx);
        let (secret, mut node) = signer.fors_leaf(leaf, &fors_adrs);
        sig.extend(secret);
        for j in 0..p.a as u32 {
            let sibling = siblings.next().expect("a FORS sibling");
            node = if (idx >> j) & 1 == 0 {
                signer.fors_parent(&node, &sibling, leaf >> (j + 1), j + 1, &fors_adrs)
            } else {
                signer.fors_parent(&sibling, &node, leaf >> (j + 1), j + 1, &fors_adrs)
            };
            sig.extend(sibling);
        }
        fors_roots.push(node);
    }
    let mut pk_adrs = fors_adrs;
    pk_adrs.kind(FORS_PK);
    pk_adrs.0[20..24].copy_from_slice(&fors_adrs.0[20..24]);
    let parts: Vec<&[u8]> = fors_roots.iter().map(Vec::as_slice).collect();
    let mut root = signer.hs.h(&pk_adrs, &parts);

    for &(adrs, leaf) in &layers {
        let mut a = adrs;
        a.kind(WOTS_HASH);
        a.key_pair(leaf);
        sig.extend(signer.wots_sign(&root, &a));
        let wots = &sig[sig.len() - p.len() * n..];
        let mut node = signer.wots_pk_from_sig(wots, &root, &a);
        for j in 0..hp as u32 {
            let sibling = siblings.next().expect("an XMSS sibling");
            node = if (leaf >> j) & 1 == 0 {
                signer.xmss_parent(&node, &sibling, leaf >> (j + 1), j + 1, &adrs)
            } else {
                signer.xmss_parent(&sibling, &node, leaf >> (j + 1), j + 1, &adrs)
            };
            sig.extend(sibling);
        }
        root = node;
    }
    sig
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The threaded root is slh-dsa's PK.root, for sets with and without threading (height 9 splits three levels).
    #[test]
    fn public_root_matches_slh_dsa() {
        fn check<P: slh_dsa::ParameterSet>(p: Params) {
            let s = seeds(p.n);
            let key = slh_dsa::SigningKey::<P>::slh_keygen_internal(
                &s[..p.n],
                &s[p.n..2 * p.n],
                &s[2 * p.n..],
            );
            let sk = key.to_vec();
            assert_eq!(
                public_root(p, &s[..p.n], &s[2 * p.n..]),
                sk[3 * p.n..],
                "{p:?}"
            );
        }
        check::<slh_dsa::Sha2_128f>(SHA2_128F);
        check::<slh_dsa::Shake128f>(SHAKE_128F);
        check::<slh_dsa::Sha2_128s>(Params {
            n: 16,
            h: 63,
            d: 7,
            a: 12,
            k: 14,
            sha2: true,
        });
    }

    const SHA2_128F: Params = Params {
        n: 16,
        h: 66,
        d: 22,
        a: 6,
        k: 33,
        sha2: true,
    };
    const SHA2_192F: Params = Params {
        n: 24,
        h: 66,
        d: 22,
        a: 8,
        k: 33,
        sha2: true,
    };
    const SHAKE_128F: Params = Params {
        n: 16,
        h: 66,
        d: 22,
        a: 6,
        k: 33,
        sha2: false,
    };

    fn seeds(n: usize) -> Vec<u8> {
        (0..3 * n as u8).collect()
    }

    /// With FIPS 205's index order the scheme is SLH-DSA's internal signing: byte for byte slh-dsa's.
    #[test]
    fn fips_order_matches_slh_dsa() {
        fn check<P: slh_dsa::ParameterSet>(p: Params) {
            let s = seeds(p.n);
            let key = slh_dsa::SigningKey::<P>::slh_keygen_internal(
                &s[..p.n],
                &s[p.n..2 * p.n],
                &s[2 * p.n..],
            );
            let sk = key.to_vec();
            let rand = vec![0x5a; p.n];
            let want = key.slh_sign_internal(&[b"message"], Some(&rand)).to_vec();
            let got = sign_randomised(p, &sk, b"message", &rand, IndexOrder::Fips205);
            assert_eq!(got.len(), want.len());
            assert!(got == want, "{p:?}");
        }
        check::<slh_dsa::Sha2_128f>(SHA2_128F);
        check::<slh_dsa::Sha2_192f>(SHA2_192F);
        check::<slh_dsa::Shake128f>(SHAKE_128F);
    }

    /// A request object 26.5.3 signed (`generate-keys?jwaAlgorithm=EdDSA&crv=<crv>`, `set-oidc-request`): from its key
    /// alone the round 3.1 order reproduces the oracle's signature, `R` included (compared by SHA-256).
    #[test]
    fn round3_order_reproduces_oracle_signatures() {
        const MSG: &[u8] =
            b"eyJhbGciOiJFZERTQSIsImtpZCIgOiAiayJ9.eyJyZXNwb25zZV90eXBlIjoiY29kZSIsImNsaWVudF9pZCI6ImMifQ";
        let check = |p: Params, sk: &str, r: &str, sha: &str| {
            let sk = hex::decode(sk).unwrap();
            let sig = sign(p, &sk, MSG);
            assert_eq!(hex::encode(&sig[..p.n]), r, "{p:?}");
            assert_eq!(hex::encode(Sha256::digest(&sig)), sha, "{p:?}");
            if p.n == 16 {
                let fips = sign_with_r(p, &sk, MSG, &sig[..p.n], IndexOrder::Fips205);
                assert_ne!(fips, sig);
            }
        };
        // 1.3.9999.6.4.13 (SHA2-128F).
        check(
            SHA2_128F,
            "d0c325884027fafaba5bf51a8a85faab5e961709c4141e1d6567aae08d9d90e10bbbd326c9057701567c8aaf41ae904e93f28f83317731eaf162047d9fba1952",
            "017b9564b50f373220a9b5bdcfab01e6",
            "2385fe3a03fc3e441ca877f86116a698fbbccf16da37f3593deaf3135781d4e7",
        );
        // 1.3.9999.6.7.13 (SHAKE-128F).
        check(
            SHAKE_128F,
            "76aa5a3003e23d79a585e7b25fc100cd9ab1880b087971eac11568b397bdb5a34c2acf69f337c7f29c3b2b7edc14a99aa3596442861eb438a5d48c3ee00c7331",
            "a22d39da5ffe617de3a3c1ac87c1c8f5",
            "259bb77aca4fd6489d62ab327cd9632c90de4f96923f447c016aac1c6d3c3df6",
        );
        // SPHINCSPLUS (SHA2-256S).
        check(
            Params {
                n: 32,
                h: 64,
                d: 8,
                a: 14,
                k: 22,
                sha2: true,
            },
            "fdc83407ca1b13dbe14838cc7b5e88543e9cc6d1cc050ce67f243bb1f963c265b7f0901f4dede650e2e2fa770633972a0b83764b7bd0296a9e6f03020c2dec4425cee1aa5f2fb6d4b8a40eb1e623c0b4725b778c5a6b9e167ac672422c11745577f2c696a0e21eeec76e59f1610bd2fc097c8c213feccdb623d5131646581d0a",
            "929b1249ce914dea97ca87da7e8abed303954e3ef3ce2a546296bc4a5bd954b0",
            "035a067f4facbde7510a15cf459d8c2e545ce6da4d5232fcc8dc5b84b0a4ddd7",
        );
    }

    #[test]
    fn round3_reads_index_bits_least_significant_first() {
        assert_eq!(
            fors_indices(&[0b0000_0001, 0], 2, 6, IndexOrder::Round3),
            [1, 0]
        );
        assert_eq!(
            fors_indices(&[0b0000_0001, 0], 2, 6, IndexOrder::Fips205),
            [0, 16]
        );
        assert_eq!(
            fors_indices(&[0b1000_0000, 0], 2, 6, IndexOrder::Fips205),
            [32, 0]
        );
        assert_eq!(
            fors_indices(&[0b1100_0000, 0b1], 2, 6, IndexOrder::Round3),
            [0, 7]
        );
    }
}
