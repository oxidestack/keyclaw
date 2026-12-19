//! `BlacklistPasswordPolicyProviderFactory.FileBasedPasswordBlacklist`: a named list file under the
//! blacklists folder loaded into a Guava `BloomFilter` (`Funnels.stringFunnel(UTF_8)`, `MURMUR128_MITZ_64`) sized
//! for the file's line count and the configured false-positive probability. Lines and checked passwords are
//! lower-cased; a hit is a "might contain", so a false positive refuses a password that is not listed, as upstream.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

/// `BlacklistPasswordPolicyProviderFactory.DEFAULT_FALSE_POSITIVE_PROBABILITY`.
pub const DEFAULT_FALSE_POSITIVE_PROBABILITY: f64 = 0.0001;

/// `MurmurHash3_x64_128` with seed 0 (Guava `Hashing.murmur3_128()`): `(h1, h2)`.
fn murmur3_x64_128(data: &[u8]) -> (u64, u64) {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;
    let fmix = |mut k: u64| {
        k ^= k >> 33;
        k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
        k ^= k >> 33;
        k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        k ^ (k >> 33)
    };
    let (mut h1, mut h2) = (0u64, 0u64);
    let mut blocks = data.chunks_exact(16);
    for b in &mut blocks {
        let mut k1 = u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]));
        let mut k2 = u64::from_le_bytes(b[8..].try_into().unwrap_or([0; 8]));
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }
    let tail = blocks.remainder();
    let (mut k1, mut k2) = (0u64, 0u64);
    for (i, &b) in tail.iter().enumerate() {
        if i < 8 {
            k1 |= u64::from(b) << (8 * i);
        } else {
            k2 |= u64::from(b) << (8 * (i - 8));
        }
    }
    if tail.len() > 8 {
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    }
    if !tail.is_empty() {
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    }
    h1 ^= data.len() as u64;
    h2 ^= data.len() as u64;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    (h1, h2)
}

/// Guava's `BloomFilter<String>` with `MURMUR128_MITZ_64`.
pub struct Bloom {
    bits: Vec<u64>,
    hashes: u32,
}

impl Bloom {
    /// `BloomFilter.create(funnel, expectedInsertions, fpp)`.
    pub fn new(expected_insertions: u64, fpp: f64) -> Self {
        let n = expected_insertions.max(1);
        let p = if fpp == 0.0 { f64::from_bits(1) } else { fpp };
        let ln2 = std::f64::consts::LN_2;
        let num_bits = (-(n as f64) * p.ln() / (ln2 * ln2)) as i64;
        let hashes = ((num_bits as f64 / n as f64 * ln2).round() as i64).max(1) as u32;
        let longs = ((num_bits.max(1) as u64).div_ceil(64)).max(1) as usize;
        Bloom {
            bits: vec![0; longs],
            hashes,
        }
    }

    fn indexes(&self, s: &str) -> impl Iterator<Item = usize> + use<> {
        let (h1, h2) = murmur3_x64_128(s.as_bytes());
        let size = self.bits.len() as u64 * 64;
        let mut combined = h1;
        (0..self.hashes).map(move |_| {
            let i = ((combined & i64::MAX as u64) % size) as usize;
            combined = combined.wrapping_add(h2);
            i
        })
    }

    pub fn put(&mut self, s: &str) {
        for i in self.indexes(s).collect::<Vec<_>>() {
            self.bits[i / 64] |= 1 << (i % 64);
        }
    }

    pub fn might_contain(&self, s: &str) -> bool {
        self.indexes(s)
            .all(|i| self.bits[i / 64] & (1 << (i % 64)) != 0)
    }
}

/// `FileBasedPasswordBlacklist`.
pub struct Blacklist {
    filter: Bloom,
}

impl Blacklist {
    /// `contains(password.toLowerCase())`.
    pub fn contains(&self, password: &str) -> bool {
        self.filter.might_contain(&password.to_lowercase())
    }
}

/// `BufferedReader.lines()`: split at `\n`, `\r` and `\r\n`; a trailing terminator adds no empty line.
fn lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\n' => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            b'\r' => {
                out.push(&text[start..i]);
                if b.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < b.len() {
        out.push(&text[start..]);
    }
    out
}

/// Loads the list file `path` for `fpp`: `Err` carries the failure text (an unreadable or non-UTF-8 file).
pub fn load(path: &Path, fpp: f64) -> Result<Blacklist, String> {
    let bytes = std::fs::read(path).map_err(|e| {
        format!(
            "Loading blacklist failed: Could not load password blacklist path={}: {e}",
            path.display()
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        format!(
            "Loading blacklist failed: Could not load password blacklist path={}",
            path.display()
        )
    })?;
    let all = lines(&text);
    let mut filter = Bloom::new(all.len() as u64, fpp);
    for l in all {
        filter.put(&l.to_lowercase());
    }
    Ok(Blacklist { filter })
}

/// The loaded lists by name (`blacklistRegistry`: one load per name for the life of the process).
pub fn resolve(dir: &Path, name: &str, fpp: f64) -> Result<Arc<Blacklist>, String> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, Arc<Blacklist>>>> = OnceLock::new();
    let mut reg = REGISTRY
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(b) = reg.get(name) {
        return Ok(b.clone());
    }
    let b = Arc::new(load(&dir.join(name), fpp)?);
    reg.insert(name.to_owned(), b.clone());
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur_reference_vector() {
        // MurmurHash3_x64_128("hello", seed 0) printed as the hex of h1 then h2.
        let (h1, h2) = murmur3_x64_128(b"hello");
        assert_eq!((h1, h2), (0xcbd8_a7b3_41bd_9b02, 0x5b1e_906a_48ae_1d19));
    }

    #[test]
    fn lines_follow_buffered_reader() {
        assert_eq!(lines("a\r\nb\rc\n\nd"), vec!["a", "b", "c", "", "d"]);
        assert_eq!(lines("a\n"), vec!["a"]);
        assert!(lines("").is_empty());
    }

    #[test]
    fn sizing_matches_guava() {
        // BloomFilter.create(funnel, 3, 0.0001): optimalNumOfBits = 57, 13 hashes, one long.
        let b = Bloom::new(3, 0.0001);
        assert_eq!((b.bits.len(), b.hashes), (1, 13));
    }
}
