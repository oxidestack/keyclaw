//! RSA key pair generation after the JDK's `RSAKeyPairGenerator.generateKeyPair` (SunRsaSign, the provider behind
//! `KeyUtils.generateRsaKeyPair` and `KeycloakModelUtils.generateKeyPairCertificate`), with its primes found the way
//! `BigInteger.probablePrime` finds a large one (`largePrime`): a random start, a sieve of small primes over a window
//! of odd numbers after it (`BitSieve`), and a primality test of each survivor in order.
//!
//! The `rsa` crate's own generator (`PrivateKey::new`, Go's `crypto/rand.Prime`) sieves each candidate by the odd
//! primes up to 53 only and so runs a modular exponentiation on about 200 composites per 2048-bit prime; at 4096 bits
//! that took 2-19 s per key even optimised, and a SAML client create
//! generates one. A sieve up to `BitSieve`'s bound leaves about 80.
//!
//! The generated key is random either way, so nothing here is wire-visible; what is kept from the JDK is what makes a
//! key well-formed: primes of half the modulus length whose product has exactly the requested length, `e` coprime to
//! `p - 1` and `q - 1`, `|p - q| > 2^(lp - 100)`, `d = e^-1 mod lcm(p - 1, q - 1)` and `d > 2^lp`.

use num_bigint_dig::BigUint;
use num_bigint_dig::prime::{probably_prime_lucas, probably_prime_miller_rabin};
use rsa::PrivateKey;
use rsa::traits::PrivateKeyParts;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// `RSAKeyGenParameterSpec.F4`, the public exponent `KeyPairGenerator.initialize(keysize)` uses.
const F4: u32 = 65537;

/// `BitSieve.smallSieve`'s range: it holds the odd numbers below `150 * 64 * 2`, and its primes sieve the search window.
const SMALL_SIEVE_LIMIT: u32 = 150 * 64 * 2;

/// The odd primes below [`SMALL_SIEVE_LIMIT`].
fn small_primes() -> &'static [u32] {
    static PRIMES: OnceLock<Vec<u32>> = OnceLock::new();
    PRIMES.get_or_init(|| {
        let n = SMALL_SIEVE_LIMIT as usize;
        let mut composite = vec![false; n];
        let mut primes = Vec::new();
        for i in (3..n).step_by(2) {
            if !composite[i] {
                primes.push(i as u32);
                for m in (i * i..n).step_by(2 * i) {
                    composite[m] = true;
                }
            }
        }
        primes
    })
}

/// `BigInteger.primeToCertainty(DEFAULT_PRIME_CERTAINTY)` for a number of 1536 bits or more: two Miller-Rabin rounds
/// (one random base, then base 2) and the Lucas test, which together are Baillie-PSW and one more round.
fn is_probable_prime(n: &BigUint) -> bool {
    probably_prime_miller_rabin(n, 2, true) && probably_prime_lucas(n)
}

/// A random `bits`-bit number with its top two bits set (so the product of two has exactly `2 * bits` bits, which the
/// JDK reaches by retrying) and its lowest bit clear, the base `largePrime` sieves after.
fn random_start(bits: usize) -> BigUint {
    let bytes_len = bits.div_ceil(8);
    let mut bytes = super::random_bytes(bytes_len);
    let top = bits - (bytes_len - 1) * 8;
    let mask = if top == 8 { 0xff } else { (1u8 << top) - 1 };
    bytes[0] &= mask;
    if top >= 2 {
        bytes[0] |= 0b11 << (top - 2);
    } else {
        bytes[0] |= 1;
        bytes[1] |= 0x80;
    }
    bytes[bytes_len - 1] &= 0xfe;
    BigUint::from_bytes_be(&bytes)
}

/// `n mod p` for a small `p`.
fn residue(n: &BigUint, p: u32) -> u32 {
    (n % p)
        .to_bytes_le()
        .iter()
        .rev()
        .fold(0, |r, b| (r << 8) | u32::from(*b))
}

/// `BigInteger.largePrime(bits, certainty, rnd)`: windows of `getPrimeSearchLen(bits)` odd numbers after a random
/// even start, each sieved by the small primes (`new BitSieve(base, searchLen)`) and its survivors tested in order
/// (`BitSieve.retrieve`); the next window follows the last, and a fresh start replaces one that outgrew `bits`.
///
/// Large primes (1024 bits and up, where one search takes 0.1-5 s unoptimised or under load) are searched by
/// several threads at once, each from its own random start, and the first prime found wins: the
/// search time is geometric-like, so the minimum of `k` of them is about `k` times shorter. The result is as random
/// as one search's.
fn probable_prime(bits: usize) -> BigUint {
    let threads = if bits >= 1024 {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(4)
    } else {
        1
    };
    if threads == 1 {
        return search_prime(bits, &AtomicBool::new(false)).expect("not stopped");
    }
    let stop = AtomicBool::new(false);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let tx = tx.clone();
            let stop = &stop;
            scope.spawn(move || {
                if let Some(prime) = search_prime(bits, stop) {
                    stop.store(true, Ordering::Relaxed);
                    let _ = tx.send(prime);
                }
            });
        }
        drop(tx);
        rx.recv().expect("a search finished")
    })
}

/// One sequential search of [`probable_prime`]; `None` once `stop` is set by a thread that found one.
fn search_prime(bits: usize, stop: &AtomicBool) -> Option<BigUint> {
    let search_len = (bits / 20 * 64).max(64);
    let primes = small_primes();
    let mut base = random_start(bits);
    loop {
        // Bit i stands for base + 1 + 2i.
        let mut sieve = vec![false; search_len];
        for &p in primes {
            let r = residue(&base, p);
            // The first i with base + 1 + 2i == 0 (mod p): 2i == -(base + 1) (mod p), 2's inverse being (p + 1) / 2.
            let minus = (p - (r + 1) % p) % p;
            let mut i = (u64::from(minus) * u64::from(p.div_ceil(2)) % u64::from(p)) as usize;
            while i < search_len {
                sieve[i] = true;
                i += p as usize;
            }
        }
        for (i, _) in sieve.iter().enumerate().filter(|(_, c)| !**c) {
            let candidate = &base + BigUint::from(2 * i as u64 + 1);
            if candidate.bits() != bits {
                break;
            }
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if is_probable_prime(&candidate) {
                return Some(candidate);
            }
        }
        base += BigUint::from(2 * search_len as u64);
        if base.bits() != bits {
            base = random_start(bits);
        }
    }
}

/// `RSAKeyPairGenerator.generateKeyPair` with `e = F4`: `lp = (bits + 1) / 2`, `lq = bits - lp`, primes retried
/// until `e` is coprime to `p - 1` and `q - 1` and `|p - q| > 2^(lp - 100)`, then `createKeyPair` (`d` mod
/// `lcm(p - 1, q - 1)`, refused unless `d > 2^lp`). Sizes whose primes are too small for the sieve go to the `rsa`
/// crate's generator.
pub fn generate_rsa(bits: usize) -> rsa::Result<PrivateKey> {
    let lp = bits.div_ceil(2);
    let lq = bits - lp;
    if lq < 128 {
        return PrivateKey::new(&mut rand_0_10::rngs::SysRng, bits);
    }
    let e = BigUint::from(F4);
    let one = BigUint::from(1u8);
    let coprime = |prime: &BigUint| (prime - &one) % &e != BigUint::from(0u8);
    loop {
        let p = loop {
            let p = probable_prime(lp);
            if coprime(&p) {
                break p;
            }
        };
        let min_diff = BigUint::from(1u8) << lp.saturating_sub(100);
        let q = loop {
            let q = probable_prime(lq);
            let diff = if p > q { &p - &q } else { &q - &p };
            if coprime(&q) && diff > min_diff {
                break q;
            }
        };
        if (&p * &q).bits() != bits {
            continue;
        }
        let Ok(key) = PrivateKey::from_p_q(
            super::boxed_uint(&p),
            super::boxed_uint(&q),
            super::boxed_uint(&e),
        ) else {
            continue;
        };
        if key.d().bit_width() as usize > lp {
            return Ok(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    #[test]
    fn small_primes_are_the_odd_primes_below_the_bit_sieves_range() {
        let primes = small_primes();
        assert_eq!(&primes[..6], &[3, 5, 7, 11, 13, 17]);
        assert_eq!((primes.len(), primes.last()), (2175, Some(&19183)));
        assert!(primes.iter().all(|&p| p < SMALL_SIEVE_LIMIT));
    }

    #[test]
    fn probable_primes_have_the_requested_length_and_pass_the_full_test() {
        for bits in [256, 512] {
            let p = probable_prime(bits);
            assert_eq!(p.bits(), bits);
            assert!(num_bigint_dig::prime::probably_prime(&p, 20));
        }
    }

    #[test]
    fn generated_keys_are_valid_and_of_the_requested_size() {
        for bits in [1024, 2048] {
            let key = generate_rsa(bits).unwrap();
            assert_eq!(key.n().bit_width() as usize, bits);
            assert_eq!(crate::crypto::big_uint(key.e()), BigUint::from(F4));
            key.validate().unwrap();
            let [p, q] = key.primes() else {
                panic!("two primes")
            };
            assert_eq!(p.bit_width() as usize, bits / 2);
            assert_eq!(q.bit_width() as usize, bits / 2);
            assert!(key.d().bit_width() as usize > bits / 2);
        }
    }
}
