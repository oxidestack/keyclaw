//! KEYCLAW: a small ChaCha12 generator, compiled inside this crate so that the dev profile's
//! `[profile.dev.package.falcon-rust] opt-level = 3` covers it. `rand`'s `StdRng` is the instance the other `rand`
//! users in the dependency graph link, built unoptimised in debug builds; Falcon keygen draws tens of millions of
//! words from it.
use std::convert::Infallible;

use rand::rand_core::TryRng;

pub(crate) struct FastRng {
    state: [u32; 16],
    block: [u32; 16],
    index: usize,
}

impl FastRng {
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        let mut state = [0u32; 16];
        state[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for (i, c) in seed.chunks_exact(4).enumerate() {
            state[4 + i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        Self {
            state,
            block: [0; 16],
            index: 16,
        }
    }

    fn refill(&mut self) {
        let mut x = self.state;
        macro_rules! qr {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {
                x[$a] = x[$a].wrapping_add(x[$b]);
                x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
                x[$c] = x[$c].wrapping_add(x[$d]);
                x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
                x[$a] = x[$a].wrapping_add(x[$b]);
                x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
                x[$c] = x[$c].wrapping_add(x[$d]);
                x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
            };
        }
        for _ in 0..6 {
            qr!(0, 4, 8, 12);
            qr!(1, 5, 9, 13);
            qr!(2, 6, 10, 14);
            qr!(3, 7, 11, 15);
            qr!(0, 5, 10, 15);
            qr!(1, 6, 11, 12);
            qr!(2, 7, 8, 13);
            qr!(3, 4, 9, 14);
        }
        for i in 0..16 {
            self.block[i] = x[i].wrapping_add(self.state[i]);
        }
        // 64-bit block counter in words 12 and 13.
        let (lo, carry) = self.state[12].overflowing_add(1);
        self.state[12] = lo;
        self.state[13] = self.state[13].wrapping_add(carry as u32);
        self.index = 0;
    }

    fn word(&mut self) -> u32 {
        if self.index == 16 {
            self.refill();
        }
        let w = self.block[self.index];
        self.index += 1;
        w
    }
}

impl TryRng for FastRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.word())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let lo = self.word() as u64;
        Ok(lo | (self.word() as u64) << 32)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dest.chunks_mut(4) {
            let w = self.word().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        Ok(())
    }
}
