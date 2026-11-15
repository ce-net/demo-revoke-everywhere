//! One clock for the whole process, and a small random source.
//!
//! All six cells run in one process, so they share one monotonic clock. Unix time is derived from
//! it (`unix_ms = unix time at start + elapsed`), which keeps "when did the owner sign this head"
//! and "when did this cell decide" on the same timeline: timings are exact, not skewed.
use ce_net_proto::Identity;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static BASE: OnceLock<(Instant, u64)> = OnceLock::new();

fn base() -> &'static (Instant, u64) {
    BASE.get_or_init(|| {
        let unix_us = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0);
        (Instant::now(), unix_us)
    })
}

/// Microseconds since the process clock started.
pub fn now_us() -> u64 {
    base().0.elapsed().as_micros() as u64
}

/// Unix time in microseconds on the same timeline as [`now_us`].
pub fn unix_us() -> u64 {
    base().1 + now_us()
}

/// Unix time in milliseconds at process-clock instant `us`.
pub fn unix_ms_at(us: u64) -> u64 {
    (base().1 + us) / 1000
}

/// Unix time in milliseconds on the same timeline as [`now_us`].
pub fn unix_ms() -> u64 {
    unix_us() / 1000
}

/// Convert a unix-ms instant to the process clock (microseconds).
pub fn unix_ms_to_us(ms: u64) -> i64 {
    (ms as i64) * 1000 - base().1 as i64
}

/// xorshift64*, seeded from the OS.
pub struct Rng(u64);

impl Rng {
    pub fn new() -> Rng {
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).expect("os random");
        Rng(u64::from_le_bytes(b) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
}

impl Default for Rng {
    fn default() -> Self {
        Rng::new()
    }
}

/// A fresh Ed25519 identity from OS randomness.
pub fn random_identity() -> Identity {
    let mut s = [0u8; 32];
    getrandom::getrandom(&mut s).expect("os random");
    Identity::from_secret_bytes(&s)
}
