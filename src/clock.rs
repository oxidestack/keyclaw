//! `org.keycloak.common.util.Time`: Keycloak's clock, the system clock plus an offset in seconds. Only the recognised
//! testing provider `testing-timeoffset` (`crate::providers`) moves the offset, exactly as
//! `TimeOffSetRealmResourceProvider` calls `Time.setOffset` inside Keycloak. Everything upstream reads through `Time`
//! (tokens, sessions, events, key expiry, created timestamps) reads here; what upstream reads from
//! `System.currentTimeMillis()` directly (certificate validity dates and serials, log lines, metrics) does not.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static OFFSET: AtomicI32 = AtomicI32::new(0);

/// `InfinispanTestUtil.origTimeService != null`: the old suite's `set-testing-infinispan-time-service` pointed the
/// session caches' `TimeService` at `Time` (offset included); otherwise they run on the system clock.
static CACHE_FOLLOWS_TIME: AtomicBool = AtomicBool::new(false);

/// `System.currentTimeMillis()`.
pub fn system_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `Time.currentTimeMillis()`: `System.currentTimeMillis() + offset * 1000L`.
pub fn current_time_millis() -> i64 {
    millis_at(system_millis(), offset())
}

/// `Time.currentTime()`: `(int) (System.currentTimeMillis() / 1000) + offset`, in seconds. Both operands are Java
/// `int`s, so the sum wraps: under an offset that carries it past 2^31 - 1 (X509DirectGrantTest's 50 years) Keycloak
/// reads, issues and stores a negative time, and so does this.
pub fn current_time() -> i64 {
    seconds_at(system_millis(), offset())
}

/// `Time.currentTime()` at the instant [`current_time_millis`] answered `now_ms`: `(int) (now_ms / 1000)`, the same
/// wrap, so a site that reads the clock once for both units keeps them consistent.
pub fn seconds(now_ms: i64) -> i64 {
    i64::from((now_ms / 1000) as i32)
}

fn millis_at(system_millis: i64, offset: i32) -> i64 {
    system_millis + i64::from(offset) * 1000
}

fn seconds_at(system_millis: i64, offset: i32) -> i64 {
    i64::from(((system_millis / 1000) as i32).wrapping_add(offset))
}

/// `Time.getOffset()`.
pub fn offset() -> i32 {
    OFFSET.load(Ordering::Relaxed)
}

/// `Time.setOffset(offset)`.
pub fn set_offset(offset: i32) {
    OFFSET.store(offset, Ordering::Relaxed);
}

/// Points the session caches' clock at [`current_time_millis`] (`true`) or back at the system clock; answers the
/// previous setting, as `InfinispanTestUtil` checks it before swapping.
pub fn set_cache_follows_time(follows: bool) -> bool {
    CACHE_FOLLOWS_TIME.swap(follows, Ordering::SeqCst)
}

/// Whether the session caches' clock is `Time` (see [`set_cache_follows_time`]).
pub fn cache_follows_time() -> bool {
    CACHE_FOLLOWS_TIME.load(Ordering::SeqCst)
}

/// The session caches' `TimeService.wallClockTime()`: the system clock, or `Time` with its offset once the testing
/// time service is set. Infinispan evicts a session entry by this clock, whatever `Time`'s offset says, so a session
/// stays readable from the cache after an offset move past its expiry unless the testing time service is set.
pub fn cache_time_millis() -> i64 {
    if cache_follows_time() {
        current_time_millis()
    } else {
        system_millis()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The offset itself is process-wide (as `Time`'s static field), so tests here never move it: parallel tests read
    // the clock.
    #[test]
    fn offset_shifts_both_clocks_by_whole_seconds() {
        assert_eq!(millis_at(1_700_000_000_999, 3610), 1_700_003_610_999);
        assert_eq!(seconds_at(1_700_000_000_999, 3610), 1_700_003_610);
        assert_eq!(seconds_at(1_700_000_000_999, -15), 1_699_999_985);
    }

    #[test]
    fn seconds_wrap_as_a_java_int() {
        // X509DirectGrantTest.loginCertificateExpired: 50 years on 2026-12-02 is 3372888766, past i32::MAX.
        let fifty_years = 50 * 365 * 24 * 60 * 60;
        assert_eq!(
            seconds_at(1_796_088_766_000, fifty_years),
            3_372_888_766 - (1 << 32)
        );
        assert_eq!(seconds_at(1_796_088_766_000, fifty_years), -922_078_530);
        // The millisecond clock is a Java long and does not wrap.
        assert_eq!(millis_at(1_796_088_766_000, fifty_years), 3_372_888_766_000);
        assert_eq!(
            seconds(millis_at(1_796_088_766_000, fifty_years)),
            -922_078_530
        );
    }
}
