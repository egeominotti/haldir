use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::actor::canonical_ip;
use crate::canary::{POLYMORPHIC_BAIT_BUCKET_SECS, polymorphic_time_bucket};
use crate::policy::HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS;

use super::anomaly::{RateBucket, needs_eviction, record_rate_bucket_hit};
use super::has_raw_or_encoded_backslash;
use super::script_probe::{
    MAX_SCRIPT_PROBE_HASHES, MAX_SCRIPT_PROBE_IPS, SCRIPT_PROBE_WINDOW_MS, ScriptProbeBucket,
    needs_script_probe_eviction, record_script_probe_hit,
};

/// Proves that ANY 8-byte ASCII path slice containing a raw backslash `'\\'`, single-encoded
/// `"%5c"` / `"%5C"`, or double-encoded `"%255c"` / `"%255C"` (including dot-dot traversal
/// combinations like `"%5c/.."`) is ALWAYS rejected by `is_path_excluded`'s fast-fail guard
/// `has_raw_or_encoded_backslash` before `normalize_path_cow` can collapse `..` segments.
#[kani::proof]
#[kani::unwind(10)]
pub fn prove_is_path_excluded_rejects_backslash_escapes() {
    let buf: [u8; 8] = kani::any();
    let mut has_escape = false;
    let mut i = 0;
    while i < 8 {
        let b = buf[i];
        kani::assume(b < 0x80 && b != b'?' && b != b'#');
        if b == b'\\' {
            has_escape = true;
        }
        if i + 2 < 8
            && b == b'%'
            && buf[i + 1] == b'5'
            && (buf[i + 2] == b'c' || buf[i + 2] == b'C')
        {
            has_escape = true;
        }
        if i + 4 < 8
            && b == b'%'
            && buf[i + 1] == b'2'
            && buf[i + 2] == b'5'
            && buf[i + 3] == b'5'
            && (buf[i + 4] == b'c' || buf[i + 4] == b'C')
        {
            has_escape = true;
        }
        i += 1;
    }
    kani::assume(has_escape);

    if let Ok(path) = std::str::from_utf8(&buf) {
        assert!(has_raw_or_encoded_backslash(path));
    }
}

/// Proves zero panic/overflow in the exact production `AdaptiveRateGuard` sliding-window
/// arithmetic (`record_rate_bucket_hit`), dual-stack IPv4/IPv6 canonicalization, `limit_rpm == 0`
/// no-op/no-track guarantee, and the `MAX_RATE_TRACKED_IPS` capacity bound (`needs_eviction`).
#[kani::proof]
pub fn prove_adaptive_rate_guard_zero_limit_and_no_overflow() {
    let o0: u8 = kani::any();
    let o1: u8 = kani::any();
    let o2: u8 = kani::any();
    let o3: u8 = kani::any();
    let ip_v4 = IpAddr::V4(Ipv4Addr::new(o0, o1, o2, o3));
    let ip_v6_mapped = IpAddr::V6(Ipv6Addr::new(
        0,
        0,
        0,
        0,
        0,
        0xffff,
        u16::from_be_bytes([o0, o1]),
        u16::from_be_bytes([o2, o3]),
    ));
    assert_eq!(canonical_ip(ip_v4), canonical_ip(ip_v6_mapped));

    // Full symbolic verification across bounded 24-bit ms timestamps (>4.6 hours, >279 windows)
    // and 16-bit request counts (avoids 64-bit CBMC SAT divider blowup), paired with exact
    // saturation checks at `u64::MAX` and `u32::MAX` below.
    let raw_t1: u32 = kani::any();
    let raw_t2: u32 = kani::any();
    kani::assume(raw_t1 <= 0x00ff_ffff && raw_t2 <= 0x00ff_ffff);
    let now_ms_1 = u64::from(raw_t1);
    let now_ms_2 = u64::from(raw_t2);
    let limit_rpm = u32::from(kani::any::<u16>());

    let mut zero_bucket = RateBucket::new(now_ms_1);
    assert!(!record_rate_bucket_hit(&mut zero_bucket, now_ms_1, 0));
    assert!(!record_rate_bucket_hit(&mut zero_bucket, now_ms_2, 0));
    assert_eq!(zero_bucket.curr_count, 0);
    assert_eq!(zero_bucket.prev_count, 0);
    assert_eq!(zero_bucket.window_start_ms, now_ms_1);

    let mut bucket = RateBucket {
        window_start_ms: now_ms_1,
        prev_count: u32::from(kani::any::<u16>()),
        curr_count: u32::from(kani::any::<u16>()),
    };
    let hit = record_rate_bucket_hit(&mut bucket, now_ms_2, limit_rpm);
    if limit_rpm == 0 {
        assert!(!hit);
    }

    // Extreme saturation boundaries (`u64::MAX` clock & `u32::MAX` counters) never panic/overflow.
    let mut max_bucket = RateBucket {
        window_start_ms: u64::MAX - 30_000,
        prev_count: u32::MAX,
        curr_count: u32::MAX,
    };
    assert!(record_rate_bucket_hit(&mut max_bucket, u64::MAX, u32::MAX));
    assert!(!record_rate_bucket_hit(&mut max_bucket, u64::MAX, 0));

    let cap: usize = kani::any();
    kani::assume((1..=HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS).contains(&cap));
    let tracked: usize = kani::any();
    kani::assume(tracked <= cap);
    let key_present: bool = kani::any();
    let post_evict = if needs_eviction(tracked, cap, key_present) {
        tracked - 1
    } else {
        tracked
    };
    let next_tracked = if limit_rpm == 0 || key_present {
        tracked
    } else {
        post_evict + 1
    };
    assert!(next_tracked <= cap);
    if limit_rpm == 0 && tracked == 0 {
        assert_eq!(next_tracked, 0);
    }
}

/// Proves that `polymorphic_time_bucket` is monotonically non-decreasing across symbolic
/// timestamp deltas and `u64::MAX` saturation boundaries with zero overflow or panic.
#[kani::proof]
pub fn prove_polymorphic_time_bucket_monotonic_no_overflow() {
    let bucket_ms = POLYMORPHIC_BAIT_BUCKET_SECS * 1000;

    // Symbolic 24-bit ms range (>4.6 hours / >279 buckets) keeps CBMC bit-blasting sub-second.
    let raw1: u32 = kani::any();
    let raw2: u32 = kani::any();
    kani::assume(raw1 <= 0x00ff_ffff && raw2 <= 0x00ff_ffff && raw1 <= raw2);
    let t1 = u64::from(raw1);
    let t2 = u64::from(raw2);

    let b1 = polymorphic_time_bucket(t1);
    let b2 = polymorphic_time_bucket(t2);
    assert!(b1 <= b2);
    if t2 - t1 < bucket_ms {
        assert!(b2 - b1 <= 1);
    }

    // Concrete u64::MAX saturation & boundary checks.
    assert_eq!(polymorphic_time_bucket(0), 0);
    assert_eq!(polymorphic_time_bucket(bucket_ms - 1), 0);
    assert_eq!(polymorphic_time_bucket(bucket_ms), 1);
    assert!(polymorphic_time_bucket(u64::MAX - bucket_ms) <= polymorphic_time_bucket(u64::MAX));
    assert_eq!(
        polymorphic_time_bucket(u64::MAX) - polymorphic_time_bucket(u64::MAX - bucket_ms),
        1
    );
}

/// Proves zero panic/overflow in [`ScriptProbeGuard`]'s distinct-hash probe tracking
/// (`record_script_probe_hit`), `threshold == 0` no-op/no-track guarantee, same-hash
/// deduplication, fixed slot cap (`<= MAX_SCRIPT_PROBE_HASHES`), window expiry reset,
/// and `MAX_SCRIPT_PROBE_IPS` capacity bound (`needs_script_probe_eviction`).
#[kani::proof]
#[kani::unwind(34)]
pub fn prove_script_probe_guard_bounded_no_overflow_and_dedup() {
    let raw_t1: u32 = kani::any();
    let raw_t2: u32 = kani::any();
    kani::assume(raw_t1 <= 0x00ff_ffff && raw_t2 <= 0x00ff_ffff && raw_t1 <= raw_t2);
    let now_1 = u64::from(raw_t1);
    let now_2 = u64::from(raw_t2);
    let threshold = u32::from(kani::any::<u8>());
    let h1 = u64::from(kani::any::<u16>());
    let h2 = u64::from(kani::any::<u16>());

    // 1. threshold == 0 is strictly a no-op.
    let mut zero_bucket = ScriptProbeBucket::new(now_1);
    assert!(!record_script_probe_hit(&mut zero_bucket, h1, now_1, 0));
    assert!(!record_script_probe_hit(&mut zero_bucket, h2, now_2, 0));
    assert_eq!(zero_bucket.count, 0);
    assert_eq!(zero_bucket.window_start_ms, now_1);

    // 2. Duplicate path hash within the same window never increments count.
    let mut dedup_bucket = ScriptProbeBucket::new(now_1);
    let hit1 = record_script_probe_hit(&mut dedup_bucket, h1, now_1, threshold);
    let count_after_1 = dedup_bucket.count;
    let hit2 = record_script_probe_hit(&mut dedup_bucket, h1, now_1, threshold);
    assert_eq!(dedup_bucket.count, count_after_1);
    assert_eq!(hit1, hit2);
    assert!(usize::from(dedup_bucket.count) <= MAX_SCRIPT_PROBE_HASHES);
    if threshold == 0 {
        assert!(!hit1 && count_after_1 == 0);
    } else if threshold >= 2 {
        assert!(!hit1 && count_after_1 == 1);
    }

    // 3. Window expiry resets count cleanly and full 32-slot saturation at u64::MAX never overflows.
    let mut exp_bucket = ScriptProbeBucket::new(now_1);
    let _ = record_script_probe_hit(&mut exp_bucket, h1, now_1, 6);
    let expired_t = now_1.saturating_add(SCRIPT_PROBE_WINDOW_MS);
    assert!(!record_script_probe_hit(&mut exp_bucket, h2, expired_t, 6));
    assert_eq!(exp_bucket.count, 1);

    let mut max_bucket = ScriptProbeBucket::new(u64::MAX - 1_000);
    max_bucket.count = MAX_SCRIPT_PROBE_HASHES as u8;
    let h_max = u64::from(kani::any::<u8>());
    assert!(record_script_probe_hit(&mut max_bucket, h_max, u64::MAX, 6));
    assert!(usize::from(max_bucket.count) <= MAX_SCRIPT_PROBE_HASHES);

    // 4. Capacity bound invariant <= cap <= MAX_SCRIPT_PROBE_IPS.
    let cap: usize = kani::any();
    kani::assume((1..=MAX_SCRIPT_PROBE_IPS).contains(&cap));
    let tracked: usize = kani::any();
    kani::assume(tracked <= cap);
    let key_present: bool = kani::any();
    let post_evict = if needs_script_probe_eviction(tracked, cap, key_present) {
        tracked - 1
    } else {
        tracked
    };
    let next_tracked = if threshold == 0 || key_present {
        tracked
    } else {
        post_evict + 1
    };
    assert!(next_tracked <= cap);
}
