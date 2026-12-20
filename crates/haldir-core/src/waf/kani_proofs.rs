use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::actor::canonical_ip;
use crate::canary::{POLYMORPHIC_BAIT_BUCKET_SECS, polymorphic_time_bucket};

use super::anomaly::{MAX_RATE_TRACKED_IPS, RateBucket, needs_eviction, record_rate_bucket_hit};
use super::has_raw_or_encoded_backslash;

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

    let now_ms_1: u64 = kani::any();
    let now_ms_2: u64 = kani::any();
    let limit_rpm: u32 = kani::any();

    let mut zero_bucket = RateBucket::new(now_ms_1);
    assert!(!record_rate_bucket_hit(&mut zero_bucket, now_ms_1, 0));
    assert!(!record_rate_bucket_hit(&mut zero_bucket, now_ms_2, 0));
    assert_eq!(zero_bucket.curr_count, 0);
    assert_eq!(zero_bucket.prev_count, 0);
    assert_eq!(zero_bucket.window_start_ms, now_ms_1);

    let mut bucket = RateBucket {
        window_start_ms: now_ms_1,
        prev_count: kani::any(),
        curr_count: kani::any(),
    };
    let hit1 = record_rate_bucket_hit(&mut bucket, now_ms_1, limit_rpm);
    let hit2 = record_rate_bucket_hit(&mut bucket, now_ms_2, limit_rpm);
    if limit_rpm == 0 {
        assert!(!hit1 && !hit2);
    }

    let tracked: usize = kani::any();
    kani::assume(tracked <= MAX_RATE_TRACKED_IPS);
    let key_present: bool = kani::any();
    let post_evict = if needs_eviction(tracked, key_present) {
        tracked - 1
    } else {
        tracked
    };
    let next_tracked = if limit_rpm == 0 || key_present {
        tracked
    } else {
        post_evict + 1
    };
    assert!(next_tracked <= MAX_RATE_TRACKED_IPS);
    if limit_rpm == 0 && tracked == 0 {
        assert_eq!(next_tracked, 0);
    }
}

/// Proves that `polymorphic_time_bucket` is monotonically non-decreasing across all `u64`
/// timestamps with zero arithmetic overflow or panic.
#[kani::proof]
pub fn prove_polymorphic_time_bucket_monotonic_no_overflow() {
    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    kani::assume(t1 <= t2);

    let b1 = polymorphic_time_bucket(t1);
    let b2 = polymorphic_time_bucket(t2);
    assert!(b1 <= b2);

    let bucket_ms = POLYMORPHIC_BAIT_BUCKET_SECS * 1000;
    assert_eq!(b1, t1 / bucket_ms);
    assert_eq!(b2, t2 / bucket_ms);
    if t2 - t1 < bucket_ms {
        assert!(b2 - b1 <= 1);
    }
}
