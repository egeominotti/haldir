//! Sharded wrapper over [`haldir_core::AdaptiveRateGuard`] removing global mutex contention
//! across Tokio worker threads while enforcing the configured global tracked-IP memory bound.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use haldir_core::{AdaptiveRateGuard, MAX_RATE_TRACKED_IPS, canonical_ip};

pub(crate) const WAF_SHARDS: usize = 16;

const _: () = assert!(WAF_SHARDS.is_power_of_two());

/// Cache-line padded shard slot eliminating false sharing across high-core-count CPUs.
#[repr(align(64))]
#[derive(Debug)]
pub(crate) struct AlignedShard<T>(pub(crate) Mutex<T>);

impl<T> AlignedShard<T> {
    pub(crate) const fn new(inner: T) -> Self {
        Self(Mutex::new(inner))
    }

    #[inline]
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub(crate) struct ShardedRateGuard {
    shards: [AlignedShard<AdaptiveRateGuard>; WAF_SHARDS],
}

impl Default for ShardedRateGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedRateGuard {
    pub(crate) fn new() -> Self {
        Self::with_capacity(MAX_RATE_TRACKED_IPS)
    }

    pub(crate) fn with_capacity(max_tracked_ips: usize) -> Self {
        let per_shard = (max_tracked_ips / WAF_SHARDS).max(1);
        Self {
            shards: std::array::from_fn(|_| {
                AlignedShard::new(AdaptiveRateGuard::with_max_tracked_ips(per_shard))
            }),
        }
    }

    /// Live-resizes the per-shard capacity (e.g. on `SIGHUP`), never holding two shard locks.
    pub(crate) fn set_max_tracked_ips(&self, max_tracked_ips: usize, now_ms: u64) {
        let per_shard = (max_tracked_ips / WAF_SHARDS).max(1);
        for shard in &self.shards {
            shard.lock().set_max_tracked_ips(per_shard, now_ms);
        }
    }

    #[inline]
    pub(crate) fn check_and_record(&self, ip: IpAddr, now_ms: u64, limit_rpm: u32) -> bool {
        if limit_rpm == 0 {
            return false;
        }
        let key = canonical_ip(ip);
        let idx = ip_shard_index(key);
        self.shards[idx].lock().check_and_record(key, now_ms, limit_rpm)
    }
}

#[inline]
pub(crate) fn ip_shard_index(ip: IpAddr) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    ((h ^ (h >> 32)) as usize) & (WAF_SHARDS - 1)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ipv4_and_v4_mapped_ipv6_share_exact_shard_and_counter() {
        let guard = ShardedRateGuard::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        let v6_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x712a));
        assert_eq!(ip_shard_index(canonical_ip(v4)), ip_shard_index(canonical_ip(v6_mapped)));
        assert!(!guard.check_and_record(v4, 1_000, 2));
        assert!(!guard.check_and_record(v6_mapped, 1_001, 2));
        assert!(guard.check_and_record(v4, 1_002, 2));
    }

    #[test]
    fn high_capacity_rate_guard_tracks_past_legacy_8192_cap_and_resizes_live() {
        let guard = ShardedRateGuard::with_capacity(32_768);
        for i in 0u32..10_000 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert!(!guard.check_and_record(ip, 1_000, 100));
        }
        let tracked: usize = guard.shards.iter().map(|s| s.lock().tracked_ips()).sum();
        assert_eq!(tracked, 10_000);
        guard.set_max_tracked_ips(1_024, 2_000);
        let after: usize = guard.shards.iter().map(|s| s.lock().tracked_ips()).sum();
        assert!(after <= 1_024);
    }
}
