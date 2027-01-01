//! Sharded wrapper over [`haldir_core::AdaptiveRateGuard`] removing global mutex contention
//! across Tokio worker threads while enforcing the exact [`MAX_RATE_TRACKED_IPS`] memory bound.

use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use haldir_core::{AdaptiveRateGuard, MAX_RATE_TRACKED_IPS, canonical_ip};

const SHARDS: usize = 16;
const PER_SHARD_CAP: usize = MAX_RATE_TRACKED_IPS / SHARDS;

const _: () = assert!(SHARDS.is_power_of_two() && PER_SHARD_CAP * SHARDS == MAX_RATE_TRACKED_IPS);

#[derive(Debug)]
pub(crate) struct ShardedRateGuard {
    shards: [Mutex<AdaptiveRateGuard>; SHARDS],
}

impl Default for ShardedRateGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedRateGuard {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(AdaptiveRateGuard::with_max_tracked_ips(PER_SHARD_CAP))
            }),
        }
    }

    #[inline]
    pub(crate) fn check_and_record(&self, ip: IpAddr, now_ms: u64, limit_rpm: u32) -> bool {
        if limit_rpm == 0 {
            return false;
        }
        let key = canonical_ip(ip);
        let idx = shard_index(key);
        self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_and_record(key, now_ms, limit_rpm)
    }
}

#[inline]
fn shard_index(ip: IpAddr) -> usize {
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
    ((h ^ (h >> 32)) as usize) & (SHARDS - 1)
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
        assert_eq!(shard_index(canonical_ip(v4)), shard_index(canonical_ip(v6_mapped)));
        assert!(!guard.check_and_record(v4, 1_000, 2));
        assert!(!guard.check_and_record(v6_mapped, 1_001, 2));
        assert!(guard.check_and_record(v4, 1_002, 2));
    }
}
