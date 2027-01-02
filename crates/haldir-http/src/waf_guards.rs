//! 16-way cache-line-aligned sharded wrappers over `ScriptProbeGuard` and `LoginAttemptGuard`
//! removing global mutex contention under multi-core 404/script-probe and credential-stuffing storms.

use std::net::IpAddr;

use haldir_core::{
    LoginAttemptGuard, LoginPathClass, MAX_LOGIN_TRACKED_IPS, MAX_SCRIPT_PROBE_IPS,
    ScriptProbeGuard, canonical_ip,
};
use ipnet::IpNet;

use crate::rate_guard::{AlignedShard, WAF_SHARDS, ip_shard_index};

const PROBE_PER_SHARD_CAP: usize = MAX_SCRIPT_PROBE_IPS / WAF_SHARDS;
const LOGIN_PER_SHARD_CAP: usize = MAX_LOGIN_TRACKED_IPS / WAF_SHARDS;

const _: () = assert!(PROBE_PER_SHARD_CAP * WAF_SHARDS == MAX_SCRIPT_PROBE_IPS);
const _: () = assert!(LOGIN_PER_SHARD_CAP * WAF_SHARDS == MAX_LOGIN_TRACKED_IPS);

/// 16-shard lock-striped script / 404 probe enumeration guard.
#[derive(Debug)]
pub(crate) struct ShardedScriptProbeGuard {
    shards: [AlignedShard<ScriptProbeGuard>; WAF_SHARDS],
}

impl Default for ShardedScriptProbeGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedScriptProbeGuard {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                AlignedShard::new(ScriptProbeGuard::with_max_tracked_ips(PROBE_PER_SHARD_CAP))
            }),
        }
    }

    #[inline]
    pub(crate) fn check_and_record(
        &self,
        ip: IpAddr,
        path_hash: u64,
        now_ms: u64,
        threshold: u32,
    ) -> bool {
        if threshold == 0 {
            return false;
        }
        let key = canonical_ip(ip);
        let idx = ip_shard_index(key);
        self.shards[idx]
            .lock()
            .check_and_record(key, path_hash, now_ms, threshold)
    }
}

/// 16-shard lock-striped 24-hour credential-submission guard.
#[derive(Debug)]
pub(crate) struct ShardedLoginAttemptGuard {
    shards: [AlignedShard<LoginAttemptGuard>; WAF_SHARDS],
}

impl Default for ShardedLoginAttemptGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedLoginAttemptGuard {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                AlignedShard::new(LoginAttemptGuard::with_max_tracked_ips(LOGIN_PER_SHARD_CAP))
            }),
        }
    }

    #[inline]
    pub(crate) fn record(&self, class: LoginPathClass, ip: IpAddr, now_ms: u64) -> u32 {
        let key = canonical_ip(ip);
        let idx = ip_shard_index(key);
        self.shards[idx].lock().record(class, key, now_ms)
    }

    /// Forgets every tracked client inside `network`. Locks only 1 shard for a host `/32`/`/128`,
    /// or walks shards `0..16` sequentially without ever holding two shard locks at once.
    pub(crate) fn forget(&self, network: IpNet) {
        if network.prefix_len() == network.max_prefix_len() {
            let key = canonical_ip(network.network());
            self.shards[ip_shard_index(key)].lock().forget(IpNet::from(key));
            return;
        }
        for shard in &self.shards {
            shard.lock().forget(network);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn sharded_script_probe_and_login_guards_preserve_v4_mapped_v6_and_forget() {
        let probes = ShardedScriptProbeGuard::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let v6 = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x644d));
        assert!(!probes.check_and_record(v4, 1, 1_000, 2));
        assert!(probes.check_and_record(v6, 2, 1_001, 2));

        let logins = ShardedLoginAttemptGuard::new();
        assert_eq!(logins.record(LoginPathClass::Enforced, v4, 3_600_000), 1);
        assert_eq!(logins.record(LoginPathClass::Enforced, v6, 3_600_001), 2);
        logins.forget("198.51.100.77/32".parse().expect("host"));
        assert_eq!(logins.record(LoginPathClass::Enforced, v4, 3_600_002), 1);
        logins.forget("198.51.100.0/24".parse().expect("net"));
        assert_eq!(logins.record(LoginPathClass::Enforced, v4, 3_600_003), 1);
    }

    #[test]
    fn sharded_guards_handle_16_thread_concurrent_storms() {
        let probes = Arc::new(ShardedScriptProbeGuard::new());
        let logins = Arc::new(ShardedLoginAttemptGuard::new());
        let handles: Vec<_> = (0u8..16)
            .map(|t| {
                let p = Arc::clone(&probes);
                let l = Arc::clone(&logins);
                thread::spawn(move || {
                    for h in 1u8..=64 {
                        let ip = IpAddr::V4(Ipv4Addr::new(100, 64, t, h));
                        assert!(!p.check_and_record(ip, 1, 1_000, 3));
                        assert!(!p.check_and_record(ip, 2, 1_001, 3));
                        assert!(p.check_and_record(ip, 3, 1_002, 3));
                        assert_eq!(l.record(LoginPathClass::Enforced, ip, 3_600_000), 1);
                        assert_eq!(l.record(LoginPathClass::Enforced, ip, 3_600_001), 2);
                    }
                })
            })
            .collect();
        for h in handles { h.join().expect("worker"); }
    }
}
