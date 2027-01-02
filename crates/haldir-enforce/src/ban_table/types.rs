use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use super::BanVerdict;

/// Default shard count for per-IP lock-free CoW snapshots in [`super::BanTable`].
pub(super) const BAN_SHARDS: usize = 16;

const _: () = assert!(BAN_SHARDS.is_power_of_two());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuleEntry {
    pub(super) verdict: BanVerdict,
    pub(super) expires_at_ms: u64,
    pub(super) created_at_ms: u64,
}

impl RuleEntry {
    pub(super) const fn is_active(self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }

    pub(super) const fn is_recent(self, window_ms: u64, now_ms: u64) -> bool {
        self.is_active(now_ms) && now_ms < self.created_at_ms.saturating_add(window_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkloadKey {
    pub(super) cluster: String,
    pub(super) namespace: String,
    pub(super) pod: String,
}

impl Hash for WorkloadKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_tuple().hash(state);
    }
}

pub(super) trait WorkloadKeyRef {
    fn as_tuple(&self) -> (&str, &str, &str);
}

impl WorkloadKeyRef for WorkloadKey {
    fn as_tuple(&self) -> (&str, &str, &str) {
        (&self.cluster, &self.namespace, &self.pod)
    }
}

pub(super) struct WorkloadLookup<'a>(pub(super) &'a str, pub(super) &'a str, pub(super) &'a str);

impl WorkloadKeyRef for WorkloadLookup<'_> {
    fn as_tuple(&self) -> (&str, &str, &str) {
        (self.0, self.1, self.2)
    }
}

impl<'a> Borrow<dyn WorkloadKeyRef + 'a> for WorkloadKey {
    fn borrow(&self) -> &(dyn WorkloadKeyRef + 'a) {
        self
    }
}

impl PartialEq for dyn WorkloadKeyRef + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.as_tuple() == other.as_tuple()
    }
}

impl Eq for dyn WorkloadKeyRef + '_ {}

impl Hash for dyn WorkloadKeyRef + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_tuple().hash(state);
    }
}

#[derive(Debug, Clone)]
pub(super) struct GlobalSnapshot {
    pub(super) allowlist: Arc<[IpNet]>,
    pub(super) revoked_credentials: Arc<HashMap<[u8; 32], u64>>,
    pub(super) cidr_rules: Arc<HashMap<IpNet, RuleEntry>>,
    pub(super) feed_rules: Arc<HashMap<IpNet, RuleEntry>>,
    pub(super) workload_rules: Arc<HashMap<WorkloadKey, RuleEntry>>,
    pub(super) unbanned_cidrs: Arc<HashMap<IpNet, u64>>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct IpShardSnapshot {
    pub(super) ip_rules: Arc<HashMap<IpAddr, RuleEntry>>,
    pub(super) session_rules: Arc<HashMap<(IpAddr, [u8; 16]), RuleEntry>>,
    pub(super) unbanned_ips: Arc<HashMap<IpAddr, u64>>,
}

/// Cache-line aligned per-IP shard preventing false sharing under concurrent ban-storms.
#[repr(align(64))]
#[derive(Debug)]
pub(super) struct IpShard {
    pub(super) state: ArcSwap<IpShardSnapshot>,
    pub(super) write_mu: Mutex<u64>,
}

impl IpShard {
    pub(super) fn new() -> Self {
        Self {
            state: ArcSwap::from_pointee(IpShardSnapshot::default()),
            write_mu: Mutex::new(0),
        }
    }
}

#[inline]
pub(super) fn ip_shard_index(canon_ip: IpAddr, mask: usize) -> usize {
    if mask == 0 {
        return 0;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match canon_ip {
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
    ((h ^ (h >> 32)) as usize) & mask
}

/// Returns the canonical IP iff `cmd` mutates per-IP shard state (`ip_rules` / `session_rules`).
#[inline]
pub(super) fn target_shard_ip(cmd: &EnforcementCommand) -> Option<IpAddr> {
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => Some(canonical_ip(*ip)),
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip) | ActorKey::Session { ip, .. }, .. } => {
            Some(canonical_ip(*ip))
        }
        EnforcementAction::DropCidr { .. }
        | EnforcementAction::TarpitCidr { .. }
        | EnforcementAction::TarpitIp { actor: ActorKey::Workload { .. }, .. }
        | EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => None,
    }
}
