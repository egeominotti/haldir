use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use super::BanVerdict;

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
pub(super) struct BanSnapshot {
    pub(super) allowlist: Arc<[IpNet]>,
    pub(super) revoked_credentials: Arc<HashMap<[u8; 32], u64>>,
    pub(super) ip_rules: Arc<HashMap<IpAddr, RuleEntry>>,
    pub(super) cidr_rules: Arc<HashMap<IpNet, RuleEntry>>,
    pub(super) session_rules: Arc<HashMap<(IpAddr, [u8; 16]), RuleEntry>>,
    pub(super) workload_rules: Arc<HashMap<WorkloadKey, RuleEntry>>,
    pub(super) unbanned_ips: Arc<HashMap<IpAddr, u64>>,
    pub(super) unbanned_cidrs: Arc<HashMap<IpNet, u64>>,
}
