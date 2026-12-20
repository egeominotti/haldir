use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use crate::{EnforceError, Enforcer};

mod apply;
mod ops;

pub use ops::ActiveBanInfo;
pub(crate) use apply::{canonicalize_net, is_allowlisted};
use apply::{apply_to_snapshot, prune_expired};

/// Default hard cap on tracked rules per table (`ip_rules`, `session_rules`, `workload_rules`).
pub const DEFAULT_MAX_BAN_ENTRIES: usize = 65_536;
const PRUNE_INTERVAL: u64 = 256;

/// Fast-path enforcement verdict returned by [`BanTable::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanVerdict {
    Allow,
    Drop,
    Tarpit,
}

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
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct WorkloadKey {
    pub(super) cluster: String,
    pub(super) namespace: String,
    pub(super) pod: String,
}

#[derive(Debug, Clone)]
pub(super) struct BanSnapshot {
    pub(super) allowlist: Arc<[IpNet]>,
    pub(super) revoked_credentials: Arc<HashMap<[u8; 32], u64>>,
    pub(super) ip_rules: Arc<HashMap<IpAddr, RuleEntry>>,
    pub(super) session_rules: Arc<HashMap<(IpAddr, [u8; 16]), RuleEntry>>,
    pub(super) workload_rules: Arc<HashMap<WorkloadKey, RuleEntry>>,
}

/// Lock-free enforcement state table backed by [`ArcSwap`] for O(1) hot-path reads.
///
/// Guarantees:
/// - `allowlist_cidrs` (after IPv4-mapped IPv6 canonicalization) ALWAYS takes precedence
///   over blocks, tarpits, workload isolation, and revoked credentials.
/// - `RevokeCredential` blocks matching `token_hash` from ANY non-allowlisted IP.
/// - Mid-epoch `TarpitIp` replaces an earlier `DropIp` for the same IP or session.
/// - Expired entries (`now_ms >= expires_at_ms`) return [`BanVerdict::Allow`].
#[derive(Debug)]
pub struct BanTable {
    state: ArcSwap<BanSnapshot>,
    write_mu: Mutex<u64>,
    max_entries: usize,
}

impl BanTable {
    /// Creates an empty [`BanTable`] enforcing `allowlist` precedence and the default entry cap.
    pub fn new(allowlist: Vec<IpNet>) -> Self {
        Self::with_max_entries(allowlist, DEFAULT_MAX_BAN_ENTRIES)
    }

    /// Creates an empty [`BanTable`] with an explicit hard entry cap (clamped to >= 1) on
    /// `ip_rules`, `session_rules`, and `workload_rules`. Active `revoked_credentials` are never
    /// evicted by this cap.
    pub fn with_max_entries(allowlist: Vec<IpNet>, max_entries: usize) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let snapshot = BanSnapshot {
            allowlist: Arc::from(normalized),
            revoked_credentials: Arc::new(HashMap::new()),
            ip_rules: Arc::new(HashMap::new()),
            session_rules: Arc::new(HashMap::new()),
            workload_rules: Arc::new(HashMap::new()),
        };
        Self {
            state: ArcSwap::from_pointee(snapshot),
            write_mu: Mutex::new(0),
            max_entries: max_entries.max(1),
        }
    }

    /// Evaluates the active enforcement verdict for `actor` and optional `credential_hash`.
    ///
    /// Checks the allowlist FIRST before any credential revocation, session rule, workload
    /// isolation rule, or IP rule.
    pub fn check(
        &self,
        actor: &ActorKey,
        credential_hash: Option<[u8; 32]>,
        now_ms: u64,
    ) -> BanVerdict {
        let snapshot = self.state.load();

        if let Some(ip) = actor.ip()
            && is_allowlisted(&snapshot.allowlist, ip)
        {
            return BanVerdict::Allow;
        }

        if let Some(hash) = credential_hash
            && let Some(&expires_at_ms) = snapshot.revoked_credentials.get(&hash)
            && now_ms < expires_at_ms
        {
            return BanVerdict::Drop;
        }

        match actor {
            ActorKey::Ip(ip) => {
                let canon = canonical_ip(*ip);
                active_verdict(snapshot.ip_rules.get(&canon), now_ms).unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Session { ip, fingerprint } => {
                let canon = canonical_ip(*ip);
                if let Some(verdict) =
                    active_verdict(snapshot.session_rules.get(&(canon, *fingerprint)), now_ms)
                {
                    return verdict;
                }
                active_verdict(snapshot.ip_rules.get(&canon), now_ms).unwrap_or(BanVerdict::Allow)
            }
            ActorKey::Workload {
                cluster,
                namespace,
                pod,
                pod_ip,
            } => {
                let key = WorkloadKey {
                    cluster: cluster.clone(),
                    namespace: namespace.clone(),
                    pod: pod.clone(),
                };
                if let Some(verdict) = active_verdict(snapshot.workload_rules.get(&key), now_ms) {
                    return verdict;
                }
                if let Some(ip) = pod_ip {
                    let canon = canonical_ip(*ip);
                    return active_verdict(snapshot.ip_rules.get(&canon), now_ms)
                        .unwrap_or(BanVerdict::Allow);
                }
                BanVerdict::Allow
            }
        }
    }

    /// Atomically applies `cmd` under a single-writer lock while keeping [`BanTable::check`]
    /// 100% lock-free via `ArcSwap::load()`, pruning periodically or on table capacity pressure.
    pub fn apply(&self, cmd: &EnforcementCommand, now_ms: u64) {
        let mut applies = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        *applies = applies.wrapping_add(1);

        let current = self.state.load();
        let mut next = (**current).clone();
        let mut changed = false;
        if (*applies).is_multiple_of(PRUNE_INTERVAL) {
            changed |= prune_expired(&mut next, now_ms);
        }
        changed |= apply_to_snapshot(&mut next, cmd, now_ms, self.max_entries);
        if changed {
            self.state.store(Arc::new(next));
        }
    }

    /// Atomically replaces `allowlist_cidrs` (canonicalizing IPv4-mapped IPv6 CIDRs) while
    /// preserving all existing IP, session, workload, and credential rules in O(1).
    pub fn replace_allowlist(&self, allowlist: Vec<IpNet>) {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        let current = self.state.load();
        let mut next = (**current).clone();
        next.allowlist = Arc::from(normalized);
        self.state.store(Arc::new(next));
    }
}

/// [`Enforcer`] adapter that applies durable commands into a shared [`BanTable`].
#[derive(Debug, Clone)]
pub struct LocalBanEnforcer {
    table: Arc<BanTable>,
}

impl LocalBanEnforcer {
    /// Wraps an existing [`BanTable`] so outbox commands update hot-path state.
    pub fn new(table: Arc<BanTable>) -> Self {
        Self { table }
    }
}

impl Enforcer for LocalBanEnforcer {
    fn name(&self) -> &'static str {
        "local_ban"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            // Anchor pruning and expiry to `cmd.created_at_ms` so synthetic/replayed commands
            // are evaluated consistently regardless of wall-clock drift.
            self.table.apply(cmd, cmd.created_at_ms);
            Ok(())
        })
    }
}

fn active_verdict(entry: Option<&RuleEntry>, now_ms: u64) -> Option<BanVerdict> {
    entry.and_then(|rule| rule.is_active(now_ms).then_some(rule.verdict))
}

#[cfg(test)]
mod cow_tests {
    use super::*;
    use haldir_core::{CanaryId, EnforcementAction};
    use std::net::Ipv4Addr;

    #[test]
    fn test_cow_clones_only_mutated_map_and_skips_noop_prune() {
        let table = BanTable::new(Vec::new());
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let sess = ActorKey::Session { ip, fingerprint: [1u8; 16] };
        let cred = EnforcementCommand::new(
            EnforcementAction::RevokeCredential { canary_id: CanaryId([2u8; 8]), token_hash: [3u8; 32] },
            None, 1, 1_000, 60,
        );
        table.apply(&cred, 1_000);
        let sess_cmd = EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: sess, ttl_secs: 60 }, None, 1, 1_000, 60,
        );
        table.apply(&sess_cmd, 1_000);
        let before = table.state.load_full();
        let drop_ip = EnforcementCommand::new(
            EnforcementAction::DropIp { ip, ttl_secs: 10 }, None, 1, 1_000, 10,
        );
        table.apply(&drop_ip, 1_000);
        let after = table.state.load_full();
        assert!(!Arc::ptr_eq(&before.ip_rules, &after.ip_rules));
        assert!(Arc::ptr_eq(&before.session_rules, &after.session_rules));
        assert!(Arc::ptr_eq(&before.workload_rules, &after.workload_rules));
        assert!(Arc::ptr_eq(&before.revoked_credentials, &after.revoked_credentials));
        assert!(Arc::ptr_eq(&before.allowlist, &after.allowlist));

        let mut no_exp = (*after).clone();
        assert!(!prune_expired(&mut no_exp, 5_000));
        assert!(Arc::ptr_eq(&after.ip_rules, &no_exp.ip_rules));
        let mut with_exp = (*after).clone();
        assert!(prune_expired(&mut with_exp, 11_000));
        assert!(!Arc::ptr_eq(&after.ip_rules, &with_exp.ip_rules));
        assert!(Arc::ptr_eq(&after.session_rules, &with_exp.session_rules));
        assert!(Arc::ptr_eq(&after.revoked_credentials, &with_exp.revoked_credentials));

        // Hot-reloading allowlist replaces only `allowlist` and keeps all rule maps O(1) shared.
        let cidr: IpNet = "198.51.100.10/32".parse().expect("valid cidr");
        table.replace_allowlist(vec![cidr]);
        let reloaded = table.state.load_full();
        assert!(!Arc::ptr_eq(&after.allowlist, &reloaded.allowlist));
        assert!(Arc::ptr_eq(&after.ip_rules, &reloaded.ip_rules));
        assert!(Arc::ptr_eq(&after.session_rules, &reloaded.session_rules));
        assert!(Arc::ptr_eq(&after.workload_rules, &reloaded.workload_rules));
        assert!(Arc::ptr_eq(&after.revoked_credentials, &reloaded.revoked_credentials));
    }
}
