use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementCommand, canonical_ip};
use ipnet::{IpNet, Ipv4Net};

use crate::{EnforceError, Enforcer};

mod apply;

use apply::{apply_to_snapshot, prune_expired};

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
    pub(super) allowlist: Vec<IpNet>,
    pub(super) revoked_credentials: HashMap<[u8; 32], u64>,
    pub(super) ip_rules: HashMap<IpAddr, RuleEntry>,
    pub(super) session_rules: HashMap<(IpAddr, [u8; 16]), RuleEntry>,
    pub(super) workload_rules: HashMap<WorkloadKey, RuleEntry>,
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
}

impl BanTable {
    /// Creates an empty [`BanTable`] enforcing `allowlist` precedence on every lookup and write.
    pub fn new(allowlist: Vec<IpNet>) -> Self {
        let normalized = allowlist.into_iter().map(canonicalize_net).collect();
        let snapshot = BanSnapshot {
            allowlist: normalized,
            revoked_credentials: HashMap::new(),
            ip_rules: HashMap::new(),
            session_rules: HashMap::new(),
            workload_rules: HashMap::new(),
        };
        Self {
            state: ArcSwap::from_pointee(snapshot),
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

    /// Atomically applies `cmd` using lock-free read-copy-update (`ArcSwap::rcu`) and prunes
    /// entries expired at or before `now_ms`.
    pub fn apply(&self, cmd: &EnforcementCommand, now_ms: u64) {
        self.state.rcu(|current| {
            let mut next = (**current).clone();
            prune_expired(&mut next, now_ms);
            apply_to_snapshot(&mut next, cmd, now_ms);
            next
        });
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

/// Returns `true` if `ip` (after canonicalizing `::ffff:a.b.c.d` to IPv4) matches `allowlist`.
pub(crate) fn is_allowlisted(allowlist: &[IpNet], ip: IpAddr) -> bool {
    let canonical = canonical_ip(ip);
    allowlist.iter().any(|net| net.contains(&canonical))
}

pub(crate) fn canonicalize_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6)
        }
        other => other,
    }
}

fn active_verdict(entry: Option<&RuleEntry>, now_ms: u64) -> Option<BanVerdict> {
    entry.and_then(|rule| rule.is_active(now_ms).then_some(rule.verdict))
}
