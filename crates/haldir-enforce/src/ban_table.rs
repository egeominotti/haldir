use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::{IpNet, Ipv4Net};

use crate::{EnforceError, Enforcer};

/// Fast-path enforcement verdict returned by [`BanTable::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanVerdict {
    Allow,
    Drop,
    Tarpit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuleEntry {
    verdict: BanVerdict,
    expires_at_ms: u64,
    created_at_ms: u64,
}

impl RuleEntry {
    const fn is_active(self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WorkloadKey {
    cluster: String,
    namespace: String,
    pod: String,
}

#[derive(Debug, Clone)]
struct BanSnapshot {
    allowlist: Vec<IpNet>,
    revoked_credentials: HashMap<[u8; 32], u64>,
    ip_rules: HashMap<IpAddr, RuleEntry>,
    session_rules: HashMap<(IpAddr, [u8; 16]), RuleEntry>,
    workload_rules: HashMap<WorkloadKey, RuleEntry>,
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

fn prune_expired(snapshot: &mut BanSnapshot, now_ms: u64) {
    snapshot
        .revoked_credentials
        .retain(|_, expires_at_ms| now_ms < *expires_at_ms);
    snapshot
        .ip_rules
        .retain(|_, entry| entry.is_active(now_ms));
    snapshot
        .session_rules
        .retain(|_, entry| entry.is_active(now_ms));
    snapshot
        .workload_rules
        .retain(|_, entry| entry.is_active(now_ms));
}

fn finite_expiry_ms(created_at_ms: u64, ttl_secs: u64) -> u64 {
    created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000))
}

fn merge_rule(existing: Option<RuleEntry>, incoming: RuleEntry) -> RuleEntry {
    let Some(prev) = existing else {
        return incoming;
    };
    // Stale/retried directives must never overwrite a newer reclassification or shorten TTL.
    if incoming.created_at_ms < prev.created_at_ms {
        return prev;
    }
    if incoming.created_at_ms > prev.created_at_ms {
        return RuleEntry {
            verdict: incoming.verdict,
            expires_at_ms: incoming.expires_at_ms.max(prev.expires_at_ms),
            created_at_ms: incoming.created_at_ms,
        };
    }
    // Equal timestamp: preserve Tarpit precedence over Drop and never shorten active TTL.
    let verdict = if prev.verdict == BanVerdict::Tarpit || incoming.verdict == BanVerdict::Tarpit {
        BanVerdict::Tarpit
    } else {
        incoming.verdict
    };
    RuleEntry {
        verdict,
        expires_at_ms: incoming.expires_at_ms.max(prev.expires_at_ms),
        created_at_ms: incoming.created_at_ms,
    }
}

fn upsert_rule<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, RuleEntry>,
    key: K,
    incoming: RuleEntry,
) {
    let merged = merge_rule(map.get(&key).copied(), incoming);
    map.insert(key, merged);
}

fn remove_if_not_older<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, RuleEntry>,
    key: &K,
    cmd_created_at_ms: u64,
) {
    if map
        .get(key)
        .is_some_and(|existing| cmd_created_at_ms >= existing.created_at_ms)
    {
        map.remove(key);
    }
}

fn apply_to_snapshot(snapshot: &mut BanSnapshot, cmd: &EnforcementCommand, now_ms: u64) {
    match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            let canon = canonical_ip(*ip);
            if is_allowlisted(&snapshot.allowlist, canon) {
                return;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            if effective_ttl == 0 {
                remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
                return;
            }
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            if now_ms < expires_at_ms {
                upsert_rule(
                    &mut snapshot.ip_rules,
                    canon,
                    RuleEntry {
                        verdict: BanVerdict::Drop,
                        expires_at_ms,
                        created_at_ms: cmd.created_at_ms,
                    },
                );
            }
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            if let Some(ip) = actor.ip()
                && is_allowlisted(&snapshot.allowlist, ip)
            {
                return;
            }
            let effective_ttl = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
            let expires_at_ms = finite_expiry_ms(cmd.created_at_ms, effective_ttl);
            let rule = RuleEntry {
                verdict: BanVerdict::Tarpit,
                expires_at_ms,
                created_at_ms: cmd.created_at_ms,
            };
            match actor {
                ActorKey::Ip(ip) => {
                    let canon = canonical_ip(*ip);
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.ip_rules, &canon, cmd.created_at_ms);
                    } else {
                        // Mid-epoch AI reclassification: TarpitIp overrides an earlier DropIp.
                        upsert_rule(&mut snapshot.ip_rules, canon, rule);
                    }
                }
                ActorKey::Session { ip, fingerprint } => {
                    let key = (canonical_ip(*ip), *fingerprint);
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.session_rules, &key, cmd.created_at_ms);
                    } else {
                        upsert_rule(&mut snapshot.session_rules, key, rule);
                    }
                }
                ActorKey::Workload {
                    cluster,
                    namespace,
                    pod,
                    ..
                } => {
                    let key = WorkloadKey {
                        cluster: cluster.clone(),
                        namespace: namespace.clone(),
                        pod: pod.clone(),
                    };
                    if effective_ttl == 0 || now_ms >= expires_at_ms {
                        remove_if_not_older(&mut snapshot.workload_rules, &key, cmd.created_at_ms);
                    } else {
                        upsert_rule(&mut snapshot.workload_rules, key, rule);
                    }
                }
            }
        }
        EnforcementAction::RevokeCredential { token_hash, .. } => {
            let expires_at_ms = if cmd.ttl_secs == 0 {
                u64::MAX
            } else {
                finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs)
            };
            if now_ms < expires_at_ms {
                snapshot
                    .revoked_credentials
                    .entry(*token_hash)
                    .and_modify(|existing| *existing = (*existing).max(expires_at_ms))
                    .or_insert(expires_at_ms);
            }
        }
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => {
            if let Some(ip) = pod_ip
                && is_allowlisted(&snapshot.allowlist, *ip)
            {
                return;
            }
            let expires_at_ms = if cmd.ttl_secs == 0 {
                u64::MAX
            } else {
                finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs)
            };
            if now_ms < expires_at_ms {
                upsert_rule(
                    &mut snapshot.workload_rules,
                    WorkloadKey {
                        cluster: cluster.clone(),
                        namespace: namespace.clone(),
                        pod: pod.clone(),
                    },
                    RuleEntry {
                        verdict: BanVerdict::Drop,
                        expires_at_ms,
                        created_at_ms: cmd.created_at_ms,
                    },
                );
            }
        }
        EnforcementAction::AuditOnly { .. } => {}
    }
}
