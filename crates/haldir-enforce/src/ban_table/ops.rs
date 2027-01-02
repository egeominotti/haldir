use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) use haldir_core::canonical_net as canonicalize_net;
use haldir_core::{EdlEntry, canonical_ip};
use ipnet::IpNet;
use tracing::warn;

use crate::encode_hex_lower;

use super::types::{GlobalSnapshot, IpShardSnapshot, RuleEntry};
use super::{BanTable, BanVerdict};

/// Returns `true` if `ip` (after canonicalizing `::ffff:a.b.c.d` to IPv4) matches `allowlist`.
pub(crate) fn is_allowlisted(allowlist: &[IpNet], ip: IpAddr) -> bool {
    let canonical = canonical_ip(ip);
    allowlist.iter().any(|net| net.contains(&canonical))
}

/// Returns `true` if a driver that blocks `net` as a whole must leave it alone: it is allowlisted,
/// or an allowlisted address lies in it. The ban table and XDP check each address, and still
/// enforce the ban on the others.
pub(crate) fn is_prefix_exempt(allowlist: &[IpNet], net: IpNet, driver: &str) -> bool {
    if allowlist.iter().any(|allowed| allowed.contains(&net)) {
        return true;
    }
    let inside = allowlist.iter().find(|allowed| net.contains(*allowed));
    if let Some(allowed) = inside {
        warn!(
            prefix = %net,
            allowlisted = %allowed,
            driver,
            "banned prefix contains an allowlisted address: left out here, enforced by the ban table and XDP only"
        );
    }
    inside.is_some()
}

fn prune_rule_map<K: Eq + std::hash::Hash + Clone>(
    map: &mut Arc<HashMap<K, RuleEntry>>,
    now_ms: u64,
) -> bool {
    if !map.values().any(|entry| !entry.is_active(now_ms)) {
        return false;
    }
    Arc::make_mut(map).retain(|_, entry| entry.is_active(now_ms));
    true
}

const PRUNE_INTERVAL: u64 = 256;

pub(super) const fn crossed_prune_interval(prev: u64, count: u64) -> bool {
    count >= PRUNE_INTERVAL - (prev % PRUNE_INTERVAL)
}

pub(super) fn prune_expired_global(global: &mut GlobalSnapshot, now_ms: u64) -> bool {
    let mut changed = false;
    if global.revoked_credentials.values().any(|&exp| now_ms >= exp) {
        Arc::make_mut(&mut global.revoked_credentials).retain(|_, exp| now_ms < *exp);
        changed = true;
    }
    changed |= prune_rule_map(&mut global.cidr_rules, now_ms);
    changed |= prune_rule_map(&mut global.feed_rules, now_ms);
    changed |= prune_rule_map(&mut global.workload_rules, now_ms);
    changed
}

pub(super) fn prune_expired_shard(shard: &mut IpShardSnapshot, now_ms: u64) -> bool {
    let mut changed = false;
    changed |= prune_rule_map(&mut shard.ip_rules, now_ms);
    changed |= prune_rule_map(&mut shard.session_rules, now_ms);
    changed
}

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Snapshot description of an active rule currently enforced by [`BanTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBanInfo {
    pub kind: String,
    pub target: String,
    pub verdict: String,
    pub expires_at_ms: u64,
    /// The allowlist overrules it: it counts for nobody as long as it stands there.
    pub allowlisted: bool,
}

impl BanTable {
    /// Returns a cheap clone of the current canonical allowlist without copying active bans.
    pub fn allowlist_snapshot(&self) -> Vec<IpNet> {
        self.global.load().allowlist.to_vec()
    }

    /// Atomically replaces the inbound threat-intel feed rules snapshot without touching or
    /// tombstoning local canary/WAF/operator bans, filtering atomically against live `allowlist`.
    pub fn replace_feed_rules(&self, entries: &[(IpNet, BanVerdict, u64)], now_ms: u64) -> usize {
        let _guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.global.load();
        let mut next = (**current).clone();
        let mut map = HashMap::with_capacity(entries.len().min(self.max_entries));
        for &(raw_net, verdict, ttl_secs) in entries {
            if map.len() >= self.max_entries {
                break;
            }
            let canon = canonicalize_net(raw_net).trunc();
            let overlaps = current
                .allowlist
                .iter()
                .any(|allowed| allowed.contains(&canon) || canon.contains(allowed));
            if overlaps {
                continue;
            }
            let exp = now_ms.saturating_add(ttl_secs.saturating_mul(1_000));
            let rule = RuleEntry { verdict, expires_at_ms: exp, created_at_ms: now_ms };
            map.entry(canon)
                .and_modify(|prev: &mut RuleEntry| {
                    if rule.verdict == BanVerdict::Drop {
                        prev.verdict = BanVerdict::Drop;
                    }
                    prev.expires_at_ms = prev.expires_at_ms.max(rule.expires_at_ms);
                })
                .or_insert(rule);
        }
        let applied = map.len();
        next.feed_rules = Arc::new(map);
        self.global.store(Arc::new(next));
        applied
    }

    /// Atomically removes any IP-level ban and all session-level bans associated with
    /// canonical `ip` in its owning shard and records a monotonic unban tombstone.
    pub(super) fn lift_ip_at(&self, ip: IpAddr, unbanned_at_ms: u64) -> usize {
        let canon = canonical_ip(ip);
        self.forget_offenses(IpNet::from(canon));
        let shard = self.shard_for(canon);
        let _write_guard = shard.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let current = shard.state.load();

        let has_ip = current.ip_rules.contains_key(&canon);
        let has_sessions = current.session_rules.keys().any(|(rule_ip, _)| *rule_ip == canon);
        let prev_tombstone = current.unbanned_ips.get(&canon).copied();
        let needs_tombstone = prev_tombstone.is_none_or(|prev| unbanned_at_ms > prev);
        if !has_ip && !has_sessions && !needs_tombstone {
            return 0;
        }

        let mut next = (**current).clone();
        let mut removed = 0usize;
        if has_ip && Arc::make_mut(&mut next.ip_rules).remove(&canon).is_some() {
            removed += 1;
        }
        if has_sessions {
            let sessions = Arc::make_mut(&mut next.session_rules);
            let before = sessions.len();
            sessions.retain(|(rule_ip, _), _| *rule_ip != canon);
            removed += before.saturating_sub(sessions.len());
        }
        if needs_tombstone {
            let tombstones = Arc::make_mut(&mut next.unbanned_ips);
            if prev_tombstone.is_none() {
                while tombstones.len() >= self.shard_max_entries {
                    let Some(victim) = tombstones.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| *k) else { break };
                    tombstones.remove(&victim);
                }
            }
            tombstones.insert(canon, prev_tombstone.map_or(unbanned_at_ms, |prev| prev.max(unbanned_at_ms)));
        }
        shard.state.store(Arc::new(next));
        removed
    }

    /// Atomically removes a CIDR-level ban at `unbanned_at_ms` with monotonic tombstoning.
    pub(super) fn lift_cidr_at(&self, cidr: IpNet, unbanned_at_ms: u64) -> usize {
        self.forget_offenses(cidr);
        let _write_guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let canon = canonicalize_net(cidr).trunc();
        let current = self.global.load();
        let has_cidr = current.cidr_rules.contains_key(&canon);
        let prev_tombstone = current.unbanned_cidrs.get(&canon).copied();
        let needs_tombstone = prev_tombstone.is_none_or(|prev| unbanned_at_ms > prev);
        if !has_cidr && !needs_tombstone {
            return 0;
        }
        let mut next = (**current).clone();
        let removed = usize::from(has_cidr && Arc::make_mut(&mut next.cidr_rules).remove(&canon).is_some());
        if needs_tombstone {
            let tombstones = Arc::make_mut(&mut next.unbanned_cidrs);
            if prev_tombstone.is_none() {
                while tombstones.len() >= self.max_entries {
                    let Some(victim) = tombstones.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| *k) else { break };
                    tombstones.remove(&victim);
                }
            }
            tombstones.insert(canon, prev_tombstone.map_or(unbanned_at_ms, |prev| prev.max(unbanned_at_ms)));
        }
        self.global.store(Arc::new(next));
        removed
    }

    /// Returns a deterministic snapshot of all non-expired rules currently active at `now_ms`.
    pub fn list_active(&self, now_ms: u64) -> Vec<ActiveBanInfo> {
        let global = self.global.load();
        let mut out = Vec::new();
        let let_in = |net: IpNet| global.allowlist.iter().any(|allowed| allowed.contains(&net));
        let mut push = |kind: &str, target: String, verdict: &str, expires_at_ms: u64, allowlisted: bool| {
            out.push(ActiveBanInfo { kind: kind.to_owned(), target, verdict: verdict.to_owned(), expires_at_ms, allowlisted });
        };
        for shard in self.shards.iter() {
            let snap = shard.state.load();
            for (ip, e) in snap.ip_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
                push("ip", ip.to_string(), verdict_label(e.verdict), e.expires_at_ms, let_in(IpNet::from(*ip)));
            }
            for ((ip, fp), e) in snap.session_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
                let target = format!("{ip} (session:{})", encode_hex_lower(&fp[..4]));
                push("session", target, verdict_label(e.verdict), e.expires_at_ms, let_in(IpNet::from(*ip)));
            }
        }
        for (cidr, e) in global.cidr_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push("cidr", cidr.to_string(), verdict_label(e.verdict), e.expires_at_ms, let_in(*cidr));
        }
        for (w, e) in global.workload_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            let target = format!("{}/{}/{}", w.cluster, w.namespace, w.pod);
            push("workload", target, verdict_label(e.verdict), e.expires_at_ms, false);
        }
        let everybody = ["0.0.0.0/0", "::/0"].iter().all(|all| all.parse().is_ok_and(let_in));
        for (tok, &exp) in global.revoked_credentials.iter().filter(|&(_, &exp)| now_ms < exp) {
            push("credential", encode_hex_lower(tok), "drop", exp, everybody);
        }
        out.sort_by(|a, b| a.expires_at_ms.cmp(&b.expires_at_ms).then_with(|| a.kind.cmp(&b.kind)).then_with(|| a.target.cmp(&b.target)));
        out
    }

    /// Lock-free snapshot of active IP & CIDR bans alongside the current allowlist for EDL feed
    /// rendering. Session-scoped NAT bans are intentionally excluded so upstream L3/L4 firewalls
    /// never block an entire shared office IP for one bad session.
    pub fn list_edl_entries(&self, now_ms: u64) -> (Arc<[IpNet]>, Vec<EdlEntry>) {
        let global = self.global.load();
        let mut entries = Vec::with_capacity(global.cidr_rules.len());
        for (cidr, rule) in global.cidr_rules.iter().filter(|(_, r)| r.is_active(now_ms)) {
            if rule.verdict != BanVerdict::Allow {
                entries.push(EdlEntry { net: *cidr, is_drop: rule.verdict == BanVerdict::Drop });
            }
        }
        for shard in self.shards.iter() {
            let snap = shard.state.load();
            for (ip, rule) in snap.ip_rules.iter().filter(|(_, r)| r.is_active(now_ms)) {
                if rule.verdict != BanVerdict::Allow {
                    entries.push(EdlEntry { net: IpNet::from(*ip), is_drop: rule.verdict == BanVerdict::Drop });
                }
            }
        }
        (Arc::clone(&global.allowlist), entries)
    }
}

const fn verdict_label(verdict: BanVerdict) -> &'static str {
    match verdict {
        BanVerdict::Allow => "allow",
        BanVerdict::Drop => "drop",
        BanVerdict::Tarpit => "tarpit",
    }
}
