use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::canonical_ip;
use ipnet::{IpNet, Ipv4Net};

use crate::encode_hex_lower;

use super::{BanSnapshot, BanTable, BanVerdict, RuleEntry};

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

pub(super) fn prune_expired(snapshot: &mut BanSnapshot, now_ms: u64) -> bool {
    let mut changed = false;
    if snapshot
        .revoked_credentials
        .values()
        .any(|&expires_at_ms| now_ms >= expires_at_ms)
    {
        Arc::make_mut(&mut snapshot.revoked_credentials)
            .retain(|_, expires_at_ms| now_ms < *expires_at_ms);
        changed = true;
    }
    changed |= prune_rule_map(&mut snapshot.ip_rules, now_ms);
    changed |= prune_rule_map(&mut snapshot.cidr_rules, now_ms);
    changed |= prune_rule_map(&mut snapshot.session_rules, now_ms);
    changed |= prune_rule_map(&mut snapshot.workload_rules, now_ms);
    changed
}

fn now_unix_ms() -> u64 {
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
}

impl BanTable {
    /// Atomically removes any IP-level ban and all session-level bans associated with
    /// canonical `ip`, recording a wall-clock unban tombstone so stale pre-unban directives
    /// cannot resurrect it. Returns the total number of removed entries.
    pub fn unban_ip(&self, ip: IpAddr) -> usize {
        self.unban_ip_at(ip, now_unix_ms())
    }

    /// Atomically removes any IP-level ban and all session-level bans associated with
    /// canonical `ip` and records a monotonic unban tombstone at `unbanned_at_ms` (bounded at
    /// `max_entries`, evicting the oldest tombstone timestamp if full). Returns the total
    /// number of removed entries.
    pub fn unban_ip_at(&self, ip: IpAddr, unbanned_at_ms: u64) -> usize {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let canon = canonical_ip(ip);
        let current = self.state.load();

        let has_ip = current.ip_rules.contains_key(&canon);
        let has_sessions = current
            .session_rules
            .keys()
            .any(|(rule_ip, _)| *rule_ip == canon);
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
                while tombstones.len() >= self.max_entries {
                    let Some(victim) = tombstones
                        .iter()
                        .min_by_key(|(_, ts)| **ts)
                        .map(|(k, _)| *k)
                    else {
                        break;
                    };
                    tombstones.remove(&victim);
                }
            }
            let merged_ts = prev_tombstone.map_or(unbanned_at_ms, |prev| prev.max(unbanned_at_ms));
            tombstones.insert(canon, merged_ts);
        }
        self.state.store(Arc::new(next));
        removed
    }

    /// Atomically removes a CIDR-level ban (canonicalized & truncated) and records a
    /// wall-clock unban tombstone so stale pre-unban directives cannot resurrect it.
    pub fn unban_cidr(&self, cidr: IpNet) -> usize {
        self.unban_cidr_at(cidr, now_unix_ms())
    }

    /// Atomically removes a CIDR-level ban at `unbanned_at_ms` with monotonic tombstoning.
    pub fn unban_cidr_at(&self, cidr: IpNet, unbanned_at_ms: u64) -> usize {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let canon = canonicalize_net(cidr).trunc();
        let current = self.state.load();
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
            let merged_ts = prev_tombstone.map_or(unbanned_at_ms, |prev| prev.max(unbanned_at_ms));
            tombstones.insert(canon, merged_ts);
        }
        self.state.store(Arc::new(next));
        removed
    }

    /// Returns a deterministic snapshot of all non-expired rules currently active at `now_ms`
    /// across `ip_rules`, `session_rules`, `workload_rules`, and `revoked_credentials`.
    pub fn list_active(&self, now_ms: u64) -> Vec<ActiveBanInfo> {
        let snapshot = self.state.load();
        let mut out = Vec::new();
        let push = |out: &mut Vec<ActiveBanInfo>, kind: &str, target: String, verdict: &str, expires_at_ms: u64| {
            out.push(ActiveBanInfo { kind: kind.to_owned(), target, verdict: verdict.to_owned(), expires_at_ms });
        };
        for (ip, e) in snapshot.ip_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push(&mut out, "ip", ip.to_string(), verdict_label(e.verdict), e.expires_at_ms);
        }
        for (cidr, e) in snapshot.cidr_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push(&mut out, "cidr", cidr.to_string(), verdict_label(e.verdict), e.expires_at_ms);
        }
        for ((ip, fp), e) in snapshot.session_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push(&mut out, "session", format!("{ip} (session:{})", encode_hex_lower(&fp[..4])), verdict_label(e.verdict), e.expires_at_ms);
        }
        for (w, e) in snapshot.workload_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push(&mut out, "workload", format!("{}/{}/{}", w.cluster, w.namespace, w.pod), verdict_label(e.verdict), e.expires_at_ms);
        }
        for (tok, &exp) in snapshot.revoked_credentials.iter().filter(|&(_, &exp)| now_ms < exp) {
            push(&mut out, "credential", encode_hex_lower(tok), "drop", exp);
        }
        out.sort_by(|a, b| a.expires_at_ms.cmp(&b.expires_at_ms).then_with(|| a.kind.cmp(&b.kind)).then_with(|| a.target.cmp(&b.target)));
        out
    }

    /// Counts distinct active (non-expired) session bans currently enforced for canonical `ip`.
    pub fn active_session_count_for_ip(&self, ip: IpAddr, now_ms: u64) -> usize {
        let canon = canonical_ip(ip);
        let snapshot = self.state.load();
        snapshot
            .session_rules
            .iter()
            .filter(|((rule_ip, _), entry)| *rule_ip == canon && entry.is_active(now_ms))
            .count()
    }

    /// Returns `true` when canonical `ip` already has an active IP-level rule at `now_ms`.
    pub fn has_active_ip_rule(&self, ip: IpAddr, now_ms: u64) -> bool {
        let canon = canonical_ip(ip);
        let snapshot = self.state.load();
        snapshot.ip_rules.get(&canon).is_some_and(|entry| entry.is_active(now_ms))
    }

    /// Escalates any non-allowlisted canonical IP with `>= threshold` active session rules
    /// (and no active IP rule) into an IP-level tarpit rule capped at the longest session TTL.
    pub fn escalate_rehydrated_nat_sessions(&self, threshold: usize, now_ms: u64) -> usize {
        if threshold == 0 { return 0; }
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.state.load();
        let mut counts: HashMap<IpAddr, (usize, u64, u64)> = HashMap::new();
        for ((ip, _), entry) in current.session_rules.iter() {
            if entry.is_active(now_ms) && !is_allowlisted(&current.allowlist, *ip) {
                let slot = counts.entry(*ip).or_insert((0, 0, 0));
                slot.0 = slot.0.saturating_add(1);
                slot.1 = slot.1.max(entry.expires_at_ms);
                slot.2 = slot.2.max(entry.created_at_ms);
            }
        }
        let to_add: Vec<(IpAddr, u64, u64)> = counts
            .into_iter()
            .filter(|(ip, (cnt, _, created))| {
                *cnt >= threshold
                    && !current.ip_rules.get(ip).is_some_and(|e| e.is_active(now_ms))
                    && !current.unbanned_ips.get(ip).is_some_and(|&ts| ts >= *created)
            })
            .map(|(ip, (_, exp, created))| (ip, exp, created))
            .collect();
        if to_add.is_empty() { return 0; }
        let mut next = (**current).clone();
        let ip_rules = Arc::make_mut(&mut next.ip_rules);
        let mut added = 0usize;
        for (ip, expires_at_ms, created_at_ms) in to_add {
            if ip_rules.len() >= self.max_entries { break; }
            ip_rules.insert(ip, RuleEntry { verdict: BanVerdict::Tarpit, expires_at_ms, created_at_ms });
            added += 1;
        }
        if added > 0 { self.state.store(Arc::new(next)); }
        added
    }
}

const fn verdict_label(verdict: BanVerdict) -> &'static str {
    match verdict {
        BanVerdict::Allow => "allow",
        BanVerdict::Drop => "drop",
        BanVerdict::Tarpit => "tarpit",
    }
}
