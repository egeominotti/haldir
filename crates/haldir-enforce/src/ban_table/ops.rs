use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) use haldir_core::canonical_net as canonicalize_net;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;
use tracing::warn;

use crate::encode_hex_lower;

use super::apply::finite_expiry_ms;
use super::{BanSnapshot, BanTable, BanVerdict, RuleEntry};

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

fn reserve_map<K: Eq + std::hash::Hash + Clone, V: Clone>(
    map: &mut Arc<HashMap<K, V>>,
    count: usize,
    max_entries: usize,
) {
    if count == 0 {
        return;
    }
    let additional = count.min(max_entries.saturating_sub(map.len()));
    if additional == 0 {
        return;
    }
    if let Some(inner) = Arc::get_mut(map) {
        inner.reserve(additional);
    } else {
        let mut cloned = HashMap::with_capacity(map.len().saturating_add(additional));
        for (k, v) in map.iter() {
            cloned.insert(k.clone(), v.clone());
        }
        *map = Arc::new(cloned);
    }
}

pub(super) fn reserve_batch_maps(
    snapshot: &mut BanSnapshot,
    cmds: &[EnforcementCommand],
    now_ms: u64,
    max_entries: usize,
) {
    let (mut ip, mut cidr, mut session, mut workload, mut cred) = (0usize, 0, 0, 0, 0);
    for cmd in cmds {
        match &cmd.action {
            EnforcementAction::DropIp { ttl_secs, .. } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) { ip += 1; }
            }
            EnforcementAction::DropCidr { ttl_secs, .. }
            | EnforcementAction::TarpitCidr { ttl_secs, .. } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) { cidr += 1; }
            }
            EnforcementAction::TarpitIp { actor, ttl_secs } => {
                let eff = if *ttl_secs > 0 { *ttl_secs } else { cmd.ttl_secs };
                if eff > 0 && now_ms < finite_expiry_ms(cmd.created_at_ms, eff) {
                    match actor {
                        ActorKey::Ip(_) => ip += 1,
                        ActorKey::Session { .. } => session += 1,
                        ActorKey::Workload { .. } => workload += 1,
                    }
                }
            }
            EnforcementAction::RevokeCredential { .. } => {
                if cmd.ttl_secs == 0 || now_ms < finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs) {
                    cred += 1;
                }
            }
            EnforcementAction::IsolateWorkload { .. } => {
                if cmd.ttl_secs == 0 || now_ms < finite_expiry_ms(cmd.created_at_ms, cmd.ttl_secs) {
                    workload += 1;
                }
            }
            EnforcementAction::AuditOnly { .. } => {}
        }
    }
    reserve_map(&mut snapshot.ip_rules, ip, max_entries);
    reserve_map(&mut snapshot.cidr_rules, cidr, max_entries);
    reserve_map(&mut snapshot.session_rules, session, max_entries);
    reserve_map(&mut snapshot.workload_rules, workload, max_entries);
    reserve_map(&mut snapshot.revoked_credentials, cred, max_entries);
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
    /// Atomically removes any IP-level ban and all session-level bans associated with
    /// canonical `ip` and records a monotonic unban tombstone at `unbanned_at_ms` (bounded at
    /// `max_entries`, evicting the oldest tombstone timestamp if full). Also forgets the offences
    /// of the address (or of its IPv6 prefix). Returns the total number of removed entries.
    pub(super) fn lift_ip_at(&self, ip: IpAddr, unbanned_at_ms: u64) -> usize {
        self.forget_offenses(IpNet::from(canonical_ip(ip)));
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

    /// Atomically removes a CIDR-level ban at `unbanned_at_ms` with monotonic tombstoning and
    /// forgets the offences of every address in `cidr`.
    pub(super) fn lift_cidr_at(&self, cidr: IpNet, unbanned_at_ms: u64) -> usize {
        self.forget_offenses(cidr);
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
        let let_in = |net: IpNet| snapshot.allowlist.iter().any(|allowed| allowed.contains(&net));
        let mut push = |kind: &str, target: String, verdict: &str, expires_at_ms: u64, allowlisted: bool| {
            let (kind, verdict) = (kind.to_owned(), verdict.to_owned());
            out.push(ActiveBanInfo { kind, target, verdict, expires_at_ms, allowlisted });
        };
        for (ip, e) in snapshot.ip_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push("ip", ip.to_string(), verdict_label(e.verdict), e.expires_at_ms, let_in(IpNet::from(*ip)));
        }
        for (cidr, e) in snapshot.cidr_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            push("cidr", cidr.to_string(), verdict_label(e.verdict), e.expires_at_ms, let_in(*cidr));
        }
        for ((ip, fp), e) in snapshot.session_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            let target = format!("{ip} (session:{})", encode_hex_lower(&fp[..4]));
            push("session", target, verdict_label(e.verdict), e.expires_at_ms, let_in(IpNet::from(*ip)));
        }
        for (w, e) in snapshot.workload_rules.iter().filter(|(_, e)| e.is_active(now_ms)) {
            let target = format!("{}/{}/{}", w.cluster, w.namespace, w.pod);
            push("workload", target, verdict_label(e.verdict), e.expires_at_ms, false);
        }
        // The allowlist comes first, so a key counts as long as one address is not on it.
        let everybody = ["0.0.0.0/0", "::/0"].iter().all(|all| all.parse().is_ok_and(let_in));
        for (tok, &exp) in snapshot.revoked_credentials.iter().filter(|&(_, &exp)| now_ms < exp) {
            push("credential", encode_hex_lower(tok), "drop", exp, everybody);
        }
        out.sort_by(|a, b| a.expires_at_ms.cmp(&b.expires_at_ms).then_with(|| a.kind.cmp(&b.kind)).then_with(|| a.target.cmp(&b.target)));
        out
    }
}

const fn verdict_label(verdict: BanVerdict) -> &'static str {
    match verdict {
        BanVerdict::Allow => "allow",
        BanVerdict::Drop => "drop",
        BanVerdict::Tarpit => "tarpit",
    }
}
