use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use haldir_core::{canonical_ip, ipv6_prefix_cidr_for_ip};
use ipnet::IpNet;

use super::apply::is_cidr_superseded_by_unban;
use super::ops::{canonicalize_net, is_allowlisted};
use super::{BanSnapshot, BanTable, BanVerdict, RuleEntry};

fn count_sessions(snapshot: &BanSnapshot, net: IpNet, counts: impl Fn(&RuleEntry) -> bool) -> usize {
    snapshot
        .session_rules
        .iter()
        .filter(|((ip, _), entry)| {
            counts(entry) && net.contains(ip) && !is_allowlisted(&snapshot.allowlist, *ip)
        })
        .count()
}

impl BanTable {
    /// Counts distinct active (non-expired) session bans currently enforced for canonical `ip`.
    pub fn active_session_count_for_ip(&self, ip: IpAddr, now_ms: u64) -> usize {
        self.recent_session_count_for_ip(ip, u64::MAX, now_ms)
    }

    /// Like [`Self::active_session_count_for_ip`], for bans issued in the last `window_ms` only.
    /// NAT escalation counts within the unescalated TTL: a repeat offender's longer session bans
    /// must not add up to a ban of the whole address that shorter ones would not have caused.
    pub fn recent_session_count_for_ip(&self, ip: IpAddr, window_ms: u64, now_ms: u64) -> usize {
        let canon = canonical_ip(ip);
        let snapshot = self.state.load();
        snapshot
            .session_rules
            .iter()
            .filter(|((rule_ip, _), entry)| *rule_ip == canon && entry.is_recent(window_ms, now_ms))
            .count()
    }

    /// Counts distinct active (non-expired) session bans whose canonical IP falls inside `cidr`.
    pub fn active_session_count_for_cidr(&self, cidr: IpNet, now_ms: u64) -> usize {
        count_sessions(&self.state.load(), canonicalize_net(cidr).trunc(), |entry| entry.is_active(now_ms))
    }

    /// CIDR counterpart of [`Self::recent_session_count_for_ip`]. Session bans from before the last
    /// unban of `cidr` stay, but no longer count: one more would bring the ban of the prefix back.
    pub fn recent_session_count_for_cidr(&self, cidr: IpNet, window_ms: u64, now_ms: u64) -> usize {
        let canon_net = canonicalize_net(cidr).trunc();
        let snapshot = self.state.load();
        count_sessions(&snapshot, canon_net, |entry| {
            entry.is_recent(window_ms, now_ms)
                && !is_cidr_superseded_by_unban(&snapshot, canon_net, entry.created_at_ms)
        })
    }

    /// Returns `true` when canonical `ip` already has an active IP-level rule at `now_ms`.
    pub fn has_active_ip_rule(&self, ip: IpAddr, now_ms: u64) -> bool {
        let canon = canonical_ip(ip);
        let snapshot = self.state.load();
        snapshot
            .ip_rules
            .get(&canon)
            .is_some_and(|entry| entry.is_active(now_ms))
    }

    /// Returns `true` when canonical truncated `cidr` already has an active CIDR rule at `now_ms`.
    pub fn has_active_cidr_rule(&self, cidr: IpNet, now_ms: u64) -> bool {
        let canon_net = canonicalize_net(cidr).trunc();
        let snapshot = self.state.load();
        snapshot
            .cidr_rules
            .get(&canon_net)
            .is_some_and(|entry| entry.is_active(now_ms))
    }

    /// Escalates any non-allowlisted canonical IP with `>= threshold` active session rules
    /// (and no active IP rule) into an IP-level tarpit rule capped at the longest session TTL.
    pub fn escalate_rehydrated_nat_sessions(&self, threshold: usize, now_ms: u64) -> usize {
        self.escalate_rehydrated_nat_sessions_with_ipv6_prefix(threshold, None, now_ms)
    }

    /// Escalates rehydrated multi-session NAT rules:
    /// - For native IPv6 sessions when `ipv6_prefix_ban_len` is `Some(16..128)`, groups by
    ///   truncated IPv6 prefix (e.g. `/64`) and escalates to a CIDR tarpit rule (`cidr_rules`).
    /// - Otherwise groups by canonical IP and escalates to an IP-level tarpit rule (`ip_rules`).
    pub fn escalate_rehydrated_nat_sessions_with_ipv6_prefix(
        &self,
        threshold: usize,
        ipv6_prefix_ban_len: Option<u8>,
        now_ms: u64,
    ) -> usize {
        self.escalate_rehydrated_recent_sessions(threshold, ipv6_prefix_ban_len, u64::MAX, now_ms)
    }

    /// Same, counting only session bans issued in the last `window_ms`; see
    /// [`Self::recent_session_count_for_ip`].
    pub fn escalate_rehydrated_recent_sessions(
        &self,
        threshold: usize,
        ipv6_prefix_ban_len: Option<u8>,
        window_ms: u64,
        now_ms: u64,
    ) -> usize {
        if threshold == 0 {
            return 0;
        }
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.state.load();
        let mut ip_counts: HashMap<IpAddr, (usize, u64, u64)> = HashMap::new();
        let mut cidr_counts: HashMap<IpNet, (usize, u64, u64)> = HashMap::new();
        for ((ip, _), entry) in current.session_rules.iter() {
            if !entry.is_recent(window_ms, now_ms) || is_allowlisted(&current.allowlist, *ip) {
                continue;
            }
            if let Some(net) = ipv6_prefix_cidr_for_ip(*ip, ipv6_prefix_ban_len) {
                if is_cidr_superseded_by_unban(&current, net, entry.created_at_ms) {
                    continue;
                }
                let slot = cidr_counts.entry(net).or_insert((0, 0, 0));
                slot.0 = slot.0.saturating_add(1);
                slot.1 = slot.1.max(entry.expires_at_ms);
                slot.2 = slot.2.max(entry.created_at_ms);
            } else {
                let slot = ip_counts.entry(*ip).or_insert((0, 0, 0));
                slot.0 = slot.0.saturating_add(1);
                slot.1 = slot.1.max(entry.expires_at_ms);
                slot.2 = slot.2.max(entry.created_at_ms);
            }
        }
        let ips_to_add: Vec<(IpAddr, u64, u64)> = ip_counts
            .into_iter()
            .filter(|(ip, (cnt, _, created))| {
                *cnt >= threshold
                    && !current.ip_rules.get(ip).is_some_and(|e| e.is_active(now_ms))
                    && !current.unbanned_ips.get(ip).is_some_and(|&ts| ts >= *created)
            })
            .map(|(ip, (_, exp, created))| (ip, exp, created))
            .collect();
        let cidrs_to_add: Vec<(IpNet, u64, u64)> = cidr_counts
            .into_iter()
            .filter(|(net, (cnt, _, _))| {
                *cnt >= threshold
                    && !current.allowlist.iter().any(|allow| allow.contains(net))
                    && !current.cidr_rules.get(net).is_some_and(|e| e.is_active(now_ms))
            })
            .map(|(net, (_, exp, created))| (net, exp, created))
            .collect();
        if ips_to_add.is_empty() && cidrs_to_add.is_empty() {
            return 0;
        }
        let mut next = (**current).clone();
        let mut added = 0usize;
        if !ips_to_add.is_empty() {
            let ip_rules = Arc::make_mut(&mut next.ip_rules);
            for (ip, expires_at_ms, created_at_ms) in ips_to_add {
                if ip_rules.len() >= self.max_entries {
                    break;
                }
                ip_rules.insert(
                    ip,
                    RuleEntry {
                        verdict: BanVerdict::Tarpit,
                        expires_at_ms,
                        created_at_ms,
                    },
                );
                added += 1;
            }
        }
        if !cidrs_to_add.is_empty() {
            let cidr_rules = Arc::make_mut(&mut next.cidr_rules);
            for (net, expires_at_ms, created_at_ms) in cidrs_to_add {
                if cidr_rules.len() >= self.max_entries {
                    break;
                }
                cidr_rules.insert(
                    net,
                    RuleEntry {
                        verdict: BanVerdict::Tarpit,
                        expires_at_ms,
                        created_at_ms,
                    },
                );
                added += 1;
            }
        }
        if added > 0 {
            self.state.store(Arc::new(next));
        }
        added
    }
}
