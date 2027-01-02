use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use haldir_core::{canonical_ip, ipv6_prefix_cidr_for_ip};
use ipnet::IpNet;

use super::apply::is_cidr_superseded_by_unban;
use super::ops::{canonicalize_net, is_allowlisted};
use super::types::RuleEntry;
use super::{BanTable, BanVerdict};

impl BanTable {
    pub fn active_session_count_for_ip(&self, ip: IpAddr, now_ms: u64) -> usize {
        self.recent_session_count_for_ip(ip, u64::MAX, now_ms)
    }

    pub fn recent_session_count_for_ip(&self, ip: IpAddr, window_ms: u64, now_ms: u64) -> usize {
        let canon = canonical_ip(ip);
        let shard = self.shard_for(canon).state.load();
        shard
            .session_rules
            .iter()
            .filter(|((rule_ip, _), entry)| *rule_ip == canon && entry.is_recent(window_ms, now_ms))
            .count()
    }

    pub fn active_session_count_for_cidr(&self, cidr: IpNet, now_ms: u64) -> usize {
        self.count_sessions_in_cidr(canonicalize_net(cidr).trunc(), |entry| entry.is_active(now_ms))
    }

    pub fn recent_session_count_for_cidr(&self, cidr: IpNet, window_ms: u64, now_ms: u64) -> usize {
        let canon_net = canonicalize_net(cidr).trunc();
        let global = self.global.load();
        self.count_sessions_in_cidr(canon_net, |entry| {
            entry.is_recent(window_ms, now_ms)
                && !is_cidr_superseded_by_unban(&global, canon_net, entry.created_at_ms)
        })
    }

    fn count_sessions_in_cidr(&self, net: IpNet, counts: impl Fn(&RuleEntry) -> bool) -> usize {
        let global = self.global.load();
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .state
                    .load()
                    .session_rules
                    .iter()
                    .filter(|((ip, _), entry)| counts(entry) && net.contains(ip) && !is_allowlisted(&global.allowlist, *ip))
                    .count()
            })
            .sum()
    }

    pub fn has_active_ip_rule(&self, ip: IpAddr, now_ms: u64) -> bool {
        let canon = canonical_ip(ip);
        self.shard_for(canon)
            .state
            .load()
            .ip_rules
            .get(&canon)
            .is_some_and(|entry| entry.is_active(now_ms))
    }

    pub fn has_active_cidr_rule(&self, cidr: IpNet, now_ms: u64) -> bool {
        let canon_net = canonicalize_net(cidr).trunc();
        self.global
            .load()
            .cidr_rules
            .get(&canon_net)
            .is_some_and(|entry| entry.is_active(now_ms))
    }

    pub fn escalate_rehydrated_nat_sessions(&self, threshold: usize, now_ms: u64) -> usize {
        self.escalate_rehydrated_nat_sessions_with_ipv6_prefix(threshold, None, now_ms)
    }

    pub fn escalate_rehydrated_nat_sessions_with_ipv6_prefix(
        &self, threshold: usize, ipv6_prefix_ban_len: Option<u8>, now_ms: u64,
    ) -> usize {
        self.escalate_rehydrated_recent_sessions(threshold, ipv6_prefix_ban_len, u64::MAX, now_ms)
    }

    pub fn escalate_rehydrated_recent_sessions(
        &self, threshold: usize, ipv6_prefix_ban_len: Option<u8>, window_ms: u64, now_ms: u64,
    ) -> usize {
        if threshold == 0 {
            return 0;
        }
        let global_snap = self.global.load();
        let mut ip_counts: HashMap<IpAddr, (usize, u64, u64)> = HashMap::new();
        let mut cidr_counts: HashMap<IpNet, (usize, u64, u64)> = HashMap::new();
        for shard in self.shards.iter() {
            let snap = shard.state.load();
            for ((ip, _), entry) in snap.session_rules.iter() {
                if !entry.is_recent(window_ms, now_ms) || is_allowlisted(&global_snap.allowlist, *ip) {
                    continue;
                }
                if let Some(net) = ipv6_prefix_cidr_for_ip(*ip, ipv6_prefix_ban_len) {
                    if is_cidr_superseded_by_unban(&global_snap, net, entry.created_at_ms) {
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
        }
        let mut added = 0usize;
        let cidrs_to_add: Vec<(IpNet, u64, u64)> = cidr_counts
            .into_iter()
            .filter(|(net, (cnt, _, _))| {
                *cnt >= threshold && !global_snap.allowlist.iter().any(|allow| allow.contains(net))
            })
            .map(|(net, (_, exp, created))| (net, exp, created))
            .collect();
        if !cidrs_to_add.is_empty() {
            let _guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let current = self.global.load();
            let mut next = (**current).clone();
            let mut changed = false;
            for (net, expires_at_ms, created_at_ms) in cidrs_to_add {
                if next.cidr_rules.len() >= self.max_entries
                    || next.cidr_rules.get(&net).is_some_and(|e| e.is_active(now_ms))
                    || is_cidr_superseded_by_unban(&next, net, created_at_ms)
                {
                    continue;
                }
                Arc::make_mut(&mut next.cidr_rules).insert(
                    net,
                    RuleEntry { verdict: BanVerdict::Tarpit, expires_at_ms, created_at_ms },
                );
                added += 1;
                changed = true;
            }
            if changed {
                self.global.store(Arc::new(next));
            }
        }
        let mut per_shard: Vec<Vec<(IpAddr, u64, u64)>> = (0..self.shards.len()).map(|_| Vec::new()).collect();
        for (ip, (cnt, exp, created)) in ip_counts {
            if cnt >= threshold {
                per_shard[self.shard_idx(ip)].push((ip, exp, created));
            }
        }
        for (idx, entries) in per_shard.into_iter().enumerate() {
            if entries.is_empty() { continue; }
            let shard = &self.shards[idx];
            let _guard = shard.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let current = shard.state.load();
            let mut next = (**current).clone();
            let mut changed = false;
            for (ip, expires_at_ms, created_at_ms) in entries {
                if next.ip_rules.len() >= self.shard_max_entries
                    || next.ip_rules.get(&ip).is_some_and(|e| e.is_active(now_ms))
                    || next.unbanned_ips.get(&ip).is_some_and(|&ts| ts >= created_at_ms)
                {
                    continue;
                }
                Arc::make_mut(&mut next.ip_rules).insert(
                    ip,
                    RuleEntry { verdict: BanVerdict::Tarpit, expires_at_ms, created_at_ms },
                );
                added += 1;
                changed = true;
            }
            if changed {
                shard.state.store(Arc::new(next));
            }
        }
        added
    }
}
