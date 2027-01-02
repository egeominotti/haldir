use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use super::BanTable;
use super::apply::{is_cidr_superseded_by_unban, is_superseded_by_unban};
use super::ops::{canonicalize_net, is_allowlisted, now_unix_ms};

/// Bans that still apply to an unban target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemainingBans {
    /// Network bans that cover all of the target, narrowest first.
    pub covering: Vec<IpNet>,
    /// Bans on addresses, sessions and smaller networks inside a target network.
    pub inside: usize,
}

impl BanTable {
    pub fn unban_ip(&self, ip: IpAddr) -> usize {
        self.unban_ip_at(ip, now_unix_ms())
    }

    pub fn unban_ip_at(&self, ip: IpAddr, unbanned_at_ms: u64) -> usize {
        let host = IpNet::from(canonical_ip(ip));
        self.lift_ip_at(ip, unbanned_at_ms)
            .saturating_add(self.lift_cidr_at(host, unbanned_at_ms))
    }

    pub fn unban_cidr(&self, cidr: IpNet) -> usize {
        self.unban_cidr_at(cidr, now_unix_ms())
    }

    pub fn unban_cidr_at(&self, cidr: IpNet, unbanned_at_ms: u64) -> usize {
        let canon = canonicalize_net(cidr);
        if canon.prefix_len() == canon.max_prefix_len() {
            return self.unban_ip_at(canon.addr(), unbanned_at_ms);
        }
        self.lift_cidr_at(canon, unbanned_at_ms)
    }

    /// Restores earlier unban tombstones into global and per-IP shards without holding two locks.
    pub fn restore_unbans(&self, unbans: impl IntoIterator<Item = (IpNet, u64)>) {
        let mut cidr_unbans = Vec::new();
        let mut per_shard: Vec<Vec<(IpAddr, u64)>> = (0..self.shards.len()).map(|_| Vec::new()).collect();
        for (net, ts) in unbans.into_iter().take(self.max_entries) {
            let net = canonicalize_net(net).trunc();
            if net.prefix_len() == net.max_prefix_len() {
                let ip = net.addr();
                per_shard[self.shard_idx(ip)].push((ip, ts));
            }
            cidr_unbans.push((net, ts));
        }
        if !cidr_unbans.is_empty() {
            let _guard = self.global_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = (**self.global.load()).clone();
            let map = Arc::make_mut(&mut next.unbanned_cidrs);
            for (net, ts) in cidr_unbans {
                map.entry(net).and_modify(|prev| *prev = (*prev).max(ts)).or_insert(ts);
            }
            self.global.store(Arc::new(next));
        }
        for (idx, entries) in per_shard.into_iter().enumerate() {
            if entries.is_empty() { continue; }
            let shard = &self.shards[idx];
            let _guard = shard.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = (**shard.state.load()).clone();
            let map = Arc::make_mut(&mut next.unbanned_ips);
            for (ip, ts) in entries {
                map.entry(ip).and_modify(|prev| *prev = (*prev).max(ts)).or_insert(ts);
            }
            shard.state.store(Arc::new(next));
        }
    }

    pub(crate) fn is_lifted(&self, cmd: &EnforcementCommand) -> bool {
        match &cmd.action {
            EnforcementAction::DropIp { ip, .. } => {
                let canon = canonical_ip(*ip);
                is_superseded_by_unban(&self.shard_for(canon).state.load(), canon, cmd.created_at_ms)
            }
            EnforcementAction::TarpitIp { actor, .. } => actor.ip().is_some_and(|ip| {
                let canon = canonical_ip(ip);
                is_superseded_by_unban(&self.shard_for(canon).state.load(), canon, cmd.created_at_ms)
            }),
            EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
                is_cidr_superseded_by_unban(&self.global.load(), canonicalize_net(*cidr).trunc(), cmd.created_at_ms)
            }
            EnforcementAction::RevokeCredential { .. }
            | EnforcementAction::IsolateWorkload { .. }
            | EnforcementAction::AuditOnly { .. } => false,
        }
    }

    pub fn remaining_bans(&self, target: IpNet, now_ms: u64) -> RemainingBans {
        let target = canonicalize_net(target).trunc();
        let global = self.global.load();
        if global.allowlist.iter().any(|allow| allow.contains(&target)) {
            return RemainingBans::default();
        }
        let mut out = RemainingBans::default();
        for (net, _) in global.cidr_rules.iter().filter(|(_, rule)| rule.is_active(now_ms)) {
            if net.contains(&target) {
                out.covering.push(*net);
            } else if target.contains(net) && !global.allowlist.iter().any(|allow| allow.contains(net)) {
                out.inside += 1;
            }
        }
        out.covering.sort_by_key(|net| std::cmp::Reverse(net.prefix_len()));
        if target.prefix_len() < target.max_prefix_len() {
            let blocked = |ip: &IpAddr| target.contains(ip) && !is_allowlisted(&global.allowlist, *ip);
            for shard in self.shards.iter() {
                let snap = shard.state.load();
                let ips = snap.ip_rules.iter().filter(|(ip, rule)| rule.is_active(now_ms) && blocked(ip));
                let sessions = snap.session_rules.iter().filter(|((ip, _), rule)| rule.is_active(now_ms) && blocked(ip));
                out.inside += ips.count() + sessions.count();
            }
        }
        out
    }
}
