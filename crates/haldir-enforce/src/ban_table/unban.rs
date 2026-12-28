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

/// An address and its /32 or /128 are one target: whichever one the operator names, the bans on
/// both go.
impl BanTable {
    /// Removes the IP-level ban, the host-prefix ban and all session-level bans of canonical `ip`,
    /// recording a wall-clock unban tombstone so stale pre-unban directives cannot resurrect them.
    /// Returns the total number of removed entries.
    pub fn unban_ip(&self, ip: IpAddr) -> usize {
        self.unban_ip_at(ip, now_unix_ms())
    }

    /// [`Self::unban_ip`] with an explicit unban time.
    pub fn unban_ip_at(&self, ip: IpAddr, unbanned_at_ms: u64) -> usize {
        let host = IpNet::from(canonical_ip(ip));
        self.lift_ip_at(ip, unbanned_at_ms)
            .saturating_add(self.lift_cidr_at(host, unbanned_at_ms))
    }

    /// Removes a CIDR-level ban (canonicalized & truncated) and records a wall-clock unban
    /// tombstone so stale pre-unban directives cannot resurrect it. Bans on narrower targets stay,
    /// unless `cidr` is a single address: then this is [`Self::unban_ip`].
    pub fn unban_cidr(&self, cidr: IpNet) -> usize {
        self.unban_cidr_at(cidr, now_unix_ms())
    }

    /// [`Self::unban_cidr`] with an explicit unban time.
    pub fn unban_cidr_at(&self, cidr: IpNet, unbanned_at_ms: u64) -> usize {
        let canon = canonicalize_net(cidr);
        if canon.prefix_len() == canon.max_prefix_len() {
            return self.unban_ip_at(canon.addr(), unbanned_at_ms);
        }
        self.lift_cidr_at(canon, unbanned_at_ms)
    }

    /// Restores the times of earlier unbans, newest first, into a table that has no rules yet: bans
    /// issued before them are not taken back in, and do not count towards the ban of a prefix.
    pub fn restore_unbans(&self, unbans: impl IntoIterator<Item = (IpNet, u64)>) {
        let _write_guard = self.write_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = (**self.state.load()).clone();
        for (net, unbanned_at_ms) in unbans.into_iter().take(self.max_entries) {
            let net = canonicalize_net(net).trunc();
            if net.prefix_len() == net.max_prefix_len() {
                Arc::make_mut(&mut next.unbanned_ips).insert(net.addr(), unbanned_at_ms);
            }
            Arc::make_mut(&mut next.unbanned_cidrs).insert(net, unbanned_at_ms);
        }
        self.state.store(Arc::new(next));
    }

    /// Whether the target of `cmd` was unbanned after the command was issued.
    pub(crate) fn is_lifted(&self, cmd: &EnforcementCommand) -> bool {
        let snapshot = self.state.load();
        match &cmd.action {
            EnforcementAction::DropIp { ip, .. } => {
                is_superseded_by_unban(&snapshot, canonical_ip(*ip), cmd.created_at_ms)
            }
            EnforcementAction::TarpitIp { actor, .. } => actor
                .ip()
                .is_some_and(|ip| is_superseded_by_unban(&snapshot, canonical_ip(ip), cmd.created_at_ms)),
            EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
                is_cidr_superseded_by_unban(&snapshot, canonicalize_net(*cidr).trunc(), cmd.created_at_ms)
            }
            EnforcementAction::RevokeCredential { .. }
            | EnforcementAction::IsolateWorkload { .. }
            | EnforcementAction::AuditOnly { .. } => false,
        }
    }

    /// What keeps blocking `target`, or addresses in it, at `now_ms`. Allowlisted addresses are
    /// never blocked, so bans on them do not count.
    pub fn remaining_bans(&self, target: IpNet, now_ms: u64) -> RemainingBans {
        let target = canonicalize_net(target).trunc();
        let snapshot = self.state.load();
        if snapshot.allowlist.iter().any(|allow| allow.contains(&target)) {
            return RemainingBans::default();
        }
        let mut out = RemainingBans::default();
        for (net, _) in snapshot.cidr_rules.iter().filter(|(_, rule)| rule.is_active(now_ms)) {
            if net.contains(&target) {
                out.covering.push(*net);
            } else if target.contains(net) && !snapshot.allowlist.iter().any(|allow| allow.contains(net)) {
                out.inside += 1;
            }
        }
        out.covering.sort_by_key(|net| std::cmp::Reverse(net.prefix_len()));
        if target.prefix_len() < target.max_prefix_len() {
            let blocked = |ip: &IpAddr| target.contains(ip) && !is_allowlisted(&snapshot.allowlist, *ip);
            let ips = snapshot.ip_rules.iter().filter(|(ip, rule)| rule.is_active(now_ms) && blocked(ip));
            let sessions =
                snapshot.session_rules.iter().filter(|((ip, _), rule)| rule.is_active(now_ms) && blocked(ip));
            out.inside += ips.count() + sessions.count();
        }
        out
    }
}
