//! What a kernel driver should hold for a target, read from the merged rules of the table.

use std::net::IpAddr;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use super::ops::{canonicalize_net, is_allowlisted};
use super::types::{BanSnapshot, WorkloadKey};
use super::{BanTable, BanVerdict, RuleEntry};
use crate::time_left::set_ttl_secs;

impl BanTable {
    /// The command to carry out for the target of `cmd` at `now_ms`: the verdict decided last, for
    /// the longest time left among the rules that agree with it. A kernel set or map has one entry
    /// per target, and an old command delivered late would replace a newer decision there.
    ///
    /// `None` when no rule is in force, because the ban is over, was lifted or is allowlisted, and
    /// for commands without an address.
    pub fn in_force(&self, cmd: &EnforcementCommand, now_ms: u64) -> Option<EnforcementCommand> {
        let snapshot = self.state.load();
        let (rule, action) = match &cmd.action {
            EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
                let cidr = canonicalize_net(*cidr).trunc();
                if snapshot.allowlist.iter().any(|allowed| allowed.contains(&cidr)) {
                    return None;
                }
                let rule = *snapshot.cidr_rules.get(&cidr).filter(|rule| rule.is_active(now_ms))?;
                let action = match rule.verdict {
                    BanVerdict::Drop => EnforcementAction::DropCidr { cidr, ttl_secs: 0 },
                    BanVerdict::Tarpit => EnforcementAction::TarpitCidr { cidr, ttl_secs: 0 },
                    BanVerdict::Allow => return None,
                };
                (rule, action)
            }
            EnforcementAction::DropIp { ip, .. } => address_rule(&snapshot, *ip, None, now_ms)?,
            EnforcementAction::TarpitIp { actor, .. } => {
                address_rule(&snapshot, actor.ip()?, Some(actor), now_ms)?
            }
            EnforcementAction::RevokeCredential { .. }
            | EnforcementAction::IsolateWorkload { .. }
            | EnforcementAction::AuditOnly { .. } => return None,
        };
        let mut out = EnforcementCommand { action, created_at_ms: now_ms, ..cmd.clone() };
        set_ttl_secs(&mut out, rule.expires_at_ms.saturating_sub(now_ms).div_ceil(1_000));
        Some(out)
    }

    /// The bans of `target` itself that are in force at `now_ms`, each as a command for the time it has
    /// left: of the address with its sessions, and of the network. Allowlisted targets have none.
    pub(crate) fn bans_of(&self, target: IpNet, now_ms: u64) -> Vec<EnforcementCommand> {
        let target = canonicalize_net(target).trunc();
        let snapshot = self.state.load();
        if snapshot.allowlist.iter().any(|allowed| allowed.contains(&target)) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut push = |rule: &RuleEntry, dropped: EnforcementAction, tarpitted: EnforcementAction| {
            if rule.verdict != BanVerdict::Allow && rule.is_active(now_ms) {
                let action = if rule.verdict == BanVerdict::Drop { dropped } else { tarpitted };
                let ttl_secs = rule.expires_at_ms.saturating_sub(now_ms).div_ceil(1_000);
                let mut cmd = EnforcementCommand::new(action, None, 0, now_ms, ttl_secs);
                set_ttl_secs(&mut cmd, ttl_secs);
                out.push(cmd);
            }
        };
        if let Some(rule) = snapshot.cidr_rules.get(&target) {
            let (cidr, ttl_secs) = (target, 0);
            push(rule, EnforcementAction::DropCidr { cidr, ttl_secs }, EnforcementAction::TarpitCidr { cidr, ttl_secs });
        }
        if target.prefix_len() == target.max_prefix_len() {
            let (ip, ttl_secs) = (target.addr(), 0);
            let sessions = snapshot.session_rules.iter().filter(|((rule_ip, _), _)| *rule_ip == ip);
            let actors = sessions.map(|((ip, fp), rule)| (rule, ActorKey::Session { ip: *ip, fingerprint: *fp }));
            for (rule, actor) in snapshot.ip_rules.get(&ip).map(|rule| (rule, ActorKey::Ip(ip))).into_iter().chain(actors) {
                push(rule, EnforcementAction::DropIp { ip, ttl_secs }, EnforcementAction::TarpitIp { actor, ttl_secs });
            }
        }
        out
    }

    /// Prefixes of one address family to drop as a whole at `now_ms`, with the end of each ban.
    /// Leaves out prefixes with an allowlisted address in them.
    pub(crate) fn dropped_prefixes(&self, v4: bool, now_ms: u64) -> Vec<(IpNet, u64)> {
        let snapshot = self.state.load();
        let exempt = |net: &IpNet| snapshot.allowlist.iter().any(|a| a.contains(net) || net.contains(a));
        snapshot
            .cidr_rules
            .iter()
            .filter(|(net, rule)| {
                matches!(net, IpNet::V4(_)) == v4
                    && rule.verdict == BanVerdict::Drop
                    && rule.is_active(now_ms)
                    && !exempt(net)
            })
            .map(|(net, rule)| (*net, rule.expires_at_ms))
            .collect()
    }
}

/// The rule for all traffic of `ip`. A session or a workload is sent to the tarpit alone, but the
/// kernel sees only its address, so those rules count too: the address must stay reachable.
fn address_rule(
    snapshot: &BanSnapshot,
    ip: IpAddr,
    actor: Option<&ActorKey>,
    now_ms: u64,
) -> Option<(RuleEntry, EnforcementAction)> {
    let ip = canonical_ip(ip);
    if is_allowlisted(&snapshot.allowlist, ip) {
        return None;
    }
    let sessions = snapshot.session_rules.iter().filter(|((rule_ip, _), _)| *rule_ip == ip);
    let workload = match actor {
        Some(ActorKey::Workload { cluster, namespace, pod, .. }) => snapshot.workload_rules.get(&WorkloadKey {
            cluster: cluster.clone(),
            namespace: namespace.clone(),
            pod: pod.clone(),
        }),
        _ => None,
    };
    let rules: Vec<RuleEntry> = snapshot
        .ip_rules
        .get(&ip)
        .into_iter()
        .chain(sessions.map(|(_, rule)| rule).chain(workload).filter(|rule| rule.verdict == BanVerdict::Tarpit))
        .filter(|rule| rule.is_active(now_ms))
        .copied()
        .collect();
    let last = *rules.iter().max_by_key(|rule| (rule.created_at_ms, rule.verdict == BanVerdict::Tarpit))?;
    let longest = *rules.iter().filter(|rule| rule.verdict == last.verdict).max_by_key(|rule| rule.expires_at_ms)?;
    let action = match last.verdict {
        BanVerdict::Drop => EnforcementAction::DropIp { ip, ttl_secs: 0 },
        BanVerdict::Tarpit => EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), ttl_secs: 0 },
        BanVerdict::Allow => return None,
    };
    Some((longest, action))
}
