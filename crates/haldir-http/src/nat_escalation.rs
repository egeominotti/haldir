use std::net::IpAddr;

use haldir_core::{
    ActorKey, CanaryId, EnforcementAction, EnforcementCommand, HaldirConfig, canonical_ip,
    ipv6_prefix_cidr_for_ip,
};

use crate::proxy_warnings::warn_banned_proxy;
use crate::state::HttpState;

/// Tarpits a whole IP or IPv6 prefix once `classifier.nat_escalation_sessions` of its sessions are
/// banned at the same time. Escalated TTLs do not make that threshold easier to reach.
/// Called after each ban for a request.
pub(crate) fn maybe_escalate_nat_sessions(
    state: &HttpState, policy: &HaldirConfig, actor_key: &ActorKey,
    canary_id: Option<CanaryId>, cmds: &mut Vec<EnforcementCommand>, now_ms: u64,
) {
    warn_banned_proxy(actor_key.ip(), policy);
    let threshold = policy.classifier.nat_escalation_sessions as usize;
    if !policy.nat_safe_inline_blocking || threshold == 0 || policy.shadow_mode { return; }
    let ActorKey::Session { ip, .. } = actor_key else { return };
    let canon_ip = canonical_ip(*ip);
    if policy.is_allowlisted(canon_ip) { return; }
    let Some(src_cmd) = cmds.iter().find(|c| {
        matches!(c.action, EnforcementAction::TarpitIp { actor: ActorKey::Session { .. }, .. })
    }) else { return };
    let ttl_secs = src_cmd.ttl_secs.max(1);
    let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
    let cidr_covered = ipv6_prefix_cidr_for_ip(canon_ip, policy.enforce.ipv6_prefix_ban_len)
        .is_some_and(|c| state.ban_table.has_active_cidr_rule(c, now_ms));
    if canon_ip.is_ipv6() && !state.ban_table.has_active_ip_rule(canon_ip, now_ms) && !cidr_covered {
        let host_cmd = EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(canon_ip), ttl_secs },
            canary_id, epoch_window, now_ms, ttl_secs,
        );
        state.ban_table.apply(&host_cmd, now_ms);
        cmds.push(host_cmd);
        tracing::warn!(
            target: "haldir::audit", client_ip = %canon_ip, ttl_secs, "ipv6_host_tarpit_applied"
        );
    }
    let window_ms = nat_window_ms(state, policy, canon_ip, now_ms);
    let (action, active_sessions, target_label) =
        if let Some(cidr) = ipv6_prefix_cidr_for_ip(canon_ip, policy.enforce.ipv6_prefix_ban_len) {
            if policy.allowlist_cidrs.iter().any(|a| a.contains(&cidr))
                || state.ban_table.has_active_cidr_rule(cidr, now_ms)
            {
                return;
            }
            let cnt = state.ban_table.recent_session_count_for_cidr(cidr, window_ms, now_ms);
            if cnt < threshold { return; }
            (EnforcementAction::TarpitCidr { cidr, ttl_secs }, cnt, cidr.to_string())
        } else {
            if state.ban_table.has_active_ip_rule(canon_ip, now_ms) { return; }
            let cnt = state.ban_table.recent_session_count_for_ip(canon_ip, window_ms, now_ms);
            if cnt < threshold { return; }
            (EnforcementAction::TarpitIp { actor: ActorKey::Ip(canon_ip), ttl_secs }, cnt, canon_ip.to_string())
        };
    let escalated = EnforcementCommand::new(action, canary_id, epoch_window, now_ms, ttl_secs);
    state.ban_table.apply(&escalated, now_ms);
    cmds.push(escalated);
    metrics::counter!("haldir_nat_session_escalations_total").increment(1);
    tracing::warn!(
        target: "haldir::audit", client_ip = %canon_ip, escalation_target = %target_label,
        active_sessions, threshold, ttl_secs, "escalated rotating NAT sessions to IP/CIDR tarpit"
    );
}

/// The bans counted here are those that would still be active had they not been escalated. Once the
/// address has a repeat offence that is not known ban by ban, so the shorter TTL applies.
fn nat_window_ms(state: &HttpState, policy: &HaldirConfig, ip: IpAddr, now_ms: u64) -> u64 {
    let cfg = &policy.classifier;
    let escalated = state.ban_table.offense_count(ip, now_ms, policy) > 1;
    let secs = if escalated {
        cfg.tarpit_ttl_secs
    } else {
        cfg.tarpit_ttl_secs.max(cfg.block_ttl_secs).max(policy.sentinel.tarpit_ttl_secs)
    };
    secs.saturating_mul(1_000)
}
