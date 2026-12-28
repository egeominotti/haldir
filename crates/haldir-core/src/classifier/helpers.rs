use std::net::IpAddr;

use ipnet::{IpNet, Ipv6Net};

use crate::actor::{ActorKey, canonical_ip};
use crate::canary::{CanaryId, CanaryKind};
use crate::enforcement::{AuditRecord, EnforcementAction};
use crate::policy::{BlockedAiSink, DeploymentMode, HaldirConfig};

use super::{ActorClass, ActorState, ContainmentState, CoreEffect, VirtualTimestamp};

const AUDIT_EPOCH_WINDOW_MS: u64 = 60_000;

pub(super) fn is_actor_allowlisted(key: &ActorKey, policy: &HaldirConfig) -> bool {
    key.ip().is_some_and(|ip| policy.is_allowlisted(ip))
}

/// Returns the canonical truncated IPv6 prefix `IpNet::V6` when `canonical_ip(ip)` is a
/// native IPv6 address and `prefix_len` is configured within `16..128`.
/// IPv4 and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) always return `None`.
pub fn ipv6_prefix_cidr_for_ip(ip: IpAddr, prefix_len: Option<u8>) -> Option<IpNet> {
    let canonical = canonical_ip(ip);
    if let (IpAddr::V6(v6), Some(len)) = (canonical, prefix_len)
        && (16..128).contains(&len)
        && let Ok(net) = Ipv6Net::new(v6, len)
    {
        return Some(IpNet::V6(net.trunc()));
    }
    None
}

/// Builds a `DropIp` or IPv6 prefix `DropCidr` action according to `enforce.ipv6_prefix_ban_len`.
/// IPv4-mapped IPv6 addresses are canonicalized to IPv4 first and remain `/32` `DropIp` bans.
pub fn drop_action_for_ip(
    ip: IpAddr,
    ttl_secs: u64,
    policy: &HaldirConfig,
) -> EnforcementAction {
    if let Some(cidr) = ipv6_prefix_cidr_for_ip(ip, policy.enforce.ipv6_prefix_ban_len) {
        return EnforcementAction::DropCidr { cidr, ttl_secs };
    }
    EnforcementAction::DropIp {
        ip: canonical_ip(ip),
        ttl_secs,
    }
}

/// Builds a `TarpitCidr` (when `actor` is an IP-scoped native IPv6 address and
/// `enforce.ipv6_prefix_ban_len` is configured within `16..128`) or `TarpitIp`
/// (preserving `ActorKey::Session`, IPv4, IPv4-mapped IPv6, and `Workload` targets unchanged).
pub fn tarpit_action_for_actor(
    actor: &ActorKey,
    ttl_secs: u64,
    policy: &HaldirConfig,
) -> EnforcementAction {
    if let ActorKey::Ip(ip) = actor
        && let Some(cidr) = ipv6_prefix_cidr_for_ip(*ip, policy.enforce.ipv6_prefix_ban_len)
    {
        return EnforcementAction::TarpitCidr { cidr, ttl_secs };
    }
    EnforcementAction::TarpitIp {
        actor: actor.clone(),
        ttl_secs,
    }
}

pub(super) const fn scanner_drop_allowed(
    allowlisted: bool,
    class: ActorClass,
    mode: DeploymentMode,
    standalone_scanner_xdp_drop: bool,
    heuristic_blocking: bool,
) -> bool {
    !allowlisted
        && matches!(class, ActorClass::Scanner)
        && ((matches!(mode, DeploymentMode::Standalone) && standalone_scanner_xdp_drop)
            || (matches!(mode, DeploymentMode::Inline | DeploymentMode::ForwardAuth)
                && heuristic_blocking))
}

pub(super) const fn is_credential_canary(kind: CanaryKind) -> bool {
    matches!(
        kind,
        CanaryKind::BearerToken
            | CanaryKind::ApiKey
            | CanaryKind::AwsAccessKey
            | CanaryKind::SshPubKey
    )
}

pub(super) fn is_ai_tarpit_sink(state: &ActorState, policy: &HaldirConfig) -> bool {
    state.class == ActorClass::AiAgent && policy.blocked_ai_sink == BlockedAiSink::Tarpit
}

pub(super) fn active_epoch_response(state: &ActorState, policy: &HaldirConfig) -> CoreEffect {
    if state.containment == ContainmentState::Tarpitted || is_ai_tarpit_sink(state, policy) {
        CoreEffect::ServeTarpit
    } else {
        CoreEffect::DenyBlocked
    }
}

pub(super) const fn default_non_blocked_response(policy: &HaldirConfig) -> CoreEffect {
    match policy.mode {
        DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint: 0 },
        DeploymentMode::Inline | DeploymentMode::ForwardAuth => CoreEffect::ForwardUpstream,
    }
}

pub(super) fn non_blocked_probe_response(state: &ActorState, policy: &HaldirConfig) -> CoreEffect {
    match policy.mode {
        DeploymentMode::Standalone => {
            let tier_hint = if matches!(state.class, ActorClass::HumanAttacker | ActorClass::AiAgent)
                && state.containment == ContainmentState::DecoyStateful
            {
                1
            } else {
                0
            };
            CoreEffect::ServeDecoy { tier_hint }
        }
        DeploymentMode::Inline | DeploymentMode::ForwardAuth => CoreEffect::ForwardUpstream,
    }
}

pub(super) fn escalate_monitoring(state: &mut ActorState) {
    match state.containment {
        ContainmentState::PassThrough => state.containment = ContainmentState::Monitored,
        ContainmentState::Monitored => state.containment = ContainmentState::DecoyStateful,
        ContainmentState::DecoyStateful
        | ContainmentState::Tarpitted
        | ContainmentState::Blocked => {}
    }
}

pub(super) fn activate_epoch(
    state: &mut ActorState,
    target: ContainmentState,
    base_ttl_secs: u64,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    was_active_epoch: bool,
) -> (u64, u64) {
    if !was_active_epoch {
        state.offense_count = state.offense_count.saturating_add(1);
    }
    let ttl_secs = escalated_ttl_secs(
        base_ttl_secs,
        state.offense_count,
        policy.classifier.max_ttl_secs,
    );
    let escalated = target.rank() > state.containment.rank();
    let candidate_expiry = now.0.saturating_add(ttl_secs.saturating_mul(1000));
    if !was_active_epoch {
        state.expires_at_ms = candidate_expiry;
    } else if escalated {
        state.expires_at_ms = state.expires_at_ms.max(candidate_expiry);
    }
    if escalated {
        state.containment = target;
    }
    (ttl_secs, u64::from(state.offense_count))
}

pub(super) fn escalated_ttl_secs(base_ttl_secs: u64, offense_count: u32, max_ttl_secs: u64) -> u64 {
    let shift = offense_count.saturating_sub(1).min(63);
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    base_ttl_secs.saturating_mul(multiplier).min(max_ttl_secs)
}

pub(super) const fn audit_epoch_window(now: VirtualTimestamp) -> u64 {
    now.0 / AUDIT_EPOCH_WINDOW_MS
}

pub(super) const fn decision_label(effect: &CoreEffect) -> &'static str {
    match effect {
        CoreEffect::ForwardUpstream => "forward_upstream",
        CoreEffect::ServeDecoy { .. } => "serve_decoy",
        CoreEffect::ServeTarpit => "serve_tarpit",
        CoreEffect::DenyBlocked => "deny_blocked",
        CoreEffect::EnqueueEnforcement(_) => "enqueue_enforcement",
        CoreEffect::EmitAudit(_) => "emit_audit",
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_audit(
    now: VirtualTimestamp,
    state: &ActorState,
    canary_id: Option<CanaryId>,
    canary_kind: Option<CanaryKind>,
    action: Option<EnforcementAction>,
    decision: &str,
    shadow_mode: bool,
    reason: &str,
) -> AuditRecord {
    AuditRecord {
        timestamp_ms: now.0,
        actor: state.key.clone(),
        actor_class: state.class,
        containment: state.containment,
        offense_count: state.offense_count,
        canary_id,
        canary_kind,
        action,
        decision: decision.to_owned(),
        shadow_mode,
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_gets_the_costly_decoy_only_when_watched_closely_and_worth_it() {
        let mut state = ActorState::new(ActorKey::Ip([192, 0, 2, 1].into()));
        let policy = HaldirConfig { mode: DeploymentMode::Standalone, ..HaldirConfig::default() };
        for (class, containment, tier_hint) in [
            (ActorClass::HumanAttacker, ContainmentState::DecoyStateful, 1),
            (ActorClass::AiAgent, ContainmentState::DecoyStateful, 1),
            (ActorClass::HumanAttacker, ContainmentState::Monitored, 0),
            (ActorClass::Scanner, ContainmentState::DecoyStateful, 0),
        ] {
            (state.class, state.containment) = (class, containment);
            assert_eq!(non_blocked_probe_response(&state, &policy), CoreEffect::ServeDecoy { tier_hint }, "{class:?}");
        }
    }

    #[test]
    fn monitoring_goes_up_step_by_step_and_never_ends_a_ban() {
        use ContainmentState::{Blocked, DecoyStateful, Monitored, PassThrough, Tarpitted};
        let mut state = ActorState::new(ActorKey::Ip([192, 0, 2, 1].into()));
        for (from, to) in [
            (PassThrough, Monitored), (Monitored, DecoyStateful), (DecoyStateful, DecoyStateful),
            (Tarpitted, Tarpitted), (Blocked, Blocked),
        ] {
            state.containment = from;
            escalate_monitoring(&mut state);
            assert_eq!(state.containment, to, "{from:?}");
        }
    }

    #[test]
    fn audits_of_one_minute_share_a_window() {
        let windows = [0, 59_999, 60_000, 180_000].map(|ms| audit_epoch_window(VirtualTimestamp(ms)));
        assert_eq!(windows, [0, 0, 1, 3]);
    }
}
