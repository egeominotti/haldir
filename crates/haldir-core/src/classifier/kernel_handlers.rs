use std::net::IpAddr;

use crate::actor::{ActorKey, canonical_ip};
use crate::canary::CanaryId;
use crate::enforcement::{EnforcementAction, EnforcementCommand};
use crate::policy::HaldirConfig;

use super::helpers::{
    activate_epoch, active_epoch_response, audit_epoch_window, build_audit, decision_label,
    default_non_blocked_response, drop_action_for_ip, is_actor_allowlisted,
};
use super::{ActorState, ContainmentState, CoreEffect, VirtualTimestamp};

const KERNEL_RULE_DOMAIN: &[u8] = b"haldir-kernel-rule-v1\0";

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_kernel_canary_trip(
    state: &mut ActorState,
    workload: ActorKey,
    remote_ip: Option<IpAddr>,
    rule: String,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    allowlisted: bool,
    was_active_epoch: bool,
    effects: &mut Vec<CoreEffect>,
) {
    let canonical_remote = remote_ip.map(canonical_ip);
    let target_allowlisted = allowlisted
        || is_actor_allowlisted(&workload, policy)
        || canonical_remote.is_some_and(|ip| policy.is_allowlisted(ip));
    let rule_id = canary_id_from_rule(&rule);

    if target_allowlisted || policy.shadow_mode {
        let reason = if target_allowlisted {
            "allowlisted_kernel_canary"
        } else {
            "shadow_kernel_canary"
        };
        let action = EnforcementAction::AuditOnly {
            reason: reason.to_owned(),
        };
        effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
            action.clone(),
            Some(rule_id),
            audit_epoch_window(now),
            now.0,
            0,
        )));
        let response = if was_active_epoch && !target_allowlisted {
            active_epoch_response(state, policy)
        } else {
            default_non_blocked_response(policy)
        };
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            Some(action),
            decision,
            policy.shadow_mode,
            reason,
        )));
        return;
    }

    let (ttl_secs, epoch_window) = activate_epoch(
        state,
        ContainmentState::Blocked,
        policy.classifier.block_ttl_secs,
        now,
        policy,
        was_active_epoch,
    );

    let action = match canonical_remote {
        Some(ip) => drop_action_for_ip(ip, ttl_secs, policy),
        None => isolate_workload_action_with_fallback(&workload, &state.key, &rule),
    };

    effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
        action.clone(),
        Some(rule_id),
        epoch_window,
        now.0,
        ttl_secs,
    )));
    effects.push(CoreEffect::DenyBlocked);
    effects.push(CoreEffect::EmitAudit(build_audit(
        now,
        state,
        None,
        None,
        Some(action),
        "deny_blocked",
        policy.shadow_mode,
        "kernel_canary_tripped",
    )));
}

fn isolate_workload_action_with_fallback(
    primary: &ActorKey,
    fallback: &ActorKey,
    rule: &str,
) -> EnforcementAction {
    if matches!(primary, ActorKey::Workload { .. }) {
        return isolate_workload_action(primary, rule);
    }
    isolate_workload_action(fallback, rule)
}

pub(super) fn isolate_workload_action(key: &ActorKey, rule: &str) -> EnforcementAction {
    match key {
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => EnforcementAction::IsolateWorkload {
            cluster: cluster.clone(),
            namespace: namespace.clone(),
            pod: pod.clone(),
            pod_ip: pod_ip.map(canonical_ip),
        },
        ActorKey::Ip(ip) | ActorKey::Session { ip, .. } => EnforcementAction::IsolateWorkload {
            cluster: "unknown".to_owned(),
            namespace: "unknown".to_owned(),
            pod: rule.to_owned(),
            pod_ip: Some(canonical_ip(*ip)),
        },
    }
}

fn canary_id_from_rule(rule: &str) -> CanaryId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KERNEL_RULE_DOMAIN);
    hasher.update(rule.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}
