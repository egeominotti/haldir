use crate::canary::CanaryKind;
use crate::canary::CanaryMatch;
use crate::enforcement::{EnforcementAction, EnforcementCommand};
use crate::policy::{DeploymentMode, HaldirConfig};

use super::cadence::record_arrival;
use super::helpers::{
    activate_epoch, active_epoch_response, audit_epoch_window, build_audit, decision_label,
    default_non_blocked_response, drop_action_for_ip, is_ai_tarpit_sink, is_credential_canary,
};
use super::kernel_handlers::isolate_workload_action;
use super::{ActorClass, ActorState, ContainmentState, CoreEffect, VirtualTimestamp};

pub(super) fn handle_canary_trip(
    state: &mut ActorState,
    canary: CanaryMatch,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    allowlisted: bool,
    was_active_epoch: bool,
    effects: &mut Vec<CoreEffect>,
) {
    record_arrival(state, now, policy.classifier.inter_arrival_window);

    if canary.kind == CanaryKind::SemanticNonce {
        state.class = ActorClass::AiAgent;
        if allowlisted || policy.shadow_mode {
            let is_exploit = canary.source.starts_with("exploit_trap:");
            let reason = if allowlisted {
                if is_exploit {
                    format!("allowlisted_{}", canary.source)
                } else {
                    "allowlisted_semantic_canary".to_owned()
                }
            } else if is_exploit {
                format!("shadow_{}", canary.source)
            } else {
                "shadow_semantic_canary".to_owned()
            };
            let action = EnforcementAction::AuditOnly {
                reason: reason.clone(),
            };
            effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
                action.clone(),
                Some(canary.canary_id),
                audit_epoch_window(now),
                now.0,
                0,
            )));
            let response = if was_active_epoch && !allowlisted {
                active_epoch_response(state, policy)
            } else {
                default_non_blocked_response(policy)
            };
            let decision = decision_label(&response);
            effects.push(response);
            effects.push(CoreEffect::EmitAudit(build_audit(
                now,
                state,
                Some(canary.canary_id),
                Some(canary.kind),
                Some(action),
                decision,
                policy.shadow_mode,
                &reason,
            )));
            return;
        }

        let (tarpit_ttl_secs, epoch_window) = activate_epoch(
            state,
            ContainmentState::Tarpitted,
            policy.classifier.tarpit_ttl_secs,
            now,
            policy,
            was_active_epoch,
        );
        let ttl_secs = if state.containment == ContainmentState::Blocked
            && is_ai_tarpit_sink(state, policy)
        {
            let remaining_ms = state.expires_at_ms.saturating_sub(now.0);
            let remaining_secs = remaining_ms.div_ceil(1000);
            tarpit_ttl_secs.max(remaining_secs)
        } else {
            tarpit_ttl_secs
        };
        let action = EnforcementAction::TarpitIp {
            actor: state.key.clone(),
            ttl_secs,
        };
        effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
            action.clone(),
            Some(canary.canary_id),
            epoch_window,
            now.0,
            ttl_secs,
        )));
        let response = if state.containment == ContainmentState::Blocked
            && !is_ai_tarpit_sink(state, policy)
        {
            CoreEffect::DenyBlocked
        } else {
            CoreEffect::ServeTarpit
        };
        let decision = decision_label(&response);
        let audit_reason = if canary.source.starts_with("exploit_trap:") {
            canary.source.as_str()
        } else {
            "semantic_canary_tripped"
        };
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            Some(canary.canary_id),
            Some(canary.kind),
            Some(action),
            decision,
            policy.shadow_mode,
            audit_reason,
        )));
        return;
    }

    if allowlisted || policy.shadow_mode {
        let reason = if allowlisted {
            "allowlisted_hard_canary"
        } else {
            "shadow_hard_canary"
        };
        let action = EnforcementAction::AuditOnly {
            reason: reason.to_owned(),
        };
        effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
            action.clone(),
            Some(canary.canary_id),
            audit_epoch_window(now),
            now.0,
            0,
        )));
        let response = if was_active_epoch && !allowlisted {
            active_epoch_response(state, policy)
        } else {
            default_non_blocked_response(policy)
        };
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            Some(canary.canary_id),
            Some(canary.kind),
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

    if is_credential_canary(canary.kind) {
        let revoke = EnforcementAction::RevokeCredential {
            canary_id: canary.canary_id,
            token_hash: canary.token_hash,
        };
        effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
            revoke,
            Some(canary.canary_id),
            epoch_window,
            now.0,
            ttl_secs,
        )));
    }

    let nat_safe_inline = policy.nat_safe_inline_blocking
        && matches!(
            policy.mode,
            DeploymentMode::Inline | DeploymentMode::ForwardAuth
        );

    let (action, response) = if is_ai_tarpit_sink(state, policy) {
        (
            EnforcementAction::TarpitIp {
                actor: state.key.clone(),
                ttl_secs,
            },
            CoreEffect::ServeTarpit,
        )
    } else if nat_safe_inline {
        (
            EnforcementAction::TarpitIp {
                actor: state.key.clone(),
                ttl_secs,
            },
            CoreEffect::DenyBlocked,
        )
    } else if let Some(ip) = state.key.ip() {
        (
            drop_action_for_ip(ip, ttl_secs, policy),
            CoreEffect::DenyBlocked,
        )
    } else {
        (
            isolate_workload_action(&state.key, "unknown"),
            CoreEffect::DenyBlocked,
        )
    };

    effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
        action.clone(),
        Some(canary.canary_id),
        epoch_window,
        now.0,
        ttl_secs,
    )));
    let decision = decision_label(&response);
    effects.push(response);
    effects.push(CoreEffect::EmitAudit(build_audit(
        now,
        state,
        Some(canary.canary_id),
        Some(canary.kind),
        Some(action),
        decision,
        policy.shadow_mode,
        "hard_canary_tripped",
    )));
}
