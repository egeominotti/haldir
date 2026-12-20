use crate::enforcement::{EnforcementAction, EnforcementCommand};
use crate::policy::{DeploymentMode, HaldirConfig};

use super::cadence::{record_arrival, update_class_from_cadence};
use super::helpers::{
    activate_epoch, active_epoch_response, audit_epoch_window, build_audit, decision_label,
    default_non_blocked_response, escalate_monitoring, non_blocked_probe_response,
};
use super::{ActorClass, ActorState, ContainmentState, CoreEffect, VirtualTimestamp};

const COMPLEX_SHELL_CMD_LEN: usize = 32;

pub(super) fn handle_decoy_probe(
    state: &mut ActorState,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    allowlisted: bool,
    was_active_epoch: bool,
    effects: &mut Vec<CoreEffect>,
) {
    record_arrival(state, now, policy.classifier.inter_arrival_window);
    update_class_from_cadence(state, &policy.classifier, false, false);

    if was_active_epoch && !allowlisted {
        let response = active_epoch_response(state, policy);
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            None,
            decision,
            policy.shadow_mode,
            "decoy_probe_active_containment",
        )));
        return;
    }

    escalate_monitoring(state);

    let scanner_drop_allowed = !allowlisted
        && state.class == ActorClass::Scanner
        && ((policy.mode == DeploymentMode::Standalone && policy.standalone_scanner_xdp_drop)
            || (matches!(
                policy.mode,
                DeploymentMode::Inline | DeploymentMode::ForwardAuth
            ) && policy.heuristic_blocking));

    if scanner_drop_allowed {
        if policy.shadow_mode {
            let reason = "shadow_scanner_heuristic_drop";
            let action = EnforcementAction::AuditOnly {
                reason: reason.to_owned(),
            };
            effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
                action.clone(),
                None,
                audit_epoch_window(now),
                now.0,
                0,
            )));
            let response = default_non_blocked_response(policy);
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

        if let Some(ip) = state.key.ip() {
            let (ttl_secs, epoch_window) = activate_epoch(
                state,
                ContainmentState::Blocked,
                policy.classifier.block_ttl_secs,
                now,
                policy,
                was_active_epoch,
            );
            let action = EnforcementAction::DropIp { ip, ttl_secs };
            effects.push(CoreEffect::EnqueueEnforcement(EnforcementCommand::new(
                action.clone(),
                None,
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
                "scanner_heuristic_drop",
            )));
            return;
        }
    }

    let response = non_blocked_probe_response(state, policy);
    let decision = decision_label(&response);
    effects.push(response);
    effects.push(CoreEffect::EmitAudit(build_audit(
        now,
        state,
        None,
        None,
        None,
        decision,
        policy.shadow_mode,
        "decoy_probe",
    )));
}

pub(super) fn handle_honeypot_check_probe(
    state: &mut ActorState,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    allowlisted: bool,
    was_active_epoch: bool,
    effects: &mut Vec<CoreEffect>,
) {
    record_arrival(state, now, policy.classifier.inter_arrival_window);
    state.suspicion_score = state.suspicion_score.saturating_add(1);
    if was_active_epoch && !allowlisted {
        let response = active_epoch_response(state, policy);
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            None,
            decision,
            policy.shadow_mode,
            "honeypot_check_probe_active_containment",
        )));
    } else {
        escalate_monitoring(state);
        let response = match policy.mode {
            DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint: 1 },
            DeploymentMode::Inline | DeploymentMode::ForwardAuth => CoreEffect::ForwardUpstream,
        };
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            None,
            decision,
            policy.shadow_mode,
            "honeypot_check_probe",
        )));
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_shell_command(
    state: &mut ActorState,
    has_typos: bool,
    cmd_len: usize,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
    allowlisted: bool,
    was_active_epoch: bool,
    effects: &mut Vec<CoreEffect>,
) {
    record_arrival(state, now, policy.classifier.inter_arrival_window);
    update_class_from_cadence(state, &policy.classifier, true, has_typos);
    if was_active_epoch && !allowlisted {
        let response = active_epoch_response(state, policy);
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            None,
            decision,
            policy.shadow_mode,
            "shell_command_active_containment",
        )));
    } else {
        escalate_monitoring(state);
        let tier_hint = if matches!(state.class, ActorClass::HumanAttacker | ActorClass::AiAgent)
            && (cmd_len >= COMPLEX_SHELL_CMD_LEN || state.suspicion_score > 0)
        {
            1
        } else {
            0
        };
        let response = match policy.mode {
            DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint },
            DeploymentMode::Inline | DeploymentMode::ForwardAuth => CoreEffect::ForwardUpstream,
        };
        let decision = decision_label(&response);
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            None,
            None,
            None,
            decision,
            policy.shadow_mode,
            "shell_command",
        )));
    }
}
