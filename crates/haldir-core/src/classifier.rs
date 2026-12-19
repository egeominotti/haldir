use std::collections::VecDeque;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::actor::{ActorKey, canonical_ip};
use crate::canary::{CanaryId, CanaryKind, CanaryMatch};
use crate::enforcement::{AuditRecord, EnforcementAction, EnforcementCommand};
use crate::policy::{BlockedAiSink, ClassifierConfig, DeploymentMode, HaldirConfig};

const KERNEL_RULE_DOMAIN: &[u8] = b"haldir-kernel-rule-v1\0";
const AUDIT_EPOCH_WINDOW_MS: u64 = 60_000;
const INTERACTIVE_MIN_INTERVALS: usize = 3;
const COMPLEX_SHELL_CMD_LEN: usize = 32;

/// Deterministic monotonic timestamp in milliseconds provided by the caller or simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct VirtualTimestamp(pub u64);

/// Behavioral classification assigned to an actor across HTTP, SSH, and runtime surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorClass {
    #[default]
    Unknown,
    Benign,
    Scanner,
    HumanAttacker,
    AiAgent,
}

/// Containment lifecycle state, strictly monotonic within an active TTL epoch.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentState {
    #[default]
    PassThrough,
    Monitored,
    DecoyStateful,
    Tarpitted,
    Blocked,
}

impl ContainmentState {
    /// Returns the numeric severity rank matching `Rank(s)` in `HaldirSafety.tla`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::PassThrough => 0,
            Self::Monitored => 1,
            Self::DecoyStateful => 2,
            Self::Tarpitted => 3,
            Self::Blocked => 4,
        }
    }

    const fn is_active_containment(self) -> bool {
        matches!(self, Self::Tarpitted | Self::Blocked)
    }
}

/// Bounded per-actor state updated purely by [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorState {
    pub key: ActorKey,
    pub class: ActorClass,
    pub containment: ContainmentState,
    pub expires_at_ms: u64,
    pub offense_count: u32,
    pub suspicion_score: u32,
    pub inter_arrival_ms: VecDeque<u64>,
    pub last_seen_ms: Option<u64>,
}

impl ActorState {
    /// Initializes a clean `Unknown` / `PassThrough` state for the given actor key.
    pub fn new(key: ActorKey) -> Self {
        Self {
            key,
            class: ActorClass::Unknown,
            containment: ContainmentState::PassThrough,
            expires_at_ms: 0,
            offense_count: 0,
            suspicion_score: 0,
            inter_arrival_ms: VecDeque::new(),
            last_seen_ms: None,
        }
    }
}

/// Pure input events evaluated by the multi-signal classifier and containment FSM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Observation {
    NormalRequest,
    DecoyProbe,
    CanaryTripped(CanaryMatch),
    KernelCanaryTripped {
        workload: ActorKey,
        remote_ip: Option<IpAddr>,
        rule: String,
    },
    HoneypotCheckProbe,
    ShellCommand {
        has_typos: bool,
        cmd_len: usize,
    },
    BackendFault,
}

/// Side-effect directives returned by [`evaluate`] for surface adapters and storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreEffect {
    ForwardUpstream,
    ServeDecoy { tier_hint: u8 },
    ServeTarpit,
    DenyBlocked,
    EnqueueEnforcement(EnforcementCommand),
    EmitAudit(AuditRecord),
}

/// Pure Sans-IO state transition function aligning with `formal/tla/HaldirSafety.tla`.
///
/// Guarantees:
/// - Allowlisted actors (including IPv4-mapped IPv6 forms) never enter `Tarpitted`/`Blocked`
///   and never emit `DropIp` or `TarpitIp`.
/// - Containment is strictly monotonic within an active TTL epoch (`now < expires_at_ms`);
///   when `now >= expires_at_ms`, `Tarpitted`/`Blocked` decay to `Monitored` while retaining
///   `offense_count` for capped exponential TTL escalation.
/// - `BackendFault` on non-blocked actors in `Inline`/`ForwardAuth` strictly fails open
///   via [`CoreEffect::ForwardUpstream`].
pub fn evaluate(
    mut state: ActorState,
    obs: Observation,
    now: VirtualTimestamp,
    policy: &HaldirConfig,
) -> (ActorState, Vec<CoreEffect>) {
    let allowlisted = is_actor_allowlisted(&state.key, policy);

    let was_active_epoch = if state.containment.is_active_containment() {
        if now.0 >= state.expires_at_ms {
            state.containment = ContainmentState::Monitored;
            state.expires_at_ms = 0;
            false
        } else {
            true
        }
    } else {
        false
    };

    let mut effects = Vec::with_capacity(4);

    match obs {
        Observation::NormalRequest => {
            if state.class == ActorClass::Unknown {
                state.class = ActorClass::Benign;
            }
            record_arrival(&mut state, now, policy.classifier.inter_arrival_window);
            if was_active_epoch && !allowlisted {
                effects.push(active_epoch_response(&state, policy));
            } else {
                effects.push(default_non_blocked_response(policy));
            }
        }
        Observation::BackendFault => {
            if was_active_epoch && !allowlisted {
                let response = active_epoch_response(&state, policy);
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "backend_fault_active_containment",
                )));
            } else {
                let response = default_non_blocked_response(policy);
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "backend_fault_fail_open",
                )));
            }
        }
        Observation::CanaryTripped(canary) => {
            handle_canary_trip(
                &mut state,
                canary,
                now,
                policy,
                allowlisted,
                was_active_epoch,
                &mut effects,
            );
        }
        Observation::KernelCanaryTripped {
            workload,
            remote_ip,
            rule,
        } => {
            handle_kernel_canary_trip(
                &mut state,
                workload,
                remote_ip,
                rule,
                now,
                policy,
                allowlisted,
                was_active_epoch,
                &mut effects,
            );
        }
        Observation::DecoyProbe => {
            handle_decoy_probe(
                &mut state,
                now,
                policy,
                allowlisted,
                was_active_epoch,
                &mut effects,
            );
        }
        Observation::HoneypotCheckProbe => {
            record_arrival(&mut state, now, policy.classifier.inter_arrival_window);
            state.suspicion_score = state.suspicion_score.saturating_add(1);
            if was_active_epoch && !allowlisted {
                let response = active_epoch_response(&state, policy);
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "honeypot_check_probe_active_containment",
                )));
            } else {
                escalate_monitoring(&mut state);
                let response = match policy.mode {
                    DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint: 1 },
                    DeploymentMode::Inline | DeploymentMode::ForwardAuth => {
                        CoreEffect::ForwardUpstream
                    }
                };
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "honeypot_check_probe",
                )));
            }
        }
        Observation::ShellCommand { has_typos, cmd_len } => {
            record_arrival(&mut state, now, policy.classifier.inter_arrival_window);
            update_class_from_cadence(&mut state, &policy.classifier, true, has_typos);
            if was_active_epoch && !allowlisted {
                let response = active_epoch_response(&state, policy);
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "shell_command_active_containment",
                )));
            } else {
                escalate_monitoring(&mut state);
                let tier_hint = if matches!(
                    state.class,
                    ActorClass::HumanAttacker | ActorClass::AiAgent
                ) && (cmd_len >= COMPLEX_SHELL_CMD_LEN || state.suspicion_score > 0)
                {
                    1
                } else {
                    0
                };
                let response = match policy.mode {
                    DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint },
                    DeploymentMode::Inline | DeploymentMode::ForwardAuth => {
                        CoreEffect::ForwardUpstream
                    }
                };
                let decision = decision_label(&response);
                effects.push(response);
                effects.push(CoreEffect::EmitAudit(build_audit(
                    now,
                    &state,
                    None,
                    None,
                    None,
                    decision,
                    policy.shadow_mode,
                    "shell_command",
                )));
            }
        }
    }

    (state, effects)
}

fn handle_canary_trip(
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
            let reason = if allowlisted {
                "allowlisted_semantic_canary"
            } else {
                "shadow_semantic_canary"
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
        effects.push(response);
        effects.push(CoreEffect::EmitAudit(build_audit(
            now,
            state,
            Some(canary.canary_id),
            Some(canary.kind),
            Some(action),
            decision,
            policy.shadow_mode,
            "semantic_canary_tripped",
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
            EnforcementAction::DropIp { ip, ttl_secs },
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

#[allow(clippy::too_many_arguments)]
fn handle_kernel_canary_trip(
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
        Some(ip) => EnforcementAction::DropIp { ip, ttl_secs },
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

fn handle_decoy_probe(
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

fn is_actor_allowlisted(key: &ActorKey, policy: &HaldirConfig) -> bool {
    key.ip().is_some_and(|ip| policy.is_allowlisted(ip))
}

const fn is_credential_canary(kind: CanaryKind) -> bool {
    matches!(
        kind,
        CanaryKind::BearerToken
            | CanaryKind::ApiKey
            | CanaryKind::AwsAccessKey
            | CanaryKind::SshPubKey
    )
}

fn is_ai_tarpit_sink(state: &ActorState, policy: &HaldirConfig) -> bool {
    state.class == ActorClass::AiAgent && policy.blocked_ai_sink == BlockedAiSink::Tarpit
}

fn active_epoch_response(state: &ActorState, policy: &HaldirConfig) -> CoreEffect {
    if state.containment == ContainmentState::Tarpitted || is_ai_tarpit_sink(state, policy) {
        CoreEffect::ServeTarpit
    } else {
        CoreEffect::DenyBlocked
    }
}

const fn default_non_blocked_response(policy: &HaldirConfig) -> CoreEffect {
    match policy.mode {
        DeploymentMode::Standalone => CoreEffect::ServeDecoy { tier_hint: 0 },
        DeploymentMode::Inline | DeploymentMode::ForwardAuth => CoreEffect::ForwardUpstream,
    }
}

fn non_blocked_probe_response(state: &ActorState, policy: &HaldirConfig) -> CoreEffect {
    match policy.mode {
        DeploymentMode::Standalone => {
            let tier_hint = if matches!(
                state.class,
                ActorClass::HumanAttacker | ActorClass::AiAgent
            ) && state.containment == ContainmentState::DecoyStateful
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

fn escalate_monitoring(state: &mut ActorState) {
    match state.containment {
        ContainmentState::PassThrough => state.containment = ContainmentState::Monitored,
        ContainmentState::Monitored => state.containment = ContainmentState::DecoyStateful,
        ContainmentState::DecoyStateful
        | ContainmentState::Tarpitted
        | ContainmentState::Blocked => {}
    }
}

fn activate_epoch(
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

fn escalated_ttl_secs(base_ttl_secs: u64, offense_count: u32, max_ttl_secs: u64) -> u64 {
    let shift = offense_count.saturating_sub(1).min(63);
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    base_ttl_secs.saturating_mul(multiplier).min(max_ttl_secs)
}

const fn audit_epoch_window(now: VirtualTimestamp) -> u64 {
    now.0 / AUDIT_EPOCH_WINDOW_MS
}

fn record_arrival(state: &mut ActorState, now: VirtualTimestamp, max_window: usize) {
    if max_window == 0 {
        state.last_seen_ms = Some(now.0);
        return;
    }

    match state.last_seen_ms {
        Some(prev) if now.0 >= prev => {
            state.inter_arrival_ms.push_back(now.0 - prev);
            while state.inter_arrival_ms.len() > max_window {
                state.inter_arrival_ms.pop_front();
            }
            state.last_seen_ms = Some(now.0);
        }
        Some(_) => {
            // Ignore non-monotonic timestamps so inter-arrival intervals stay unbiased.
        }
        None => {
            state.last_seen_ms = Some(now.0);
        }
    }
}

fn update_class_from_cadence(
    state: &mut ActorState,
    cfg: &ClassifierConfig,
    is_shell: bool,
    has_typos: bool,
) {
    // Confirmed or classified AI agents are never downgraded by heuristic signals.
    if state.class == ActorClass::AiAgent {
        return;
    }

    if is_shell && has_typos {
        state.class = ActorClass::HumanAttacker;
        return;
    }

    if is_sawtooth_cadence(&state.inter_arrival_ms, cfg) {
        if state.class != ActorClass::HumanAttacker {
            state.class = ActorClass::AiAgent;
        }
        return;
    }

    if state.class == ActorClass::HumanAttacker {
        return;
    }

    if is_scanner_cadence(&state.inter_arrival_ms, cfg) {
        state.class = ActorClass::Scanner;
        return;
    }

    if is_interactive_human_jitter(&state.inter_arrival_ms, cfg) {
        state.class = ActorClass::HumanAttacker;
    }
}

fn is_sawtooth_cadence(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    let mut seen_pause = false;
    let mut burst_run = 0usize;

    for &dt in intervals {
        if dt >= cfg.ai_pause_min_ms {
            seen_pause = true;
            burst_run = 0;
        } else if seen_pause && dt <= cfg.ai_burst_max_ms {
            burst_run = burst_run.saturating_add(1);
            if burst_run >= 2 {
                return true;
            }
        } else {
            seen_pause = false;
            burst_run = 0;
        }
    }

    false
}

fn is_scanner_cadence(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    if intervals.len() < cfg.scanner_min_events {
        return false;
    }

    let mut sorted: Vec<u64> = intervals.iter().copied().collect();
    sorted.sort_unstable();

    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return false;
    };
    let Some(median) = sorted_median(&sorted) else {
        return false;
    };

    median < cfg.scanner_median_interval_ms
        && max.saturating_sub(min) <= cfg.scanner_median_interval_ms
}

fn is_interactive_human_jitter(intervals: &VecDeque<u64>, cfg: &ClassifierConfig) -> bool {
    if intervals.len() < INTERACTIVE_MIN_INTERVALS {
        return false;
    }

    let mut sorted: Vec<u64> = intervals.iter().copied().collect();
    sorted.sort_unstable();

    let (Some(&min), Some(&max)) = (sorted.first(), sorted.last()) else {
        return false;
    };
    let Some(median) = sorted_median(&sorted) else {
        return false;
    };

    median >= cfg.scanner_median_interval_ms && max > min
}

fn sorted_median(sorted: &[u64]) -> Option<u64> {
    let len = sorted.len();
    if len == 0 {
        return None;
    }
    let mid = len / 2;
    if len % 2 == 1 {
        sorted.get(mid).copied()
    } else {
        let a = *sorted.get(mid.saturating_sub(1))?;
        let b = *sorted.get(mid)?;
        Some((a / 2).saturating_add(b / 2).saturating_add((a % 2 + b % 2) / 2))
    }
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

fn isolate_workload_action(key: &ActorKey, rule: &str) -> EnforcementAction {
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

const fn decision_label(effect: &CoreEffect) -> &'static str {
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
fn build_audit(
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

#[cfg(kani)]
#[kani::proof]
fn verify_allowlist_and_zero_fp_invariants() {
    use std::net::Ipv4Addr;

    use ipnet::{IpNet, Ipv4Net};

    let Ok(allow_net) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return;
    };
    let mode = if kani::any::<bool>() {
        DeploymentMode::Inline
    } else {
        DeploymentMode::ForwardAuth
    };
    let policy = HaldirConfig {
        mode,
        shadow_mode: kani::any::<bool>(),
        heuristic_blocking: false,
        allowlist_cidrs: vec![IpNet::V4(allow_net)],
        blocked_ai_sink: if kani::any::<bool>() {
            BlockedAiSink::Tarpit
        } else {
            BlockedAiSink::Drop
        },
        ..HaldirConfig::default()
    };

    // Case 1: Allowlisted actors never reach Blocked or Tarpitted or receive DropIp/TarpitIp.
    let allow_ip = IpAddr::V4(Ipv4Addr::new(10, kani::any(), kani::any(), kani::any()));
    let mut allow_state = ActorState::new(ActorKey::Ip(allow_ip));
    let mut t: u64 = 0;
    for _ in 0..3 {
        let dt: u64 = kani::any();
        t = t.saturating_add(dt);
        let choice: u8 = kani::any();
        let obs = match choice % 8 {
            0 => Observation::NormalRequest,
            1 => Observation::DecoyProbe,
            2 => Observation::HoneypotCheckProbe,
            3 => Observation::BackendFault,
            4 => Observation::ShellCommand {
                has_typos: kani::any(),
                cmd_len: kani::any::<usize>() % 128,
            },
            5 => Observation::CanaryTripped(CanaryMatch {
                canary_id: CanaryId([1; 8]),
                kind: CanaryKind::SemanticNonce,
                token_hash: [2; 32],
                source: String::new(),
            }),
            6 => Observation::CanaryTripped(CanaryMatch {
                canary_id: CanaryId([3; 8]),
                kind: CanaryKind::AwsAccessKey,
                token_hash: [4; 32],
                source: String::new(),
            }),
            _ => Observation::KernelCanaryTripped {
                workload: ActorKey::Ip(allow_ip),
                remote_ip: if kani::any::<bool>() {
                    Some(allow_ip)
                } else {
                    None
                },
                rule: String::new(),
            },
        };
        let (next, effects) = evaluate(allow_state, obs, VirtualTimestamp(t), &policy);
        assert!(!matches!(
            next.containment,
            ContainmentState::Tarpitted | ContainmentState::Blocked
        ));
        for effect in &effects {
            if let CoreEffect::EnqueueEnforcement(cmd) = effect {
                assert!(!matches!(
                    cmd.action,
                    EnforcementAction::DropIp { .. } | EnforcementAction::TarpitIp { .. }
                ));
            }
        }
        allow_state = next;
    }

    // Case 2: Non-canary inline/forward_auth sequences never reach Blocked/Tarpitted
    // and BackendFault strictly fails open with ForwardUpstream.
    let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, kani::any()));
    let mut ext_state = ActorState::new(ActorKey::Ip(ext_ip));
    let mut t2: u64 = 0;
    for _ in 0..3 {
        let dt: u64 = kani::any();
        t2 = t2.saturating_add(dt);
        let choice: u8 = kani::any();
        let is_fault = choice % 5 == 3;
        let obs = match choice % 5 {
            0 => Observation::NormalRequest,
            1 => Observation::DecoyProbe,
            2 => Observation::HoneypotCheckProbe,
            3 => Observation::BackendFault,
            _ => Observation::ShellCommand {
                has_typos: kani::any(),
                cmd_len: kani::any::<usize>() % 128,
            },
        };
        let (next, effects) = evaluate(ext_state, obs, VirtualTimestamp(t2), &policy);
        assert!(!matches!(
            next.containment,
            ContainmentState::Tarpitted | ContainmentState::Blocked
        ));
        for effect in &effects {
            if let CoreEffect::EnqueueEnforcement(cmd) = effect {
                assert!(!matches!(
                    cmd.action,
                    EnforcementAction::DropIp { .. } | EnforcementAction::TarpitIp { .. }
                ));
            }
        }
        if is_fault {
            assert!(effects.iter().any(|e| matches!(e, CoreEffect::ForwardUpstream)));
        }
        ext_state = next;
    }
}
