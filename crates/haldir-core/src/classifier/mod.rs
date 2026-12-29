use std::collections::VecDeque;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::actor::ActorKey;
use crate::canary::CanaryMatch;
use crate::enforcement::{AuditRecord, EnforcementCommand};
use crate::policy::HaldirConfig;

mod cadence;
mod canary_handlers;
mod helpers;
#[cfg(kani)]
mod kani_proofs;
mod kernel_handlers;
mod offense;
mod peer;
mod peer_mesh;
mod probe_handlers;

pub use helpers::{drop_action_for_ip, ipv6_prefix_cidr_for_ip, tarpit_action_for_actor};
pub use offense::{OffenseEscalation, OffenseLedger, OffenseRecord};
pub use peer::{
    PEER_SYNC_VERSION, PeerSyncEnvelope, bound_peer_ban_lifetime, canonicalize_cidr,
    canonicalize_peer_action, derive_peer_node_id, is_peer_sync_action_permitted,
    is_private_or_mesh_peer_ip,
};
pub use peer_mesh::{
    MAX_PEER_AUDIT_EVENTS, MAX_PEER_SNAPSHOT_BANS, PEER_AUDIT_PATH, PEER_HEALTH_PATH,
    PEER_SNAPSHOT_PATH, PEER_UNBAN_PATH, PeerAuditResponse, PeerHealthResponse,
    PeerSnapshotResponse, PeerUnbanRequest, PeerUnbanTarget, canonicalize_peer_unban_target,
    filter_snapshot_envelope, is_peer_cert_serial_revoked, is_peer_node_revoked,
    normalize_cert_serial_hex,
};
use cadence::record_arrival;
use canary_handlers::handle_canary_trip;
use helpers::{active_epoch_response, build_audit, decision_label, default_non_blocked_response, is_actor_allowlisted};
use kernel_handlers::{handle_kernel_canary_trip, handle_kernel_policy_report};
use probe_handlers::{handle_decoy_probe, handle_honeypot_check_probe, handle_shell_command};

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

impl ActorClass {
    /// Returns the canonical snake_case label for this actor classification.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Benign => "benign",
            Self::Scanner => "scanner",
            Self::HumanAttacker => "human_attacker",
            Self::AiAgent => "ai_agent",
        }
    }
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

    /// Returns the canonical snake_case label for this containment state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassThrough => "pass_through",
            Self::Monitored => "monitored",
            Self::DecoyStateful => "decoy_stateful",
            Self::Tarpitted => "tarpitted",
            Self::Blocked => "blocked",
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
    /// A kernel policy that only detects has matched, maybe on a legitimate process, or the kernel
    /// has stopped a connection to an address that an attacker may have chosen: recorded, never
    /// enforced.
    KernelPolicyReported {
        workload: ActorKey,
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
            let (response, reason) = if was_active_epoch && !allowlisted {
                (
                    active_epoch_response(&state, policy),
                    "backend_fault_active_containment",
                )
            } else {
                (
                    default_non_blocked_response(policy),
                    "backend_fault_fail_open",
                )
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
                reason,
            )));
        }
        Observation::CanaryTripped(canary) => {
            handle_canary_trip(&mut state, canary, now, policy, allowlisted, was_active_epoch, &mut effects);
        }
        Observation::KernelCanaryTripped { workload, remote_ip, rule } => {
            handle_kernel_canary_trip(
                &mut state, workload, remote_ip, rule, now, policy, allowlisted, was_active_epoch, &mut effects,
            );
        }
        Observation::KernelPolicyReported { workload, rule } => {
            handle_kernel_policy_report(
                &state, &workload, &rule, now, policy, allowlisted, was_active_epoch, &mut effects,
            );
        }
        Observation::DecoyProbe => {
            handle_decoy_probe(&mut state, now, policy, allowlisted, was_active_epoch, &mut effects);
        }
        Observation::HoneypotCheckProbe => {
            handle_honeypot_check_probe(&mut state, now, policy, allowlisted, was_active_epoch, &mut effects);
        }
        Observation::ShellCommand { has_typos, cmd_len } => {
            handle_shell_command(
                &mut state, has_typos, cmd_len, now, policy, allowlisted, was_active_epoch, &mut effects,
            );
        }
    }

    (state, effects)
}
