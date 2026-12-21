use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};

use crate::actor::{ActorKey, canonical_ip};
use crate::canary::{CanaryId, CanaryKind};
use crate::classifier::{ActorClass, ContainmentState};

const IDEMPOTENCY_DOMAIN: &[u8] = b"haldir-enforcement-idempotency-v1\0";

/// Typed enforcement directive emitted by `haldir-core` and consumed by local/external drivers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EnforcementAction {
    DropIp {
        ip: IpAddr,
        ttl_secs: u64,
    },
    DropCidr {
        cidr: IpNet,
        ttl_secs: u64,
    },
    TarpitIp {
        actor: ActorKey,
        ttl_secs: u64,
    },
    TarpitCidr {
        cidr: IpNet,
        ttl_secs: u64,
    },
    RevokeCredential {
        canary_id: CanaryId,
        token_hash: [u8; 32],
    },
    IsolateWorkload {
        cluster: String,
        namespace: String,
        pod: String,
        pod_ip: Option<IpAddr>,
    },
    AuditOnly {
        reason: String,
    },
}

impl EnforcementAction {
    /// Returns the canonical snake_case action identifier for structured SIEM logs.
    pub const fn action_kind(&self) -> &'static str {
        match self {
            Self::DropIp { .. } => "drop_ip",
            Self::DropCidr { .. } => "drop_cidr",
            Self::TarpitIp { .. } => "tarpit_ip",
            Self::TarpitCidr { .. } => "tarpit_cidr",
            Self::RevokeCredential { .. } => "revoke_credential",
            Self::IsolateWorkload { .. } => "isolate_workload",
            Self::AuditOnly { .. } => "audit_only",
        }
    }

    /// Returns a stable numeric discriminant tag used in idempotency hashing.
    pub const fn discriminant(&self) -> u8 {
        match self {
            Self::DropIp { .. } => 1,
            Self::TarpitIp { .. } => 2,
            Self::RevokeCredential { .. } => 3,
            Self::IsolateWorkload { .. } => 4,
            Self::AuditOnly { .. } => 5,
            Self::DropCidr { .. } => 6,
            Self::TarpitCidr { .. } => 7,
        }
    }
}

/// Durable, idempotent enforcement command queued atomically in the storage outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementCommand {
    pub idempotency_key: [u8; 32],
    pub action: EnforcementAction,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
}

impl EnforcementCommand {
    /// Constructs an [`EnforcementCommand`] with a deterministic BLAKE3 idempotency key.
    pub fn new(
        action: EnforcementAction,
        canary_id: Option<CanaryId>,
        epoch_window: u64,
        created_at_ms: u64,
        ttl_secs: u64,
    ) -> Self {
        let idempotency_key = compute_idempotency_key(&action, canary_id, epoch_window);
        Self {
            idempotency_key,
            action,
            created_at_ms,
            ttl_secs,
        }
    }
}

/// Structured security audit record emitted on containment, canary, and fail-open events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp_ms: u64,
    pub actor: ActorKey,
    pub actor_class: ActorClass,
    pub containment: ContainmentState,
    pub offense_count: u32,
    pub canary_id: Option<CanaryId>,
    pub canary_kind: Option<CanaryKind>,
    pub action: Option<EnforcementAction>,
    pub decision: String,
    pub shadow_mode: bool,
    pub reason: String,
}

/// Immutable record of a verified canary trip stored atomically with outbox commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryTripRecord {
    pub timestamp_ms: u64,
    pub actor: ActorKey,
    pub canary_id: CanaryId,
    pub kind: CanaryKind,
    pub token_hash: [u8; 32],
    pub source: String,
    pub action: EnforcementAction,
    pub shadow_mode: bool,
}

/// Computes a deterministic 32-byte BLAKE3 idempotency key over
/// `(target, action_discriminant, canary_id, epoch_window)`.
///
/// IP addresses are canonicalized (`::ffff:a.b.c.d` -> `a.b.c.d`) so dual-stack
/// representations map to the exact same outbox deduplication key.
pub fn compute_idempotency_key(
    action: &EnforcementAction,
    canary_id: Option<CanaryId>,
    epoch_window: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(IDEMPOTENCY_DOMAIN);
    hash_target(&mut hasher, action);
    hasher.update(&[action.discriminant()]);
    match canary_id {
        Some(id) => {
            hasher.update(&[1]);
            hasher.update(&id.0);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&epoch_window.to_le_bytes());
    *hasher.finalize().as_bytes()
}

fn hash_target(hasher: &mut blake3::Hasher, action: &EnforcementAction) {
    match action {
        EnforcementAction::DropIp { ip, .. } => {
            hash_ip(hasher, *ip);
        }
        EnforcementAction::DropCidr { cidr, .. }
        | EnforcementAction::TarpitCidr { cidr, .. } => {
            hash_cidr(hasher, *cidr);
        }
        EnforcementAction::TarpitIp { actor, .. } => {
            hash_actor_key(hasher, actor);
        }
        EnforcementAction::RevokeCredential {
            canary_id,
            token_hash,
        } => {
            hasher.update(&canary_id.0);
            hasher.update(token_hash);
        }
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => {
            update_len_prefixed(hasher, cluster.as_bytes());
            update_len_prefixed(hasher, namespace.as_bytes());
            update_len_prefixed(hasher, pod.as_bytes());
            match pod_ip {
                Some(ip) => {
                    hasher.update(&[1]);
                    hash_ip(hasher, *ip);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
        EnforcementAction::AuditOnly { reason } => {
            update_len_prefixed(hasher, reason.as_bytes());
        }
    }
}

fn hash_actor_key(hasher: &mut blake3::Hasher, actor: &ActorKey) {
    match actor {
        ActorKey::Ip(ip) => {
            hasher.update(&[1]);
            hash_ip(hasher, *ip);
        }
        ActorKey::Session { ip, fingerprint } => {
            hasher.update(&[2]);
            hash_ip(hasher, *ip);
            hasher.update(fingerprint);
        }
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => {
            hasher.update(&[3]);
            update_len_prefixed(hasher, cluster.as_bytes());
            update_len_prefixed(hasher, namespace.as_bytes());
            update_len_prefixed(hasher, pod.as_bytes());
            match pod_ip {
                Some(ip) => {
                    hasher.update(&[1]);
                    hash_ip(hasher, *ip);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
        }
    }
}

fn hash_ip(hasher: &mut blake3::Hasher, ip: IpAddr) {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            hasher.update(&[4]);
            hasher.update(&v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.update(&[6]);
            hasher.update(&v6.octets());
        }
    }
}

fn hash_cidr(hasher: &mut blake3::Hasher, cidr: IpNet) {
    let normalized = match cidr {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                IpNet::V4(v4_net)
            } else {
                IpNet::V6(v6.trunc())
            }
        }
        other => other.trunc(),
    };
    match normalized {
        IpNet::V4(v4) => {
            hasher.update(&[14, v4.prefix_len()]);
            hasher.update(&v4.network().octets());
        }
        IpNet::V6(v6) => {
            hasher.update(&[16, v6.prefix_len()]);
            hasher.update(&v6.network().octets());
        }
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}
