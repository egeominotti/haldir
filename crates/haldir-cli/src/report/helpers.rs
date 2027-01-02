use std::collections::HashSet;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, ContainmentState, EnforcementAction,
    EnforcementCommand, canonical_ip,
};

use super::render::{encode_hex, format_actor};

pub(crate) fn canonical_actor(actor: &ActorKey) -> ActorKey {
    match actor {
        ActorKey::Ip(ip) => ActorKey::Ip(canonical_ip(*ip)),
        ActorKey::Session { ip, fingerprint } => {
            ActorKey::Session { ip: canonical_ip(*ip), fingerprint: *fingerprint }
        }
        ActorKey::Workload { cluster, namespace, pod, pod_ip } => ActorKey::Workload {
            cluster: cluster.clone(),
            namespace: namespace.clone(),
            pod: pod.clone(),
            pod_ip: pod_ip.map(canonical_ip),
        },
    }
}

pub(crate) fn enforcement_matches_actor(
    cmd: &EnforcementCommand,
    actor: &ActorKey,
    canaries: &HashSet<CanaryId>,
) -> bool {
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => actor.ip() == Some(canonical_ip(*ip)),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            actor.ip().is_some_and(|ip| cidr.contains(&canonical_ip(ip)))
        }
        EnforcementAction::TarpitIp { actor: t, .. } => {
            let t = canonical_actor(t);
            t == *actor || matches!(t, ActorKey::Ip(ip) if actor.ip() == Some(ip))
        }
        EnforcementAction::RevokeCredential { canary_id, .. } => canaries.contains(canary_id),
        EnforcementAction::IsolateWorkload { namespace, pod, .. } => {
            matches!(actor, ActorKey::Workload { namespace: ns, pod: p, .. } if ns == namespace && p == pod)
        }
        EnforcementAction::AuditOnly { .. } => false,
    }
}

pub(crate) fn enforcement_matches_filter(
    cmd: &EnforcementCommand,
    needle: &str,
    matched: &HashSet<CanaryId>,
) -> bool {
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => {
            canonical_ip(*ip).to_string().to_ascii_lowercase().contains(needle)
        }
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            cidr.trunc().to_string().to_ascii_lowercase().contains(needle)
        }
        EnforcementAction::TarpitIp { actor, .. } => {
            format_actor(actor).to_ascii_lowercase().contains(needle)
        }
        EnforcementAction::RevokeCredential { canary_id, .. } => {
            matched.contains(canary_id) || encode_hex(&canary_id.0).contains(needle)
        }
        EnforcementAction::IsolateWorkload { namespace, pod, .. } => {
            format!("pod:{namespace}/{pod}").to_ascii_lowercase().contains(needle)
        }
        EnforcementAction::AuditOnly { .. } => false,
    }
}

pub(crate) fn is_credential_revocation(ev: &AuditRecord, decision_lower: &str) -> bool {
    !ev.shadow_mode
        && (matches!(ev.action, Some(EnforcementAction::RevokeCredential { .. }))
            || decision_lower.contains("revoke")
            || (matches!(
                ev.canary_kind,
                Some(
                    CanaryKind::AwsAccessKey
                        | CanaryKind::BearerToken
                        | CanaryKind::ApiKey
                        | CanaryKind::SshPubKey
                )
            ) && matches!(
                ev.containment,
                ContainmentState::Blocked | ContainmentState::Tarpitted
            )))
}

pub(crate) const fn actor_class_rank(c: ActorClass) -> u8 {
    match c {
        ActorClass::Unknown => 0,
        ActorClass::Benign => 1,
        ActorClass::Scanner => 2,
        ActorClass::HumanAttacker => 3,
        ActorClass::AiAgent => 4,
    }
}
