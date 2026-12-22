use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryMatch, CanaryTripRecord,
    CoreEffect, EnforcementAction, EnforcementCommand, Observation, VirtualTimestamp, canonical_ip,
    evaluate, ipv6_prefix_cidr_for_ip,
};
use haldir_storage::StorageError;
use sha2::{Digest, Sha256};

use crate::state::HttpState;

const MAX_TRACKED_ACTORS: usize = 4096;

pub(crate) fn evaluate_and_apply(
    state: &HttpState,
    actor_key: ActorKey,
    obs: Observation,
    trip_meta: Option<CanaryMatch>,
) -> Vec<CoreEffect> {
    let now_ms = now_unix_ms();
    let policy = state.policy();
    let (effects, cmds, audit_opt) = {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard
            .get(&actor_key)
            .cloned()
            .unwrap_or_else(|| ActorState::new(actor_key.clone()));
        let (next, effects) = evaluate(prev, obs, VirtualTimestamp(now_ms), &policy);
        if guard.len() >= MAX_TRACKED_ACTORS
            && !guard.contains_key(&actor_key)
            && let Some(evict_key) = guard
                .iter()
                .find(|(_, v)| v.expires_at_ms > 0 && now_ms >= v.expires_at_ms)
                .map(|(k, _)| k.clone())
                .or_else(|| guard.keys().next().cloned())
        {
            guard.remove(&evict_key);
        }
        guard.insert(actor_key.clone(), next);

        let mut cmds = Vec::new();
        let mut audit_opt: Option<AuditRecord> = None;
        for effect in &effects {
            match effect {
                CoreEffect::EnqueueEnforcement(cmd) => cmds.push(cmd.clone()),
                CoreEffect::EmitAudit(audit) => audit_opt = Some(audit.clone()),
                _ => {}
            }
        }
        if !cmds.is_empty() {
            // Strictly acyclic lock order: `actors -> BanTable::write_mu`.
            state.ban_table.apply_batch(&cmds, now_ms);
            maybe_escalate_nat_sessions(
                state, &policy, &actor_key, trip_meta.as_ref().map(|m| m.canary_id), &mut cmds, now_ms,
            );
        }
        (effects, cmds, audit_opt)
    };

    for effect in &effects {
        if let CoreEffect::EmitAudit(audit) = effect {
            emit_audit_log(audit);
        }
    }

    if let (Some(store), Some(canary), Some(audit)) =
        (state.store.clone(), trip_meta, audit_opt)
    {
        let action = cmds
            .iter()
            .find(|c| !matches!(c.action, EnforcementAction::RevokeCredential { .. }))
            .or_else(|| cmds.first())
            .map(|c| c.action.clone())
            .unwrap_or_else(|| EnforcementAction::AuditOnly {
                reason: audit.reason.clone(),
            });
        let trip = CanaryTripRecord {
            timestamp_ms: now_ms,
            actor: actor_key,
            canary_id: canary.canary_id,
            kind: canary.kind,
            token_hash: canary.token_hash,
            source: canary.source,
            action,
            shadow_mode: policy.shadow_mode,
        };
        match state.persist_permits.clone().try_acquire_owned() {
            Ok(permit) => {
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = store
                        .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
                        .await
                    {
                        tracing::warn!(error = %err, "failed to persist canary trip to SQLite");
                    }
                });
            }
            Err(_) => {
                metrics::counter!("haldir_persist_dropped_total").increment(1);
                tracing::warn!(
                    "async persistence bulkhead saturated; retaining immediate BanTable enforcement"
                );
            }
        }
    }

    effects
}

pub(crate) fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str, name: &str) -> CanaryId {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(domain.as_bytes());
    hasher.update(b":");
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_direct_enforcement_durable(
    state: &HttpState,
    actor_key: ActorKey,
    canary_id: CanaryId,
    kind: CanaryKind,
    token_hash: [u8; 32],
    source: &str,
    cmds: Vec<EnforcementCommand>,
    audit: AuditRecord,
) -> Result<(), StorageError> {
    let now_ms = now_unix_ms();
    let shadow_mode = state.policy().shadow_mode;
    if let Some(store) = state.store.clone() {
        let trip = build_trip_record(
            now_ms,
            actor_key,
            canary_id,
            kind,
            token_hash,
            source,
            &cmds,
            &audit,
            shadow_mode,
        );
        store
            .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
            .await?;
    }
    state.ban_table.apply_batch(&cmds, now_ms);
    emit_audit_log(&audit);
    Ok(())
}

pub(crate) fn emit_audit_log(audit: &AuditRecord) {
    let (actor_type, client_ip, session_fp, workload) = match &audit.actor {
        ActorKey::Ip(ip) => ("ip", Some(canonical_ip(*ip)), None, None),
        ActorKey::Session { ip, fingerprint } => (
            "session",
            Some(canonical_ip(*ip)),
            Some(encode_hex_lower(fingerprint)),
            None,
        ),
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            pod_ip,
        } => (
            "workload",
            pod_ip.map(canonical_ip),
            None,
            Some(format!("{cluster}/{namespace}/{pod}")),
        ),
    };
    let cred_prefix = match audit.action.as_ref() {
        Some(EnforcementAction::RevokeCredential { token_hash, .. }) => {
            Some(encode_hex_lower(&token_hash[..8]))
        }
        _ => None,
    };
    let canary_id_hex = audit.canary_id.map(|id| encode_hex_lower(&id.0));
    let canary_kind = audit.canary_kind.map(CanaryKind::as_str);
    let action_kind = audit.action.as_ref().map(EnforcementAction::action_kind);

    tracing::warn!(
        target: "haldir::audit",
        event_kind = "security_audit",
        actor_type,
        client_ip = client_ip.map(tracing::field::display),
        session_fp = session_fp.as_deref(),
        credential_hash_prefix = cred_prefix.as_deref(),
        workload = workload.as_deref(),
        actor_class = audit.actor_class.as_str(),
        containment = audit.containment.as_str(),
        offense_count = audit.offense_count,
        canary_kind,
        canary_id = canary_id_hex.as_deref(),
        action_kind,
        decision = %audit.decision,
        reason = %audit.reason,
        shadow_mode = audit.shadow_mode,
        "haldir security audit event"
    );
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes { let _ = write!(&mut out, "{byte:02x}"); }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_trip_record(
    timestamp_ms: u64, actor: ActorKey, canary_id: CanaryId, kind: CanaryKind,
    token_hash: [u8; 32], source: &str, cmds: &[EnforcementCommand], audit: &AuditRecord,
    shadow_mode: bool,
) -> CanaryTripRecord {
    let action = cmds
        .first()
        .map(|c| c.action.clone())
        .unwrap_or_else(|| EnforcementAction::AuditOnly { reason: audit.reason.clone() });
    CanaryTripRecord {
        timestamp_ms, actor, canary_id, kind, token_hash, source: source.to_owned(), action, shadow_mode,
    }
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn maybe_escalate_nat_sessions(
    state: &HttpState, policy: &haldir_core::HaldirConfig, actor_key: &ActorKey,
    canary_id: Option<CanaryId>, cmds: &mut Vec<EnforcementCommand>, now_ms: u64,
) {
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
    let (action, active_sessions, target_label) =
        if let Some(cidr) = ipv6_prefix_cidr_for_ip(canon_ip, policy.enforce.ipv6_prefix_ban_len) {
            if policy.allowlist_cidrs.iter().any(|a| a.contains(&cidr))
                || state.ban_table.has_active_cidr_rule(cidr, now_ms)
            {
                return;
            }
            let cnt = state.ban_table.active_session_count_for_cidr(cidr, now_ms);
            if cnt < threshold { return; }
            (EnforcementAction::TarpitCidr { cidr, ttl_secs }, cnt, cidr.to_string())
        } else {
            if state.ban_table.has_active_ip_rule(canon_ip, now_ms) { return; }
            let cnt = state.ban_table.active_session_count_for_ip(canon_ip, now_ms);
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
