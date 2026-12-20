use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryMatch, CanaryTripRecord,
    CoreEffect, EnforcementAction, EnforcementCommand, Observation, VirtualTimestamp, evaluate,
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
    let prev = {
        let guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&actor_key)
            .cloned()
            .unwrap_or_else(|| ActorState::new(actor_key.clone()))
    };
    let (next, effects) = evaluate(prev, obs, VirtualTimestamp(now_ms), &state.policy);
    {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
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
    }

    let mut cmds = Vec::new();
    let mut audit_opt: Option<AuditRecord> = None;
    for effect in &effects {
        match effect {
            CoreEffect::EnqueueEnforcement(cmd) => {
                state.ban_table.apply(cmd, now_ms);
                cmds.push(cmd.clone());
            }
            CoreEffect::EmitAudit(audit) => {
                audit_opt = Some(audit.clone());
            }
            _ => {}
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
            shadow_mode: state.policy.shadow_mode,
        };
        tokio::spawn(async move {
            if let Err(err) = store
                .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
                .await
            {
                tracing::warn!(error = %err, "failed to persist canary trip to SQLite");
            }
        });
    }

    effects
}

pub(crate) fn deterministic_canary_id(node_secret: &[u8; 32], domain: &str, name: &str) -> CanaryId {
    let input = format!("{domain}:{name}");
    let digest = blake3::keyed_hash(node_secret, input.as_bytes());
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest.as_bytes()[..8]);
    CanaryId(id)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_direct_enforcement(
    state: &HttpState,
    actor_key: ActorKey,
    canary_id: CanaryId,
    kind: CanaryKind,
    token_hash: [u8; 32],
    source: &str,
    cmds: Vec<EnforcementCommand>,
    audit: AuditRecord,
) {
    let now_ms = now_unix_ms();
    for cmd in &cmds {
        state.ban_table.apply(cmd, now_ms);
    }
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
            state.policy.shadow_mode,
        );
        tokio::spawn(async move {
            if let Err(err) = store
                .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
                .await
            {
                tracing::warn!(error = %err, "failed to persist direct enforcement event");
            }
        });
    }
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
    for cmd in &cmds {
        state.ban_table.apply(cmd, now_ms);
    }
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
            state.policy.shadow_mode,
        );
        store
            .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
            .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_trip_record(
    timestamp_ms: u64,
    actor: ActorKey,
    canary_id: CanaryId,
    kind: CanaryKind,
    token_hash: [u8; 32],
    source: &str,
    cmds: &[EnforcementCommand],
    audit: &AuditRecord,
    shadow_mode: bool,
) -> CanaryTripRecord {
    let action = cmds
        .first()
        .map(|c| c.action.clone())
        .unwrap_or_else(|| EnforcementAction::AuditOnly {
            reason: audit.reason.clone(),
        });
    CanaryTripRecord {
        timestamp_ms,
        actor,
        canary_id,
        kind,
        token_hash,
        source: source.to_owned(),
        action,
        shadow_mode,
    }
}

pub(crate) fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
