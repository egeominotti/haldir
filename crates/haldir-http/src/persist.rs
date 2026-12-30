use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryMatch, CanaryTripRecord,
    CoreEffect, EnforcementAction, EnforcementCommand, Observation, OffenseRecord, archive_key_ids, reader_key_ids,
};
use haldir_enforce::save_trip;
use haldir_storage::{StorageError, TripToSave};
use sha2::{Digest, Sha256};

use crate::audit_log::{AuditRequest, emit_request_audit_log};
pub(crate) use crate::nat_escalation::maybe_escalate_nat_sessions;
use crate::note::{ARCHIVE_OPENED, is_told};
use crate::state::HttpState;

pub(crate) use crate::audit_log::emit_audit_log;

const MAX_TRACKED_ACTORS: usize = 4096;

pub(crate) fn evaluate_and_apply(
    state: &HttpState,
    actor_key: ActorKey,
    obs: Observation,
    trip_meta: Option<CanaryMatch>,
    request: AuditRequest<'_>,
) -> Vec<CoreEffect> {
    evaluate_and_apply_showing(state, actor_key, obs, trip_meta, request, Vec::new())
}

/// The same for a visitor whose answer holds the planted keys `given_keys`.
pub(crate) fn evaluate_and_apply_showing(
    state: &HttpState,
    actor_key: ActorKey,
    obs: Observation,
    trip_meta: Option<CanaryMatch>,
    request: AuditRequest<'_>,
    given_keys: Vec<CanaryId>,
) -> Vec<CoreEffect> {
    let now_ms = now_unix_ms();
    let policy = state.policy();
    let (effects, cmds, audit_opt, offense) = {
        let mut guard = state.actors.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard
            .get(&actor_key)
            .cloned()
            .unwrap_or_else(|| ActorState::new(actor_key.clone()));
        let (next, mut effects, offense) = state.ban_table.evaluate_offense(prev, obs, now_ms, &policy);
        if trip_meta.as_ref().is_some_and(|trip| archive_key_ids(&state.node_secret).contains(&trip.canary_id)) {
            name_opened_archive(&mut effects);
        }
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
        (effects, cmds, audit_opt, offense)
    };

    for effect in &effects {
        if let CoreEffect::EmitAudit(audit) = effect {
            emit_request_audit_log(audit, Some(request));
        }
    }

    if let (Some(canary), Some(audit)) = (trip_meta, audit_opt) {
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
        persist_trip(state, TripToSave { trip, cmds, audit, offense, request: Some(request.to_save()), given_keys });
    }

    effects
}

/// The key stands nowhere but in the encrypted copy of the invented database. The ban is that of any planted key.
fn name_opened_archive(effects: &mut [CoreEffect]) {
    for effect in effects {
        if let CoreEffect::EmitAudit(audit) = effect
            && let Some(before) = audit.reason.strip_suffix("hard_canary_tripped").or_else(|| audit.reason.strip_suffix("hard_canary"))
        {
            audit.reason = format!("{before}{ARCHIVE_OPENED}");
        }
    }
}

/// Saves a trip in the background, whose bans are in force already. At most `persist_permits` of them
/// are on their way at once.
pub(crate) fn persist_trip(state: &HttpState, mut trip: TripToSave) {
    let Some(store) = &state.store else { return };
    for key in keys_given_after(&state.node_secret, &trip.trip.action, &trip.trip.actor) {
        if !trip.given_keys.contains(&key) { trip.given_keys.push(key); }
    }
    is_told(state, &trip);
    match state.persist_permits.clone().try_acquire_owned() {
        Ok(permit) => drop(save_trip(&state.ban_table, store, trip, Some(permit))),
        Err(_) => {
            metrics::counter!("haldir_persist_dropped_total").increment(1);
            tracing::warn!(
                source = trip.trip.source,
                "too many trips wait to be saved; this one is not, its bans end with the next restart"
            );
        }
    }
}

/// The planted keys that this visitor finds from now on, because the decoys are in the tarpit.
fn keys_given_after(node_secret: &[u8; 32], action: &EnforcementAction, actor: &ActorKey) -> Vec<CanaryId> {
    let in_tarpit = matches!(action, EnforcementAction::TarpitIp { .. } | EnforcementAction::TarpitCidr { .. });
    let reader = actor.ip().filter(|_| in_tarpit);
    reader.map(|ip| reader_key_ids(node_secret, ip).to_vec()).unwrap_or_default()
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
    mut cmds: Vec<EnforcementCommand>,
    mut audit: AuditRecord,
    request: Option<AuditRequest<'_>>,
    offense: Option<OffenseRecord>,
) -> Result<(), StorageError> {
    let now_ms = now_unix_ms();
    let shadow_mode = state.policy().shadow_mode;
    if let Some(store) = state.store.clone() {
        // The trip leads from the ban to its event, and both have to name the same time.
        let trip = build_trip_record(
            audit.timestamp_ms,
            actor_key,
            canary_id,
            kind,
            token_hash,
            source,
            &cmds,
            &audit,
            shadow_mode,
        );
        let request = request.map(|request| request.to_save());
        let given_keys = keys_given_after(&state.node_secret, &trip.action, &trip.actor);
        let saved = TripToSave { trip, cmds, audit, offense, request, given_keys };
        store.record_trip_async(&saved).await?;
        (cmds, audit) = (saved.cmds, saved.audit);
    }
    state.ban_table.apply_batch(&cmds, now_ms);
    emit_request_audit_log(&audit, request);
    Ok(())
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
