//! Verdict authentication, policy validation, `BanTable` enforcement, and durable WAL persistence.

use haldir_core::{
    ActorClass, AuditRecord, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementAction,
    EnforcementCommand, SentinelClass, SentinelVerdictDecision, SentinelVerdictFrame,
    VerdictTrigger, validate_sentinel_verdict, verify_verdict_mac,
};
use tracing::{debug, warn};

use crate::persist::{
    deterministic_canary_id, emit_audit_log, maybe_escalate_nat_sessions, now_unix_ms, sha256_bytes,
};
use crate::state::HttpState;

const SENTINEL_CANARY_DOMAIN: &str = "edge-sentinel";

/// Verifies the keyed BLAKE3 MAC, validates `verdict` against the active policy snapshot,
/// applies any approved tarpit action immediately to `BanTable` (never holding `actors`),
/// and persists the audit event and outbox entries asynchronously to SQLite WAL.
pub(crate) fn apply_sentinel_verdict(state: &HttpState, verdict: &SentinelVerdictFrame) {
    let snap = state.snapshot();
    if !snap.policy.sentinel.enabled {
        metrics::counter!("haldir_sentinel_verdict_rejected_total", "reason" => "disabled")
            .increment(1);
        return;
    }
    let Some(secret) = snap.sentinel_secret.as_deref().filter(|s| !s.is_empty()) else {
        metrics::counter!("haldir_sentinel_verdict_rejected_total", "reason" => "missing_secret")
            .increment(1);
        warn!("rejected sentinel verdict because sentinel secret is not configured");
        return;
    };

    // Authenticate MAC strictly before trusting any verdict field or policy evaluation.
    if !verify_verdict_mac(secret, verdict) {
        metrics::counter!("haldir_sentinel_verdict_rejected_total", "reason" => "invalid_mac")
            .increment(1);
        warn!(
            predicted_class = verdict.predicted_class.as_str(),
            "rejected sentinel verdict with invalid BLAKE3 MAC"
        );
        return;
    }

    let now_ms = now_unix_ms();
    match validate_sentinel_verdict(verdict, &snap.policy, now_ms) {
        SentinelVerdictDecision::Reject(reason) => {
            metrics::counter!("haldir_sentinel_verdict_rejected_total", "reason" => reason)
                .increment(1);
            if matches!(reason, "allowlisted" | "stale_timestamp" | "invalid_policy") {
                warn!(
                    reason,
                    predicted_class = verdict.predicted_class.as_str(),
                    "rejected sentinel verdict"
                );
            } else {
                debug!(
                    reason,
                    predicted_class = verdict.predicted_class.as_str(),
                    "ignored sentinel verdict"
                );
            }
        }
        SentinelVerdictDecision::AuditOnly {
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
            reason,
        } => {
            metrics::counter!(
                "haldir_sentinel_verdicts_total",
                "class" => predicted_class.as_str(),
                "mode" => "shadow"
            )
            .increment(1);
            let canary_id = sentinel_canary_id(&state.node_secret, predicted_class, trigger);
            let action = EnforcementAction::AuditOnly {
                reason: reason.clone(),
            };
            let audit = AuditRecord {
                timestamp_ms: now_ms,
                actor: actor.clone(),
                actor_class: map_actor_class(predicted_class),
                containment: ContainmentState::Monitored,
                offense_count: 1,
                canary_id: Some(canary_id),
                canary_kind: Some(CanaryKind::SemanticNonce),
                action: Some(action.clone()),
                decision: "shadow".to_owned(),
                shadow_mode: true,
                reason: reason.clone(),
            };
            warn!(
                event = "sentinel_verdict",
                sentinel_class = predicted_class.as_str(),
                sentinel_trigger = trigger_label(trigger),
                sentinel_mode = "shadow",
                confidence_q16,
                anomaly_mse_q16,
                reason = %reason,
                "edge sentinel behavioral shadow detection"
            );
            emit_audit_log(&audit);
            let trip = CanaryTripRecord {
                timestamp_ms: now_ms,
                actor,
                canary_id,
                kind: CanaryKind::SemanticNonce,
                token_hash: sha256_bytes(reason.as_bytes()),
                source: format!("edge_sentinel:{}", predicted_class.as_str()),
                action,
                shadow_mode: true,
            };
            spawn_persist(state, trip, Vec::new(), audit);
        }
        SentinelVerdictDecision::EnforceTarpit {
            action,
            actor,
            predicted_class,
            trigger,
            confidence_q16,
            anomaly_mse_q16,
            ttl_secs,
            reason,
        } => {
            metrics::counter!(
                "haldir_sentinel_verdicts_total",
                "class" => predicted_class.as_str(),
                "mode" => "tarpit"
            )
            .increment(1);
            let canary_id = sentinel_canary_id(&state.node_secret, predicted_class, trigger);
            let epoch_window = now_ms / ttl_secs.saturating_mul(1_000).max(60_000);
            let cmd = EnforcementCommand::new(
                action.clone(),
                Some(canary_id),
                epoch_window,
                now_ms,
                ttl_secs,
            );
            let mut cmds = vec![cmd];
            // Never hold `state.actors` across `BanTable::apply_batch` or async persistence.
            state.ban_table.apply_batch(&cmds, now_ms);
            maybe_escalate_nat_sessions(
                state,
                &snap.policy,
                &actor,
                Some(canary_id),
                &mut cmds,
                now_ms,
            );
            let audit = AuditRecord {
                timestamp_ms: now_ms,
                actor: actor.clone(),
                actor_class: map_actor_class(predicted_class),
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id: Some(canary_id),
                canary_kind: Some(CanaryKind::SemanticNonce),
                action: Some(action.clone()),
                decision: "tarpit".to_owned(),
                shadow_mode: snap.policy.shadow_mode,
                reason: reason.clone(),
            };
            warn!(
                event = "sentinel_verdict",
                sentinel_class = predicted_class.as_str(),
                sentinel_trigger = trigger_label(trigger),
                sentinel_mode = "tarpit",
                confidence_q16,
                anomaly_mse_q16,
                ttl_secs,
                reason = %reason,
                "edge sentinel behavioral tarpit enforced"
            );
            emit_audit_log(&audit);
            let trip = CanaryTripRecord {
                timestamp_ms: now_ms,
                actor,
                canary_id,
                kind: CanaryKind::SemanticNonce,
                token_hash: sha256_bytes(format!("{reason}:{now_ms}").as_bytes()),
                source: format!("edge_sentinel:{}", predicted_class.as_str()),
                action,
                shadow_mode: snap.policy.shadow_mode,
            };
            spawn_persist(state, trip, cmds, audit);
        }
    }
}

fn spawn_persist(
    state: &HttpState,
    trip: CanaryTripRecord,
    cmds: Vec<EnforcementCommand>,
    audit: AuditRecord,
) {
    let Some(store) = state.store.clone() else {
        return;
    };
    match state.persist_permits.clone().try_acquire_owned() {
        Ok(permit) => {
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = store
                    .record_trip_and_enqueue_atomic_async(&trip, &cmds, &audit)
                    .await
                {
                    warn!(error = %err, "failed to persist sentinel verdict to SQLite");
                }
            });
        }
        Err(_) => {
            metrics::counter!("haldir_persist_dropped_total").increment(1);
            warn!(
                "async persistence bulkhead saturated; retaining immediate sentinel BanTable state"
            );
        }
    }
}

fn sentinel_canary_id(
    node_secret: &[u8; 32],
    predicted_class: SentinelClass,
    trigger: VerdictTrigger,
) -> haldir_core::CanaryId {
    deterministic_canary_id(
        node_secret,
        SENTINEL_CANARY_DOMAIN,
        &format!("{}:{}", predicted_class.as_str(), trigger_label(trigger)),
    )
}

const fn map_actor_class(class: SentinelClass) -> ActorClass {
    match class {
        SentinelClass::StealthAiAgent => ActorClass::AiAgent,
        SentinelClass::EvasiveScraper => ActorClass::Scanner,
        SentinelClass::SlowAttack => ActorClass::HumanAttacker,
        SentinelClass::Benign => ActorClass::Unknown,
    }
}

const fn trigger_label(trigger: VerdictTrigger) -> &'static str {
    match trigger {
        VerdictTrigger::Classifier => "classifier",
        VerdictTrigger::AnomalyOnly => "anomaly_only",
        VerdictTrigger::Both => "both",
    }
}
