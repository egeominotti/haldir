use haldir_core::{
    ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, reader_key_ids,
};
use haldir_enforce::save_trip;
use haldir_storage::TripToSave;

use crate::config::now_unix_ms;
use crate::persist::{SshState, current_actor_class};

/// The numbers of the keys that `shown` marks, see [`haldir_core::ShellHost::keys_in`]. None for a
/// proxy that stands for many people: a key would lead from each of them to all the others.
pub(crate) fn key_ids(state: &SshState, actor_key: &ActorKey, is_unnamed: bool, shown: [bool; 3]) -> Vec<CanaryId> {
    let Some(ip) = actor_key.ip().filter(|_| !is_unnamed) else { return Vec::new() };
    let ids = reader_key_ids(&state.node_secret, ip);
    ids.into_iter().zip(shown).filter_map(|(id, is_shown)| is_shown.then_some(id)).collect()
}

/// Records a command that leads to other machines or shows a key: flat SIEM telemetry, Prometheus
/// metrics and a durable passive `AuditRecord` in SQLite, without terminating the interactive
/// deception session. `given_keys`: those that stand on the screen of the visitor.
pub(crate) async fn audit_lateral_movement(
    state: &SshState,
    session_id: &str,
    actor_key: &ActorKey,
    signal: &'static str,
    given_keys: Vec<CanaryId>,
) {
    let actor = actor_key
        .ip()
        .map_or_else(|| session_id.to_owned(), |ip| ip.to_string());
    tracing::warn!(
        event = "ssh_lateral_movement",
        signal,
        actor = %actor,
        "SSH honeypot lateral-movement or credential-harvest attempt detected"
    );
    metrics::counter!("haldir_ssh_lateral_movement_total", "signal" => signal).increment(1);

    let Some(store) = state.store.as_ref() else {
        return;
    };
    let now_ms = now_unix_ms();
    let reason = format!("lateral_movement:{signal}");
    let action = EnforcementAction::AuditOnly {
        reason: reason.clone(),
    };
    let digest = blake3::hash(format!("ssh:lateral:{session_id}:{signal}:{now_ms}").as_bytes());
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *digest.as_bytes();
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms,
        actor: actor_key.clone(),
        canary_id: CanaryId([b0, b1, b2, b3, b4, b5, b6, b7]),
        kind: CanaryKind::SemanticNonce,
        token_hash: *digest.as_bytes(),
        source: reason.clone(),
        action: action.clone(),
        shadow_mode: state.policy().shadow_mode,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor: actor_key.clone(),
        actor_class: current_actor_class(state, actor_key),
        containment: ContainmentState::DecoyStateful,
        offense_count: 0,
        canary_id: None,
        canary_kind: None,
        action: Some(action),
        decision: "lateral_movement".to_owned(),
        shadow_mode: state.policy().shadow_mode,
        reason,
    };
    let trip = TripToSave { trip, cmds: Vec::new(), audit, offense: None, request: None, given_keys };
    let _ = save_trip(&state.ban_table, store, trip, None).await;
}
