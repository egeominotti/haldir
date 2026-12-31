use haldir_core::{AuditRecord, EnforcementCommand};
use rusqlite::{Connection, TransactionBehavior, params};

use super::StorageError;
use super::codec::{
    actor_class_str, canary_kind_str, canonical_actor_key, containment_str, serialize_actor_key,
    u64_to_i64,
};
use super::ops_unban::is_overtaken_by_unban;

/// Persists a peer-federated enforcement command directly as `status = 'delivered'` (so this
/// node's `OutboxWorker` NEVER re-broadcasts it back to peers, preventing gossip loops) together
/// with its structured audit event inside a single `BEGIN IMMEDIATE` SQLite transaction.
///
/// Unexpired bans survive restarts via `list_active_enforcements`, expire naturally, re-arm on
/// repeat offenses after expiry via `ON CONFLICT(idempotency_key) DO UPDATE`, and are cleared
/// cleanly by `haldir unban`.
pub(super) fn op_record_peer_sync_durable(
    conn: &mut Connection,
    cmd: &EnforcementCommand,
    audit: &AuditRecord,
) -> Result<(), StorageError> {
    let created_at_ms = u64_to_i64("enforcement_outbox.created_at_ms", cmd.created_at_ms)?;
    let ttl_secs = u64_to_i64("enforcement_outbox.ttl_secs", cmd.ttl_secs)?;
    let action_json = serde_json::to_string(&cmd.action)?;

    let audit_ts = u64_to_i64("audit_events.timestamp_ms", audit.timestamp_ms)?;
    let audit_actor = serialize_actor_key(&canonical_actor_key(&audit.actor))?;
    let audit_canary_id = audit.canary_id.map(|id| id.0);
    let audit_canary_kind = audit.canary_kind.map(canary_kind_str);
    let audit_action_json = audit
        .action
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let audit_record_json = serde_json::to_string(audit)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !is_overtaken_by_unban(&tx, &cmd.action, created_at_ms)? {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO enforcement_outbox (
                trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
             ) VALUES (NULL, ?1, ?2, 'delivered', 0, ?3, NULL, ?3, ?4)
             ON CONFLICT(idempotency_key) DO UPDATE SET
                trip_id = NULL,
                tried_for_ms = NULL,
                accepted_by = NULL,
                action_json = excluded.action_json,
                status = 'delivered',
                attempts = 0,
                next_attempt_ms = excluded.next_attempt_ms,
                last_error = NULL,
                created_at_ms = excluded.created_at_ms,
                ttl_secs = excluded.ttl_secs
             WHERE enforcement_outbox.ttl_secs > 0
               AND (enforcement_outbox.created_at_ms + enforcement_outbox.ttl_secs * 1000)
                   <= excluded.created_at_ms",
        )?;
        stmt.execute(params![
            &cmd.idempotency_key[..],
            action_json,
            created_at_ms,
            ttl_secs,
        ])?;
    }

    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO audit_events (
                timestamp_ms, actor_key, actor_class, containment, offense_count,
                canary_id, canary_kind, action_json, decision, shadow_mode, reason, record_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        stmt.execute(params![
            audit_ts,
            audit_actor,
            actor_class_str(audit.actor_class),
            containment_str(audit.containment),
            i64::from(audit.offense_count),
            audit_canary_id.as_ref().map(|bytes| &bytes[..]),
            audit_canary_kind,
            audit_action_json,
            audit.decision,
            i64::from(audit.shadow_mode),
            audit.reason,
            audit_record_json,
        ])?;
    }

    tx.commit()?;
    Ok(())
}
