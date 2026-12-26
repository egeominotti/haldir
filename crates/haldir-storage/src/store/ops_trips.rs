use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::StorageError;
use super::codec::{
    actor_class_str, canary_kind_str, canonical_actor_key, containment_str, serialize_actor_key,
    u64_to_i64,
};
use super::msg::QueuedTrip;
use super::ops_offenses::op_save_offense;
use super::ops_unban::is_overtaken_by_unban;

/// Upper bound on the trips sharing one transaction, so other writers get their turn.
pub(super) const MAX_TRIP_BATCH: usize = 256;

/// Saves the queued trips in one `BEGIN IMMEDIATE` transaction, each inside its own savepoint: a
/// trip that fails leaves nothing behind and does not affect the others. Callers are answered
/// only after the commit.
pub(super) fn op_record_trips(conn: &mut Connection, batch: Vec<QueuedTrip>) {
    let mut tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(err) => return abort(batch, &err),
    };
    let mut queued = batch.into_iter();
    let mut written = Vec::with_capacity(queued.len());
    for item in queued.by_ref() {
        match record_one(&mut tx, &item) {
            Ok(()) => written.push(item),
            Err(err) => item.reply.send(Err(err)),
        }
        // A full disk or an I/O error makes SQLite roll back the whole transaction: anything
        // written from here on would be outside it. The commit below then fails for everyone.
        if tx.is_autocommit() {
            break;
        }
    }
    match tx.commit() {
        Ok(()) => written.into_iter().for_each(|item| item.reply.send(Ok(()))),
        Err(err) => abort(written.into_iter().chain(queued), &err),
    }
}

fn abort(batch: impl IntoIterator<Item = QueuedTrip>, err: &rusqlite::Error) {
    for item in batch {
        item.reply.send(Err(StorageError::NotCommitted(err.to_string())));
    }
}

/// Writes one trip, its enforcement commands, its audit event and the offence history of the
/// address, or nothing at all.
fn record_one(batch: &mut Transaction<'_>, item: &QueuedTrip) -> Result<(), StorageError> {
    let QueuedTrip { trip, cmds, audit, offense, .. } = item;
    // Prepare and validate all fields before the first write.
    let trip_ts = u64_to_i64("canary_trips.timestamp_ms", trip.timestamp_ms)?;
    let trip_actor = serialize_actor_key(&canonical_actor_key(&trip.actor))?;
    let trip_action_json = serde_json::to_string(&trip.action)?;

    let mut prepared_cmds = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let created_at_ms = u64_to_i64("enforcement_outbox.created_at_ms", cmd.created_at_ms)?;
        let ttl_secs = u64_to_i64("enforcement_outbox.ttl_secs", cmd.ttl_secs)?;
        let action_json = serde_json::to_string(&cmd.action)?;
        if is_overtaken_by_unban(batch, &cmd.action, created_at_ms)? {
            continue;
        }
        prepared_cmds.push((cmd.idempotency_key, action_json, created_at_ms, ttl_secs));
    }

    let overtaken = prepared_cmds.len() < cmds.len();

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

    let tx = batch.savepoint()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO canary_trips (
                timestamp_ms, actor_key, canary_id, kind, token_hash, source, action_json, shadow_mode
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        stmt.execute(params![
            trip_ts,
            trip_actor,
            &trip.canary_id.0[..],
            canary_kind_str(trip.kind),
            &trip.token_hash[..],
            trip.source,
            trip_action_json,
            i64::from(trip.shadow_mode),
        ])?;
    }
    let trip_id = tx.last_insert_rowid();

    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO enforcement_outbox (
                trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
             ) VALUES (?1, ?2, ?3, 'pending', 0, ?4, NULL, ?4, ?5)
             ON CONFLICT(idempotency_key) DO UPDATE SET
                trip_id = excluded.trip_id,
                action_json = excluded.action_json,
                status = 'pending',
                attempts = 0,
                next_attempt_ms = excluded.next_attempt_ms,
                last_error = NULL,
                created_at_ms = excluded.created_at_ms,
                ttl_secs = excluded.ttl_secs
             WHERE enforcement_outbox.ttl_secs > 0
               AND (enforcement_outbox.created_at_ms + enforcement_outbox.ttl_secs * 1000)
                   <= excluded.created_at_ms",
        )?;
        for (idempotency_key, action_json, created_at_ms, ttl_secs) in prepared_cmds {
            stmt.execute(params![
                trip_id,
                &idempotency_key[..],
                action_json,
                created_at_ms,
                ttl_secs,
            ])?;
        }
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

    // The unban has forgotten the offences as well.
    if let Some(record) = offense
        && !overtaken
    {
        op_save_offense(&tx, record)?;
    }

    tx.commit()?;
    Ok(())
}
