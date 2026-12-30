use haldir_core::{AuditRecord, CanaryId};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde::Serialize;

use super::{SavedRequest, StorageError};
use super::codec::{
    actor_class_str, canary_kind_str, canonical_actor_key, containment_str, serialize_actor_key,
    u64_to_i64,
};
use super::msg::QueuedTrip;
use super::ops_offenses::op_save_offense;
use super::ops_renew::{Command, op_save_command};
use super::ops_unban::{banned_target, is_overtaken_by_unban};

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
    let QueuedTrip { trip, cmds, audit, offense, request, given_keys, .. } = item;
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
        let bans = banned_target(&cmd.action).is_some();
        prepared_cmds.push(Command { key: cmd.idempotency_key, action_json, created_at_ms, ttl_secs, bans });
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
    let audit_record_json = event_json(audit, request.as_ref(), given_keys)?;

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

    for cmd in &prepared_cmds {
        op_save_command(&tx, trip_id, cmd)?;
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

/// The event as `audit_events.record_json` holds it. The request and the given keys stand next to the
/// fields of the event, so that a version without them still reads the row.
fn event_json(
    audit: &AuditRecord, request: Option<&SavedRequest>, given_keys: &[CanaryId],
) -> Result<String, StorageError> {
    #[derive(Serialize)]
    struct Event<'a> {
        #[serde(flatten)]
        audit: &'a AuditRecord,
        #[serde(skip_serializing_if = "Option::is_none")]
        request: Option<&'a SavedRequest>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        given_keys: Vec<String>,
    }
    if request.is_none() && given_keys.is_empty() {
        return Ok(serde_json::to_string(audit)?);
    }
    let given_keys = given_keys.iter().map(|id| format!("{:016x}", u64::from_be_bytes(id.0))).collect();
    Ok(serde_json::to_string(&Event { audit, request, given_keys })?)
}
