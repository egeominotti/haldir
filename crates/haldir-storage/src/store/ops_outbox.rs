use haldir_core::{AuditRecord, CanaryTripRecord, EnforcementAction, EnforcementCommand};
use rusqlite::{Connection, TransactionBehavior, params};

use super::codec::{
    actor_class_str, canary_kind_str, canonical_actor_key, containment_str, i64_to_u64,
    read_fixed_blob, read_json_col, read_outbox_status, serialize_actor_key, u64_to_i64,
};
use super::{OutboxRow, StorageError};

pub(super) fn op_record_trip_atomic(
    conn: &mut Connection,
    trip: &CanaryTripRecord,
    cmds: &[EnforcementCommand],
    audit: &AuditRecord,
) -> Result<(), StorageError> {
    // Prepare and validate all fields before opening the write transaction.
    let trip_ts = u64_to_i64("canary_trips.timestamp_ms", trip.timestamp_ms)?;
    let trip_actor = serialize_actor_key(&canonical_actor_key(&trip.actor))?;
    let trip_action_json = serde_json::to_string(&trip.action)?;

    let mut prepared_cmds = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let created_at_ms = u64_to_i64("enforcement_outbox.created_at_ms", cmd.created_at_ms)?;
        let ttl_secs = u64_to_i64("enforcement_outbox.ttl_secs", cmd.ttl_secs)?;
        let action_json = serde_json::to_string(&cmd.action)?;
        prepared_cmds.push((cmd.idempotency_key, action_json, created_at_ms, ttl_secs));
    }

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

    tx.commit()?;
    Ok(())
}

pub(super) fn op_claim_pending_outbox(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<OutboxRow>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let mut out = Vec::new();

    loop {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let rem_i64 = i64::try_from(remaining).unwrap_or(i64::MAX);
        let mut poison_pills: Vec<(i64, String)> = Vec::new();
        let mut fetched = 0usize;
        {
            let mut stmt = conn.prepare_cached(
                "SELECT id, trip_id, idempotency_key, action_json, status, attempts,
                        next_attempt_ms, last_error, created_at_ms, ttl_secs
                 FROM enforcement_outbox
                 WHERE status = 'pending' AND next_attempt_ms <= ?1
                 ORDER BY id ASC
                 LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![now_i64, rem_i64])?;
            while let Some(row) = rows.next()? {
                fetched += 1;
                let row_id: i64 = row.get(0)?;
                match decode_outbox_row(row, row_id) {
                    Ok(decoded) => out.push(decoded),
                    Err(err) => poison_pills.push((row_id, format!("corrupt outbox row: {err}"))),
                }
            }
        }

        if poison_pills.is_empty() {
            break;
        }
        mark_poison_pills_dead_letter(conn, &poison_pills, now_i64)?;
        if !out.is_empty() || fetched < remaining {
            break;
        }
    }

    Ok(out)
}

fn decode_outbox_row(row: &rusqlite::Row<'_>, id: i64) -> Result<OutboxRow, StorageError> {
    let idempotency_key = read_fixed_blob::<32>(row, 2, "enforcement_outbox", "idempotency_key")?;
    let action: EnforcementAction = read_json_col(row, 3)?;
    let status = read_outbox_status(row, 4)?;
    let attempts_i64: i64 = row.get(5)?;
    let next_attempt_i64: i64 = row.get(6)?;
    let created_i64: i64 = row.get(8)?;
    let ttl_i64: i64 = row.get(9)?;
    let attempts = u32::try_from(attempts_i64).map_err(|_| StorageError::CorruptData {
        table: "enforcement_outbox",
        column: "attempts",
        reason: format!("out-of-range attempts '{attempts_i64}'"),
    })?;
    Ok(OutboxRow {
        id,
        trip_id: row.get(1)?,
        idempotency_key,
        action,
        status,
        attempts,
        next_attempt_ms: i64_to_u64("enforcement_outbox", "next_attempt_ms", next_attempt_i64)?,
        last_error: row.get(7)?,
        created_at_ms: i64_to_u64("enforcement_outbox", "created_at_ms", created_i64)?,
        ttl_secs: i64_to_u64("enforcement_outbox", "ttl_secs", ttl_i64)?,
    })
}

fn mark_poison_pills_dead_letter(
    conn: &Connection,
    poison_pills: &[(i64, String)],
    now_i64: i64,
) -> Result<(), StorageError> {
    let mut dl_stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'dead_letter',
             last_error = ?2,
             next_attempt_ms = ?3
         WHERE id = ?1 AND status = 'pending'",
    )?;
    for (id, reason) in poison_pills {
        dl_stmt.execute(params![id, reason, now_i64])?;
    }
    Ok(())
}

pub(super) fn op_list_active_delivered_enforcements(
    conn: &Connection,
    now_ms: u64,
) -> Result<Vec<EnforcementCommand>, StorageError> {
    let now_sql = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT idempotency_key, action_json, created_at_ms, ttl_secs
         FROM enforcement_outbox
         WHERE status = 'delivered'
           AND (ttl_secs <= 0 OR created_at_ms < 0 OR created_at_ms + ttl_secs * 1000 > ?1)
         ORDER BY id ASC",
    )?;
    let mut rows = stmt.query([now_sql])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let created_at_ms = i64_to_u64("enforcement_outbox", "created_at_ms", row.get(2)?)?;
        let ttl_secs = i64_to_u64("enforcement_outbox", "ttl_secs", row.get(3)?)?;
        let time_active = now_ms < created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        if ttl_secs > 0 && !time_active {
            continue;
        }
        let action: EnforcementAction = read_json_col(row, 1)?;
        let active = time_active
            || matches!(
                action,
                EnforcementAction::RevokeCredential { .. }
                    | EnforcementAction::IsolateWorkload { .. }
            );
        if !active {
            continue;
        }
        let idempotency_key =
            read_fixed_blob::<32>(row, 0, "enforcement_outbox", "idempotency_key")?;
        out.push(EnforcementCommand {
            idempotency_key,
            action,
            created_at_ms,
            ttl_secs,
        });
    }
    Ok(out)
}

pub(super) fn op_ack_outbox(conn: &Connection, id: i64) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'delivered', last_error = NULL
         WHERE id = ?1 AND status = 'pending'",
    )?;
    stmt.execute([id])?;
    Ok(())
}

pub(super) fn op_nack_outbox(
    conn: &Connection,
    id: i64,
    next_attempt_ms: u64,
    max_attempts: u32,
    err: &str,
) -> Result<(), StorageError> {
    let next_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", next_attempt_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET attempts = attempts + 1,
             next_attempt_ms = ?1,
             last_error = ?2,
             status = CASE WHEN attempts + 1 >= ?3 THEN 'dead_letter' ELSE 'pending' END
         WHERE id = ?4 AND status = 'pending'",
    )?;
    stmt.execute(params![next_i64, err, i64::from(max_attempts), id])?;
    Ok(())
}
