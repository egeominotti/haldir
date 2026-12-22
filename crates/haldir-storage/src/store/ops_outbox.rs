use haldir_core::{EnforcementAction, EnforcementCommand};
use rusqlite::{Connection, params};

use super::codec::{i64_to_u64, read_fixed_blob, read_json_col, read_outbox_status, u64_to_i64};
use super::{OutboxRow, StorageError};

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
