use haldir_core::{EnforcementAction, EnforcementCommand};
use rusqlite::{Connection, params};

use super::codec::u64_to_i64;
use super::ops_outbox::decode_active;
use super::ops_renew::leave_out_renewed;
use super::{DeadLetterRow, StorageError};

/// Also returns how many rows were left out because they cannot be read. Such a row is damaged, or
/// was saved by a newer version: it must not hide the others.
pub(super) fn op_list_active_enforcements(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
    keep: fn(&EnforcementAction) -> bool,
) -> Result<(Vec<EnforcementCommand>, usize), StorageError> {
    if limit == 0 {
        return Ok((Vec::new(), 0));
    }

    let now_sql = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT idempotency_key, action_json, created_at_ms, ttl_secs
         FROM enforcement_outbox
         WHERE ttl_secs <= 0 OR created_at_ms < 0 OR created_at_ms + ttl_secs * 1000 > ?1
         ORDER BY id DESC",
    )?;
    let mut rows = stmt.query([now_sql])?;
    let mut out = Vec::with_capacity(limit.min(64));
    let mut unreadable = 0usize;
    while let Some(row) = rows.next()? {
        if out.len() >= limit {
            break;
        }
        match decode_active(row, now_ms) {
            Ok(Some(cmd)) if keep(&cmd.action) => out.push(cmd),
            Ok(_) => {}
            Err(_) => unreadable += 1,
        }
    }
    out.reverse();
    leave_out_renewed(&mut out);
    Ok((out, unreadable))
}

pub(super) fn op_list_dead_letter_outbox(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<DeadLetterRow>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT id, action_json, attempts, last_error, next_attempt_ms
         FROM (
             SELECT id, action_json, attempts, last_error, next_attempt_ms
             FROM enforcement_outbox
             WHERE status = 'dead_letter'
             ORDER BY id DESC
             LIMIT ?1
         )
         ORDER BY id ASC",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let attempts_i64: i64 = row.get(2)?;
        let attempts = u32::try_from(attempts_i64).map_err(|_| StorageError::CorruptData {
            table: "enforcement_outbox",
            column: "attempts",
            reason: format!("out-of-range attempts '{attempts_i64}'"),
        })?;
        out.push(DeadLetterRow {
            id: row.get(0)?,
            action_json: row.get(1)?,
            attempts,
            last_error: row.get(3)?,
            updated_at_ms: row.get(4)?,
        });
    }
    Ok(out)
}

pub(super) fn op_requeue_dead_letter_outbox(
    conn: &Connection,
    now_ms: u64,
) -> Result<usize, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'pending',
             attempts = 0,
             next_attempt_ms = ?1,
             last_error = NULL
         WHERE status = 'dead_letter'",
    )?;
    let updated = stmt.execute([now_i64])?;
    Ok(updated)
}

pub(super) fn op_requeue_unexpired_dead_letters(
    conn: &Connection,
    now_ms: u64,
) -> Result<usize, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'pending',
             attempts = 0,
             next_attempt_ms = ?1,
             last_error = NULL
         WHERE status = 'dead_letter'
           AND (ttl_secs <= 0 OR created_at_ms < 0 OR created_at_ms + ttl_secs * 1000 > ?1)
           AND (last_error IS NULL OR last_error NOT LIKE 'corrupt outbox row:%')
           AND (accepted_by IS NULL OR accepted_by NOT LIKE '%\"peer_sync\"%')",
    )?;
    let updated = stmt.execute([now_i64])?;
    Ok(updated)
}

pub(super) fn op_record_llm_call(
    conn: &Connection,
    timestamp_ms: u64,
    surface: &str,
    tier: &str,
    tokens: u32,
) -> Result<(), StorageError> {
    let ts = u64_to_i64("llm_call_events.timestamp_ms", timestamp_ms)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO llm_call_events (timestamp_ms, surface, tier, tokens)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    stmt.execute(params![ts, surface, tier, i64::from(tokens)])?;
    Ok(())
}
