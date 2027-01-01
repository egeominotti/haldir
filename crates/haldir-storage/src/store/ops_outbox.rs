use haldir_core::{EnforcementAction, EnforcementCommand};
use rusqlite::{Connection, params};

use super::codec::{i64_to_u64, read_fixed_blob, read_json_col, read_outbox_status, u64_to_i64};
use super::{OutboxRow, StorageError};

/// What [`decode_outbox_row`] reads.
pub(super) const OUTBOX_COLUMNS: &str = "id, trip_id, idempotency_key, action_json, status, attempts,
    next_attempt_ms, last_error, created_at_ms, ttl_secs,
    CASE WHEN tried_for_ms = created_at_ms THEN accepted_by END,
    attempts > 0 OR tried_for_ms IS created_at_ms";

/// The renewal of a ban that is still told as it was, see `ops_renew.rs`: due when that one ends.
pub(super) const IS_RENEWAL: &str = "(status = 'pending' AND attempts = 0 AND tried_for_ms IS NOT created_at_ms
    AND next_attempt_ms > created_at_ms AND next_attempt_ms < created_at_ms + ttl_secs * 1000)";

/// Commands that were never tried go first: a driver that is down must not keep them waiting
/// behind its retries, and a requeued dead letter is a retry too. When both are due, one place in
/// the batch stays with the retries, so a flood of new commands does not hold those up for ever
/// (`formal/tla/HaldirOutbox.tla`).
pub(super) fn op_claim_pending_outbox(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<OutboxRow>, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let mut out = claim_due(conn, now_i64, limit, false)?;
    let retries = claim_due(conn, now_i64, limit.saturating_sub(out.len()).max(1), true)?;
    if limit > 1 && !retries.is_empty() {
        out.truncate(limit - 1);
    }
    out.extend(retries);
    out.truncate(limit);
    Ok(out)
}

const CLAIM_DUE_SQL: &str = "SELECT id, trip_id, idempotency_key, action_json, status, attempts,
    next_attempt_ms, last_error, created_at_ms, ttl_secs,
    CASE WHEN tried_for_ms = created_at_ms THEN accepted_by END,
    attempts > 0 OR tried_for_ms IS created_at_ms
 FROM enforcement_outbox
 WHERE status = 'pending' AND next_attempt_ms <= ?1
       AND (attempts > 0 OR tried_for_ms IS created_at_ms) = ?3
 ORDER BY next_attempt_ms, id
 LIMIT ?2";

const CLAIM_UNTRIED_SQL: &str = "SELECT id, trip_id, idempotency_key, action_json, status, attempts,
    next_attempt_ms, last_error, created_at_ms, ttl_secs,
    CASE WHEN tried_for_ms = created_at_ms THEN accepted_by END,
    attempts > 0 OR tried_for_ms IS created_at_ms
 FROM enforcement_outbox
 WHERE status = 'pending' AND (next_attempt_ms, id) > (?1, ?2) AND next_attempt_ms <= ?3
       AND attempts = 0 AND tried_for_ms IS NOT created_at_ms
 ORDER BY next_attempt_ms, id
 LIMIT ?4";

/// Claims due rows that were (`retried`) or were never tried before, the longest due first.
fn claim_due(
    conn: &Connection,
    now_i64: i64,
    limit: usize,
    retried: bool,
) -> Result<Vec<OutboxRow>, StorageError> {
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
            let mut stmt = conn.prepare_cached(CLAIM_DUE_SQL)?;
            let mut rows = stmt.query(params![now_i64, rem_i64, retried])?;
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

/// Commands that were never tried and became due after `after`, the time and row of the last one that is
/// known: what the drivers of this host can be told while a remote one is waited for. A row that cannot
/// be read is left to [`claim_due`].
pub(super) fn op_claim_untried(
    conn: &Connection,
    (after_ms, after_row): (u64, i64),
    now_ms: u64,
    limit: usize,
) -> Result<Vec<OutboxRow>, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let after_ms = u64_to_i64("enforcement_outbox.next_attempt_ms", after_ms)?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(CLAIM_UNTRIED_SQL)?;
    let mut rows = stmt.query(params![after_ms, after_row, now_i64, limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.extend(decode_outbox_row(row, row.get(0)?).ok());
    }
    Ok(out)
}

pub(super) fn decode_outbox_row(row: &rusqlite::Row<'_>, id: i64) -> Result<OutboxRow, StorageError> {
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
        // Unreadable means unknown: sending a command twice is better than not at all.
        accepted_by: row
            .get::<_, Option<String>>(10)?
            .and_then(|names| serde_json::from_str(&names).ok())
            .unwrap_or_default(),
        retried: row.get(11)?,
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

/// Decodes `idempotency_key, action_json, created_at_ms, ttl_secs`. Returns `None` for a command
/// that is no longer in force at `now_ms`.
pub(super) fn decode_active(
    row: &rusqlite::Row<'_>,
    now_ms: u64,
) -> Result<Option<EnforcementCommand>, StorageError> {
    let created_at_ms = i64_to_u64("enforcement_outbox", "created_at_ms", row.get(2)?)?;
    let ttl_secs = i64_to_u64("enforcement_outbox", "ttl_secs", row.get(3)?)?;
    let time_active = now_ms < created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
    if ttl_secs > 0 && !time_active {
        return Ok(None);
    }
    let action: EnforcementAction = read_json_col(row, 1)?;
    let active = time_active
        || matches!(
            action,
            EnforcementAction::RevokeCredential { .. } | EnforcementAction::IsolateWorkload { .. }
        );
    if !active {
        return Ok(None);
    }
    let idempotency_key = read_fixed_blob::<32>(row, 0, "enforcement_outbox", "idempotency_key")?;
    Ok(Some(EnforcementCommand { idempotency_key, action, created_at_ms, ttl_secs }))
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
        // A row nobody can read must not hide the others.
        if let Ok(Some(cmd)) = decode_active(row, now_ms) {
            out.push(cmd);
        }
    }
    Ok(out)
}

/// `created_at_ms` names the command that was carried out. The row may hold a later one by now,
/// which this says nothing about. `None` stands for whatever the row holds. `tried_for_ms` tells the
/// ban from one of a peer, which no driver ever got, also when its trip is no longer kept.
pub(super) fn op_ack_outbox(
    conn: &Connection,
    id: i64,
    created_at_ms: Option<u64>,
) -> Result<(), StorageError> {
    let created_i64 = command_time(created_at_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'delivered', last_error = NULL, tried_for_ms = created_at_ms
         WHERE id = ?1 AND status = 'pending' AND created_at_ms = COALESCE(?2, created_at_ms)",
    )?;
    stmt.execute(params![id, created_i64])?;
    Ok(())
}

fn command_time(created_at_ms: Option<u64>) -> Result<Option<i64>, StorageError> {
    created_at_ms.map(|ms| u64_to_i64("enforcement_outbox.created_at_ms", ms)).transpose()
}

/// `created_at_ms` as for [`op_ack_outbox`]. An empty `accepted_by` leaves the stored names alone.
/// An attempt that does not `count` only puts the command off.
#[allow(clippy::too_many_arguments)]
pub(super) fn op_nack_outbox(
    conn: &Connection,
    id: i64,
    created_at_ms: Option<u64>,
    next_attempt_ms: u64,
    max_attempts: u32,
    err: &str,
    accepted_by: &[String],
    counts: bool,
) -> Result<(), StorageError> {
    let created_i64 = command_time(created_at_ms)?;
    let accepted =
        if accepted_by.is_empty() { None } else { Some(serde_json::to_string(accepted_by)?) };
    let next_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", next_attempt_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET attempts = attempts + ?7,
             next_attempt_ms = ?1,
             last_error = ?2,
             status = CASE WHEN ?7 = 1 AND attempts + 1 >= ?3 THEN 'dead_letter' ELSE 'pending' END,
             accepted_by = COALESCE(?5, CASE WHEN tried_for_ms = created_at_ms THEN accepted_by END),
             tried_for_ms = created_at_ms
         WHERE id = ?4 AND status = 'pending' AND created_at_ms = COALESCE(?6, created_at_ms)",
    )?;
    let max_i64 = i64::from(max_attempts);
    stmt.execute(params![next_i64, err, max_i64, id, accepted, created_i64, counts])?;
    Ok(())
}
