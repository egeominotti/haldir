use rusqlite::{Connection, TransactionBehavior};

use super::StorageError;

/// Rows removed per table in one transaction, so that a large backlog does not hold up writers.
pub(super) const PRUNE_EXCESS_BATCH: i64 = 10_000;

/// Deletes the oldest `audit_events` and `canary_trips` beyond the newest `max_rows` of each
/// table, at most [`PRUNE_EXCESS_BATCH`] per table, and returns how many were removed.
///
/// Bans live in `enforcement_outbox` and `actors`, which this never touches. A trip whose command
/// is still to be delivered is kept, however old it is.
pub(super) fn op_prune_excess_events(
    conn: &mut Connection,
    max_rows: u64,
) -> Result<u64, StorageError> {
    let keep = i64::try_from(max_rows).unwrap_or(i64::MAX);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Row ids only grow, so "beyond the newest N" is an id range and needs no table scan.
    let audits = tx
        .prepare_cached(
            "DELETE FROM audit_events WHERE id IN (
                 SELECT id FROM audit_events
                 WHERE id <= (SELECT MAX(id) FROM audit_events) - ?1
                 ORDER BY id LIMIT ?2
             )",
        )?
        .execute([keep, PRUNE_EXCESS_BATCH])?;
    let trips = tx
        .prepare_cached(
            "DELETE FROM canary_trips WHERE id IN (
                 SELECT id FROM canary_trips
                 WHERE id <= (SELECT MAX(id) FROM canary_trips) - ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM enforcement_outbox o
                       WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
                   )
                 ORDER BY id LIMIT ?2
             )",
        )?
        .execute([keep, PRUNE_EXCESS_BATCH])?;
    tx.commit()?;
    Ok((audits as u64).saturating_add(trips as u64))
}
