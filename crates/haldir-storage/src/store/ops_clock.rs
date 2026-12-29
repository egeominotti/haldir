//! Rows dated later than now. They were saved while the clock was ahead, and a ban among them would
//! last until the clock is there again.

use haldir_core::EnforcementAction;
use rusqlite::{Connection, TransactionBehavior, params};

use super::codec::{read_json_col, u64_to_i64};
use super::ops_outbox::IS_RENEWAL;
use super::ops_releases::{LIFTED, WRONG_END};
use super::ops_unban::banned_target;
use super::{ENTRY_DRIVERS, StorageError};

/// Dates every ban issued after `latest_ms` to `now_ms`, so that it lasts for its own time from now
/// on, and has the entries that drivers made for it removed then. Commands and releases that are to
/// be tried only after `latest_retry_ms` are due now. Returns the number of bans.
pub(super) fn op_correct_future_dates(
    conn: &mut Connection,
    now_ms: u64,
    latest_ms: u64,
    latest_retry_ms: u64,
) -> Result<usize, StorageError> {
    let now = u64_to_i64("enforcement_outbox.created_at_ms", now_ms)?;
    let latest = u64_to_i64("enforcement_outbox.created_at_ms", latest_ms)?;
    let latest_retry = u64_to_i64("enforcement_outbox.next_attempt_ms", latest_retry_ms)?;
    // Nearly always there is nothing to do, and no reason to lock the database.
    let found: bool = conn
        .prepare_cached(&format!(
            "SELECT EXISTS (SELECT 1 FROM enforcement_outbox
                            WHERE status IN ('pending', 'delivered', 'dead_letter') AND created_at_ms > ?1)
                 OR EXISTS (SELECT 1 FROM enforcement_outbox
                            WHERE status = 'pending' AND next_attempt_ms > ?2 AND NOT {IS_RENEWAL})
                 OR EXISTS (SELECT 1 FROM driver_releases
                            WHERE (unban = {LIFTED} OR attempts > 0) AND due_ms > ?2)"
        ))?
        .query_row([latest, latest_retry], |row| row.get(0))?;
    if !found {
        return Ok(0);
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut bans = tx.prepare_cached(
            "SELECT action_json, ttl_secs FROM enforcement_outbox
             WHERE status IN ('pending', 'delivered', 'dead_letter') AND created_at_ms > ?1
               AND ttl_secs > 0",
        )?;
        // Whatever says when its ban ends, such as an item of a shared list, says the wrong time.
        let mut earlier = tx.prepare_cached(&format!(
            "INSERT INTO driver_releases (driver, target, due_ms, unban) VALUES (?1, ?2, ?3, {WRONG_END})
             ON CONFLICT(driver, target) DO UPDATE SET
                due_ms = MIN(due_ms, excluded.due_ms), unban = {WRONG_END}, attempts = 0, last_error = NULL
             WHERE unban <> {LIFTED}"
        ))?;
        let mut rows = bans.query([latest])?;
        while let Some(row) = rows.next()? {
            // A row nobody can read has made no entry.
            let Ok(action) = read_json_col::<EnforcementAction>(row, 0) else { continue };
            let Some(target) = banned_target(&action) else { continue };
            let ends = now.saturating_add(row.get::<_, i64>(1)?.saturating_mul(1_000));
            // The worker asks the ban table again when it is due, so a longer ban keeps its entry.
            for driver in ENTRY_DRIVERS {
                earlier.execute(params![driver, target.to_string(), ends])?;
            }
        }
    }
    let bans = tx
        .prepare_cached(
            "UPDATE enforcement_outbox
             SET created_at_ms = ?2,
                 next_attempt_ms = MIN(next_attempt_ms, ?2),
                 tried_for_ms = CASE WHEN tried_for_ms = created_at_ms THEN ?2 ELSE tried_for_ms END
             WHERE status IN ('pending', 'delivered', 'dead_letter') AND created_at_ms > ?1",
        )?
        .execute([latest, now])?;
    tx.prepare_cached(&format!(
        "UPDATE enforcement_outbox SET next_attempt_ms = ?2
         WHERE status = 'pending' AND next_attempt_ms > ?1 AND NOT {IS_RENEWAL}"
    ))?
    .execute([latest_retry, now])?;
    tx.prepare_cached(&format!(
        "UPDATE driver_releases SET due_ms = ?2 WHERE (unban = {LIFTED} OR attempts > 0) AND due_ms > ?1"
    ))?
    .execute([latest_retry, now])?;
    tx.commit()?;
    Ok(bans)
}
