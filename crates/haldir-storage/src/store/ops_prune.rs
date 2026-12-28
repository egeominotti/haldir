use haldir_core::MAX_OFFENSE_DECAY_SECS;
use rusqlite::{Connection, ToSql, Transaction, TransactionBehavior, params};

use super::codec::{u64_to_i64, unix_now_ms_i64};
use super::ops_releases::op_prune_releases;
use super::ops_unban::op_prune_unbans;
use super::{PruneStats, StorageError};

/// Rows removed per table in one transaction, so that a large backlog does not hold up writers and
/// needs little space in the write-ahead log.
const PRUNE_BATCH: i64 = 10_000;

/// The same for sessions. The files of one can take megabytes.
const SESSION_BATCH: i64 = 100;

/// What the retention prune clears next. Sessions go before the actors they refer to.
#[derive(Debug, Clone, Copy)]
pub(super) enum PruneStep {
    Sessions,
    Actors,
    Commands,
    AuditEvents,
    Trips,
    LlmCalls,
    Marks,
}

impl PruneStep {
    pub(super) const FIRST: Self = Self::Sessions;

    const fn next(self) -> Option<Self> {
        match self {
            Self::Sessions => Some(Self::Actors),
            Self::Actors => Some(Self::Commands),
            Self::Commands => Some(Self::AuditEvents),
            Self::AuditEvents => Some(Self::Trips),
            Self::Trips => Some(Self::LlmCalls),
            Self::LlmCalls => Some(Self::Marks),
            Self::Marks => None,
        }
    }
}

/// Removes one batch of what is due in `step`, in a transaction of its own. Returns how much, and
/// the step to go on with: the same one as long as the batch was full.
pub(super) fn op_prune_expired(
    conn: &mut Connection,
    cutoff_ms: u64,
    step: PruneStep,
) -> Result<(PruneStats, Option<PruneStep>), StorageError> {
    let cutoff = u64_to_i64("prune_expired.cutoff_ms", cutoff_ms)?;
    let now = unix_now_ms_i64();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut stats = PruneStats::default();
    let mut limit = PRUNE_BATCH;
    let removed = match step {
        PruneStep::Sessions => {
            limit = SESSION_BATCH;
            stats.vfs_overlays_deleted = delete(
                &tx,
                "DELETE FROM vfs_overlays WHERE session_id IN (
                     SELECT session_id FROM sessions WHERE expires_at_ms <= ?1
                     ORDER BY expires_at_ms, rowid LIMIT ?2
                 )",
                params![cutoff, limit],
            )?;
            stats.sessions_deleted = delete(
                &tx,
                "DELETE FROM sessions WHERE rowid IN (
                     SELECT rowid FROM sessions WHERE expires_at_ms <= ?1
                     ORDER BY expires_at_ms, rowid LIMIT ?2
                 )",
                params![cutoff, limit],
            )?;
            stats.sessions_deleted
        }
        PruneStep::Actors => {
            stats.actors_deleted = delete(
                &tx,
                "DELETE FROM actors WHERE rowid IN (
                     SELECT rowid FROM actors
                     WHERE updated_at_ms <= ?1
                       AND (expires_at_ms = 0 OR expires_at_ms <= ?1)
                       AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.actor_key = actors.actor_key)
                     LIMIT ?2
                 )",
                params![cutoff, limit],
            )?;
            stats.actors_deleted
        }
        // A ban is restored at boot and lifted by `unban` from its row here, so the row stays for as
        // long as the ban lasts: `ttl_secs = 0` means without end, except for audit-only commands. An
        // unreadable row can do neither and goes by age.
        PruneStep::Commands => {
            stats.outbox_deleted = delete(
                &tx,
                "DELETE FROM enforcement_outbox WHERE id IN (
                     SELECT id FROM enforcement_outbox
                     WHERE status IN ('delivered', 'dead_letter') AND created_at_ms <= ?1
                       AND CASE
                           WHEN NOT json_valid(action_json) THEN 1
                           WHEN ttl_secs > 0 THEN created_at_ms + ttl_secs * 1000 <= ?2
                           ELSE json_extract(action_json, '$.type') = 'audit_only'
                       END
                     LIMIT ?3
                 )",
                params![cutoff, now, limit],
            )?;
            stats.outbox_deleted
        }
        PruneStep::AuditEvents => {
            stats.audit_events_deleted = delete(
                &tx,
                "DELETE FROM audit_events WHERE id IN (
                     SELECT id FROM audit_events WHERE timestamp_ms <= ?1 LIMIT ?2
                 )",
                params![cutoff, limit],
            )?;
            stats.audit_events_deleted
        }
        PruneStep::Trips => {
            stats.canary_trips_deleted = delete(
                &tx,
                "DELETE FROM canary_trips WHERE id IN (
                     SELECT id FROM canary_trips
                     WHERE timestamp_ms <= ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM enforcement_outbox o
                           WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
                       )
                     LIMIT ?2
                 )",
                params![cutoff, limit],
            )?;
            stats.canary_trips_deleted
        }
        PruneStep::LlmCalls => delete(
            &tx,
            "DELETE FROM llm_call_events WHERE id IN (
                 SELECT id FROM llm_call_events WHERE timestamp_ms <= ?1 LIMIT ?2
             )",
            params![cutoff, limit],
        )?,
        // One small row per address.
        PruneStep::Marks => {
            op_prune_unbans(&tx, cutoff, now)?;
            op_prune_releases(&tx, cutoff)?;
            // `classifier.offense_decay_secs` may be longer than the retention. Keep each history for
            // the longest decay a config may ask for.
            let offense_cutoff = cutoff.min(now.saturating_sub(MAX_OFFENSE_DECAY_SECS as i64 * 1_000));
            delete(&tx, "DELETE FROM offense_history WHERE last_ban_until_ms <= ?1", params![offense_cutoff])?;
            0
        }
    };
    tx.commit()?;
    let full = i64::try_from(removed).is_ok_and(|removed| removed >= limit);
    Ok((stats, if full { Some(step) } else { step.next() }))
}

fn delete(tx: &Transaction<'_>, sql: &str, params: &[&dyn ToSql]) -> Result<u64, StorageError> {
    Ok(tx.prepare_cached(sql)?.execute(params)? as u64)
}

/// Deletes the oldest `audit_events` and `canary_trips` beyond the newest `max_rows` of each
/// table, at most [`PRUNE_BATCH`] per table, and returns how many were removed.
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
        .execute([keep, PRUNE_BATCH])?;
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
        .execute([keep, PRUNE_BATCH])?;
    tx.commit()?;
    Ok((audits as u64).saturating_add(trips as u64))
}
