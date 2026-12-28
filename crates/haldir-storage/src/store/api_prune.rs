use super::ops_prune::PruneStep;
use super::{PruneStats, SqliteStore, StorageError, StoreMsg};

/// Removing what is no longer needed, in short transactions that let other writers in between.
/// Dropping the future of an async one leaves the rest for the next time.
impl SqliteStore {
    /// Deletes `delivered`/`dead_letter` outbox rows whose ban is over, `audit_events`, `sessions`
    /// (and their linked `vfs_overlays`), unreferenced `canary_trips`, `llm_call_events` and offence
    /// histories at or before `cutoff_ms`. Active `pending` outbox rows and overlays without an
    /// expired session row are preserved.
    pub fn prune_expired(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        let mut total = PruneStats::default();
        let mut next = Some(PruneStep::FIRST);
        while let Some(step) = next {
            let removed;
            (removed, next) =
                self.call_sync(|reply| StoreMsg::PruneExpired { cutoff_ms, step, reply })?;
            total += removed;
        }
        Ok(total)
    }

    /// Async counterpart to [`SqliteStore::prune_expired`].
    pub async fn prune_expired_async(&self, cutoff_ms: u64) -> Result<PruneStats, StorageError> {
        let mut total = PruneStats::default();
        let mut next = Some(PruneStep::FIRST);
        while let Some(step) = next {
            let removed;
            (removed, next) =
                self.call_async(|reply| StoreMsg::PruneExpired { cutoff_ms, step, reply }).await?;
            total += removed;
        }
        Ok(total)
    }

    /// Deletes the oldest `audit_events` and `canary_trips` beyond the newest `max_rows` of each
    /// table, in short transactions that let other writers in between, and returns how many were
    /// removed. Bans and undelivered outbox rows (with their trips) are never touched.
    pub async fn prune_excess_events_async(&self, max_rows: u64) -> Result<u64, StorageError> {
        let mut total = 0u64;
        loop {
            let removed = self
                .call_async(|reply| StoreMsg::PruneExcessEvents { max_rows, reply })
                .await?;
            if removed == 0 {
                return Ok(total);
            }
            total = total.saturating_add(removed);
        }
    }
}
