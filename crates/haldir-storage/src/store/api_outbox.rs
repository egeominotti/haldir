use super::{OutboxRow, SqliteStore, StorageError, StoreMsg};

/// Results of an attempt on a claimed row. While it ran, a later ban of the same offender may have
/// taken over the row: then the result does not concern it, and these change nothing.
impl SqliteStore {
    /// Marks the command of `row` as `delivered`.
    pub fn ack_claimed(&self, row: &OutboxRow) -> Result<(), StorageError> {
        let (id, created_at_ms) = (row.id, Some(row.created_at_ms));
        self.call_sync(|reply| StoreMsg::AckOutbox { id, created_at_ms, reply })
    }

    /// Async counterpart to [`SqliteStore::ack_claimed`].
    pub async fn ack_claimed_async(&self, row: &OutboxRow) -> Result<(), StorageError> {
        let (id, created_at_ms) = (row.id, Some(row.created_at_ms));
        self.call_async(|reply| StoreMsg::AckOutbox { id, created_at_ms, reply }).await
    }

    /// [`SqliteStore::nack_outbox`] that also stores every driver known to have the command, read
    /// back as [`OutboxRow::accepted_by`]. The names survive a requeue of dead letters.
    pub fn nack_claimed(
        &self,
        row: &OutboxRow,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: &str,
        accepted_by: &[String],
    ) -> Result<(), StorageError> {
        self.call_sync(|reply| StoreMsg::NackOutbox {
            id: row.id,
            created_at_ms: Some(row.created_at_ms),
            next_attempt_ms,
            max_attempts,
            err: err.to_owned(),
            accepted_by: accepted_by.to_vec(),
            counts: true,
            reply,
        })
    }

    /// Async counterpart to [`SqliteStore::nack_claimed`].
    pub async fn nack_claimed_async(
        &self,
        row: &OutboxRow,
        next_attempt_ms: u64,
        max_attempts: u32,
        err: &str,
        accepted_by: &[String],
    ) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::NackOutbox {
            id: row.id,
            created_at_ms: Some(row.created_at_ms),
            next_attempt_ms,
            max_attempts,
            err: err.to_owned(),
            accepted_by: accepted_by.to_vec(),
            counts: true,
            reply,
        })
        .await
    }

    /// As [`SqliteStore::nack_claimed_async`] for a driver that asked to be tried later: that is no
    /// failed attempt, however often it happens.
    pub async fn postpone_claimed_async(
        &self,
        row: &OutboxRow,
        next_attempt_ms: u64,
        reason: &str,
        accepted_by: &[String],
    ) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::NackOutbox {
            id: row.id,
            created_at_ms: Some(row.created_at_ms),
            next_attempt_ms,
            max_attempts: u32::MAX,
            err: reason.to_owned(),
            accepted_by: accepted_by.to_vec(),
            counts: false,
            reply,
        })
        .await
    }

    /// Commands that no driver was tried for and that became due after `after`, the due time and the row
    /// of the last one that is known. They stay as they are.
    pub async fn claim_untried_async(
        &self,
        after: (u64, i64),
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<OutboxRow>, StorageError> {
        self.call_async(|reply| StoreMsg::ClaimUntried { after, now_ms, limit, reply }).await
    }
}
