use std::net::IpAddr;

use haldir_core::{EnforcementCommand, RegisteredCanary};

use super::{DeadLetterRow, SqliteStore, StorageError, StoreMsg};

impl SqliteStore {
    /// Lists all registered canaries (active and revoked), ordered by creation time.
    pub fn list_all_canaries(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.load_all_canaries()
    }

    /// Async counterpart to [`SqliteStore::list_all_canaries`].
    pub async fn list_all_canaries_async(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        self.load_all_canaries_async().await
    }

    /// Lists up to `limit` most recent active (`pending` or `delivered`, non-expired at `now_ms`)
    /// enforcement commands in chronological order.
    pub fn list_active_enforcements(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_sync(|reply| StoreMsg::ListActiveEnforcements {
            now_ms,
            limit,
            reply,
        })
    }

    /// Async counterpart to [`SqliteStore::list_active_enforcements`].
    pub async fn list_active_enforcements_async(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_async(|reply| StoreMsg::ListActiveEnforcements {
            now_ms,
            limit,
            reply,
        })
        .await
    }

    /// Removes active (`pending` or `delivered`) IP- and session-scoped enforcement rows targeting
    /// canonical `ip` and clears active containment on matching persisted actor rows. Returns the
    /// number of removed enforcement rows.
    pub fn unban_ip(&self, ip: IpAddr) -> Result<usize, StorageError> {
        self.call_sync(|reply| StoreMsg::UnbanIp { ip, reply })
    }

    /// Async counterpart to [`SqliteStore::unban_ip`].
    pub async fn unban_ip_async(&self, ip: IpAddr) -> Result<usize, StorageError> {
        self.call_async(|reply| StoreMsg::UnbanIp { ip, reply })
            .await
    }

    /// Lists up to `limit` most recent dead-letter outbox rows in chronological order.
    pub fn list_dead_letter_outbox(&self, limit: usize) -> Result<Vec<DeadLetterRow>, StorageError> {
        self.call_sync(|reply| StoreMsg::ListDeadLetterOutbox { limit, reply })
    }

    /// Async counterpart to [`SqliteStore::list_dead_letter_outbox`].
    pub async fn list_dead_letter_outbox_async(
        &self,
        limit: usize,
    ) -> Result<Vec<DeadLetterRow>, StorageError> {
        self.call_async(|reply| StoreMsg::ListDeadLetterOutbox { limit, reply })
            .await
    }

    /// Requeues all `dead_letter` outbox rows back to `pending` with `attempts = 0` and
    /// `next_attempt_ms = now_ms`. Returns the number of requeued rows.
    pub fn requeue_dead_letter_outbox(&self, now_ms: u64) -> Result<usize, StorageError> {
        self.call_sync(|reply| StoreMsg::RequeueDeadLetterOutbox { now_ms, reply })
    }

    /// Async counterpart to [`SqliteStore::requeue_dead_letter_outbox`].
    pub async fn requeue_dead_letter_outbox_async(
        &self,
        now_ms: u64,
    ) -> Result<usize, StorageError> {
        self.call_async(|reply| StoreMsg::RequeueDeadLetterOutbox { now_ms, reply })
            .await
    }
}
