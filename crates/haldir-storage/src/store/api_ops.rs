use std::net::IpAddr;

use haldir_core::{AuditRecord, EnforcementCommand, RegisteredCanary};
use ipnet::IpNet;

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

    /// Removes active (`pending` or `delivered`) CIDR enforcement rows matching canonical `cidr`.
    pub fn unban_cidr(&self, cidr: IpNet) -> Result<usize, StorageError> {
        self.call_sync(|reply| StoreMsg::UnbanCidr { cidr, reply })
    }

    /// Async counterpart to [`SqliteStore::unban_cidr`].
    pub async fn unban_cidr_async(&self, cidr: IpNet) -> Result<usize, StorageError> {
        self.call_async(|reply| StoreMsg::UnbanCidr { cidr, reply })
            .await
    }

    /// Durably records a real Defender deception LLM invocation for `haldir report` ROI accounting.
    pub fn record_llm_call(
        &self,
        timestamp_ms: u64,
        surface: &str,
        tier: &str,
        tokens: u32,
    ) -> Result<(), StorageError> {
        let surface = surface.to_owned();
        let tier = tier.to_owned();
        self.call_sync(|reply| StoreMsg::RecordLlmCall {
            timestamp_ms,
            surface,
            tier,
            tokens,
            reply,
        })
    }

    /// Async counterpart to [`SqliteStore::record_llm_call`].
    pub async fn record_llm_call_async(
        &self,
        timestamp_ms: u64,
        surface: &str,
        tier: &str,
        tokens: u32,
    ) -> Result<(), StorageError> {
        let surface = surface.to_owned();
        let tier = tier.to_owned();
        self.call_async(|reply| StoreMsg::RecordLlmCall {
            timestamp_ms,
            surface,
            tier,
            tokens,
            reply,
        })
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

    /// Requeues only still-unexpired `dead_letter` outbox rows for autonomous self-healing.
    pub fn requeue_unexpired_dead_letters(&self, now_ms: u64) -> Result<usize, StorageError> {
        self.call_sync(|reply| StoreMsg::RequeueUnexpiredDeadLetters { now_ms, reply })
    }

    /// Async counterpart to [`SqliteStore::requeue_unexpired_dead_letters`].
    pub async fn requeue_unexpired_dead_letters_async(
        &self,
        now_ms: u64,
    ) -> Result<usize, StorageError> {
        self.call_async(|reply| StoreMsg::RequeueUnexpiredDeadLetters { now_ms, reply })
            .await
    }

    /// Loads persisted cumulative runtime Prometheus counters from SQLite WAL.
    pub fn load_runtime_counters(&self) -> Result<Vec<(String, u64)>, StorageError> {
        self.call_sync(|reply| StoreMsg::LoadRuntimeCounters { reply })
    }

    /// Async counterpart to [`SqliteStore::load_runtime_counters`].
    pub async fn load_runtime_counters_async(&self) -> Result<Vec<(String, u64)>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadRuntimeCounters { reply }).await
    }

    /// Persists a peer-federated enforcement command directly as `delivered` (zero gossip loop)
    /// alongside its audit record inside a single SQLite WAL transaction.
    pub fn record_peer_sync_durable(
        &self,
        cmd: &EnforcementCommand,
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let cmd = Box::new(cmd.clone());
        let audit = Box::new(audit.clone());
        self.call_sync(|reply| StoreMsg::RecordPeerSyncDurable { cmd, audit, reply })
    }

    /// Async counterpart to [`SqliteStore::record_peer_sync_durable`].
    pub async fn record_peer_sync_durable_async(
        &self,
        cmd: &EnforcementCommand,
        audit: &AuditRecord,
    ) -> Result<(), StorageError> {
        let cmd = Box::new(cmd.clone());
        let audit = Box::new(audit.clone());
        self.call_async(|reply| StoreMsg::RecordPeerSyncDurable { cmd, audit, reply })
            .await
    }

    /// Persists monotonic runtime Prometheus counters into SQLite WAL (bounded to 512 keys).
    pub fn save_runtime_counters(
        &self,
        entries: Vec<(String, u64)>,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        self.call_sync(|reply| StoreMsg::SaveRuntimeCounters {
            entries,
            updated_at_ms,
            reply,
        })
    }

    /// Async counterpart to [`SqliteStore::save_runtime_counters`].
    pub async fn save_runtime_counters_async(
        &self,
        entries: Vec<(String, u64)>,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::SaveRuntimeCounters {
            entries,
            updated_at_ms,
            reply,
        })
        .await
    }
}
