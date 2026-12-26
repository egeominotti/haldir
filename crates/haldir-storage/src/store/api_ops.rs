use std::net::IpAddr;

use haldir_core::{
    AuditRecord, CanaryTripRecord, EnforcementCommand, OffenseRecord, RegisteredCanary,
    canonicalize_peer_action,
};
use ipnet::IpNet;

use super::codec::unix_now_ms_i64;
use super::{DeadLetterRow, QueuedTrip, SqliteStore, StorageError, StoreMsg};

impl SqliteStore {
    /// Like [`Self::record_trip_and_enqueue_atomic`], saving in the same transaction the offence
    /// history of the banned address, so the next ban is longer after a restart too.
    pub async fn record_offense_trip_async(
        &self,
        trip: &CanaryTripRecord,
        cmds: &[EnforcementCommand],
        audit: &AuditRecord,
        offense: Option<OffenseRecord>,
    ) -> Result<(), StorageError> {
        let trip = Box::new(trip.clone());
        let cmds = cmds.to_vec();
        let audit = Box::new(audit.clone());
        self.call_async(|reply| {
            StoreMsg::RecordTripAtomic(QueuedTrip { trip, cmds, audit, offense, reply })
        })
        .await
    }

    /// Returns the most recent `limit` offence histories saved with
    /// [`Self::record_offense_trip_async`]. Rows that cannot be read are left out.
    pub async fn load_offenses_async(&self, limit: usize) -> Result<Vec<OffenseRecord>, StorageError> {
        Ok(self.load_offense_history_async(limit).await?.0)
    }

    /// Lists all registered canaries (active and revoked), ordered by creation time. Rows that
    /// cannot be read are left out.
    pub fn list_all_canaries(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        Ok(self.list_canaries()?.0)
    }

    /// Async counterpart to [`SqliteStore::list_all_canaries`].
    pub async fn list_all_canaries_async(&self) -> Result<Vec<RegisteredCanary>, StorageError> {
        let (canaries, _unreadable) =
            self.call_async(|reply| StoreMsg::LoadAllCanaries { stand_ins: false, reply }).await?;
        Ok(canaries)
    }

    /// Lists up to `limit` most recent active (`pending` or `delivered`, non-expired at `now_ms`)
    /// enforcement commands in chronological order. Rows that cannot be read are left out.
    pub fn list_active_enforcements(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_sync(|reply| StoreMsg::ListActiveEnforcements {
            now_ms,
            limit,
            keep: |_| true,
            reply,
        })
        .map(|(cmds, _unreadable)| cmds)
    }

    /// Async counterpart to [`SqliteStore::list_active_enforcements`].
    pub async fn list_active_enforcements_async(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        Ok(self.load_active_enforcements_async(now_ms, limit).await?.0)
    }

    /// Like [`Self::list_active_enforcements_async`], with the number of rows left out because this
    /// version cannot read them.
    pub async fn load_active_enforcements_async(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<(Vec<EnforcementCommand>, usize), StorageError> {
        self.call_async(|reply| StoreMsg::ListActiveEnforcements {
            now_ms,
            limit,
            keep: |_| true,
            reply,
        })
        .await
    }

    /// Like [`Self::list_active_enforcements_async`], counting towards `limit` only what may be
    /// sent to a peer, so that local-only rows cannot take the place of bans.
    pub async fn list_active_peer_syncable_async(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<EnforcementCommand>, StorageError> {
        self.call_async(|reply| StoreMsg::ListActiveEnforcements {
            now_ms,
            limit,
            keep: |action| canonicalize_peer_action(action, u64::MAX).is_some(),
            reply,
        })
        .await
        .map(|(cmds, _unreadable)| cmds)
    }

    /// Removes active (`pending` or `delivered`) IP-, session- and host-prefix-scoped (/32, /128)
    /// enforcement rows targeting canonical `ip` and clears active containment on matching persisted actor rows. Returns the
    /// number of removed enforcement rows.
    pub fn unban_ip(&self, ip: IpAddr) -> Result<usize, StorageError> {
        self.unban_cidr(IpNet::from(ip))
    }

    /// Async counterpart to [`SqliteStore::unban_ip`].
    pub async fn unban_ip_async(&self, ip: IpAddr) -> Result<usize, StorageError> {
        self.unban_cidr_async(IpNet::from(ip)).await
    }

    /// Removes active (`pending` or `delivered`) CIDR enforcement rows matching canonical `cidr`.
    /// A /32 or /128 is one address: see [`SqliteStore::unban_ip`].
    ///
    /// Also saves a release for every driver that keeps entries, carried out by the outbox worker.
    pub fn unban_cidr(&self, cidr: IpNet) -> Result<usize, StorageError> {
        let unbanned_at_ms = now_ms();
        self.call_sync(|reply| StoreMsg::Unban { target: cidr, unbanned_at_ms, reply })
    }

    /// Async counterpart to [`SqliteStore::unban_cidr`].
    pub async fn unban_cidr_async(&self, cidr: IpNet) -> Result<usize, StorageError> {
        self.unban_at_async(cidr, now_ms()).await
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

fn now_ms() -> u64 {
    u64::try_from(unix_now_ms_i64()).unwrap_or(0)
}
