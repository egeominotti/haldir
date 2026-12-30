use std::net::IpAddr;

use haldir_core::AuditRecord;
use ipnet::IpNet;

use super::{SavedRequest, SqliteStore, StorageError, StoreMsg};

/// A saved event, with the request behind it if the version that saved it knew how to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedEvent {
    pub id: i64,
    pub record: AuditRecord,
    pub request: Option<SavedRequest>,
}

/// Events that one of the loaders below found, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedEvents {
    pub events: Vec<SavedEvent>,
    /// Rows left out because this version cannot read them.
    pub unreadable: usize,
    /// There are older ones, which did not fit.
    pub more: bool,
    /// The newest row read, also if it was unreadable. The next read goes on from here.
    pub last_id: Option<i64>,
}

/// Whose events [`SqliteStore::load_events_of_async`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryOf {
    /// The address and all its sessions.
    Address(IpAddr),
    /// The events that led to the ban of the network.
    Network(IpNet),
    Pod { cluster: String, namespace: String, pod: String },
}

/// What `haldir top` tells of the attackers.
impl SqliteStore {
    /// The newest `limit` events since `since_ms`. With `after`, only those saved after that row.
    pub async fn load_events_async(
        &self,
        after: Option<i64>,
        since_ms: u64,
        limit: usize,
    ) -> Result<SavedEvents, StorageError> {
        self.call_async(|reply| StoreMsg::LoadEvents { after, since_ms, limit, reply }).await
    }

    /// The newest `limit` events of one attacker, however old.
    pub async fn load_events_of_async(&self, whose: HistoryOf, limit: usize) -> Result<SavedEvents, StorageError> {
        self.call_async(|reply| StoreMsg::LoadEventsOf { whose, limit, reply }).await
    }

    /// How many addresses and networks had their last saved ban end after `from_ms`, up to `to_ms`.
    pub async fn count_ended_bans_async(&self, from_ms: u64, to_ms: u64) -> Result<u64, StorageError> {
        self.call_async(|reply| StoreMsg::CountEndedBans { from_ms, to_ms, reply }).await
    }
}
