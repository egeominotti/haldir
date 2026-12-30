use std::net::IpAddr;

use haldir_core::{ActorKey, AuditRecord, CanaryId, EnforcementAction};

use super::{SavedRequest, SqliteStore, StorageError, StoreMsg};

/// A saved event, with the request behind it if the version that saved it knew how to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedEvent {
    pub id: i64,
    pub record: AuditRecord,
    pub request: Option<SavedRequest>,
    /// The planted keys that the visitor was given after this event.
    pub given_keys: Vec<CanaryId>,
}

/// Events that one of the loaders below found, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedEvents {
    pub events: Vec<SavedEvent>,
    /// Rows left out because this version cannot read them.
    pub unreadable: usize,
    /// When the newest of these rows was saved, if it says so.
    pub unreadable_ms: Option<u64>,
    /// There are older ones, which did not fit.
    pub more: bool,
    /// The newest row read, also if it was unreadable. The next read goes on from here.
    pub last_id: Option<i64>,
}

/// A ban that Haldir ordered and that nobody lifted, over or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedBan {
    pub action: EnforcementAction,
    pub at_ms: u64,
    /// `u64::MAX` for a ban without an end.
    pub until_ms: u64,
    /// What led to it, whoever did it: the kernel reports a pod and bans the address it talked to.
    /// `None` for the ban of another node, and if the event is no longer kept.
    pub event: Option<SavedEvent>,
}

/// The first visitor who was given a planted key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taker {
    pub key: CanaryId,
    pub actor: ActorKey,
    pub at_ms: u64,
}

/// Whose events [`SqliteStore::load_events_of_async`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryOf {
    /// The address and all its sessions.
    Address(IpAddr),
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

    /// The newest `limit` bans of `targets`, oldest first. A target is an address (`203.0.113.7`), a
    /// network (`203.0.113.0/24`) or a pod (`cluster/namespace/pod`). An unban deletes the bans before it.
    pub async fn load_bans_of_async(&self, targets: Vec<String>, limit: usize) -> Result<Vec<SavedBan>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadBansOf { targets, limit, reply }).await
    }

    /// Who was given each of `keys` first. Keys that no saved event names are left out: they were planted for everybody.
    pub async fn load_takers_async(&self, keys: Vec<CanaryId>) -> Result<Vec<Taker>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadTakers { keys, reply }).await
    }

    /// [`Self::load_takers_async`] for a program that has nothing else to do.
    pub fn load_takers(&self, keys: Vec<CanaryId>) -> Result<Vec<Taker>, StorageError> {
        self.call_sync(|reply| StoreMsg::LoadTakers { keys, reply })
    }

    /// How many addresses and networks had their last saved ban end after `from_ms`, up to `to_ms`.
    pub async fn count_ended_bans_async(&self, from_ms: u64, to_ms: u64) -> Result<u64, StorageError> {
        self.call_async(|reply| StoreMsg::CountEndedBans { from_ms, to_ms, reply }).await
    }
}
