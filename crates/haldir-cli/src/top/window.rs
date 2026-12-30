//! The events of the last 24 hours. Only the first read takes them all; later ones add what is new.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use haldir_core::CanaryId;
use haldir_storage::{SavedEvent, SavedEvents, SqliteStore, StorageError, Taker};

use super::attackers::{Attacker, group};
use crate::planted_keys::{HandOver, hand_overs, keys_in, uses};

pub const WINDOW_MS: u64 = 24 * 3_600_000;
/// Enough for a busy day, and about 40 MB.
pub const MAX_EVENTS: usize = 50_000;
/// How long rows may stay after they have left the window.
const REGROUP_MS: u64 = 60_000;

/// What the first screen shows.
#[derive(Debug, Clone, Default)]
pub struct WindowRead {
    /// The same `Arc` as before if nothing changed.
    pub attackers: Arc<Vec<Attacker>>,
    /// The window starts later than 24 hours ago, because it is full.
    pub starts_ms: Option<u64>,
    pub unreadable: usize,
}

#[derive(Debug)]
pub struct EventWindow {
    limit: usize,
    events: VecDeque<SavedEvent>,
    last_id: Option<i64>,
    full: bool,
    /// How many rows of each read, and when the newest of them was saved.
    unreadable: Vec<(u64, usize)>,
    grouped_ms: Option<u64>,
    attackers: Arc<Vec<Attacker>>,
    /// Who took the planted keys that were used. `None` for a key that was given to nobody alone.
    takers: HashMap<CanaryId, Option<Taker>>,
}

impl Default for EventWindow {
    fn default() -> Self {
        Self::with_limit(MAX_EVENTS)
    }
}

impl EventWindow {
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            events: VecDeque::new(),
            last_id: None,
            full: false,
            unreadable: Vec::new(),
            grouped_ms: None,
            attackers: Arc::default(),
            takers: HashMap::new(),
        }
    }

    pub async fn read(&mut self, store: &SqliteStore, now_ms: u64) -> Result<WindowRead, StorageError> {
        let since = now_ms.saturating_sub(WINDOW_MS);
        let read = store.load_events_async(self.last_id, since, self.limit).await?;
        let changed = !read.events.is_empty();
        self.add(read, since, now_ms);
        let due = self.grouped_ms.is_none_or(|at| now_ms.abs_diff(at) >= REGROUP_MS);
        if changed || due {
            self.grouped_ms = Some(now_ms);
            let passed = self.passed(store, now_ms).await?;
            self.attackers = Arc::new(group(self.events.make_contiguous(), &passed));
        }
        let starts_ms = self.full.then(|| self.events.front().map(|event| event.record.timestamp_ms)).flatten();
        let unreadable = self.unreadable.iter().map(|(_, rows)| rows).sum();
        Ok(WindowRead { attackers: Arc::clone(&self.attackers), starts_ms, unreadable })
    }

    /// The planted keys that somebody else than their taker used.
    async fn passed(&mut self, store: &SqliteStore, now_ms: u64) -> Result<Vec<HandOver>, StorageError> {
        let uses = uses(self.events.iter().map(|event| &event.record));
        let used = keys_in(&uses);
        self.takers.retain(|key, _| used.contains(key));
        let unknown: Vec<CanaryId> = used.into_iter().filter(|key| !self.takers.contains_key(key)).collect();
        if !unknown.is_empty() {
            let mut found = store.load_takers_async(unknown.clone()).await?;
            for key in unknown {
                let taker = found.iter().position(|taker| taker.key == key).map(|at| found.swap_remove(at));
                // What led to it may not be saved yet.
                let is_settled = uses.iter().any(|one| one.key == key && now_ms.saturating_sub(one.at_ms) >= REGROUP_MS);
                if taker.is_some() || is_settled {
                    self.takers.insert(key, taker);
                }
            }
        }
        Ok(hand_overs(&uses, self.takers.values().flatten()))
    }

    fn add(&mut self, read: SavedEvents, since: u64, now_ms: u64) {
        // Rows older than the window are gone for good, so it is complete again once they are.
        let before = self.events.len();
        self.events.retain(|event| event.record.timestamp_ms >= since);
        if self.events.len() < before {
            self.full = false;
        }
        self.last_id = self.last_id.max(read.last_id);
        if read.unreadable > 0 {
            self.unreadable.push((read.unreadable_ms.unwrap_or(now_ms), read.unreadable));
        }
        self.unreadable.retain(|(saved_ms, _)| *saved_ms >= since);
        self.full |= read.more;
        self.events.extend(read.events);
        while self.events.len() > self.limit {
            self.events.pop_front();
            self.full = true;
        }
    }
}
