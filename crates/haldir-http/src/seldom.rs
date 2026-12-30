//! Lets the same thing through once in a while, for what is worth one line in the history and not one for each request.

use std::collections::HashMap;
use std::sync::Mutex;

/// More than this many at once are not remembered. A flood of addresses then costs repeated lines, and no memory.
const MOST: usize = 4_096;
const PAUSE_MS: u64 = 3_600_000;

#[derive(Default)]
pub(crate) struct Seldom(Mutex<HashMap<[u8; 16], u64>>);

impl Seldom {
    /// Whether this has not come within the last hour. It counts from now on.
    pub(crate) fn is_due(&self, parts: &[&[u8]], now_ms: u64) -> bool {
        let mut hasher = blake3::Hasher::new();
        for part in parts { hasher.update(&(part.len() as u64).to_le_bytes()).update(part); }
        let mut key = [0u8; 16];
        hasher.finalize_xof().fill(&mut key);
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if last.get(&key).is_some_and(|&at| now_ms.saturating_sub(at) < PAUSE_MS) { return false; }
        if last.len() >= MOST && !last.contains_key(&key) {
            last.retain(|_, at| now_ms.saturating_sub(*at) < PAUSE_MS);
            if last.len() >= MOST && let Some(oldest) = last.iter().min_by_key(|(_, at)| **at).map(|(key, _)| *key) {
                last.remove(&oldest);
            }
        }
        last.insert(key, now_ms);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{MOST, PAUSE_MS, Seldom};

    #[test]
    fn each_thing_comes_through_once_an_hour() {
        let seldom = Seldom::default();
        assert!(seldom.is_due(&[b"a", b"b"], 1_000));
        assert!(!seldom.is_due(&[b"a", b"b"], 1_000 + PAUSE_MS - 1));
        assert!(seldom.is_due(&[b"ab", b""], 1_000), "the parts are kept apart");
        assert!(seldom.is_due(&[b"a", b"b"], 1_000 + PAUSE_MS));
    }

    #[test]
    fn a_flood_takes_no_more_memory_and_the_newest_are_remembered() {
        let seldom = Seldom::default();
        for n in 0..MOST as u64 + 100 { assert!(seldom.is_due(&[&n.to_le_bytes()], n)); }
        assert_eq!(seldom.0.lock().expect("map").len(), MOST);
        assert!(!seldom.is_due(&[&(MOST as u64 + 99).to_le_bytes()], MOST as u64 + 100));
        assert!(seldom.is_due(&[&0u64.to_le_bytes()], MOST as u64 + 100), "the oldest had to go");
    }
}
