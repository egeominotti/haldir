//! Bounded 60-second time-bucketed cache for deterministic polymorphic web-bait headers and
//! pre-sanitized HTML suffixes.
//!
//! Only the deterministic, time- and path-scoped `Link` header and already-sanitized
//! `html_suffix_bytes` (`Bytes`) are cached per `(bucket, path)`. Per-request `X-Request-Id`
//! values are NEVER cached and continue to be freshly generated for every response.

use std::sync::Mutex;

use axum::body::Bytes;
use axum::http::HeaderValue;

const SHARDS: usize = 64;
const WAYS: usize = 4;
const MAX_CACHED_PATH_LEN: usize = 256;

#[derive(Debug)]
struct Entry {
    hash: u64,
    bucket: u64,
    path: Box<str>,
    link: Option<HeaderValue>,
    html_suffix: Option<Bytes>,
}

#[derive(Debug, Default)]
struct Shard {
    slots: [Option<Entry>; WAYS],
    cursor: usize,
}

/// Fixed-capacity, 64-way sharded cache (`<= 256` entries) tied to a single [`CachedWebBait`]
/// snapshot (automatically invalidated on reload and on every 60-second bucket boundary).
#[derive(Debug)]
pub(crate) struct BaitCache {
    shards: [Mutex<Shard>; SHARDS],
}

impl Default for BaitCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BaitCache {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(Shard::default())),
        }
    }

    pub(crate) fn get_or_mint_link(
        &self,
        path: &str,
        bucket: u64,
        mint: impl FnOnce() -> Option<HeaderValue>,
    ) -> Option<HeaderValue> {
        if path.len() > MAX_CACHED_PATH_LEN {
            return mint();
        }
        let hash = fnv1a_64(path.as_bytes());
        let shard = &self.shards[(hash as usize) & (SHARDS - 1)];
        {
            let guard = shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = find_entry(&guard.slots, hash, bucket, path) {
                return entry.link.clone();
            }
        }
        let link = mint();
        let mut guard = shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = find_entry(&guard.slots, hash, bucket, path) {
            return entry.link.clone();
        }
        let idx = guard.cursor;
        guard.cursor = (idx + 1) & (WAYS - 1);
        guard.slots[idx] = Some(Entry {
            hash,
            bucket,
            path: Box::from(path),
            link: link.clone(),
            html_suffix: None,
        });
        link
    }

    pub(crate) fn get_or_mint_html(
        &self,
        path: &str,
        bucket: u64,
        mint: impl FnOnce() -> (Option<HeaderValue>, Bytes),
    ) -> (Option<HeaderValue>, Bytes) {
        if path.len() > MAX_CACHED_PATH_LEN {
            return mint();
        }
        let hash = fnv1a_64(path.as_bytes());
        let shard = &self.shards[(hash as usize) & (SHARDS - 1)];
        {
            let guard = shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = find_entry(&guard.slots, hash, bucket, path)
                && let Some(suffix) = entry.html_suffix.as_ref()
            {
                return (entry.link.clone(), suffix.clone());
            }
        }
        let (link, suffix) = mint();
        let mut guard = shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = find_entry_mut(&mut guard.slots, hash, bucket, path) {
            entry.link = link.clone();
            entry.html_suffix = Some(suffix.clone());
            return (link, suffix);
        }
        let idx = guard.cursor;
        guard.cursor = (idx + 1) & (WAYS - 1);
        guard.slots[idx] = Some(Entry {
            hash,
            bucket,
            path: Box::from(path),
            link: link.clone(),
            html_suffix: Some(suffix.clone()),
        });
        (link, suffix)
    }
}

#[inline]
fn find_entry<'a>(
    slots: &'a [Option<Entry>; WAYS],
    hash: u64,
    bucket: u64,
    path: &str,
) -> Option<&'a Entry> {
    slots
        .iter()
        .flatten()
        .find(|e| e.hash == hash && e.bucket == bucket && e.path.as_ref() == path)
}

#[inline]
fn find_entry_mut<'a>(
    slots: &'a mut [Option<Entry>; WAYS],
    hash: u64,
    bucket: u64,
    path: &str,
) -> Option<&'a mut Entry> {
    slots
        .iter_mut()
        .flatten()
        .find(|e| e.hash == hash && e.bucket == bucket && e.path.as_ref() == path)
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_within_bucket_and_rotates_on_next_bucket() {
        let cache = BaitCache::new();
        let mut calls = 0usize;
        let first = cache.get_or_mint_link("/shop", 10, || {
            calls += 1;
            HeaderValue::from_str("</a/10>; rel=\"preload\"").ok()
        });
        let second = cache.get_or_mint_link("/shop", 10, || {
            calls += 1;
            HeaderValue::from_str("</a/wrong>; rel=\"preload\"").ok()
        });
        assert_eq!(first, second);
        assert_eq!(calls, 1);

        let rotated = cache.get_or_mint_link("/shop", 11, || {
            calls += 1;
            HeaderValue::from_str("</a/11>; rel=\"preload\"").ok()
        });
        assert_ne!(first, rotated);
        assert_eq!(calls, 2);
    }

    #[test]
    fn skips_caching_overlong_paths() {
        let cache = BaitCache::new();
        let long = format!("/{}", "a".repeat(MAX_CACHED_PATH_LEN + 8));
        let mut calls = 0usize;
        let _ = cache.get_or_mint_html(&long, 1, || {
            calls += 1;
            (None, Bytes::from_static(b"<!--x-->"))
        });
        let _ = cache.get_or_mint_html(&long, 1, || {
            calls += 1;
            (None, Bytes::from_static(b"<!--x-->"))
        });
        assert_eq!(calls, 2);
    }
}
