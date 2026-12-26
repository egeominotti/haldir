//! The request window of one visitor while [`crate::caddy_extract`] reads the logs.

use haldir_sentinel_proto::window_ring::RingWindow;
use haldir_sentinel_proto::wire::SentinelClass;

use crate::caddy_extract::{ExtractMode, ExtractOptions};
use crate::caddy_parse::classify_attack_window;
use crate::dataset::DatasetSample;

/// How far back in time a line may be from the one before it in the same log.
const MAX_LOG_DISORDER_MS: u64 = 1_000;

#[derive(Default)]
pub(crate) struct SessionBuf {
    pub(crate) ring: RingWindow,
    /// When the session was last used, in events kept so far. Not a timestamp: the logs may be
    /// given newest first, and the sessions of the older one must not look idle.
    pub(crate) last_touch: u64,
    pub(crate) last_emitted_total: u64,
}

impl SessionBuf {
    /// `true` if a request at `ts_ms` is from an older log than the requests in the window. The two
    /// cannot share a window: the time between them would be lost.
    pub(crate) fn is_newer_than(&self, ts_ms: u64) -> bool {
        self.ring.last_ts_ms().is_some_and(|last| ts_ms.saturating_add(MAX_LOG_DISORDER_MS) < last)
    }

    /// The window, if it holds requests that no emitted window has.
    pub(crate) fn last_sample(&self, group_hash: u64, opts: ExtractOptions) -> Option<DatasetSample> {
        if self.ring.total_events() <= self.last_emitted_total {
            return None;
        }
        emit_sample(group_hash, &self.ring, opts.min_events, opts.mode)
    }
}

pub(crate) fn emit_sample(
    group_hash: u64,
    ring: &RingWindow,
    min_events: usize,
    mode: ExtractMode,
) -> Option<DatasetSample> {
    if ring.len() < min_events {
        return None;
    }
    let (events, summary, len) = ring.materialize();
    if len < min_events || summary.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let label = match mode {
        ExtractMode::Benign => SentinelClass::Benign,
        ExtractMode::Attack => classify_attack_window(ring),
    };
    Some(DatasetSample {
        session_group_hash: group_hash,
        label,
        len: len as u8,
        events,
        summary,
    })
}
