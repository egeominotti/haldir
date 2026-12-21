//! Pure Sans-IO fixed-size sliding window ring (`W = 32`) shared by `haldir-sentinel`
//! and `haldir-sentinel-train` for zero train/serve temporal-feature skew.

use crate::arch::{EVENT_FEATURES, STATIC_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use crate::features::{Q8_MAX, Q8_MIN, Q8_ONE, clamp_q8, log2_q8};
use crate::wire::SentinelEventFrame;

const ONE_SEC_MS: u64 = 1_000;
const TEN_SECS_MS: u64 = 10_000;

/// Static-feature slot -> full 32-feature vector index mapping (Spec §6.1).
const STATIC_TO_FULL: [usize; STATIC_FEATURES] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 31,
];

const STATIC_SLOT_METHOD: usize = 0; // full idx 2
const STATIC_SLOT_PATH_ENTROPY: usize = 5; // full idx 7
const STATIC_SLOT_PATH_CLASS: usize = 7; // full idx 9
const STATIC_SLOT_PREFIX: usize = 8; // full idx 10
const STATIC_SLOT_IS_STATIC: usize = 9; // full idx 13
const STATIC_SLOT_HAS_REFERER: usize = 10; // full idx 14
const STATIC_SLOT_HAS_COOKIE: usize = 12; // full idx 16
const STATIC_SLOT_SEC_FETCH: usize = 16; // full idx 20
const STATIC_SLOT_AUTH_OR_ORIGIN: usize = 22; // full idx 26

#[derive(Debug, Clone, Copy, Default)]
struct WindowEntry {
    ts_ms: u64,
    path_hash: u32,
    ua_hash: u32,
    static_features: [i16; STATIC_FEATURES],
}

/// Fixed-capacity (`W = 32`), zero-allocation sliding window over behavioral events.
#[derive(Debug, Clone)]
pub struct RingWindow {
    entries: [WindowEntry; WINDOW_LEN],
    head: usize,
    count: usize,
    total_events: u64,
}

impl Default for RingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl RingWindow {
    pub const fn new() -> Self {
        Self {
            entries: [WindowEntry {
                ts_ms: 0,
                path_hash: 0,
                ua_hash: 0,
                static_features: [0; STATIC_FEATURES],
            }; WINDOW_LEN],
            head: 0,
            count: 0,
            total_events: 0,
        }
    }

    pub fn push(&mut self, frame: &SentinelEventFrame) {
        if let Some(slot) = self.entries.get_mut(self.head) {
            *slot = WindowEntry {
                ts_ms: frame.ts_ms,
                path_hash: frame.path_hash,
                ua_hash: frame.ua_hash,
                static_features: frame.static_features,
            };
        }
        self.head = (self.head + 1) % WINDOW_LEN;
        if self.count < WINDOW_LEN {
            self.count += 1;
        }
        self.total_events = self.total_events.saturating_add(1);
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub const fn total_events(&self) -> u64 {
        self.total_events
    }

    fn entry_at(&self, chrono_idx: usize) -> Option<&WindowEntry> {
        if chrono_idx >= self.count {
            return None;
        }
        let start = if self.count < WINDOW_LEN { 0 } else { self.head };
        self.entries.get((start + chrono_idx) % WINDOW_LEN)
    }

    pub fn last_ts_ms(&self) -> Option<u64> {
        if self.count == 0 {
            None
        } else {
            self.entry_at(self.count - 1).map(|e| e.ts_ms)
        }
    }

    pub fn distinct_ua_count(&self) -> usize {
        let mut seen = [0u32; WINDOW_LEN];
        let mut unique = 0usize;
        for i in 0..self.count {
            if let Some(entry) = self.entry_at(i)
                && seen.get(..unique).is_some_and(|s| !s.contains(&entry.ua_hash))
                && let Some(slot) = seen.get_mut(unique)
            {
                *slot = entry.ua_hash;
                unique += 1;
            }
        }
        unique
    }

    pub fn cookie_ratio(&self) -> f32 {
        self.flag_ratio(STATIC_SLOT_HAS_COOKIE)
    }

    pub fn referer_ratio(&self) -> f32 {
        self.flag_ratio(STATIC_SLOT_HAS_REFERER)
    }

    fn flag_ratio(&self, static_slot: usize) -> f32 {
        if self.count == 0 {
            return 0.0;
        }
        let hits = (0..self.count)
            .filter_map(|i| self.entry_at(i))
            .filter(|e| e.static_features[static_slot] > 0)
            .count();
        hits as f32 / self.count as f32
    }

    /// Materializes full `[W][32]` Q8.8 sequence (merging the 8 temporal features with the
    /// 24 static features) and the 16-dim `summary` vector into caller-owned buffers.
    pub fn materialize_into(
        &self,
        seq: &mut [[i16; EVENT_FEATURES]; WINDOW_LEN],
        summary: &mut [f32; SUMMARY_FEATURES],
    ) -> usize {
        *seq = [[0; EVENT_FEATURES]; WINDOW_LEN];
        *summary = [0.0; SUMMARY_FEATURES];
        let n = self.count;
        if n == 0 {
            return 0;
        }

        let mut prev_dt_log: i16 = 0;
        let mut dt_vals = [0.0_f32; WINDOW_LEN];
        let mut dt_count = 0usize;
        let mut seen_paths = [0u32; WINDOW_LEN];
        let mut unique_paths = 0usize;
        let (mut static_cnt, mut ref_cnt, mut cookie_cnt, mut post_cnt) = (0usize, 0usize, 0usize, 0usize);
        let (mut api_cnt, mut auth_cnt, mut ua_switches) = (0usize, 0usize, 0usize);
        let (mut sec_fetch_sum, mut path_ent_sum) = (0.0_f32, 0.0_f32);

        for i in 0..n {
            let Some(curr) = self.entry_at(i) else { continue };
            let Some(row) = seq.get_mut(i) else { continue };
            for (slot, &full_idx) in STATIC_TO_FULL.iter().enumerate() {
                if let Some(dst) = row.get_mut(full_idx) {
                    *dst = curr.static_features[slot].clamp(Q8_MIN, Q8_MAX);
                }
            }

            let mut path_novel = true;
            let (mut b1, mut b10) = (0usize, 0usize);
            for j in 0..=i {
                if let Some(past) = self.entry_at(j) {
                    if j < i && past.path_hash == curr.path_hash {
                        path_novel = false;
                    }
                    if curr.ts_ms >= past.ts_ms {
                        let age = curr.ts_ms - past.ts_ms;
                        if age <= ONE_SEC_MS {
                            b1 += 1;
                        }
                        if age <= TEN_SECS_MS {
                            b10 += 1;
                        }
                    }
                }
            }
            if path_novel && let Some(p_slot) = seen_paths.get_mut(unique_paths) {
                *p_slot = curr.path_hash;
                unique_paths += 1;
            }
            row[28] = if path_novel { Q8_ONE } else { 0 };
            row[29] = clamp_q8((b1.min(64) as i32).saturating_mul(i32::from(Q8_ONE)));
            row[30] = clamp_q8((b10.min(255) as i32).saturating_mul(i32::from(Q8_ONE)));

            if i > 0
                && let Some(prev) = self.entry_at(i - 1)
            {
                let dt_ms = curr.ts_ms.saturating_sub(prev.ts_ms);
                let dt_log = log2_q8(dt_ms.saturating_add(1));
                row[0] = dt_log;
                row[1] = clamp_q8(i32::from(dt_log) - i32::from(prev_dt_log));
                row[11] = if curr.path_hash == prev.path_hash { Q8_ONE } else { 0 };
                row[12] = if curr.static_features[STATIC_SLOT_PREFIX] == prev.static_features[STATIC_SLOT_PREFIX] { Q8_ONE } else { 0 };
                let ua_changed = curr.ua_hash != prev.ua_hash;
                row[27] = if ua_changed { Q8_ONE } else { 0 };
                if ua_changed {
                    ua_switches += 1;
                }
                if let Some(d_slot) = dt_vals.get_mut(dt_count) {
                    *d_slot = f32::from(dt_log) / f32::from(Q8_ONE);
                    dt_count += 1;
                }
                prev_dt_log = dt_log;
            }

            static_cnt += usize::from(curr.static_features[STATIC_SLOT_IS_STATIC] > 0);
            ref_cnt += usize::from(curr.static_features[STATIC_SLOT_HAS_REFERER] > 0);
            cookie_cnt += usize::from(curr.static_features[STATIC_SLOT_HAS_COOKIE] > 0);
            post_cnt += usize::from(curr.static_features[STATIC_SLOT_METHOD] == 2 * Q8_ONE);
            api_cnt += usize::from(curr.static_features[STATIC_SLOT_PATH_CLASS] == 4 * Q8_ONE);
            auth_cnt += usize::from(curr.static_features[STATIC_SLOT_AUTH_OR_ORIGIN] > 0);
            sec_fetch_sum += f32::from(curr.static_features[STATIC_SLOT_SEC_FETCH].clamp(Q8_MIN, Q8_MAX)) / f32::from(Q8_ONE);
            path_ent_sum += f32::from(curr.static_features[STATIC_SLOT_PATH_ENTROPY].clamp(Q8_MIN, Q8_MAX)) / f32::from(Q8_ONE);
        }

        let (mean_dt, std_dt, min_dt, max_dt) = if dt_count > 0 {
            let slice = &dt_vals[..dt_count];
            let mean = slice.iter().sum::<f32>() / dt_count as f32;
            let var = slice.iter().map(|&x| (x - mean) * (x - mean)).sum::<f32>() / dt_count as f32;
            let min_v = slice.iter().copied().fold(f32::INFINITY, f32::min);
            let max_v = slice.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            (mean, var.sqrt(), min_v, max_v)
        } else {
            (0.0, 0.0, 0.0, 0.0)
        };
        let cv_dt = if mean_dt > 1e-6 { (std_dt / mean_dt).min(10.0) } else { 0.0 };
        let nf = n as f32;
        *summary = [
            nf / WINDOW_LEN as f32,
            mean_dt,
            std_dt,
            cv_dt,
            min_dt,
            max_dt,
            unique_paths as f32 / nf,
            static_cnt as f32 / nf,
            ref_cnt as f32 / nf,
            cookie_cnt as f32 / nf,
            post_cnt as f32 / nf,
            api_cnt as f32 / nf,
            auth_cnt as f32 / nf,
            if n > 1 { ua_switches as f32 / (n - 1) as f32 } else { 0.0 },
            sec_fetch_sum / nf,
            path_ent_sum / nf,
        ];
        n
    }

    pub fn materialize(
        &self,
    ) -> (
        [[i16; EVENT_FEATURES]; WINDOW_LEN],
        [f32; SUMMARY_FEATURES],
        usize,
    ) {
        let mut seq = [[0i16; EVENT_FEATURES]; WINDOW_LEN];
        let mut summary = [0.0f32; SUMMARY_FEATURES];
        let len = self.materialize_into(&mut seq, &mut summary);
        (seq, summary, len)
    }
}
