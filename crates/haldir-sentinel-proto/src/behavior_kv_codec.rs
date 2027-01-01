//! Compact KV encoder, strict token sanitizer, and bounded LRU session trajectory tracker.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use crate::behavior_kv::{
    BEHAVIOR_IP_HASH_MASK, BEHAVIOR_KV_VERSION, BehaviorKvRecord, BehaviorReaction,
    MAX_BEHAVIOR_METHOD_LEN, MAX_BEHAVIOR_REASON_LEN, MAX_BEHAVIOR_SINK_LEN,
    MAX_BEHAVIOR_TRACKED_SESSIONS, SinkSubmissionKind,
};

/// Sanitizes an arbitrary token into safe single-line KV characters (`[a-zA-Z0-9_.:-]`).
pub fn sanitize_kv_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for b in raw.bytes() {
        if out.len() >= max_len {
            break;
        }
        let ch = match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b':' | b'-' => b as char,
            _ => '_',
        };
        out.push(ch);
    }
    if out.is_empty() { fallback.to_owned() } else { out }
}

/// Encodes `record` into a single compact ASCII `k=v` line (no trailing newline).
pub fn encode_behavior_kv_line(record: &BehaviorKvRecord) -> String {
    let mut out = String::with_capacity(224);
    encode_behavior_kv_into(record, &mut out);
    out
}

/// Appends the compact ASCII `k=v` representation of `record` into `out` (no newline).
pub fn encode_behavior_kv_into(record: &BehaviorKvRecord, out: &mut String) {
    let prx = record.prev_rx.map_or("none", BehaviorReaction::as_str);
    let method = sanitize_kv_token(&record.method, MAX_BEHAVIOR_METHOD_LEN, "OTHER");
    let reason = sanitize_kv_token(&record.reason, MAX_BEHAVIOR_REASON_LEN, "unknown");
    let _ = write!(
        out,
        "v={BEHAVIOR_KV_VERSION} ts={} sid={:016x} ip={:012x} seq={} dt={} prx={prx} sf={} m={method} ph={:08x} uh={:08x}",
        record.ts_ms,
        record.sid,
        record.ip_h & BEHAVIOR_IP_HASH_MASK,
        record.seq,
        record.dt_ms,
        record.surface.as_str(),
        record.path_hash,
        record.ua_hash,
    );
    if let Some(ja4) = record.ja4.as_ref()
        && let Ok(text) = std::str::from_utf8(ja4)
    {
        let clean = sanitize_kv_token(text, 36, "");
        if clean.len() == 36 {
            let _ = write!(out, " ja4={clean}");
        }
    }
    if record.submission != SinkSubmissionKind::None {
        let _ = write!(out, " sub={}", record.submission.as_str());
    }
    out.push_str(" fv=");
    for (idx, val) in record.static_features.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{val}");
    }
    let _ = write!(
        out,
        " fl={} rx={} why={reason} bait={}",
        record.flags,
        record.reaction.as_str(),
        u8::from(record.bait_injected),
    );
    if let Some(stage) = record.sink_stage.as_deref() {
        let clean = sanitize_kv_token(stage, MAX_BEHAVIOR_SINK_LEN, "step");
        let _ = write!(out, " sink={clean}");
    }
    let _ = write!(out, " sh={}", u8::from(record.shadow_mode));
    if let Some(code) = record.status_code {
        let _ = write!(out, " code={code}");
    }
    if let Some(sc) = record.sentinel_conf_q16 {
        let _ = write!(out, " sc={sc}");
    }
    if let Some(sa) = record.sentinel_anom_q16 {
        let _ = write!(out, " sa={sa}");
    }
}

#[derive(Debug, Clone, Copy)]
struct TrackedSession {
    last_ts_ms: u64,
    seq: u32,
    last_rx: BehaviorReaction,
    last_touch: u64,
}

/// Bounded LRU tracker linking consecutive turns of each `sid` into `(seq, dt_ms, prev_rx)`.
#[derive(Debug, Clone)]
pub struct BehaviorSessionTracker {
    cap: usize,
    tick: u64,
    sessions: HashMap<u64, TrackedSession>,
    lru: BTreeSet<(u64, u64)>,
}

impl Default for BehaviorSessionTracker {
    fn default() -> Self {
        Self::with_capacity(MAX_BEHAVIOR_TRACKED_SESSIONS)
    }
}

impl BehaviorSessionTracker {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            tick: 0,
            sessions: HashMap::new(),
            lru: BTreeSet::new(),
        }
    }

    /// Advances `sid` by one turn and returns `(seq, dt_ms, prev_rx)`.
    pub fn advance(
        &mut self,
        sid: u64,
        ts_ms: u64,
        reaction: BehaviorReaction,
    ) -> (u32, u64, Option<BehaviorReaction>) {
        self.tick = self.tick.saturating_add(1);
        let touch = self.tick;
        if let Some(entry) = self.sessions.get_mut(&sid) {
            self.lru.remove(&(entry.last_touch, sid));
            let seq = entry.seq.saturating_add(1);
            let dt_ms = ts_ms.saturating_sub(entry.last_ts_ms);
            let prev_rx = Some(entry.last_rx);
            entry.last_ts_ms = ts_ms;
            entry.seq = seq;
            entry.last_rx = reaction;
            entry.last_touch = touch;
            self.lru.insert((touch, sid));
            return (seq, dt_ms, prev_rx);
        }
        if self.sessions.len() >= self.cap
            && let Some((_, evict_sid)) = self.lru.pop_first()
        {
            self.sessions.remove(&evict_sid);
        }
        self.sessions.insert(
            sid,
            TrackedSession {
                last_ts_ms: ts_ms,
                seq: 1,
                last_rx: reaction,
                last_touch: touch,
            },
        );
        self.lru.insert((touch, sid));
        (1, 0, None)
    }
}
