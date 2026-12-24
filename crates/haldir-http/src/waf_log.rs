//! Coalesced logging of zero-rule WAF detections.
//!
//! A detection that leads to containment is always logged on its own. In `detect`/`shadow_mode`
//! the client keeps being served, so one scraper can repeat the same finding for hours: the first
//! detection per (client, kind, mode) is logged at once, later ones are counted and written as a
//! summary every [`SUMMARY_INTERVAL_MS`], when the client goes quiet, on eviction and at shutdown.
//! The number of detections in a log is always the sum of its `waf_count` fields.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use haldir_core::{WafFinding, WafFindingKind, WafMode, audit_safe_path, canonical_ip};
use tokio::sync::watch;

use crate::state::{HttpError, RequestContext};

/// Target these events had before this module existed: `RUST_LOG` filters and SIEM rules name it.
const LOG_TARGET: &str = "haldir_http::waf_enforce";
const SUMMARY_INTERVAL_MS: u64 = 300_000;
const QUIET_AFTER_MS: u64 = 60_000;
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const MAX_TRACKED_CLIENTS: usize = 1024;
/// Distinct (fingerprint, path) pairs counted apart per client; the last one absorbs the rest.
const MAX_GROUPS: usize = 4;

/// Client, finding kind and whether `shadow_mode` (rather than `waf.mode`) made it observe-only.
type Key = (IpAddr, WafFindingKind, bool);

/// One detection, or several counted together. `finding`, `method` and `path` are the latest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Group {
    finding: WafFinding,
    method: &'static str,
    path: String,
    count: u64,
    mixed_paths: bool,
    mixed_fingerprints: bool,
}

impl Group {
    fn is_mixed(&self) -> bool { self.mixed_paths || self.mixed_fingerprints }

    fn absorb(&mut self, newer: Group) {
        self.mixed_paths |= newer.mixed_paths || self.path != newer.path;
        self.mixed_fingerprints |=
            newer.mixed_fingerprints || self.finding.fingerprint != newer.finding.fingerprint;
        self.count = self.count.saturating_add(newer.count);
        (self.finding, self.method, self.path) = (newer.finding, newer.method, newer.path);
    }
}

struct Summary { key: Key, group: Group, window_ms: u64 }

#[derive(Default)]
struct Entry { window_start_ms: u64, last_seen_ms: u64, groups: Vec<Group> }

impl Entry {
    fn add(&mut self, hit: Group, now_ms: u64) {
        if self.groups.is_empty() { self.window_start_ms = now_ms; }
        self.last_seen_ms = now_ms;
        let same = |g: &&mut Group| {
            !g.is_mixed() && g.finding.fingerprint == hit.finding.fingerprint && g.path == hit.path
        };
        if let Some(group) = self.groups.iter_mut().find(same) {
            group.absorb(hit);
        } else if self.groups.len() >= MAX_GROUPS && let Some(last) = self.groups.last_mut() {
            last.absorb(hit);
        } else {
            self.groups.push(hit);
        }
    }

    /// Moves the pending counts to `out`: one summary per repeated path, one for all the others.
    fn drain(&mut self, key: Key, out: &mut Vec<Summary>) {
        let window_ms = self.last_seen_ms.saturating_sub(self.window_start_ms);
        let (repeated, others): (Vec<Group>, Vec<Group>) =
            self.groups.drain(..).partition(|g| g.count > 1 && !g.is_mixed());
        let rest = others.into_iter().reduce(|mut acc, newer| { acc.absorb(newer); acc });
        out.extend(repeated.into_iter().chain(rest).map(|group| Summary { key, group, window_ms }));
    }
}

#[derive(Default)]
struct Coalescer { entries: HashMap<Key, Entry>, closed: bool }

impl Coalescer {
    /// Returns `hit` when it must be logged on its own; otherwise it is counted for a summary.
    fn record(&mut self, key: Key, hit: Group, now_ms: u64, out: &mut Vec<Summary>) -> Option<Group> {
        if self.closed { return Some(hit); }
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.add(hit, now_ms);
            return None;
        }
        if self.entries.len() >= MAX_TRACKED_CLIENTS
            && let Some(oldest) = self.entries.iter().min_by_key(|(_, e)| e.last_seen_ms).map(|(k, _)| *k)
            && let Some(mut evicted) = self.entries.remove(&oldest)
        {
            evicted.drain(oldest, out);
        }
        self.entries.insert(key, Entry { last_seen_ms: now_ms, ..Entry::default() });
        Some(hit)
    }

    fn sweep(&mut self, now_ms: u64, out: &mut Vec<Summary>) {
        self.entries.retain(|key, entry| {
            let quiet = now_ms.saturating_sub(entry.last_seen_ms) >= QUIET_AFTER_MS;
            if quiet || now_ms.saturating_sub(entry.window_start_ms) >= SUMMARY_INTERVAL_MS {
                entry.drain(*key, out);
            }
            !quiet
        });
    }

    /// Hands out every pending count; from here on nothing is held back any more.
    fn close(&mut self, out: &mut Vec<Summary>) {
        self.closed = true;
        for (key, mut entry) in self.entries.drain() { entry.drain(key, out); }
    }
}

/// Shared, bounded log front-end for [`apply_waf_finding`](crate::waf_enforce::apply_waf_finding).
pub(crate) struct WafDetectionLog { started: Instant, inner: Mutex<Coalescer> }

impl Default for WafDetectionLog {
    fn default() -> Self { Self { started: Instant::now(), inner: Mutex::default() } }
}

impl WafDetectionLog {
    pub(crate) fn record(
        &self, ctx: &RequestContext, raw_path: &str, finding: WafFinding, mode: WafMode, shadow_mode: bool,
    ) {
        let hit = Group {
            finding, method: ctx.method, path: audit_safe_path(raw_path), count: 1,
            mixed_paths: false, mixed_fingerprints: false,
        };
        let mut evicted = Vec::new();
        let key = (canonical_ip(ctx.client_ip), finding.kind, shadow_mode);
        let log_now = match mode {
            WafMode::Detect => self.lock().record(key, hit, self.now_ms(), &mut evicted),
            WafMode::Tarpit | WafMode::Block => Some(hit),
        };
        emit_summaries(evicted);
        if let Some(hit) = log_now { emit_detection(ctx.client_ip, &hit, mode, shadow_mode); }
    }

    fn sweep(&self) {
        let mut due = Vec::new();
        self.lock().sweep(self.now_ms(), &mut due);
        emit_summaries(due);
    }

    fn close(&self) {
        let mut pending = Vec::new();
        self.lock().close(&mut pending);
        emit_summaries(pending);
    }

    fn lock(&self) -> MutexGuard<'_, Coalescer> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Monotonic, so a wall-clock step neither delays nor floods the summaries.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Writes the pending counts when the flusher ends for whatever reason, including an abort.
struct CloseOnDrop(Arc<WafDetectionLog>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) { self.0.close(); }
}

/// Writes due summaries until `shutdown_rx` fires or its sender is gone.
pub(crate) async fn run_flusher(
    log: Arc<WafDetectionLog>, mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let guard = CloseOnDrop(log);
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown_rx.wait_for(|stop| *stop) => return Ok(()),
            _ = tick.tick() => guard.0.sweep(),
        }
    }
}

fn emit_detection(client_ip: IpAddr, hit: &Group, mode: WafMode, shadow_mode: bool) {
    tracing::warn!(
        target: LOG_TARGET,
        event = "waf_detection",
        waf_kind = hit.finding.kind.as_str(),
        waf_fingerprint = hit.finding.fingerprint,
        waf_location = hit.finding.location,
        waf_mode = mode.as_str(),
        waf_count = hit.count,
        client_ip = %client_ip,
        method = hit.method,
        path = hit.path.as_str(),
        shadow_mode,
        "zero-rule WAF detection triggered"
    );
}

fn emit_summaries(summaries: Vec<Summary>) {
    for Summary { key: (client_ip, kind, shadow_mode), group, window_ms } in summaries {
        tracing::warn!(
            target: LOG_TARGET,
            event = "waf_detection",
            waf_kind = kind.as_str(),
            waf_fingerprint = group.finding.fingerprint,
            waf_location = group.finding.location,
            waf_mode = WafMode::Detect.as_str(),
            waf_count = group.count,
            waf_coalesced = true,
            waf_window_secs = window_ms / 1_000,
            waf_mixed_paths = group.mixed_paths,
            waf_mixed_fingerprints = group.mixed_fingerprints,
            client_ip = %client_ip,
            method = group.method,
            path = group.path.as_str(),
            shadow_mode,
            "repeated zero-rule WAF detections"
        );
    }
}

#[cfg(test)]
#[path = "waf_log_tests.rs"]
mod tests;
