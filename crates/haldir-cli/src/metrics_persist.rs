use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_http::MetricsRenderer;
use haldir_storage::SqliteStore;
use haldir_storage::store::MAX_PERSISTED_RUNTIME_COUNTERS;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::runtime_wiring::now_unix_ms;

const COUNTER_FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// Wraps the process Prometheus renderer with a SQLite-backed monotonic baseline so
/// `haldir_*_total` telemetry counters survive daemon restarts and upgrades seamlessly
/// (see [`is_persisted_counter_key`] for the exceptions).
pub struct PersistentMetrics {
    raw_renderer: MetricsRenderer,
    baseline: Arc<BTreeMap<String, u64>>,
    start_snapshot: Arc<BTreeMap<String, u64>>,
    last_saved: Mutex<BTreeMap<String, u64>>,
}

impl PersistentMetrics {
    /// Initializes persistent counter state from SQLite rows and captures the current
    /// process-global Prometheus handle snapshot as the delta origin for this runtime boot.
    pub fn new(raw_renderer: MetricsRenderer, loaded: Vec<(String, u64)>) -> Self {
        let mut baseline = BTreeMap::new();
        for (key, val) in loaded {
            if val > 0
                && is_persisted_counter_key(&key)
                && baseline.len() < MAX_PERSISTED_RUNTIME_COUNTERS
            {
                baseline.insert(key, val);
            }
        }
        let start_snapshot = extract_persisted_counters(&(raw_renderer)());
        let last_saved = baseline.clone();
        Self {
            raw_renderer,
            baseline: Arc::new(baseline),
            start_snapshot: Arc::new(start_snapshot),
            last_saved: Mutex::new(last_saved),
        }
    }

    /// Returns a `MetricsRenderer` emitting monotonic `baseline + boot_delta` counter totals.
    pub fn renderer(&self) -> MetricsRenderer {
        let raw = Arc::clone(&self.raw_renderer);
        let baseline = Arc::clone(&self.baseline);
        let start_snap = Arc::clone(&self.start_snapshot);
        Arc::new(move || merge_prometheus_text(&(raw)(), &baseline, &start_snap))
    }

    /// Computes all current monotonic counter totals (`baseline + boot_delta`).
    pub fn current_merged_counters(&self) -> BTreeMap<String, u64> {
        let live = extract_persisted_counters(&(self.raw_renderer)());
        let mut merged = (*self.baseline).clone();
        for (key, live_val) in live {
            let start_val = self.start_snapshot.get(&key).copied().unwrap_or(0);
            let delta = live_val.saturating_sub(start_val);
            let base_val = self.baseline.get(&key).copied().unwrap_or(0);
            let total = base_val.saturating_add(delta);
            if total > 0
                && (merged.contains_key(&key) || merged.len() < MAX_PERSISTED_RUNTIME_COUNTERS)
            {
                merged.insert(key, total);
            }
        }
        merged
    }

    /// Flushes changed monotonic counters into SQLite WAL (no-op when nothing changed).
    pub async fn flush(&self, store: &SqliteStore, now_ms: u64) {
        let current = self.current_merged_counters();
        let changed: Vec<(String, u64)> = {
            let prev = self.last_saved.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            current
                .iter()
                .filter(|(k, v)| prev.get(k.as_str()).copied().unwrap_or(0) < **v)
                .map(|(k, v)| (k.clone(), *v))
                .collect()
        };
        if changed.is_empty() {
            return;
        }
        match store.save_runtime_counters_async(changed.clone(), now_ms).await {
            Ok(()) => {
                let mut prev =
                    self.last_saved.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                for (k, v) in changed {
                    let entry = prev.entry(k).or_insert(0);
                    *entry = (*entry).max(v);
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to checkpoint runtime metrics counters to SQLite");
            }
        }
    }

    /// Spawns a lightweight background task that checkpoints changed counters every 10 seconds.
    pub fn spawn_flusher(
        self: &Arc<Self>,
        store: SqliteStore,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(COUNTER_FLUSH_INTERVAL) => {
                        this.flush(&store, now_unix_ms()).await;
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}

/// Returns `true` for monotonic `haldir_*_total` counter keys eligible for SQLite persistence.
///
/// `haldir_xdp_packets_total` is not: its totals live in the pinned kernel map, which outlives the
/// daemon and is read in full after every start, so a saved baseline would count them twice.
pub fn is_persisted_counter_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 256
        || key.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let name = key.split('{').next().unwrap_or(key);
    name.starts_with("haldir_")
        && name.ends_with("_total")
        && name != "haldir_rehydrated_enforcements_total"
        && name != "haldir_xdp_packets_total"
}

/// Extracts all persisted `haldir_*_total` counters from Prometheus text exposition.
pub fn extract_persisted_counters(prometheus_text: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in prometheus_text.lines() {
        if let Some((key, val)) = parse_counter_line(line) {
            out.insert(key.to_owned(), val);
        }
    }
    out
}

/// Merges persisted SQLite `baseline` counters with live Prometheus exposition text.
pub fn merge_prometheus_text(
    raw: &str,
    baseline: &BTreeMap<String, u64>,
    start_snap: &BTreeMap<String, u64>,
) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(baseline.len() * 48));
    let mut emitted = HashSet::with_capacity(baseline.len());
    for line in raw.lines() {
        if let Some((key, live_val)) = parse_counter_line(line) {
            let start_val = start_snap.get(key).copied().unwrap_or(0);
            let delta = live_val.saturating_sub(start_val);
            let total = baseline.get(key).copied().unwrap_or(0).saturating_add(delta);
            let _ = writeln!(out, "{key} {total}");
            emitted.insert(key.to_owned());
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    for (key, &base_val) in baseline {
        if base_val > 0 && !emitted.contains(key.as_str()) {
            let _ = writeln!(out, "{key} {base_val}");
        }
    }
    out
}

fn parse_counter_line(line: &str) -> Option<(&str, u64)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let split_idx = trimmed.rfind(|c: char| c.is_ascii_whitespace())?;
    let key = trimmed.get(..split_idx)?.trim();
    let val_str = trimmed.get(split_idx..)?.trim();
    if !is_persisted_counter_key(key) {
        return None;
    }
    let val = val_str.parse::<u64>().ok().or_else(|| {
        val_str
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v as u64)
    })?;
    Some((key, val))
}

#[cfg(test)]
mod tests {
    use super::*;

    const XDP: &str = "haldir_xdp_packets_total{action=\"drop\",ip_version=\"v4\"}";
    const SHED: &str = "haldir_http_connections_shed_total";

    #[test]
    fn kernel_kept_xdp_totals_are_not_added_to_a_saved_total_after_a_restart() {
        // The pinned kernel map still holds all 1,000,000 packets, so the first poll after the
        // restart reports them again. A database written by an earlier version has the row too.
        let live = Arc::new(Mutex::new(String::new()));
        let raw = Arc::clone(&live);
        let metrics = PersistentMetrics::new(
            Arc::new(move || raw.lock().expect("lock").clone()),
            vec![(XDP.to_owned(), 1_000_000), (SHED.to_owned(), 5)],
        );
        assert!(!metrics.renderer()().contains("haldir_xdp_packets_total"));
        *live.lock().expect("lock") = format!("{XDP} 1000000\n{SHED} 2\n");
        assert_eq!(metrics.renderer()(), format!("{XDP} 1000000\n{SHED} 7\n"));
        assert_eq!(metrics.current_merged_counters(), BTreeMap::from([(SHED.to_owned(), 7)]));
    }
}
