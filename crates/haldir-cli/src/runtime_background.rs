//! Long-running background tasks of the daemon: retention and Tetragon ingestion.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::HaldirConfig;
use haldir_enforce::{BanTable, ThreatIntelSyncWorker};
use haldir_storage::SqliteStore;
use haldir_tetragon::{
    CorePipelineSink, GrpcStreamIngestor, JsonStreamIngestor, TetragonFilterConfig,
    TetragonReloadHandle,
};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tracing::warn;

use crate::runtime_wiring::now_unix_ms;
use crate::sandbox::is_memory_sqlite_path;
use crate::secrets::sqlite_data_dir;

/// How often repeated kernel trips are checked for a summary that is due.
const TRIP_SUMMARY_TICK: Duration = Duration::from_secs(5);

pub(crate) fn spawn_threat_intel_sync(
    cfg: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    if cfg.enforce.threat_intel_feeds.is_empty() {
        return;
    }
    match ThreatIntelSyncWorker::new(cfg.enforce.threat_intel_feeds.clone(), Arc::clone(ban_table)) {
        Ok(worker) => {
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move { worker.run_until_shutdown(rx).await }));
        }
        Err(err) => warn!(error = %err, "failed to initialize inbound threat-intel feed sync"),
    }
}

pub(crate) fn spawn_retention_pruner(
    cfg: &HaldirConfig,
    store: &SqliteStore,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    let interval = Duration::from_secs(cfg.storage.prune_interval_secs.max(1));
    let retention_ms = u64::from(cfg.storage.retention_days).saturating_mul(86_400_000);
    let max_event_rows = cfg.storage.max_event_rows;
    let store = store.clone();
    let mut rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            if *rx.borrow() {
                break;
            }
            tokio::select! {
                () = tokio::time::sleep(interval) => {
                    if *rx.borrow() { break; }
                    // A large backlog takes many short transactions; a shutdown does not wait for the rest.
                    tokio::select! {
                        () = prune_once(&store, now_unix_ms().saturating_sub(retention_ms), max_event_rows) => {}
                        _ = rx.changed() => {}
                    }
                }
                changed = rx.changed() => { if changed.is_err() || *rx.borrow() { break; } }
            }
        }
    }));
}

async fn prune_once(store: &SqliteStore, cutoff_ms: u64, max_event_rows: u64) {
    match store.prune_expired_async(cutoff_ms).await {
        Ok(stats) => tracing::debug!(?stats, cutoff_ms, "periodic SQLite retention prune completed"),
        Err(err) => warn!(error = %err, "periodic SQLite retention prune failed"),
    }
    if max_event_rows == 0 {
        return;
    }
    match store.prune_excess_events_async(max_event_rows).await {
        Ok(0) => {}
        Ok(removed) => tracing::info!(removed, max_event_rows, "oldest trip and audit rows removed: storage.max_event_rows reached"),
        Err(err) => warn!(error = %err, "pruning rows beyond storage.max_event_rows failed"),
    }
}

pub(crate) fn spawn_tetragon_ingestors(
    cfg: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Option<TetragonReloadHandle> {
    if !cfg.tetragon.enabled {
        return None;
    }
    if let Some(problem) = no_tetragon_source(cfg) {
        warn!("{problem}");
    }
    let filter_cfg = TetragonFilterConfig::from(&cfg.tetragon);
    let sink = CorePipelineSink::new(cfg.clone(), Arc::clone(ban_table), store.clone());
    let reload = sink.reload_handle();
    let mut ingestors = JoinSet::new();
    if let Some(json_path) = cfg.tetragon.json_log_path.clone() {
        let (f_cfg, s, rx) = (filter_cfg.clone(), sink.clone(), shutdown_rx.clone());
        let position = tetragon_position_file(&cfg.storage.sqlite_path);
        ingestors.spawn(async move {
            if let Err(err) =
                JsonStreamIngestor::tail_file_resuming(json_path, position, &f_cfg, &s, rx).await
            {
                warn!(error = %err, "Tetragon JSONL ingestor exited with error");
            }
        });
    }
    if let Some(grpc_endpoint) = cfg.tetragon.grpc_endpoint.clone() {
        let (s, rx) = (sink.clone(), shutdown_rx.clone());
        ingestors.spawn(async move {
            if let Err(err) =
                GrpcStreamIngestor::connect_and_stream(grpc_endpoint, filter_cfg, s, rx).await
            {
                warn!(error = %err, "Tetragon gRPC ingestor exited with error");
            }
        });
    }
    tasks.push(tokio::spawn(summarize_until_shutdown(sink, ingestors, shutdown_rx.clone())));
    Some(reload)
}

/// Says so if kernel detection is enabled but cannot receive anything. Not an error: a node with
/// such a configuration has to start after an upgrade as before.
pub(crate) fn no_tetragon_source(cfg: &HaldirConfig) -> Option<&'static str> {
    let tetragon = &cfg.tetragon;
    (tetragon.enabled && tetragon.json_log_path.is_none() && tetragon.grpc_endpoint.is_none()).then_some(
        "Tetragon detection is enabled but receives no kernel events: set tetragon.json_log_path or tetragon.grpc_endpoint",
    )
}

/// The file next to the database that remembers how far the Tetragon log was read; none if the
/// database is in memory, whose bans do not survive a restart either.
fn tetragon_position_file(sqlite_path: &str) -> Option<PathBuf> {
    (!is_memory_sqlite_path(sqlite_path))
        .then(|| sqlite_data_dir(sqlite_path).join("haldir-tetragon-log.position"))
}

/// Writes the summaries of repeated kernel trips; at shutdown, the last ones only after both
/// ingestors have stopped, so that no counted event is left out.
async fn summarize_until_shutdown(
    sink: CorePipelineSink,
    mut ingestors: JoinSet<()>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(TRIP_SUMMARY_TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    while !*shutdown.borrow() {
        tokio::select! {
            _ = tick.tick() => flush(&sink, false).await,
            changed = shutdown.changed() => if changed.is_err() { break; },
        }
    }
    while let Some(joined) = ingestors.join_next().await {
        if let Err(err) = joined {
            warn!(error = %err, "Tetragon ingestor task failed");
        }
    }
    flush(&sink, true).await;
}

async fn flush(sink: &CorePipelineSink, force: bool) {
    if let Err(err) = sink.flush_summaries(force).await {
        warn!(error = %err, "summary of repeated Tetragon trips not written");
    }
}
