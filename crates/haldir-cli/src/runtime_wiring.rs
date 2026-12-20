use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{FirewallBackend, HaldirConfig};
use haldir_enforce::{
    AuditOnlyEnforcer, BanTable, Enforcer, FirewallCommandEnforcer, LocalBanEnforcer,
    WebhookEnforcer, WebhookEnforcerConfig,
};
use haldir_storage::SqliteStore;
use haldir_tetragon::{
    CorePipelineSink, GrpcStreamIngestor, JsonStreamIngestor, TetragonFilterConfig,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::error::CliError;
use crate::secrets::LoadedSecrets;

/// Awaits `SIGINT` (and `SIGTERM` on Unix) for graceful daemon shutdown.
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub(crate) fn build_enforcers(
    cfg: &HaldirConfig,
    secrets: &LoadedSecrets,
    ban_table: &Arc<BanTable>,
) -> Result<Vec<Arc<dyn Enforcer>>, CliError> {
    let mut enforcers: Vec<Arc<dyn Enforcer>> =
        vec![Arc::new(LocalBanEnforcer::new(Arc::clone(ban_table)))];
    let mut has_external = false;

    if let Some(url) = cfg.enforce.webhook_url.as_deref() {
        let Some(secret) = secrets.webhook_secret.clone() else {
            return Err(CliError::Secret(
                "enforce.webhook_url is set but webhook secret is missing".to_owned(),
            ));
        };
        let mut wh_cfg = WebhookEnforcerConfig::new(
            url,
            secret,
            Duration::from_millis(cfg.enforce.webhook_timeout_ms),
        );
        if let Some(kp) = secrets.ml_dsa_keypair.as_ref() {
            wh_cfg = wh_cfg.with_shared_ml_dsa_keypair(Arc::clone(kp));
        }
        enforcers.push(Arc::new(WebhookEnforcer::new(wh_cfg)?));
        has_external = true;
    }

    if cfg.enforce.firewall_backend != FirewallBackend::None {
        enforcers.push(Arc::new(FirewallCommandEnforcer::new(
            cfg.enforce.firewall_backend,
            cfg.allowlist_cidrs.clone(),
            cfg.enforce.firewall_dry_run,
        )));
        has_external = true;
    }

    if cfg.enforce.ebpf_enabled {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let xdp = haldir_enforce::EbpfXdpEnforcer::open(
                &cfg.enforce.ebpf_pin_path,
                cfg.allowlist_cidrs.clone(),
            )?;
            enforcers.push(Arc::new(xdp));
            has_external = true;
        }
        #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
        {
            return Err(CliError::Config(
                "enforce.ebpf_enabled = true requires Linux with `--features ebpf`".to_owned(),
            ));
        }
    }

    if cfg.shadow_mode || !has_external {
        enforcers.push(Arc::new(AuditOnlyEnforcer));
    }

    Ok(enforcers)
}

pub(crate) fn spawn_retention_pruner(
    cfg: &HaldirConfig,
    store: &SqliteStore,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    let interval = Duration::from_secs(cfg.storage.prune_interval_secs.max(1));
    let retention_ms = u64::from(cfg.storage.retention_days).saturating_mul(86_400_000);
    let store = store.clone();
    let mut rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            if *rx.borrow() {
                break;
            }
            tokio::select! {
                () = tokio::time::sleep(interval) => {
                    if *rx.borrow() {
                        break;
                    }
                    let cutoff_ms = now_unix_ms().saturating_sub(retention_ms);
                    match store.prune_expired_async(cutoff_ms).await {
                        Ok(stats) => {
                            tracing::debug!(?stats, cutoff_ms, "periodic SQLite retention prune completed");
                        }
                        Err(err) => {
                            warn!(error = %err, "periodic SQLite retention prune failed");
                        }
                    }
                }
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
            }
        }
    }));
}

pub(crate) fn spawn_tetragon_ingestors(
    cfg: &HaldirConfig,
    ban_table: &Arc<BanTable>,
    store: &SqliteStore,
    shutdown_rx: &watch::Receiver<bool>,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    if !cfg.tetragon.enabled {
        return;
    }
    let filter_cfg = TetragonFilterConfig::from(&cfg.tetragon);
    let sink = CorePipelineSink::new(cfg.clone(), Arc::clone(ban_table), store.clone());
    if let Some(json_path) = cfg.tetragon.json_log_path.clone() {
        let f_cfg = filter_cfg.clone();
        let s = sink.clone();
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) = JsonStreamIngestor::tail_file(json_path, &f_cfg, &s, rx).await {
                warn!(error = %err, "Tetragon JSONL ingestor exited with error");
            }
        }));
    }
    if let Some(grpc_endpoint) = cfg.tetragon.grpc_endpoint.clone() {
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(err) =
                GrpcStreamIngestor::connect_and_stream(grpc_endpoint, filter_cfg, sink, rx).await
            {
                warn!(error = %err, "Tetragon gRPC ingestor exited with error");
            }
        }));
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
