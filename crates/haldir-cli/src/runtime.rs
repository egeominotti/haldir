use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, LogFormat};
use haldir_decoy::DecoyReloadHandle;
use haldir_enforce::{BackoffConfig, BanTable, Enforcer, OutboxWorker, PeerMeshClient};
use haldir_http::{
    HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig, register_standalone_env_canary,
};
use haldir_llm::{DeceptionLlm, LlmBackendConfig, OpenAiCompatLlm};
use haldir_ssh::{
    HaldirSshServer, SshDeps, SshReloadHandle, SshServerConfig, register_ssh_env_canaries,
};
use haldir_storage::SqliteStore;
use haldir_tetragon::TetragonReloadHandle;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

#[path = "decoy_wiring.rs"]
mod decoy_wiring;
#[path = "xdp_stats_poller.rs"]
mod xdp_stats_poller;

use crate::banner::print_banner;
use crate::error::CliError;
use crate::metrics_persist::PersistentMetrics;
use crate::rehydrate::{load_canaries, rehydrate_bans};
use crate::reload::{ReloadSummary, reload_config_impl, reload_from_path_impl};
use crate::runtime_background::{spawn_retention_pruner, spawn_tetragon_ingestors};
use crate::runtime_wiring::{build_enforcers, now_unix_ms};
use crate::secrets::LoadedSecrets;
use crate::telemetry::build_metrics_renderer;
use decoy_wiring::{
    DecoyBoundAddrs, bind_decoy_server, register_decoy_service_canaries, spawn_decoy_server,
};
use xdp_stats_poller::spawn_xdp_stats_poller;

const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Runtime startup flags controlling banner output and Prometheus recorder installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeOptions {
    pub quiet: bool,
    pub install_metrics: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self { Self { quiet: false, install_metrics: true } }
}

/// Live composition root holding all wired Haldir servers, workers, and persistence handles.
pub struct HaldirRuntime {
    http_addr: Option<SocketAddr>,
    http3_addr: Option<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    check_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    ssh_addr: Option<SocketAddr>,
    decoy_addrs: DecoyBoundAddrs,
    pub(crate) store: SqliteStore,
    pub(crate) ban_table: Arc<BanTable>,
    canary_engine: Arc<CanaryEngine>,
    pub(crate) http_reload: Option<HttpReloadHandle>,
    pub(crate) ssh_reload: Option<SshReloadHandle>,
    pub(crate) tetragon_reload: Option<TetragonReloadHandle>,
    pub(crate) decoy_reload: Option<DecoyReloadHandle>,
    pub(crate) peer_client: Option<Arc<PeerMeshClient>>,
    /// The configuration this process was started with; locked while a reload is applied.
    pub(crate) startup_policy: Mutex<HaldirConfig>,
    config_path: Option<PathBuf>,
    pub(crate) final_enforcers: Vec<Arc<dyn Enforcer>>,
    persistent_metrics: Option<Arc<PersistentMetrics>>,
    backoff_cfg: BackoffConfig,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl HaldirRuntime {
    /// Validates configuration, rehydrates SQLite state, and starts all enabled subsystems.
    pub async fn start(
        cfg: HaldirConfig,
        secrets: LoadedSecrets,
        opts: RuntimeOptions,
    ) -> Result<Self, CliError> {
        cfg.validate()
            .map_err(|err| CliError::Config(err.to_string()))?;
        if let Some(notice) = cfg.classifier.scanner_threshold_warning() { warn!("{notice}"); }
        let suppress_banner = opts.quiet
            || cfg.observability.log_format == LogFormat::Json
            || !std::io::stdout().is_terminal();
        print_banner(suppress_banner);

        let store = SqliteStore::open_with_busy_timeout(
            Path::new(&cfg.storage.sqlite_path),
            cfg.storage.busy_timeout_ms,
        )?;
        let existing_canaries = load_canaries(&store).await?;
        let mut engine = CanaryEngine::new(secrets.keyring.clone(), existing_canaries);
        let mut probe = CanaryEngine::new(secrets.keyring.clone(), Vec::new());

        if cfg.http.enabled
            && matches!(cfg.mode, DeploymentMode::Standalone | DeploymentMode::ForwardAuth)
        {
            let standalone = register_standalone_env_canary(&mut probe, &secrets.node_secret);
            if !engine.has_canary(standalone.id) {
                engine.register_static(standalone.clone());
                store.save_canary_async(&standalone).await?;
            }
        }
        if cfg.ssh.enabled {
            let ssh_env = register_ssh_env_canaries(&mut probe, &secrets.node_secret);
            if !engine.has_canary(ssh_env.aws_canary.id) {
                engine.register_static(ssh_env.aws_canary.clone());
                store.save_canary_async(&ssh_env.aws_canary).await?;
            }
        }
        register_decoy_service_canaries(&cfg, &secrets.node_secret, &mut engine, &mut probe, &store).await?;
        let canary_engine = Arc::new(engine);

        let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
        let now_ms = now_unix_ms();
        let rehydrated_count = rehydrate_bans(&store, &ban_table, &cfg, now_ms).await?;

        let saved_counters = store.load_runtime_counters_async().await.unwrap_or_default();
        let persistent_metrics = build_metrics_renderer(cfg.observability.metrics_enabled && opts.install_metrics)
            .map(|raw| Arc::new(PersistentMetrics::new(raw, saved_counters)));
        let metrics_renderer = persistent_metrics.as_ref().map(|pm| pm.renderer());
        if metrics_renderer.is_some() {
            metrics::gauge!("haldir_runtime_up").set(1.0);
            metrics::gauge!("haldir_landlock_enforced").set(crate::sandbox::last_sandbox_enforced_gauge());
            metrics::counter!("haldir_rehydrated_enforcements_total").increment(rehydrated_count as u64);
        }

        let llm: Option<Arc<dyn DeceptionLlm>> = if cfg.llm.enabled {
            let backend_cfg = LlmBackendConfig::from_haldir_config(&cfg.llm)?;
            Some(Arc::new(OpenAiCompatLlm::new(backend_cfg)?))
        } else {
            None
        };

        let enforcers = build_enforcers(&cfg, &secrets, &ban_table).await?;
        let mut backoff_cfg = BackoffConfig::from_enforce_config(&cfg.enforce);
        backoff_cfg.poll_interval = Duration::from_millis(
            cfg.enforce.outbox_initial_backoff_ms.clamp(25, 250),
        );

        let worker = OutboxWorker::new(store.clone(), enforcers.clone(), backoff_cfg)
            .with_ban_table(Arc::clone(&ban_table), !cfg.shadow_mode);

        let http_server = if cfg.http.enabled {
            let deps = HttpDeps {
                ban_table: Arc::clone(&ban_table), canary_engine: Arc::clone(&canary_engine),
                store: Some(store.clone()), llm: llm.clone(),
                ingest_secret: secrets.ingest_secret.clone(), node_secret: secrets.node_secret,
                metrics_renderer,
            };
            let ll_active = crate::sandbox::last_sandbox_enforced_gauge() > 0.0;
            Some(HaldirHttpServer::bind(
                HttpServerConfig::new(cfg.clone())
                    .with_peer_secret(secrets.peer_secret.clone())
                    .with_sentinel_secret(secrets.sentinel_secret.clone())
                    .with_landlock_enforced(ll_active)
                    .with_release_desk(worker.release_desk()),
                deps,
            )?)
        } else { None };

        let ssh_server = if cfg.ssh.enabled {
            let deps = SshDeps {
                ban_table: Arc::clone(&ban_table), canary_engine: Arc::clone(&canary_engine),
                store: Some(store.clone()), llm, node_secret: secrets.node_secret,
            };
            Some(HaldirSshServer::bind(SshServerConfig::new(cfg.clone()), deps)?)
        } else { None };

        let decoy_server = bind_decoy_server(&cfg, &ban_table, &canary_engine, &store, secrets.node_secret)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let http_addr = http_server.as_ref().map(HaldirHttpServer::local_addr);
        let http3_addr = http_server.as_ref().and_then(HaldirHttpServer::http3_addr);
        let admin_addr = http_server.as_ref().map(HaldirHttpServer::admin_addr);
        let check_addr = http_server.as_ref().and_then(HaldirHttpServer::check_addr);
        let peer_addr = http_server.as_ref().and_then(HaldirHttpServer::peer_addr);
        let http_reload = http_server.as_ref().map(HaldirHttpServer::reload_handle);
        let ssh_addr = ssh_server.as_ref().map(HaldirSshServer::local_addr);
        let ssh_reload = ssh_server.as_ref().map(HaldirSshServer::reload_handle);

        if let Some(server) = http_server {
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(err) = server.serve(rx).await { warn!(error = %err, "HTTP server exited with error"); }
            }));
        }
        if let Some(server) = ssh_server {
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                if let Err(err) = server.serve(rx).await { warn!(error = %err, "SSH server exited with error"); }
            }));
        }
        let (decoy_addrs, decoy_reload) = spawn_decoy_server(decoy_server, &shutdown_rx, &mut tasks);

        tasks.push(tokio::spawn(worker.run_until_shutdown(shutdown_rx.clone())));
        spawn_retention_pruner(&cfg, &store, &shutdown_rx, &mut tasks);
        let tetragon_reload = spawn_tetragon_ingestors(&cfg, &ban_table, &store, &shutdown_rx, &mut tasks);
        spawn_xdp_stats_poller(&enforcers, &shutdown_rx, &mut tasks);
        let peer_client = crate::peer_anti_entropy::spawn_peer_anti_entropy(
            &cfg, &secrets, &ban_table, &store, http_reload.clone(), &shutdown_rx, &mut tasks,
        )?;
        if let Some(pm) = &persistent_metrics { tasks.push(pm.spawn_flusher(store.clone(), shutdown_rx.clone())); }

        info!(
            mode = cfg.mode.as_str(), shadow_mode = cfg.shadow_mode, rehydrated_enforcements = rehydrated_count,
            http_addr = http_addr.map(tracing::field::display), http3_addr = http3_addr.map(tracing::field::display),
            admin_addr = admin_addr.map(tracing::field::display), check_addr = check_addr.map(tracing::field::display),
            peer_addr = peer_addr.map(tracing::field::display), ssh_addr = ssh_addr.map(tracing::field::display),
            decoy_redis_addr = decoy_addrs.redis.map(tracing::field::display), decoy_mysql_addr = decoy_addrs.mysql.map(tracing::field::display),
            decoy_elastic_addr = decoy_addrs.elasticsearch.map(tracing::field::display), decoy_postgres_addr = decoy_addrs.postgres.map(tracing::field::display),
            "haldir runtime started"
        );

        Ok(Self {
            http_addr, http3_addr, admin_addr, check_addr, peer_addr, ssh_addr, decoy_addrs,
            store, ban_table, canary_engine, http_reload, ssh_reload, tetragon_reload, decoy_reload, peer_client,
            startup_policy: Mutex::new(cfg), config_path: None,
            final_enforcers: enforcers, persistent_metrics, backoff_cfg, shutdown_tx, tasks,
        })
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    pub fn config_path(&self) -> Option<&Path> { self.config_path.as_deref() }
    pub fn http_addr(&self) -> Option<SocketAddr> { self.http_addr }
    pub fn http3_addr(&self) -> Option<SocketAddr> { self.http3_addr }
    pub fn admin_addr(&self) -> Option<SocketAddr> { self.admin_addr }
    pub fn check_addr(&self) -> Option<SocketAddr> { self.check_addr }
    pub fn peer_addr(&self) -> Option<SocketAddr> { self.peer_addr }
    pub fn ssh_addr(&self) -> Option<SocketAddr> { self.ssh_addr }
    pub fn decoy_redis_addr(&self) -> Option<SocketAddr> { self.decoy_addrs.redis }
    pub fn decoy_mysql_addr(&self) -> Option<SocketAddr> { self.decoy_addrs.mysql }
    pub fn decoy_elastic_addr(&self) -> Option<SocketAddr> { self.decoy_addrs.elasticsearch }
    pub fn decoy_postgres_addr(&self) -> Option<SocketAddr> { self.decoy_addrs.postgres }
    pub fn ban_table(&self) -> &Arc<BanTable> { &self.ban_table }
    pub fn canary_engine(&self) -> &Arc<CanaryEngine> { &self.canary_engine }
    pub fn store(&self) -> &SqliteStore { &self.store }

    pub async fn reload_config(&self, new_cfg: HaldirConfig, secrets: LoadedSecrets) -> Result<ReloadSummary, CliError> {
        reload_config_impl(self, new_cfg, secrets).await
    }

    pub async fn reload_from_path(&self, config_path: &Path) -> Result<ReloadSummary, CliError> {
        reload_from_path_impl(self, config_path).await
    }

    /// Signals shutdown, awaits all listeners/workers, drains pending outbox rows once,
    /// and closes SQLite WAL with a passive checkpoint.
    pub async fn shutdown(self) -> Result<(), CliError> {
        metrics::gauge!("haldir_runtime_up").set(0.0);
        let _ = self.shutdown_tx.send(true);
        let mut tasks = self.tasks;
        let joined = tokio::time::timeout(SHUTDOWN_DEADLINE, async {
            while let Some(task) = tasks.last_mut() {
                if let Err(err) = task.await {
                    warn!(error = %err, "background runtime task failed during shutdown");
                }
                tasks.pop();
            }
        })
        .await;
        if joined.is_err() {
            warn!("shutdown task join deadline exceeded; aborting remaining tasks");
            for task in &tasks { task.abort(); }
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                for task in tasks { let _ = task.await; }
            }).await;
        }
        let drain_worker = OutboxWorker::new(self.store.clone(), self.final_enforcers, self.backoff_cfg)
            .with_enforcer_timeout(SHUTDOWN_DEADLINE);
        match tokio::time::timeout(SHUTDOWN_DEADLINE, drain_worker.run_once(now_unix_ms())).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => warn!(error = %err, "final outbox drain encountered errors"),
            Err(_) => warn!("final outbox drain timed out during shutdown"),
        }
        if let Some(pm) = &self.persistent_metrics { pm.flush(&self.store, now_unix_ms()).await; }
        self.store.close_async().await?;
        info!("haldir runtime stopped cleanly");
        Ok(())
    }
}
