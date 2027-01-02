use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, Company, HaldirConfig, LogFormat};
use haldir_decoy::DecoyReloadHandle;
use haldir_enforce::{BackoffConfig, BanTable, Enforcer, KernelSwitch, OutboxWorker, PeerMeshClient};
use haldir_http::{
    HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig, know_given_aws_keys,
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
use crate::rehydrate::{load_canaries, open_store, rehydrate_bans, save_canary};
use crate::reload::{ReloadSummary, reload_config_impl, reload_from_path_impl};
use crate::runtime_background::{
    spawn_retention_pruner, spawn_tetragon_ingestors, spawn_threat_intel_sync,
};
use crate::runtime_shutdown::Vital;
use crate::runtime_wiring::{build_enforcers, now_unix_ms};
use crate::secrets::LoadedSecrets;
use crate::telemetry::build_metrics_renderer;
use decoy_wiring::{
    DecoyBoundAddrs, bind_decoy_server, register_decoy_service_canaries, spawn_decoy_server,
};
use xdp_stats_poller::spawn_xdp_stats_poller;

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
    check_unix_socket: Option<PathBuf>,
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
    pub(crate) kernel_switch: KernelSwitch,
    pub(crate) persistent_metrics: Option<Arc<PersistentMetrics>>,
    pub(crate) backoff_cfg: BackoffConfig,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) vital_ended: watch::Receiver<Option<&'static str>>,
    pub(crate) tasks: Vec<JoinHandle<()>>,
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
        for (_, notice) in cfg.notices() { warn!("{notice}"); }
        let suppress_banner = opts.quiet
            || cfg.observability.log_format == LogFormat::Json
            || !std::io::stdout().is_terminal();
        print_banner(suppress_banner);

        let store = open_store(&cfg)?;
        let existing_canaries = load_canaries(&store).await?;
        let mut engine = CanaryEngine::new(secrets.keyring.clone(), existing_canaries);
        let mut probe = CanaryEngine::new(secrets.keyring.clone(), Vec::new());
        know_given_aws_keys(&mut engine, &secrets.node_secret);
        probe.set_aws_account(Company::of(&secrets.node_secret).account);

        if cfg.ssh.enabled {
            let ssh_env = register_ssh_env_canaries(&mut probe, &secrets.node_secret);
            if !engine.has_canary(ssh_env.aws_canary.id) {
                engine.register_static(ssh_env.aws_canary.clone());
                save_canary(&store, &ssh_env.aws_canary).await?;
            }
        }
        register_decoy_service_canaries(&cfg, &secrets.node_secret, &mut engine, &mut probe, &store).await?;
        let canary_engine = Arc::new(engine);

        let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
        let now_ms = now_unix_ms();
        let rehydrated_count = rehydrate_bans(&store, &ban_table, &cfg, &secrets.node_secret, now_ms).await?;

        let saved_counters = store.load_runtime_counters_async().await.unwrap_or_default();
        let persistent_metrics = build_metrics_renderer(cfg.observability.metrics_enabled && opts.install_metrics)
            .map(|raw| Arc::new(PersistentMetrics::new(raw, saved_counters)));
        let metrics_renderer = persistent_metrics.as_ref().map(|pm| pm.renderer());
        if metrics_renderer.is_some() {
            metrics::gauge!("haldir_runtime_up").set(1.0);
            metrics::gauge!("haldir_shadow_mode").set(f64::from(cfg.shadow_mode));
            metrics::gauge!("haldir_landlock_enforced").set(crate::sandbox::last_sandbox_enforced_gauge());
            metrics::gauge!("haldir_landlock_skipped_for_firewall").set(crate::sandbox::last_sandbox_skipped_gauge());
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
        let kernel_switch = worker.kernel_switch();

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
                    .with_blocklist_feed_token(secrets.blocklist_feed_token.clone())
                    .with_landlock_enforced(ll_active)
                    .with_memory_limit(crate::memory_limit::memory_limit())
                    .with_memory_in_use(crate::memory_limit::memory_in_use())
                    .with_release_desk(worker.release_desk()),
                deps,
            )?)
        } else { None };
        if http_server.is_some() { crate::site_certificate::publish_end_of_certificate(&cfg); }

        let ssh_server = if cfg.ssh.enabled {
            let deps = SshDeps {
                ban_table: Arc::clone(&ban_table), canary_engine: Arc::clone(&canary_engine),
                store: Some(store.clone()), llm, node_secret: secrets.node_secret,
            };
            let limits = SshServerConfig::new(cfg.clone()).with_memory_limit(crate::memory_limit::memory_limit());
            Some(HaldirSshServer::bind(limits, deps)?)
        } else { None };

        let decoy_server = bind_decoy_server(&cfg, &ban_table, &canary_engine, &store, secrets.node_secret)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ended, vital_ended) = watch::channel(None);
        let vital = |name| Vital { name, stopping: shutdown_rx.clone(), ended: ended.clone() };
        let mut tasks = Vec::new();
        let http_addr = http_server.as_ref().map(HaldirHttpServer::local_addr);
        let http3_addr = http_server.as_ref().and_then(HaldirHttpServer::http3_addr);
        let admin_addr = http_server.as_ref().map(HaldirHttpServer::admin_addr);
        let check_addr = http_server.as_ref().and_then(HaldirHttpServer::check_addr);
        let check_unix_socket = http_server.as_ref().and_then(HaldirHttpServer::check_unix_socket).map(Path::to_path_buf);
        let peer_addr = http_server.as_ref().and_then(HaldirHttpServer::peer_addr);
        let http_reload = http_server.as_ref().map(HaldirHttpServer::reload_handle);
        let ssh_addr = ssh_server.as_ref().map(HaldirSshServer::local_addr);
        let ssh_reload = ssh_server.as_ref().map(HaldirSshServer::reload_handle);

        if let Some(server) = http_server {
            let (rx, vital) = (shutdown_rx.clone(), vital("HTTP server"));
            tasks.push(tokio::spawn(async move {
                let _vital = vital;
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

        let (rx, delivery) = (shutdown_rx.clone(), vital("delivery of bans"));
        tasks.push(tokio::spawn(async move { let _vital = delivery; worker.run_until_shutdown(rx).await; }));
        spawn_retention_pruner(&cfg, &store, &shutdown_rx, &mut tasks);
        spawn_threat_intel_sync(&cfg, &ban_table, &shutdown_rx, &mut tasks);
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
            check_unix_socket = check_unix_socket.as_deref().map(|p| tracing::field::display(p.display())),
            peer_addr = peer_addr.map(tracing::field::display), ssh_addr = ssh_addr.map(tracing::field::display),
            decoy_redis_addr = decoy_addrs.redis.map(tracing::field::display), decoy_mysql_addr = decoy_addrs.mysql.map(tracing::field::display),
            decoy_elastic_addr = decoy_addrs.elasticsearch.map(tracing::field::display), decoy_postgres_addr = decoy_addrs.postgres.map(tracing::field::display),
            "haldir runtime started"
        );
        crate::shadow_bans::warn_of_bans_in_force(&cfg, &ban_table);

        Ok(Self {
            http_addr, http3_addr, admin_addr, check_addr, check_unix_socket, peer_addr, ssh_addr, decoy_addrs,
            store, ban_table, canary_engine, http_reload, ssh_reload, tetragon_reload, decoy_reload, peer_client,
            startup_policy: Mutex::new(cfg), config_path: None,
            final_enforcers: enforcers, kernel_switch, persistent_metrics, backoff_cfg, shutdown_tx, vital_ended, tasks,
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
    pub fn check_unix_socket(&self) -> Option<&Path> { self.check_unix_socket.as_deref() }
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
}
