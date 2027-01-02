use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{CognitiveTarpit, DeploymentMode, HaldirConfig, RouterLimits, RouterState};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::begin::Begin;
use crate::buffers::{FastUploads, LARGEST_WINDOW, Windows, beside_http3, permits_at_worst, permits_within};
use crate::inline_permit::InlineBulkhead;
use crate::memory_room::{Ceiling, Memory, few_and_many};
use crate::auth_check::{build_admin_router, build_control_admin_router};
use crate::behavior_log::{BehaviorLogWorker, init_behavior_channel, run_optional_behavior_writer};
use crate::camouflage_probe::spawn_camouflage_probe;
use crate::check_service::accept_check_loop;
use crate::check_unix::{BoundCheckUnix, accept_check_unix_loop, bind_check_unix_socket};
use crate::conn::{AcceptOptions, accept_loop, bind_std_listener};
use crate::http3::{BoundHttp3, attach_alt_svc, bind_http3, serve_http3};
use crate::inline_proxy::build_inline_router;
use crate::peer_sync::{build_peer_router, load_peer_verify_keys};
use crate::proxy_pool::RouteTable;
use crate::proxy_runtime::{init_main_tls, new_acme_challenge_store, run_proxy_background_tasks};
use crate::reload::{HttpReloadHandle, know_given_aws_keys};
use crate::sentinel_client::{init_sentinel_channel, run_optional_bridge};
use crate::standalone::build_standalone_router;
use crate::sending::SendRoom;
use crate::rate_guard::ShardedRateGuard;
use crate::state::{CachedWebBait, HttpConfigSnapshot, HttpDeps, HttpError, HttpServerConfig, HttpState, HttpStateInner};
use crate::story::Stage;
use crate::tls::load_peer_tls_acceptor;
use crate::tls_sni::SniCertStore;
use crate::upstream::{Upstream, build_probe_client, parse_inline_upstream_url};
const CONN_CAP_HEADROOM: usize = 64;
/// When the machine has no more memory, there are only as many places as with a limit of so much.
const SHORT_OF_MEMORY: u64 = 512 << 20;
/// So many requests to traps may wait for their bodies.
const TRAP_BODIES: usize = 64;

/// Multi-listener HTTP/API/MCP server exposing the traffic surface (with optional native PQ-TLS 1.3),
/// the control-plane admin listener, and an optional isolated data-plane `/_haldir/check` listener.
pub struct HaldirHttpServer {
    pub(crate) state: HttpState,
    startup_policy: Arc<HaldirConfig>,
    startup_tarpit: Arc<CognitiveTarpit>,
    main_listener: StdTcpListener,
    admin_listener: StdTcpListener,
    check_listener: Option<StdTcpListener>,
    check_unix_listener: Option<BoundCheckUnix>,
    peer_listener: Option<StdTcpListener>,
    acme_http01_listener: Option<StdTcpListener>,
    http3_bound: Option<BoundHttp3>,
    sentinel_rx: Option<tokio::sync::mpsc::Receiver<haldir_core::SentinelEventFrame>>,
    behavior_worker: Option<BehaviorLogWorker>,
    local_addr: SocketAddr,
    admin_addr: SocketAddr,
    check_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    proxy_v2_read_timeout: Duration,
    tls_handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    few_connections: usize,
    max_connections: usize,
    windows: Windows,
    max_internal_connections: usize,
}

impl HaldirHttpServer {
    /// Validates configuration, loads optional PQ-TLS 1.3 (TCP + QUIC/HTTP3) credentials,
    /// initializes pooled upstream client and bulkheads, and binds all configured listeners.
    pub fn bind(cfg: HttpServerConfig, deps: HttpDeps) -> Result<Self, HttpError> {
        cfg.policy
            .validate()
            .map_err(|err| HttpError::InvalidConfig(err.to_string()))?;

        let sni_certs = Arc::new(SniCertStore::new());
        let (tls_acceptor, quic_cfg) = init_main_tls(&cfg.policy, &sni_certs)?;
        let route_table = Arc::new(ArcSwap::from_pointee(RouteTable::from_config(&cfg.policy)?));
        let (peer_tls_acceptor, (upstream_url, upstream_base_path)) = (
            match (cfg.policy.http.peer_tls_cert_path.as_deref(), cfg.policy.http.peer_tls_key_path.as_deref()) {
                (Some(cert), Some(key)) => Some(load_peer_tls_acceptor(
                    cert.trim(), key.trim(), cfg.policy.http.peer_tls_client_ca_path.as_deref(),
                    &cfg.policy.http.peer_tls_revoked_serials,
                )?),
                (None, None) => None,
                _ => return Err(HttpError::InvalidConfig("both http.peer_tls_cert_path and http.peer_tls_key_path must be set together".to_owned())),
            },
            parse_inline_upstream_url(&cfg.policy)?.map_or((None, String::new()), |(u, p)| (Some(u), p)),
        );

        let http_client = build_probe_client()?;
        let beside = |limit: u64| if cfg.policy.http.enable_http3 { beside_http3(limit) } else { limit };
        let memory_limit = cfg.memory_limit.map(beside);
        let memory = Memory::new(cfg.memory_limit, cfg.memory_in_use);
        let wanted = cfg.policy.http.inline_proxy_permits;
        let [fit, least] = [memory_limit, Some(beside(SHORT_OF_MEMORY))].map(|limit| permits_within(limit, wanted));
        let [permits, most] = few_and_many(memory.as_ref(), [fit, least, permits_at_worst(cfg.memory_limit, cfg.policy.http.enable_http3)], wanted);
        let tarpit_permits = permits_within(memory_limit, cfg.policy.http.tarpit_permits);
        if permits < wanted && cfg.policy.mode == DeploymentMode::Inline {
            tracing::info!(permits, while_there_is_memory = most, wanted, memory_limit = cfg.memory_limit, "http.inline_proxy_permits is limited by the memory that this service may use");
        }
        let bulkhead = || InlineBulkhead::new(Ceiling::new(permits, most, memory.clone()), fit, cfg.unread_response_timeout);
        let (inline_permits, inspect_permits) = (bulkhead(), bulkhead());
        let upstream = Upstream::new(upstream_url.as_deref(), route_table.load().has_https_upstream(), inline_permits.clone())?;
        let main_listener = bind_std_listener(&cfg.policy.http.listen_addr)?;
        let admin_listener = bind_std_listener(&cfg.policy.http.admin_listen_addr)?;
        let local_addr = main_listener.local_addr()?;
        let admin_addr = admin_listener.local_addr()?;
        let (check_listener, check_addr) = bind_optional_listener(
            cfg.policy.http.check_listen_addr.as_deref(), &[local_addr, admin_addr],
            "http.check_listen_addr must differ from listen_addr and admin_listen_addr",
        )?;
        let check_unix_listener = cfg.policy.http.check_unix_socket.as_deref().map(bind_check_unix_socket).transpose()?;
        let mut peer_conflicts = vec![local_addr, admin_addr];
        if let Some(c) = check_addr { peer_conflicts.push(c); }
        let (peer_listener, peer_addr) = bind_optional_listener(
            cfg.policy.http.peer_listen_addr.as_deref(), &peer_conflicts,
            "http.peer_listen_addr must differ from listen_addr, admin_listen_addr, and check_listen_addr",
        )?;
        let (acme_http01_listener, _) = bind_optional_listener(
            cfg.policy.http.proxy.acme.enabled.then_some(cfg.policy.http.proxy.acme.http01_listen_addr.as_deref()).flatten(),
            &peer_conflicts, "http.proxy.acme.http01_listen_addr conflicts with another listener",
        )?;
        if peer_listener.is_some() && cfg.peer_secret.is_none() {
            return Err(HttpError::InvalidConfig("http.peer_listen_addr requires a configured peer sync secret".to_owned()));
        }
        let http3_bound = match quic_cfg {
            Some(q_cfg) => {
                let h3_addr = cfg.policy.http.http3_listen_addr.as_deref()
                    .map(str::trim).unwrap_or(&cfg.policy.http.listen_addr);
                Some(bind_http3(h3_addr, q_cfg, cfg.memory_limit)?)
            }
            None => None,
        };

        let canary_engine = {
            let mut cloned = (*deps.canary_engine).clone();
            know_given_aws_keys(&mut cloned, &deps.node_secret);
            Arc::new(cloned)
        };

        let connections = |requests: usize, tarpits: usize| {
            cfg.max_connections.unwrap_or_else(|| requests.saturating_add(tarpits).saturating_add(CONN_CAP_HEADROOM)).max(1)
        };
        let [few_connections, max_connections] = [permits, most].map(|requests| connections(requests, tarpit_permits));
        // A front proxy keeps many for later, and they cost little.
        let max_internal_connections = connections(cfg.policy.http.inline_proxy_permits, cfg.policy.http.tarpit_permits);
        let startup_tarpit = Arc::new(CognitiveTarpit::with_template(
            deps.node_secret, cfg.policy.http.allowed_origin.clone(), cfg.policy.http.maze_template,
        ));
        let cached_web_bait = CachedWebBait::new(&deps.node_secret, &canary_engine, &cfg.policy.http);
        let startup_policy = Arc::new(cfg.policy);
        let peer_ml_dsa_verify_keys = load_peer_verify_keys(&startup_policy.http.peer_ml_dsa_verify_keys)?;
        let config_snapshot = HttpConfigSnapshot {
            policy: Arc::clone(&startup_policy), canary_engine,
            cached_web_bait: Arc::new(cached_web_bait), ingest_secret: Arc::new(deps.ingest_secret),
            peer_secret: Arc::new(cfg.peer_secret), sentinel_secret: Arc::new(cfg.sentinel_secret),
            blocklist_feed_token: Arc::new(cfg.blocklist_feed_token),
            peer_ml_dsa_verify_keys: Arc::new(peer_ml_dsa_verify_keys),
        };
        let (sentinel, sentinel_rx) = init_sentinel_channel(startup_policy.sentinel.enabled, startup_policy.sentinel.queue_capacity);
        let (behavior_log, behavior_worker) = init_behavior_channel(&startup_policy.observability, deps.node_secret)?;
        let state = HttpState::new(HttpStateInner {
            memory, inline_permits, inspect_permits, fast_uploads: FastUploads::new(), send_room: SendRoom::within(memory_limit), begin: Begin::within(memory_limit, cfg.unread_response_timeout),
            tarpit_permits: Arc::new(Semaphore::new(tarpit_permits)), trap_bodies: Arc::new(Semaphore::new(TRAP_BODIES)),
            persist_permits: Arc::new(Semaphore::new(cfg.persist_permits.max(1))),
            config: Arc::new(ArcSwap::from_pointee(config_snapshot)),
            reload_mu: Arc::new(Mutex::new(())),
            upstream_url, upstream_base_path, route_table, sni_certs, acme_challenges: new_acme_challenge_store(), upstream,
            body_read_timeout: cfg.body_read_timeout.max(Duration::from_millis(1)),
            ban_table: deps.ban_table, store: deps.store, llm: deps.llm,
            llm_router: Arc::new(Mutex::new(RouterState::new(RouterLimits::for_config(&startup_policy)))),
            tls_acceptor: Arc::new(ArcSwap::from_pointee(tls_acceptor)),
            peer_tls_acceptor: Arc::new(ArcSwap::from_pointee(peer_tls_acceptor)),
            http3_endpoint: Arc::new(ArcSwap::from_pointee(None)),
            node_secret: deps.node_secret, started_at_ms: crate::persist::now_unix_ms(), release_desk: cfg.release_desk,
            landlock_enforced: cfg.landlock_enforced, metrics_renderer: deps.metrics_renderer, http_client,
            tarpit: Arc::new(ArcSwap::new(Arc::clone(&startup_tarpit))),
            tarpit_chunk_delay: cfg.tarpit_chunk_delay, tarpit_max_chunks: cfg.tarpit_max_chunks.max(1),
            max_sessions: cfg.tarpit_max_sessions.max(1),
            actors: Arc::new(Mutex::new(HashMap::new())), mcp_sessions: Arc::new(Mutex::new(HashMap::new())),
            mcp_progress: Arc::new(Mutex::new(HashMap::new())),
            waf_rate_guard: Arc::new(ShardedRateGuard::with_capacity(startup_policy.waf.rate_guard_max_tracked_ips)),
            waf_script_probe_guard: Arc::default(), waf_not_found_probe_guard: Arc::default(),
            waf_login_guard: Arc::default(), decision_counters: Default::default(), sentinel, behavior_log, waf_log: Arc::default(), stage: Arc::new(Stage::of(&deps.node_secret)),
        });
        Ok(Self {
            state, startup_policy, startup_tarpit, main_listener, admin_listener, check_listener, check_unix_listener, peer_listener, acme_http01_listener, http3_bound, sentinel_rx, behavior_worker,
            local_addr, admin_addr, check_addr, peer_addr, proxy_v2_read_timeout: cfg.proxy_v2_read_timeout,
            tls_handshake_timeout: cfg.tls_handshake_timeout.max(Duration::from_millis(1)),
            header_read_timeout: cfg.header_read_timeout.max(Duration::from_millis(1)),
            idle_timeout: cfg.idle_timeout.max(Duration::from_millis(1)), windows: Windows::within(memory_limit), few_connections, max_connections, max_internal_connections,
        })
    }

    pub fn local_addr(&self) -> SocketAddr { self.local_addr }
    pub fn admin_addr(&self) -> SocketAddr { self.admin_addr }
    pub fn check_addr(&self) -> Option<SocketAddr> { self.check_addr }
    pub fn check_unix_socket(&self) -> Option<&Path> { self.check_unix_listener.as_ref().map(BoundCheckUnix::path) }
    pub fn peer_addr(&self) -> Option<SocketAddr> { self.peer_addr }
    pub fn http3_addr(&self) -> Option<SocketAddr> { self.http3_bound.as_ref().map(|b| b.local_addr) }
    pub fn reload_handle(&self) -> HttpReloadHandle { HttpReloadHandle::from_state(&self.state, Arc::clone(&self.startup_policy)) }

    #[doc(hidden)]
    pub fn control_admin_router(&self) -> axum::Router { build_control_admin_router(self.state.clone()) }

    /// Serves all configured listeners concurrently until `shutdown_rx` transitions to `true`.
    pub async fn serve(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), HttpError> {
        let startup_socket = std::path::PathBuf::from(&self.startup_policy.sentinel.socket_path);
        spawn_camouflage_probe(
            self.state.http_client.clone(), Arc::clone(&self.startup_policy), self.state.node_secret,
            Arc::clone(&self.state.tarpit), self.startup_tarpit,
        );
        let main_listener = TcpListener::from_std(self.main_listener)?;
        let admin_listener = TcpListener::from_std(self.admin_listener)?;

        let (mode, proxy_v2_enabled, max_connections_per_ip, enable_http2) = {
            let p = &self.startup_policy;
            (p.mode, p.http.proxy_protocol_v2, p.http.max_connections_per_ip, p.http.enable_http2)
        };
        let base_main_router = match mode {
            DeploymentMode::Inline => build_inline_router(self.state.clone()),
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth => build_standalone_router(self.state.clone()),
        };
        let main_router = match self.http3_bound.as_ref() {
            Some(bound) => attach_alt_svc(base_main_router.clone(), bound.local_addr.port()),
            None => base_main_router.clone(),
        };

        let main_opts = AcceptOptions {
            proxy_v2_enabled, proxy_v2_timeout: self.proxy_v2_read_timeout,
            tls_handshake_timeout: self.tls_handshake_timeout, header_read_timeout: self.header_read_timeout,
            few_connections: self.few_connections, max_connections: self.max_connections, max_connections_per_ip: Some(max_connections_per_ip),
            enable_http2, idle_timeout: self.idle_timeout, enforce_peer_allowlist: false, unread_timeout: (mode == DeploymentMode::Inline).then(|| self.state.inline_permits.unread_timeout()),
            windows: self.windows, protocol_window: LARGEST_WINDOW,
        };
        let internal_opts = AcceptOptions {
            proxy_v2_enabled: false, max_connections_per_ip: None, enable_http2: false, unread_timeout: None,
            few_connections: self.max_internal_connections, max_connections: self.max_internal_connections, ..main_opts
        };
        let tls_slot = Some(Arc::clone(&self.state.tls_acceptor));
        let h3_fut = async {
            match self.http3_bound {
                Some(bound) => serve_http3(bound, base_main_router, self.state.clone(), main_opts, shutdown_rx.clone()).await,
                None => Ok(()),
            }
        };
        let peer_tls_slot = Some(Arc::clone(&self.state.peer_tls_acceptor));
        let peer_opts = AcceptOptions {
            max_connections_per_ip: Some(max_connections_per_ip), enforce_peer_allowlist: true, ..internal_opts
        };
        let peer_fut = async {
            if let Some(std_peer) = self.peer_listener {
                let l = TcpListener::from_std(std_peer)?;
                accept_loop(l, build_peer_router(self.state.clone()), self.state.clone(), peer_tls_slot, peer_opts, shutdown_rx.clone()).await
            } else { Ok(()) }
        };
        let admin_router = if self.check_listener.is_some() || self.check_unix_listener.is_some() {
            build_control_admin_router(self.state.clone())
        } else { build_admin_router(self.state.clone()) };
        let check_fut = async {
            if let Some(std_check) = self.check_listener {
                accept_check_loop(TcpListener::from_std(std_check)?, self.state.clone(), internal_opts, shutdown_rx.clone()).await
            } else { Ok(()) }
        };
        let check_unix_fut = async {
            if let Some(bound) = self.check_unix_listener {
                accept_check_unix_loop(bound, self.state.clone(), internal_opts, shutdown_rx.clone()).await
            } else { Ok(()) }
        };
        let (sm, sa) = (self.state.clone(), self.state.clone());
        let sentinel_pair = self.state.sentinel.clone().zip(self.sentinel_rx).map(|(h, rx)| (h, rx, startup_socket));
        let sentinel_fut = run_optional_bridge(sentinel_pair, self.state.clone(), shutdown_rx.clone());
        let behavior_fut = run_optional_behavior_writer(self.behavior_worker, shutdown_rx.clone());
        let proxy_bg_fut = run_proxy_background_tasks(
            self.state.clone(), Arc::clone(&self.startup_policy), self.acme_http01_listener, internal_opts, shutdown_rx.clone(),
        );
        tokio::try_join!(
            accept_loop(main_listener, main_router, sm, tls_slot, main_opts, shutdown_rx.clone()),
            accept_loop(admin_listener, admin_router, sa, None, internal_opts, shutdown_rx.clone()),
            check_fut, check_unix_fut, peer_fut, h3_fut, sentinel_fut, behavior_fut, proxy_bg_fut,
            crate::waf_log::run_flusher(Arc::clone(&self.state.waf_log), shutdown_rx.clone()),
        )?;
        Ok(())
    }
}

fn bind_optional_listener(
    raw: Option<&str>, conflicts: &[SocketAddr], conflict_msg: &str,
) -> Result<(Option<StdTcpListener>, Option<SocketAddr>), HttpError> {
    let Some(addr) = raw else { return Ok((None, None)); };
    let listener = bind_std_listener(addr.trim())?;
    let bound = listener.local_addr()?;
    if conflicts.contains(&bound) { return Err(HttpError::InvalidConfig(conflict_msg.to_owned())); }
    Ok((Some(listener), Some(bound)))
}
