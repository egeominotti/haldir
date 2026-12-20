use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_core::{CognitiveTarpit, DeploymentMode};
use reqwest::redirect::Policy;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::auth_check::{build_admin_router, build_check_router, build_control_admin_router};
use crate::conn::{AcceptOptions, accept_loop};
use crate::inline_proxy::build_inline_router;
use crate::standalone::{build_standalone_router, register_standalone_env_canary};
use crate::state::{HttpDeps, HttpError, HttpServerConfig, HttpState};
use crate::tls::load_tls_acceptor;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CONN_CAP_HEADROOM: usize = 64;

/// Multi-listener HTTP/API/MCP server exposing the traffic surface (with optional native PQ-TLS 1.3),
/// the control-plane admin listener, and an optional isolated data-plane `/_haldir/check` listener.
pub struct HaldirHttpServer {
    state: HttpState,
    main_listener: StdTcpListener,
    admin_listener: StdTcpListener,
    check_listener: Option<StdTcpListener>,
    local_addr: SocketAddr,
    admin_addr: SocketAddr,
    check_addr: Option<SocketAddr>,
    tls_acceptor: Option<TlsAcceptor>,
    proxy_v2_read_timeout: Duration,
    tls_handshake_timeout: Duration,
    header_read_timeout: Duration,
    max_connections: usize,
}

impl HaldirHttpServer {
    /// Validates configuration, loads optional PQ-TLS 1.3 server credentials, initializes
    /// pooled PQ-TLS upstream client and bulkheads, and binds all configured listeners.
    pub fn bind(cfg: HttpServerConfig, deps: HttpDeps) -> Result<Self, HttpError> {
        cfg.policy
            .validate()
            .map_err(|err| HttpError::InvalidConfig(err.to_string()))?;

        let tls_acceptor = match (
            cfg.policy.http.tls_cert_path.as_deref(),
            cfg.policy.http.tls_key_path.as_deref(),
        ) {
            (Some(cert), Some(key)) => Some(load_tls_acceptor(cert.trim(), key.trim())?),
            (None, None) => None,
            _ => {
                return Err(HttpError::InvalidConfig(
                    "both http.tls_cert_path and http.tls_key_path must be set together".to_owned(),
                ));
            }
        };

        let upstream_url = match cfg.policy.mode {
            DeploymentMode::Inline => {
                let raw = cfg
                    .policy
                    .http
                    .upstream_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        HttpError::InvalidConfig(
                            "http.upstream_url is required when mode = 'inline'".to_owned(),
                        )
                    })?;
                let parsed = reqwest::Url::parse(raw).map_err(|err| {
                    HttpError::InvalidConfig(format!("invalid http.upstream_url: {err}"))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(HttpError::InvalidConfig(format!(
                        "unsupported upstream scheme '{}'",
                        parsed.scheme()
                    )));
                }
                Some(parsed.to_string().trim_end_matches('/').to_owned())
            }
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth => None,
        };

        // `reqwest` uses `rustls` (`aws-lc-rs` with hybrid PQ X25519MLKEM768) and streaming bodies.
        // Do NOT set `read_timeout` here: it wraps streaming response bodies and would sever
        // legitimately quiet MCP/SSE streams; header latency is bounded in `inline_proxy.rs`.
        let http_client = reqwest::Client::builder()
            .redirect(Policy::none())
            .tcp_nodelay(true)
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .pool_idle_timeout(UPSTREAM_POOL_IDLE_TIMEOUT)
            .pool_max_idle_per_host(64)
            .build()
            .map_err(|err| HttpError::ClientBuild(err.to_string()))?;

        let main_listener = bind_std_listener(&cfg.policy.http.listen_addr)?;
        let admin_listener = bind_std_listener(&cfg.policy.http.admin_listen_addr)?;
        let local_addr = main_listener.local_addr()?;
        let admin_addr = admin_listener.local_addr()?;
        let (check_listener, check_addr) = match cfg.policy.http.check_listen_addr.as_deref() {
            Some(addr) => {
                let listener = bind_std_listener(addr.trim())?;
                let bound = listener.local_addr()?;
                if bound == local_addr || bound == admin_addr {
                    return Err(HttpError::InvalidConfig(
                        "http.check_listen_addr must differ from listen_addr and admin_listen_addr"
                            .to_owned(),
                    ));
                }
                (Some(listener), Some(bound))
            }
            None => (None, None),
        };

        let canary_engine = if matches!(
            cfg.policy.mode,
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth
        ) {
            let mut cloned = (*deps.canary_engine).clone();
            let _ = register_standalone_env_canary(&mut cloned, &deps.node_secret);
            Arc::new(cloned)
        } else {
            deps.canary_engine
        };

        let max_connections = cfg
            .max_connections
            .unwrap_or_else(|| {
                cfg.policy
                    .http
                    .inline_proxy_permits
                    .saturating_add(cfg.policy.http.tarpit_permits)
                    .saturating_add(CONN_CAP_HEADROOM)
            })
            .max(1);
        let tarpit = CognitiveTarpit::new(deps.node_secret, cfg.policy.http.allowed_origin.clone());
        let state = HttpState {
            inline_permits: Arc::new(Semaphore::new(cfg.policy.http.inline_proxy_permits)),
            tarpit_permits: Arc::new(Semaphore::new(cfg.policy.http.tarpit_permits)),
            persist_permits: Arc::new(Semaphore::new(cfg.persist_permits.max(1))),
            policy: Arc::new(cfg.policy),
            upstream_url,
            ban_table: deps.ban_table,
            canary_engine,
            store: deps.store,
            _llm: deps.llm,
            ingest_secret: deps.ingest_secret,
            node_secret: deps.node_secret,
            metrics_renderer: deps.metrics_renderer,
            http_client,
            tarpit,
            tarpit_chunk_delay: cfg.tarpit_chunk_delay,
            tarpit_max_chunks: cfg.tarpit_max_chunks.max(1),
            max_sessions: cfg.tarpit_max_sessions.max(1),
            actors: Arc::new(Mutex::new(HashMap::new())),
            mcp_sessions: Arc::new(Mutex::new(HashMap::new())),
        };

        Ok(Self {
            state,
            main_listener,
            admin_listener,
            check_listener,
            local_addr,
            admin_addr,
            check_addr,
            tls_acceptor,
            proxy_v2_read_timeout: cfg.proxy_v2_read_timeout,
            tls_handshake_timeout: cfg.tls_handshake_timeout.max(Duration::from_millis(1)),
            header_read_timeout: cfg.header_read_timeout.max(Duration::from_millis(1)),
            max_connections,
        })
    }

    /// Returns the bound address of the primary HTTP/MCP/inline-proxy listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the bound address of the internal control-plane admin listener
    /// (`/metrics`, `/_haldir/ingest/canary-trip`, and `/_haldir/check` only when
    /// `http.check_listen_addr` is unset).
    pub fn admin_addr(&self) -> SocketAddr {
        self.admin_addr
    }

    /// Returns the bound address of the isolated data-plane `/_haldir/check` listener, if enabled.
    pub fn check_addr(&self) -> Option<SocketAddr> {
        self.check_addr
    }

    /// Serves all configured listeners concurrently until `shutdown_rx` transitions to `true`.
    pub async fn serve(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), HttpError> {
        let main_listener = TcpListener::from_std(self.main_listener)?;
        let admin_listener = TcpListener::from_std(self.admin_listener)?;

        let main_router = match self.state.policy.mode {
            DeploymentMode::Inline => build_inline_router(self.state.clone()),
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth => {
                build_standalone_router(self.state.clone())
            }
        };

        let proxy_v2_enabled = self.state.policy.http.proxy_protocol_v2;
        let main_opts = AcceptOptions {
            proxy_v2_enabled,
            proxy_v2_timeout: self.proxy_v2_read_timeout,
            tls_handshake_timeout: self.tls_handshake_timeout,
            header_read_timeout: self.header_read_timeout,
            max_connections: self.max_connections,
        };
        let internal_opts = AcceptOptions {
            proxy_v2_enabled: false,
            ..main_opts
        };

        if let Some(std_check_listener) = self.check_listener {
            let check_listener = TcpListener::from_std(std_check_listener)?;
            let admin_router = build_control_admin_router(self.state.clone());
            let check_router = build_check_router(self.state.clone());
            let state_main = self.state.clone();
            let state_admin = self.state.clone();
            let state_check = self.state;
            let main_shutdown = shutdown_rx.clone();
            let admin_shutdown = shutdown_rx.clone();

            tokio::try_join!(
                accept_loop(
                    main_listener,
                    main_router,
                    state_main,
                    self.tls_acceptor,
                    main_opts,
                    main_shutdown,
                ),
                accept_loop(
                    admin_listener,
                    admin_router,
                    state_admin,
                    None,
                    internal_opts,
                    admin_shutdown,
                ),
                accept_loop(
                    check_listener,
                    check_router,
                    state_check,
                    None,
                    internal_opts,
                    shutdown_rx,
                ),
            )?;
        } else {
            let admin_router = build_admin_router(self.state.clone());
            let state_main = self.state.clone();
            let state_admin = self.state;
            let main_shutdown = shutdown_rx.clone();

            tokio::try_join!(
                accept_loop(
                    main_listener,
                    main_router,
                    state_main,
                    self.tls_acceptor,
                    main_opts,
                    main_shutdown,
                ),
                accept_loop(
                    admin_listener,
                    admin_router,
                    state_admin,
                    None,
                    internal_opts,
                    shutdown_rx,
                ),
            )?;
        }

        Ok(())
    }
}

fn bind_std_listener(addr: &str) -> Result<StdTcpListener, HttpError> {
    let listener = StdTcpListener::bind(addr).map_err(|source| HttpError::Bind {
        addr: addr.to_owned(),
        source,
    })?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
