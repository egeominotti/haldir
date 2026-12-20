use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use haldir_core::{CognitiveTarpit, DeploymentMode, canonical_ip};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use reqwest::redirect::Policy;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tower::ServiceExt;
use tracing::{debug, warn};

use crate::auth_check::build_admin_router;
use crate::context::is_trusted_peer;
use crate::inline_proxy::build_inline_router;
use crate::proxy_io::{PrefixedIo, read_proxy_v2_preamble};
use crate::standalone::{build_standalone_router, register_standalone_env_canary};
use crate::state::{HttpDeps, HttpError, HttpServerConfig, HttpState, PeerInfo};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Dual-listener HTTP/API/MCP server exposing both the traffic surface and internal admin/sidecar endpoints.
pub struct HaldirHttpServer {
    state: HttpState,
    main_listener: StdTcpListener,
    admin_listener: StdTcpListener,
    local_addr: SocketAddr,
    admin_addr: SocketAddr,
    proxy_v2_read_timeout: Duration,
}

impl HaldirHttpServer {
    /// Validates configuration, initializes pooled PQ-TLS client and bulkheads, and binds both listeners.
    pub fn bind(cfg: HttpServerConfig, deps: HttpDeps) -> Result<Self, HttpError> {
        cfg.policy
            .validate()
            .map_err(|err| HttpError::InvalidConfig(err.to_string()))?;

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
        let http_client = reqwest::Client::builder()
            .redirect(Policy::none())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(64)
            .build()
            .map_err(|err| HttpError::ClientBuild(err.to_string()))?;

        let main_listener = bind_std_listener(&cfg.policy.http.listen_addr)?;
        let admin_listener = bind_std_listener(&cfg.policy.http.admin_listen_addr)?;
        let local_addr = main_listener.local_addr()?;
        let admin_addr = admin_listener.local_addr()?;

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

        let tarpit = CognitiveTarpit::new(deps.node_secret, cfg.policy.http.allowed_origin.clone());
        let state = HttpState {
            inline_permits: Arc::new(Semaphore::new(cfg.policy.http.inline_proxy_permits)),
            tarpit_permits: Arc::new(Semaphore::new(cfg.policy.http.tarpit_permits)),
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
            local_addr,
            admin_addr,
            proxy_v2_read_timeout: cfg.proxy_v2_read_timeout,
        })
    }

    /// Returns the bound address of the primary HTTP/MCP/inline-proxy listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the bound address of the internal admin/sidecar (`/_haldir/check`, `/metrics`) listener.
    pub fn admin_addr(&self) -> SocketAddr {
        self.admin_addr
    }

    /// Serves both listeners concurrently until `shutdown_rx` transitions to `true`.
    pub async fn serve(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), HttpError> {
        let main_listener = TcpListener::from_std(self.main_listener)?;
        let admin_listener = TcpListener::from_std(self.admin_listener)?;

        let main_router = match self.state.policy.mode {
            DeploymentMode::Inline => build_inline_router(self.state.clone()),
            DeploymentMode::Standalone | DeploymentMode::ForwardAuth => {
                build_standalone_router(self.state.clone())
            }
        };
        let admin_router = build_admin_router(self.state.clone());

        let proxy_v2_enabled = self.state.policy.http.proxy_protocol_v2;
        let state_main = self.state.clone();
        let state_admin = self.state;
        let main_shutdown = shutdown_rx.clone();

        tokio::try_join!(
            accept_loop(
                main_listener,
                main_router,
                state_main,
                proxy_v2_enabled,
                self.proxy_v2_read_timeout,
                main_shutdown,
            ),
            accept_loop(
                admin_listener,
                admin_router,
                state_admin,
                false,
                self.proxy_v2_read_timeout,
                shutdown_rx,
            ),
        )?;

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

async fn accept_loop(
    listener: TcpListener,
    router: Router,
    state: HttpState,
    proxy_v2_enabled: bool,
    proxy_v2_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let mut conns = JoinSet::new();
    if *shutdown_rx.borrow() {
        return Ok(());
    }
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "TCP accept error");
                        continue;
                    }
                };
                if let Err(err) = stream.set_nodelay(true) {
                    debug!(error = %err, "failed to set TCP_NODELAY");
                }
                let router_clone = router.clone();
                let state_clone = state.clone();
                conns.spawn(async move {
                    handle_connection(
                        stream,
                        remote_addr,
                        router_clone,
                        state_clone,
                        proxy_v2_enabled,
                        proxy_v2_timeout,
                    )
                    .await;
                });
                while conns.try_join_next().is_some() {}
            }
        }
    }

    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    Ok(())
}

async fn handle_connection(
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    router: Router,
    state: HttpState,
    proxy_v2_enabled: bool,
    proxy_v2_timeout: Duration,
) {
    let tcp_peer = canonical_ip(remote_addr.ip());
    let (proxy_v2_ip, leftover) = if proxy_v2_enabled && is_trusted_peer(tcp_peer, &state) {
        match read_proxy_v2_preamble(&mut stream, proxy_v2_timeout).await {
            Ok(pair) => pair,
            Err(reason) => {
                metrics::counter!("haldir_proxy_v2_rejected_total").increment(1);
                debug!(peer = %tcp_peer, %reason, "rejected PROXY protocol v2 preamble");
                return;
            }
        }
    } else {
        (None, Vec::new())
    };

    let peer_info = PeerInfo {
        tcp_peer,
        proxy_v2_ip,
    };
    let io = TokioIo::new(PrefixedIo::new(leftover, stream));
    let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
        let app = router.clone();
        req.extensions_mut().insert(peer_info);
        let mapped = req.map(Body::new);
        async move { app.oneshot(mapped).await }
    });

    if let Err(err) = http1::Builder::new()
        .keep_alive(true)
        .serve_connection(io, svc)
        .await
    {
        debug!(peer = %tcp_peer, error = %err, "HTTP/1 connection closed with error");
    }
}
