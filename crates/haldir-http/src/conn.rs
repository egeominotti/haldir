use std::cell::RefCell;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use haldir_core::{ActorKey, canonical_ip};
use haldir_enforce::BanVerdict;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto as hyper_auto;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::Service as _;
use tracing::{debug, warn};

use crate::context::is_trusted_peer;
use crate::http_guards::PerIpConnLimiter;
use crate::peer_guard::{is_peer_address_allowed, with_client_cert};
use crate::persist::now_unix_ms;
use crate::proxy_io::{PrefixedIo, read_proxy_v2_preamble};
use crate::state::{HttpError, HttpState, PeerInfo};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy)]
pub(crate) struct AcceptOptions {
    pub(crate) proxy_v2_enabled: bool,
    pub(crate) proxy_v2_timeout: Duration,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) header_read_timeout: Duration,
    pub(crate) max_connections: usize,
    pub(crate) max_connections_per_ip: Option<usize>,
    pub(crate) enable_http2: bool,
    pub(crate) enforce_peer_allowlist: bool,
    pub(crate) unread_timeout: Option<Duration>,
}

pub(crate) async fn accept_loop(
    listener: TcpListener,
    router: Router,
    state: HttpState,
    tls_acceptor: Option<Arc<ArcSwap<Option<TlsAcceptor>>>>,
    opts: AcceptOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let conn_permits = Arc::new(Semaphore::new(opts.max_connections.max(1)));
    let per_ip_limiter = Arc::new(PerIpConnLimiter::new());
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
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                while conns.try_join_next().is_some() {}
                let tcp_peer = canonical_ip(remote_addr.ip());
                if opts.enforce_peer_allowlist && !is_peer_address_allowed(&state.policy().http, tcp_peer) {
                    metrics::counter!("haldir_peer_sync_tcp_rejected_total").increment(1);
                    debug!(peer = %tcp_peer, "dropped TCP peer connection outside http.peer_allowed_cidrs before TLS");
                    drop(stream);
                    continue;
                }
                let bypass_peer_guards =
                    is_trusted_peer(tcp_peer, &state) || state.policy().is_allowlisted(tcp_peer);
                if !bypass_peer_guards
                    && state
                        .ban_table
                        .check(&ActorKey::Ip(tcp_peer), None, now_unix_ms())
                        == BanVerdict::Drop
                {
                    metrics::counter!("haldir_http_connections_dropped_banned_total").increment(1);
                    debug!(peer = %tcp_peer, "shedding TCP connection from dropped IP before permit");
                    drop(stream);
                    continue;
                }
                let per_ip_guard = if !bypass_peer_guards
                    && let Some(limit) = opts.max_connections_per_ip
                {
                    let Some(guard) = per_ip_limiter.try_acquire(tcp_peer, limit) else {
                        metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                        debug!(peer = %tcp_peer, limit, "per-IP TCP connection cap reached; shedding connection");
                        drop(stream);
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };
                let Ok(conn_permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                    metrics::counter!("haldir_http_connections_shed_total").increment(1);
                    debug!(peer = %remote_addr, "HTTP TCP connection cap reached; shedding connection");
                    drop(per_ip_guard);
                    drop(stream);
                    continue;
                };
                if let Err(err) = stream.set_nodelay(true) {
                    debug!(error = %err, "failed to set TCP_NODELAY");
                }
                let router_clone = router.clone();
                let state_clone = state.clone();
                let tls_clone = tls_acceptor.clone();
                let per_ip_clone = Arc::clone(&per_ip_limiter);
                conns.spawn(async move {
                    let _conn_permit = conn_permit;
                    let _per_ip_guard = per_ip_guard;
                    handle_connection(
                        stream,
                        remote_addr,
                        router_clone,
                        state_clone,
                        tls_clone,
                        per_ip_clone,
                        opts,
                    )
                    .await;
                });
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
    tls_acceptor: Option<Arc<ArcSwap<Option<TlsAcceptor>>>>,
    per_ip_limiter: Arc<PerIpConnLimiter>,
    opts: AcceptOptions,
) {
    let tcp_peer = canonical_ip(remote_addr.ip());
    let (proxy_v2_ip, leftover) = if opts.proxy_v2_enabled && is_trusted_peer(tcp_peer, &state) {
        match read_proxy_v2_preamble(&mut stream, opts.proxy_v2_timeout).await {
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

    let _pv2_ip_guard = if let Some(ip) = proxy_v2_ip {
        let eff_ip = canonical_ip(ip);
        if !is_trusted_peer(eff_ip, &state) && !state.policy().is_allowlisted(eff_ip) {
            if state
                .ban_table
                .check(&ActorKey::Ip(eff_ip), None, now_unix_ms())
                == BanVerdict::Drop
            {
                metrics::counter!("haldir_http_connections_dropped_banned_total").increment(1);
                debug!(
                    peer = %eff_ip,
                    "shedding PROXY v2 connection from dropped IP before TLS/HTTP"
                );
                return;
            }
            if let Some(limit) = opts.max_connections_per_ip {
                let Some(guard) = per_ip_limiter.try_acquire(eff_ip, limit) else {
                    metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                    debug!(
                        peer = %eff_ip,
                        limit,
                        "per-IP PROXY v2 connection cap reached; shedding connection"
                    );
                    return;
                };
                Some(guard)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let peer_info = PeerInfo {
        tcp_peer,
        proxy_v2_ip,
    };
    let io = PrefixedIo::new(leftover, stream, opts.unread_timeout);
    let active_tls = tls_acceptor.as_ref().and_then(|slot| (**slot.load()).clone());
    if let Some(acceptor) = active_tls {
        let tls_stream = match tokio::time::timeout(opts.tls_handshake_timeout, acceptor.accept(io)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                metrics::counter!("haldir_http_tls_handshake_errors_total").increment(1);
                debug!(peer = %tcp_peer, error = %err, "TLS 1.3 handshake failed");
                return;
            }
            Err(_) => {
                metrics::counter!("haldir_http_tls_handshake_errors_total").increment(1);
                debug!(peer = %tcp_peer, "TLS 1.3 handshake timed out");
                return;
            }
        };
        let router = if opts.enforce_peer_allowlist {
            with_client_cert(router, tls_stream.get_ref().1.peer_certificates())
        } else {
            router
        };
        serve_http_conn(TokioIo::new(tls_stream), tcp_peer, peer_info, router, opts).await;
    } else {
        serve_http_conn(TokioIo::new(io), tcp_peer, peer_info, router, opts).await;
    }
}

struct PeerInjectService {
    router: RefCell<Router>,
    fallback: Router,
    peer_info: PeerInfo,
}

impl hyper::service::Service<hyper::Request<Incoming>> for PeerInjectService {
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = axum::routing::future::RouteFuture<Infallible>;

    #[inline]
    fn call(&self, mut req: hyper::Request<Incoming>) -> Self::Future {
        req.extensions_mut().insert(self.peer_info);
        if let Ok(mut app) = self.router.try_borrow_mut() {
            app.call(req)
        } else {
            self.fallback.clone().call(req)
        }
    }
}

async fn serve_http_conn<I>(
    io: I,
    tcp_peer: std::net::IpAddr,
    peer_info: PeerInfo,
    router: Router,
    opts: AcceptOptions,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let fallback = router.clone();
    let svc = PeerInjectService { router: RefCell::new(router), fallback, peer_info };

    if opts.enable_http2 {
        let mut builder = hyper_auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(opts.header_read_timeout)
            .keep_alive(true);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(128)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10));
        if let Err(err) = builder.serve_connection_with_upgrades(io, svc).await {
            debug!(peer = %tcp_peer, error = %err, "HTTP/1+2 connection closed with error");
        }
    } else if let Err(err) = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(opts.header_read_timeout)
        .keep_alive(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
    {
        debug!(peer = %tcp_peer, error = %err, "HTTP/1 connection closed with error");
    }
}
