use std::cell::RefCell;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use haldir_core::canonical_ip;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::Service as _;
use tracing::{debug, warn};

use crate::context::is_trusted_peer;
use crate::proxy_io::{PrefixedIo, read_proxy_v2_preamble};
use crate::state::{HttpError, HttpState, PeerInfo};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
pub(crate) struct AcceptOptions {
    pub(crate) proxy_v2_enabled: bool,
    pub(crate) proxy_v2_timeout: Duration,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) header_read_timeout: Duration,
    pub(crate) max_connections: usize,
}

pub(crate) async fn accept_loop(
    listener: TcpListener,
    router: Router,
    state: HttpState,
    tls_acceptor: Option<TlsAcceptor>,
    opts: AcceptOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let conn_permits = Arc::new(Semaphore::new(opts.max_connections.max(1)));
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
                while conns.try_join_next().is_some() {}
                let Ok(conn_permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                    metrics::counter!("haldir_http_connections_shed_total").increment(1);
                    debug!(peer = %remote_addr, "HTTP TCP connection cap reached; shedding connection");
                    drop(stream);
                    continue;
                };
                if let Err(err) = stream.set_nodelay(true) {
                    debug!(error = %err, "failed to set TCP_NODELAY");
                }
                let router_clone = router.clone();
                let state_clone = state.clone();
                let tls_clone = tls_acceptor.clone();
                conns.spawn(async move {
                    let _conn_permit = conn_permit;
                    handle_connection(
                        stream,
                        remote_addr,
                        router_clone,
                        state_clone,
                        tls_clone,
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
    tls_acceptor: Option<TlsAcceptor>,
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

    let peer_info = PeerInfo {
        tcp_peer,
        proxy_v2_ip,
    };
    let io = PrefixedIo::new(leftover, stream);
    if let Some(acceptor) = tls_acceptor {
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
        serve_http1(
            TokioIo::new(tls_stream),
            tcp_peer,
            peer_info,
            router,
            opts.header_read_timeout,
        )
        .await;
    } else {
        serve_http1(
            TokioIo::new(io),
            tcp_peer,
            peer_info,
            router,
            opts.header_read_timeout,
        )
        .await;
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

async fn serve_http1<I>(
    io: I,
    tcp_peer: std::net::IpAddr,
    peer_info: PeerInfo,
    router: Router,
    header_read_timeout: Duration,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let fallback = router.clone();
    let svc = PeerInjectService {
        router: RefCell::new(router),
        fallback,
        peer_info,
    };

    if let Err(err) = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .keep_alive(true)
        .serve_connection(io, svc)
        .await
    {
        debug!(peer = %tcp_peer, error = %err, "HTTP/1 connection closed with error");
    }
}
