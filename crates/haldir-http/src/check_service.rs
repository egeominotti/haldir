//! Direct synchronous HTTP/1.1 service for the isolated data-plane `/_haldir/check` listener.
//!
//! Avoids per-request `axum::Router` radix matching, `Box<dyn Future>` allocation, `Extensions`
//! maps, and HTTP/2 connection accounting on the pure-synchronous check hot path while preserving
//! connection caps, `header_read_timeout`, `TCP_NODELAY`, `SO_KEEPALIVE`, `no-store`, and graceful drain.

use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::Response;
use futures_util::future::{Ready, ready};
use haldir_core::canonical_ip;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::auth_check::{CHECK_PREFIX, handle_check_sync};
use crate::buffers::HTTP1_BUFFER;
use crate::conn::{AcceptOptions, enable_keepalive};
use crate::invented::keep_from_caches;
use crate::state::{HttpError, HttpState, PeerInfo};

pub(crate) const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

pub(crate) struct CheckService {
    pub(crate) state: HttpState,
    pub(crate) peer: PeerInfo,
}

impl hyper::service::Service<hyper::Request<Incoming>> for CheckService {
    type Response = Response;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    #[inline]
    fn call(&self, req: hyper::Request<Incoming>) -> Self::Future {
        let path = req.uri().path();
        let resp = if path == CHECK_PREFIX
            || path == "/_haldir/check/"
            || path.starts_with("/_haldir/check/")
        {
            handle_check_sync(&self.state, self.peer, req.method(), req.uri(), req.headers())
        } else if path == "/healthz" {
            static_json_probe(req.method(), "{\"status\":\"ok\"}")
        } else if path == "/readyz" {
            static_json_probe(req.method(), "{\"status\":\"ready\"}")
        } else {
            empty_status(StatusCode::NOT_FOUND)
        };
        ready(Ok(keep_from_caches(resp)))
    }
}

fn static_json_probe(method: &Method, body: &'static str) -> Response {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return empty_status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let payload = if *method == Method::HEAD { Body::empty() } else { Body::from(body) };
    let mut resp = Response::new(payload);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn empty_status(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn accept_from(listener: &TcpListener, pause_until: Instant) -> std::io::Result<(TcpStream, SocketAddr)> {
    if Instant::now() < pause_until { tokio::time::sleep_until(pause_until).await; }
    listener.accept().await
}

/// Serves one HTTP/1.1 keep-alive `/_haldir/check` connection over any async stream (TCP or UDS).
pub(crate) async fn serve_check_io<S>(
    stream: S,
    state: HttpState,
    peer: PeerInfo,
    peer_label: &str,
    header_timeout: Duration,
    mut conn_shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = CheckService { state, peer };
    let mut builder = http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).max_buf_size(HTTP1_BUFFER).keep_alive(true);
    let mut conn = pin!(builder.serve_connection(TokioIo::new(stream), svc));
    let stop_requested = tokio::select! {
        biased;
        ended = conn.as_mut() => {
            if let Err(err) = ended {
                debug!(peer = peer_label, error = %err, "HTTP/1 check connection closed with error");
            }
            false
        }
        _ = conn_shutdown.wait_for(|stop| *stop) => true,
    };
    if stop_requested {
        conn.as_mut().graceful_shutdown();
        if let Err(err) = conn.await {
            debug!(peer = peer_label, error = %err, "HTTP/1 check connection closed with error");
        }
    }
}

/// Serves the isolated data-plane `http.check_listen_addr` listener until `shutdown_rx` signals stop.
pub(crate) async fn accept_check_loop(
    listener: TcpListener,
    state: HttpState,
    opts: AcceptOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let conn_permits = Arc::new(Semaphore::new(opts.max_connections.max(1)));
    let (mut conns, mut pause_until) = (JoinSet::new(), Instant::now());
    if *shutdown_rx.borrow() { return Ok(()); }
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => { if changed.is_err() || *shutdown_rx.borrow() { break; } }
            permit = Arc::clone(&conn_permits).acquire_owned() => {
                let Ok(permit) = permit else { break };
                let accepted = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() { break; }
                        continue;
                    }
                    res = accept_from(&listener, pause_until) => res,
                };
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if matches!(err.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::InvalidInput) => continue,
                    Err(err) => {
                        warn!(error = %err, "TCP check accept error");
                        pause_until = Instant::now() + ACCEPT_ERROR_BACKOFF;
                        continue;
                    }
                };
                while conns.try_join_next().is_some() {}
                if let Err(err) = stream.set_nodelay(true).and_then(|()| enable_keepalive(&stream)) {
                    debug!(error = %err, "failed to set TCP_NODELAY or SO_KEEPALIVE on check conn");
                }
                let peer = PeerInfo { tcp_peer: canonical_ip(remote_addr.ip()), proxy_v2_ip: None };
                let (st, rx, timeout) = (state.clone(), shutdown_rx.clone(), opts.header_read_timeout);
                conns.spawn(async move {
                    let _permit = permit;
                    serve_check_io(stream, st, peer, &remote_addr.to_string(), timeout, rx).await;
                });
            }
        }
    }
    drop(listener);
    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    }).await;
    conns.abort_all();
    Ok(())
}
