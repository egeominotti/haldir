use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{CONNECTION, HOST, HeaderName, HeaderValue, TRANSFER_ENCODING, UPGRADE};
use axum::http::{Method, Request, Response, Version};
use bytes::Buf as _;
use futures_util::StreamExt;
use haldir_core::{ActorKey, canonical_ip};
use haldir_enforce::BanVerdict;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt as _;
use tracing::{debug, warn};

use crate::context::is_trusted_peer;
use crate::http_guards::PerIpConnLimiter;
use crate::persist::now_unix_ms;
use crate::state::{HttpError, HttpState, PeerInfo};

const H3_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const H3_MAX_REQ_BODY_CHUNKS: usize = 8;
const HEADER_KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const HEADER_PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

pub(crate) struct BoundHttp3 {
    pub(crate) socket: StdUdpSocket,
    pub(crate) server_config: quinn::ServerConfig,
    pub(crate) local_addr: SocketAddr,
}

pub(crate) fn attach_alt_svc(router: Router, h3_port: u16) -> Router {
    let alt_val = format!("h3=\":{h3_port}\"; ma=86400");
    if let Ok(hv) = axum::http::HeaderValue::from_str(&alt_val) {
        router.layer(axum::middleware::map_response(
            move |mut resp: axum::response::Response| {
                let val = hv.clone();
                async move {
                    resp.headers_mut().entry(axum::http::header::ALT_SVC).or_insert(val);
                    resp
                }
            },
        ))
    } else {
        router
    }
}

/// Synchronously binds the UDP socket and validates the PQ-TLS 1.3 QUIC config (fail-closed).
pub(crate) fn bind_http3(
    addr: &str,
    server_config: quinn::ServerConfig,
) -> Result<BoundHttp3, HttpError> {
    let socket = StdUdpSocket::bind(addr).map_err(|source| HttpError::Bind {
        addr: addr.to_owned(),
        source,
    })?;
    socket.set_nonblocking(true)?;
    let local_addr = socket.local_addr()?;
    Ok(BoundHttp3 {
        socket,
        server_config,
        local_addr,
    })
}

/// Runs the HTTP/3 over QUIC (`h3` + `quinn` + `aws-lc-rs`) server loop until `shutdown_rx`,
/// publishing the live `quinn::Endpoint` into `state.http3_endpoint` for zero-downtime `SIGHUP`
/// certificate rotation.
pub(crate) async fn serve_http3(
    bound: BoundHttp3,
    router: Router,
    state: HttpState,
    header_read_timeout: Duration,
    max_connections: usize,
    max_connections_per_ip: Option<usize>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(bound.server_config),
        bound.socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    state.http3_endpoint.store(Arc::new(Some(endpoint.clone())));

    let conn_permits = Arc::new(Semaphore::new(max_connections.max(1)));
    let per_ip_limiter = Arc::new(PerIpConnLimiter::new());
    let mut conns = JoinSet::new();

    if !*shutdown_rx.borrow() {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break; };
                    while conns.try_join_next().is_some() {}
                    let remote_addr = incoming.remote_address();
                    let tcp_peer = canonical_ip(remote_addr.ip());
                    let bypass = is_trusted_peer(tcp_peer, &state)
                        || state.policy().is_allowlisted(tcp_peer);
                    if !bypass
                        && state.ban_table.check(&ActorKey::Ip(tcp_peer), None, now_unix_ms())
                            == BanVerdict::Drop
                    {
                        metrics::counter!("haldir_http_connections_dropped_banned_total").increment(1);
                        incoming.refuse();
                        continue;
                    }
                    let per_ip_guard = if !bypass && let Some(limit) = max_connections_per_ip {
                        let Some(g) = per_ip_limiter.try_acquire(tcp_peer, limit) else {
                            metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                            incoming.refuse();
                            continue;
                        };
                        Some(g)
                    } else {
                        None
                    };
                    let Ok(conn_permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                        metrics::counter!("haldir_http_connections_shed_total").increment(1);
                        drop(per_ip_guard);
                        incoming.refuse();
                        continue;
                    };

                    let router_clone = router.clone();
                    conns.spawn(async move {
                        let _conn_permit = conn_permit;
                        let _per_ip_guard = per_ip_guard;
                        handle_quic_connection(incoming, tcp_peer, router_clone, header_read_timeout).await;
                    });
                }
            }
        }
    }

    state.http3_endpoint.store(Arc::new(None));
    endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(H3_GRACEFUL_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    Ok(())
}

async fn handle_quic_connection(
    incoming: quinn::Incoming,
    tcp_peer: std::net::IpAddr,
    router: Router,
    header_read_timeout: Duration,
) {
    let conn = match tokio::time::timeout(Duration::from_secs(5), incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            metrics::counter!("haldir_http_tls_handshake_errors_total").increment(1);
            debug!(peer = %tcp_peer, error = %err, "QUIC/HTTP3 handshake failed");
            return;
        }
        Err(_) => {
            metrics::counter!("haldir_http_tls_handshake_errors_total").increment(1);
            debug!(peer = %tcp_peer, "QUIC/HTTP3 handshake timed out");
            return;
        }
    };

    let quic = conn.clone();
    let mut h3_conn = match h3::server::builder().max_field_section_size(64 * 1024).build(h3_quinn::Connection::new(conn)).await {
        Ok(c) => c,
        Err(err) => {
            debug!(peer = %tcp_peer, error = %err, "HTTP/3 connection setup failed");
            return;
        }
    };

    let mut req_tasks = JoinSet::new();
    loop {
        while req_tasks.try_join_next().is_some() {}
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let (router_clone, quic_clone) = (router.clone(), quic.clone());
                req_tasks.spawn(async move {
                    handle_h3_request(resolver, tcp_peer, quic_clone, router_clone, header_read_timeout).await;
                });
            }
            Ok(None) => break,
            Err(err) => {
                debug!(peer = %tcp_peer, error = %err, "HTTP/3 accept stream ended");
                break;
            }
        }
    }
    // A request that waits for a quiet upstream does not notice by itself that the client is gone.
    let finished = async { while req_tasks.join_next().await.is_some() {} };
    tokio::select! { () = finished => {} _ = quic.closed() => {} }
}

async fn handle_h3_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    tcp_peer: std::net::IpAddr,
    quic: quinn::Connection,
    router: Router,
    header_read_timeout: Duration,
) {
    let Ok(Ok((req_head, stream))) =
        tokio::time::timeout(header_read_timeout, resolver.resolve_request()).await
    else {
        return;
    };
    metrics::counter!("haldir_http3_requests_total").increment(1);

    let (mut parts, ()) = req_head.into_parts();
    parts.version = Version::HTTP_3;
    if !parts.headers.contains_key(HOST)
        && let Some(auth) = parts.uri.authority()
        && let Ok(hv) = HeaderValue::from_str(auth.as_str())
    {
        parts.headers.insert(HOST, hv);
    }
    parts.extensions.insert(PeerInfo { tcp_peer, proxy_v2_ip: None });
    parts.extensions.insert(quic);

    let (mut send_stream, mut recv_stream) = stream.split();
    let req_body = if matches!(parts.method, Method::GET | Method::HEAD) {
        match tokio::time::timeout(header_read_timeout, recv_stream.recv_data()).await {
            Ok(Ok(None)) => Body::empty(),
            Ok(Ok(Some(mut first))) => {
                let first_bytes = first.copy_to_bytes(first.remaining());
                spawn_h3_body_stream(Some(first_bytes), recv_stream)
            }
            _ => return,
        }
    } else {
        spawn_h3_body_stream(None, recv_stream)
    };
    let axum_req = Request::from_parts(parts, req_body);

    let resp = match router.oneshot(axum_req).await {
        Ok(resp) => resp,
        Err(err) => match err {},
    };
    let (mut resp_parts, resp_body) = resp.into_parts();
    resp_parts.version = Version::HTTP_3;
    strip_h3_forbidden_headers(&mut resp_parts.headers);
    if let Err(err) = send_stream.send_response(Response::from_parts(resp_parts, ())).await {
        debug!(peer = %tcp_peer, error = %err, "HTTP/3 send_response failed");
        return;
    }

    let mut data_stream = resp_body.into_data_stream();
    while let Some(chunk_res) = data_stream.next().await {
        match chunk_res {
            Ok(bytes) if !bytes.is_empty() => {
                if send_stream.send_data(bytes).await.is_err() { return; }
            }
            Ok(_) => {}
            // Dropping the stream would end it cleanly, and the cut body would pass for a whole one.
            Err(err) => { warn!(peer = %tcp_peer, error = %err, "HTTP/3 response stream error"); send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR); return; }
        }
    }
    let _ = send_stream.finish().await;
}

fn spawn_h3_body_stream(
    first: Option<Bytes>,
    mut recv_stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
) -> Body {
    let (body_tx, body_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(H3_MAX_REQ_BODY_CHUNKS);
    tokio::spawn(async move {
        if let Some(bytes) = first && body_tx.send(Ok(bytes)).await.is_err() { return; }
        loop {
            match recv_stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    if body_tx.send(Ok(bytes)).await.is_err() { break; }
                }
                Ok(None) => break,
                Err(err) => { let _ = body_tx.send(Err(std::io::Error::other(err.to_string()))).await; break; }
            }
        }
    });
    Body::from_stream(ReceiverStream::new(body_rx))
}

fn strip_h3_forbidden_headers(headers: &mut axum::http::HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
    headers.remove(&HEADER_KEEP_ALIVE);
    headers.remove(&HEADER_PROXY_CONNECTION);
}
