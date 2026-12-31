use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use haldir_core::{ActorKey, canonical_ip};
use haldir_enforce::BanVerdict;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::debug;

use crate::begin::Begin;
use crate::buffers::http3_connections_within;
use crate::conn::AcceptOptions;
use crate::context::{client_net, is_trusted_peer};
use crate::effort::{KEEPS_SEAT, in_turn, who_pays};
use crate::http_guards::PerIpConnLimiter;
use crate::memory_room::Ceiling;
use crate::http3_request::Http3Conn;
use crate::line::Line;
use crate::persist::now_unix_ms;
use crate::quic_entrance::QuicEntrance;
use crate::quic_recv::LONGEST_HEAD;
use crate::quic_streams::{Connection, var_int};
use crate::quic_waiting::Waiting;
use crate::quic_window::{QuicReceiveWindow, QuicSendWindow};
use crate::room::network;
use crate::sending::SendRoom;
use crate::state::{HttpError, HttpState};

const H3_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const H3_CLOSE_TIMEOUT: Duration = Duration::from_millis(200);

pub(crate) struct BoundHttp3 {
    pub(crate) socket: StdUdpSocket,
    pub(crate) server_config: quinn::ServerConfig,
    pub(crate) local_addr: SocketAddr,
    /// Beside those over TCP.
    max_connections: usize,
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
    memory_limit: Option<u64>,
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
        max_connections: http3_connections_within(memory_limit),
    })
}

/// Runs the HTTP/3 over QUIC (`h3` + `quinn` + `aws-lc-rs`) server loop until `shutdown_rx`,
/// publishing the live `quinn::Endpoint` into `state.http3_endpoint` for zero-downtime `SIGHUP`
/// certificate rotation.
pub(crate) async fn serve_http3(
    bound: BoundHttp3,
    router: Router,
    state: HttpState,
    opts: AcceptOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HttpError> {
    let entrance = QuicEntrance::open()?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(bound.server_config),
        bound.socket,
        entrance.runtime(),
    )?;
    state.http3_endpoint.store(Arc::new(Some(endpoint.clone())));

    let max_connections = opts.max_connections.min(bound.max_connections).max(1);
    // There may be so few that two addresses could take them all.
    let max_per_ip = opts.max_connections_per_ip.map(|limit| limit.min((max_connections / 8).max(4)));
    let conn_permits = Arc::new(Semaphore::new(max_connections));
    let mut ceiling = Ceiling::new(opts.few_connections.clamp(1, max_connections), max_connections, state.memory.clone());
    let per_ip_limiter = Arc::new(PerIpConnLimiter::new());
    let (mut conns, send_room, begin) = (JoinSet::new(), state.send_room.clone(), state.begin.clone());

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
                    let client = client_net(&state.policy(), tcp_peer);
                    // Whoever is refused goes on over TCP.
                    if !bypass && begin.effort.owes(network(client)) {
                        metrics::counter!("haldir_http_connections_shed_total").increment(1);
                        incoming.refuse();
                        continue;
                    }
                    let (taken, places) = (max_connections - conn_permits.available_permits(), ceiling.now());
                    // Anybody can write any sender on a packet. This asks whether it is there, which costs a visitor one round trip.
                    if taken >= places / 2 && !incoming.remote_address_validated() {
                        let _ = incoming.retry();
                        continue;
                    }
                    let per_ip_guard = if !bypass && let Some(limit) = max_per_ip {
                        let Some(g) = per_ip_limiter.try_acquire(client, limit) else {
                            metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                            incoming.refuse();
                            continue;
                        };
                        Some(g)
                    } else {
                        None
                    };
                    let Some(conn_permit) = (taken < places).then(|| Arc::clone(&conn_permits).try_acquire_owned().ok()).flatten() else {
                        metrics::counter!("haldir_http_connections_shed_total").increment(1);
                        drop(per_ip_guard);
                        incoming.refuse();
                        continue;
                    };

                    let (router, begin, room, shutdown) = (router.clone(), begin.clone(), send_room.clone(), shutdown_rx.clone());
                    let account = (!bypass).then(|| begin.effort.account(network(client)));
                    conns.spawn(async move {
                        let _conn_permit = conn_permit;
                        let _per_ip_guard = per_ip_guard;
                        // Until then its packets are not counted. Dropping it refuses it.
                        let accepted = tokio::time::timeout(KEEPS_SEAT, in_turn(account.clone(), async move { incoming.accept() })).await;
                        let Ok(accepted) = accepted else { return metrics::counter!("haldir_http_connections_shed_total").increment(1) };
                        in_turn(account, handle_quic_connection(accepted, tcp_peer, (router, begin), opts, room, shutdown)).await;
                    });
                }
            }
        }
    }

    state.http3_endpoint.store(Arc::new(None));
    let _ = tokio::time::timeout(H3_GRACEFUL_DRAIN_TIMEOUT, async {
        loop {
            tokio::select! {
                ended = conns.join_next() => if ended.is_none() { break; },
                // Without an answer a new client would try for seconds.
                Some(incoming) = endpoint.accept() => incoming.refuse(),
            }
        }
    })
    .await;
    endpoint.close(0u32.into(), b"shutdown");
    conns.abort_all();
    let _ = tokio::time::timeout(H3_CLOSE_TIMEOUT, endpoint.wait_idle()).await;
    Ok(())
}

async fn handle_quic_connection(
    accepted: Result<quinn::Connecting, quinn::ConnectionError>,
    tcp_peer: std::net::IpAddr,
    (router, begin): (Router, Begin),
    opts: AcceptOptions,
    send_room: SendRoom,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn = match tokio::time::timeout(Duration::from_secs(5), async { accepted?.await }).await {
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

    let receive = Arc::new(QuicReceiveWindow::new(conn.clone(), begin.windows.clone(), network(tcp_peer)));
    let waiting = Waiting::new(conn.clone(), Arc::clone(&receive), begin.windows.clone(), network(tcp_peer));
    let (streams, mut clients) = Connection::new(conn.clone(), waiting, begin.requests.clone(), network(tcp_peer));
    let (quic, line, window) = (conn.clone(), Line::default(), Arc::new(QuicSendWindow::new(conn.clone(), send_room)));
    let mut stopping = pin!(async { let _ = shutdown_rx.wait_for(|stop| *stop).await; });
    let mut builder = h3::server::builder();
    builder.max_field_section_size(LONGEST_HEAD as u64);
    let mut h3_conn = tokio::select! {
        built = tokio::time::timeout(opts.header_read_timeout, builder.build(streams)) => match built {
            Ok(Ok(c)) => c,
            Ok(Err(err)) => {
                debug!(peer = %tcp_peer, error = %err, "HTTP/3 connection setup failed");
                return;
            }
            Err(_) => {
                debug!(peer = %tcp_peer, "HTTP/3 connection setup timed out");
                quic.close(var_int(h3::error::Code::H3_NO_ERROR.value()), b"setup timeout");
                return;
            }
        },
        () = &mut stopping => {
            quic.close(var_int(h3::error::Code::H3_NO_ERROR.value()), b"shutdown");
            return;
        }
    };

    let this = Http3Conn { tcp_peer, quic: quic.clone(), line, window: Arc::clone(&window), receive, router, begin, header_read_timeout: opts.header_read_timeout };
    let (mut req_tasks, mut sent) = (JoinSet::new(), 0);
    loop {
        let accepted = tokio::select! {
            accepted = tokio::time::timeout(opts.idle_timeout, h3_conn.accept()) => accepted,
            () = window.unused() => continue,
            () = &mut stopping => {
                // Names the request after the last one accepted, so that the client can send that
                // one and later ones again elsewhere, but not those that the app may have got.
                let _ = h3_conn.shutdown(1).await;
                break;
            }
        };
        while req_tasks.try_join_next().is_some() {}
        match accepted {
            Ok(Ok(Some(resolver))) => {
                let Some(client) = clients.of(resolver.frame_stream.id()) else { break };
                req_tasks.spawn(in_turn(who_pays(), this.clone().handle(resolver, client)));
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => {
                debug!(peer = %tcp_peer, error = %err, "HTTP/3 accept stream ended");
                break;
            }
            Err(_) => {
                // The end of an answer can be on its way to a slow client long after its task is done.
                let sent_before = std::mem::replace(&mut sent, quic.stats().frame_tx.stream);
                if req_tasks.is_empty() && sent == sent_before { break; }
            }
        }
    }
    // A request that waits for a quiet upstream does not notice by itself that the client is gone.
    let finished = async {
        while req_tasks.join_next().await.is_some() {}
        until_sent(&quic).await;
    };
    tokio::select! { () = finished => {} _ = quic.closed() => {} }
}

/// Completes when no response data leaves any more. QUIC takes megabytes at once and sends them as
/// fast as the client takes them, and what is left when the connection is dropped never arrives.
async fn until_sent(quic: &quinn::Connection) {
    let mut sent = quic.stats().frame_tx.stream;
    loop {
        tokio::time::sleep((quic.rtt() * 3).max(Duration::from_millis(100))).await;
        let sent_before = std::mem::replace(&mut sent, quic.stats().frame_tx.stream);
        if sent == sent_before { return; }
    }
}

#[cfg(test)]
#[path = "http3_tests.rs"]
mod tests;
