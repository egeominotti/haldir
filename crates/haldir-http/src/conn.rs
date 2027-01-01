use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router;
use haldir_core::{ActorKey, canonical_ip, parse_tls_client_hello_ja4};
use haldir_enforce::BanVerdict;
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use tracing::{debug, warn};

pub(crate) use crate::accept_options::AcceptOptions;
pub(crate) use crate::accept_queue::bind_std_listener;
use crate::accept_queue::AcceptQueue;
use crate::buffers::TLS_UNSENT;
use crate::context::{client_net, is_trusted_peer};
use crate::effort::{Seat, in_turn_on};
use crate::http_conn::{ConnGuards, says_something, serve_http_conn};
use crate::http_guards::PerIpConnLimiter;
use crate::leaving::LeavingRoom;
use crate::places::{Ending, Places, Taken};
use crate::peer_guard::{is_peer_address_allowed, with_client_cert};
use crate::persist::now_unix_ms;
use crate::proxy_io::PrefixedIo;
use crate::proxy_v2::named_by;
use crate::memory_room::{Ceiling, Seats};
use crate::lobby::{AT_ONCE, Lobby, ONE_ROUND_TRIP, TIME_TO_ASK};
use crate::room::network;
use crate::sending::SendWindow;
use crate::state::{HttpError, HttpState, PeerInfo};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Those who are waiting inside go on meanwhile.
async fn accept_from(listener: &TcpListener, pause_until: Instant) -> std::io::Result<(TcpStream, SocketAddr)> {
    if Instant::now() < pause_until { tokio::time::sleep_until(pause_until).await; }
    listener.accept().await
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
    let leaving_room = LeavingRoom::beside(opts.max_connections);
    let per_ip_limiter = Arc::new(PerIpConnLimiter::new());
    let seats = Places::default();
    // Not the listeners inside, which have no limit for one address either.
    let metered = opts.max_connections_per_ip.is_some();
    let ceiling = Ceiling::new(opts.few_connections.max(1), opts.max_connections.max(1), state.memory.clone());
    let mut lobby = Lobby::new(Seats::new(Arc::clone(&conn_permits), ceiling), seats.clone());
    let (mut conns, mut pause_until, mut queue, (drain_tx, mut drain_rx)) = (JoinSet::new(), Instant::now(), AcceptQueue::default(), mpsc::channel::<()>(1));
    if *shutdown_rx.borrow() {
        return Ok(());
    }
    loop {
        queue.follow(&listener, lobby.is_full());
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = accept_from(&listener, pause_until), if lobby.has_room() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    // Somebody had connected, and was gone again. On macOS a hundred of these a second kept all others out.
                    Err(err) if matches!(err.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::InvalidInput) => continue,
                    Err(err) => {
                        warn!(error = %err, "TCP accept error");
                        pause_until = Instant::now() + ACCEPT_ERROR_BACKOFF;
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
                    let Some(guard) = per_ip_limiter.try_acquire(client_net(&state.policy(), tcp_peer), limit) else {
                        metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                        debug!(peer = %tcp_peer, limit, "per-IP TCP connection cap reached; shedding connection");
                        drop(stream);
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };
                // A front proxy keeps connections for later, and a reset would cost it a request.
                let client = (!bypass_peer_guards).then(|| client_net(&state.policy(), tcp_peer));
                if metered && conn_permits.available_permits() == 0 && client.is_some_and(|client| state.begin.effort.owes(network(client))) {
                    metrics::counter!("haldir_http_connections_shed_total").increment(1);
                    continue;
                }
                lobby.enter(client, (stream, remote_addr, per_ip_guard));
            }
            next = lobby.next() => {
                let Some((conn_permit, client, (mut stream, remote_addr, per_ip_guard))) = next else { continue };
                if let Err(err) = stream.set_nodelay(true).and_then(|()| enable_keepalive(&stream)) {
                    debug!(error = %err, "failed to set TCP_NODELAY or SO_KEEPALIVE");
                }
                let open = opts.max_connections.saturating_sub(conn_permits.available_permits());
                let opts = AcceptOptions { protocol_window: opts.windows.of_one(open), ..opts };
                let router_clone = router.clone();
                let state_clone = state.clone();
                let tls_clone = tls_acceptor.clone();
                let per_ip_clone = Arc::clone(&per_ip_limiter);
                let shutdown_clone = shutdown_rx.clone();
                let (seats, seats_left, leaving_room, ending) = (seats.clone(), Arc::clone(&conn_permits), leaving_room.clone(), Ending::default());
                let drain = drain_tx.clone();
                // Before the next one is chosen, which depends on who has a seat.
                let seat = client.map(|client| seats.take(Some(client), ending.clone()));
                conns.spawn(async move {
                    let guards = Arc::new(ConnGuards::new(conn_permit, per_ip_guard, drain));
                    let peer = canonical_ip(remote_addr.ip());
                    let named = if opts.proxy_v2_enabled && is_trusted_peer(peer, &state_clone) {
                        let Some(named) = named_by(peer, &mut stream, opts.proxy_v2_timeout).await else { return };
                        named
                    } else { (None, Vec::new()) };
                    // Each connection of such a proxy belongs to one client, and makes way like its own would.
                    let stranger = |ip: &IpAddr| !is_trusted_peer(*ip, &state_clone) && !state_clone.policy().is_allowlisted(*ip);
                    let client = named.0.map(canonical_ip).filter(stranger).map(|ip| client_net(&state_clone.policy(), ip)).or(client);
                    let seat = seat.unwrap_or_else(|| if client.is_none() { Places::default() } else { seats }.take(client, ending.clone()));
                    seat.ask_within(TIME_TO_ASK);
                    let place = seat.place();
                    let account = client.filter(|_| metered).map(|client| state_clone.begin.effort.account(network(client)));
                    let on = Seat { all: seats_left, ending: ending.clone() };
                    let mut served = pin!(in_turn_on(on, account, handle_connection(
                        stream, remote_addr, named, router_clone, state_clone, tls_clone, per_ip_clone, opts, seat, Arc::clone(&guards), shutdown_clone,
                    )));
                    tokio::select! {
                        () = served.as_mut() => return,
                        () = ending.wait() => { guards.release_seat_permit(); return; }
                        () = place.leaving().wait() => {}
                    }
                    guards.release_seat_permit();
                    leaving_room.see_off(served.as_mut(), &place).await;
                });
            }
        }
    }

    // Refuses new connections, so that a front proxy sends their requests to the app at once.
    drop((listener, lobby, drain_tx));
    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
        let _ = drain_rx.recv().await;
    })
    .await;
    conns.abort_all();
    Ok(())
}

/// Lets the kernel end a quiet connection about two minutes after the other end vanished. A phone that
/// loses its network says nothing, and while nothing is sent to it, nobody else would notice.
pub(crate) fn enable_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let probes = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15))
        .with_retries(4);
    SockRef::from(stream).set_tcp_keepalive(&probes)
}

async fn peek_tls_ja4(stream: &TcpStream, leftover: &[u8]) -> Option<[u8; 36]> {
    if !leftover.is_empty() { return parse_tls_client_hello_ja4(leftover); }
    let mut buf = [0u8; 4096];
    let n = stream.peek(&mut buf).await.ok()?;
    parse_tls_client_hello_ja4(buf.get(..n)?)
}

/// A client that only begins with TLS counts as one that says nothing, until its first message is complete.
async fn accept_tls(acceptor: &TlsAcceptor, io: PrefixedIo, seat: &Taken) -> std::io::Result<TlsStream<PrefixedIo>> {
    let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await?;
    seat.go_on_within(TIME_TO_ASK, ONE_ROUND_TRIP);
    hello.into_stream_with(Arc::clone(acceptor.config()), |tls| tls.set_buffer_limit(Some(TLS_UNSENT))).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: TcpStream,
    remote_addr: SocketAddr,
    (proxy_v2_ip, leftover): (Option<IpAddr>, Vec<u8>),
    router: Router,
    state: HttpState,
    tls_acceptor: Option<Arc<ArcSwap<Option<TlsAcceptor>>>>,
    per_ip_limiter: Arc<PerIpConnLimiter>,
    opts: AcceptOptions,
    seat: Taken,
    guards: Arc<ConnGuards>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let tcp_peer = canonical_ip(remote_addr.ip());
    if let Some(ip) = proxy_v2_ip {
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
                let Some(guard) = per_ip_limiter.try_acquire(client_net(&state.policy(), eff_ip), limit) else {
                    metrics::counter!("haldir_http_connections_shed_per_ip_total").increment(1);
                    debug!(
                        peer = %eff_ip,
                        limit,
                        "per-IP PROXY v2 connection cap reached; shedding connection"
                    );
                    return;
                };
                guards.set_pv2_guard(guard);
            }
        }
    }

    let mut peer_info = PeerInfo::new(tcp_peer, proxy_v2_ip);
    let active_tls = tls_acceptor.as_ref().and_then(|slot| (**slot.load()).clone());
    if active_tls.is_some() {
        if leftover.is_empty() {
            seat.go_on_within(TIME_TO_ASK, AT_ONCE);
            if !tokio::time::timeout(opts.tls_handshake_timeout, says_something(&stream)).await.unwrap_or(false) {
                metrics::counter!("haldir_http_tls_handshake_errors_total").increment(1);
                debug!(peer = %tcp_peer, "TLS 1.3 handshake never began");
                return;
            }
            seat.next_step();
        }
        peer_info.tls_ja4 = peek_tls_ja4(&stream, &leftover).await;
    }
    let io = PrefixedIo::new(leftover, stream, opts.unread_timeout, state.fast_uploads.clone(), SendWindow::new(state.send_room.clone(), seat.place()));
    if let Some(acceptor) = active_tls {
        let tls_stream = match tokio::time::timeout(opts.tls_handshake_timeout, accept_tls(&acceptor, io, &seat)).await {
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
        seat.go_on_within(TIME_TO_ASK, ONE_ROUND_TRIP);
        let router = if opts.enforce_peer_allowlist {
            with_client_cert(router, tls_stream.get_ref().1.peer_certificates())
        } else {
            router
        };
        serve_http_conn(tls_stream, true, peer_info, (router, state.begin.clone()), opts, (seat, guards), shutdown_rx).await;
    } else {
        serve_http_conn(io, false, peer_info, (router, state.begin.clone()), opts, (seat, guards), shutdown_rx).await;
    }
}
