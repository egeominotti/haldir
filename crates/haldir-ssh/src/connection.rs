//! One accepted SSH connection, from the first byte until the system has forgotten it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use haldir_core::{ActorKey, canonical_ip};
use haldir_enforce::BanVerdict;
use russh::server::Config as RusshServerConfig;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::debug;

use crate::closing::close;
use crate::config::now_unix_ms;
use crate::handler::HaldirSshHandler;
use crate::persist::{SshState, is_trusted_peer};
use crate::proxy_io::{PrefixedIo, read_proxy_v2_preamble};
use crate::session_limits::{ClientSlot, counted_client, login_grace_expired};
use crate::tarpit::serve_slow_banner_tarpit;

pub(crate) async fn handle_connection(
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    state: Arc<SshState>,
    russh_cfg: Arc<RusshServerConfig>,
    proxy_v2_timeout: Duration,
    shutdown_rx: watch::Receiver<bool>,
) {
    let tcp_peer = canonical_ip(remote_addr.ip());
    let (proxy_v2_ip, leftover) = {
        let policy = state.policy();
        if policy.ssh.proxy_protocol_v2 && is_trusted_peer(tcp_peer, &policy) {
            drop(policy);
            match read_proxy_v2_preamble(&mut stream, proxy_v2_timeout).await {
                Ok(pair) => pair,
                Err(reason) => {
                    metrics::counter!("haldir_ssh_proxy_v2_rejected_total").increment(1);
                    debug!(peer = %tcp_peer, %reason, "rejected SSH PROXY protocol v2 preamble");
                    return;
                }
            }
        } else {
            (None, Vec::new())
        }
    };

    let proxied = proxy_v2_ip.map(canonical_ip);
    let (io, ended) = PrefixedIo::new(leftover, stream);
    let peer = SocketAddr::new(tcp_peer, remote_addr.port());
    let _held = serve_client(io, peer, proxied, state, russh_cfg, shutdown_rx).await;
    if let Ok(stream) = ended.await {
        close(stream).await;
    }
}

/// What counts a connection until it is over: the slot of its client, and a session or a tarpit permit.
type Held = (Option<ClientSlot>, Option<OwnedSemaphorePermit>);

async fn serve_client(
    mut io: PrefixedIo,
    peer: SocketAddr,
    proxied: Option<IpAddr>,
    state: Arc<SshState>,
    russh_cfg: Arc<RusshServerConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Held {
    let tcp_peer = peer.ip();
    let client_ip = proxied.unwrap_or(tcp_peer);
    let actor_key = ActorKey::Ip(client_ip);

    let verdict = state.ban_table.check(&actor_key, None, now_unix_ms());
    if matches!(verdict, BanVerdict::Drop | BanVerdict::Tarpit) {
        return (None, serve_slow_banner_tarpit(io, state, shutdown_rx).await);
    }

    let counted = counted_client(tcp_peer, proxied, &state.policy());
    let Some(client_slot) = state.sessions_per_ip.try_acquire(counted) else {
        metrics::counter!("haldir_ssh_sessions_shed_total").increment(1);
        debug!(peer = %client_ip, "SSH per-address session cap reached; shedding connection");
        return (None, None);
    };
    let Ok(permit) = state.session_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_ssh_sessions_shed_total").increment(1);
        debug!(peer = %client_ip, "SSH session bulkhead full; shedding connection");
        return (None, None);
    };

    let authenticated = Arc::new(AtomicBool::new(false));
    io.limit_before_login(Arc::clone(&authenticated));
    let handler = HaldirSshHandler::new(actor_key, peer.port(), counted.is_none(), state.clone(), Arc::clone(&authenticated));
    let max_duration = Duration::from_secs(state.policy().ssh.max_session_duration_secs);
    let session_fut = async {
        match russh::server::start_stream(russh_cfg, io, handler).await {
            Ok((_handle, session)) => {
                if let Err(err) = session.await {
                    debug!(peer = %client_ip, error = %err, "SSH session closed with error");
                }
            }
            Err(err) => {
                debug!(peer = %client_ip, error = %err, "SSH handshake failed");
            }
        }
    };

    let held = (Some(client_slot), Some(permit));
    if *shutdown_rx.borrow() {
        return held;
    }

    tokio::select! {
        _ = tokio::time::timeout(max_duration, session_fut) => {}
        () = login_grace_expired(state.login_grace, &authenticated) => {
            debug!(peer = %client_ip, "no SSH login within the grace time; closing connection");
            // Others need the slot more. The connection still counts towards all of them.
            return (None, None);
        }
        _ = shutdown_rx.changed() => {}
    }
    held
}
