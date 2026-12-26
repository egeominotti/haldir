use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{ActorKey, RouterLimits, RouterState, canonical_ip};
use haldir_enforce::BanVerdict;
use russh::server::Config as RusshServerConfig;
use russh::{MethodKind, MethodSet, SshId};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::auth_policy::{MAX_AUTH_TRIES, SshAuthPolicy};
use crate::config::{
    SshDeps, SshError, SshServerConfig, build_ssh_preferred, derive_ssh_env_canaries,
    now_unix_ms, register_ssh_env_canaries, ssh_env_aws_id,
};
use crate::handler::HaldirSshHandler;
use crate::host_key::load_or_generate_host_key;
use crate::persist::{SshReloadHandle, SshState, is_trusted_peer};
use crate::proxy_io::{PrefixedIo, read_proxy_v2_preamble};
use crate::session_limits::{SessionsPerIp, counted_client, login_grace_expired};
use crate::tarpit::serve_slow_banner_tarpit;

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const PRE_AUTH_CONN_HEADROOM: usize = 64;

/// Stateful post-quantum SSH honeypot and slow-banner tarpit listener.
pub struct HaldirSshServer {
    state: Arc<SshState>,
    russh_config: Arc<RusshServerConfig>,
    listener: StdTcpListener,
    local_addr: SocketAddr,
    proxy_v2_read_timeout: Duration,
    max_connections: usize,
}

impl HaldirSshServer {
    /// Validates configuration, loads or generates the persistent Ed25519 host key,
    /// registers SSH `.env`/`README.md` canaries, and binds the TCP listener.
    pub fn bind(cfg: SshServerConfig, deps: SshDeps) -> Result<Self, SshError> {
        cfg.policy
            .validate()
            .map_err(|err| SshError::InvalidConfig(err.to_string()))?;
        if cfg.max_sessions == 0 {
            return Err(SshError::InvalidConfig("max_sessions must be > 0".to_owned()));
        }
        if cfg.max_sessions_per_ip == 0 || cfg.login_grace.is_zero() {
            return Err(SshError::InvalidConfig("max_sessions_per_ip and login_grace must be > 0".to_owned()));
        }
        if cfg.tarpit_interval.is_zero() && cfg.tarpit_max_lines == 0 {
            return Err(SshError::InvalidConfig(
                "tarpit_interval must be > 0 when tarpit_max_lines == 0".to_owned(),
            ));
        }

        let host_key = load_or_generate_host_key(Path::new(&cfg.policy.ssh.host_key_path))?;

        let aws_id = ssh_env_aws_id(&deps.node_secret);
        let (canary_engine, env_canaries) = if deps.canary_engine.has_canary(aws_id) {
            let env_canaries = derive_ssh_env_canaries(&deps.canary_engine, &deps.node_secret);
            (Arc::clone(&deps.canary_engine), env_canaries)
        } else {
            let mut cloned = (*deps.canary_engine).clone();
            let env_canaries = register_ssh_env_canaries(&mut cloned, &deps.node_secret);
            if let Some(store) = deps.store.as_ref()
                && let Err(err) = store.save_canary(&env_canaries.aws_canary)
            {
                warn!(error = %err, "failed to persist newly registered SSH .env canary");
            }
            (Arc::new(cloned), env_canaries)
        };

        let methods = MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]);
        let russh_config = RusshServerConfig {
            server_id: SshId::Standard(Cow::Owned(cfg.policy.ssh.banner.clone())),
            methods,
            auth_rejection_time: cfg.auth_rejection_delay,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: vec![host_key],
            preferred: build_ssh_preferred(),
            inactivity_timeout: Some(Duration::from_secs(cfg.policy.ssh.max_session_duration_secs)),
            window_size: 256 * 1024,
            maximum_packet_size: 32 * 1024,
            channel_buffer_size: 16,
            max_auth_attempts: MAX_AUTH_TRIES as usize,
            nodelay: true,
            ..RusshServerConfig::default()
        };

        let listener = StdTcpListener::bind(&cfg.policy.ssh.listen_addr).map_err(|source| {
            SshError::Bind {
                addr: cfg.policy.ssh.listen_addr.clone(),
                source,
            }
        })?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let max_connections = cfg
            .max_connections
            .unwrap_or_else(|| {
                cfg.max_sessions
                    .saturating_add(cfg.policy.ssh.ssh_tarpit_permits)
                    .saturating_add(PRE_AUTH_CONN_HEADROOM)
            })
            .max(1);
        let router_limits = RouterLimits::for_config(&cfg.policy);
        let auth_policy = SshAuthPolicy::from_config(&cfg.policy.ssh, &deps.node_secret);
        let state = Arc::new(SshState {
            session_permits: Arc::new(Semaphore::new(cfg.max_sessions)),
            sessions_per_ip: SessionsPerIp::new(cfg.max_sessions_per_ip),
            login_grace: cfg.login_grace,
            tarpit_permits: Arc::new(Semaphore::new(cfg.policy.ssh.ssh_tarpit_permits)),
            policy: Arc::new(ArcSwap::from_pointee(cfg.policy)),
            auth_policy: Arc::new(ArcSwap::from_pointee(auth_policy)),
            ban_table: deps.ban_table,
            canary_engine: Arc::new(ArcSwap::new(canary_engine)),
            node_secret: deps.node_secret,
            env_canaries,
            store: deps.store,
            llm: deps.llm,
            router: Arc::new(Mutex::new(RouterState::new(router_limits))),
            actors: Arc::new(Mutex::new(HashMap::new())),
            auth_attempts: Arc::new(Mutex::new(HashMap::new())),
            vfs_locks: Mutex::new(HashMap::new()),
            tarpit_interval: cfg.tarpit_interval,
            tarpit_max_lines: cfg.tarpit_max_lines,
            estimated_llm_tokens: cfg.estimated_llm_tokens,
        });

        Ok(Self {
            state,
            russh_config: Arc::new(russh_config),
            listener,
            local_addr,
            proxy_v2_read_timeout: cfg.proxy_v2_read_timeout,
            max_connections,
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a lock-free [`SshReloadHandle`] for zero-downtime `SIGHUP` hot-reload.
    pub fn reload_handle(&self) -> SshReloadHandle {
        self.state.reload_handle()
    }

    /// Accepts SSH connections until `shutdown_rx` transitions to `true`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), SshError> {
        let listener = TcpListener::from_std(self.listener)?;
        let conn_permits = Arc::new(Semaphore::new(self.max_connections));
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
                            warn!(error = %err, "SSH TCP accept error");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };
                    while conns.try_join_next().is_some() {}
                    let Ok(conn_permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                        metrics::counter!("haldir_ssh_connections_shed_total").increment(1);
                        debug!(peer = %remote_addr, "SSH pre-auth connection cap reached; shedding connection");
                        drop(stream);
                        continue;
                    };
                    if let Err(err) = stream.set_nodelay(true) {
                        debug!(error = %err, "failed to set TCP_NODELAY on SSH socket");
                    }
                    let state = Arc::clone(&self.state);
                    let russh_cfg = Arc::clone(&self.russh_config);
                    let conn_shutdown = shutdown_rx.clone();
                    let proxy_timeout = self.proxy_v2_read_timeout;
                    conns.spawn(async move {
                        let _conn_permit = conn_permit;
                        handle_connection(
                            stream,
                            remote_addr,
                            state,
                            russh_cfg,
                            proxy_timeout,
                            conn_shutdown,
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
}

async fn handle_connection(
    mut stream: TcpStream,
    remote_addr: SocketAddr,
    state: Arc<SshState>,
    russh_cfg: Arc<RusshServerConfig>,
    proxy_v2_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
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

    let client_ip = proxy_v2_ip.map(canonical_ip).unwrap_or(tcp_peer);
    let actor_key = ActorKey::Ip(client_ip);
    let io = PrefixedIo::new(leftover, stream);

    let verdict = state.ban_table.check(&actor_key, None, now_unix_ms());
    if matches!(verdict, BanVerdict::Drop | BanVerdict::Tarpit) {
        serve_slow_banner_tarpit(io, state, shutdown_rx).await;
        return;
    }

    let counted = counted_client(tcp_peer, proxy_v2_ip.map(canonical_ip), &state.policy());
    let Some(_client_slot) = state.sessions_per_ip.try_acquire(counted) else {
        metrics::counter!("haldir_ssh_sessions_shed_total").increment(1);
        debug!(peer = %client_ip, "SSH per-address session cap reached; shedding connection");
        return;
    };
    let Ok(_permit) = state.session_permits.clone().try_acquire_owned() else {
        metrics::counter!("haldir_ssh_sessions_shed_total").increment(1);
        debug!(peer = %client_ip, "SSH session bulkhead full; shedding connection");
        return;
    };

    let authenticated = Arc::new(AtomicBool::new(false));
    let handler = HaldirSshHandler::new(actor_key, state.clone(), Arc::clone(&authenticated));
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

    if *shutdown_rx.borrow() {
        return;
    }

    tokio::select! {
        _ = tokio::time::timeout(max_duration, session_fut) => {}
        () = login_grace_expired(state.login_grace, &authenticated) => {
            debug!(peer = %client_ip, "no SSH login within the grace time; closing connection");
        }
        _ = shutdown_rx.changed() => {}
    }
}
