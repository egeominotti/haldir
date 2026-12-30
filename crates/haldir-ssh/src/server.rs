use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{Company, RouterLimits, RouterState, SshConfig};
use russh::keys::PrivateKey;
use russh::server::Config as RusshServerConfig;
use russh::{MethodKind, MethodSet, SshId};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::algorithms::build_ssh_preferred;
use crate::auth_policy::{MAX_AUTH_TRIES, SshAuthPolicy};
use crate::config::{SshDeps, SshError, SshServerConfig, register_ssh_env_canaries, ssh_env_aws_id};
use crate::connection::handle_connection;
use crate::host_key::{OtherHostKeys, load_or_generate_host_key};
use crate::persist::{SshReloadHandle, SshState};
use crate::session_limits::{HeldMemory, SessionsPerIp, prepare_socket};

const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const PRE_AUTH_CONN_HEADROOM: usize = 64;

/// What a connection is offered: the banner, the methods of its version, and these host keys.
fn russh_config(ssh: &SshConfig, auth_rejection_delay: Duration, keys: Vec<PrivateKey>) -> RusshServerConfig {
    RusshServerConfig {
        server_id: SshId::Standard(Cow::Owned(ssh.banner.clone())),
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
        auth_rejection_time: auth_rejection_delay,
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys,
        preferred: build_ssh_preferred(&ssh.banner),
        inactivity_timeout: Some(Duration::from_secs(ssh.max_session_duration_secs)),
        window_size: 256 * 1024,
        maximum_packet_size: 32 * 1024,
        channel_buffer_size: 16,
        max_auth_attempts: MAX_AUTH_TRIES as usize,
        nodelay: true,
        ..RusshServerConfig::default()
    }
}

/// Stateful post-quantum SSH honeypot and slow-banner tarpit listener.
pub struct HaldirSshServer {
    state: Arc<SshState>,
    russh_config: Arc<ArcSwap<RusshServerConfig>>,
    listener: StdTcpListener,
    local_addr: SocketAddr,
    proxy_v2_read_timeout: Duration,
    max_connections: usize,
}

impl HaldirSshServer {
    /// Validates configuration, loads or generates the persistent host keys,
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

        let host_key_path = Path::new(&cfg.policy.ssh.host_key_path);
        let host_key = load_or_generate_host_key(host_key_path)?;
        let others = OtherHostKeys::beside(host_key_path, &host_key.algorithm());
        let mut host_keys = others.at_once();
        host_keys.push(host_key);
        let ssh = cfg.policy.ssh.clone();
        let auth_rejection_delay = cfg.auth_rejection_delay;
        let offer = move |keys| Arc::new(russh_config(&ssh, auth_rejection_delay, keys));
        let russh_config = Arc::new(ArcSwap::new(offer(host_keys.clone())));

        let aws_id = ssh_env_aws_id(&deps.node_secret);
        // Older versions planted this key for everybody. Who still has it is recognised.
        let canary_engine = if deps.canary_engine.has_canary(aws_id) {
            Arc::clone(&deps.canary_engine)
        } else {
            let mut cloned = (*deps.canary_engine).clone();
            let env_canaries = register_ssh_env_canaries(&mut cloned, &deps.node_secret);
            if let Some(store) = deps.store.as_ref()
                && let Err(err) = store.save_canary(&env_canaries.aws_canary)
            {
                warn!(error = %err, "failed to persist newly registered SSH .env canary");
            }
            Arc::new(cloned)
        };

        let listener = StdTcpListener::bind(&cfg.policy.ssh.listen_addr).map_err(|source| {
            SshError::Bind {
                addr: cfg.policy.ssh.listen_addr.clone(),
                source,
            }
        })?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        if others.lacks_rsa() {
            // Connections before that see a server without an RSA key, once in the life of a node.
            let offered = Arc::clone(&russh_config);
            let make = move || {
                if let Some(rsa) = others.make_rsa() {
                    host_keys.push(rsa);
                    offered.store(offer(host_keys));
                }
            };
            if let Err(err) = std::thread::Builder::new().name("ssh-rsa-key".to_owned()).spawn(make) {
                warn!(error = %err, "SSH runs without an RSA host key until the next start");
            }
        }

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
            held_memory: HeldMemory::new(cfg.max_shared_bytes),
            sessions_per_ip: SessionsPerIp::new(cfg.max_sessions_per_ip),
            logins: Arc::default(),
            login_grace: cfg.login_grace,
            tarpit_permits: Arc::new(Semaphore::new(cfg.policy.ssh.ssh_tarpit_permits)),
            policy: Arc::new(ArcSwap::from_pointee(cfg.policy)),
            auth_policy: Arc::new(ArcSwap::from_pointee(auth_policy)),
            ban_table: deps.ban_table,
            canary_engine: Arc::new(ArcSwap::new(canary_engine)),
            node_secret: deps.node_secret,
            company: Arc::new(Company::of(&deps.node_secret)),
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
            russh_config,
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
                    prepare_socket(&stream);
                    let state = Arc::clone(&self.state);
                    let russh_cfg = self.russh_config.load_full();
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
