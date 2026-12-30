use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use haldir_core::{CanaryEngine, HaldirConfig, canonical_ip, ipv6_prefix_cidr_for_ip};
use haldir_enforce::BanTable;
use haldir_storage::SqliteStore;
use socket2::SockRef;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::closing::close;
use crate::elastic::handle_elastic_connection;
use crate::mysql::handle_mysql_connection;
use crate::persist::{
    DecoyCanarySet, DecoyReloadHandle, DecoyState, SERVICE_ELASTICSEARCH, SERVICE_MYSQL,
    SERVICE_POSTGRES, SERVICE_REDIS, ensure_decoy_canaries,
};
use crate::postgres::handle_postgres_connection;
use crate::redis::handle_redis_connection;

pub(crate) const MAX_LINE_BYTES: usize = 4096;
/// Answers that a client does not take wait in the system, which counts them towards the memory of the service.
const MAX_UNSENT_BYTES: usize = 48 * 1024;
/// A session ends after so many times the idle timeout, however often the client says something.
const SESSION_IDLE_TIMES: u32 = 32;
/// How a client begins that wants TLS, such as a browser on its way to an `https://` address.
pub(crate) const TLS_HANDSHAKE: [u8; 2] = [0x16, 0x03];
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Errors produced while configuring, binding, or running [`HaldirDecoyServer`].
#[derive(Debug, Error)]
pub enum DecoyError {
    #[error("invalid decoy server configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to bind {service} decoy listener `{addr}`: {source}")]
    Bind { service: &'static str, addr: String, #[source] source: std::io::Error },
    #[error("decoy listener i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Shared runtime dependencies injected into `haldir-decoy`.
pub struct DecoyDeps {
    pub ban_table: Arc<BanTable>,
    pub canary_engine: Arc<CanaryEngine>,
    pub store: Option<SqliteStore>,
    pub node_secret: [u8; 32],
}

#[derive(Clone, Copy)]
enum ServiceKind { Redis, Mysql, Postgres, Elasticsearch }

impl ServiceKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Redis => SERVICE_REDIS,
            Self::Mysql => SERVICE_MYSQL,
            Self::Postgres => SERVICE_POSTGRES,
            Self::Elasticsearch => SERVICE_ELASTICSEARCH,
        }
    }
}

/// Address that stands for a client in per-client state: the network address of its prefix when
/// `enforce.ipv6_prefix_ban_len` applies, else the address itself.
pub(crate) fn network_key(ip: IpAddr, policy: &HaldirConfig) -> IpAddr {
    ipv6_prefix_cidr_for_ip(ip, policy.enforce.ipv6_prefix_ban_len).map_or(ip, |net| net.network())
}

struct PerIpCounts {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIpCounts {
    fn new(max_per_ip: usize) -> Self {
        Self { max_per_ip: max_per_ip.max(1), counts: Mutex::new(HashMap::new()) }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpPermit> {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let current = guard.get(&ip).copied().unwrap_or(0);
        if current >= self.max_per_ip {
            return None;
        }
        guard.insert(ip, current.saturating_add(1));
        Some(PerIpPermit { tracker: Arc::clone(self), ip })
    }
}

struct PerIpPermit {
    tracker: Arc<PerIpCounts>,
    ip: IpAddr,
}

impl Drop for PerIpPermit {
    fn drop(&mut self) {
        let mut guard = self.tracker.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

/// Multi-protocol opt-in network deception listener server (Redis, MySQL, PostgreSQL, Elasticsearch).
pub struct HaldirDecoyServer {
    state: Arc<DecoyState>,
    redis_listener: Option<(StdTcpListener, SocketAddr)>,
    mysql_listener: Option<(StdTcpListener, SocketAddr)>,
    postgres_listener: Option<(StdTcpListener, SocketAddr)>,
    elastic_listener: Option<(StdTcpListener, SocketAddr)>,
}

impl HaldirDecoyServer {
    /// Validates configuration, binds every configured protocol listener (fail-closed),
    /// and ensures deterministic decoy service canaries are registered.
    pub fn bind(policy: HaldirConfig, deps: DecoyDeps) -> Result<Self, DecoyError> {
        policy.validate().map_err(|err| DecoyError::InvalidConfig(err.to_string()))?;
        let cfg = &policy.decoy_services;
        if cfg.redis_listen_addr.is_none()
            && cfg.mysql_listen_addr.is_none()
            && cfg.postgres_listen_addr.is_none()
            && cfg.elasticsearch_listen_addr.is_none()
        {
            return Err(DecoyError::InvalidConfig(
                "at least one decoy listener address must be configured".to_owned(),
            ));
        }

        let redis_listener = cfg.redis_listen_addr.as_deref()
            .map(|addr| bind_std_listener(SERVICE_REDIS, addr)).transpose()?;
        let mysql_listener = cfg.mysql_listen_addr.as_deref()
            .map(|addr| bind_std_listener(SERVICE_MYSQL, addr)).transpose()?;
        let postgres_listener = cfg.postgres_listen_addr.as_deref()
            .map(|addr| bind_std_listener(SERVICE_POSTGRES, addr)).transpose()?;
        let elastic_listener = cfg.elasticsearch_listen_addr.as_deref()
            .map(|addr| bind_std_listener(SERVICE_ELASTICSEARCH, addr)).transpose()?;

        let (canary_engine, canaries) =
            ensure_decoy_canaries(&deps.canary_engine, deps.store.as_ref(), &deps.node_secret);
        let state = Arc::new(DecoyState::new(
            Arc::new(policy), deps.ban_table, canary_engine, canaries, deps.store, deps.node_secret,
        ));
        Ok(Self { state, redis_listener, mysql_listener, postgres_listener, elastic_listener })
    }

    pub fn redis_addr(&self) -> Option<SocketAddr> { self.redis_listener.as_ref().map(|(_, a)| *a) }
    pub fn mysql_addr(&self) -> Option<SocketAddr> { self.mysql_listener.as_ref().map(|(_, a)| *a) }
    pub fn postgres_addr(&self) -> Option<SocketAddr> { self.postgres_listener.as_ref().map(|(_, a)| *a) }
    pub fn elasticsearch_addr(&self) -> Option<SocketAddr> {
        self.elastic_listener.as_ref().map(|(_, a)| *a)
    }
    pub fn canary_engine(&self) -> Arc<CanaryEngine> { self.state.canary_engine.load_full() }
    pub fn canaries(&self) -> &DecoyCanarySet { &self.state.canaries }
    pub fn reload_handle(&self) -> DecoyReloadHandle { self.state.reload_handle() }

    /// Runs all configured decoy TCP listeners concurrently until `shutdown_rx` becomes `true`.
    pub async fn serve(self, shutdown_rx: watch::Receiver<bool>) -> Result<(), DecoyError> {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        let (max_conns, max_per_ip, idle_secs) = {
            let p = self.state.policy();
            (p.decoy_services.max_connections, p.decoy_services.max_connections_per_ip, p.decoy_services.idle_timeout_secs)
        };
        let global_permits = Arc::new(Semaphore::new(max_conns.max(1)));
        let per_ip = Arc::new(PerIpCounts::new(max_per_ip.max(1)));
        let idle_timeout = Duration::from_secs(idle_secs.max(1));

        let mut listeners = Vec::with_capacity(4);
        if let Some((l, _)) = self.redis_listener { listeners.push((ServiceKind::Redis, TcpListener::from_std(l)?)); }
        if let Some((l, _)) = self.mysql_listener { listeners.push((ServiceKind::Mysql, TcpListener::from_std(l)?)); }
        if let Some((l, _)) = self.postgres_listener { listeners.push((ServiceKind::Postgres, TcpListener::from_std(l)?)); }
        if let Some((l, _)) = self.elastic_listener { listeners.push((ServiceKind::Elasticsearch, TcpListener::from_std(l)?)); }

        let mut listener_tasks = JoinSet::new();
        for (kind, listener) in listeners {
            let (state, global, per_ip_ref, rx) = (
                Arc::clone(&self.state), Arc::clone(&global_permits), Arc::clone(&per_ip), shutdown_rx.clone(),
            );
            listener_tasks.spawn(async move {
                run_listener(kind, listener, state, global, per_ip_ref, idle_timeout, rx).await;
            });
        }
        while listener_tasks.join_next().await.is_some() {}
        Ok(())
    }
}

fn bind_std_listener(service: &'static str, addr: &str) -> Result<(StdTcpListener, SocketAddr), DecoyError> {
    let listener = StdTcpListener::bind(addr).map_err(|source| DecoyError::Bind {
        service, addr: addr.to_owned(), source,
    })?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

async fn run_listener(
    kind: ServiceKind,
    listener: TcpListener,
    state: Arc<DecoyState>,
    global_permits: Arc<Semaphore>,
    per_ip: Arc<PerIpCounts>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();
    let service = kind.as_str();
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() { break; }
            }
            accepted = listener.accept() => {
                let (mut stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(service, error = %err, "decoy TCP accept error");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                while conns.try_join_next().is_some() {}
                let client_ip = canonical_ip(remote_addr.ip());

                let Ok(global_permit) = Arc::clone(&global_permits).try_acquire_owned() else {
                    metrics::counter!("haldir_decoy_connections_shed_total", "service" => service).increment(1);
                    debug!(service, client_ip = %client_ip, "decoy global connection cap reached; shedding");
                    drop(stream);
                    continue;
                };
                let Some(ip_permit) = per_ip.try_acquire(network_key(client_ip, &state.policy())) else {
                    metrics::counter!("haldir_decoy_connections_shed_total", "service" => service).increment(1);
                    debug!(service, client_ip = %client_ip, "decoy per-IP connection cap reached; shedding");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let _ = SockRef::from(&stream).set_send_buffer_size(MAX_UNSENT_BYTES);

                let (st, conn_rx) = (Arc::clone(&state), shutdown_rx.clone());
                conns.spawn(async move {
                    let (_g, _ip) = (global_permit, ip_permit);
                    let session = async {
                        match kind {
                            ServiceKind::Redis => handle_redis_connection(&mut stream, client_ip, st, idle_timeout, conn_rx).await,
                            ServiceKind::Mysql => handle_mysql_connection(&mut stream, client_ip, st, idle_timeout, conn_rx).await,
                            ServiceKind::Postgres => handle_postgres_connection(&mut stream, client_ip, st, idle_timeout, conn_rx).await,
                            ServiceKind::Elasticsearch => handle_elastic_connection(&mut stream, client_ip, st, idle_timeout, conn_rx).await,
                        }
                    };
                    let _ = tokio::time::timeout(idle_timeout.saturating_mul(SESSION_IDLE_TIMES), session).await;
                    close(stream).await;
                });
            }
        }
    }
    let _ = tokio::time::timeout(GRACEFUL_DRAIN_TIMEOUT, async {
        while conns.join_next().await.is_some() {}
    }).await;
    conns.abort_all();
}
