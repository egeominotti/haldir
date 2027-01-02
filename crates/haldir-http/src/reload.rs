use std::fmt;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use haldir_core::{ALL_EXPLOIT_TRAP_KINDS, CanaryEngine, CognitiveTarpit, Company, HaldirConfig};
use tokio_rustls::TlsAcceptor;

use crate::camouflage_probe::spawn_camouflage_probe;
use crate::peer_sync::load_peer_verify_keys;
use crate::persist::{deterministic_canary_id, now_unix_ms};
use crate::proxy_pool::RouteTable;
use crate::rate_guard::ShardedRateGuard;
use crate::state::{CachedWebBait, HttpConfigSnapshot, HttpError, HttpState};
use crate::tls::{load_peer_tls_acceptor, load_quic_server_config, load_tls_acceptor};
use crate::tls_sni::SniCertStore;

/// Non-hot-reloadable HTTP/listener settings in which the new configuration differs from the one
/// the server was started with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadDiff {
    pub restart_required: Vec<&'static str>,
}

impl ReloadDiff {
    /// Returns `true` if any changed HTTP/listener settings require a daemon restart.
    pub fn requires_restart(&self) -> bool {
        !self.restart_required.is_empty()
    }
}

/// Lock-free handle for zero-downtime hot-reload of [`HaldirHttpServer`](crate::HaldirHttpServer)
/// policy, canary engine, deterministic tarpit configuration, and webhook ingest secret.
#[derive(Clone)]
pub struct HttpReloadHandle {
    config: Arc<ArcSwap<HttpConfigSnapshot>>,
    /// What the running listeners were built from, however often the live policy changed since.
    startup: Arc<HaldirConfig>,
    tarpit: Arc<ArcSwap<CognitiveTarpit>>,
    tls_acceptor: Arc<ArcSwap<Option<TlsAcceptor>>>,
    peer_tls_acceptor: Arc<ArcSwap<Option<TlsAcceptor>>>,
    http3_endpoint: Arc<ArcSwap<Option<quinn::Endpoint>>>,
    route_table: Arc<ArcSwap<RouteTable>>,
    sni_certs: Arc<SniCertStore>,
    waf_rate_guard: Arc<ShardedRateGuard>,
    reload_mu: Arc<Mutex<()>>,
    http_client: reqwest::Client,
    node_secret: [u8; 32],
}

impl fmt::Debug for HttpReloadHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.config.load();
        let has_ingest = snap.ingest_secret.is_some();
        f.debug_struct("HttpReloadHandle")
            .field("mode", &snap.policy.mode)
            .field("has_ingest_secret", &has_ingest)
            .field("node_secret", &"<redacted>")
            .finish()
    }
}

impl HttpReloadHandle {
    pub(crate) fn from_state(state: &HttpState, startup: Arc<HaldirConfig>) -> Self {
        Self {
            config: Arc::clone(&state.config),
            startup,
            tarpit: Arc::clone(&state.tarpit),
            tls_acceptor: Arc::clone(&state.tls_acceptor),
            peer_tls_acceptor: Arc::clone(&state.peer_tls_acceptor),
            http3_endpoint: Arc::clone(&state.http3_endpoint),
            route_table: Arc::clone(&state.route_table),
            sni_certs: Arc::clone(&state.sni_certs),
            waf_rate_guard: Arc::clone(&state.waf_rate_guard),
            reload_mu: Arc::clone(&state.reload_mu),
            http_client: state.http_client.clone(),
            node_secret: state.node_secret,
        }
    }

    /// Returns a snapshot of the currently active [`HaldirConfig`].
    pub fn current_policy(&self) -> Arc<HaldirConfig> {
        Arc::clone(&self.config.load().policy)
    }

    /// Validates `new_policy` and atomically swaps live policy, canary engine, cognitive tarpit,
    /// and ingest secret without restarting listeners or dropping active connections.
    ///
    /// Fails closed on invalid `new_policy`, leaving all running state untouched.
    pub fn apply(
        &self,
        new_policy: HaldirConfig,
        canary_engine: CanaryEngine,
        ingest_secret: Option<Vec<u8>>,
    ) -> Result<ReloadDiff, HttpError> {
        let existing_peer = (*self.config.load().peer_secret).clone();
        self.apply_with_peer_secret(new_policy, canary_engine, ingest_secret, existing_peer)
    }

    /// Atomically swaps live policy, canary engine, tarpit, ingest secret, and peer-sync secret.
    pub fn apply_with_peer_secret(
        &self,
        new_policy: HaldirConfig,
        canary_engine: CanaryEngine,
        ingest_secret: Option<Vec<u8>>,
        peer_secret: Option<Vec<u8>>,
    ) -> Result<ReloadDiff, HttpError> {
        let existing_sentinel = (*self.config.load().sentinel_secret).clone();
        self.apply_with_all_secrets(
            new_policy,
            canary_engine,
            ingest_secret,
            peer_secret,
            existing_sentinel,
        )
    }

    /// Atomically swaps live policy, canary engine, tarpit, ingest, peer, and sentinel secrets.
    pub fn apply_with_all_secrets(
        &self,
        new_policy: HaldirConfig,
        canary_engine: CanaryEngine,
        ingest_secret: Option<Vec<u8>>,
        peer_secret: Option<Vec<u8>>,
        sentinel_secret: Option<Vec<u8>>,
    ) -> Result<ReloadDiff, HttpError> {
        let existing_feed = (*self.config.load().blocklist_feed_token).clone();
        self.apply_with_all_secrets_and_feed(
            new_policy, canary_engine, ingest_secret, peer_secret, sentinel_secret, existing_feed,
        )
    }

    /// Atomically swaps live policy, canary engine, tarpit, and all runtime secrets including the
    /// optional `blocklist_feed_token` and live `waf.rate_guard_max_tracked_ips` resize.
    pub fn apply_with_all_secrets_and_feed(
        &self,
        new_policy: HaldirConfig,
        mut canary_engine: CanaryEngine,
        ingest_secret: Option<Vec<u8>>,
        peer_secret: Option<Vec<u8>>,
        sentinel_secret: Option<Vec<u8>>,
        blocklist_feed_token: Option<Vec<u8>>,
    ) -> Result<ReloadDiff, HttpError> {
        new_policy
            .validate()
            .map_err(|err| HttpError::InvalidConfig(err.to_string()))?;

        // Fail-closed TLS certificate reload BEFORE swapping live policy or tarpit.
        let reloaded_tls = match (
            new_policy.http.tls_cert_path.as_deref(),
            new_policy.http.tls_key_path.as_deref(),
        ) {
            (Some(cert), Some(key)) => {
                let acc = load_tls_acceptor(cert.trim(), key.trim(), self.startup.http.enable_http2)?;
                let quic = if self.http3_endpoint.load().is_some() {
                    Some(load_quic_server_config(cert.trim(), key.trim())?)
                } else {
                    None
                };
                Some((acc, quic))
            }
            _ => None,
        };

        let reloaded_peer_tls = match (
            new_policy.http.peer_tls_cert_path.as_deref(),
            new_policy.http.peer_tls_key_path.as_deref(),
        ) {
            (Some(cert), Some(key)) => Some(load_peer_tls_acceptor(
                cert.trim(),
                key.trim(),
                new_policy.http.peer_tls_client_ca_path.as_deref(),
                &new_policy.http.peer_tls_revoked_serials,
            )?),
            _ => None,
        };

        let reloaded_routes = RouteTable::from_config(&new_policy)?;
        if new_policy.http.proxy.routes.iter().any(|r| r.tls_cert_path.is_some()) {
            self.sni_certs.load_from_policy(&new_policy)?;
        }
        let reloaded_peer_keys = load_peer_verify_keys(&new_policy.http.peer_ml_dsa_verify_keys)?;
        know_given_aws_keys(&mut canary_engine, &self.node_secret);

        let new_web_bait =
            CachedWebBait::new(&self.node_secret, &canary_engine, &new_policy.http);
        let new_tarpit = Arc::new(CognitiveTarpit::with_template(
            self.node_secret,
            new_policy.http.allowed_origin.clone(),
            new_policy.http.maze_template,
        ));
        let new_rate_cap = new_policy.waf.rate_guard_max_tracked_ips;
        let new_policy_arc = Arc::new(new_policy);
        let new_snapshot = Arc::new(HttpConfigSnapshot {
            policy: Arc::clone(&new_policy_arc),
            canary_engine: Arc::new(canary_engine),
            cached_web_bait: Arc::new(new_web_bait),
            ingest_secret: Arc::new(ingest_secret),
            peer_secret: Arc::new(peer_secret),
            sentinel_secret: Arc::new(sentinel_secret),
            blocklist_feed_token: Arc::new(blocklist_feed_token),
            peer_ml_dsa_verify_keys: Arc::new(reloaded_peer_keys),
        });

        let diff = {
            let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
            let diff = compute_reload_diff(&self.startup, &new_policy_arc);
            if let Some((new_acc, new_quic)) = reloaded_tls && self.tls_acceptor.load().is_some() {
                self.tls_acceptor.store(Arc::new(Some(new_acc)));
                if let (Some(q_cfg), Some(ep)) = (new_quic, &**self.http3_endpoint.load()) {
                    ep.set_server_config(Some(q_cfg));
                }
            }
            if let Some(new_peer_acc) = reloaded_peer_tls && self.peer_tls_acceptor.load().is_some() {
                self.peer_tls_acceptor.store(Arc::new(Some(new_peer_acc)));
            }
            self.route_table.store(Arc::new(reloaded_routes));
            self.waf_rate_guard.set_max_tracked_ips(new_rate_cap, now_unix_ms());
            self.tarpit.store(Arc::clone(&new_tarpit));
            self.config.store(new_snapshot);
            diff
        };

        spawn_camouflage_probe(
            self.http_client.clone(),
            new_policy_arc,
            self.node_secret,
            Arc::clone(&self.tarpit),
            new_tarpit,
        );

        Ok(diff)
    }
}

/// Names of the AWS keys that versions up to 0.3.18 gave to everybody, each kept only in memory: `/.env`, source maps, MCP and
/// `/internal/config`. Another one belonged to each kind of exploit.
const OLD_AWS_KEYS: [&str; 4] = ["standalone-env", "recon-sourcemap", "mcp-stateful", "internal-api-config"];

/// Makes `engine` know every AWS key that a decoy of this node gives away or ever gave away: it sets the invented account, which
/// tells those of today, and registers the old ones. A key that is revoked stays so.
pub fn know_given_aws_keys(engine: &mut CanaryEngine, node_secret: &[u8; 32]) {
    engine.set_aws_account(Company::of(node_secret).account);
    let of_exploits = ALL_EXPLOIT_TRAP_KINDS.iter().map(|kind| ("exploit-trap-aws", kind.as_str()));
    for (domain, name) in OLD_AWS_KEYS.map(|domain| (domain, "aws")).into_iter().chain(of_exploits) {
        let id = deterministic_canary_id(node_secret, domain, name);
        if !engine.has_canary(id) { engine.register_static(engine.mint_aws_keypair(id)); }
    }
}

fn compute_reload_diff(prev: &HaldirConfig, next: &HaldirConfig) -> ReloadDiff {
    let mut restart_required = Vec::new();
    if prev.mode != next.mode { restart_required.push("mode"); }
    if prev.http.enabled != next.http.enabled { restart_required.push("http.enabled"); }
    if prev.http.listen_addr != next.http.listen_addr { restart_required.push("http.listen_addr"); }
    if prev.http.admin_listen_addr != next.http.admin_listen_addr { restart_required.push("http.admin_listen_addr"); }
    if prev.http.check_listen_addr != next.http.check_listen_addr { restart_required.push("http.check_listen_addr"); }
    if prev.http.check_unix_socket != next.http.check_unix_socket { restart_required.push("http.check_unix_socket"); }
    if prev.http.peer_listen_addr != next.http.peer_listen_addr { restart_required.push("http.peer_listen_addr"); }
    if prev.http.upstream_url != next.http.upstream_url { restart_required.push("http.upstream_url"); }
    if prev.http.proxy_protocol_v2 != next.http.proxy_protocol_v2 { restart_required.push("http.proxy_protocol_v2"); }
    if prev.http.max_connections_per_ip != next.http.max_connections_per_ip { restart_required.push("http.max_connections_per_ip"); }
    if prev.http.enable_http2 != next.http.enable_http2 { restart_required.push("http.enable_http2"); }
    if prev.http.tls_cert_path.is_some() != next.http.tls_cert_path.is_some() { restart_required.push("http.tls_enabled"); }
    if prev.http.peer_tls_cert_path.is_some() != next.http.peer_tls_cert_path.is_some() { restart_required.push("http.peer_tls_enabled"); }
    if prev.http.enable_http3 != next.http.enable_http3 || prev.http.http3_listen_addr != next.http.http3_listen_addr { restart_required.push("http.http3"); }
    if prev.http.inline_proxy_permits != next.http.inline_proxy_permits { restart_required.push("http.inline_proxy_permits"); }
    if prev.http.tarpit_permits != next.http.tarpit_permits { restart_required.push("http.tarpit_permits"); }
    if prev.sentinel.enabled != next.sentinel.enabled { restart_required.push("sentinel.enabled"); }
    if prev.sentinel.socket_path != next.sentinel.socket_path { restart_required.push("sentinel.socket_path"); }
    if prev.sentinel.secret_env != next.sentinel.secret_env { restart_required.push("sentinel.secret_env"); }
    if prev.sentinel.queue_capacity != next.sentinel.queue_capacity { restart_required.push("sentinel.queue_capacity"); }
    if prev.observability.behavior_kv_path != next.observability.behavior_kv_path
        || prev.observability.behavior_kv_max_bytes != next.observability.behavior_kv_max_bytes
        || prev.observability.behavior_kv_max_backups != next.observability.behavior_kv_max_backups
        || prev.observability.behavior_kv_queue_capacity != next.observability.behavior_kv_queue_capacity
    {
        restart_required.push("observability.behavior_kv");
    }
    ReloadDiff { restart_required }
}
