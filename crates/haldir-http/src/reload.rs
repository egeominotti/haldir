use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haldir_core::{CanaryEngine, CognitiveTarpit, DeploymentMode, HaldirConfig};

use crate::camouflage_probe::spawn_camouflage_probe;
use crate::recon_bait::register_recon_and_mcp_canaries;
use crate::standalone::register_standalone_env_canary;
use crate::state::{CachedWebBait, HttpError, HttpState};
use crate::waf_bridge::register_exploit_trap_aws_canaries;

/// Summary of non-hot-reloadable HTTP/listener settings that changed during a reload.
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
    policy: Arc<ArcSwap<HaldirConfig>>,
    canary_engine: Arc<ArcSwap<CanaryEngine>>,
    cached_web_bait: Arc<ArcSwap<CachedWebBait>>,
    tarpit: Arc<ArcSwap<CognitiveTarpit>>,
    ingest_secret: Arc<ArcSwap<Option<Vec<u8>>>>,
    http_client: reqwest::Client,
    node_secret: [u8; 32],
}

impl fmt::Debug for HttpReloadHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_ingest = self.ingest_secret.load().is_some();
        f.debug_struct("HttpReloadHandle")
            .field("mode", &self.policy.load().mode)
            .field("has_ingest_secret", &has_ingest)
            .field("node_secret", &"<redacted>")
            .finish()
    }
}

impl HttpReloadHandle {
    pub(crate) fn from_state(state: &HttpState) -> Self {
        Self {
            policy: Arc::clone(&state.policy),
            canary_engine: Arc::clone(&state.canary_engine),
            cached_web_bait: Arc::clone(&state.cached_web_bait),
            tarpit: Arc::clone(&state.tarpit),
            ingest_secret: Arc::clone(&state.ingest_secret),
            http_client: state.http_client.clone(),
            node_secret: state.node_secret,
        }
    }

    /// Returns a snapshot of the currently active [`HaldirConfig`].
    pub fn current_policy(&self) -> Arc<HaldirConfig> {
        self.policy.load_full()
    }

    /// Validates `new_policy` and atomically swaps live policy, canary engine, cognitive tarpit,
    /// and ingest secret without restarting listeners or dropping active connections.
    ///
    /// Fails closed on invalid `new_policy`, leaving all running state untouched.
    pub fn apply(
        &self,
        new_policy: HaldirConfig,
        mut canary_engine: CanaryEngine,
        ingest_secret: Option<Vec<u8>>,
    ) -> Result<ReloadDiff, HttpError> {
        new_policy
            .validate()
            .map_err(|err| HttpError::InvalidConfig(err.to_string()))?;

        register_policy_canaries(&new_policy, &mut canary_engine, &self.node_secret);

        let new_web_bait = CachedWebBait::new(
            &self.node_secret,
            &canary_engine,
            &new_policy.http.allowed_origin,
        );
        let new_tarpit = Arc::new(CognitiveTarpit::with_template(
            self.node_secret,
            new_policy.http.allowed_origin.clone(),
            new_policy.http.maze_template,
        ));
        let prev = self.policy.load_full();
        let diff = compute_reload_diff(&prev, &new_policy);
        let new_policy_arc = Arc::new(new_policy);

        // Publish updated canary/bait/tarpit/secret snapshots before exposing the new policy.
        self.canary_engine.store(Arc::new(canary_engine));
        self.cached_web_bait.store(Arc::new(new_web_bait));
        self.tarpit.store(Arc::clone(&new_tarpit));
        self.ingest_secret.store(Arc::new(ingest_secret));
        self.policy.store(Arc::clone(&new_policy_arc));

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

/// Registers all deterministic static canaries implied by `policy` (standalone `/.env`,
/// SourceMap/MCP `AKIA` keys, and exploit-trap `AKIA` keys) while preserving prior revocations.
pub(crate) fn register_policy_canaries(
    policy: &HaldirConfig,
    engine: &mut CanaryEngine,
    node_secret: &[u8; 32],
) {
    let standalone_like = matches!(
        policy.mode,
        DeploymentMode::Standalone | DeploymentMode::ForwardAuth
    );
    if standalone_like {
        let _ = register_standalone_env_canary(engine, node_secret);
    }
    if standalone_like || policy.http.inject_web_canaries {
        register_recon_and_mcp_canaries(engine, node_secret);
    }
    if policy.http.exploit_traps {
        register_exploit_trap_aws_canaries(engine, node_secret);
    }
}

fn compute_reload_diff(prev: &HaldirConfig, next: &HaldirConfig) -> ReloadDiff {
    let mut restart_required = Vec::new();
    if prev.mode != next.mode {
        restart_required.push("mode");
    }
    if prev.http.enabled != next.http.enabled {
        restart_required.push("http.enabled");
    }
    if prev.http.listen_addr != next.http.listen_addr {
        restart_required.push("http.listen_addr");
    }
    if prev.http.admin_listen_addr != next.http.admin_listen_addr {
        restart_required.push("http.admin_listen_addr");
    }
    if prev.http.check_listen_addr != next.http.check_listen_addr {
        restart_required.push("http.check_listen_addr");
    }
    if prev.http.upstream_url != next.http.upstream_url {
        restart_required.push("http.upstream_url");
    }
    if prev.http.proxy_protocol_v2 != next.http.proxy_protocol_v2 {
        restart_required.push("http.proxy_protocol_v2");
    }
    if prev.http.tls_cert_path != next.http.tls_cert_path
        || prev.http.tls_key_path != next.http.tls_key_path
    {
        restart_required.push("http.tls");
    }
    if prev.http.inline_proxy_permits != next.http.inline_proxy_permits {
        restart_required.push("http.inline_proxy_permits");
    }
    if prev.http.tarpit_permits != next.http.tarpit_permits {
        restart_required.push("http.tarpit_permits");
    }
    ReloadDiff { restart_required }
}
