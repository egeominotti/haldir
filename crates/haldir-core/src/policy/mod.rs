use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::actor::{canonical_ip, canonical_net};

mod beacon;
mod decoy;
mod detection;
mod enforce;
mod notices;
mod observability;
mod proxy;
mod runtime;
mod sentinel;
mod ssh_storage;
mod surfaces;
mod surfaces_validate;
mod waf;

pub use beacon::BeaconConfig;
pub use decoy::DecoyServicesConfig;
pub use detection::{CanaryConfig, ClassifierConfig, MAX_OFFENSE_DECAY_SECS, TetragonConfig};
pub use enforce::{EnforceConfig, MAX_PEER_URLS};
pub use observability::ObservabilityConfig;
pub use proxy::{
    AcmeConfig, DEFAULT_ACME_DIRECTORY_URL, DEFAULT_ACME_STORAGE_DIR, MAX_PROXY_ROUTES,
    MAX_UPSTREAMS_PER_ROUTE, ProxyConfig, ProxyRouteConfig, match_proxy_route_index,
    normalize_vhost,
};
pub use runtime::{LlmConfig, RouterConfig};
pub use sentinel::{SentinelConfig, SentinelMode};
pub use ssh_storage::{SshConfig, StorageConfig};
pub use surfaces::{CLIENT_IP_HEADERS, HttpConfig};
pub use waf::{
    DEFAULT_RESPONSE_DLP_MAX_BYTES, DEFAULT_WAF_INSPECT_POST_BODY_BYTES,
    DEFAULT_WAF_RATE_GUARD_MAX_TRACKED_IPS, DEFAULT_WAF_RATE_LIMIT_RPM,
    DEFAULT_WAF_SCRIPT_PROBE_THRESHOLD, HARD_MAX_WAF_RATE_GUARD_MAX_TRACKED_IPS,
    MAX_RESPONSE_DLP_MAX_BYTES, MAX_WAF_INSPECT_POST_BODY_BYTES, MAX_WAF_SCRIPT_PROBE_THRESHOLD,
    MIN_WAF_RATE_GUARD_MAX_TRACKED_IPS, WafConfig, WafMode,
};

/// Deployment operating mode for Haldir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    Standalone,
    Inline,
    ForwardAuth,
}

impl DeploymentMode {
    /// Returns the canonical snake_case identifier for this deployment mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Inline => "inline",
            Self::ForwardAuth => "forward_auth",
        }
    }
}

/// Sink behavior when an actor already classified as `AiAgent` trips a hard canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedAiSink {
    Drop,
    #[default]
    Tarpit,
}

/// OS firewall backend used by `haldir-enforce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBackend {
    #[default]
    None,
    Nftables,
    Pf,
}

/// Structured log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Pretty,
}

/// Errors returned when parsing or validating [`HaldirConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(String),
    #[error("invalid configuration value for `{field}`: {reason}")]
    InvalidValue { field: &'static str, reason: &'static str },
}

fn default_trusted_proxies() -> Vec<IpNet> {
    let mut proxies = Vec::with_capacity(2);
    if let Ok(v4) = Ipv4Net::new(Ipv4Addr::LOCALHOST, 8) {
        proxies.push(IpNet::V4(v4));
    }
    if let Ok(v6) = Ipv6Net::new(Ipv6Addr::LOCALHOST, 128) {
        proxies.push(IpNet::V6(v6));
    }
    proxies
}

fn default_inline_decision_timeout_ms() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

/// Complete declarative configuration for Haldir loaded from TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HaldirConfig {
    pub mode: DeploymentMode,
    pub shadow_mode: bool,
    pub allowlist_cidrs: Vec<IpNet>,
    pub trusted_proxies: Vec<IpNet>,
    pub inline_decision_timeout_ms: u64,
    pub nat_safe_inline_blocking: bool,
    pub heuristic_blocking: bool,
    pub standalone_scanner_xdp_drop: bool,
    pub blocked_ai_sink: BlockedAiSink,
    pub http: HttpConfig,
    pub ssh: SshConfig,
    pub storage: StorageConfig,
    pub llm: LlmConfig,
    pub canary: CanaryConfig,
    pub classifier: ClassifierConfig,
    pub router: RouterConfig,
    pub enforce: EnforceConfig,
    pub tetragon: TetragonConfig,
    pub observability: ObservabilityConfig,
    pub waf: WafConfig,
    pub decoy_services: DecoyServicesConfig,
    pub sentinel: SentinelConfig,
}

impl Default for HaldirConfig {
    fn default() -> Self {
        Self::from(RawHaldirConfig::default())
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawHaldirConfig {
    mode: DeploymentMode,
    shadow_mode: Option<bool>,
    allowlist_cidrs: Vec<IpNet>,
    #[serde(default = "default_trusted_proxies")]
    trusted_proxies: Vec<IpNet>,
    #[serde(default = "default_inline_decision_timeout_ms")]
    inline_decision_timeout_ms: u64,
    nat_safe_inline_blocking: bool,
    heuristic_blocking: bool,
    #[serde(default = "default_true")]
    standalone_scanner_xdp_drop: bool,
    blocked_ai_sink: BlockedAiSink,
    http: HttpConfig,
    ssh: SshConfig,
    storage: StorageConfig,
    llm: LlmConfig,
    canary: CanaryConfig,
    classifier: ClassifierConfig,
    router: RouterConfig,
    enforce: EnforceConfig,
    tetragon: TetragonConfig,
    observability: ObservabilityConfig,
    #[serde(default)]
    waf: WafConfig,
    #[serde(default)]
    decoy_services: DecoyServicesConfig,
    sentinel: SentinelConfig,
}

impl Default for RawHaldirConfig {
    fn default() -> Self {
        Self {
            mode: DeploymentMode::Standalone,
            shadow_mode: None,
            allowlist_cidrs: Vec::new(),
            trusted_proxies: default_trusted_proxies(),
            inline_decision_timeout_ms: default_inline_decision_timeout_ms(),
            nat_safe_inline_blocking: false,
            heuristic_blocking: false,
            standalone_scanner_xdp_drop: true,
            blocked_ai_sink: BlockedAiSink::Tarpit,
            http: HttpConfig::default(),
            ssh: SshConfig::default(),
            storage: StorageConfig::default(),
            llm: LlmConfig::default(),
            canary: CanaryConfig::default(),
            classifier: ClassifierConfig::default(),
            router: RouterConfig::default(),
            enforce: EnforceConfig::default(),
            tetragon: TetragonConfig::default(),
            observability: ObservabilityConfig::default(),
            waf: WafConfig::default(),
            decoy_services: DecoyServicesConfig::default(),
            sentinel: SentinelConfig::default(),
        }
    }
}

impl From<RawHaldirConfig> for HaldirConfig {
    fn from(raw: RawHaldirConfig) -> Self {
        // Inline and ForwardAuth deployments default to safe shadow mode unless explicitly disabled.
        let shadow_mode = raw
            .shadow_mode
            .unwrap_or(matches!(raw.mode, DeploymentMode::Inline | DeploymentMode::ForwardAuth));

        Self {
            mode: raw.mode,
            shadow_mode,
            allowlist_cidrs: raw.allowlist_cidrs.into_iter().map(canonical_net).collect(),
            trusted_proxies: raw.trusted_proxies.into_iter().map(canonical_net).collect(),
            inline_decision_timeout_ms: raw.inline_decision_timeout_ms,
            nat_safe_inline_blocking: raw.nat_safe_inline_blocking,
            heuristic_blocking: raw.heuristic_blocking,
            standalone_scanner_xdp_drop: raw.standalone_scanner_xdp_drop,
            blocked_ai_sink: raw.blocked_ai_sink,
            http: raw.http,
            ssh: raw.ssh,
            storage: raw.storage,
            llm: raw.llm,
            canary: raw.canary,
            classifier: raw.classifier,
            router: raw.router,
            enforce: raw.enforce,
            tetragon: raw.tetragon,
            observability: raw.observability,
            waf: raw.waf,
            decoy_services: raw.decoy_services,
            sentinel: raw.sentinel,
        }
    }
}

impl<'de> Deserialize<'de> for HaldirConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawHaldirConfig::deserialize(deserializer)?;
        Ok(Self::from(raw))
    }
}

impl HaldirConfig {
    /// Parses and validates a [`HaldirConfig`] from a TOML string.
    pub fn from_toml(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input).map_err(|err| ConfigError::ParseToml(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Returns `true` if `ip` (after canonical IPv4-mapped IPv6 unwrapping) matches `allowlist_cidrs`.
    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        let canonical = canonical_ip(ip);
        self.allowlist_cidrs.iter().any(|net| net.contains(&canonical))
    }

    /// Validates all invariants and numeric bounds across configuration sections.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.inline_decision_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue { field: "inline_decision_timeout_ms", reason: "must be > 0" });
        }
        self.http.validate()?;
        self.ssh.validate()?;
        self.storage.validate()?;
        self.llm.validate()?;
        self.canary.validate()?;
        self.classifier.validate()?;
        self.enforce.validate()?;
        self.tetragon.validate()?;
        self.observability.validate()?;
        self.waf.validate()?;
        self.decoy_services.validate()?;
        self.sentinel.validate()?;
        if self.http.peer_listen_addr.is_some() && self.enforce.peer_secret_env.is_none() {
            return Err(ConfigError::InvalidValue { field: "enforce.peer_secret_env", reason: "must be set when http.peer_listen_addr is configured" });
        }
        if self.http.peer_tls_cert_path.is_some() && self.http.peer_listen_addr.is_none() {
            return Err(ConfigError::InvalidValue { field: "http.peer_tls_cert_path", reason: "requires http.peer_listen_addr to be set" });
        }
        Ok(())
    }
}
