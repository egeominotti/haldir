use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::actor::canonical_ip;

/// Deployment operating mode for Haldir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    Standalone,
    Inline,
    ForwardAuth,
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
    InvalidValue {
        field: &'static str,
        reason: &'static str,
    },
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
}

impl Default for HaldirConfig {
    fn default() -> Self {
        Self {
            mode: DeploymentMode::Standalone,
            shadow_mode: false,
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
        }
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
            allowlist_cidrs: raw.allowlist_cidrs,
            trusted_proxies: raw.trusted_proxies,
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
        let cfg: Self =
            toml::from_str(input).map_err(|err| ConfigError::ParseToml(err.to_string()))?;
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
            return Err(ConfigError::InvalidValue {
                field: "inline_decision_timeout_ms",
                reason: "must be > 0",
            });
        }
        self.http.validate()?;
        self.ssh.validate()?;
        self.storage.validate()?;
        self.llm.validate()?;
        self.canary.validate()?;
        self.classifier.validate()?;
        self.enforce.validate()?;
        Ok(())
    }
}

/// HTTP/API/MCP and universal proxy check configuration (`[http]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub admin_listen_addr: String,
    pub upstream_url: Option<String>,
    pub proxy_protocol_v2: bool,
    pub inline_proxy_permits: usize,
    pub tarpit_permits: usize,
    pub tarpit_max_body_bytes: usize,
    pub tarpit_idle_timeout_secs: u64,
    pub inject_web_canaries: bool,
    pub allowed_origin: String,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:8080".to_owned(),
            admin_listen_addr: "127.0.0.1:9090".to_owned(),
            upstream_url: None,
            proxy_protocol_v2: false,
            inline_proxy_permits: 1024,
            tarpit_permits: 256,
            tarpit_max_body_bytes: 32_768,
            tarpit_idle_timeout_secs: 30,
            inject_web_canaries: false,
            allowed_origin: "http://127.0.0.1:8080".to_owned(),
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl HttpConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "http.listen_addr",
                reason: "must not be empty",
            });
        }
        if self.admin_listen_addr.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "http.admin_listen_addr",
                reason: "must not be empty",
            });
        }
        if let Some(url) = &self.upstream_url
            && url.trim().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "http.upstream_url",
                reason: "must not be empty when set",
            });
        }
        if self.inline_proxy_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.inline_proxy_permits",
                reason: "must be > 0",
            });
        }
        if self.tarpit_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_permits",
                reason: "must be > 0",
            });
        }
        if self.tarpit_max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_max_body_bytes",
                reason: "must be > 0",
            });
        }
        if self.tarpit_idle_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "http.tarpit_idle_timeout_secs",
                reason: "must be > 0",
            });
        }
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            return Err(ConfigError::InvalidValue {
                field: "http.tls_cert_path",
                reason: "tls_cert_path and tls_key_path must both be set or both omitted",
            });
        }
        Ok(())
    }
}

/// Stateful SSH honeypot configuration (`[ssh]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub banner: String,
    pub host_key_path: String,
    pub proxy_protocol_v2: bool,
    pub reject_first_n_auth_attempts: u32,
    pub ssh_tarpit_permits: usize,
    pub max_session_duration_secs: u64,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "0.0.0.0:2222".to_owned(),
            banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".to_owned(),
            host_key_path: "data/ssh_host_ed25519_key".to_owned(),
            proxy_protocol_v2: false,
            reject_first_n_auth_attempts: 1,
            ssh_tarpit_permits: 128,
            max_session_duration_secs: 600,
        }
    }
}

impl SshConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.banner.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "ssh.banner",
                reason: "must not be empty",
            });
        }
        if self.ssh_tarpit_permits == 0 {
            return Err(ConfigError::InvalidValue {
                field: "ssh.ssh_tarpit_permits",
                reason: "must be > 0",
            });
        }
        if self.max_session_duration_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "ssh.max_session_duration_secs",
                reason: "must be > 0",
            });
        }
        Ok(())
    }
}

/// SQLite WAL persistence configuration (`[storage]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub sqlite_path: String,
    pub busy_timeout_ms: u64,
    pub retention_days: u32,
    pub prune_interval_secs: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: "data/haldir.db".to_owned(),
            busy_timeout_ms: 5000,
            retention_days: 30,
            prune_interval_secs: 3600,
        }
    }
}

impl StorageConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.sqlite_path.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "storage.sqlite_path",
                reason: "must not be empty",
            });
        }
        if self.busy_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.busy_timeout_ms",
                reason: "must be > 0",
            });
        }
        if self.retention_days == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.retention_days",
                reason: "must be > 0",
            });
        }
        if self.prune_interval_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "storage.prune_interval_secs",
                reason: "must be > 0",
            });
        }
        Ok(())
    }
}

/// Optional OpenAI-compatible deception LLM configuration (`[llm]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LlmConfig {
    pub enabled: bool,
    pub tier1_endpoint: Option<String>,
    pub tier1_model: Option<String>,
    pub tier1_timeout_ms: u64,
    pub tier1_api_key_env: Option<String>,
    pub tier2_endpoint: Option<String>,
    pub tier2_model: Option<String>,
    pub tier2_timeout_ms: u64,
    pub tier2_api_key_env: Option<String>,
    pub max_input_bytes: usize,
    pub max_output_tokens: u32,
    pub circuit_breaker_threshold: u32,
    pub circuit_breaker_cooldown_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tier1_endpoint: None,
            tier1_model: None,
            tier1_timeout_ms: 1500,
            tier1_api_key_env: None,
            tier2_endpoint: None,
            tier2_model: None,
            tier2_timeout_ms: 4000,
            tier2_api_key_env: None,
            max_input_bytes: 8192,
            max_output_tokens: 512,
            circuit_breaker_threshold: 3,
            circuit_breaker_cooldown_secs: 30,
        }
    }
}

impl LlmConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.tier1_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.tier1_timeout_ms",
                reason: "must be > 0",
            });
        }
        if self.tier2_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.tier2_timeout_ms",
                reason: "must be > 0",
            });
        }
        if self.max_input_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.max_input_bytes",
                reason: "must be > 0",
            });
        }
        if self.max_output_tokens == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.max_output_tokens",
                reason: "must be > 0",
            });
        }
        if self.circuit_breaker_threshold == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.circuit_breaker_threshold",
                reason: "must be > 0",
            });
        }
        if self.circuit_breaker_cooldown_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "llm.circuit_breaker_cooldown_secs",
                reason: "must be > 0",
            });
        }
        Ok(())
    }
}

/// Cryptographic canary key-rotation and route prefix configuration (`[canary]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryConfig {
    pub active_key_version: u8,
    pub secret_env: String,
    pub previous_secrets_env: Option<String>,
    pub ingest_secret_env: String,
    pub route_prefix: String,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            active_key_version: 1,
            secret_env: "HALDIR_CANARY_SECRET".to_owned(),
            previous_secrets_env: None,
            ingest_secret_env: "HALDIR_INGEST_SECRET".to_owned(),
            route_prefix: "/_internal/canary".to_owned(),
        }
    }
}

impl CanaryConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.route_prefix.starts_with('/') {
            return Err(ConfigError::InvalidValue {
                field: "canary.route_prefix",
                reason: "must start with '/'",
            });
        }
        Ok(())
    }
}

/// Multi-signal actor classification and TTL escalation configuration (`[classifier]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClassifierConfig {
    pub block_ttl_secs: u64,
    pub tarpit_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub scanner_median_interval_ms: u64,
    pub scanner_min_events: usize,
    pub ai_pause_min_ms: u64,
    pub ai_burst_max_ms: u64,
    pub inter_arrival_window: usize,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            block_ttl_secs: 3600,
            tarpit_ttl_secs: 1800,
            max_ttl_secs: 86_400,
            scanner_median_interval_ms: 150,
            scanner_min_events: 5,
            ai_pause_min_ms: 1500,
            ai_burst_max_ms: 200,
            inter_arrival_window: 16,
        }
    }
}

impl ClassifierConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.block_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.block_ttl_secs",
                reason: "must be > 0",
            });
        }
        if self.tarpit_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.tarpit_ttl_secs",
                reason: "must be > 0",
            });
        }
        if self.max_ttl_secs < self.block_ttl_secs || self.max_ttl_secs < self.tarpit_ttl_secs {
            return Err(ConfigError::InvalidValue {
                field: "classifier.max_ttl_secs",
                reason: "must be >= block_ttl_secs and >= tarpit_ttl_secs",
            });
        }
        if self.scanner_median_interval_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.scanner_median_interval_ms",
                reason: "must be > 0",
            });
        }
        if self.scanner_min_events < 2 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.scanner_min_events",
                reason: "must be >= 2",
            });
        }
        if self.ai_pause_min_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.ai_pause_min_ms",
                reason: "must be > 0",
            });
        }
        if self.ai_burst_max_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.ai_burst_max_ms",
                reason: "must be > 0",
            });
        }
        if self.inter_arrival_window < 4 {
            return Err(ConfigError::InvalidValue {
                field: "classifier.inter_arrival_window",
                reason: "must be >= 4",
            });
        }
        Ok(())
    }
}

/// Phase-adaptive LLM cost routing caps (`[router]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouterConfig {
    pub max_concurrent_llm_tier1: usize,
    pub max_concurrent_llm_tier2: usize,
    pub max_session_tokens_tier1: u32,
    pub max_session_tokens_tier2: u32,
    pub tier2_min_turn_depth: u32,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            max_concurrent_llm_tier1: 4,
            max_concurrent_llm_tier2: 1,
            max_session_tokens_tier1: 8192,
            max_session_tokens_tier2: 16_384,
            tier2_min_turn_depth: 6,
        }
    }
}

/// Outbound enforcement drivers and transactional outbox retry settings (`[enforce]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnforceConfig {
    pub webhook_url: Option<String>,
    pub webhook_secret_env: Option<String>,
    pub webhook_timeout_ms: u64,
    pub firewall_backend: FirewallBackend,
    pub firewall_dry_run: bool,
    pub ebpf_enabled: bool,
    pub ebpf_pin_path: String,
    pub ebpf_interface: Option<String>,
    pub outbox_max_attempts: u32,
    pub outbox_initial_backoff_ms: u64,
    pub outbox_max_backoff_ms: u64,
}

impl Default for EnforceConfig {
    fn default() -> Self {
        Self {
            webhook_url: None,
            webhook_secret_env: None,
            webhook_timeout_ms: 3000,
            firewall_backend: FirewallBackend::None,
            firewall_dry_run: true,
            ebpf_enabled: false,
            ebpf_pin_path: "/sys/fs/bpf/haldir".to_owned(),
            ebpf_interface: None,
            outbox_max_attempts: 10,
            outbox_initial_backoff_ms: 500,
            outbox_max_backoff_ms: 60_000,
        }
    }
}

impl EnforceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.webhook_timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "enforce.webhook_timeout_ms",
                reason: "must be > 0",
            });
        }
        if self.outbox_max_attempts == 0 {
            return Err(ConfigError::InvalidValue {
                field: "enforce.outbox_max_attempts",
                reason: "must be > 0",
            });
        }
        if self.outbox_initial_backoff_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "enforce.outbox_initial_backoff_ms",
                reason: "must be > 0",
            });
        }
        if self.outbox_max_backoff_ms < self.outbox_initial_backoff_ms {
            return Err(ConfigError::InvalidValue {
                field: "enforce.outbox_max_backoff_ms",
                reason: "must be >= outbox_initial_backoff_ms",
            });
        }
        Ok(())
    }
}

/// Cilium Tetragon kernel event ingestion configuration (`[tetragon]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TetragonConfig {
    pub enabled: bool,
    pub json_log_path: Option<String>,
    pub grpc_endpoint: Option<String>,
    pub canary_path_prefixes: Vec<String>,
    pub sigkill_policies: Vec<String>,
}

impl Default for TetragonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            json_log_path: None,
            grpc_endpoint: None,
            canary_path_prefixes: vec!["/etc/haldir-canary".to_owned()],
            sigkill_policies: vec!["haldir-canary-sigkill".to_owned()],
        }
    }
}

/// Logging, audit JSONL, and Prometheus metrics configuration (`[observability]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub log_level: String,
    pub metrics_enabled: bool,
    pub audit_jsonl_path: Option<String>,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Json,
            log_level: "info".to_owned(),
            metrics_enabled: true,
            audit_jsonl_path: None,
        }
    }
}
