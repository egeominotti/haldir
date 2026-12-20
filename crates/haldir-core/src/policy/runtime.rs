use serde::{Deserialize, Serialize};

use super::{ConfigError, FirewallBackend};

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
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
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
    pub cloudflare_account_id: Option<String>,
    pub cloudflare_list_id: Option<String>,
    pub cloudflare_api_token_env: Option<String>,
    pub cloudflare_api_base_url: Option<String>,
    pub crowdsec_lapi_url: Option<String>,
    pub crowdsec_api_key_env: Option<String>,
    pub alert_webhook_url: Option<String>,
    pub alert_webhook_url_env: Option<String>,
    pub alert_auth_header_env: Option<String>,
    pub alert_format: Option<String>,
    pub firewall_backend: FirewallBackend,
    pub firewall_dry_run: bool,
    pub ebpf_enabled: bool,
    pub ebpf_pin_path: String,
    pub ebpf_interface: Option<String>,
    pub ebpf_interfaces: Vec<String>,
    pub ebpf_program_path: Option<String>,
    pub ipv6_prefix_ban_len: Option<u8>,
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
            cloudflare_account_id: None,
            cloudflare_list_id: None,
            cloudflare_api_token_env: None,
            cloudflare_api_base_url: None,
            crowdsec_lapi_url: None,
            crowdsec_api_key_env: None,
            alert_webhook_url: None,
            alert_webhook_url_env: None,
            alert_auth_header_env: None,
            alert_format: None,
            firewall_backend: FirewallBackend::None,
            firewall_dry_run: true,
            ebpf_enabled: false,
            ebpf_pin_path: "/sys/fs/bpf/haldir".to_owned(),
            ebpf_interface: None,
            ebpf_interfaces: Vec::new(),
            ebpf_program_path: None,
            ipv6_prefix_ban_len: None,
            outbox_max_attempts: 10,
            outbox_initial_backoff_ms: 500,
            outbox_max_backoff_ms: 60_000,
        }
    }
}

impl EnforceConfig {
    /// Returns deduplicated, trimmed XDP attachment interfaces merging `ebpf_interface`
    /// and `ebpf_interfaces` while preserving operator order.
    pub fn resolved_ebpf_interfaces(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in self.ebpf_interface.iter().chain(self.ebpf_interfaces.iter()) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
        out
    }

    pub(super) fn validate(&self) -> Result<(), ConfigError> {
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
        self.validate_sinks()
    }

    fn validate_sinks(&self) -> Result<(), ConfigError> {
        let any_cf = self.cloudflare_account_id.is_some()
            || self.cloudflare_list_id.is_some()
            || self.cloudflare_api_token_env.is_some()
            || self.cloudflare_api_base_url.is_some();
        if any_cf {
            require_non_empty(self.cloudflare_account_id.as_deref(), "enforce.cloudflare_account_id")?;
            require_non_empty(self.cloudflare_list_id.as_deref(), "enforce.cloudflare_list_id")?;
            require_non_empty(self.cloudflare_api_token_env.as_deref(), "enforce.cloudflare_api_token_env")?;
            reject_if_blank(self.cloudflare_api_base_url.as_deref(), "enforce.cloudflare_api_base_url")?;
        }
        if self.crowdsec_lapi_url.is_some() || self.crowdsec_api_key_env.is_some() {
            require_non_empty(self.crowdsec_lapi_url.as_deref(), "enforce.crowdsec_lapi_url")?;
            require_non_empty(self.crowdsec_api_key_env.as_deref(), "enforce.crowdsec_api_key_env")?;
        }
        reject_if_blank(self.alert_webhook_url.as_deref(), "enforce.alert_webhook_url")?;
        reject_if_blank(self.alert_webhook_url_env.as_deref(), "enforce.alert_webhook_url_env")?;
        reject_if_blank(self.alert_auth_header_env.as_deref(), "enforce.alert_auth_header_env")?;
        let has_alert_url =
            self.alert_webhook_url.is_some() || self.alert_webhook_url_env.is_some();
        if has_alert_url {
            if !is_valid_alert_format(self.alert_format.as_deref()) {
                return Err(ConfigError::InvalidValue {
                    field: "enforce.alert_format",
                    reason: "must be \"slack\", \"discord\", or \"ocsf\" when alert_webhook_url or alert_webhook_url_env is set",
                });
            }
        } else if self.alert_format.is_some() && !is_valid_alert_format(self.alert_format.as_deref()) {
            return Err(ConfigError::InvalidValue {
                field: "enforce.alert_format",
                reason: "must be \"slack\", \"discord\", or \"ocsf\"",
            });
        }
        reject_if_blank(self.ebpf_interface.as_deref(), "enforce.ebpf_interface")?;
        if self.ebpf_interfaces.iter().any(|iface| iface.trim().is_empty()) {
            return Err(ConfigError::InvalidValue {
                field: "enforce.ebpf_interfaces",
                reason: "must not contain blank interface names",
            });
        }
        reject_if_blank(self.ebpf_program_path.as_deref(), "enforce.ebpf_program_path")?;
        if self.ebpf_enabled
            && self.ebpf_program_path.is_some()
            && self.resolved_ebpf_interfaces().is_empty()
        {
            return Err(ConfigError::InvalidValue {
                field: "enforce.ebpf_interface",
                reason: "at least one interface (ebpf_interface or ebpf_interfaces) is required when ebpf_program_path is set",
            });
        }
        if let Some(prefix_len) = self.ipv6_prefix_ban_len
            && !(16..=128).contains(&prefix_len)
        {
            return Err(ConfigError::InvalidValue {
                field: "enforce.ipv6_prefix_ban_len",
                reason: "must be within 16..=128 when set",
            });
        }
        Ok(())
    }
}

fn require_non_empty(val: Option<&str>, field: &'static str) -> Result<(), ConfigError> {
    match val {
        Some(s) if !s.trim().is_empty() => Ok(()),
        _ => Err(ConfigError::InvalidValue {
            field,
            reason: "must be set and non-empty when connector is configured",
        }),
    }
}

fn reject_if_blank(val: Option<&str>, field: &'static str) -> Result<(), ConfigError> {
    if let Some(s) = val
        && s.trim().is_empty()
    {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "must not be empty when set",
        });
    }
    Ok(())
}

fn is_valid_alert_format(val: Option<&str>) -> bool {
    matches!(val.map(str::trim), Some("slack" | "discord" | "ocsf"))
}
