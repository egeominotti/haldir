use std::env;
use std::fmt;
use std::time::Duration;

use haldir_core::LlmConfig;
use reqwest::header::HeaderValue;

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};

use super::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIER1_TIMEOUT_MS, LlmError, TierBackend,
};

const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
const DEFAULT_COOLDOWN_SECS: u64 = 30;

/// Endpoint and credential configuration for a single LLM tier.
#[derive(Clone, PartialEq, Eq)]
pub struct TierEndpointConfig {
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout: Duration,
}

impl TierEndpointConfig {
    /// Creates an endpoint config with a default Tier 1 timeout and no API key.
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            model: model.into(),
            api_key: None,
            timeout: Duration::from_millis(DEFAULT_TIER1_TIMEOUT_MS),
        }
    }

    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl fmt::Debug for TierEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TierEndpointConfig")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Runtime backend configuration for [`OpenAiCompatLlm`](super::OpenAiCompatLlm).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmBackendConfig {
    pub tier1: Option<TierEndpointConfig>,
    pub tier2: Option<TierEndpointConfig>,
    pub max_input_bytes: usize,
    pub max_output_tokens: u32,
    pub max_response_bytes: usize,
    pub failure_threshold: u32,
    pub cooldown: Duration,
}

impl Default for LlmBackendConfig {
    fn default() -> Self {
        Self {
            tier1: None,
            tier2: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            cooldown: Duration::from_secs(DEFAULT_COOLDOWN_SECS),
        }
    }
}

impl LlmBackendConfig {
    /// Builds an [`LlmBackendConfig`] from `haldir-core`'s declarative [`LlmConfig`], resolving
    /// API keys from the named environment variables without logging their values.
    pub fn from_haldir_config(cfg: &LlmConfig) -> Result<Self, LlmError> {
        let tier1 = match (&cfg.tier1_endpoint, &cfg.tier1_model) {
            (Some(endpoint), Some(model)) => {
                let api_key = read_optional_env(cfg.tier1_api_key_env.as_deref())?;
                Some(TierEndpointConfig {
                    endpoint: endpoint.clone(),
                    model: model.clone(),
                    api_key,
                    timeout: Duration::from_millis(cfg.tier1_timeout_ms),
                })
            }
            (None, None) => None,
            _ => {
                return Err(LlmError::InvalidConfig(
                    "tier1_endpoint and tier1_model must both be set or both omitted".to_owned(),
                ));
            }
        };

        let tier2 = match (&cfg.tier2_endpoint, &cfg.tier2_model) {
            (Some(endpoint), Some(model)) => {
                let api_key = read_optional_env(cfg.tier2_api_key_env.as_deref())?;
                Some(TierEndpointConfig {
                    endpoint: endpoint.clone(),
                    model: model.clone(),
                    api_key,
                    timeout: Duration::from_millis(cfg.tier2_timeout_ms),
                })
            }
            (None, None) => None,
            _ => {
                return Err(LlmError::InvalidConfig(
                    "tier2_endpoint and tier2_model must both be set or both omitted".to_owned(),
                ));
            }
        };

        Ok(Self {
            tier1,
            tier2,
            max_input_bytes: cfg.max_input_bytes,
            max_output_tokens: cfg.max_output_tokens,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            failure_threshold: cfg.circuit_breaker_threshold,
            cooldown: Duration::from_secs(cfg.circuit_breaker_cooldown_secs),
        })
    }
}

pub(super) fn build_tier_backend(
    cfg: TierEndpointConfig,
    breaker_cfg: CircuitBreakerConfig,
) -> Result<TierBackend, LlmError> {
    let endpoint_url = normalize_chat_completions_url(&cfg.endpoint)?;
    if cfg.model.trim().is_empty() {
        return Err(LlmError::InvalidConfig("model must not be empty".to_owned()));
    }
    if cfg.timeout.is_zero() {
        return Err(LlmError::InvalidConfig(
            "tier timeout must be > 0".to_owned(),
        ));
    }
    let (api_key, auth_header) = match cfg.api_key {
        Some(raw_key) => {
            let trimmed = raw_key.trim().to_owned();
            if trimmed.is_empty() {
                return Err(LlmError::InvalidConfig(
                    "api_key must not be empty when set".to_owned(),
                ));
            }
            let mut header = HeaderValue::from_str(&format!("Bearer {trimmed}")).map_err(|_| {
                LlmError::InvalidConfig(
                    "api_key contains invalid HTTP header bytes".to_owned(),
                )
            })?;
            header.set_sensitive(true);
            (Some(trimmed), Some(header))
        }
        None => (None, None),
    };

    Ok(TierBackend {
        endpoint_url,
        model: cfg.model,
        api_key,
        auth_header,
        timeout: cfg.timeout,
        breaker: CircuitBreaker::new(breaker_cfg),
    })
}

fn normalize_chat_completions_url(raw: &str) -> Result<String, LlmError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            LlmError::InvalidConfig("endpoint must use http:// or https:// scheme".to_owned())
        })?;

    if rest.is_empty()
        || rest.starts_with('/')
        || rest.chars().any(char::is_control)
        || rest.chars().any(char::is_whitespace)
    {
        return Err(LlmError::InvalidConfig(
            "endpoint must include a valid host".to_owned(),
        ));
    }

    if trimmed.ends_with("/v1/chat/completions") || trimmed.ends_with("/chat/completions") {
        Ok(trimmed.to_owned())
    } else if trimmed.ends_with("/v1") {
        Ok(format!("{trimmed}/chat/completions"))
    } else {
        Ok(format!("{trimmed}/v1/chat/completions"))
    }
}

fn read_optional_env(var_name: Option<&str>) -> Result<Option<String>, LlmError> {
    let Some(name) = var_name else {
        return Ok(None);
    };
    if name.trim().is_empty() {
        return Err(LlmError::InvalidConfig(
            "api key env variable name must not be empty".to_owned(),
        ));
    }
    parse_trimmed_env_value(name, env::var(name))
}

fn parse_trimmed_env_value(
    name: &str,
    raw: Result<String, env::VarError>,
) -> Result<Option<String>, LlmError> {
    match raw {
        Ok(val) => {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                Ok(Some(trimmed.to_owned()))
            } else {
                Err(LlmError::InvalidConfig(format!(
                    "environment variable `{name}` is empty"
                )))
            }
        }
        Err(_) => Err(LlmError::InvalidConfig(format!(
            "environment variable `{name}` is not set"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_openai_compatible_endpoints() {
        assert_eq!(
            normalize_chat_completions_url("http://127.0.0.1:11434").ok(),
            Some("http://127.0.0.1:11434/v1/chat/completions".to_owned())
        );
        assert_eq!(
            normalize_chat_completions_url("http://127.0.0.1:11434/v1/").ok(),
            Some("http://127.0.0.1:11434/v1/chat/completions".to_owned())
        );
        assert_eq!(
            normalize_chat_completions_url("https://api.example.com/v1/chat/completions").ok(),
            Some("https://api.example.com/v1/chat/completions".to_owned())
        );
        assert!(normalize_chat_completions_url("ftp://example.com").is_err());
        assert!(normalize_chat_completions_url("http://").is_err());
    }

    #[test]
    fn trims_env_api_keys_and_rejects_whitespace_only() {
        assert_eq!(
            parse_trimmed_env_value("HALDIR_LLM_KEY", Ok("  sk-test-123 \n ".to_owned())).ok(),
            Some(Some("sk-test-123".to_owned()))
        );
        assert!(parse_trimmed_env_value("HALDIR_LLM_KEY", Ok("  \n\t ".to_owned())).is_err());
        assert!(parse_trimmed_env_value("HALDIR_LLM_KEY", Err(env::VarError::NotPresent)).is_err());
    }
}
