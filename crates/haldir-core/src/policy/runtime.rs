use serde::{Deserialize, Serialize};

use super::ConfigError;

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
    /// Per session, in estimated tokens: every call counts as a fixed amount, not as what the
    /// endpoint reports.
    pub max_session_tokens_tier1: u32,
    /// Like `max_session_tokens_tier1`.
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
