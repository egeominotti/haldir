use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use haldir_core::LlmTier;
use reqwest::header::HeaderValue;
use reqwest::redirect::Policy;

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitState};
use crate::prompt::{build_http_messages, build_shell_messages};

mod config;
mod transport;
mod types;

pub use config::{LlmBackendConfig, TierEndpointConfig};
pub use types::{HttpSimRequest, HttpSimResponse, LlmError, ShellSimRequest, ShellSimResponse};

use config::build_tier_backend;
use transport::{
    execute_chat_request, parse_and_sanitize_http_response, parse_and_sanitize_shell_response,
};

pub const DEFAULT_TIER1_TIMEOUT_MS: u64 = 1500;
pub const DEFAULT_TIER2_TIMEOUT_MS: u64 = 4000;
pub const DEFAULT_MAX_INPUT_BYTES: usize = 8192;
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 512;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 128 * 1024;

/// Object-safe deception LLM interface consumed by `haldir-http` and `haldir-ssh`.
pub trait DeceptionLlm: Send + Sync {
    fn simulate_shell(
        &self,
        req: ShellSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ShellSimResponse, LlmError>> + Send + '_>>;

    fn simulate_http(
        &self,
        req: HttpSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpSimResponse, LlmError>> + Send + '_>>;
}

pub(super) struct TierBackend {
    pub(super) endpoint_url: String,
    pub(super) model: String,
    pub(super) api_key: Option<String>,
    pub(super) auth_header: Option<HeaderValue>,
    pub(super) timeout: Duration,
    pub(super) breaker: CircuitBreaker,
}

impl std::fmt::Debug for TierBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TierBackend")
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("timeout", &self.timeout)
            .field("circuit_state", &self.breaker.state())
            .finish()
    }
}

/// Pluggable OpenAI-compatible HTTP client backed by `reqwest 0.13` (`rustls` + `aws-lc-rs`).
#[derive(Debug)]
pub struct OpenAiCompatLlm {
    client: reqwest::Client,
    tier1: Option<TierBackend>,
    tier2: Option<TierBackend>,
    max_input_bytes: usize,
    max_output_tokens: u32,
    max_response_bytes: usize,
}

impl OpenAiCompatLlm {
    /// Validates `cfg` and constructs a new [`OpenAiCompatLlm`] client with separate per-tier
    /// endpoints, timeouts, and circuit breakers.
    pub fn new(cfg: LlmBackendConfig) -> Result<Self, LlmError> {
        if cfg.max_input_bytes == 0 {
            return Err(LlmError::InvalidConfig(
                "max_input_bytes must be > 0".to_owned(),
            ));
        }
        if cfg.max_output_tokens == 0 {
            return Err(LlmError::InvalidConfig(
                "max_output_tokens must be > 0".to_owned(),
            ));
        }
        if cfg.max_response_bytes == 0 {
            return Err(LlmError::InvalidConfig(
                "max_response_bytes must be > 0".to_owned(),
            ));
        }
        if cfg.failure_threshold == 0 {
            return Err(LlmError::InvalidConfig(
                "failure_threshold must be > 0".to_owned(),
            ));
        }
        if cfg.cooldown.is_zero() {
            return Err(LlmError::InvalidConfig("cooldown must be > 0".to_owned()));
        }

        let breaker_cfg = CircuitBreakerConfig {
            failure_threshold: cfg.failure_threshold,
            cooldown: cfg.cooldown,
        };
        let tier1 = cfg
            .tier1
            .map(|t| build_tier_backend(t, breaker_cfg))
            .transpose()?;
        let tier2 = cfg
            .tier2
            .map(|t| build_tier_backend(t, breaker_cfg))
            .transpose()?;

        let connect_timeout = [tier1.as_ref(), tier2.as_ref()]
            .into_iter()
            .flatten()
            .map(|t| t.timeout)
            .max()
            .unwrap_or_else(|| Duration::from_millis(DEFAULT_TIER1_TIMEOUT_MS));

        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(connect_timeout)
            .build()
            .map_err(|err| LlmError::InvalidConfig(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            client,
            tier1,
            tier2,
            max_input_bytes: cfg.max_input_bytes,
            max_output_tokens: cfg.max_output_tokens,
            max_response_bytes: cfg.max_response_bytes,
        })
    }

    /// Returns the circuit breaker state for `tier`, or `None` if `tier` is not configured.
    pub fn circuit_state(&self, tier: LlmTier) -> Option<CircuitState> {
        match tier {
            LlmTier::Tier0Deterministic => None,
            LlmTier::Tier1Local => self.tier1.as_ref().map(|t| t.breaker.state()),
            LlmTier::Tier2Deep => self.tier2.as_ref().map(|t| t.breaker.state()),
        }
    }

    fn backend_for(&self, tier: LlmTier) -> Result<&TierBackend, LlmError> {
        match tier {
            LlmTier::Tier0Deterministic => Err(LlmError::UnsupportedTier(tier)),
            LlmTier::Tier1Local => self.tier1.as_ref().ok_or(LlmError::TierNotConfigured(tier)),
            LlmTier::Tier2Deep => self.tier2.as_ref().ok_or(LlmError::TierNotConfigured(tier)),
        }
    }
}

impl DeceptionLlm for OpenAiCompatLlm {
    fn simulate_shell(
        &self,
        req: ShellSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ShellSimResponse, LlmError>> + Send + '_>> {
        Box::pin(async move {
            let tier = req.tier;
            let allowed_origin = req.allowed_origin.clone();
            let messages = build_shell_messages(&req, self.max_input_bytes)?;
            let backend = self.backend_for(tier)?;
            let reply = execute_chat_request(
                &self.client,
                backend,
                tier,
                &messages,
                self.max_output_tokens,
                self.max_response_bytes,
            )
            .await?;
            parse_and_sanitize_shell_response(&reply.content, &allowed_origin, reply.tokens_used)
        })
    }

    fn simulate_http(
        &self,
        req: HttpSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpSimResponse, LlmError>> + Send + '_>> {
        Box::pin(async move {
            let tier = req.tier;
            let allowed_origin = req.allowed_origin.clone();
            let messages = build_http_messages(&req, self.max_input_bytes)?;
            let backend = self.backend_for(tier)?;
            let reply = execute_chat_request(
                &self.client,
                backend,
                tier,
                &messages,
                self.max_output_tokens,
                self.max_response_bytes,
            )
            .await?;
            parse_and_sanitize_http_response(&reply.content, &allowed_origin, reply.tokens_used)
        })
    }
}
