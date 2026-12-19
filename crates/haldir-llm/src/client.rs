use std::env;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use haldir_core::{
    LlmConfig, LlmTier, PassiveOnlySanitizer, SafeDeceptionPayload, SanitizerViolation, VfsDelta,
};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, warn};

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitState};
use crate::prompt::{ChatMessage, build_http_messages, build_shell_messages};

pub const DEFAULT_TIER1_TIMEOUT_MS: u64 = 1500;
pub const DEFAULT_TIER2_TIMEOUT_MS: u64 = 4000;
pub const DEFAULT_MAX_INPUT_BYTES: usize = 8192;
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 512;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 128 * 1024;

const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
const DEFAULT_COOLDOWN_SECS: u64 = 30;
const MAX_ERROR_BODY_BYTES: usize = 4096;
const ERROR_PREVIEW_CHARS: usize = 256;

/// Request payload passed to [`DeceptionLlm::simulate_shell`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSimRequest {
    pub tier: LlmTier,
    pub session_id: String,
    pub cwd: String,
    pub command: String,
    pub history: Vec<String>,
    pub allowed_origin: String,
}

/// Request payload passed to [`DeceptionLlm::simulate_http`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSimRequest {
    pub tier: LlmTier,
    pub session_id: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body_snippet: String,
    pub allowed_origin: String,
}

/// Sanitized shell simulation response returned by [`DeceptionLlm::simulate_shell`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShellSimResponse {
    pub stdout: SafeDeceptionPayload,
    pub stderr: SafeDeceptionPayload,
    pub exit_code: i32,
    pub vfs_deltas: Vec<VfsDelta>,
}

/// Errors produced by [`OpenAiCompatLlm`] or any [`DeceptionLlm`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LlmError {
    #[error("invalid LLM configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported LLM tier for remote simulation: {0:?}")]
    UnsupportedTier(LlmTier),
    #[error("LLM tier not configured: {0:?}")]
    TierNotConfigured(LlmTier),
    #[error("LLM input prompt too large: {bytes} bytes (max {max})")]
    InputTooLarge { bytes: usize, max: usize },
    #[error("LLM circuit breaker open for {tier:?}")]
    CircuitOpen { tier: LlmTier },
    #[error("LLM request timed out for {tier:?} after {timeout_ms} ms")]
    Timeout { tier: LlmTier, timeout_ms: u64 },
    #[error("LLM endpoint for {tier:?} returned HTTP {status}: {body_preview}")]
    HttpStatus {
        tier: LlmTier,
        status: u16,
        body_preview: String,
    },
    #[error("LLM transport error: {0}")]
    Transport(String),
    #[error("LLM response exceeded maximum size: {bytes} bytes (max {max})")]
    ResponseTooLarge { bytes: usize, max: usize },
    #[error("invalid LLM response: {0}")]
    InvalidResponse(String),
    #[error("LLM output blocked by PassiveOnlySanitizer: {0}")]
    SanitizerBlocked(#[from] SanitizerViolation),
}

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

/// Runtime backend configuration for [`OpenAiCompatLlm`].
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

/// Object-safe deception LLM interface consumed by `haldir-http` and `haldir-ssh`.
pub trait DeceptionLlm: Send + Sync {
    fn simulate_shell(
        &self,
        req: ShellSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ShellSimResponse, LlmError>> + Send + '_>>;

    fn simulate_http(
        &self,
        req: HttpSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SafeDeceptionPayload, LlmError>> + Send + '_>>;
}

struct TierBackend {
    endpoint_url: String,
    model: String,
    api_key: Option<String>,
    timeout: Duration,
    breaker: CircuitBreaker,
}

impl fmt::Debug for TierBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

    async fn call_chat_completion(
        &self,
        tier: LlmTier,
        messages: Vec<ChatMessage>,
    ) -> Result<String, LlmError> {
        let backend = self.backend_for(tier)?;
        let guard = backend
            .breaker
            .acquire()
            .ok_or(LlmError::CircuitOpen { tier })?;

        let payload = ChatCompletionRequest {
            model: &backend.model,
            messages: &messages,
            max_tokens: self.max_output_tokens,
            temperature: 0.2,
            response_format: ResponseFormat {
                kind: "json_object",
            },
        };

        let mut req_builder = self
            .client
            .post(&backend.endpoint_url)
            .header(CONTENT_TYPE, "application/json")
            .timeout(backend.timeout)
            .json(&payload);

        if let Some(ref key) = backend.api_key {
            req_builder = req_builder.header(AUTHORIZATION, format!("Bearer {key}"));
        }

        let timeout_ms = u64::try_from(backend.timeout.as_millis()).unwrap_or(u64::MAX);
        let outcome = tokio::time::timeout(backend.timeout, async {
            let response = req_builder.send().await.map_err(|err| {
                if err.is_timeout() {
                    CallFailure::Timeout
                } else {
                    CallFailure::Transport(err.to_string())
                }
            })?;

            let status = response.status();
            if !status.is_success() {
                let preview = read_error_preview(response, backend.api_key.as_deref()).await;
                return Err(CallFailure::HttpStatus {
                    status: status.as_u16(),
                    body_preview: preview,
                });
            }

            let body = read_bounded_body(response, self.max_response_bytes).await?;
            Ok(body)
        })
        .await;

        let raw_bytes = match outcome {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(CallFailure::Timeout)) => {
                guard.record_failure();
                warn!(?tier, timeout_ms, "LLM request timed out");
                return Err(LlmError::Timeout { tier, timeout_ms });
            }
            Ok(Err(CallFailure::Transport(msg))) => {
                guard.record_failure();
                warn!(?tier, error = %msg, "LLM transport failure");
                return Err(LlmError::Transport(msg));
            }
            Ok(Err(CallFailure::TooLarge { bytes, max })) => {
                guard.record_failure();
                warn!(?tier, bytes, max, "LLM response exceeded max size");
                return Err(LlmError::ResponseTooLarge { bytes, max });
            }
            Ok(Err(CallFailure::HttpStatus {
                status,
                body_preview,
            })) => {
                if status >= 500 {
                    guard.record_failure();
                } else {
                    guard.record_neutral();
                }
                warn!(?tier, status, "LLM endpoint returned non-2xx status");
                return Err(LlmError::HttpStatus {
                    tier,
                    status,
                    body_preview,
                });
            }
            Err(_elapsed) => {
                guard.record_failure();
                warn!(?tier, timeout_ms, "LLM request deadline exceeded");
                return Err(LlmError::Timeout { tier, timeout_ms });
            }
        };

        let envelope: ChatCompletionResponse = match serde_json::from_slice(&raw_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                guard.record_failure();
                return Err(LlmError::InvalidResponse(format!(
                    "failed to decode chat completion envelope: {err}"
                )));
            }
        };

        let Some(content) = envelope
            .choices
            .into_iter()
            .next()
            .and_then(|choice| choice.message.content)
        else {
            guard.record_failure();
            return Err(LlmError::InvalidResponse(
                "chat completion missing choices[0].message.content".to_owned(),
            ));
        };

        // Valid HTTP 200 envelope received; downstream schema or sanitizer rejections must not
        // trip the availability circuit breaker.
        guard.record_success();
        debug!(?tier, bytes = raw_bytes.len(), "LLM completion received");
        Ok(content)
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
            let content = self.call_chat_completion(tier, messages).await?;
            parse_and_sanitize_shell_response(&content, &allowed_origin)
        })
    }

    fn simulate_http(
        &self,
        req: HttpSimRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SafeDeceptionPayload, LlmError>> + Send + '_>> {
        Box::pin(async move {
            let tier = req.tier;
            let allowed_origin = req.allowed_origin.clone();
            let messages = build_http_messages(&req, self.max_input_bytes)?;
            let content = self.call_chat_completion(tier, messages).await?;
            parse_and_sanitize_http_response(&content, &allowed_origin)
        })
    }
}

/// Strictly typed OpenAI-compatible request body with zero `tools`, `tool_choice`, `functions`,
/// or `function_call` fields so tool definitions can never be emitted.
#[derive(Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    max_tokens: u32,
    temperature: f32,
    response_format: ResponseFormat<'a>,
}

#[derive(Serialize)]
struct ResponseFormat<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatChoiceMessage,
}

#[derive(Deserialize)]
struct ChatChoiceMessage {
    content: Option<String>,
}

#[derive(Deserialize)]
struct RawShellSimResponse {
    stdout: String,
    #[serde(default)]
    stderr: String,
    exit_code: i32,
    #[serde(default)]
    vfs_deltas: Vec<VfsDelta>,
}

#[derive(Deserialize)]
struct RawHttpSimResponse {
    body: String,
}

enum CallFailure {
    Timeout,
    Transport(String),
    TooLarge { bytes: usize, max: usize },
    HttpStatus { status: u16, body_preview: String },
}

fn parse_and_sanitize_shell_response(
    raw_content: &str,
    allowed_origin: &str,
) -> Result<ShellSimResponse, LlmError> {
    let parsed: RawShellSimResponse = serde_json::from_str(raw_content)
        .map_err(|err| LlmError::InvalidResponse(format!("invalid shell JSON payload: {err}")))?;

    let stdout = PassiveOnlySanitizer::sanitize(&parsed.stdout, allowed_origin)?;
    let stderr = PassiveOnlySanitizer::sanitize(&parsed.stderr, allowed_origin)?;

    let mut sanitized_deltas = Vec::with_capacity(parsed.vfs_deltas.len());
    for delta in parsed.vfs_deltas {
        match delta {
            VfsDelta::WriteFile { path, content } => {
                let safe_path = PassiveOnlySanitizer::sanitize(&path, allowed_origin)?;
                let safe_content = PassiveOnlySanitizer::sanitize(&content, allowed_origin)?;
                sanitized_deltas.push(VfsDelta::WriteFile {
                    path: safe_path.as_str().to_owned(),
                    content: safe_content.as_str().to_owned(),
                });
            }
            VfsDelta::Mkdir { path } => {
                let safe_path = PassiveOnlySanitizer::sanitize(&path, allowed_origin)?;
                sanitized_deltas.push(VfsDelta::Mkdir {
                    path: safe_path.as_str().to_owned(),
                });
            }
            VfsDelta::Remove { path } => {
                let safe_path = PassiveOnlySanitizer::sanitize(&path, allowed_origin)?;
                sanitized_deltas.push(VfsDelta::Remove {
                    path: safe_path.as_str().to_owned(),
                });
            }
        }
    }

    Ok(ShellSimResponse {
        stdout,
        stderr,
        exit_code: parsed.exit_code,
        vfs_deltas: sanitized_deltas,
    })
}

fn parse_and_sanitize_http_response(
    raw_content: &str,
    allowed_origin: &str,
) -> Result<SafeDeceptionPayload, LlmError> {
    let parsed: RawHttpSimResponse = serde_json::from_str(raw_content)
        .map_err(|err| LlmError::InvalidResponse(format!("invalid HTTP JSON payload: {err}")))?;
    Ok(PassiveOnlySanitizer::sanitize(&parsed.body, allowed_origin)?)
}

fn build_tier_backend(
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
    if let Some(ref key) = cfg.api_key
        && key.trim().is_empty()
    {
        return Err(LlmError::InvalidConfig(
            "api_key must not be empty when set".to_owned(),
        ));
    }

    Ok(TierBackend {
        endpoint_url,
        model: cfg.model,
        api_key: cfg.api_key,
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

    if rest.is_empty() || rest.starts_with('/') || rest.chars().any(char::is_control) || rest.chars().any(char::is_whitespace) {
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
    match env::var(name) {
        Ok(val) if !val.trim().is_empty() => Ok(Some(val)),
        Ok(_) => Err(LlmError::InvalidConfig(format!(
            "environment variable `{name}` is empty"
        ))),
        Err(_) => Err(LlmError::InvalidConfig(format!(
            "environment variable `{name}` is not set"
        ))),
    }
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, CallFailure> {
    if let Some(content_len) = response.content_length()
        && u64::try_from(max_bytes).is_ok_and(|max_u64| content_len > max_u64)
    {
        let reported = usize::try_from(content_len).unwrap_or(usize::MAX);
        return Err(CallFailure::TooLarge {
            bytes: reported,
            max: max_bytes,
        });
    }

    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| CallFailure::Transport(err.to_string()))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(CallFailure::TooLarge {
                bytes: next_len,
                max: max_bytes,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_error_preview(mut response: reqwest::Response, api_key: Option<&str>) -> String {
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Ok(Some(chunk)) = response.chunk().await {
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let take = chunk.len().min(remaining);
        if let Some(slice) = chunk.get(..take) {
            buf.extend_from_slice(slice);
        }
        if take < chunk.len() {
            truncated = true;
            break;
        }
    }
    redact_and_truncate_preview(&buf, api_key, truncated)
}

fn redact_and_truncate_preview(raw: &[u8], api_key: Option<&str>, truncated: bool) -> String {
    let mut text = String::from_utf8_lossy(raw).into_owned();
    if let Some(key) = api_key
        && !key.is_empty()
    {
        text = text.replace(key, "[REDACTED]");
        if truncated {
            let preview_byte_end = text
                .char_indices()
                .nth(ERROR_PREVIEW_CHARS)
                .map_or(text.len(), |(idx, _)| idx);
            for prefix_len in (1..key.len()).rev() {
                if key.is_char_boundary(prefix_len)
                    && let Some(prefix) = key.get(..prefix_len)
                    && text.ends_with(prefix)
                {
                    let start = text.len().saturating_sub(prefix_len);
                    if start < preview_byte_end {
                        text.truncate(start);
                        text.push_str("[REDACTED]");
                    }
                    break;
                }
            }
        }
    }
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(ERROR_PREVIEW_CHARS)
        .collect()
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
}
