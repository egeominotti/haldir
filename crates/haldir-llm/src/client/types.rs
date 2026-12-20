use haldir_core::{LlmTier, SafeDeceptionPayload, SanitizerViolation, VfsDelta};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::prompt::ChatMessage;

/// Request payload passed to [`DeceptionLlm::simulate_shell`](super::DeceptionLlm::simulate_shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSimRequest {
    pub tier: LlmTier,
    pub session_id: String,
    pub cwd: String,
    pub command: String,
    pub history: Vec<String>,
    pub allowed_origin: String,
}

/// Request payload passed to [`DeceptionLlm::simulate_http`](super::DeceptionLlm::simulate_http).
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

/// Sanitized shell simulation response returned by [`DeceptionLlm::simulate_shell`](super::DeceptionLlm::simulate_shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShellSimResponse {
    pub stdout: SafeDeceptionPayload,
    pub stderr: SafeDeceptionPayload,
    pub exit_code: i32,
    pub vfs_deltas: Vec<VfsDelta>,
}

/// Errors produced by [`OpenAiCompatLlm`](super::OpenAiCompatLlm) or any [`DeceptionLlm`](super::DeceptionLlm) implementation.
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

/// Strictly typed OpenAI-compatible request body with zero `tools`, `tool_choice`, `functions`,
/// or `function_call` fields so tool definitions can never be emitted.
#[derive(Serialize)]
pub(super) struct ChatCompletionRequest<'a> {
    pub(super) model: &'a str,
    pub(super) messages: &'a [ChatMessage],
    pub(super) max_tokens: u32,
    pub(super) temperature: f32,
    pub(super) response_format: ResponseFormat<'a>,
}

#[derive(Serialize)]
pub(super) struct ResponseFormat<'a> {
    #[serde(rename = "type")]
    pub(super) kind: &'a str,
}

#[derive(Deserialize)]
pub(super) struct ChatCompletionResponse {
    pub(super) choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
pub(super) struct ChatChoice {
    pub(super) message: ChatChoiceMessage,
}

#[derive(Deserialize)]
pub(super) struct ChatChoiceMessage {
    pub(super) content: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RawShellSimResponse {
    pub(super) stdout: String,
    #[serde(default)]
    pub(super) stderr: String,
    pub(super) exit_code: i32,
    #[serde(default)]
    pub(super) vfs_deltas: Vec<VfsDelta>,
}

#[derive(Deserialize)]
pub(super) struct RawHttpSimResponse {
    pub(super) body: String,
}

pub(super) enum CallFailure {
    Timeout,
    Transport(String),
    TooLarge { bytes: usize, max: usize },
    HttpStatus { status: u16, body_preview: String },
}
