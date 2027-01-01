#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod circuit_breaker;
pub mod client;
pub mod prompt;

pub use circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitState};
pub use client::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIER1_TIMEOUT_MS, DEFAULT_TIER2_TIMEOUT_MS, DeceptionLlm, HttpSimRequest,
    HttpSimResponse, LlmBackendConfig, LlmError, OpenAiCompatLlm, ShellSimRequest,
    ShellSimResponse, TierEndpointConfig,
};
pub use prompt::{ChatMessage, build_http_messages, build_shell_messages};
