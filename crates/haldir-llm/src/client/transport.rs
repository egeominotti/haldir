use haldir_core::{LlmTier, PassiveOnlySanitizer, VfsDelta};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use tracing::{debug, warn};

use crate::prompt::ChatMessage;

use super::types::{
    CallFailure, ChatCompletionReply, ChatCompletionRequest, ChatCompletionResponse, ChatUsage,
    RawHttpSimResponse, RawShellSimResponse, ResponseFormat,
};
use super::{HttpSimResponse, LlmError, ShellSimResponse, TierBackend};

const MAX_ERROR_BODY_BYTES: usize = 4096;
const ERROR_PREVIEW_CHARS: usize = 256;

pub(super) async fn execute_chat_request(
    client: &reqwest::Client,
    backend: &TierBackend,
    tier: LlmTier,
    messages: &[ChatMessage],
    max_output_tokens: u32,
    max_response_bytes: usize,
) -> Result<ChatCompletionReply, LlmError> {
    let guard = backend
        .breaker
        .acquire()
        .ok_or(LlmError::CircuitOpen { tier })?;

    let payload = ChatCompletionRequest {
        model: &backend.model,
        messages,
        max_tokens: max_output_tokens,
        temperature: 0.2,
        response_format: ResponseFormat {
            kind: "json_object",
        },
    };

    let body_bytes = match serde_json::to_vec(&payload) {
        Ok(bytes) => bytes,
        Err(err) => {
            guard.record_failure();
            return Err(LlmError::Transport(scrub_api_key(
                &err.to_string(),
                backend.api_key.as_deref(),
            )));
        }
    };

    let mut req_builder = client
        .post(&backend.endpoint_url)
        .header(CONTENT_TYPE, "application/json")
        .timeout(backend.timeout)
        .body(body_bytes);

    if let Some(ref header) = backend.auth_header {
        req_builder = req_builder.header(AUTHORIZATION, header.clone());
    }

    let timeout_ms = u64::try_from(backend.timeout.as_millis()).unwrap_or(u64::MAX);
    let outcome = tokio::time::timeout(backend.timeout, async {
        let response = req_builder.send().await.map_err(|err| map_reqwest_err(err, backend.api_key.as_deref()))?;

        let status = response.status();
        if !status.is_success() {
            let preview = read_error_preview(response, backend.api_key.as_deref()).await;
            return Err(CallFailure::HttpStatus {
                status: status.as_u16(),
                body_preview: preview,
            });
        }

        let body =
            read_bounded_body(response, max_response_bytes, backend.api_key.as_deref()).await?;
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

    let tokens_used = envelope.usage.as_ref().and_then(ChatUsage::resolved_tokens);
    let Some(content) = envelope.choices.into_iter().next().and_then(|c| c.message.content) else {
        guard.record_failure();
        return Err(LlmError::InvalidResponse("chat completion missing choices[0].message.content".to_owned()));
    };

    // Valid HTTP 200 envelope received; downstream schema or sanitizer rejections must not
    // trip the availability circuit breaker.
    guard.record_success();
    debug!(?tier, bytes = raw_bytes.len(), tokens_used, "LLM completion received");
    Ok(ChatCompletionReply { content, tokens_used })
}

pub(super) fn parse_and_sanitize_shell_response(
    raw_content: &str,
    allowed_origin: &str,
    tokens_used: Option<u32>,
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
            // A model knows no times, and does not set any.
            VfsDelta::Times { .. } => {}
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
        tokens_used,
    })
}

pub(super) fn parse_and_sanitize_http_response(
    raw_content: &str,
    allowed_origin: &str,
    tokens_used: Option<u32>,
) -> Result<HttpSimResponse, LlmError> {
    let parsed: RawHttpSimResponse = serde_json::from_str(raw_content)
        .map_err(|err| LlmError::InvalidResponse(format!("invalid HTTP JSON payload: {err}")))?;
    Ok(HttpSimResponse {
        payload: PassiveOnlySanitizer::sanitize(&parsed.body, allowed_origin)?,
        tokens_used,
    })
}

async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
    api_key: Option<&str>,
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
    while let Some(chunk) = response.chunk().await.map_err(|err| map_reqwest_err(err, api_key))? {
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

fn map_reqwest_err(err: reqwest::Error, api_key: Option<&str>) -> CallFailure {
    if err.is_timeout() { CallFailure::Timeout }
    else { CallFailure::Transport(scrub_api_key(&err.to_string(), api_key)) }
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

pub(super) fn scrub_api_key(text: &str, api_key: Option<&str>) -> String {
    match api_key {
        Some(key) if !key.is_empty() => text.replace(key, "[REDACTED]"),
        _ => text.to_owned(),
    }
}

fn redact_and_truncate_preview(raw: &[u8], api_key: Option<&str>, truncated: bool) -> String {
    let mut text = scrub_api_key(&String::from_utf8_lossy(raw), api_key);
    if let Some(key) = api_key
        && !key.is_empty()
        && truncated
    {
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
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(ERROR_PREVIEW_CHARS)
        .collect()
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
