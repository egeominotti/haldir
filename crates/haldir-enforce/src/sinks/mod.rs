//! Plug-and-play external enforcement and alerting connectors.

pub mod alerts;
mod alerts_format;
pub mod cloudflare;
pub mod crowdsec;
mod crowdsec_auth;
pub mod peer_client;
pub mod peer_sync;
pub mod peer_tls;

use std::time::Duration;

use reqwest::redirect::Policy;

use crate::EnforceError;

pub use alerts::{AlertFormat, AlertSinkEnforcer};
pub use cloudflare::{CloudflareListEnforcer, DEFAULT_CLOUDFLARE_API_BASE_URL};
pub use crowdsec::CrowdSecLapiEnforcer;
pub use haldir_core::{PEER_SYNC_VERSION, PeerSyncEnvelope};
pub use peer_client::{PeerCallOutcome, PeerMeshClient};
pub use peer_sync::{HEADER_TIMESTAMP, PEER_SYNC_PATH, PeerSyncEnforcer, compute_v2_hmac_header};
pub use peer_tls::PeerTlsClientConfig;

pub(crate) const SINK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SINK_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_ERROR_BODY_BYTES: usize = 4096;
const ERROR_PREVIEW_CHARS: usize = 256;

pub(crate) fn build_sink_http_client(label: &str) -> Result<reqwest::Client, EnforceError> {
    // `reqwest` uses `rustls` with `aws-lc-rs` (hybrid PQ `X25519MLKEM768`) by default.
    reqwest::Client::builder()
        .user_agent(concat!("haldir/", env!("CARGO_PKG_VERSION")))
        .redirect(Policy::none())
        .connect_timeout(SINK_CONNECT_TIMEOUT)
        .timeout(SINK_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| {
            EnforceError::InvalidConfig(format!("failed to build {label} HTTP client: {err}"))
        })
}

pub(crate) fn validate_http_url(raw: &str, label: &str) -> Result<reqwest::Url, EnforceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EnforceError::InvalidConfig(format!(
            "{label} URL must not be empty"
        )));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| EnforceError::InvalidConfig(format!("invalid {label} URL: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(EnforceError::InvalidConfig(format!(
            "unsupported {label} URL scheme '{}'",
            parsed.scheme()
        )));
    }
    Ok(parsed)
}

pub(crate) fn effective_ttl_secs(cmd_ttl: u64, action_ttl: Option<u64>) -> u64 {
    match action_ttl {
        Some(ttl) if ttl > 0 => ttl,
        _ => cmd_ttl,
    }
}

pub(crate) fn sanitize_secret(input: &str, secret: &str) -> String {
    if secret.is_empty() {
        return input.to_owned();
    }
    input.replace(secret, "<redacted>")
}

pub(crate) fn sanitize_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "<redacted>");
        }
    }
    out
}

pub(crate) async fn read_redacted_error_preview(
    resp: reqwest::Response,
    secret: &str,
) -> String {
    read_redacted_error_preview_multi(resp, &[secret]).await
}

pub(crate) async fn read_redacted_error_preview_multi(
    mut resp: reqwest::Response,
    secrets: &[&str],
) -> String {
    let mut buf = Vec::new();
    while buf.len() < MAX_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_ERROR_BODY_BYTES - buf.len();
                let take = remaining.min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    // Redact before truncating so a secret straddling the preview boundary is never exposed.
    let redacted = sanitize_secrets(&text, secrets);
    redacted.chars().take(ERROR_PREVIEW_CHARS).collect()
}

/// Formats a Unix epoch timestamp in milliseconds as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_rfc3339_utc(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1000;
    let days = (total_secs / 86_400) as i64;
    let sec_of_day = total_secs % 86_400;
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;

    // Howard Hinnant `civil_from_days` algorithm (days since 1970-01-01).
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}
