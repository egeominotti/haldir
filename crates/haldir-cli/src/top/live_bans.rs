use std::time::Duration;

use serde::Deserialize;

use crate::admin_auth::sign_admin_request;

use super::client::http_get_up_to;
use super::model::BanRow;
use super::timefmt::format_elapsed;

/// Polling runs off the interface thread, so a long list may take its time.
pub(crate) const LIVE_BANS_TIMEOUT: Duration = Duration::from_secs(5);
/// About 300,000 session bans; the daemon answers with roughly 110 bytes for each.
pub(crate) const MAX_LIVE_BANS_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct AdminBansResp {
    bans: Vec<AdminBanEntry>,
}

#[derive(Debug, Deserialize)]
struct AdminBanEntry {
    kind: String,
    target: String,
    verdict: String,
    expires_at_ms: u64,
    #[serde(default)]
    allowlisted: bool,
}

/// Reads the bans the daemon is enforcing right now (`GET /_haldir/admin/bans`).
pub async fn poll_live_bans(admin_base_url: &str, now_ms: u64) -> Result<Vec<BanRow>, String> {
    poll_live_bans_with_secret(admin_base_url, None, now_ms).await
}

/// Reads live bans from `GET /_haldir/admin/bans`, attaching timestamp-bound `v2` HMAC-SHA256
/// headers when `secret_env` resolves via environment or `*_FILE`.
pub async fn poll_live_bans_with_secret(
    admin_base_url: &str,
    secret_env: Option<&str>,
    now_ms: u64,
) -> Result<Vec<BanRow>, String> {
    let path = "/_haldir/admin/bans";
    let url = format!("{}{path}", admin_base_url.trim_end_matches('/'));
    let auth = sign_admin_request(secret_env, "GET", path, b"");
    let headers = auth.as_pairs();
    let resp =
        http_get_up_to(&url, "application/json", &headers, LIVE_BANS_TIMEOUT, MAX_LIVE_BANS_BYTES)
            .await
            .map_err(|err| err.to_string())?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP {}", resp.status));
    }
    let parsed: AdminBansResp =
        serde_json::from_str(&resp.body).map_err(|err| format!("unexpected answer: {err}"))?;
    Ok(parsed.bans.into_iter().enumerate().map(|(i, entry)| ban_row(i, entry, now_ms)).collect())
}

fn ban_row(index: usize, entry: AdminBanEntry, now_ms: u64) -> BanRow {
    let action = match (entry.kind.as_str(), entry.verdict.as_str()) {
        ("credential", _) => "revoke_cred",
        ("workload", _) => "isolate_pod",
        ("cidr", "tarpit") => "tarpit_cidr",
        ("cidr", "drop" | "block") => "drop_cidr",
        (_, "tarpit") => "tarpit_ip",
        (_, "drop" | "block") => "drop_ip",
        (_, other) => other,
    };
    let status = if entry.expires_at_ms == 0 {
        "permanent".to_owned()
    } else {
        format!("active ({})", format_elapsed(entry.expires_at_ms.saturating_sub(now_ms) / 1_000))
    };
    BanRow {
        id: format!("ram-{:03}", index.saturating_add(1)),
        action: action.to_owned(),
        target: entry.target,
        status,
        created: "LIVE RAM".to_owned(),
        expires_at_ms: entry.expires_at_ms,
        allowlisted: entry.allowlisted,
    }
}
