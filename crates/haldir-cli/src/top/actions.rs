use std::net::IpAddr;
use std::time::Duration;

use haldir_core::canonical_ip;
use haldir_enforce::{HEADER_SIGNATURE_256, compute_hmac_sha256_header};
use haldir_storage::SqliteStore;
use serde::Deserialize;

use crate::secrets::read_env_or_file;

use super::client::{http_get, http_post, now_unix_ms};
use super::discovery::{DiscoveredConfig, format_elapsed};
use super::filters::InspectTarget;
use super::model::BanRow;
use super::state::TuiState;

const LIVE_ADMIN_GET_TIMEOUT: Duration = Duration::from_millis(800);
const LIVE_ADMIN_POST_TIMEOUT: Duration = Duration::from_secs(2);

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
}

#[derive(Debug, Deserialize)]
struct AdminUnbanResp {
    #[serde(default)]
    memory_removed: usize,
    #[serde(default)]
    storage_removed: usize,
}

/// Extracts an IPv4 or IPv6 address from TUI actor/target strings such as
/// `"203.0.113.42"`, `"sess:203.0.113.42:85142c"`, `"203.0.113.42 (session:85142c)"`,
/// or `"sess:2001:db8::1:abcd12"`.
pub fn extract_ip_from_target(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Some(after_sess) = trimmed.strip_prefix("sess:")
        && let Some((ip_part, _fp)) = after_sess.rsplit_once(':')
        && let Ok(ip) = ip_part.trim().parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    if let Some(first_word) = trimmed.split_whitespace().next()
        && let Ok(ip) = first_word.parse::<IpAddr>()
    {
        return Some(canonical_ip(ip));
    }
    None
}

/// Polls `GET /_haldir/admin/bans` on the live daemon to synchronize in-memory `BanTable` entries.
pub(crate) async fn poll_live_bans(admin_base_url: &str, now_ms: u64) -> Option<Vec<BanRow>> {
    let url = format!("{}/_haldir/admin/bans", admin_base_url.trim_end_matches('/'));
    let resp = http_get(&url, "application/json", &[], LIVE_ADMIN_GET_TIMEOUT).await.ok()?;
    if !(200..300).contains(&resp.status) {
        return None;
    }
    let parsed: AdminBansResp = serde_json::from_str(&resp.body).ok()?;
    let rows = parsed
        .bans
        .into_iter()
        .enumerate()
        .map(|(idx, entry)| {
            let action = match (entry.kind.as_str(), entry.verdict.as_str()) {
                ("credential", _) => "revoke_cred",
                ("cidr", "drop" | "block") => "drop_cidr",
                (_, "tarpit") => "tarpit_ip",
                (_, "drop" | "block") => "drop_ip",
                (_, other) => other,
            };
            let status = if entry.expires_at_ms == 0 {
                "permanent".to_owned()
            } else {
                let rem_secs = entry.expires_at_ms.saturating_sub(now_ms) / 1_000;
                format!("active ({})", format_elapsed(rem_secs))
            };
            BanRow {
                id: format!("ram-{:03}", idx.saturating_add(1)),
                action: action.to_owned(),
                target: entry.target,
                status,
                created: "LIVE RAM".to_owned(),
            }
        })
        .collect();
    Some(rows)
}

/// Executes a live unban across SQLite WAL and the daemon's `POST /_haldir/admin/unban` endpoint.
pub(crate) async fn execute_live_unban(
    cfg: &DiscoveredConfig,
    store: Option<&SqliteStore>,
    ip: IpAddr,
) -> Result<String, String> {
    let canon = canonical_ip(ip);
    let local_db = match store {
        Some(handle) => handle.unban_ip_async(canon).await.unwrap_or(0),
        None => 0,
    };

    let url = format!("{}/_haldir/admin/unban", cfg.admin_base_url().trim_end_matches('/'));
    let body = serde_json::to_vec(&serde_json::json!({ "ip": canon.to_string() }))
        .map_err(|e| format!("serialize unban: {e}"))?;
    let sig_header = match cfg.ingest_secret_env.as_deref() {
        Some(env_name) => match read_env_or_file(env_name) {
            Ok(Some(secret)) => compute_hmac_sha256_header(secret.as_bytes(), &body).ok(),
            _ => None,
        },
        None => None,
    };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(sig) = sig_header.as_deref() {
        headers.push((HEADER_SIGNATURE_256, sig));
    }

    match http_post(&url, "application/json", &headers, &body, LIVE_ADMIN_POST_TIMEOUT).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let parsed: AdminUnbanResp = serde_json::from_str(&resp.body).unwrap_or(AdminUnbanResp {
                memory_removed: 0,
                storage_removed: 0,
            });
            let total_db = local_db.saturating_add(parsed.storage_removed);
            Ok(format!("Unbanned {canon} (mem={} db={total_db})", parsed.memory_removed))
        }
        Ok(resp) => Err(format!("Unban HTTP {}: {}", resp.status, resp.body.trim())),
        Err(_) if store.is_some() => Ok(format!("Unbanned {canon} in SQLite (db={local_db})")),
        Err(err) => Err(format!("Unban failed: {err}")),
    }
}

/// Requeues all dead-letter enforcement outbox rows in SQLite WAL for immediate retry.
pub(crate) async fn execute_requeue_dead_letters(store: Option<&SqliteStore>) -> Result<String, String> {
    let Some(handle) = store else {
        return Err("No SQLite DB connected for requeue".to_owned());
    };
    let count = handle
        .requeue_dead_letter_outbox_async(now_unix_ms())
        .await
        .map_err(|e| format!("Requeue failed: {e}"))?;
    Ok(format!("Requeued {count} dead-letter row(s)"))
}

impl TuiState {
    pub fn selected_actor_ip(&self) -> Option<IpAddr> {
        match self.selected_inspect_target()? {
            InspectTarget::Event(ev) => extract_ip_from_target(&ev.actor),
            InspectTarget::Ban(ban) => extract_ip_from_target(&ban.target),
        }
    }

    pub fn request_unban_selected(&mut self) {
        if self.is_demo {
            self.set_toast("Unban unavailable in --demo mode".to_owned(), self.last_updated_ms);
            return;
        }
        match self.selected_actor_ip() {
            Some(ip) => self.confirm_unban = Some(ip),
            None => self.set_toast("No IP on selected row to unban".to_owned(), self.last_updated_ms),
        }
    }

    pub fn request_requeue_dead_letters(&mut self) {
        if self.is_demo {
            self.set_toast("Requeue unavailable in --demo mode".to_owned(), self.last_updated_ms);
            return;
        }
        let dead = self.store.as_ref().map_or(0, |s| s.counts.outbox_dead_letter);
        if dead > 0 {
            self.confirm_requeue = true;
        } else {
            self.set_toast("No dead-letter outbox rows to requeue".to_owned(), self.last_updated_ms);
        }
    }

    /// Live HTML/semantic comment trap count (tracks real prod semantic bait trips too).
    pub fn html_comment_trips(&self) -> u64 {
        if self.is_demo {
            return self.demo_html_trap_hits;
        }
        let prod = self
            .events
            .iter()
            .filter(|ev| {
                let r = ev.reason.to_ascii_lowercase();
                r.contains("semantic") || r.contains("build-ref") || r.contains("_internal/audit")
            })
            .count() as u64;
        prod.max(self.demo_html_trap_hits)
    }
}
