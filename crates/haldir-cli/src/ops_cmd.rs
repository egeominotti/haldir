use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use haldir_core::{HaldirConfig, canonical_ip};
use haldir_enforce::{HEADER_SIGNATURE_256, compute_hmac_sha256_header};
use haldir_storage::{DeadLetterRow, SqliteStore};
use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::ops_format::command_to_ban_entry;
use crate::runtime_wiring::{build_alert_sink_enforcer, now_unix_ms};
use crate::secrets::read_env_or_file;
use crate::top::client::{http_get, http_post};
use crate::top::discovery::normalize_connect_host;

pub use crate::ops_format::{format_bans_table, format_dead_letters_table};

const ADMIN_GET_TIMEOUT: Duration = Duration::from_secs(1);
const ADMIN_POST_TIMEOUT: Duration = Duration::from_secs(2);
const SQLITE_BANS_LIMIT: usize = 200;

/// Single active ban entry returned by `haldir bans list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanListEntry {
    pub kind: String,
    pub target: String,
    pub verdict: String,
    pub expires_at_ms: u64,
}

/// Structured output emitted by `haldir bans list`.
#[derive(Debug, Clone, Serialize)]
pub struct BansListOutput {
    pub source: &'static str,
    pub count: usize,
    pub bans: Vec<BanListEntry>,
}

/// Structured output emitted by `haldir unban` / `haldir bans unban`.
#[derive(Debug, Clone, Serialize)]
pub struct UnbanOutput {
    pub status: &'static str,
    pub ip: String,
    pub memory_removed: usize,
    pub storage_removed: usize,
    pub live_daemon_notified: bool,
}

/// Structured output emitted by `haldir bans requeue-dead-letters`.
#[derive(Debug, Clone, Serialize)]
pub struct RequeueOutput {
    pub requeued: usize,
}

/// Structured output emitted by `haldir test-alert`.
#[derive(Debug, Clone, Serialize)]
pub struct TestAlertOutput {
    pub status: &'static str,
    pub http_status: u16,
    pub format: String,
}

#[derive(Debug, Deserialize)]
struct LiveBansResponse {
    bans: Vec<BanListEntry>,
}

#[derive(Debug, Deserialize)]
struct LiveUnbanResponse {
    #[serde(default)]
    memory_removed: usize,
    #[serde(default)]
    storage_removed: usize,
}

/// Resolves `cfg.storage.sqlite_path` relative to `config_path`'s directory when non-absolute.
pub fn resolve_sqlite_path_for_config(config_path: &Path, cfg: &HaldirConfig) -> PathBuf {
    let raw = PathBuf::from(&cfg.storage.sqlite_path);
    if raw.is_absolute() {
        return raw;
    }
    let base = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let joined = base.join(&raw);
    if joined.is_file() || !raw.is_file() {
        joined
    } else {
        raw
    }
}

pub(crate) async fn open_sqlite_if_exists(db_path: PathBuf) -> Result<Option<SqliteStore>, CliError> {
    tokio::task::spawn_blocking(move || {
        if !db_path.is_file() {
            return Ok(None);
        }
        SqliteStore::open(&db_path).map(Some).map_err(CliError::from)
    })
    .await
    .map_err(|err| CliError::TaskJoin(err.to_string()))?
}

/// Queries live `GET /_haldir/admin/bans` (1s timeout), falling back to SQLite WAL active rows.
pub async fn list_bans_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
) -> Result<BansListOutput, CliError> {
    let url = format!(
        "http://{}/_haldir/admin/bans",
        normalize_connect_host(&cfg.http.admin_listen_addr)
    );
    if let Ok(resp) = http_get(&url, "application/json", &[], ADMIN_GET_TIMEOUT).await
        && (200..300).contains(&resp.status)
        && let Ok(parsed) = serde_json::from_str::<LiveBansResponse>(&resp.body)
    {
        return Ok(BansListOutput {
            source: "live_daemon",
            count: parsed.bans.len(),
            bans: parsed.bans,
        });
    }

    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let Some(store) = open_sqlite_if_exists(db_path.clone()).await? else {
        return Err(CliError::Config(format!(
            "live daemon unreachable at `{url}` and SQLite database not found at `{}`",
            db_path.display()
        )));
    };
    let cmds_res = store
        .list_active_enforcements_async(now_unix_ms(), SQLITE_BANS_LIMIT)
        .await;
    let close_res = store.close_async().await;
    let cmds = cmds_res?;
    close_res?;
    let bans: Vec<BanListEntry> = cmds.iter().map(command_to_ban_entry).collect();
    Ok(BansListOutput {
        source: "sqlite",
        count: bans.len(),
        bans,
    })
}

/// Removes active bans for `ip` from SQLite WAL and notifies the live daemon admin endpoint.
pub async fn unban_ip_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    ip: IpAddr,
) -> Result<UnbanOutput, CliError> {
    let canon_ip = canonical_ip(ip);
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let (has_db, local_removed) = match open_sqlite_if_exists(db_path.clone()).await? {
        Some(store) => {
            let removed_res = store.unban_ip_async(canon_ip).await;
            let close_res = store.close_async().await;
            let removed = removed_res?;
            close_res?;
            (true, removed)
        }
        None => (false, 0),
    };

    let url = format!(
        "http://{}/_haldir/admin/unban",
        normalize_connect_host(&cfg.http.admin_listen_addr)
    );
    let body = serde_json::to_vec(&serde_json::json!({ "ip": canon_ip.to_string() }))?;
    let sig_header = match read_env_or_file(&cfg.canary.ingest_secret_env)? {
        Some(secret) => Some(compute_hmac_sha256_header(secret.as_bytes(), &body)?),
        None => None,
    };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(sig) = sig_header.as_deref() {
        headers.push((HEADER_SIGNATURE_256, sig));
    }

    match http_post(&url, "application/json", &headers, &body, ADMIN_POST_TIMEOUT).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let parsed: LiveUnbanResponse = serde_json::from_str(&resp.body)?;
            Ok(UnbanOutput {
                status: "unbanned",
                ip: canon_ip.to_string(),
                memory_removed: parsed.memory_removed,
                storage_removed: local_removed.saturating_add(parsed.storage_removed),
                live_daemon_notified: true,
            })
        }
        Ok(resp) => Err(CliError::Config(format!(
            "live daemon rejected unban with HTTP {}: {}",
            resp.status,
            resp.body.trim()
        ))),
        Err(err) if !has_db => Err(CliError::Config(format!(
            "live daemon unreachable ({err}) and SQLite database not found at `{}`",
            db_path.display()
        ))),
        Err(_) => Ok(UnbanOutput {
            status: "unbanned",
            ip: canon_ip.to_string(),
            memory_removed: 0,
            storage_removed: local_removed,
            live_daemon_notified: false,
        }),
    }
}

/// Lists up to `limit` enforcement outbox rows currently in `dead_letter` status.
pub fn list_dead_letters_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
    limit: usize,
) -> Result<Vec<DeadLetterRow>, CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    if !db_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`",
            db_path.display()
        )));
    }
    let store = SqliteStore::open(&db_path)?;
    let rows = store.list_dead_letter_outbox(limit.clamp(1, 1_000))?;
    store.close()?;
    Ok(rows)
}

/// Requeues all `dead_letter` outbox rows back to `pending` for immediate retry.
pub fn requeue_dead_letters_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
) -> Result<RequeueOutput, CliError> {
    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    if !db_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`",
            db_path.display()
        )));
    }
    let store = SqliteStore::open(&db_path)?;
    let requeued = store.requeue_dead_letter_outbox(now_unix_ms())?;
    store.close()?;
    Ok(RequeueOutput { requeued })
}

/// Dispatches a synthetic connectivity test to the configured Slack/Discord/OCSF alert sink.
pub async fn test_alert_cmd(cfg: &HaldirConfig) -> Result<TestAlertOutput, CliError> {
    let Some(sink) = build_alert_sink_enforcer(cfg)? else {
        return Err(CliError::Config(
            "no alert webhook configured: set enforce.alert_webhook_url or enforce.alert_webhook_url_env and enforce.alert_format".to_owned(),
        ));
    };
    let http_status = sink.send_test_alert().await?;
    Ok(TestAlertOutput {
        status: "delivered",
        http_status,
        format: cfg.enforce.alert_format.clone().unwrap_or_default(),
    })
}
