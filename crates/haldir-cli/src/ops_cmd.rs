use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use haldir_core::HaldirConfig;
use haldir_storage::{DeadLetterRow, SqliteStore};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::admin_auth::sign_admin_request;
use crate::error::CliError;
use crate::ops_format::command_to_ban_entry;
use crate::runtime_wiring::{build_alert_sink_enforcer, now_unix_ms};
use crate::sandbox::is_memory_sqlite_path;
use crate::secrets::{NODE_KEY_FILENAME, sqlite_data_dir};
use crate::top::client::http_get_up_to;
use crate::top::discovery::normalize_connect_host;
use crate::top::live_bans::{LIVE_BANS_TIMEOUT, MAX_LIVE_BANS_BYTES};

pub use crate::ops_format::{format_bans_table, format_dead_letters_table};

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
    /// Network bans that still block the target, narrowest first.
    pub still_covered_by: Vec<String>,
    /// Bans on addresses, sessions and smaller networks inside a target network.
    pub bans_inside: usize,
    /// Firewalls and services that may still block the target, and why.
    pub not_lifted: Vec<haldir_enforce::NotLifted>,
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

/// Returns the path next to the configuration for a relative `storage.sqlite_path`, `None` for an
/// absolute or in-memory one.
pub(crate) fn sqlite_path_beside_config(config_path: &Path, cfg: &HaldirConfig) -> Option<PathBuf> {
    let raw = Path::new(&cfg.storage.sqlite_path);
    if raw.is_absolute() || is_memory_sqlite_path(&cfg.storage.sqlite_path) {
        return None;
    }
    let base = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Some(base.join(raw))
}

/// Resolves `cfg.storage.sqlite_path` relative to `config_path`'s directory when non-absolute.
pub fn resolve_sqlite_path_for_config(config_path: &Path, cfg: &HaldirConfig) -> PathBuf {
    let raw = PathBuf::from(&cfg.storage.sqlite_path);
    match sqlite_path_beside_config(config_path, cfg) {
        Some(beside) if beside.is_file() || !raw.is_file() => beside,
        _ => raw,
    }
}

/// Resolves the database of the daemon itself: next to the configuration, where the operator commands
/// look. A daemon that already has its database or node key in the working directory keeps it, so an
/// upgrade never swaps the database, and so does one that cannot write next to the configuration.
pub fn resolve_daemon_sqlite_path(config_path: &Path, cfg: &HaldirConfig) -> String {
    let raw = &cfg.storage.sqlite_path;
    let Some(beside) = sqlite_path_beside_config(config_path, cfg) else {
        return raw.clone();
    };
    let shared = beside.to_string_lossy().into_owned();
    let (raw_dir, shared_dir) = (sqlite_data_dir(raw), sqlite_data_dir(&shared));
    let same_dir = fs::canonicalize(&raw_dir)
        .is_ok_and(|a| fs::canonicalize(&shared_dir).is_ok_and(|b| a == b));
    let in_use = Path::new(raw).is_file() || raw_dir.join(NODE_KEY_FILENAME).is_file();
    // The database itself is not opened: closing it again would drop the locks of a running daemon.
    let usable = || create_private_dir(&shared_dir).is_ok() && tempfile::tempfile_in(&shared_dir).is_ok();
    let shown = |p: &str| std::path::absolute(p).unwrap_or_else(|_| p.into()).display().to_string();
    if same_dir || (!in_use && usable()) {
        info!(database = shown(&shared), "relative storage.sqlite_path: using the database next to the configuration");
        return shared;
    }
    warn!(
        database = shown(raw), operator_database = shown(&shared),
        "relative storage.sqlite_path: the daemon uses its working directory, operator commands started elsewhere do not; set an absolute path"
    );
    raw.clone()
}

/// Creates the data directory, which also holds key files, with access for its owner only.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir)
}

/// `cfg` with the database path of [`resolve_sqlite_path_for_config`]. Secrets are looked up next
/// to the database, so they need it as well.
pub(crate) fn config_with_resolved_database(config_path: &Path, cfg: &HaldirConfig) -> HaldirConfig {
    let mut resolved = cfg.clone();
    resolved.storage.sqlite_path =
        resolve_sqlite_path_for_config(config_path, cfg).to_string_lossy().into_owned();
    resolved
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

/// Queries live `GET /_haldir/admin/bans`, falling back to all active SQLite WAL rows. If a daemon
/// is there but its list could not be used, stderr says so.
pub async fn list_bans_cmd(
    config_path: &Path,
    cfg: &HaldirConfig,
) -> Result<BansListOutput, CliError> {
    let url = format!("http://{}/_haldir/admin/bans", normalize_connect_host(&cfg.http.admin_listen_addr));
    let auth = sign_admin_request(Some(&cfg.canary.ingest_secret_env), "GET", "/_haldir/admin/bans", b"");
    let headers = auth.as_pairs();
    let answer = http_get_up_to(&url, "application/json", &headers, LIVE_BANS_TIMEOUT, MAX_LIVE_BANS_BYTES).await;
    let unusable = match answer {
        Ok(resp) if (200..300).contains(&resp.status) => {
            match serde_json::from_str::<LiveBansResponse>(&resp.body) {
                Ok(LiveBansResponse { bans }) => {
                    return Ok(BansListOutput { source: "live_daemon", count: bans.len(), bans });
                }
                Err(err) => Some(format!("unexpected answer: {err}")),
            }
        }
        Ok(resp) => Some(format!("HTTP {}", resp.status)),
        Err(CliError::Connect { .. }) => None,
        Err(err) => Some(err.to_string()),
    };
    if let Some(reason) = unusable {
        let _ = writeln!(
            std::io::stderr(),
            "warning: no ban list from the daemon at `{url}` ({reason}); showing the saved bans"
        );
    }

    let db_path = resolve_sqlite_path_for_config(config_path, cfg);
    let Some(store) = open_sqlite_if_exists(db_path.clone()).await? else {
        return Err(CliError::Config(format!(
            "live daemon unreachable at `{url}` and SQLite database not found at `{}`",
            db_path.display()
        )));
    };
    let cmds_res = store
        .list_active_enforcements_async(now_unix_ms(), usize::MAX)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_relative_files_are_resolved_next_to_the_configuration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("haldir.toml");
        let mut cfg = HaldirConfig::default();
        for kept in [":memory:", "file::memory:?cache=shared", "/var/lib/haldir/haldir.db"] {
            cfg.storage.sqlite_path = kept.to_owned();
            assert_eq!(resolve_sqlite_path_for_config(&config, &cfg), PathBuf::from(kept));
        }
        cfg.storage.sqlite_path = "no-such-dir/haldir.db".to_owned();
        assert_eq!(resolve_sqlite_path_for_config(&config, &cfg), dir.path().join("no-such-dir/haldir.db"));
    }

    #[test]
    fn a_daemon_that_cannot_write_next_to_the_configuration_uses_its_working_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("haldir.toml");
        let mut cfg = HaldirConfig::default();
        cfg.storage.sqlite_path = "no-such-dir/haldir.db".to_owned();
        std::fs::write(dir.path().join("no-such-dir"), "a file, so no directory can be made here").expect("write");
        assert_eq!(resolve_daemon_sqlite_path(&config, &cfg), "no-such-dir/haldir.db");
        std::fs::remove_file(dir.path().join("no-such-dir")).expect("remove");
        let beside = dir.path().join("no-such-dir/haldir.db").display().to_string();
        assert_eq!(resolve_daemon_sqlite_path(&config, &cfg), beside);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let data = dir.path().join("no-such-dir");
            let mode = std::fs::metadata(&data).expect("data directory").permissions().mode();
            assert_eq!(mode & 0o077, 0, "it also holds key files: {mode:o}");

            // An operator command run by root made the database first; the service user cannot use it.
            std::fs::write(&beside, "").expect("write");
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o500)).expect("chmod");
            let root = tempfile::tempfile_in(&data).is_ok();
            let expected = if root { beside.as_str() } else { "no-such-dir/haldir.db" };
            assert_eq!(resolve_daemon_sqlite_path(&config, &cfg), expected);
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
    }
}
