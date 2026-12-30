use haldir_storage::SqliteStore;

pub use crate::ops_unban::UnbanTarget;
use crate::config_lookup::load_located_config;
use crate::ops_unban::{DaemonAnswer, ask_daemon, kept_without_daemon, unban_saved};
use crate::runtime_wiring::now_unix_ms;

use super::discovery::DiscoveredConfig;

/// Lifts every ban on `target` and describes the outcome for the operator. If the daemon refuses
/// or does not answer nothing is removed; only when none is listening is the saved ban removed
/// directly from SQLite.
pub async fn execute_live_unban(
    cfg: &DiscoveredConfig,
    store: Option<&SqliteStore>,
    target: UnbanTarget,
) -> Result<String, String> {
    let secret_env = cfg.ingest_secret_env.as_deref();
    let asked_at_ms = now_unix_ms();
    let (active, saved, remaining, not_lifted) = match ask_daemon(&cfg.admin_base_url(), secret_env, target).await? {
        DaemonAnswer::Lifted { active, saved, remaining, not_lifted } => {
            (active, saved, remaining.unwrap_or_default(), not_lifted)
        }
        DaemonAnswer::NotRunning { addr } => return unban_saved_only(cfg, store, target, asked_at_ms, &addr).await,
    };
    // The daemon already cleaned its own database; this only matters when top reads another one.
    let local = match store {
        Some(handle) => unban_saved(handle, target, asked_at_ms)
            .await
            .map_err(|e| format!("{target} unbanned on the daemon, saved ban not removed: {e}"))?,
        None => 0,
    };
    let saved = saved.saturating_add(local);
    if let Some(first) = not_lifted.first() {
        let drivers: Vec<&str> = not_lifted.iter().map(|n| n.driver.as_str()).collect();
        return Err(format!("{target} may still be blocked by {}: {}", drivers.join(", "), first.reason));
    }
    if active == 0 && saved == 0 {
        return Err(match target {
            UnbanTarget::Ip(_) => format!("No active ban on {target}; a network ban may cover it (press b)"),
            UnbanTarget::Cidr(_) => format!("No active ban on {target}"),
        });
    }
    if let Some(net) = remaining.covering.first() {
        return Err(format!("{target} is still blocked by the ban on {net} (press b); its own ban was lifted"));
    }
    Ok(format!("Unbanned {target} (active {active}, saved {saved})"))
}

async fn unban_saved_only(
    cfg: &DiscoveredConfig,
    store: Option<&SqliteStore>,
    target: UnbanTarget,
    asked_at_ms: u64,
    addr: &str,
) -> Result<String, String> {
    let Some(handle) = store else {
        return Err(format!("Unban failed: the daemon is not running at {addr} and no database is open"));
    };
    match unban_saved(handle, target, asked_at_ms).await {
        Ok(0) => Err(format!("No saved ban on {target}; the daemon is not running at {addr}")),
        Ok(n) => {
            let config = cfg.config_source.as_deref().and_then(|path| load_located_config(Some(path)).ok());
            let kept = config.map(|(_, config)| kept_without_daemon(&config)).unwrap_or_default();
            if kept.is_empty() {
                return Ok(format!("Removed {n} saved ban(s) on {target}; the daemon is not running at {addr}"));
            }
            let drivers: Vec<&str> = kept.iter().map(|n| n.driver.as_str()).collect();
            Err(format!("{target} stays blocked by {} until the daemon starts; removed {n} saved ban(s)", drivers.join(", ")))
        }
        Err(err) => Err(format!("Unban of {target} failed: {err}")),
    }
}
