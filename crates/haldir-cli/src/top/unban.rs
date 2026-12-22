use haldir_storage::SqliteStore;

pub use crate::ops_unban::UnbanTarget;
use crate::ops_unban::{DaemonAnswer, ask_daemon, unban_saved};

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
    let (active, saved) = match ask_daemon(&cfg.admin_base_url(), secret_env, target).await? {
        DaemonAnswer::Lifted { active, saved } => (active, saved),
        DaemonAnswer::NotRunning { addr } => return unban_saved_only(store, target, &addr).await,
    };
    // The daemon already cleaned its own database; this only matters when top reads another one.
    let local = match store {
        Some(handle) => unban_saved(handle, target)
            .await
            .map_err(|e| format!("{target} unbanned on the daemon, saved ban not removed: {e}"))?,
        None => 0,
    };
    let saved = saved.saturating_add(local);
    if active == 0 && saved == 0 {
        return Err(match target {
            UnbanTarget::Ip(_) => format!("No active ban on {target}; a network ban may cover it (tab 2)"),
            UnbanTarget::Cidr(_) => format!("No active ban on {target}"),
        });
    }
    Ok(format!("Unbanned {target} (active {active}, saved {saved})"))
}

async fn unban_saved_only(
    store: Option<&SqliteStore>,
    target: UnbanTarget,
    addr: &str,
) -> Result<String, String> {
    let Some(handle) = store else {
        return Err(format!("Unban failed: the daemon is not running at {addr} and no database is open"));
    };
    match unban_saved(handle, target).await {
        Ok(0) => Err(format!("No saved ban on {target}; the daemon is not running at {addr}")),
        Ok(n) => Ok(format!("Removed {n} saved ban(s) on {target}; the daemon is not running at {addr}")),
        Err(err) => Err(format!("Unban of {target} failed: {err}")),
    }
}
