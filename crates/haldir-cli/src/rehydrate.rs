use haldir_core::HaldirConfig;
use haldir_enforce::BanTable;
use haldir_enforce::ban_table::DEFAULT_MAX_BAN_ENTRIES;
use haldir_storage::{SqliteStore, StorageError};
use tracing::warn;

const MAX_REHYDRATED_BANS: usize = 100_000;

/// Reloads into `ban_table` the bans still active at `now_ms` and the offence history that decides
/// how long the next ones last. Returns the number of bans.
pub(crate) async fn rehydrate_bans(
    store: &SqliteStore,
    ban_table: &BanTable,
    cfg: &HaldirConfig,
    now_ms: u64,
) -> Result<usize, StorageError> {
    let active_cmds = store.list_active_enforcements_async(now_ms, MAX_REHYDRATED_BANS).await?;
    ban_table.apply_batch(&active_cmds, now_ms);
    if cfg.nat_safe_inline_blocking && cfg.classifier.nat_escalation_sessions > 0 {
        ban_table.escalate_rehydrated_recent_sessions(
            cfg.classifier.nat_escalation_sessions as usize,
            cfg.enforce.ipv6_prefix_ban_len,
            cfg.classifier.tarpit_ttl_secs.saturating_mul(1_000),
            now_ms,
        );
    }
    match store.load_offenses_async(DEFAULT_MAX_BAN_ENTRIES).await {
        Ok(records) => ban_table.restore_offenses(records),
        Err(err) => warn!(error = %err, "offence history not loaded; ban lengths start from the base TTL"),
    }
    Ok(active_cmds.len())
}
