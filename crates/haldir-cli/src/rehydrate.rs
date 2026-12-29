use std::path::Path;

use haldir_core::{EnforcementCommand, HaldirConfig, RegisteredCanary};
use haldir_enforce::BanTable;
use haldir_enforce::ban_table::DEFAULT_MAX_BAN_ENTRIES;
use haldir_http::is_volume_limit_ban;
use haldir_storage::{SqliteStore, StorageError};
use tracing::warn;

const MAX_REHYDRATED_BANS: usize = 100_000;

/// Opens the database. One that cannot be written, for example on a full disk, must not keep the site
/// down that is behind this daemon.
pub(crate) fn open_store(cfg: &HaldirConfig) -> Result<SqliteStore, StorageError> {
    let path = &cfg.storage.sqlite_path;
    let (store, reason) = SqliteStore::open_to_enforce(Path::new(path), cfg.storage.busy_timeout_ms)?;
    if let Some(err) = reason {
        warn!(
            database = %path, error = %err,
            "the database cannot be written, so the disk is probably full or read-only: the saved bans that can be read are in force, new ones only in memory, and commands such as `haldir unban` cannot use the database; make room, and within a minute all is as usual, without a restart"
        );
    }
    Ok(store)
}

/// Saves a canary that is made from the secret of the node. If that has to wait, for example for room on
/// the disk, the next start does it: this one goes on, and the canary works.
pub(crate) async fn save_canary(store: &SqliteStore, canary: &RegisteredCanary) -> Result<(), StorageError> {
    match store.save_canary_async(canary).await {
        Err(err) if err.is_passing() => {
            warn!(error = %err, "a canary of this node is not saved; the next start tries again");
            Ok(())
        }
        done => done,
    }
}

/// Loads the saved canaries for the scanner. One that cannot be read must not stop the daemon.
pub(crate) async fn load_canaries(store: &SqliteStore) -> Result<Vec<RegisteredCanary>, StorageError> {
    let (canaries, unreadable) = store.load_canaries_async().await?;
    if unreadable > 0 {
        warn!(
            rows = unreadable,
            "saved canaries not loaded, only their revocations: this version cannot read them (damaged, or saved by a newer version)"
        );
    }
    Ok(canaries)
}

/// The same notice for a command that prints its result instead of writing a log.
pub(crate) fn print_unreadable_canaries(unreadable: usize) {
    if unreadable > 0 {
        eprintln!(
            "warning: {unreadable} saved canaries left out: this version cannot read them (damaged, or saved by a newer version)"
        );
    }
}

/// Reloads into `ban_table` the bans still active at `now_ms` and the offence history that decides
/// how long the next ones last. Returns the number of bans.
pub(crate) async fn rehydrate_bans(
    store: &SqliteStore,
    ban_table: &BanTable,
    cfg: &HaldirConfig,
    node_secret: &[u8; 32],
    now_ms: u64,
) -> Result<usize, StorageError> {
    // Before the bans: those from before the unban of a prefix must not add up to its ban again.
    match store.load_unbans_async(DEFAULT_MAX_BAN_ENTRIES).await {
        Ok(unbans) => ban_table.restore_unbans(unbans),
        Err(err) => warn!(error = %err, "earlier unbans not loaded; old session bans may ban their prefix again"),
    }
    let mut active_cmds = load_saved_bans(store, now_ms).await?;
    let total = active_cmds.len();
    // Sessions over a volume limit do not add up to a ban of their address, so they come behind that.
    let volume_bans: Vec<_> = active_cmds.extract_if(.., |cmd| is_volume_limit_ban(node_secret, cmd)).collect();
    ban_table.apply_batch(&active_cmds, now_ms);
    if cfg.nat_safe_inline_blocking && cfg.classifier.nat_escalation_sessions > 0 {
        ban_table.escalate_rehydrated_recent_sessions(
            cfg.classifier.nat_escalation_sessions as usize,
            cfg.enforce.ipv6_prefix_ban_len,
            cfg.classifier.tarpit_ttl_secs.saturating_mul(1_000),
            now_ms,
        );
    }
    ban_table.apply_batch(&volume_bans, now_ms);
    match store.load_offense_history_async(DEFAULT_MAX_BAN_ENTRIES).await {
        Ok((records, unreadable)) => {
            if unreadable > 0 {
                warn!(
                    rows = unreadable,
                    "offence histories not restored: this version cannot read them (damaged, or saved by a newer version); the next bans of these addresses start from the base TTL"
                );
            }
            ban_table.restore_offenses(records);
        }
        Err(err) => warn!(error = %err, "offence history not loaded; ban lengths start from the base TTL"),
    }
    Ok(total)
}

/// Puts the saved bans active at `now_ms` into `ban_table`. The table leaves out those that are
/// allowlisted, so this is needed again after a reload: it may have ended that. Repeating it changes
/// nothing.
pub(crate) async fn apply_saved_bans(store: &SqliteStore, ban_table: &BanTable, now_ms: u64) -> Result<(), StorageError> {
    ban_table.apply_batch(&load_saved_bans(store, now_ms).await?, now_ms);
    Ok(())
}

/// Those active at `now_ms` as they were issued: one that had to wait for a locked database is saved
/// after later ones, and the table leaves out a ban that is older than the one it has.
async fn load_saved_bans(store: &SqliteStore, now_ms: u64) -> Result<Vec<EnforcementCommand>, StorageError> {
    let (mut active_cmds, unreadable) =
        store.load_active_enforcements_async(now_ms, MAX_REHYDRATED_BANS).await?;
    if unreadable > 0 {
        warn!(
            rows = unreadable,
            "saved bans not restored: this version cannot read them (damaged, or saved by a newer version)"
        );
    }
    active_cmds.sort_by_key(|cmd| cmd.created_at_ms);
    Ok(active_cmds)
}
