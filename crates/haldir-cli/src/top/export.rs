use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use haldir_storage::StoreCounts;
use serde::Serialize;

use crate::error::CliError;

use super::attackers::Attacker;
use super::state::{BanRow, MetricsSnapshot, TuiState};
use super::timefmt::format_full_time;

#[derive(Serialize)]
struct SnapshotExport<'a> {
    exported_at_ms: u64,
    mode: &'a str,
    online: bool,
    is_demo: bool,
    source: &'a str,
    search_query: &'a str,
    current_rps: f64,
    peak_rps: f64,
    metrics: &'a MetricsSnapshot,
    store_counts: Option<StoreCounts>,
    data_read_at_utc: String,
    bans_source: &'static str,
    active_bans: &'a [BanRow],
    /// Everybody of the last 24 hours, whatever the search shows. `null` if nobody could read them.
    attackers: Option<&'a [Attacker]>,
}

/// Writes bans, attackers and counters to a new file that only its owner can read.
pub fn export_snapshot_json(state: &TuiState, dir: &Path) -> Result<PathBuf, CliError> {
    let ts = state.clock_ms();
    let path = dir.join(format!("haldir-snapshot-{ts}.json"));
    let payload = SnapshotExport {
        exported_at_ms: ts,
        mode: state.mode_label.as_str(),
        online: state.online,
        is_demo: state.is_demo,
        source: state.source_label.as_str(),
        search_query: state.search_query.as_str(),
        current_rps: state.trend.per_second,
        peak_rps: state.trend.peak,
        metrics: &state.metrics,
        store_counts: state.counts,
        data_read_at_utc: format_full_time(state.last_updated_ms),
        bans_source: if state.bans_live { "daemon" } else { "sqlite" },
        active_bans: &state.bans,
        attackers: state.attackers.as_deref().map(Vec::as_slice),
    };
    let json = serde_json::to_string_pretty(&payload)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)
        .and_then(|mut file| file.write_all(json.as_bytes()))
        .map_err(|err| CliError::io(&path, err))?;
    Ok(path)
}
