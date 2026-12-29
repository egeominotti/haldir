use haldir_core::AuditRecord;
use haldir_storage::SqliteStore;

use crate::error::CliError;

/// Most saved events that are read for one report.
const MAX_REPORT_EVENTS: usize = 50_000;

pub(super) struct SavedEvents {
    /// The newest ones that match, oldest first.
    pub events: Vec<AuditRecord>,
    pub unreadable: usize,
    /// Set if older events of the window may match as well, but were not read or are over the limit.
    pub complete_since_ms: Option<u64>,
}

/// Reads up to `limit` matching events. With a filter it looks further back than `limit`: a scan writes
/// thousands of events, and what came before it would be reported as if it had never happened.
pub(super) fn read_matching(
    store: &SqliteStore, saved: u64, limit: usize, cutoff_ms: Option<u64>, is_filtered: bool, matches: impl Fn(&AuditRecord) -> bool,
) -> Result<SavedEvents, CliError> {
    let limit = limit.min(MAX_REPORT_EVENTS);
    let (read, unreadable) = store.load_audit_events(if is_filtered { MAX_REPORT_EVENTS } else { limit })?;
    let has_older = saved > u64::try_from(read.len().saturating_add(unreadable)).unwrap_or(u64::MAX);
    let mut complete_since_ms = read
        .first()
        .map(|oldest| oldest.timestamp_ms)
        .filter(|&oldest| has_older && cutoff_ms.is_none_or(|cutoff| oldest > cutoff));
    let mut events: Vec<AuditRecord> = read.into_iter().filter(matches).collect();
    let over = events.len().saturating_sub(limit);
    if over > 0 {
        events.drain(..over);
        complete_since_ms = events.first().map(|oldest| oldest.timestamp_ms);
    }
    Ok(SavedEvents { events, unreadable, complete_since_ms })
}
