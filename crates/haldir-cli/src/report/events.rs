use haldir_core::AuditRecord;
use haldir_storage::SqliteStore;

use crate::error::CliError;
use crate::planted_keys::{HandOver, KeyUse, hand_overs, keys_in, uses};

/// Most saved events that are read for one report.
const MAX_REPORT_EVENTS: usize = 50_000;

pub(super) struct SavedEvents {
    /// The newest ones that match, oldest first.
    pub events: Vec<AuditRecord>,
    pub unreadable: usize,
    /// Set if older events of the window may match as well, but were not read or are over the limit.
    pub complete_since_ms: Option<u64>,
    /// The planted keys that anybody used, whomever the report is about.
    pub uses: Vec<KeyUse>,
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
    let uses = uses(read.iter());
    let mut events: Vec<AuditRecord> = read.into_iter().filter(matches).collect();
    let over = events.len().saturating_sub(limit);
    if over > 0 {
        events.drain(..over);
        complete_since_ms = events.first().map(|oldest| oldest.timestamp_ms);
    }
    Ok(SavedEvents { events, unreadable, complete_since_ms, uses })
}

/// Those that `filter` names on either side. Who took a key may have done so before the time of the report.
pub(super) fn passed_keys(
    store: &SqliteStore, uses: &[KeyUse], cutoff_ms: Option<u64>, filter: Option<&str>,
) -> Result<Vec<HandOver>, CliError> {
    if uses.is_empty() { return Ok(Vec::new()); }
    let takers = store.load_takers(keys_in(uses))?;
    let mut passed = hand_overs(uses, takers.iter());
    passed.retain(|one| {
        cutoff_ms.is_none_or(|cutoff| one.used_ms >= cutoff)
            && filter.is_none_or(|filter| [one.taken_by, one.used_by].iter().any(|ip| ip.to_string().contains(filter)))
    });
    Ok(passed)
}
