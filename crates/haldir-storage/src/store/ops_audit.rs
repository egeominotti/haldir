use haldir_core::AuditRecord;
use rusqlite::Connection;

use super::StorageError;
use super::codec::read_json_col;

/// Most unreadable events skipped for one list that asks for fewer. `haldir top` asks every second,
/// so a long log that a newer version wrote must not be read to its end each time.
const MAX_SKIPPED: usize = 10_000;

/// The newest `limit` events that can be read, oldest first, and how many were left out on the way
/// because they cannot. Such a row is damaged, or was saved by a newer version.
pub(super) fn op_list_audit_events(
    conn: &Connection,
    limit: usize,
) -> Result<(Vec<AuditRecord>, usize), StorageError> {
    let mut stmt = conn.prepare_cached("SELECT record_json FROM audit_events ORDER BY id DESC")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    let mut unreadable = 0usize;
    while out.len() < limit
        && unreadable < limit.max(MAX_SKIPPED)
        && let Some(row) = rows.next()?
    {
        match read_json_col(row, 0) {
            Ok(event) => out.push(event),
            Err(_) => unreadable += 1,
        }
    }
    out.reverse();
    Ok((out, unreadable))
}
