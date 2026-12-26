use haldir_core::OffenseRecord;
use ipnet::IpNet;
use rusqlite::{Connection, Row, params};

use super::StorageError;
use super::codec::{i64_to_u64, u64_to_i64};

const TABLE: &str = "offense_history";

/// Saves the offence history of one address. Trips can reach the writer out of order, so a record
/// whose last ban ends earlier does not replace a later one, unless it counts more offences: then
/// the saved end is wrong, because it was written while the clock was ahead.
pub(super) fn op_save_offense(conn: &Connection, record: &OffenseRecord) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO offense_history (network, offense_count, epoch_until_ms, last_ban_until_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(network) DO UPDATE SET
            offense_count = excluded.offense_count,
            epoch_until_ms = excluded.epoch_until_ms,
            last_ban_until_ms = excluded.last_ban_until_ms
         WHERE excluded.last_ban_until_ms >= offense_history.last_ban_until_ms
            OR excluded.offense_count > offense_history.offense_count",
    )?;
    stmt.execute(params![
        record.network.to_string(),
        i64::from(record.offense_count),
        u64_to_i64("offense_history.epoch_until_ms", record.epoch_until_ms)?,
        u64_to_i64("offense_history.last_ban_until_ms", record.last_ban_until_ms)?,
    ])?;
    Ok(())
}

/// Loads the most recent `limit` offence histories that can be read, and how many were left out on
/// the way because they cannot.
pub(super) fn op_load_offenses(
    conn: &Connection,
    limit: usize,
) -> Result<(Vec<OffenseRecord>, usize), StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT network, offense_count, epoch_until_ms, last_ban_until_ms
         FROM offense_history
         ORDER BY last_ban_until_ms DESC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    let mut unreadable = 0usize;
    while out.len() < limit
        && let Some(row) = rows.next()?
    {
        match read_offense(row) {
            Ok(record) => out.push(record),
            Err(_) => unreadable += 1,
        }
    }
    Ok((out, unreadable))
}

fn read_offense(row: &Row<'_>) -> Result<OffenseRecord, StorageError> {
    let count: i64 = row.get(1)?;
    Ok(OffenseRecord {
        network: parse_network(&row.get::<_, String>(0)?)?,
        offense_count: u32::try_from(count)
            .map_err(|_| corrupt("offense_count", format!("out-of-range count '{count}'")))?,
        epoch_until_ms: i64_to_u64(TABLE, "epoch_until_ms", row.get(2)?)?,
        last_ban_until_ms: i64_to_u64(TABLE, "last_ban_until_ms", row.get(3)?)?,
    })
}

/// Deletes the history of every address that contains, or is contained in, `target`. A row that
/// cannot be read goes too: it must not make an unban fail.
pub(super) fn op_forget_offenses(conn: &Connection, target: IpNet) -> Result<(), StorageError> {
    let mut stale = Vec::new();
    {
        let mut stmt = conn.prepare_cached("SELECT rowid, network FROM offense_history")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let network = row.get(1).map_err(StorageError::from).and_then(|raw: String| parse_network(&raw));
            if network.map_or(true, |k| k.contains(&target) || target.contains(&k)) {
                stale.push(row.get::<_, i64>(0)?);
            }
        }
    }
    let mut stmt = conn.prepare_cached("DELETE FROM offense_history WHERE rowid = ?1")?;
    for id in stale {
        stmt.execute([id])?;
    }
    Ok(())
}

fn parse_network(raw: &str) -> Result<IpNet, StorageError> {
    raw.parse().map_err(|err| corrupt("network", format!("invalid network '{raw}': {err}")))
}

fn corrupt(column: &'static str, reason: String) -> StorageError {
    StorageError::CorruptData { table: TABLE, column, reason }
}
