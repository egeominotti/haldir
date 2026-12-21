use rusqlite::{Connection, TransactionBehavior, params};

use super::StorageError;
use super::codec::{i64_to_u64, u64_to_i64};

/// Hard upper bound on persisted runtime telemetry counter keys to prevent unbounded table growth.
pub const MAX_PERSISTED_RUNTIME_COUNTERS: usize = 512;

pub(super) fn op_load_runtime_counters(
    conn: &Connection,
) -> Result<Vec<(String, u64)>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT metric_key, value
         FROM runtime_counters
         ORDER BY metric_key ASC
         LIMIT ?1",
    )?;
    let limit = i64::try_from(MAX_PERSISTED_RUNTIME_COUNTERS).unwrap_or(512);
    let mut rows = stmt.query([limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let raw_val: i64 = row.get(1)?;
        let val = i64_to_u64("runtime_counters", "value", raw_val)?;
        out.push((key, val));
    }
    Ok(out)
}

pub(super) fn op_save_runtime_counters(
    conn: &mut Connection,
    entries: &[(String, u64)],
    updated_at_ms: u64,
) -> Result<(), StorageError> {
    if entries.is_empty() {
        return Ok(());
    }
    let ts = u64_to_i64("runtime_counters.updated_at_ms", updated_at_ms)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let existing_count: i64 =
        tx.query_row("SELECT COUNT(*) FROM runtime_counters", [], |row| row.get(0))?;
    let mut total_rows = usize::try_from(existing_count).unwrap_or(0);
    {
        let mut exists_stmt =
            tx.prepare_cached("SELECT 1 FROM runtime_counters WHERE metric_key = ?1")?;
        let mut upsert_stmt = tx.prepare_cached(
            "INSERT INTO runtime_counters (metric_key, value, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(metric_key) DO UPDATE SET
                 value = MAX(value, excluded.value),
                 updated_at_ms = excluded.updated_at_ms",
        )?;
        for (key, value) in entries {
            if key.is_empty() || key.len() > 256 {
                continue;
            }
            let already_present = exists_stmt.exists([key.as_str()])?;
            if !already_present && total_rows >= MAX_PERSISTED_RUNTIME_COUNTERS {
                continue;
            }
            let val_i64 = u64_to_i64("runtime_counters.value", *value)?;
            upsert_stmt.execute(params![key.as_str(), val_i64, ts])?;
            if !already_present {
                total_rows = total_rows.saturating_add(1);
            }
        }
    }
    tx.commit()?;
    Ok(())
}
