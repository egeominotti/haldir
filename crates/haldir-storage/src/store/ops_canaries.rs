use haldir_core::{AuditRecord, CanaryId, RegisteredCanary};
use rusqlite::{Connection, TransactionBehavior, params};

use super::codec::{canary_kind_str, i64_to_u64, parse_canary_kind, u64_to_i64};
use super::{PruneStats, StorageError, StoreCounts};

pub(super) fn op_save_canary(
    conn: &Connection,
    canary: &RegisteredCanary,
) -> Result<(), StorageError> {
    let created_at_ms = u64_to_i64("canaries.created_at_ms", canary.created_at_ms)?;
    conn.execute(
        "INSERT INTO canaries (id, kind, token, secret, scope, revoked, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            kind = excluded.kind,
            token = excluded.token,
            secret = excluded.secret,
            scope = excluded.scope,
            revoked = excluded.revoked,
            created_at_ms = excluded.created_at_ms",
        params![
            &canary.id.0[..],
            canary_kind_str(canary.kind),
            canary.token,
            canary.secret,
            canary.scope,
            i64::from(canary.revoked),
            created_at_ms,
        ],
    )?;
    Ok(())
}

pub(super) fn op_load_active_canaries(
    conn: &Connection,
) -> Result<Vec<RegisteredCanary>, StorageError> {
    op_load_canaries(conn, false)
}

pub(super) fn op_load_all_canaries(
    conn: &Connection,
) -> Result<Vec<RegisteredCanary>, StorageError> {
    op_load_canaries(conn, true)
}

fn op_load_canaries(
    conn: &Connection,
    include_revoked: bool,
) -> Result<Vec<RegisteredCanary>, StorageError> {
    let sql = if include_revoked {
        "SELECT id, kind, token, secret, scope, revoked, created_at_ms
         FROM canaries
         ORDER BY created_at_ms ASC, id ASC"
    } else {
        "SELECT id, kind, token, secret, scope, revoked, created_at_ms
         FROM canaries
         WHERE revoked = 0
         ORDER BY created_at_ms ASC, id ASC"
    };
    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let id_bytes: Vec<u8> = row.get(0)?;
        let id_raw = <[u8; 8]>::try_from(id_bytes.as_slice()).map_err(|_| {
            StorageError::CorruptData {
                table: "canaries",
                column: "id",
                reason: format!("expected 8 bytes, got {}", id_bytes.len()),
            }
        })?;
        let kind_raw: String = row.get(1)?;
        let revoked_int: i64 = row.get(5)?;
        let created_i64: i64 = row.get(6)?;

        out.push(RegisteredCanary {
            id: CanaryId(id_raw),
            kind: parse_canary_kind(&kind_raw)?,
            token: row.get(2)?,
            secret: row.get(3)?,
            scope: row.get(4)?,
            revoked: revoked_int != 0,
            created_at_ms: i64_to_u64("canaries", "created_at_ms", created_i64)?,
        });
    }
    Ok(out)
}

pub(super) fn op_revoke_canary(conn: &Connection, id: CanaryId) -> Result<bool, StorageError> {
    let changed = conn.execute(
        "UPDATE canaries SET revoked = 1 WHERE id = ?1 AND revoked = 0",
        [&id.0[..]],
    )?;
    Ok(changed > 0)
}

pub(super) fn op_prune_expired(
    conn: &mut Connection,
    cutoff_ms: u64,
) -> Result<PruneStats, StorageError> {
    let cutoff = u64_to_i64("prune_expired.cutoff_ms", cutoff_ms)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let vfs_overlays_deleted = tx.execute(
        "DELETE FROM vfs_overlays
         WHERE session_id IN (SELECT session_id FROM sessions WHERE expires_at_ms <= ?1)",
        [cutoff],
    )? as u64;

    let sessions_deleted = tx.execute(
        "DELETE FROM sessions WHERE expires_at_ms <= ?1",
        [cutoff],
    )? as u64;

    let outbox_deleted = tx.execute(
        "DELETE FROM enforcement_outbox
         WHERE status IN ('delivered', 'dead_letter') AND created_at_ms <= ?1",
        [cutoff],
    )? as u64;

    let audit_events_deleted = tx.execute(
        "DELETE FROM audit_events WHERE timestamp_ms <= ?1",
        [cutoff],
    )? as u64;

    let canary_trips_deleted = tx.execute(
        "DELETE FROM canary_trips
         WHERE timestamp_ms <= ?1
           AND NOT EXISTS (
               SELECT 1 FROM enforcement_outbox o
               WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
           )",
        [cutoff],
    )? as u64;

    tx.commit()?;
    Ok(PruneStats {
        outbox_deleted,
        audit_events_deleted,
        sessions_deleted,
        vfs_overlays_deleted,
        canary_trips_deleted,
    })
}

pub(super) fn op_list_audit_events(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AuditRecord>, StorageError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT record_json
         FROM (
             SELECT id, record_json
             FROM audit_events
             ORDER BY id DESC
             LIMIT ?1
         )
         ORDER BY id ASC",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let json: String = row.get(0)?;
        out.push(serde_json::from_str(&json)?);
    }
    Ok(out)
}

pub(super) fn op_count_rows(conn: &Connection) -> Result<StoreCounts, StorageError> {
    let count_sql = |sql: &str| -> Result<u64, StorageError> {
        let n: i64 = conn.query_row(sql, [], |row| row.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    };

    Ok(StoreCounts {
        actors: count_sql("SELECT COUNT(*) FROM actors")?,
        sessions: count_sql("SELECT COUNT(*) FROM sessions")?,
        vfs_overlays: count_sql("SELECT COUNT(*) FROM vfs_overlays")?,
        canaries_total: count_sql("SELECT COUNT(*) FROM canaries")?,
        canaries_active: count_sql("SELECT COUNT(*) FROM canaries WHERE revoked = 0")?,
        canary_trips: count_sql("SELECT COUNT(*) FROM canary_trips")?,
        outbox_pending: count_sql(
            "SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'pending'",
        )?,
        outbox_delivered: count_sql(
            "SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'delivered'",
        )?,
        outbox_dead_letter: count_sql(
            "SELECT COUNT(*) FROM enforcement_outbox WHERE status = 'dead_letter'",
        )?,
        audit_events: count_sql("SELECT COUNT(*) FROM audit_events")?,
    })
}
