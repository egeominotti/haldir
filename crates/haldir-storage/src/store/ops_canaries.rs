use haldir_core::{CanaryId, CanaryKind, MAX_OFFENSE_DECAY_SECS, RegisteredCanary};
use rusqlite::{Connection, Row, TransactionBehavior, params};

use super::codec::{
    canary_kind_str, i64_to_u64, read_canary_kind, read_fixed_blob, u64_to_i64, unix_now_ms_i64,
};
use super::ops_releases::op_prune_releases;
use super::ops_unban::op_prune_unbans;
use super::{PruneStats, StorageError, StoreCounts};

pub(super) fn op_save_canary(
    conn: &Connection,
    canary: &RegisteredCanary,
) -> Result<(), StorageError> {
    let created_at_ms = u64_to_i64("canaries.created_at_ms", canary.created_at_ms)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO canaries (id, kind, token, secret, scope, revoked, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            kind = excluded.kind,
            token = excluded.token,
            secret = excluded.secret,
            scope = excluded.scope,
            revoked = excluded.revoked,
            created_at_ms = excluded.created_at_ms",
    )?;
    stmt.execute(params![
        &canary.id.0[..],
        canary_kind_str(canary.kind),
        canary.token,
        canary.secret,
        canary.scope,
        i64::from(canary.revoked),
        created_at_ms,
    ])?;
    Ok(())
}

pub(super) fn op_load_active_canaries(
    conn: &Connection,
) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
    op_load_canaries(conn, false, false)
}

pub(super) fn op_load_all_canaries(
    conn: &Connection,
    stand_ins: bool,
) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
    op_load_canaries(conn, true, stand_ins)
}

/// Also returns how many rows cannot be read. With `stand_ins`, such a row that is revoked is
/// replaced by an empty revoked canary with its id: a token carries only the id, so without an entry
/// for it the revoked token would count as valid again.
fn op_load_canaries(
    conn: &Connection,
    include_revoked: bool,
    stand_ins: bool,
) -> Result<(Vec<RegisteredCanary>, usize), StorageError> {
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
    let mut unreadable = 0usize;
    while let Some(row) = rows.next()? {
        let canary = read_canary(row);
        unreadable += usize::from(canary.is_err());
        out.extend(canary.ok().or_else(|| stand_ins.then(|| revoked_stand_in(row)).flatten()));
    }
    Ok((out, unreadable))
}

fn read_canary(row: &Row<'_>) -> Result<RegisteredCanary, StorageError> {
    let id_raw = read_fixed_blob::<8>(row, 0, "canaries", "id")?;
    let kind = read_canary_kind(row, 1)?;
    let revoked_int: i64 = row.get(5)?;
    let created_i64: i64 = row.get(6)?;

    Ok(RegisteredCanary {
        id: CanaryId(id_raw),
        kind,
        token: row.get(2)?,
        secret: row.get(3)?,
        scope: row.get(4)?,
        revoked: revoked_int != 0,
        created_at_ms: i64_to_u64("canaries", "created_at_ms", created_i64)?,
    })
}

fn revoked_stand_in(row: &Row<'_>) -> Option<RegisteredCanary> {
    let id = CanaryId(read_fixed_blob::<8>(row, 0, "canaries", "id").ok()?);
    let is_revoked = row.get::<_, i64>(5).ok()? != 0;
    is_revoked.then(|| RegisteredCanary {
        id,
        kind: CanaryKind::Route,
        token: String::new(),
        secret: None,
        scope: String::new(),
        revoked: true,
        created_at_ms: 0,
    })
}

pub(super) fn op_revoke_canary(conn: &Connection, id: CanaryId) -> Result<bool, StorageError> {
    let mut stmt =
        conn.prepare_cached("UPDATE canaries SET revoked = 1 WHERE id = ?1 AND revoked = 0")?;
    let changed = stmt.execute([&id.0[..]])?;
    Ok(changed > 0)
}

pub(super) fn op_prune_expired(
    conn: &mut Connection,
    cutoff_ms: u64,
) -> Result<PruneStats, StorageError> {
    let cutoff = u64_to_i64("prune_expired.cutoff_ms", cutoff_ms)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let vfs_overlays_deleted = {
        let mut stmt = tx.prepare_cached(
            "DELETE FROM vfs_overlays
             WHERE session_id IN (SELECT session_id FROM sessions WHERE expires_at_ms <= ?1)",
        )?;
        stmt.execute([cutoff])? as u64
    };

    let sessions_deleted = {
        let mut stmt = tx.prepare_cached("DELETE FROM sessions WHERE expires_at_ms <= ?1")?;
        stmt.execute([cutoff])? as u64
    };

    let actors_deleted = {
        let mut stmt = tx.prepare_cached(
            "DELETE FROM actors
             WHERE updated_at_ms <= ?1
               AND (expires_at_ms = 0 OR expires_at_ms <= ?1)
               AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.actor_key = actors.actor_key)",
        )?;
        stmt.execute([cutoff])? as u64
    };

    // A ban is restored at boot and lifted by `unban` from its row here, so the row stays for as
    // long as the ban lasts: `ttl_secs = 0` means without end, except for audit-only commands. An
    // unreadable row can do neither and goes by age.
    let outbox_deleted = {
        let mut stmt = tx.prepare_cached(
            "DELETE FROM enforcement_outbox
             WHERE status IN ('delivered', 'dead_letter') AND created_at_ms <= ?1
               AND CASE
                   WHEN NOT json_valid(action_json) THEN 1
                   WHEN ttl_secs > 0 THEN created_at_ms + ttl_secs * 1000 <= ?2
                   ELSE json_extract(action_json, '$.type') = 'audit_only'
               END",
        )?;
        stmt.execute([cutoff, unix_now_ms_i64()])? as u64
    };

    let audit_events_deleted = {
        let mut stmt = tx.prepare_cached("DELETE FROM audit_events WHERE timestamp_ms <= ?1")?;
        stmt.execute([cutoff])? as u64
    };

    let canary_trips_deleted = {
        let mut stmt = tx.prepare_cached(
            "DELETE FROM canary_trips
             WHERE timestamp_ms <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM enforcement_outbox o
                   WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
               )",
        )?;
        stmt.execute([cutoff])? as u64
    };

    op_prune_unbans(&tx, cutoff, unix_now_ms_i64())?;
    op_prune_releases(&tx, cutoff)?;

    // `classifier.offense_decay_secs` may be longer than the retention. Keep each
    // history, one small row per address, for the longest decay a config may ask for.
    let offense_cutoff = cutoff.min(unix_now_ms_i64().saturating_sub(MAX_OFFENSE_DECAY_SECS as i64 * 1_000));
    tx.prepare_cached("DELETE FROM offense_history WHERE last_ban_until_ms <= ?1")?
        .execute([offense_cutoff])?;

    tx.commit()?;
    Ok(PruneStats {
        outbox_deleted,
        audit_events_deleted,
        sessions_deleted,
        actors_deleted,
        vfs_overlays_deleted,
        canary_trips_deleted,
    })
}

pub(super) fn op_count_rows(conn: &Connection) -> Result<StoreCounts, StorageError> {
    let to_u64 = |n: i64| u64::try_from(n).unwrap_or(0);

    let (actors, sessions, vfs_overlays, canary_trips, audit_events, llm_calls) = {
        let mut stmt = conn.prepare_cached(
            "SELECT (SELECT COUNT(*) FROM actors),
                    (SELECT COUNT(*) FROM sessions),
                    (SELECT COUNT(*) FROM vfs_overlays),
                    (SELECT COUNT(*) FROM canary_trips),
                    (SELECT COUNT(*) FROM audit_events),
                    (SELECT COUNT(*) FROM llm_call_events)",
        )?;
        stmt.query_row([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?
    };

    // Labels the canary scanner itself puts on a match; every other surface uses its own name.
    // `every_label_of_the_real_scanner_counts_as_a_canary_hit` fails if the scanner gains one.
    let (scanned, scanned_html) = {
        let mut stmt = conn.prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(kind = ?1), 0)
             FROM canary_trips
             WHERE source IN ('path', 'query', 'cookie', 'x_api_key', 'authorization_bearer',
                              'authorization_sigv4', 'ssh_command', 'ssh_pubkey')",
        )?;
        stmt.query_row([canary_kind_str(CanaryKind::SemanticNonce)], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?
    };

    let (canaries_total, canaries_active) = {
        let mut stmt = conn.prepare_cached(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN revoked = 0 THEN 1 ELSE 0 END), 0)
             FROM canaries",
        )?;
        stmt.query_row([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?
    };

    let (outbox_pending, outbox_delivered, outbox_dead_letter) = {
        let mut stmt = conn.prepare_cached(
            "SELECT COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END), 0)
             FROM enforcement_outbox",
        )?;
        stmt.query_row([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
    };

    Ok(StoreCounts {
        actors: to_u64(actors),
        sessions: to_u64(sessions),
        vfs_overlays: to_u64(vfs_overlays),
        canaries_total: to_u64(canaries_total),
        canaries_active: to_u64(canaries_active),
        canary_trips: to_u64(canary_trips),
        canary_trips_metered: to_u64(canary_trips.saturating_sub(scanned)),
        canary_trips_html: to_u64(scanned_html),
        outbox_pending: to_u64(outbox_pending),
        outbox_delivered: to_u64(outbox_delivered),
        outbox_dead_letter: to_u64(outbox_dead_letter),
        audit_events: to_u64(audit_events),
        llm_calls: to_u64(llm_calls),
    })
}
