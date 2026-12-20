use std::net::IpAddr;

use haldir_core::{
    ActorKey, ActorState, ContainmentState, EnforcementAction, EnforcementCommand, canonical_ip,
};
use rusqlite::{Connection, TransactionBehavior, params};

use super::codec::{i64_to_u64, u64_to_i64};
use super::{DeadLetterRow, StorageError};

pub(super) fn op_list_active_enforcements(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<EnforcementCommand>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut stmt = conn.prepare_cached(
        "SELECT idempotency_key, action_json, created_at_ms, ttl_secs
         FROM enforcement_outbox
         WHERE status IN ('pending', 'delivered')
         ORDER BY id DESC",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        if out.len() >= limit {
            break;
        }
        let key_bytes: Vec<u8> = row.get(0)?;
        let idempotency_key = <[u8; 32]>::try_from(key_bytes.as_slice()).map_err(|_| {
            StorageError::CorruptData {
                table: "enforcement_outbox",
                column: "idempotency_key",
                reason: format!("expected 32 bytes, got {}", key_bytes.len()),
            }
        })?;
        let action_json: String = row.get(1)?;
        let action: EnforcementAction = serde_json::from_str(&action_json)?;
        let created_at_ms = i64_to_u64("enforcement_outbox", "created_at_ms", row.get(2)?)?;
        let ttl_secs = i64_to_u64("enforcement_outbox", "ttl_secs", row.get(3)?)?;
        let non_expiring = ttl_secs == 0
            && matches!(
                action,
                EnforcementAction::RevokeCredential { .. }
                    | EnforcementAction::IsolateWorkload { .. }
            );
        let active = non_expiring
            || now_ms < created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        if active {
            out.push(EnforcementCommand {
                idempotency_key,
                action,
                created_at_ms,
                ttl_secs,
            });
        }
    }
    out.reverse();
    Ok(out)
}

pub(super) fn op_unban_ip(conn: &mut Connection, ip: IpAddr) -> Result<usize, StorageError> {
    let canon = canonical_ip(ip);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut ids_to_delete: Vec<i64> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT id, action_json
             FROM enforcement_outbox
             WHERE status IN ('pending', 'delivered')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let action_json: String = row.get(1)?;
            let action: EnforcementAction = serde_json::from_str(&action_json)?;
            if action_targets_ip(&action, canon) {
                ids_to_delete.push(id);
            }
        }
    }

    let mut removed = 0usize;
    {
        let mut del_stmt = tx.prepare_cached("DELETE FROM enforcement_outbox WHERE id = ?1")?;
        for id in ids_to_delete {
            removed += del_stmt.execute([id])?;
        }
    }

    let mut actors_to_reset: Vec<(String, String)> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT actor_key, state_json
             FROM actors
             WHERE containment IN ('blocked', 'tarpitted')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let actor_key: String = row.get(0)?;
            let state_json: String = row.get(1)?;
            let mut actor: ActorState = serde_json::from_str(&state_json)?;
            if actor_key_targets_ip(&actor.key, canon) {
                actor.containment = ContainmentState::PassThrough;
                actor.expires_at_ms = 0;
                let updated_json = serde_json::to_string(&actor)?;
                actors_to_reset.push((actor_key, updated_json));
            }
        }
    }

    {
        let mut upd_stmt = tx.prepare_cached(
            "UPDATE actors
             SET containment = 'pass_through', expires_at_ms = 0, state_json = ?1
             WHERE actor_key = ?2",
        )?;
        for (actor_key, updated_json) in actors_to_reset {
            upd_stmt.execute(params![updated_json, actor_key])?;
        }
    }

    tx.commit()?;
    Ok(removed)
}

pub(super) fn op_list_dead_letter_outbox(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<DeadLetterRow>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT id, action_json, attempts, last_error, next_attempt_ms
         FROM (
             SELECT id, action_json, attempts, last_error, next_attempt_ms
             FROM enforcement_outbox
             WHERE status = 'dead_letter'
             ORDER BY id DESC
             LIMIT ?1
         )
         ORDER BY id ASC",
    )?;
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let attempts_i64: i64 = row.get(2)?;
        let attempts = u32::try_from(attempts_i64).map_err(|_| StorageError::CorruptData {
            table: "enforcement_outbox",
            column: "attempts",
            reason: format!("out-of-range attempts '{attempts_i64}'"),
        })?;
        out.push(DeadLetterRow {
            id: row.get(0)?,
            action_json: row.get(1)?,
            attempts,
            last_error: row.get(3)?,
            updated_at_ms: row.get(4)?,
        });
    }
    Ok(out)
}

pub(super) fn op_requeue_dead_letter_outbox(
    conn: &Connection,
    now_ms: u64,
) -> Result<usize, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let updated = conn.execute(
        "UPDATE enforcement_outbox
         SET status = 'pending',
             attempts = 0,
             next_attempt_ms = ?1,
             last_error = NULL
         WHERE status = 'dead_letter'",
        [now_i64],
    )?;
    Ok(updated)
}

fn actor_key_targets_ip(key: &ActorKey, canon: IpAddr) -> bool {
    match key {
        ActorKey::Ip(ip) | ActorKey::Session { ip, .. } => canonical_ip(*ip) == canon,
        ActorKey::Workload { .. } => false,
    }
}

fn action_targets_ip(action: &EnforcementAction, canon: IpAddr) -> bool {
    match action {
        EnforcementAction::DropIp { ip, .. } => canonical_ip(*ip) == canon,
        EnforcementAction::TarpitIp { actor, .. } => actor_key_targets_ip(actor, canon),
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => false,
    }
}
