use std::net::IpAddr;

use haldir_core::{
    ActorKey, ActorState, ContainmentState, EnforcementAction, EnforcementCommand, canonical_ip,
};
use ipnet::{IpNet, Ipv4Net};
use rusqlite::{Connection, TransactionBehavior, params};

use super::codec::{i64_to_u64, read_fixed_blob, read_json_col, u64_to_i64};
use super::ops_offenses::op_forget_offenses;
use super::{DeadLetterRow, StorageError};

pub(super) fn op_list_active_enforcements(
    conn: &Connection,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<EnforcementCommand>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let now_sql = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT idempotency_key, action_json, created_at_ms, ttl_secs
         FROM enforcement_outbox
         WHERE ttl_secs <= 0 OR created_at_ms < 0 OR created_at_ms + ttl_secs * 1000 > ?1
         ORDER BY id DESC",
    )?;
    let mut rows = stmt.query([now_sql])?;
    let mut out = Vec::with_capacity(limit.min(64));
    while let Some(row) = rows.next()? {
        if out.len() >= limit {
            break;
        }
        let created_at_ms = i64_to_u64("enforcement_outbox", "created_at_ms", row.get(2)?)?;
        let ttl_secs = i64_to_u64("enforcement_outbox", "ttl_secs", row.get(3)?)?;
        let time_active = now_ms < created_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        if ttl_secs > 0 && !time_active {
            continue;
        }
        let action: EnforcementAction = read_json_col(row, 1)?;
        let active = time_active
            || matches!(
                action,
                EnforcementAction::RevokeCredential { .. }
                    | EnforcementAction::IsolateWorkload { .. }
            );
        if !active {
            continue;
        }
        let idempotency_key =
            read_fixed_blob::<32>(row, 0, "enforcement_outbox", "idempotency_key")?;
        out.push(EnforcementCommand {
            idempotency_key,
            action,
            created_at_ms,
            ttl_secs,
        });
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
             WHERE status IN ('pending', 'delivered', 'dead_letter')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let action: EnforcementAction = read_json_col(row, 1)?;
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
            let mut actor: ActorState = read_json_col(row, 1)?;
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

    op_forget_offenses(&tx, IpNet::from(canon))?;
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
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'pending',
             attempts = 0,
             next_attempt_ms = ?1,
             last_error = NULL
         WHERE status = 'dead_letter'",
    )?;
    let updated = stmt.execute([now_i64])?;
    Ok(updated)
}

pub(super) fn op_requeue_unexpired_dead_letters(
    conn: &Connection,
    now_ms: u64,
) -> Result<usize, StorageError> {
    let now_i64 = u64_to_i64("enforcement_outbox.next_attempt_ms", now_ms)?;
    let mut stmt = conn.prepare_cached(
        "UPDATE enforcement_outbox
         SET status = 'pending',
             attempts = 0,
             next_attempt_ms = ?1,
             last_error = NULL
         WHERE status = 'dead_letter'
           AND (ttl_secs <= 0 OR created_at_ms < 0 OR created_at_ms + ttl_secs * 1000 > ?1)",
    )?;
    let updated = stmt.execute([now_i64])?;
    Ok(updated)
}

pub(super) fn op_unban_cidr(conn: &mut Connection, cidr: IpNet) -> Result<usize, StorageError> {
    let target = canonicalize_cidr(cidr);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut ids_to_delete: Vec<i64> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT id, action_json
             FROM enforcement_outbox
             WHERE status IN ('pending', 'delivered', 'dead_letter')",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let action: EnforcementAction = read_json_col(row, 1)?;
            if matches!(
                action,
                EnforcementAction::DropCidr { cidr: c, .. }
                    | EnforcementAction::TarpitCidr { cidr: c, .. }
                    if canonicalize_cidr(c) == target
            ) {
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
    op_forget_offenses(&tx, target)?;
    tx.commit()?;
    Ok(removed)
}

pub(super) fn op_record_llm_call(
    conn: &Connection,
    timestamp_ms: u64,
    surface: &str,
    tier: &str,
    tokens: u32,
) -> Result<(), StorageError> {
    let ts = u64_to_i64("llm_call_events.timestamp_ms", timestamp_ms)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO llm_call_events (timestamp_ms, surface, tier, tokens)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    stmt.execute(params![ts, surface, tier, i64::from(tokens)])?;
    Ok(())
}

fn canonicalize_cidr(cidr: IpNet) -> IpNet {
    match cidr {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6.trunc())
        }
        other => other.trunc(),
    }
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
        EnforcementAction::DropCidr { .. } | EnforcementAction::TarpitCidr { .. } => false,
        EnforcementAction::TarpitIp { actor, .. } => actor_key_targets_ip(actor, canon),
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => false,
    }
}
