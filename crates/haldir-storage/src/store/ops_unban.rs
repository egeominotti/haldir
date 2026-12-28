//! Lifting the ban of one address or network, and what has to be remembered about it.

use std::net::IpAddr;

use haldir_core::{ActorKey, ActorState, ContainmentState, EnforcementAction, canonical_ip};
use ipnet::{IpNet, Ipv4Net};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use super::StorageError;
use super::codec::{i64_to_u64, read_json_col, u64_to_i64, unix_now_ms_i64};
use super::ops_offenses::op_forget_offenses;
use super::ops_releases::ask_every_driver;

/// Removes the bans of `target` saved before the unban, saves its time, and asks every driver for a
/// release: the entry must go although its row is gone too. All of it in one transaction.
///
/// A ban issued since then is a new one and stays. None can be issued later than now, so one that
/// says so was saved while the clock was ahead, and goes.
pub(super) fn op_unban(
    conn: &mut Connection,
    target: IpNet,
    unbanned_at_ms: u64,
) -> Result<usize, StorageError> {
    let target = canonicalize_cidr(target);
    let at = u64_to_i64("cidr_unbans.unbanned_at_ms", unbanned_at_ms)?;
    let now = unix_now_ms_i64();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut ids_to_delete: Vec<i64> = Vec::new();
    {
        let mut stmt = tx.prepare_cached(
            "SELECT id, action_json
             FROM enforcement_outbox
             WHERE status IN ('pending', 'delivered', 'dead_letter')
               AND created_at_ms NOT BETWEEN ?1 + 1 AND ?2",
        )?;
        let mut rows = stmt.query([at, now])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            // A row nobody can read must not make the unban fail.
            let Ok(action) = read_json_col::<EnforcementAction>(row, 1) else {
                continue;
            };
            if banned_target(&action) == Some(target) {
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

    if target.prefix_len() == target.max_prefix_len() {
        reset_actors(&tx, target.addr())?;
    }
    op_forget_offenses(&tx, target)?;
    let network = target.to_string();
    tx.prepare_cached(
        "INSERT INTO cidr_unbans (network, unbanned_at_ms) VALUES (?1, ?2)
         ON CONFLICT(network) DO UPDATE SET unbanned_at_ms = excluded.unbanned_at_ms
         WHERE unbanned_at_ms NOT BETWEEN excluded.unbanned_at_ms AND ?3",
    )?
    .execute(params![network, at, now])?;
    ask_every_driver(&tx, &network, at)?;
    tx.commit()?;
    Ok(removed)
}

fn reset_actors(tx: &Connection, ip: IpAddr) -> Result<(), StorageError> {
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
            let Ok(mut actor) = read_json_col::<ActorState>(row, 1) else {
                continue;
            };
            if actor_address(&actor.key) == Some(ip) {
                actor.containment = ContainmentState::PassThrough;
                actor.expires_at_ms = 0;
                let updated_json = serde_json::to_string(&actor)?;
                actors_to_reset.push((actor_key, updated_json));
            }
        }
    }
    let mut upd_stmt = tx.prepare_cached(
        "UPDATE actors
         SET containment = 'pass_through', expires_at_ms = 0, state_json = ?1
         WHERE actor_key = ?2",
    )?;
    for (actor_key, updated_json) in actors_to_reset {
        upd_stmt.execute(params![updated_json, actor_key])?;
    }
    Ok(())
}

/// Whether the target of `action` was unbanned after the ban was issued. It is on its way from
/// memory to the database for a moment, and an unban in between must not be undone by saving it.
/// An unban later than now was saved while the clock was ahead. It says nothing about new bans.
pub(super) fn is_overtaken_by_unban(
    conn: &Connection,
    action: &EnforcementAction,
    created_at_ms: i64,
) -> Result<bool, StorageError> {
    let Some(target) = banned_target(action) else {
        return Ok(false);
    };
    let mut stmt = conn.prepare_cached(
        "SELECT 1 FROM cidr_unbans WHERE network = ?1 AND unbanned_at_ms BETWEEN ?2 AND ?3",
    )?;
    let key = params![target.to_string(), created_at_ms, unix_now_ms_i64()];
    Ok(stmt.query_row(key, |_| Ok(())).optional()?.is_some())
}

/// The times of the most recent `limit` unbans up to now, see [`is_overtaken_by_unban`]. A row that
/// cannot be read is left out.
pub(super) fn op_load_unbans(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<(IpNet, u64)>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT network, unbanned_at_ms FROM cidr_unbans
         WHERE unbanned_at_ms <= ?2 ORDER BY unbanned_at_ms DESC LIMIT ?1",
    )?;
    let mut rows = stmt.query([i64::try_from(limit).unwrap_or(i64::MAX), unix_now_ms_i64()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let at = i64_to_u64("cidr_unbans", "unbanned_at_ms", row.get(1)?);
        if let (Ok(network), Ok(at)) = (row.get::<_, String>(0)?.parse::<IpNet>(), at) {
            out.push((canonicalize_cidr(network), at));
        }
    }
    Ok(out)
}

/// An unban time is needed as long as a saved ban from before it is in force. `cutoff` leaves the
/// bans that are still on their way to the database enough time.
pub(super) fn op_prune_unbans(conn: &Connection, cutoff: i64, now: i64) -> Result<(), StorageError> {
    conn.prepare_cached(
        "DELETE FROM cidr_unbans
         WHERE unbanned_at_ms <= ?1
           AND unbanned_at_ms < COALESCE(
               (SELECT MIN(created_at_ms) FROM enforcement_outbox
                WHERE ttl_secs > 0 AND created_at_ms + ttl_secs * 1000 > ?2),
               ?1 + 1
           )",
    )?
    .execute([cutoff, now])?;
    Ok(())
}

pub(super) fn canonicalize_cidr(cidr: IpNet) -> IpNet {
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

/// An address and its /32 or /128 are one target.
pub(super) fn banned_target(action: &EnforcementAction) -> Option<IpNet> {
    match action {
        EnforcementAction::DropIp { ip, .. } => Some(IpNet::from(canonical_ip(*ip))),
        EnforcementAction::TarpitIp { actor, .. } => actor_address(actor).map(IpNet::from),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            Some(canonicalize_cidr(*cidr))
        }
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => None,
    }
}

fn actor_address(key: &ActorKey) -> Option<IpAddr> {
    match key {
        ActorKey::Ip(ip) | ActorKey::Session { ip, .. } => Some(canonical_ip(*ip)),
        ActorKey::Workload { .. } => None,
    }
}
