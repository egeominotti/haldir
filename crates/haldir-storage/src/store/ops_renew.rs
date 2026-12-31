//! Saving the command of a ban, and what becomes of it when the same offender does the same again.
//!
//! The ban table lets such a ban last for its time from then on. The drivers were told the end of the
//! first one, and telling them of each request would repeat alerts for as long as somebody goes on. So
//! a ban in force stays as it was told, and a second row has the later end from the start: for a
//! restart, and for the drivers at the moment when the first one ends. The two rows take turns.

use std::collections::HashMap;

use haldir_core::EnforcementCommand;
use rusqlite::{Connection, OptionalExtension, params};

use super::StorageError;

/// How long before the end of a ban its renewal is told, so that no driver lets the target in between.
const EARLY_MS: i64 = 2_000;
/// Requests that arrive together are no renewal: a ban has to last longer by this, or by a tenth of its
/// time if that is less.
const WORTH_MS: i64 = 60_000;

pub(super) struct Command {
    pub(super) key: [u8; 32],
    pub(super) action_json: String,
    pub(super) created_at_ms: i64,
    pub(super) ttl_secs: i64,
    /// It bans an address or a network.
    pub(super) bans: bool,
}

struct Saved {
    key: [u8; 32],
    ends_ms: i64,
    /// No driver was told yet, as far as the database knows.
    waits: bool,
}

pub(super) fn op_save_command(conn: &Connection, trip_id: i64, cmd: &Command) -> Result<(), StorageError> {
    if cmd.bans && cmd.ttl_secs > 0 && renews(conn, trip_id, cmd)? {
        return Ok(());
    }
    let mut stmt = conn.prepare_cached(
        "INSERT INTO enforcement_outbox (
            trip_id, idempotency_key, action_json, status, attempts,
            next_attempt_ms, last_error, created_at_ms, ttl_secs
         ) VALUES (?1, ?2, ?3, 'pending', 0, ?4, NULL, ?4, ?5)
         ON CONFLICT(idempotency_key) DO UPDATE SET
            trip_id = excluded.trip_id,
            action_json = excluded.action_json,
            status = 'pending',
            attempts = 0,
            next_attempt_ms = excluded.next_attempt_ms,
            last_error = NULL,
            created_at_ms = excluded.created_at_ms,
            ttl_secs = excluded.ttl_secs
         WHERE (enforcement_outbox.ttl_secs > 0
                AND (enforcement_outbox.created_at_ms + enforcement_outbox.ttl_secs * 1000)
                    <= excluded.created_at_ms)
            OR (enforcement_outbox.trip_id IS NULL
                AND enforcement_outbox.tried_for_ms IS NOT enforcement_outbox.created_at_ms)",
    )?;
    stmt.execute(params![trip_id, &cmd.key[..], cmd.action_json, cmd.created_at_ms, cmd.ttl_secs])?;
    Ok(())
}

/// Of the two rows of a renewed ban, only the one that ends last is a ban for whoever lists them.
pub(super) fn leave_out_renewed(cmds: &mut Vec<EnforcementCommand>) {
    let pair = |cmd: &EnforcementCommand| {
        let mut key = cmd.idempotency_key;
        key[31] &= !1;
        key
    };
    let ends = |cmd: &EnforcementCommand| match cmd.ttl_secs {
        0 => u64::MAX,
        secs => cmd.created_at_ms.saturating_add(secs.saturating_mul(1_000)),
    };
    let mut last: HashMap<[u8; 32], u64> = HashMap::with_capacity(cmds.len());
    for cmd in cmds.iter() {
        let end = last.entry(pair(cmd)).or_default();
        *end = ends(cmd).max(*end);
    }
    cmds.retain(|cmd| last.get(&pair(cmd)).is_none_or(|end| ends(cmd) >= *end));
}

/// Whether a saved ban is still in force when `cmd` is issued. Then `cmd` is saved here, if it is worth it.
fn renews(conn: &Connection, trip_id: i64, cmd: &Command) -> Result<bool, StorageError> {
    let mut second = cmd.key;
    second[31] ^= 1;
    let saved = [read(conn, cmd.key)?, read(conn, second)?];
    let in_force = saved.into_iter().flatten().filter(|ban| ban.ends_ms > cmd.created_at_ms);
    let Some(last) = in_force.max_by_key(|ban| ban.ends_ms) else { return Ok(false) };

    let lasts_ms = cmd.ttl_secs.saturating_mul(1_000);
    let ends_ms = cmd.created_at_ms.saturating_add(lasts_ms);
    if ends_ms.saturating_sub(last.ends_ms) < WORTH_MS.min(lasts_ms / 10).max(1) {
        return Ok(true);
    }
    if last.waits {
        conn.prepare_cached(
            "UPDATE enforcement_outbox
             SET trip_id = ?1, action_json = ?3, created_at_ms = ?4, ttl_secs = ?5
             WHERE idempotency_key = ?2",
        )?
        .execute(params![trip_id, &last.key[..], cmd.action_json, cmd.created_at_ms, cmd.ttl_secs])?;
        return Ok(true);
    }
    // The other row ends earlier than `last`, so nothing is lost with it.
    let other = if last.key == cmd.key { second } else { cmd.key };
    let due_ms = last.ends_ms.saturating_sub(EARLY_MS).max(cmd.created_at_ms);
    conn.prepare_cached(
        "INSERT INTO enforcement_outbox (
            trip_id, idempotency_key, action_json, status, attempts,
            next_attempt_ms, last_error, created_at_ms, ttl_secs
         ) VALUES (?1, ?2, ?3, 'pending', 0, ?4, NULL, ?5, ?6)
         ON CONFLICT(idempotency_key) DO UPDATE SET
            trip_id = excluded.trip_id,
            action_json = excluded.action_json,
            status = 'pending',
            attempts = 0,
            next_attempt_ms = excluded.next_attempt_ms,
            last_error = NULL,
            created_at_ms = excluded.created_at_ms,
            ttl_secs = excluded.ttl_secs",
    )?
    .execute(params![trip_id, &other[..], cmd.action_json, due_ms, cmd.created_at_ms, cmd.ttl_secs])?;
    Ok(true)
}

fn read(conn: &Connection, key: [u8; 32]) -> Result<Option<Saved>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT CASE WHEN ttl_secs > 0 THEN created_at_ms + ttl_secs * 1000 ELSE 9223372036854775807 END,
                status = 'pending' AND attempts = 0 AND tried_for_ms IS NOT created_at_ms
         FROM enforcement_outbox
         WHERE idempotency_key = ?1
           AND (trip_id IS NOT NULL OR tried_for_ms = created_at_ms)",
    )?;
    let saved = |row: &rusqlite::Row<'_>| Ok(Saved { key, ends_ms: row.get(0)?, waits: row.get(1)? });
    Ok(stmt.query_row([&key[..]], saved).optional()?)
}
