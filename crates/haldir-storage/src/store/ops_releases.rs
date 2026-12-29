//! When the entries that the enforcement drivers keep have to go (`formal/tla/HaldirRelease.tla`).

use haldir_core::EnforcementAction;
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use super::codec::{i64_to_u64, u64_to_i64};
use super::ops_outbox::{OUTBOX_COLUMNS, decode_outbox_row};
use super::ops_unban::canonicalize_cidr;
use super::{DriverRelease, ENTRY_DRIVERS, OutboxRow, ReleaseResult, StorageError};

const TABLE: &str = "driver_releases";

/// Values of the column `unban`; 0 is a ban whose time is over. The last one came with version 0.3.15
/// and needs no new schema: older versions take it for an unban, which removes the entry as well.
pub(super) const LIFTED: i64 = 1;
/// The ban is over, and what the entry itself says about its end does not count. Also after an unban
/// that did not reach the driver before the target was banned again.
pub(super) const WRONG_END: i64 = 2;

/// Saves a release for each driver that may have an entry for `target`. Replacing the row gives it a
/// new id: what comes of a release that has already begun does not count for this one.
pub(super) fn ask_every_driver(conn: &Connection, target: &str, now: i64) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(
        "INSERT OR REPLACE INTO driver_releases (driver, target, due_ms, unban) VALUES (?1, ?2, ?3, 1)",
    )?;
    for driver in ENTRY_DRIVERS {
        stmt.execute(params![driver, target, now])?;
    }
    Ok(())
}

/// Whether the row still holds the command created at `created_at_ms`: an unban may have removed it
/// since it was read. If it does, saves in the same transaction that the entry `driver` is about to
/// make for `target` has to go at `due_ms`.
pub(super) fn op_confirm_command(
    conn: &mut Connection,
    id: i64,
    created_at_ms: u64,
    release: Option<(&str, IpNet, u64)>,
) -> Result<bool, StorageError> {
    let created = u64_to_i64("enforcement_outbox.created_at_ms", created_at_ms)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let saved = tx
        .prepare_cached("SELECT 1 FROM enforcement_outbox WHERE id = ?1 AND created_at_ms = ?2")?
        .query_row(params![id, created], |_| Ok(()))
        .optional()?
        .is_some();
    if let (true, Some((driver, target, due_ms))) = (saved, release) {
        let due = i64::try_from(due_ms).unwrap_or(i64::MAX);
        tx.prepare_cached(&format!(
            "INSERT INTO driver_releases (driver, target, due_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(driver, target) DO UPDATE SET due_ms = MAX(due_ms, excluded.due_ms),
                unban = CASE unban WHEN 0 THEN 0 ELSE {WRONG_END} END, attempts = 0, last_error = NULL"
        ))?
        .execute(params![driver, canonicalize_cidr(target).to_string(), due])?;
    }
    tx.commit()?;
    Ok(saved)
}

/// Releases of `driver` due at `now_ms`, the latest first: after an unban somebody is waiting.
pub(super) fn op_due_releases(
    conn: &Connection,
    driver: &str,
    now_ms: u64,
    limit: usize,
) -> Result<Vec<DriverRelease>, StorageError> {
    let now = u64_to_i64("driver_releases.due_ms", now_ms)?;
    let mut unreadable = Vec::new();
    let mut out = Vec::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT id, driver, target, due_ms, unban, attempts, last_error FROM driver_releases
             WHERE driver = ?1 AND due_ms <= ?2 ORDER BY due_ms DESC LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![driver, now, i64::try_from(limit).unwrap_or(i64::MAX)])?;
        while let Some(row) = rows.next()? {
            match decode_release(row) {
                Ok(release) => out.push(release),
                Err(_) => unreadable.push(row.get::<_, i64>(0)?),
            }
        }
    }
    // Otherwise they would take the places of the others for ever.
    for id in unreadable {
        conn.execute("DELETE FROM driver_releases WHERE id = ?1", [id])?;
    }
    Ok(out)
}

/// Every release of `target` that is saved, whenever it is due.
pub(super) fn op_releases_of(
    conn: &Connection,
    target: IpNet,
) -> Result<Vec<DriverRelease>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT id, driver, target, due_ms, unban, attempts, last_error FROM driver_releases
         WHERE target = ?1 ORDER BY driver",
    )?;
    let mut rows = stmt.query([canonicalize_cidr(target).to_string()])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(decode_release(row)?);
    }
    Ok(out)
}

pub(super) fn op_settle_releases(
    conn: &mut Connection,
    results: &[(i64, ReleaseResult)],
) -> Result<(), StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (id, result) in results {
        match result {
            ReleaseResult::Done => {
                tx.prepare_cached("DELETE FROM driver_releases WHERE id = ?1")?.execute([id])?;
            }
            ReleaseResult::BannedUntil(ends_ms) => {
                let ends = i64::try_from(*ends_ms).unwrap_or(i64::MAX);
                tx.prepare_cached(&format!(
                    "UPDATE driver_releases SET due_ms = ?2, attempts = 0, last_error = NULL,
                        unban = CASE unban WHEN 0 THEN 0 ELSE {WRONG_END} END
                     WHERE id = ?1"
                ))?
                .execute(params![id, ends])?;
            }
            ReleaseResult::Failed { retry_at_ms, reason } => {
                let retry = i64::try_from(*retry_at_ms).unwrap_or(i64::MAX);
                tx.prepare_cached(
                    "UPDATE driver_releases SET due_ms = ?2, attempts = attempts + 1, last_error = ?3
                     WHERE id = ?1",
                )?
                .execute(params![id, retry, reason])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

/// Saved bans of this node that are in force at `now_ms`, whatever their status, oldest first. The
/// bans of peers are left out, because those go to the ban table only.
pub(super) fn op_list_own_bans(conn: &Connection, now_ms: u64) -> Result<Vec<OutboxRow>, StorageError> {
    let now = u64_to_i64("enforcement_outbox.created_at_ms", now_ms)?;
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {OUTBOX_COLUMNS} FROM enforcement_outbox
         WHERE (trip_id IS NOT NULL OR tried_for_ms = created_at_ms)
           AND ttl_secs > 0 AND created_at_ms + ttl_secs * 1000 > ?1
         ORDER BY id"
    ))?;
    let mut rows = stmt.query([now])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        // A row nobody can read must not hide the others.
        if let Ok(ban) = decode_outbox_row(row, row.get(0)?)
            && !matches!(ban.action, EnforcementAction::AuditOnly { .. })
        {
            out.push(ban);
        }
    }
    Ok(out)
}

/// A release stays due while its driver is asked again and again. One that is long overdue belongs
/// to a driver that is not configured.
pub(super) fn op_prune_releases(conn: &Connection, cutoff: i64) -> Result<(), StorageError> {
    conn.prepare_cached("DELETE FROM driver_releases WHERE due_ms <= ?1")?.execute([cutoff])?;
    Ok(())
}

fn decode_release(row: &Row<'_>) -> Result<DriverRelease, StorageError> {
    let corrupt = |column, reason| StorageError::CorruptData { table: TABLE, column, reason };
    let target: String = row.get(2)?;
    let (kind, attempts): (i64, i64) = (row.get(4)?, row.get(5)?);
    Ok(DriverRelease {
        id: row.get(0)?,
        driver: row.get(1)?,
        target: canonicalize_cidr(
            target.parse().map_err(|err| corrupt("target", format!("invalid network '{target}': {err}")))?,
        ),
        due_ms: i64_to_u64(TABLE, "due_ms", row.get(3)?)?,
        unban: kind == LIFTED,
        wrong_end: kind == WRONG_END,
        attempts: u32::try_from(attempts)
            .map_err(|_| corrupt("attempts", format!("out-of-range attempts '{attempts}'")))?,
        last_error: row.get(6)?,
    })
}
