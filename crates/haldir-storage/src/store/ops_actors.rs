use haldir_core::{ActorKey, ActorState, VfsDelta};
use rusqlite::{Connection, OptionalExtension, params};

use super::codec::{
    actor_class_str, canonical_actor_key, containment_str, serialize_actor_key, u64_to_i64,
    unix_now_ms_i64,
};
use super::{SessionRecord, StorageError};

pub(super) fn op_upsert_actor(conn: &Connection, actor: &ActorState) -> Result<(), StorageError> {
    let mut canonical = actor.clone();
    canonical.key = canonical_actor_key(&actor.key);
    let actor_key = serialize_actor_key(&canonical.key)?;
    let expires_at_ms = u64_to_i64("actors.expires_at_ms", canonical.expires_at_ms)?;
    let last_seen_ms = canonical
        .last_seen_ms
        .map(|v| u64_to_i64("actors.last_seen_ms", v))
        .transpose()?;
    let state_json = serde_json::to_string(&canonical)?;
    let updated_at_ms = last_seen_ms.unwrap_or_else(unix_now_ms_i64);

    conn.execute(
        "INSERT INTO actors (
            actor_key, class, containment, expires_at_ms, offense_count,
            suspicion_score, last_seen_ms, state_json, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(actor_key) DO UPDATE SET
            class = excluded.class,
            containment = excluded.containment,
            expires_at_ms = excluded.expires_at_ms,
            offense_count = excluded.offense_count,
            suspicion_score = excluded.suspicion_score,
            last_seen_ms = excluded.last_seen_ms,
            state_json = excluded.state_json,
            updated_at_ms = excluded.updated_at_ms",
        params![
            actor_key,
            actor_class_str(canonical.class),
            containment_str(canonical.containment),
            expires_at_ms,
            i64::from(canonical.offense_count),
            i64::from(canonical.suspicion_score),
            last_seen_ms,
            state_json,
            updated_at_ms,
        ],
    )?;
    Ok(())
}

pub(super) fn op_get_actor(
    conn: &Connection,
    key: &ActorKey,
) -> Result<Option<ActorState>, StorageError> {
    let actor_key = serialize_actor_key(&canonical_actor_key(key))?;
    let json: Option<String> = conn
        .query_row(
            "SELECT state_json FROM actors WHERE actor_key = ?1",
            [actor_key],
            |row| row.get(0),
        )
        .optional()?;
    match json {
        Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
        None => Ok(None),
    }
}

pub(super) fn op_upsert_session(
    conn: &Connection,
    session: &SessionRecord,
) -> Result<(), StorageError> {
    let actor_key = serialize_actor_key(&canonical_actor_key(&session.actor))?;
    let created_at_ms = u64_to_i64("sessions.created_at_ms", session.created_at_ms)?;
    let last_active_ms = u64_to_i64("sessions.last_active_ms", session.last_active_ms)?;
    let expires_at_ms = u64_to_i64("sessions.expires_at_ms", session.expires_at_ms)?;

    conn.execute(
        "INSERT INTO sessions (
            session_id, actor_key, surface, cwd, created_at_ms, last_active_ms, expires_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(session_id) DO UPDATE SET
            actor_key = excluded.actor_key,
            surface = excluded.surface,
            cwd = excluded.cwd,
            created_at_ms = excluded.created_at_ms,
            last_active_ms = excluded.last_active_ms,
            expires_at_ms = excluded.expires_at_ms",
        params![
            session.session_id,
            actor_key,
            session.surface,
            session.cwd,
            created_at_ms,
            last_active_ms,
            expires_at_ms,
        ],
    )?;
    Ok(())
}

pub(super) fn op_save_vfs_overlay(
    conn: &Connection,
    session_id: &str,
    deltas: &[VfsDelta],
) -> Result<(), StorageError> {
    let deltas_json = serde_json::to_string(deltas)?;
    let byte_len = i64::try_from(deltas_json.len()).map_err(|_| StorageError::IntegerOverflow {
        field: "vfs_overlays.byte_len",
        value: deltas_json.len() as u64,
    })?;
    conn.execute(
        "INSERT INTO vfs_overlays (session_id, deltas_json, byte_len, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(session_id) DO UPDATE SET
            deltas_json = excluded.deltas_json,
            byte_len = excluded.byte_len,
            updated_at_ms = excluded.updated_at_ms",
        params![session_id, deltas_json, byte_len, unix_now_ms_i64()],
    )?;
    Ok(())
}

pub(super) fn op_load_vfs_overlay(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<VfsDelta>, StorageError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT deltas_json FROM vfs_overlays WHERE session_id = ?1",
            [session_id],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(Vec::new()),
    }
}
