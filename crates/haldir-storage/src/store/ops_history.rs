use haldir_core::{ActorKey, AuditRecord, CanaryId, EnforcementAction, canonical_ip};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, Params, Row, params};
use serde::Deserialize;

use super::api_history::{HistoryOf, SavedBan, SavedEvent, SavedEvents, Taker};
use super::codec::{i64_to_u64, read_json_col, serialize_actor_key};
use super::{SavedRequest, StorageError};

/// The first list goes by time and the following ones by row, because a trip that waited for a busy
/// database is saved late: each has the index it needs.
pub(super) fn op_load_events(
    conn: &Connection,
    after: Option<i64>,
    since_ms: u64,
    limit: usize,
) -> Result<SavedEvents, StorageError> {
    let since = i64::try_from(since_ms).unwrap_or(i64::MAX);
    match after {
        None => collect(
            conn,
            "SELECT id, record_json, timestamp_ms FROM audit_events INDEXED BY idx_audit_events_ts
             WHERE timestamp_ms >= ?1 ORDER BY timestamp_ms DESC, id DESC",
            [since],
            limit,
        ),
        Some(after) => collect(
            conn,
            "SELECT id, record_json, timestamp_ms FROM audit_events NOT INDEXED
             WHERE id > ?1 AND timestamp_ms >= ?2 ORDER BY id DESC",
            [after, since],
            limit,
        ),
    }
}

pub(super) fn op_load_events_of(
    conn: &Connection,
    whose: HistoryOf,
    limit: usize,
) -> Result<SavedEvents, StorageError> {
    let (own, several) = match whose {
        HistoryOf::Address(ip) => {
            let ip = canonical_ip(ip);
            let session = serialize_actor_key(&ActorKey::Session { ip, fingerprint: [0; 16] })?;
            (serialize_actor_key(&ActorKey::Ip(ip))?, up_to(&session, "\"fingerprint\""))
        }
        HistoryOf::Pod { cluster, namespace, pod } => {
            let key = serialize_actor_key(&ActorKey::Workload { cluster, namespace, pod, pod_ip: None })?;
            let several = up_to(&key, "\"pod_ip\"");
            (key, several)
        }
    };
    collect(
        conn,
        "SELECT id, record_json, timestamp_ms FROM audit_events
         WHERE actor_key = ?1 OR (actor_key >= ?2 AND actor_key < ?2 || char(1114111))
         ORDER BY timestamp_ms DESC, id DESC",
        params![own, several],
        limit,
    )
}

/// A command and its trip are saved with the same time, give or take the moment between the two. A row
/// whose ban is over is used again, by another node as well, and then it still names the old trip.
const SAME_TIME_MS: i64 = 5_000;
/// Versions up to 0.3.17 read the clock once for the trip and once for its event.
const SAME_TRIP_MS: i64 = 1_000;

pub(super) fn op_load_bans_of(
    conn: &Connection,
    targets: &[String],
    limit: usize,
) -> Result<Vec<SavedBan>, StorageError> {
    let mut stmt = conn.prepare_cached(
        "SELECT bans.action_json, bans.created_at_ms, bans.ttl_secs, e.id, e.record_json,
                MIN(ABS(e.timestamp_ms - trips.timestamp_ms))
         FROM enforcement_outbox AS bans
         LEFT JOIN canary_trips AS trips
           ON trips.id = bans.trip_id AND ABS(trips.timestamp_ms - bans.created_at_ms) <= ?3
         LEFT JOIN audit_events AS e
           ON e.actor_key = trips.actor_key
          AND e.timestamp_ms BETWEEN trips.timestamp_ms - ?4 AND trips.timestamp_ms + ?4
         WHERE json_valid(bans.action_json)
           AND COALESCE(json_extract(bans.action_json, '$.cidr'), json_extract(bans.action_json, '$.ip'),
                        json_extract(bans.action_json, '$.actor.Ip'),
                        json_extract(bans.action_json, '$.actor.Session.ip'),
                        json_extract(bans.action_json, '$.cluster') || '/' ||
                        json_extract(bans.action_json, '$.namespace') || '/' ||
                        json_extract(bans.action_json, '$.pod'),
                        json_extract(bans.action_json, '$.actor.Workload.cluster') || '/' ||
                        json_extract(bans.action_json, '$.actor.Workload.namespace') || '/' ||
                        json_extract(bans.action_json, '$.actor.Workload.pod'))
               IN (SELECT value FROM json_each(?1))
         GROUP BY bans.id
         ORDER BY bans.created_at_ms DESC, bans.id DESC LIMIT ?2",
    )?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut rows = stmt.query(params![serde_json::to_string(targets)?, limit, SAME_TIME_MS, SAME_TRIP_MS])?;
    let mut found = Vec::new();
    while let Some(row) = rows.next()? {
        // A newer version may know bans that this one does not.
        let Ok(action) = read_json_col::<EnforcementAction>(row, 0) else { continue };
        let at_ms = i64_to_u64("enforcement_outbox", "created_at_ms", row.get(1)?)?;
        let until_ms = match i64_to_u64("enforcement_outbox", "ttl_secs", row.get(2)?)? {
            0 => u64::MAX,
            secs => at_ms.saturating_add(secs.saturating_mul(1_000)),
        };
        let event = row.get::<_, Option<i64>>(3)?.and_then(|id| read_event(row, 4, id));
        found.push(SavedBan { action, at_ms, until_ms, event });
    }
    found.reverse();
    Ok(found)
}

/// The newest events in which the keys of a visitor are looked for. That takes a fraction of a second.
const MAX_SEARCHED: i64 = 200_000;

pub(super) fn op_load_takers(conn: &Connection, keys: &[CanaryId]) -> Result<Vec<Taker>, StorageError> {
    let mut wanted: Vec<(CanaryId, String)> = keys.iter().map(|key| (*key, format!("\"{:016x}\"", u64::from_be_bytes(key.0)))).collect();
    let mut takers = Vec::new();
    let mut stmt = conn.prepare_cached(
        "SELECT id, record_json FROM audit_events
         WHERE id > (SELECT COALESCE(MAX(id), 0) FROM audit_events) - ?1 AND instr(record_json, '\"given_keys\"') > 0 ORDER BY id",
    )?;
    let mut rows = stmt.query([MAX_SEARCHED])?;
    while !wanted.is_empty() && let Some(row) = rows.next()? {
        let Ok(ValueRef::Text(bytes)) = row.get_ref(1) else { continue };
        let text = std::str::from_utf8(bytes).unwrap_or_default();
        if !wanted.iter().any(|(_, hex)| text.contains(hex)) { continue; }
        // The text may also stand in a path that the visitor chose.
        let Some(event) = read_event(row, 1, row.get(0)?) else { continue };
        // Behind such a proxy that is anybody.
        if event.record.reason.starts_with("unnamed_client_of_proxy_") { continue; }
        for key in event.given_keys {
            let Some(at) = wanted.iter().position(|(wanted, _)| *wanted == key) else { continue };
            wanted.swap_remove(at);
            takers.push(Taker { key, actor: event.record.actor.clone(), at_ms: event.record.timestamp_ms });
        }
    }
    Ok(takers)
}

/// The start that all keys of one attacker share: a session differs in its fingerprint, and a pod in
/// its address, which changes with every restart.
fn up_to(key: &str, field: &str) -> String {
    key.split_once(field).map_or(key, |(before, _)| before).to_owned()
}

fn collect(
    conn: &Connection,
    sql: &str,
    params: impl Params,
    limit: usize,
) -> Result<SavedEvents, StorageError> {
    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = stmt.query(params)?;
    let mut found = SavedEvents::default();
    while let Some(row) = rows.next()? {
        // A long log that a newer version wrote must not be read to its end.
        if found.events.len() + found.unreadable >= limit {
            found.more = true;
            break;
        }
        let id: i64 = row.get(0)?;
        found.last_id = found.last_id.max(Some(id));
        match read_event(row, 1, id) {
            Some(event) => found.events.push(event),
            None => {
                found.unreadable += 1;
                let saved = row.get::<_, i64>(2).ok().and_then(|ms| u64::try_from(ms).ok());
                found.unreadable_ms = found.unreadable_ms.max(saved);
            }
        }
    }
    found.events.reverse();
    Ok(found)
}

fn read_event(row: &Row<'_>, column: usize, id: i64) -> Option<SavedEvent> {
    #[derive(Deserialize)]
    struct Request {
        request: SavedRequest,
    }
    #[derive(Deserialize)]
    struct Keys {
        given_keys: Vec<String>,
    }
    let Ok(ValueRef::Text(bytes)) = row.get_ref(column) else { return None };
    let text = std::str::from_utf8(bytes).ok()?;
    let record: AuditRecord = serde_json::from_str(text).ok()?;
    let request = text.contains("\"request\":").then(|| serde_json::from_str::<Request>(text).ok()).flatten();
    let keys = text.contains("\"given_keys\":").then(|| serde_json::from_str::<Keys>(text).ok()).flatten();
    let read = |hex: String| Some(CanaryId(u64::from_str_radix(&hex, 16).ok()?.to_be_bytes()));
    Some(SavedEvent {
        id,
        record,
        request: request.map(|behind| behind.request),
        given_keys: keys.map(|behind| behind.given_keys.into_iter().filter_map(read).collect()).unwrap_or_default(),
    })
}

/// A ban that was renewed, or that a later one followed, ends with the last of them.
pub(super) fn op_count_ended_bans(conn: &Connection, from_ms: u64, to_ms: u64) -> Result<u64, StorageError> {
    let sql = |ms: u64| i64::try_from(ms).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare_cached(
        "SELECT COUNT(*) FROM (
            SELECT MAX(CASE WHEN ttl_secs > 0 THEN created_at_ms + ttl_secs * 1000 ELSE 9223372036854775807 END) AS ends
            FROM enforcement_outbox
            WHERE json_valid(action_json)
              AND json_extract(action_json, '$.type') IN ('drop_ip', 'drop_cidr', 'tarpit_ip', 'tarpit_cidr')
            GROUP BY COALESCE(json_extract(action_json, '$.cidr'), json_extract(action_json, '$.ip'),
                              json_extract(action_json, '$.actor.Ip'), json_extract(action_json, '$.actor.Session.ip'),
                              json_extract(action_json, '$.actor'))
         ) WHERE ends > ?1 AND ends <= ?2",
    )?;
    let ended: i64 = stmt.query_row([sql(from_ms), sql(to_ms)], |row| row.get(0))?;
    Ok(u64::try_from(ended).unwrap_or(0))
}
