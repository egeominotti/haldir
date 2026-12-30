use haldir_core::{ActorKey, AuditRecord, canonical_ip};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, Params, Row, params};
use serde::Deserialize;

use super::api_history::{HistoryOf, SavedEvent, SavedEvents};
use super::codec::serialize_actor_key;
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
            "SELECT id, record_json FROM audit_events INDEXED BY idx_audit_events_ts
             WHERE timestamp_ms >= ?1 ORDER BY timestamp_ms DESC, id DESC",
            [since],
            limit,
        ),
        Some(after) => collect(
            conn,
            "SELECT id, record_json FROM audit_events NOT INDEXED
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
        HistoryOf::Network(net) => {
            return collect(
                conn,
                "SELECT DISTINCT e.id, e.record_json
                 FROM enforcement_outbox AS bans
                 JOIN canary_trips AS trips ON trips.id = bans.trip_id
                 JOIN audit_events AS e ON e.actor_key = trips.actor_key AND e.timestamp_ms = trips.timestamp_ms
                 WHERE json_valid(bans.action_json) AND json_extract(bans.action_json, '$.cidr') = ?1
                 ORDER BY e.timestamp_ms DESC, e.id DESC",
                [net.trunc().to_string()],
                limit,
            );
        }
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
        "SELECT id, record_json FROM audit_events
         WHERE actor_key = ?1 OR (actor_key >= ?2 AND actor_key < ?2 || char(1114111))
         ORDER BY timestamp_ms DESC, id DESC",
        params![own, several],
        limit,
    )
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
        match read_event(row, id) {
            Some(event) => found.events.push(event),
            None => found.unreadable += 1,
        }
    }
    found.events.reverse();
    Ok(found)
}

fn read_event(row: &Row<'_>, id: i64) -> Option<SavedEvent> {
    #[derive(Deserialize)]
    struct Behind {
        request: SavedRequest,
    }
    let Ok(ValueRef::Text(bytes)) = row.get_ref(1) else { return None };
    let text = std::str::from_utf8(bytes).ok()?;
    let record: AuditRecord = serde_json::from_str(text).ok()?;
    let request = text.contains("\"request\":").then(|| serde_json::from_str::<Behind>(text).ok()).flatten();
    Some(SavedEvent { id, record, request: request.map(|behind| behind.request) })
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
                              json_extract(action_json, '$.actor'))
         ) WHERE ends > ?1 AND ends <= ?2",
    )?;
    let ended: i64 = stmt.query_row([sql(from_ms), sql(to_ms)], |row| row.get(0))?;
    Ok(u64::try_from(ended).unwrap_or(0))
}
