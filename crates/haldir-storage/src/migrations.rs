use rusqlite::{Connection, ErrorCode, TransactionBehavior};

use crate::store::StorageError;

/// Latest embedded schema version applied by [`apply_migrations`].
pub const SCHEMA_VERSION: u32 = 6;

const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS actors (
    actor_key TEXT PRIMARY KEY,
    class TEXT NOT NULL,
    containment TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    offense_count INTEGER NOT NULL,
    suspicion_score INTEGER NOT NULL,
    last_seen_ms INTEGER,
    state_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    actor_key TEXT NOT NULL REFERENCES actors(actor_key) ON DELETE CASCADE,
    surface TEXT NOT NULL,
    cwd TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_active_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at_ms);

CREATE TABLE IF NOT EXISTS vfs_overlays (
    session_id TEXT PRIMARY KEY,
    deltas_json TEXT NOT NULL,
    byte_len INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS canaries (
    id BLOB PRIMARY KEY CHECK (length(id) = 8),
    kind TEXT NOT NULL,
    token TEXT NOT NULL,
    secret TEXT,
    scope TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_canaries_active ON canaries (revoked, kind);

CREATE TABLE IF NOT EXISTS canary_trips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    actor_key TEXT NOT NULL,
    canary_id BLOB NOT NULL CHECK (length(canary_id) = 8),
    kind TEXT NOT NULL,
    token_hash BLOB NOT NULL CHECK (length(token_hash) = 32),
    source TEXT NOT NULL,
    action_json TEXT NOT NULL,
    shadow_mode INTEGER NOT NULL CHECK (shadow_mode IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_canary_trips_ts ON canary_trips (timestamp_ms);

CREATE TABLE IF NOT EXISTS enforcement_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trip_id INTEGER REFERENCES canary_trips(id) ON DELETE SET NULL,
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 32),
    action_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms INTEGER NOT NULL,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON enforcement_outbox (status, next_attempt_ms, id);
CREATE INDEX IF NOT EXISTS idx_outbox_created ON enforcement_outbox (status, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_outbox_trip_id ON enforcement_outbox (trip_id, status);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    actor_key TEXT NOT NULL,
    actor_class TEXT NOT NULL,
    containment TEXT NOT NULL,
    offense_count INTEGER NOT NULL,
    canary_id BLOB CHECK (canary_id IS NULL OR length(canary_id) = 8),
    canary_kind TEXT,
    action_json TEXT,
    decision TEXT NOT NULL,
    shadow_mode INTEGER NOT NULL CHECK (shadow_mode IN (0, 1)),
    reason TEXT NOT NULL,
    record_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events (timestamp_ms);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events (actor_key, timestamp_ms);
"#;

const MIGRATION_V2_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS llm_call_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    surface TEXT NOT NULL,
    tier TEXT NOT NULL,
    tokens INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_calls_ts ON llm_call_events (timestamp_ms);
"#;

const MIGRATION_V3_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS runtime_counters (
    metric_key TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);
"#;

const MIGRATION_V4_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS offense_history (
    network TEXT PRIMARY KEY,
    offense_count INTEGER NOT NULL,
    epoch_until_ms INTEGER NOT NULL,
    last_ban_until_ms INTEGER NOT NULL
);
"#;

/// Only adds: version 4 names its columns when it writes, so it still runs on this schema.
///
/// `tried_for_ms` is the creation time of the command that was tried last, and `accepted_by` a JSON
/// array of the drivers that have that command. Both mean nothing once `created_at_ms` differs: a
/// later ban reuses the row, and version 4 does not clear them when it does.
///
/// `cidr_unbans` has the time of the last unban of each network, and of each address as /32 or /128.
///
/// `driver_releases` has the time at which the entry of a target has to leave a driver, see
/// `formal/tla/HaldirRelease.tla`: at once after an unban (`unban = 1`), otherwise when its ban ends.
/// Entries that older versions left in `pf` and in a Cloudflare list have no end of their own. Those
/// whose ban is still known get one here.
const MIGRATION_V5_SQL: &str = r#"
ALTER TABLE enforcement_outbox ADD COLUMN accepted_by TEXT;
ALTER TABLE enforcement_outbox ADD COLUMN tried_for_ms INTEGER;

CREATE TABLE IF NOT EXISTS cidr_unbans (
    network TEXT PRIMARY KEY,
    unbanned_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS driver_releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    driver TEXT NOT NULL,
    target TEXT NOT NULL,
    due_ms INTEGER NOT NULL,
    unban INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    UNIQUE (driver, target)
);

CREATE INDEX IF NOT EXISTS idx_driver_releases_due ON driver_releases (driver, due_ms);

INSERT OR IGNORE INTO driver_releases (driver, target, due_ms)
SELECT drivers.name, bans.target, MAX(bans.ends_ms)
FROM (
    SELECT COALESCE(
               json_extract(action_json, '$.cidr'),
               json_extract(action_json, '$.ip')
                   || CASE WHEN instr(json_extract(action_json, '$.ip'), ':') THEN '/128' ELSE '/32' END
           ) AS target,
           created_at_ms + ttl_secs * 1000 AS ends_ms
    FROM enforcement_outbox
    WHERE json_valid(action_json) AND trip_id IS NOT NULL AND ttl_secs > 0
      AND json_extract(action_json, '$.type') IN ('drop_ip', 'drop_cidr')
) AS bans
CROSS JOIN (SELECT 'firewall_pf' AS name UNION ALL SELECT 'cloudflare_waf_list') AS drivers
WHERE bans.target IS NOT NULL
GROUP BY drivers.name, bans.target;
"#;

/// Only adds an index. Without it, removing an actor reads all sessions, twice.
const INDEX_ONLY: u32 = 6;
const MIGRATION_V6_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_sessions_actor ON sessions (actor_key);
"#;

const MIGRATIONS: &[(u32, &str)] = &[
    (1, MIGRATION_V1_SQL),
    (2, MIGRATION_V2_SQL),
    (3, MIGRATION_V3_SQL),
    (4, MIGRATION_V4_SQL),
    (5, MIGRATION_V5_SQL),
    (INDEX_ONLY, MIGRATION_V6_SQL),
];

/// Applies all embedded forward-only schema migrations idempotently inside `BEGIN IMMEDIATE`
/// transactions.
pub fn apply_migrations(conn: &mut Connection, applied_at_ms: i64) -> Result<(), StorageError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );",
    )?;

    for &(version, sql) in MIGRATIONS {
        let mut tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let already_applied: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            [i64::from(version)],
            |row| row.get(0),
        )?;
        if !already_applied {
            match tx.execute_batch(sql) {
                // The sessions are damaged. The version before ran on such a database, so the daemon
                // starts without the index: it has the bans to enforce.
                Err(err) if version == INDEX_ONLY && err.sqlite_error_code() == Some(ErrorCode::DatabaseCorrupt) => {
                    tx.rollback()?;
                    tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                }
                done => done?,
            }
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                (i64::from(version), applied_at_ms),
            )?;
        }
        tx.commit()?;
    }

    Ok(())
}
