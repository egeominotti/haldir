//! A large backlog of old rows, as after lowering `storage.retention_days`, is removed in short
//! transactions: a ban must not wait for the end of it. Real SQLite file, wall-clock times.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::{SCHEMA_VERSION, SqliteStore};
use rusqlite::Connection;
use tempfile::TempDir;

fn now_ms() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970");
    u64::try_from(elapsed.as_millis()).expect("fits")
}

async fn save_a_ban(store: &SqliteStore) {
    let at = now_ms();
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let action = EnforcementAction::DropIp { ip: actor.ip().expect("ip"), ttl_secs: 3_600 };
    let id = CanaryId([1; 8]);
    let trip = CanaryTripRecord {
        timestamp_ms: at,
        actor: actor.clone(),
        canary_id: id,
        kind: CanaryKind::Route,
        token_hash: [1; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: at,
        actor,
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(id),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action.clone()),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    let cmd = EnforcementCommand::new(action, Some(id), 1, at, 3_600);
    store.record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit).await.expect("save a ban");
}

fn fill(db: &Path, sql: &str) {
    Connection::open(db).expect("raw sqlite").execute_batch(sql).expect("backlog");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ban_is_saved_while_a_large_backlog_is_pruned() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("backlog.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    fill(
        &db,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500000)
         INSERT INTO audit_events (timestamp_ms, actor_key, actor_class, containment,
             offense_count, decision, shadow_mode, reason, record_json)
         SELECT i, 'k' || (i * 7919 % 500000), 'scanner', 'blocked', 1, 'block', 0, 'r', '{}' FROM n;",
    );
    let pruning = store.clone();
    let prune = tokio::spawn(async move { pruning.prune_expired_async(1_000_000).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!prune.is_finished(), "the backlog is too small for this test");

    save_a_ban(&store).await;
    assert!(!prune.is_finished(), "the ban had to wait for the whole prune");
    assert_eq!(prune.await.expect("join").expect("prune").audit_events_deleted, 500_000);
    assert_eq!(store.count_rows().expect("counts").audit_events, 1, "the one of the ban");
}

/// Every address that logs in to the SSH honeypot leaves an actor and a session.
#[test]
fn removing_many_actors_does_not_read_all_sessions_for_each_of_them() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("actors.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    let future = now_ms() + 1_000_000;
    fill(
        &db,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
             INSERT INTO actors (actor_key, class, containment, expires_at_ms, offense_count,
                 suspicion_score, state_json, updated_at_ms)
             SELECT 'k' || i, 'scanner', 'monitored', 0, 0, 0, '{{}}', i FROM n;
             INSERT INTO sessions (session_id, actor_key, surface, cwd, created_at_ms,
                 last_active_ms, expires_at_ms)
             SELECT 's' || actor_key, actor_key, 'ssh', '/', 1, 1,
                 CASE WHEN updated_at_ms % 2 THEN 1 ELSE {future} END FROM actors;"
        ),
    );
    let started = Instant::now();
    let stats = store.prune_expired(1_000_000).expect("prune");
    assert_eq!((stats.sessions_deleted, stats.actors_deleted), (10_000, 10_000));
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
}

#[tokio::test]
async fn a_version_5_database_keeps_its_rows_when_it_is_upgraded() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("upgrade.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    save_a_ban(&store).await;
    store.close().expect("close");
    // Undoes migration 6, leaving the database a 0.3.8 daemon would have written.
    fill(
        &db,
        "INSERT INTO actors VALUES ('k', 'scanner', 'monitored', 0, 0, 0, NULL, '{}', 1);
         INSERT INTO sessions VALUES ('s', 'k', 'ssh', '/', 1, 1, 2);
         DROP INDEX idx_sessions_actor;
         DELETE FROM schema_migrations WHERE version = 6;",
    );

    let store = SqliteStore::open(&db).expect("upgrade");
    let counts = store.count_rows().expect("counts");
    assert_eq!((counts.actors, counts.sessions, counts.canary_trips, counts.outbox_pending), (1, 1, 1, 1));
    assert_eq!(store.list_active_enforcements(now_ms(), 10).expect("bans").len(), 1);
    store.close().expect("close");
    let raw = Connection::open(&db).expect("raw");
    let version: u32 =
        raw.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).expect("version");
    assert_eq!(version, SCHEMA_VERSION);
    raw.query_row("SELECT 1 FROM sqlite_master WHERE name = 'idx_sessions_actor'", [], |_| Ok(()))
        .expect("the index is there");
}

/// Version 5 ran on a database with a damaged page in a table that it hardly reads. The upgrade must
/// not keep such a daemon from starting, with all its bans, for the sake of an index.
#[tokio::test]
async fn a_damaged_session_table_does_not_stop_the_upgrade() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("damaged.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    save_a_ban(&store).await;
    store.close().expect("close");
    fill(&db, "DROP INDEX idx_sessions_actor; DELETE FROM schema_migrations WHERE version = 6;");
    let page = |sql: &str| -> usize {
        Connection::open(&db).expect("raw").query_row(sql, [], |r| r.get::<_, u32>(0)).expect("page") as usize
    };
    let size = page("PRAGMA page_size");
    let root = page("SELECT rootpage FROM sqlite_master WHERE name = 'sessions'");
    let mut raw = std::fs::read(&db).expect("read");
    raw[(root - 1) * size..root * size].fill(0xA5);
    std::fs::write(&db, raw).expect("write");

    let store = SqliteStore::open(&db).expect("the daemon does not start any more");
    assert_eq!(store.list_active_enforcements(now_ms(), 10).expect("bans").len(), 1);
    store.close().expect("close");
    // Otherwise `haldir unban` and `haldir top` refuse to open it.
    SqliteStore::open_existing(&db).expect("the tools take it").close().expect("close");
}

/// The files of a session go with it, however many batches that takes.
#[test]
fn every_expired_session_goes_with_its_files() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("sessions.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    fill(
        &db,
        "INSERT INTO actors VALUES ('k', 'scanner', 'monitored', 0, 0, 0, NULL, '{}', 1);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 450)
         INSERT INTO sessions SELECT 's' || i, 'k', 'ssh', '/', 1, 1, i % 7 FROM n;
         INSERT INTO sessions VALUES ('open', 'k', 'ssh', '/', 1, 1, 5000);
         INSERT INTO vfs_overlays SELECT session_id, '[]', 2, 1 FROM sessions;",
    );
    let stats = store.prune_expired(1_000).expect("prune");
    assert_eq!((stats.sessions_deleted, stats.vfs_overlays_deleted, stats.actors_deleted), (450, 450, 0));
    let counts = store.count_rows().expect("counts");
    assert_eq!((counts.sessions, counts.vfs_overlays), (1, 1), "the open one stays");
}
