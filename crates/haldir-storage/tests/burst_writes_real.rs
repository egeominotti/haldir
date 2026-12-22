//! A burst of attackers must reach SQLite: queued trips share one transaction, and each one is
//! still saved completely or not at all.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::{SqliteStore, StorageError};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::task::JoinSet;

const BURST: u32 = 300;

fn record(n: u32, reason: &str, timestamp_ms: u64) -> (CanaryTripRecord, EnforcementCommand, AuditRecord) {
    let ip = IpAddr::V4(Ipv4Addr::from(0x3200_0000 + n));
    let action = EnforcementAction::DropIp { ip, ttl_secs: 3_600 };
    let cmd = EnforcementCommand::new(action.clone(), None, 1, 1_000, 3_600);
    let trip = CanaryTripRecord {
        timestamp_ms,
        actor: ActorKey::Ip(ip),
        canary_id: CanaryId([1; 8]),
        kind: CanaryKind::Route,
        token_hash: [2; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: 1_000,
        actor: ActorKey::Ip(ip),
        actor_class: ActorClass::Unknown,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(CanaryId([1; 8])),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action),
        decision: "block".to_owned(),
        shadow_mode: false,
        reason: reason.to_owned(),
    };
    (trip, cmd, audit)
}

/// Queues a burst while another process holds the write lock, then lets the writer go.
async fn burst(store: &SqliteStore, lock: &Connection) -> Vec<(u32, Result<(), StorageError>)> {
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    let mut writes = JoinSet::new();
    for n in 0..BURST {
        let store = store.clone();
        writes.spawn(async move {
            let (reason, ts) = match n {
                100 => ("rejected", 1_000),
                200 => ("ok", u64::MAX),
                _ => ("ok", 1_000),
            };
            let (trip, cmd, audit) = record(n, reason, ts);
            (n, store.record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit).await)
        });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    lock.execute_batch("COMMIT").expect("unlock");
    writes.join_all().await
}

fn setup() -> (TempDir, PathBuf, SqliteStore, Connection) {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    let other = Connection::open(&path).expect("second connection");
    // Fails the last of the three inserts of a trip, after the first two went through.
    other
        .execute_batch(
            "CREATE TRIGGER reject BEFORE INSERT ON audit_events WHEN NEW.reason = 'rejected'
             BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
        )
        .expect("trigger");
    (dir, path, store, other)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_trip_leaves_no_trace_and_does_not_affect_the_others() {
    let (_dir, _path, store, other) = setup();
    let results = burst(&store, &other).await;
    let mut failed: Vec<u32> = results.iter().filter(|(_, r)| r.is_err()).map(|(n, _)| *n).collect();
    failed.sort_unstable();
    assert_eq!(failed, [100, 200]);
    for table in ["canary_trips", "enforcement_outbox", "audit_events"] {
        let rows: u32 = other
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, BURST - 2, "{table}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_shares_transactions() {
    let (_dir, path, store, other) = setup();
    burst(&store, &other).await;
    // One transaction per trip rewrites the same pages 300 times (about 4 MiB of log).
    let wal = std::fs::metadata(path.with_extension("db-wal")).expect("wal").len();
    assert!(wal < 1_500_000, "the write-ahead log grew to {wal} bytes");
}
