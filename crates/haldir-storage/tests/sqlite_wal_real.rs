use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand, KeyRing, RegisteredCanary, VfsDelta,
    CanaryEngine,
};
use haldir_storage::{DeadLetterRow, OutboxStatus, SessionRecord, SqliteStore, StorageError};
use tempfile::TempDir;
use tokio::sync::Barrier;

fn sample_trip_and_audit(
    ip: IpAddr,
    canary_id: CanaryId,
    timestamp_ms: u64,
    epoch_window: u64,
    ttl_secs: u64,
) -> (CanaryTripRecord, EnforcementCommand, AuditRecord) {
    let action = EnforcementAction::DropIp { ip, ttl_secs };
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, timestamp_ms, ttl_secs);
    let trip = CanaryTripRecord {
        timestamp_ms,
        actor: ActorKey::Ip(ip),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [0xAB; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms,
        actor: ActorKey::Ip(ip),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(canary_id),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    (trip, cmd, audit)
}

#[test]
fn test_atomic_trip_outbox_idempotency_and_restart_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("nested").join("haldir.sqlite");
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let mapped_ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x640a));
    let canary_id = CanaryId([1, 2, 3, 4, 5, 6, 7, 8]);

    let (trip1, cmd1, audit1) = sample_trip_and_audit(ip, canary_id, 1_000, 1, 300);
    // Same canonical target + canary + epoch_window => identical idempotency key.
    let (trip2, cmd2, audit2) = sample_trip_and_audit(mapped_ip, canary_id, 2_000, 1, 300);
    assert_eq!(cmd1.idempotency_key, cmd2.idempotency_key);

    let first_row = {
        let store = SqliteStore::open(&db_path).expect("open store");
        store
            .record_trip_and_enqueue_atomic(&trip1, std::slice::from_ref(&cmd1), &audit1)
            .expect("first atomic write");
        // Duplicate idempotency_key must be deduplicated cleanly via INSERT OR IGNORE.
        store
            .record_trip_and_enqueue_atomic(&trip2, &[cmd2], &audit2)
            .expect("duplicate atomic write");

        let pending = store.claim_pending_outbox(5_000, 10).expect("claim pending");
        assert_eq!(pending.len(), 1);
        pending[0].clone()
        // Drop without acking or explicit close to simulate restart with pending work.
    };

    let reopened = SqliteStore::open(&db_path).expect("reopen store");
    let recovered = reopened
        .claim_pending_outbox(5_000, 10)
        .expect("claim after reopen");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0], first_row);
    assert_eq!(recovered[0].idempotency_key, cmd1.idempotency_key);
    assert_eq!(recovered[0].action, cmd1.action);
    assert_eq!(recovered[0].status, OutboxStatus::Pending);
    assert_eq!(recovered[0].attempts, 0);
    assert_eq!(recovered[0].created_at_ms, 1_000);
    assert_eq!(recovered[0].ttl_secs, 300);

    let counts = reopened.count_rows().expect("count rows");
    assert_eq!(counts.canary_trips, 2);
    assert_eq!(counts.outbox_pending, 1);
    assert_eq!(counts.audit_events, 2);

    let audits = reopened.list_audit_events(10).expect("list audits");
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0], audit1);
    assert_eq!(audits[1], audit2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_64_concurrent_writers_no_sqlite_busy_or_lost_rows() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("concurrent.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");
    let barrier = Arc::new(Barrier::new(64));

    let mut handles = Vec::with_capacity(64);
    for i in 0u8..64 {
        let store = store.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, i));
            let canary_id = CanaryId([0, 0, 0, 0, 0, 0, 0, i]);
            let (trip, cmd, audit) = sample_trip_and_audit(ip, canary_id, 10_000 + u64::from(i), 1, 600);
            let mut actor = ActorState::new(ActorKey::Ip(ip));
            actor.offense_count = 1;
            actor.containment = ContainmentState::Blocked;
            actor.expires_at_ms = 610_000;
            let session_id = format!("sess-{i}");
            let deltas = vec![
                VfsDelta::Mkdir {
                    path: "/tmp/loot".to_owned(),
                },
                VfsDelta::WriteFile {
                    path: format!("/tmp/loot/item-{i}"),
                    content: format!("payload-{i}\n"),
                },
            ];

            barrier.wait().await;

            store.upsert_actor_async(&actor).await.expect("upsert actor");
            store
                .record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit)
                .await
                .expect("record trip");
            store
                .save_vfs_overlay_async(&session_id, &deltas)
                .await
                .expect("save overlay");
            // Concurrent readers/claimers interleave with writers.
            let _ = store
                .claim_pending_outbox_async(20_000, 8)
                .await
                .expect("claim pending");
        }));
    }

    for handle in handles {
        handle.await.expect("task join");
    }

    let pending = store
        .claim_pending_outbox_async(20_000, 100)
        .await
        .expect("claim all");
    assert_eq!(pending.len(), 64);

    // Concurrently ack all 64 distinct outbox rows.
    let ack_barrier = Arc::new(Barrier::new(64));
    let mut ack_handles = Vec::with_capacity(64);
    for row in pending {
        let store = store.clone();
        let ack_barrier = Arc::clone(&ack_barrier);
        ack_handles.push(tokio::spawn(async move {
            ack_barrier.wait().await;
            store.ack_outbox_async(row.id).await.expect("ack row");
        }));
    }
    for handle in ack_handles {
        handle.await.expect("ack join");
    }

    let counts = store.count_rows_async().await.expect("count rows");
    assert_eq!(counts.actors, 64);
    assert_eq!(counts.canary_trips, 64);
    assert_eq!(counts.audit_events, 64);
    assert_eq!(counts.outbox_pending, 0);
    assert_eq!(counts.outbox_delivered, 64);
    assert_eq!(counts.outbox_dead_letter, 0);
    assert_eq!(counts.vfs_overlays, 64);

    for i in 0u8..64 {
        let loaded = store
            .load_vfs_overlay_async(&format!("sess-{i}"))
            .await
            .expect("load overlay");
        assert_eq!(loaded.len(), 2);
    }
}

#[test]
fn test_vfs_overlay_roundtrip_and_ttl_pruning() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("prune.sqlite");

    let active_deltas = vec![
        VfsDelta::Mkdir {
            path: "/tmp/keep".to_owned(),
        },
        VfsDelta::WriteFile {
            path: "/tmp/keep/flag".to_owned(),
            content: "pwned\n".to_owned(),
        },
        VfsDelta::Remove {
            path: "/srv/app/old".to_owned(),
        },
    ];
    let expired_deltas = vec![VfsDelta::WriteFile {
        path: "/tmp/old".to_owned(),
        content: "stale\n".to_owned(),
    }];

    {
        let store = SqliteStore::open(&db_path).expect("open store");
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let ip4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4));

        // Actors + sessions (one expired, one active).
        let actor1 = ActorState::new(ActorKey::Ip(ip1));
        let actor2 = ActorState::new(ActorKey::Ip(ip2));
        store.upsert_actor(&actor1).expect("upsert actor1");
        store.upsert_actor(&actor2).expect("upsert actor2");
        store
            .upsert_session(&SessionRecord {
                session_id: "sess-expired".to_owned(),
                actor: ActorKey::Ip(ip1),
                surface: "ssh".to_owned(),
                cwd: "/home/deploy".to_owned(),
                created_at_ms: 100,
                last_active_ms: 200,
                expires_at_ms: 500,
            })
            .expect("upsert expired session");
        store
            .upsert_session(&SessionRecord {
                session_id: "sess-active".to_owned(),
                actor: ActorKey::Ip(ip2),
                surface: "ssh".to_owned(),
                cwd: "/home/deploy".to_owned(),
                created_at_ms: 1_000,
                last_active_ms: 1_500,
                expires_at_ms: 5_000,
            })
            .expect("upsert active session");

        store
            .save_vfs_overlay("sess-expired", &expired_deltas)
            .expect("save expired overlay");
        store
            .save_vfs_overlay("sess-active", &active_deltas)
            .expect("save active overlay");
        // Overlay saved without an explicit session row must survive pruning.
        store
            .save_vfs_overlay("sess-standalone", &active_deltas)
            .expect("save standalone overlay");

        // Old delivered outbox + audit (should be pruned at cutoff 1000).
        let (t1, c1, a1) = sample_trip_and_audit(ip1, CanaryId([1; 8]), 100, 1, 60);
        store
            .record_trip_and_enqueue_atomic(&t1, &[c1], &a1)
            .expect("insert delivered old");
        // Old dead_letter outbox + audit (should be pruned at cutoff 1000).
        let (t2, c2, a2) = sample_trip_and_audit(ip2, CanaryId([2; 8]), 200, 1, 60);
        store
            .record_trip_and_enqueue_atomic(&t2, &[c2], &a2)
            .expect("insert dead_letter old");
        // Old PENDING outbox (MUST NEVER be deleted by prune_expired!).
        let (t3, c3, a3) = sample_trip_and_audit(ip3, CanaryId([3; 8]), 300, 1, 60);
        store
            .record_trip_and_enqueue_atomic(&t3, &[c3], &a3)
            .expect("insert pending old");
        // Fresh delivered outbox + audit (should be preserved at cutoff 1000).
        let (t4, c4, a4) = sample_trip_and_audit(ip4, CanaryId([4; 8]), 2_000, 1, 60);
        store
            .record_trip_and_enqueue_atomic(&t4, &[c4], &a4)
            .expect("insert delivered fresh");

        let rows = store.claim_pending_outbox(3_000, 10).expect("claim all");
        assert_eq!(rows.len(), 4);
        store.ack_outbox(rows[0].id).expect("ack old delivered");
        store
            .nack_outbox(rows[1].id, 5_000, 1, "boom")
            .expect("nack old to dead_letter");
        // Leave rows[2] pending!
        store.ack_outbox(rows[3].id).expect("ack fresh delivered");
        store.close().expect("clean close");
    }

    let reopened = SqliteStore::open(&db_path).expect("reopen");
    // Verify VFS deltas survive reopen before pruning.
    assert_eq!(
        reopened.load_vfs_overlay("sess-active").expect("load active"),
        active_deltas
    );
    assert_eq!(
        reopened
            .load_vfs_overlay("sess-standalone")
            .expect("load standalone"),
        active_deltas
    );
    assert!(
        reopened
            .load_vfs_overlay("sess-missing")
            .expect("load missing")
            .is_empty()
    );

    let stats = reopened.prune_expired(1_000).expect("prune expired");
    assert_eq!(stats.outbox_deleted, 2);
    assert_eq!(stats.audit_events_deleted, 3);
    assert_eq!(stats.sessions_deleted, 1);
    assert_eq!(stats.vfs_overlays_deleted, 1);
    assert_eq!(stats.canary_trips_deleted, 2); // pending row keeps its trip_id

    let pending = reopened
        .claim_pending_outbox(5_000, 10)
        .expect("claim pending after prune");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].created_at_ms, 300);
    assert_eq!(pending[0].status, OutboxStatus::Pending);

    assert!(
        reopened
            .load_vfs_overlay("sess-expired")
            .expect("expired pruned")
            .is_empty()
    );
    assert_eq!(
        reopened
            .load_vfs_overlay("sess-active")
            .expect("active retained"),
        active_deltas
    );
    assert_eq!(
        reopened
            .load_vfs_overlay("sess-standalone")
            .expect("standalone retained"),
        active_deltas
    );

    let counts = reopened.count_rows().expect("counts after prune");
    assert_eq!(counts.outbox_pending, 1);
    assert_eq!(counts.outbox_delivered, 1);
    assert_eq!(counts.outbox_dead_letter, 0);
    assert_eq!(counts.audit_events, 1);
    assert_eq!(counts.sessions, 1);
    assert_eq!(counts.vfs_overlays, 2);
    assert_eq!(counts.canary_trips, 2);
}

#[test]
fn test_outbox_nack_retry_and_dead_letter() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("retry.sqlite");
    let store = SqliteStore::open(&db_path).expect("open");

    let (trip, cmd, audit) = sample_trip_and_audit(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
        CanaryId([9; 8]),
        100,
        1,
        120,
    );
    store
        .record_trip_and_enqueue_atomic(&trip, &[cmd], &audit)
        .expect("insert");

    assert!(
        store
            .claim_pending_outbox(99, 10)
            .expect("claim before ready")
            .is_empty()
    );

    let rows = store.claim_pending_outbox(100, 10).expect("claim ready");
    assert_eq!(rows.len(), 1);
    let id = rows[0].id;

    store
        .nack_outbox(id, 500, 2, "timeout 1")
        .expect("nack 1");
    assert!(
        store
            .claim_pending_outbox(499, 10)
            .expect("claim before backoff")
            .is_empty()
    );
    let retry_rows = store
        .claim_pending_outbox(500, 10)
        .expect("claim after backoff");
    assert_eq!(retry_rows.len(), 1);
    assert_eq!(retry_rows[0].attempts, 1);
    assert_eq!(retry_rows[0].status, OutboxStatus::Pending);
    assert_eq!(retry_rows[0].last_error.as_deref(), Some("timeout 1"));

    store
        .nack_outbox(id, 1_000, 2, "timeout 2")
        .expect("nack 2 -> dead_letter");
    assert!(
        store
            .claim_pending_outbox(10_000, 10)
            .expect("dead letter never claimed")
            .is_empty()
    );

    // Calling ack on a dead-lettered row must not resurrect it to delivered.
    store.ack_outbox(id).expect("ack dead letter is noop");
    let counts = store.count_rows().expect("counts");
    assert_eq!(counts.outbox_dead_letter, 1);
    assert_eq!(counts.outbox_delivered, 0);
}

#[test]
fn test_actor_and_canary_persistence_and_revocation() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("actors_canaries.sqlite");

    let canonical_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let mapped_ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x644d));
    let mut actor = ActorState::new(ActorKey::Ip(mapped_ip));
    actor.class = ActorClass::AiAgent;
    actor.containment = ContainmentState::Tarpitted;
    actor.expires_at_ms = 99_999;
    actor.offense_count = 3;
    actor.suspicion_score = 7;
    actor.inter_arrival_ms = VecDeque::from([120, 450, 130]);
    actor.last_seen_ms = Some(12_345);

    let engine = CanaryEngine::new(KeyRing::new(1, [0x55; 32], Vec::new()), Vec::new());
    let mut aws_canary = engine.mint_aws_keypair(CanaryId([0x10; 8]));
    aws_canary.created_at_ms = 1_111;
    let ssh_canary = RegisteredCanary {
        id: CanaryId([0x20; 8]),
        kind: CanaryKind::SshPubKey,
        token: "SHA256:abcdef1234567890".to_owned(),
        secret: None,
        scope: "ssh:pubkey".to_owned(),
        revoked: false,
        created_at_ms: 2_222,
    };

    {
        let store = SqliteStore::open(&db_path).expect("open");
        store.upsert_actor(&actor).expect("upsert actor");
        let fetched = store
            .get_actor(&ActorKey::Ip(canonical_ip))
            .expect("get actor by canonical ip")
            .expect("actor exists");
        assert_eq!(fetched.key, ActorKey::Ip(canonical_ip));
        assert_eq!(fetched.class, ActorClass::AiAgent);
        assert_eq!(fetched.containment, ContainmentState::Tarpitted);
        assert_eq!(fetched.inter_arrival_ms, VecDeque::from([120, 450, 130]));
        assert_eq!(fetched.last_seen_ms, Some(12_345));

        store.save_canary(&aws_canary).expect("save aws canary");
        store.save_canary(&ssh_canary).expect("save ssh canary");
        assert!(
            store
                .revoke_canary(aws_canary.id)
                .expect("revoke existing")
        );
        assert!(
            !store
                .revoke_canary(aws_canary.id)
                .expect("revoke already revoked")
        );
    }

    let reopened = SqliteStore::open(&db_path).expect("reopen");
    let active = reopened
        .load_active_canaries()
        .expect("load active canaries");
    assert_eq!(active, vec![ssh_canary]);
}

#[test]
fn test_migrations_idempotent_and_wal_pragmas() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("meta.sqlite");

    {
        let store = SqliteStore::open(&db_path).expect("open 1");
        store.close().expect("close 1");
    }
    {
        let store = SqliteStore::open(&db_path).expect("open 2");
        store.close().expect("close 2");
    }

    let conn = rusqlite::Connection::open(&db_path).expect("inspect db");
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .expect("journal_mode");
    assert!(mode.eq_ignore_ascii_case("wal"), "expected wal, got {mode}");

    let mig_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
        .expect("migration count");
    assert_eq!(mig_count, i64::from(haldir_storage::migrations::SCHEMA_VERSION));

    let max_ver: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0))
        .expect("max version");
    assert_eq!(max_ver, i64::from(haldir_storage::migrations::SCHEMA_VERSION));

    let idx_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_outbox_trip_id' AND tbl_name = 'enforcement_outbox')",
            [],
            |r| r.get(0),
        )
        .expect("idx_outbox_trip_id check");
    assert!(idx_exists, "expected idx_outbox_trip_id on enforcement_outbox");

    let mut plan_stmt = conn
        .prepare(
            "EXPLAIN QUERY PLAN
             DELETE FROM canary_trips
             WHERE timestamp_ms <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM enforcement_outbox o
                   WHERE o.trip_id = canary_trips.id AND o.status = 'pending'
               )",
        )
        .expect("prepare explain query plan");
    let plan_details: Vec<String> = plan_stmt
        .query_map([1_000i64], |r| r.get::<_, String>(3))
        .expect("query explain plan")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect explain plan");
    assert!(
        plan_details
            .iter()
            .any(|detail| detail.contains("idx_outbox_trip_id")),
        "expected prune query plan to use idx_outbox_trip_id, got: {plan_details:?}"
    );

    // Verify PRAGMA foreign_keys = ON rejects orphaned sessions.
    let store = SqliteStore::open(&db_path).expect("reopen for fk check");
    let fk_err = store
        .upsert_session(&SessionRecord {
            session_id: "orphan-session".to_owned(),
            actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200))),
            surface: "ssh".to_owned(),
            cwd: "/home/deploy".to_owned(),
            created_at_ms: 100,
            last_active_ms: 100,
            expires_at_ms: 500,
        })
        .expect_err("orphaned session must fail foreign key check");
    assert!(
        matches!(fk_err, StorageError::Sqlite(_))
            && fk_err.to_string().contains("FOREIGN KEY"),
        "expected FOREIGN KEY error, got: {fk_err}"
    );
    store.close().expect("close after fk check");
}

#[test]
fn test_explicit_close_and_atomic_rollback() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("rollback.sqlite");
    let store = SqliteStore::open(&db_path).expect("open");

    let (trip, mut bad_cmd, audit) = sample_trip_and_audit(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
        CanaryId([0xEE; 8]),
        500,
        1,
        60,
    );
    bad_cmd.created_at_ms = u64::MAX; // exceeds SQLite signed i64 range

    let err = store
        .record_trip_and_enqueue_atomic(&trip, &[bad_cmd], &audit)
        .expect_err("overflow must fail");
    assert!(matches!(err, StorageError::IntegerOverflow { .. }));

    let counts = store.count_rows().expect("counts");
    assert_eq!(counts.canary_trips, 0);
    assert_eq!(counts.outbox_pending, 0);
    assert_eq!(counts.audit_events, 0);

    let clone = store.clone();
    store.close().expect("close");
    let closed_err = clone.count_rows().expect_err("post-close must error");
    assert!(matches!(closed_err, StorageError::StoreClosed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_open_with_busy_timeout_and_bounded_queue_backpressure() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("busy_and_bounded.sqlite");

    // 1. Verify open_with_busy_timeout configures PRAGMA busy_timeout on the writer connection.
    let store = SqliteStore::open_with_busy_timeout(&db_path, 1_234).expect("open with timeout");
    assert_eq!(store.busy_timeout_ms().expect("query busy_timeout"), 1_234);
    store.close_async().await.expect("close");

    // 2. Verify bounded queue returns StorageError::QueueFull when writer is blocked on a real
    //    SQLite write lock and queue_capacity = 1 is saturated.
    let bounded_path = dir.path().join("bounded.sqlite");
    let bounded =
        SqliteStore::open_with_options(&bounded_path, 1_500, 1).expect("open bounded store");
    assert_eq!(bounded.busy_timeout_ms().expect("busy_timeout"), 1_500);

    let locker_path = bounded_path.clone();
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let lock_thread = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&locker_path).expect("open locker conn");
        conn.execute_batch("BEGIN EXCLUSIVE;").expect("acquire exclusive lock");
        let _ = locked_tx.send(());
        let _ = release_rx.recv();
        let _ = conn.execute_batch("ROLLBACK;");
    });
    locked_rx.await.expect("exclusive lock held");

    // First async write gets dequeued by the writer thread and blocks inside SQLite busy wait.
    let mut handles = Vec::new();
    for i in 0u8..16 {
        let s = bounded.clone();
        handles.push(tokio::spawn(async move {
            let actor = ActorState::new(ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i))));
            s.upsert_actor_async(&actor).await
        }));
    }

    // Give spawned tasks a brief moment to fill the 1-slot sync_channel while writer is locked.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let _ = release_tx.send(());
    let _ = lock_thread.join();

    let mut queue_full_seen = false;
    for h in handles {
        match h.await.expect("join") {
            Ok(()) => {}
            Err(StorageError::QueueFull) => queue_full_seen = true,
            Err(other) => panic!("unexpected storage error under bounded backpressure: {other}"),
        }
    }
    assert!(
        queue_full_seen,
        "expected StorageError::QueueFull when 1-slot writer queue saturated"
    );

    // After lock release, the store remains completely healthy and accepts new writes.
    let recovery = ActorState::new(ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 250))));
    bounded
        .upsert_actor_async(&recovery)
        .await
        .expect("post-backpressure write succeeds");
    bounded.close_async().await.expect("close bounded");
}

#[test]
fn test_list_audit_events_returns_newest_in_chronological_order() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("audit_tail.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    for seq in 1u64..=15 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, seq as u8));
        let canary_id = CanaryId([0, 0, 0, 0, 0, 0, 0, seq as u8]);
        let (trip, cmd, mut audit) = sample_trip_and_audit(ip, canary_id, seq * 1_000, seq, 300);
        audit.reason = format!("event-{seq}");
        store
            .record_trip_and_enqueue_atomic(&trip, &[cmd], &audit)
            .expect("insert audit event");
    }

    let recent = store.list_audit_events(5).expect("list recent 5 audits");
    let reasons: Vec<&str> = recent.iter().map(|a| a.reason.as_str()).collect();
    assert_eq!(
        reasons,
        vec!["event-11", "event-12", "event-13", "event-14", "event-15"]
    );
    let timestamps: Vec<u64> = recent.iter().map(|a| a.timestamp_ms).collect();
    assert_eq!(timestamps, vec![11_000, 12_000, 13_000, 14_000, 15_000]);

    // Also verify list_all_canaries returns both active and revoked entries.
    let active_c = RegisteredCanary {
        id: CanaryId([0xA1; 8]),
        kind: CanaryKind::Route,
        token: "/.env.canary".to_owned(),
        secret: None,
        scope: "http".to_owned(),
        revoked: false,
        created_at_ms: 100,
    };
    let revoked_c = RegisteredCanary {
        id: CanaryId([0xA2; 8]),
        kind: CanaryKind::BearerToken,
        token: "tok-revoked".to_owned(),
        secret: None,
        scope: "api".to_owned(),
        revoked: true,
        created_at_ms: 200,
    };
    store.save_canary(&active_c).expect("save active");
    store.save_canary(&revoked_c).expect("save revoked");
    assert_eq!(
        store.list_all_canaries().expect("list all canaries"),
        vec![active_c, revoked_c]
    );
    store.close().expect("close store");
}

#[test]
fn test_unban_ip_removes_drop_and_session_tarpit_and_preserves_other_ips() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("unban.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    let target_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let target_mapped_v6 = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped());
    let other_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let now_ms = 5_000u64;

    let (t1, c1, a1) = sample_trip_and_audit(target_ip, CanaryId([1; 8]), 1_000, 1, 600);
    store
        .record_trip_and_enqueue_atomic(&t1, &[c1], &a1)
        .expect("enqueue target drop");

    let session_actor = ActorKey::Session {
        ip: target_ip,
        fingerprint: [0x5A; 16],
    };
    let session_action = EnforcementAction::TarpitIp {
        actor: session_actor.clone(),
        ttl_secs: 600,
    };
    let session_cmd = EnforcementCommand::new(
        session_action.clone(),
        Some(CanaryId([2; 8])),
        2,
        2_000,
        600,
    );
    let session_trip = CanaryTripRecord {
        timestamp_ms: 2_000,
        actor: session_actor.clone(),
        canary_id: CanaryId([2; 8]),
        kind: CanaryKind::Route,
        token_hash: [0xCD; 32],
        source: "path".to_owned(),
        action: session_action.clone(),
        shadow_mode: false,
    };
    let session_audit = AuditRecord {
        timestamp_ms: 2_000,
        actor: session_actor,
        actor_class: ActorClass::AiAgent,
        containment: ContainmentState::Tarpitted,
        offense_count: 1,
        canary_id: Some(CanaryId([2; 8])),
        canary_kind: Some(CanaryKind::Route),
        action: Some(session_action),
        decision: "serve_tarpit".to_owned(),
        shadow_mode: false,
        reason: "session_tarpit".to_owned(),
    };
    store
        .record_trip_and_enqueue_atomic(&session_trip, &[session_cmd], &session_audit)
        .expect("enqueue session tarpit");

    let (t3, c3, a3) = sample_trip_and_audit(other_ip, CanaryId([3; 8]), 3_000, 3, 600);
    store
        .record_trip_and_enqueue_atomic(&t3, &[c3], &a3)
        .expect("enqueue other drop");

    // Mark the DropIp rows delivered while leaving the session TarpitIp row pending.
    let pending = store.claim_pending_outbox(now_ms, 10).expect("claim");
    assert_eq!(pending.len(), 3);
    store.ack_outbox(pending[0].id).expect("ack target drop");
    store.ack_outbox(pending[2].id).expect("ack other drop");

    let mut blocked_actor = ActorState::new(ActorKey::Ip(target_ip));
    blocked_actor.containment = ContainmentState::Blocked;
    blocked_actor.expires_at_ms = 601_000;
    store.upsert_actor(&blocked_actor).expect("upsert blocked");

    let active_before = store
        .list_active_enforcements(now_ms, 10)
        .expect("list active before");
    assert_eq!(active_before.len(), 3);

    // Unban using IPv4-mapped IPv6 form to prove canonical matching.
    let removed = store.unban_ip(target_mapped_v6).expect("unban ip");
    assert_eq!(removed, 2);

    let active_after = store
        .list_active_enforcements(now_ms, 10)
        .expect("list active after");
    assert_eq!(active_after.len(), 1);
    assert!(matches!(
        active_after[0].action,
        EnforcementAction::DropIp { ip, .. } if ip == other_ip
    ));

    assert!(
        store
            .claim_pending_outbox(now_ms, 10)
            .expect("pending after unban")
            .is_empty()
    );
    let actor_after = store
        .get_actor(&ActorKey::Ip(target_ip))
        .expect("get actor")
        .expect("actor exists");
    assert_eq!(actor_after.containment, ContainmentState::PassThrough);
    assert_eq!(actor_after.expires_at_ms, 0);

    // Second unban on the same IP is a clean no-op.
    assert_eq!(store.unban_ip(target_ip).expect("second unban"), 0);
    store.close().expect("close store");
}

#[test]
fn test_list_and_requeue_dead_letter_outbox() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("dlq_ops.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));
    let (t1, c1, a1) = sample_trip_and_audit(ip1, CanaryId([0xD1; 8]), 1_000, 1, 300);
    let (t2, c2, a2) = sample_trip_and_audit(ip2, CanaryId([0xD2; 8]), 2_000, 2, 300);
    store
        .record_trip_and_enqueue_atomic(&t1, &[c1], &a1)
        .expect("enqueue 1");
    store
        .record_trip_and_enqueue_atomic(&t2, &[c2], &a2)
        .expect("enqueue 2");

    let pending = store.claim_pending_outbox(3_000, 10).expect("claim");
    assert_eq!(pending.len(), 2);
    store
        .nack_outbox(pending[0].id, 4_000, 1, "webhook 503")
        .expect("dead letter 1");
    store
        .nack_outbox(pending[1].id, 4_500, 1, "connection refused")
        .expect("dead letter 2");

    let dlq: Vec<DeadLetterRow> = store
        .list_dead_letter_outbox(10)
        .expect("list dead letter");
    assert_eq!(dlq.len(), 2);
    assert_eq!(dlq[0].id, pending[0].id);
    assert_eq!(dlq[0].attempts, 1);
    assert_eq!(dlq[0].last_error.as_deref(), Some("webhook 503"));
    assert_eq!(dlq[0].updated_at_ms, 4_000);
    assert!(dlq[0].action_json.contains("192.0.2.11"));
    assert_eq!(dlq[1].id, pending[1].id);
    assert_eq!(dlq[1].last_error.as_deref(), Some("connection refused"));
    assert_eq!(dlq[1].updated_at_ms, 4_500);

    // Limit 1 returns the newest dead-letter row.
    let dlq_one = store.list_dead_letter_outbox(1).expect("list dlq 1");
    assert_eq!(dlq_one.len(), 1);
    assert_eq!(dlq_one[0].id, pending[1].id);

    let requeued = store
        .requeue_dead_letter_outbox(9_000)
        .expect("requeue dead letter");
    assert_eq!(requeued, 2);
    assert!(
        store
            .list_dead_letter_outbox(10)
            .expect("dlq empty after requeue")
            .is_empty()
    );

    let reclaimed = store
        .claim_pending_outbox(9_000, 10)
        .expect("claim requeued");
    assert_eq!(reclaimed.len(), 2);
    for row in &reclaimed {
        assert_eq!(row.status, OutboxStatus::Pending);
        assert_eq!(row.attempts, 0);
        assert_eq!(row.last_error, None);
        assert_eq!(row.next_attempt_ms, 9_000);
    }
    store.close().expect("close store");
}

#[test]
fn test_count_rows_empty_db_and_active_enforcement_expiry_filtering() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("expiry_and_counts.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    // Brand-new empty store must return zero counts (no NULL SUM errors).
    let empty_counts = store.count_rows().expect("empty counts");
    assert_eq!(empty_counts.actors, 0);
    assert_eq!(empty_counts.canaries_total, 0);
    assert_eq!(empty_counts.canaries_active, 0);
    assert_eq!(empty_counts.outbox_pending, 0);
    assert_eq!(empty_counts.outbox_delivered, 0);
    assert_eq!(empty_counts.outbox_dead_letter, 0);

    let ip_expired = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ip_active = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let now_ms = 100_000u64;

    let (t_exp, c_exp, a_exp) = sample_trip_and_audit(ip_expired, CanaryId([1; 8]), 10_000, 1, 60);
    let (t_act, c_act, a_act) = sample_trip_and_audit(ip_active, CanaryId([2; 8]), 80_000, 2, 60);
    let revoke_action = EnforcementAction::RevokeCredential {
        canary_id: CanaryId([3; 8]),
        token_hash: [0x55; 32],
    };
    let c_rev = EnforcementCommand::new(revoke_action.clone(), Some(CanaryId([3; 8])), 3, 10_000, 0);
    let t_rev = CanaryTripRecord {
        timestamp_ms: 10_000,
        actor: ActorKey::Ip(ip_active),
        canary_id: CanaryId([3; 8]),
        kind: CanaryKind::BearerToken,
        token_hash: [0x55; 32],
        source: "authorization".to_owned(),
        action: revoke_action.clone(),
        shadow_mode: false,
    };
    let a_rev = AuditRecord {
        timestamp_ms: 10_000,
        actor: ActorKey::Ip(ip_active),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(CanaryId([3; 8])),
        canary_kind: Some(CanaryKind::BearerToken),
        action: Some(revoke_action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "revoked_cred".to_owned(),
    };

    store
        .record_trip_and_enqueue_atomic(&t_exp, &[c_exp], &a_exp)
        .expect("enqueue expired");
    store
        .record_trip_and_enqueue_atomic(&t_act, &[c_act], &a_act)
        .expect("enqueue active");
    store
        .record_trip_and_enqueue_atomic(&t_rev, &[c_rev], &a_rev)
        .expect("enqueue non-expiring revoke");

    let claimed = store.claim_pending_outbox(now_ms, 10).expect("claim");
    assert_eq!(claimed.len(), 3);
    for row in &claimed {
        store.ack_outbox(row.id).expect("ack");
    }

    let delivered = store
        .list_active_delivered_enforcements(now_ms)
        .expect("list active delivered");
    assert_eq!(delivered.len(), 2);
    assert!(matches!(delivered[0].action, EnforcementAction::DropIp { ip, .. } if ip == ip_active));
    assert!(matches!(
        delivered[1].action,
        EnforcementAction::RevokeCredential { .. }
    ));

    let active = store
        .list_active_enforcements(now_ms, 10)
        .expect("list active");
    assert_eq!(active, delivered);

    // Extreme u64::MAX timestamp (> i64::MAX) must still return non-expiring RevokeCredential.
    let extreme = store
        .list_active_enforcements(u64::MAX, 10)
        .expect("extreme now_ms");
    assert_eq!(extreme.len(), 1);
    assert!(matches!(
        extreme[0].action,
        EnforcementAction::RevokeCredential { .. }
    ));

    store.close().expect("close store");
}

#[cfg(unix)]
#[test]
fn test_sqlite_enforces_0600_permissions_on_unix() {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("perms.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");
    let actor = ActorState::new(ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))));
    store.upsert_actor(&actor).expect("write actor");

    let db_mode = std::fs::metadata(&db_path)
        .expect("db metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(db_mode, 0o600, "SQLite DB file must be mode 0600");

    let mut wal = OsString::from(db_path.as_os_str());
    wal.push("-wal");
    let mut shm = OsString::from(db_path.as_os_str());
    shm.push("-shm");
    for sidecar in [std::path::Path::new(&wal), std::path::Path::new(&shm)] {
        if sidecar.exists() {
            let mode = std::fs::metadata(sidecar)
                .expect("sidecar metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "SQLite sidecar {} must be mode 0600",
                sidecar.display()
            );
        }
    }
    store.close().expect("close store");
}

#[test]
fn test_prune_expired_removes_unreferenced_expired_actors_and_keeps_active() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("prune_actors.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    let ip_stale = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101));
    let ip_with_session = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 102));
    let ip_active_ban = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 103));

    let mut stale = ActorState::new(ActorKey::Ip(ip_stale));
    stale.last_seen_ms = Some(100);
    stale.expires_at_ms = 500;
    store.upsert_actor(&stale).expect("upsert stale");

    let mut with_session = ActorState::new(ActorKey::Ip(ip_with_session));
    with_session.last_seen_ms = Some(100);
    with_session.expires_at_ms = 0;
    store
        .upsert_actor(&with_session)
        .expect("upsert with_session");
    store
        .upsert_session(&SessionRecord {
            session_id: "sess-live".to_owned(),
            actor: ActorKey::Ip(ip_with_session),
            surface: "ssh".to_owned(),
            cwd: "/home/deploy".to_owned(),
            created_at_ms: 100,
            last_active_ms: 200,
            expires_at_ms: 5_000,
        })
        .expect("upsert live session");

    let mut active_ban = ActorState::new(ActorKey::Ip(ip_active_ban));
    active_ban.last_seen_ms = Some(100);
    active_ban.expires_at_ms = 5_000;
    active_ban.containment = ContainmentState::Blocked;
    store.upsert_actor(&active_ban).expect("upsert active_ban");

    let stats = store.prune_expired(1_000).expect("prune expired");
    assert_eq!(stats.actors_deleted, 1);
    assert!(
        store
            .get_actor(&ActorKey::Ip(ip_stale))
            .expect("get stale")
            .is_none()
    );
    assert!(
        store
            .get_actor(&ActorKey::Ip(ip_with_session))
            .expect("get live")
            .is_some()
    );
    assert!(
        store
            .get_actor(&ActorKey::Ip(ip_active_ban))
            .expect("get ban")
            .is_some()
    );
    store.close().expect("close store");
}

#[test]
fn test_claim_pending_outbox_dead_letters_poison_pill_without_blocking_valid_rows() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("poison_pill.sqlite");

    {
        let store = SqliteStore::open(&db_path).expect("open store");
        store.close().expect("close initial");
    }
    {
        let conn = rusqlite::Connection::open(&db_path).expect("raw sqlite");
        let bad_key = [0xEEu8; 32];
        conn.execute(
            "INSERT INTO enforcement_outbox (
                trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
             ) VALUES (NULL, ?1, '{corrupt-json', 'pending', 0, 50, NULL, 50, 300)",
            [&bad_key[..]],
        )
        .expect("insert poison pill");
    }

    let store = SqliteStore::open(&db_path).expect("reopen store");
    let valid_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let (trip, cmd, audit) = sample_trip_and_audit(valid_ip, CanaryId([7; 8]), 100, 1, 300);
    store
        .record_trip_and_enqueue_atomic(&trip, std::slice::from_ref(&cmd), &audit)
        .expect("enqueue valid row");

    // Even with limit=1 (hitting the poison pill first), claiming dead-letters the corrupt
    // row and returns the valid pending row without aborting.
    let claimed = store
        .claim_pending_outbox(1_000, 1)
        .expect("claim past poison pill");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].idempotency_key, cmd.idempotency_key);
    assert_eq!(claimed[0].action, cmd.action);

    let dlq = store.list_dead_letter_outbox(10).expect("list dlq");
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].action_json, "{corrupt-json");
    assert!(
        dlq[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("corrupt outbox row")),
        "expected corrupt error note, got {:?}",
        dlq[0].last_error
    );

    let counts = store.count_rows().expect("counts");
    assert_eq!(counts.outbox_dead_letter, 1);
    assert_eq!(counts.outbox_pending, 1);
    store.close().expect("close store");
}

#[cfg(unix)]
#[test]
fn test_sqlite_refuses_symlink_path_without_modifying_target_permissions() {
    use std::io::ErrorKind;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("victim.dat");
    std::fs::write(&target, b"do-not-chmod-or-overwrite").expect("write target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    // 1. Primary DB path pointing to a symlink must fail safely without touching target.
    let db_link = dir.path().join("haldir.sqlite");
    symlink(&target, &db_link).expect("create db symlink");
    let err = SqliteStore::open(&db_link)
        .err()
        .expect("symlink sqlite path must fail");
    assert!(
        matches!(err, StorageError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput),
        "expected InvalidInput I/O error for symlink DB path, got {err:?}"
    );
    let mode_after = std::fs::metadata(&target)
        .expect("target meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode_after, 0o644, "symlink target permissions must remain untouched");
    assert_eq!(
        std::fs::read(&target).expect("read target"),
        b"do-not-chmod-or-overwrite"
    );

    // 2. Dangling symlink at primary DB path must fail without creating the target.
    let dangling_target = dir.path().join("never_created.sqlite");
    let dangling_link = dir.path().join("dangling.sqlite");
    symlink(&dangling_target, &dangling_link).expect("create dangling symlink");
    let dangling_err = SqliteStore::open(&dangling_link)
        .err()
        .expect("dangling symlink sqlite path must fail");
    assert!(
        matches!(dangling_err, StorageError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput),
        "expected InvalidInput for dangling symlink, got {dangling_err:?}"
    );
    assert!(!dangling_target.exists(), "dangling symlink target must not be created");

    // 3. Planted `-wal` sidecar symlink must also be refused before opening SQLite.
    let real_db = dir.path().join("real.sqlite");
    let wal_link = dir.path().join("real.sqlite-wal");
    symlink(&target, &wal_link).expect("create wal symlink");
    let wal_err = SqliteStore::open(&real_db)
        .err()
        .expect("symlinked -wal sidecar must fail");
    assert!(
        matches!(wal_err, StorageError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput),
        "expected InvalidInput for symlinked -wal sidecar, got {wal_err:?}"
    );
    assert_eq!(
        std::fs::metadata(&target).expect("meta").permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        std::fs::read(&target).expect("read target"),
        b"do-not-chmod-or-overwrite"
    );
}

#[test]
fn test_expired_outbox_idempotency_key_rearms_after_restart_without_losing_active_dedup() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("rearm_expired.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    let ip = IpAddr::V4(Ipv4Addr::new(119, 156, 99, 158));
    let canary_id = CanaryId([0x42; 8]);
    let ttl_secs = 3_600u64;
    let t0 = 1_000_000u64;

    // 1. Initial offense (epoch_window = 1) at t0 -> enqueued and delivered.
    let (trip1, cmd1, audit1) = sample_trip_and_audit(ip, canary_id, t0, 1, ttl_secs);
    store
        .record_trip_and_enqueue_atomic(&trip1, std::slice::from_ref(&cmd1), &audit1)
        .expect("enqueue initial");
    let claimed = store.claim_pending_outbox(t0, 10).expect("claim 1");
    assert_eq!(claimed.len(), 1);
    store.ack_outbox(claimed[0].id).expect("ack 1");

    // 2. Duplicate enqueue while STILL ACTIVE (t0 + 60s < t0 + 3600s) MUST stay idempotent (ignored).
    let t_active = t0 + 60_000;
    let (trip_dup, cmd_dup, audit_dup) = sample_trip_and_audit(ip, canary_id, t_active, 1, ttl_secs);
    assert_eq!(cmd1.idempotency_key, cmd_dup.idempotency_key);
    store
        .record_trip_and_enqueue_atomic(&trip_dup, &[cmd_dup], &audit_dup)
        .expect("enqueue active duplicate");
    assert!(
        store.claim_pending_outbox(t_active, 10).expect("claim active dup").is_empty(),
        "active outbox row must NOT be re-enqueued while still unexpired"
    );

    // 3. After daemon restart + TTL expiry (t_after >= t0 + 3600s), the same attacker trips again
    //    with fresh RAM offense_count = 1 (identical idempotency_key). It MUST re-arm the expired row
    //    as pending with the fresh timestamp so it persists across restarts and re-delivers!
    let t_after = t0 + ttl_secs * 1_000 + 5_000;
    let (trip2, cmd2, audit2) = sample_trip_and_audit(ip, canary_id, t_after, 1, ttl_secs);
    assert_eq!(cmd1.idempotency_key, cmd2.idempotency_key);
    store
        .record_trip_and_enqueue_atomic(&trip2, &[cmd2], &audit2)
        .expect("enqueue post-expiry repeat offense");

    let active_after = store
        .list_active_enforcements(t_after + 1_000, 10)
        .expect("list active after rearm");
    assert_eq!(
        active_after.len(),
        1,
        "expired outbox row must re-arm with fresh created_at_ms so bans survive restart"
    );
    assert_eq!(active_after[0].created_at_ms, t_after);

    let pending_after = store.claim_pending_outbox(t_after + 1_000, 10).expect("claim rearmed");
    assert_eq!(
        pending_after.len(),
        1,
        "re-armed outbox row must transition back to pending for enforcer delivery"
    );
    store.close().expect("close store");
}

/// The ban table lets a repeated ban last for its time from then on. The database ignored it, so the
/// drivers let the address in at the old end, and so did a restart.
#[tokio::test]
async fn test_repeated_ban_is_saved_and_told_when_the_first_one_ends() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("renewal.sqlite")).expect("open store");
    let ip = IpAddr::V4(Ipv4Addr::new(119, 156, 99, 158));
    let t0 = 1_000_000u64;
    let hour_ms = 3_600_000;
    let ban = |at_ms| {
        let (trip, cmd, audit) = sample_trip_and_audit(ip, CanaryId([0x42; 8]), at_ms, 1, 3_600);
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("enqueue");
    };
    let saved_end = |now_ms| {
        let active = store.list_active_enforcements(now_ms, 10).expect("active");
        assert!(active.len() <= 1, "one ban is listed twice");
        active.iter().map(|cmd| cmd.created_at_ms + cmd.ttl_secs * 1_000).max()
    };
    let deliver = |now_ms| {
        let rows = store.claim_pending_outbox(now_ms, 10).expect("claim");
        rows.iter().for_each(|row| store.ack_outbox(row.id).expect("ack"));
        rows.iter().map(|row| row.created_at_ms).collect::<Vec<_>>()
    };
    ban(t0);
    assert_eq!(deliver(t0), [t0]);

    // Many alerts of one attack: nobody is told, and the last end is saved.
    for minute in 1..=30 {
        ban(t0 + minute * 60_000);
        assert_eq!(deliver(t0 + minute * 60_000), Vec::<u64>::new(), "minute {minute}");
    }
    let second = t0 + 30 * 60_000;
    assert_eq!(saved_end(second), Some(second + hour_ms), "a restart forgets the rest");
    assert_eq!(store.count_rows().expect("counts").outbox_pending, 0, "nothing is late");
    assert_eq!(deliver(t0 + hour_ms - 3_000), Vec::<u64>::new());
    assert_eq!(deliver(t0 + hour_ms - 1_000), [second], "no driver learns of the later end in time");

    // A renewal that waits for the end of a ban is not a retry that a wrong clock has put off.
    let waits = second + 120_000;
    ban(waits);
    assert_eq!(store.correct_future_dates_async(waits, waits + 300_000, waits + 300_000).await.expect("correct"), 0);
    assert_eq!(deliver(waits), Vec::<u64>::new());

    // It takes in the ones that follow, and the other row has the next one.
    let third = second + hour_ms / 2;
    ban(third);
    assert_eq!((deliver(third), saved_end(third)), (vec![], Some(third + hour_ms)));
    assert_eq!(deliver(second + hour_ms - 1_000), [third]);

    // An unban lifts both.
    ban(third + 120_000);
    store.unban_ip(ip).expect("unban");
    assert_eq!((saved_end(third + 180_000), deliver(third + 2 * hour_ms)), (None, vec![]));
}

/// A driver that asked for time has not failed, however often it asks.
#[tokio::test]
async fn test_postponed_command_uses_up_no_attempts() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("postpone.sqlite")).expect("open store");
    let ip = IpAddr::V4(Ipv4Addr::new(119, 156, 99, 158));
    let (trip, cmd, audit) = sample_trip_and_audit(ip, CanaryId([0x42; 8]), 1_000, 1, 3_600);
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("enqueue");
    for round in 0..50 {
        let rows = store.claim_pending_outbox(1_000 + round * 10, 10).expect("claim");
        assert_eq!((rows.len(), rows[0].attempts), (1, 0), "round {round}");
        assert_eq!(rows[0].retried, round > 0, "it waits with the retries");
        store.postpone_claimed_async(&rows[0], 1_010 + round * 10, "busy", &["other".to_owned()]).await.expect("postpone");
    }
    let row = store.claim_pending_outbox(9_000, 10).expect("claim").remove(0);
    assert_eq!((row.accepted_by, row.last_error.as_deref()), (vec!["other".to_owned()], Some("busy")));
    assert_eq!(store.claim_untried_async((0, 0), 9_000, 10).await.expect("untried"), []);
}

#[test]
fn test_dead_letter_local_ban_durability_unban_and_unexpired_self_heal_requeue() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("dead_letter_durability.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");

    let active_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let expired_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78));
    let t0 = 1_000_000u64;

    // 1. Enqueue one unexpired ban (TTL 3600s) and one short ban (TTL 10s), and dead-letter both.
    let (t1, c1, a1) = sample_trip_and_audit(active_ip, CanaryId([0x77; 8]), t0, 1, 3_600);
    let (t2, c2, a2) = sample_trip_and_audit(expired_ip, CanaryId([0x78; 8]), t0, 2, 10);
    store.record_trip_and_enqueue_atomic(&t1, &[c1], &a1).expect("enqueue active");
    store.record_trip_and_enqueue_atomic(&t2, &[c2], &a2).expect("enqueue expired");

    let rows = store.claim_pending_outbox(t0, 10).expect("claim");
    assert_eq!(rows.len(), 2);
    for row in rows {
        store.nack_outbox(row.id, t0 + 1_000, 1, "peer unreachable").expect("dead-letter");
    }
    assert_eq!(store.count_rows().expect("counts").outbox_dead_letter, 2);

    // 2. At t0 + 60s, the unexpired dead-lettered ban MUST STILL be returned by list_active_enforcements
    //    so a daemon restart never drops local protection when a remote sink is down.
    let t_now = t0 + 60_000;
    let active = store.list_active_enforcements(t_now, 10).expect("list active");
    assert_eq!(active.len(), 1);
    assert!(matches!(active[0].action, EnforcementAction::DropIp { ip, .. } if ip == active_ip));

    // 3. Autonomous self-heal requeue MUST only requeue unexpired dead-letter rows (1 of 2).
    let requeued = store.requeue_unexpired_dead_letters(t_now).expect("requeue unexpired");
    assert_eq!(requeued, 1);
    let counts = store.count_rows().expect("counts after self-heal");
    assert_eq!(counts.outbox_pending, 1);
    assert_eq!(counts.outbox_dead_letter, 1);

    // 4. Dead-letter it again, then prove unban_ip removes dead_letter rows cleanly too!
    let re_claimed = store.claim_pending_outbox(t_now, 10).expect("claim again");
    assert_eq!(re_claimed.len(), 1);
    store.nack_outbox(re_claimed[0].id, t_now + 1_000, 1, "still down").expect("dead-letter 2");
    assert_eq!(store.unban_ip(active_ip).expect("unban dead-lettered ip"), 1);
    assert!(store.list_active_enforcements(t_now, 10).expect("active after unban").is_empty());
    store.close().expect("close store");
}

/// The row cap removes the oldest history, but no ban, no undelivered command and no trip that
/// such a command still refers to.
#[tokio::test]
async fn test_row_cap_removes_oldest_history_and_never_bans_or_pending_outbox() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("cap.sqlite")).expect("open");
    let (pending_ip, banned_ip) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
    let day = 86_400;
    for (ip, id) in [(pending_ip, 1u8), (banned_ip, 2)] {
        let (trip, cmd, audit) = sample_trip_and_audit(ip, CanaryId([id; 8]), 1_000, 1, day);
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("seed");
    }
    let rows = store.claim_pending_outbox(2_000, 10).expect("claim");
    let banned = rows.iter().find(|r| matches!(r.action, EnforcementAction::DropIp { ip, .. } if ip == banned_ip));
    store.ack_outbox(banned.expect("row").id).expect("ack");

    let (trip, _, audit) = sample_trip_and_audit(pending_ip, CanaryId([3; 8]), 2_000, 1, day);
    for i in 0..25_000u64 {
        let mut a = audit.clone();
        a.reason = format!("n={i}");
        store.record_trip_and_enqueue_atomic_async(&trip, &[], &a).await.expect("history");
    }
    assert_eq!(store.prune_excess_events_async(1_000_000).await.expect("below cap"), 0);
    // More than one batch per table; 25_002 rows each, one of the trips still pending delivery.
    let removed = store.prune_excess_events_async(1_000).await.expect("prune");
    assert_eq!(removed, 24_002 + 24_001);
    let counts = store.count_rows().expect("counts");
    assert_eq!((counts.audit_events, counts.canary_trips), (1_000, 1_001));
    assert_eq!((counts.outbox_pending, counts.outbox_delivered), (1, 1));
    let newest = store.list_audit_events(1).expect("newest");
    assert_eq!(newest[0].reason, "n=24999");

    let active = store.list_active_enforcements(3_000, 10).expect("active");
    assert_eq!(active.len(), 2, "both bans survive: {active:?}");
    let still_pending = store.claim_pending_outbox(3_000, 10).expect("claim");
    assert_eq!(still_pending.len(), 1);
    assert!(still_pending[0].trip_id.is_some(), "the undelivered command keeps its trip");
    assert_eq!(store.prune_excess_events_async(1_000).await.expect("again"), 0);
}

/// A peer asks for a bounded number of bans. Rows that no peer may receive are skipped before
/// counting, or enough of them would leave no room for the bans.
#[tokio::test]
async fn test_peer_syncable_listing_counts_only_what_a_peer_may_receive() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("syncable.sqlite")).expect("open store");
    let now_ms = 1_800_000_000_000;
    let ip = |n: u8| IpAddr::V4(Ipv4Addr::new(198, 51, 100, n));
    for n in 1..=3 {
        let (trip, cmd, audit) = sample_trip_and_audit(ip(n), CanaryId([n; 8]), now_ms, 1, 600);
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("record ban");
    }
    for n in 11..=15 {
        let (mut trip, _, mut audit) = sample_trip_and_audit(ip(n), CanaryId([n; 8]), now_ms + 1_000, 1, 600);
        let action = EnforcementAction::RevokeCredential { canary_id: CanaryId([n; 8]), token_hash: [n; 32] };
        trip.action = action.clone();
        audit.action = Some(action.clone());
        let cmd = EnforcementCommand::new(action, Some(CanaryId([n; 8])), 1, now_ms + 1_000, 600);
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("record revocation");
    }

    let syncable = store.list_active_peer_syncable_async(now_ms + 2_000, 3).await.expect("syncable");
    let mut banned: Vec<IpAddr> = syncable
        .iter()
        .filter_map(|c| match c.action {
            EnforcementAction::DropIp { ip, .. } => Some(ip),
            _ => None,
        })
        .collect();
    banned.sort();
    assert_eq!(banned, [ip(1), ip(2), ip(3)]);
    assert_eq!(syncable.len(), 3);

    // The operator's own listing still shows everything.
    let all = store.list_active_enforcements_async(now_ms + 2_000, 10).await.expect("all");
    assert_eq!(all.len(), 8);
}

#[test]
fn test_vfs_overlays_of_many_clients_stay_bounded() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("overlays.sqlite");
    let store = SqliteStore::open(&db_path).expect("open store");
    let deltas: Vec<VfsDelta> = (0..15)
        .map(|i| VfsDelta::WriteFile { path: format!("/tmp/{i}"), content: "x".repeat(64 * 1024) })
        .collect();
    for n in 0..400u16 {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n));
        let session_id = format!("ssh:{ip}");
        store.upsert_actor(&ActorState::new(ActorKey::Ip(ip))).expect("actor");
        store
            .upsert_session(&SessionRecord {
                session_id: session_id.clone(),
                actor: ActorKey::Ip(ip),
                surface: "ssh".to_owned(),
                cwd: "/home/deploy".to_owned(),
                created_at_ms: 1_000,
                last_active_ms: 1_000,
                expires_at_ms: 86_401_000,
            })
            .expect("session");
        store.save_vfs_overlay(&session_id, &deltas).expect("overlay");
    }
    store.close().expect("close");
    let size = std::fs::metadata(&db_path).expect("database file").len();
    assert!(size < 256 * 1024 * 1024, "{size} bytes of honeypot files");

    // The oldest went to make room, the newest is there, and a restart does not lose count.
    let store = SqliteStore::open(&db_path).expect("reopen store");
    let last = "ssh:2001:db8::18f";
    assert!(store.load_vfs_overlay("ssh:2001:db8::").expect("load").is_empty());
    assert!(store.load_vfs_overlay(last).expect("load") == deltas);
    for _ in 0..200 {
        store.save_vfs_overlay(last, &deltas).expect("saving again needs no more room");
    }
    let kept = store.count_rows().expect("count").vfs_overlays;
    assert!((90..=128).contains(&kept), "{kept} overlays of about 1 MB");
}

/// `sudo haldir canary generate` can be the first to open the database. The service has a user of its own, to
/// whom the directory belongs, and could not open a file of root. Needs root, as on the Linux test machines.
#[cfg(unix)]
#[test]
fn a_database_made_by_root_belongs_to_the_owner_of_its_directory() {
    use std::os::unix::fs::{MetadataExt, chown};

    const SERVICE: u32 = 54_321;
    let dir = tempfile::tempdir().expect("directory");
    if chown(dir.path(), Some(SERVICE), Some(SERVICE)).is_err() { return; }
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    for name in ["haldir.db", "haldir.db-wal", "haldir.db-shm"] {
        let meta = std::fs::metadata(dir.path().join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o777), (SERVICE, SERVICE, 0o600), "{name}");
    }
    drop(store);
    // An existing file keeps its owner.
    chown(&path, Some(0), Some(0)).expect("chown");
    drop(SqliteStore::open(&path).expect("open again"));
    assert_eq!(std::fs::metadata(&path).expect("metadata").uid(), 0);
}
