//! Regression tests for v0.3.20 audit storage findings (STOR-01, STOR-03, CLI-1, STOR-06).
//! Zero mocks: real SQLite WAL files and real OS permissions/locks.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::{SqliteStore, StorageError};
use tempfile::TempDir;

fn sample_trip_and_audit(
    ip: IpAddr,
    canary_id: CanaryId,
    ts_ms: u64,
    epoch_window: u64,
    ttl_secs: u64,
) -> (CanaryTripRecord, EnforcementCommand, AuditRecord) {
    let action = EnforcementAction::DropIp { ip, ttl_secs };
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), epoch_window, ts_ms, ttl_secs);
    let trip = CanaryTripRecord {
        timestamp_ms: ts_ms,
        actor: ActorKey::Ip(ip),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [0xAB; 32],
        source: "http_path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: ts_ms,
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

/// STOR-01: A hindered store whose database becomes unavailable (e.g. unlinked / permission-denied)
/// must NEVER deadlock `haldir-sqlite-writer`:
/// - `StoreMsg::Shutdown` (`close()`) must skip `try_again` and exit promptly.
/// - Non-shutdown ops must bound reopen attempts, return `StorageError::NotWritable`, and keep the
///   writer responsive to subsequent requests and shutdown.
#[cfg(unix)]
#[test]
fn stor_01_hindered_store_shutdown_and_reopen_failure_never_deadlock() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct RestorePerms(Vec<(PathBuf, u32)>);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            for (path, mode) in self.0.iter().rev() {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode));
            }
        }
    }

    let dir = TempDir::new().expect("tempdir");
    let mut restore = RestorePerms(Vec::new());

    let make_hindered = |name: &str, restore: &mut RestorePerms| -> (SqliteStore, PathBuf, PathBuf) {
        let sub = dir.path().join(name);
        std::fs::create_dir_all(&sub).expect("mkdir");
        let db_path = sub.join("haldir.sqlite");
        let store = SqliteStore::open(&db_path).expect("seed open");
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let (trip, cmd, audit) = sample_trip_and_audit(ip, CanaryId([0x11; 8]), 1_000, 1, 3_600);
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("seed trip");
        store.close().expect("seed close");

        // Remove any leftover sidecars so SQLite cannot write, then mark DB + parent dir read-only.
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
            let _ = std::fs::remove_file(&sidecar);
        }
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).expect("ro db");
        restore.0.push((db_path.clone(), 0o600));
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).expect("ro dir");
        restore.0.push((sub.clone(), 0o700));

        let (hindered_store, reason) =
            SqliteStore::open_to_enforce(&db_path, 200).expect("open_to_enforce read-only");
        assert!(
            reason.is_some(),
            "expected hindered mode when DB and parent directory are read-only"
        );
        assert_eq!(hindered_store.count_rows().expect("read while hindered").outbox_pending, 1);
        (hindered_store, sub, db_path)
    };

    let (store_shutdown, sub_a, db_a) = make_hindered("shutdown_case", &mut restore);
    let (store_op, sub_b, db_b) = make_hindered("op_case", &mut restore);

    // Unlink both databases AND mark their parent dirs read-only (0o555) so `try_again` cannot
    // open or recreate either file (`connect`, `connect_alone`, and `connect_to_read` all fail).
    for (sub, db) in [(&sub_a, &db_a), (&sub_b, &db_b)] {
        std::fs::set_permissions(sub, std::fs::Permissions::from_mode(0o700)).expect("rw dir");
        std::fs::set_permissions(db, std::fs::Permissions::from_mode(0o600)).expect("rw db");
        std::fs::remove_file(db).expect("unlink db");
        std::fs::set_permissions(sub, std::fs::Permissions::from_mode(0o555)).expect("ro dir again");
    }

    // Wait just past TRY_AGAIN_AFTER (10s) so `try_again` is overdue on both stores.
    std::thread::sleep(Duration::from_millis(10_250));

    // 1. `close()` (`StoreMsg::Shutdown`) MUST bypass `try_again` and return immediately.
    let (tx_a, rx_a) = mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let res = store_shutdown.close();
        let _ = tx_a.send((res, started.elapsed()));
    });
    let (res_a, elapsed_a) = rx_a
        .recv_timeout(Duration::from_secs(3))
        .expect("STOR-01: Shutdown deadlocked inside try_again!");
    assert!(res_a.is_ok(), "Shutdown on hindered store should succeed cleanly, got {res_a:?}");
    assert!(
        elapsed_a < Duration::from_secs(1),
        "Shutdown should skip try_again immediately, took {elapsed_a:?}"
    );

    // 2. Non-shutdown op MUST bound reopen retries, return Err(NotWritable), and stay responsive.
    let store_op_clone = store_op.clone();
    let (tx_b, rx_b) = mpsc::channel();
    std::thread::spawn(move || {
        let started = Instant::now();
        let res = store_op_clone.count_rows();
        let _ = tx_b.send((res, started.elapsed()));
    });
    let (res_b, elapsed_b) = rx_b
        .recv_timeout(Duration::from_secs(3))
        .expect("STOR-01: writer_loop deadlocked inside try_again on unlinked DB!");
    assert!(
        matches!(res_b, Err(StorageError::NotWritable { .. })),
        "expected StorageError::NotWritable after failed reopen, got {res_b:?}"
    );
    assert!(elapsed_b < Duration::from_secs(3), "bounded reopen took too long: {elapsed_b:?}");

    // Subsequent op before next retry window must fail fast (no repeated reopen stall).
    let fast_start = Instant::now();
    let res_b2 = store_op.count_rows();
    assert!(
        matches!(res_b2, Err(StorageError::NotWritable { .. })),
        "expected StorageError::NotWritable while unavailable, got {res_b2:?}"
    );
    assert!(
        fast_start.elapsed() < Duration::from_millis(500),
        "subsequent op while unavailable should fail fast, took {:?}",
        fast_start.elapsed()
    );

    // Finally, Shutdown on the unavailable store must complete cleanly and immediately.
    let (tx_close, rx_close) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx_close.send(store_op.close());
    });
    let close_res = rx_close
        .recv_timeout(Duration::from_secs(2))
        .expect("STOR-01: Shutdown deadlocked after failed reopen!");
    assert!(close_res.is_ok(), "Shutdown on unavailable store failed: {close_res:?}");
}

/// STOR-03: Peer-synced `delivered` bans (`trip_id IS NULL, tried_for_ms IS NULL`) must NOT
/// suppress or delay local outbox delivery when a local trip produces the same `idempotency_key`.
#[test]
fn stor_03_peer_synced_ban_does_not_suppress_or_delay_local_outbox_delivery() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("stor03.sqlite")).expect("open");

    let wall_now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms");
    let t0 = wall_now_ms.saturating_sub(200_000);
    let ttl_secs = 3_600u64;

    // Case A: Local trip within WORTH_MS (10s after peer sync) with identical idempotency_key.
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let canary_a = CanaryId([0xA1; 8]);
    let (_, peer_cmd_a, peer_audit_a) = sample_trip_and_audit(ip_a, canary_a, t0, 1, ttl_secs);
    store
        .record_peer_sync_durable(&peer_cmd_a, &peer_audit_a)
        .expect("peer sync A");
    assert!(
        store.claim_pending_outbox(t0, 10).expect("claim after peer A").is_empty(),
        "peer-synced row alone must not enqueue outbox"
    );

    let t1 = t0 + 10_000;
    let (local_trip_a, local_cmd_a, local_audit_a) =
        sample_trip_and_audit(ip_a, canary_a, t1, 1, ttl_secs);
    assert_eq!(peer_cmd_a.idempotency_key, local_cmd_a.idempotency_key);
    store
        .record_trip_and_enqueue_atomic(&local_trip_a, std::slice::from_ref(&local_cmd_a), &local_audit_a)
        .expect("local trip A");

    let pending_a = store.claim_pending_outbox(t1, 10).expect("claim local A");
    assert_eq!(
        pending_a.len(),
        1,
        "STOR-03: peer-synced row suppressed local outbox delivery within WORTH_MS"
    );
    assert_eq!(pending_a[0].idempotency_key, local_cmd_a.idempotency_key);
    assert_eq!(pending_a[0].created_at_ms, t1);
    assert_eq!(pending_a[0].next_attempt_ms, t1);
    assert!(pending_a[0].trip_id.is_some());
    assert!(!pending_a[0].retried);

    // Ack Case A so it becomes a locally delivered ban, prune its trip so `trip_id` becomes NULL
    // while `tried_for_ms = created_at_ms`, and confirm a duplicate local trip IS still suppressed.
    store.ack_claimed(&pending_a[0]).expect("ack local A");
    store.prune_expired(t1 + 1).expect("prune local trip A");
    let (dup_trip_a, dup_cmd_a, dup_audit_a) =
        sample_trip_and_audit(ip_a, canary_a, t1 + 5_000, 1, ttl_secs);
    store
        .record_trip_and_enqueue_atomic(&dup_trip_a, &[dup_cmd_a], &dup_audit_a)
        .expect("duplicate local trip A");
    assert!(
        store.claim_pending_outbox(t1 + 5_000, 10).expect("claim dup A").is_empty(),
        "already locally delivered ban (even after trip prune) must still suppress near-duplicate"
    );

    // Case B: Local trip > WORTH_MS (120s after peer sync) with identical idempotency_key must be
    // promoted immediately (`next_attempt_ms == t2`), NOT delayed until peer expiry - 2s.
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43));
    let canary_b = CanaryId([0xB2; 8]);
    let (_, peer_cmd_b, peer_audit_b) = sample_trip_and_audit(ip_b, canary_b, t0, 1, ttl_secs);
    store
        .record_peer_sync_durable(&peer_cmd_b, &peer_audit_b)
        .expect("peer sync B");

    let t2 = t0 + 120_000;
    let (local_trip_b, local_cmd_b, local_audit_b) =
        sample_trip_and_audit(ip_b, canary_b, t2, 1, ttl_secs);
    assert_eq!(peer_cmd_b.idempotency_key, local_cmd_b.idempotency_key);
    store
        .record_trip_and_enqueue_atomic(&local_trip_b, std::slice::from_ref(&local_cmd_b), &local_audit_b)
        .expect("local trip B");

    let pending_b = store.claim_pending_outbox(t2, 10).expect("claim local B");
    assert_eq!(
        pending_b.len(),
        1,
        "STOR-03: peer-synced row delayed local outbox delivery instead of promoting immediately"
    );
    assert_eq!(pending_b[0].idempotency_key, local_cmd_b.idempotency_key);
    assert_eq!(pending_b[0].created_at_ms, t2);
    assert_eq!(pending_b[0].next_attempt_ms, t2);

    store.close().expect("close");
}

/// CLI-1 (SQLite side): `requeue_unexpired_dead_letters` must exclude poison-pill corrupt rows
/// (`last_error LIKE 'corrupt outbox row:%'`) and rows already accepted by `peer_sync`
/// (`accepted_by LIKE '%"peer_sync"%'`), while still requeuing genuine peer-sync failures.
#[test]
fn cli_1_requeue_unexpired_dead_letters_excludes_poison_pills_and_peer_synced_rows() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("cli1.sqlite");
    let store = SqliteStore::open(&db_path).expect("open");
    let t0 = 1_700_000_000_000u64;

    // 1. Unexpired row that failed peer_sync (NOT accepted by peer_sync) -> MUST be requeued.
    let ip_retry = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51));
    let (t1, c1, a1) = sample_trip_and_audit(ip_retry, CanaryId([0x51; 8]), t0, 1, 3_600);
    store.record_trip_and_enqueue_atomic(&t1, &[c1], &a1).expect("enqueue 1");

    // 2. Unexpired row ALREADY accepted by peer_sync, dead-lettered by unrelated sink -> MUST NOT requeue.
    let ip_peer_ok = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 52));
    let (t2, c2, a2) = sample_trip_and_audit(ip_peer_ok, CanaryId([0x52; 8]), t0 + 1, 1, 3_600);
    store.record_trip_and_enqueue_atomic(&t2, &[c2], &a2).expect("enqueue 2");

    let claimed = store.claim_pending_outbox(t0 + 10, 10).expect("claim 1 & 2");
    assert_eq!(claimed.len(), 2);
    store
        .nack_claimed(
            &claimed[0],
            t0 + 1_000,
            1,
            "peer_sync: connection refused",
            &["local_ban".to_owned(), "alert_sink".to_owned()],
        )
        .expect("dead-letter peer-failed row");
    store
        .nack_claimed(
            &claimed[1],
            t0 + 1_000,
            1,
            "webhook: HTTP 503",
            &["local_ban".to_owned(), "peer_sync".to_owned()],
        )
        .expect("dead-letter peer-accepted row");

    // 3. Unexpired corrupt poison-pill row dead-lettered by claim_pending_outbox -> MUST NOT requeue.
    store.close().expect("close for poison pill");
    {
        let raw = rusqlite::Connection::open(&db_path).expect("raw open");
        let bad_key = [0xEEu8; 32];
        raw.execute(
            "INSERT INTO enforcement_outbox (
                trip_id, idempotency_key, action_json, status, attempts,
                next_attempt_ms, last_error, created_at_ms, ttl_secs
             ) VALUES (NULL, ?1, '{corrupt-json', 'pending', 0, ?2, NULL, ?2, 3600)",
            rusqlite::params![&bad_key[..], t0 as i64],
        )
        .expect("insert poison pill");
    }

    let store = SqliteStore::open(&db_path).expect("reopen");
    // Claim triggers poison-pill dead-lettering with `last_error = 'corrupt outbox row: ...'`.
    assert!(store.claim_pending_outbox(t0 + 100, 10).expect("claim poison pill").is_empty());
    assert_eq!(store.count_rows().expect("counts before").outbox_dead_letter, 3);

    // Autonomous peer-recovery self-heal MUST requeue ONLY row 1 (`ip_retry`).
    let requeued = store
        .requeue_unexpired_dead_letters(t0 + 5_000)
        .expect("requeue_unexpired_dead_letters");
    assert_eq!(
        requeued, 1,
        "CLI-1: only rows missing peer_sync and non-corrupt should be auto-requeued"
    );

    let pending = store.claim_pending_outbox(t0 + 5_000, 10).expect("claim requeued");
    assert_eq!(pending.len(), 1);
    assert!(matches!(pending[0].action, EnforcementAction::DropIp { ip, .. } if ip == ip_retry));

    let dlq = store.list_dead_letter_outbox(10).expect("remaining dlq");
    assert_eq!(dlq.len(), 2, "peer-accepted row and poison pill must remain in dead_letter");
    assert!(dlq.iter().any(|r| r.action_json.contains("198.51.100.52")));
    assert!(dlq.iter().any(|r| r.last_error.as_deref().is_some_and(|e| e.starts_with("corrupt outbox row:"))));

    // Explicit manual operator requeue remains unchanged and can still requeue remaining DLQ rows.
    let manual = store.requeue_dead_letter_outbox(t0 + 6_000).expect("manual requeue");
    assert_eq!(manual, 2);
    store.close().expect("close");
}

/// STOR-06: `configure_connection` must set `busy_timeout` BEFORE `PRAGMA journal_mode = WAL` so
/// the caller's configured `busy_timeout_ms` (not rusqlite's hardcoded 5000ms default) governs
/// `PRAGMA journal_mode = WAL` contention in both directions (shorter AND longer than 5000ms).
#[test]
fn stor_06_open_waits_for_busy_timeout_before_wal_pragma() {
    let dir = TempDir::new().expect("tempdir");

    // Case 1: Caller sets a short busy_timeout (100ms) while exclusive lock is held for 600ms.
    // Must fail promptly with SQLITE_BUSY (~100ms) instead of ignoring busy_timeout_ms and waiting
    // on rusqlite's hardcoded 5000ms default.
    let db_short = dir.path().join("short_busy.sqlite");
    {
        let seed = rusqlite::Connection::open(&db_short).expect("seed raw");
        seed.execute_batch("PRAGMA journal_mode = DELETE; CREATE TABLE _init (x INT); DROP TABLE _init;")
            .expect("init rollback db");
    }
    let (locked_tx, locked_rx) = mpsc::channel();
    let db_short_holder = db_short.clone();
    let holder = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&db_short_holder).expect("holder open");
        conn.execute_batch("BEGIN EXCLUSIVE; CREATE TABLE _hold (x INT);")
            .expect("acquire exclusive lock");
        locked_tx.send(()).expect("signal locked");
        std::thread::sleep(Duration::from_millis(600));
        conn.execute_batch("ROLLBACK;").expect("release lock");
    });
    locked_rx.recv().expect("wait locked");

    let started = Instant::now();
    let err = SqliteStore::open_with_busy_timeout(&db_short, 100)
        .err()
        .expect("STOR-06: 100ms busy_timeout must fail while 600ms EXCLUSIVE lock is held");
    let elapsed = started.elapsed();
    assert!(
        matches!(err, StorageError::Sqlite(ref e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)),
        "expected SQLITE_BUSY, got {err:?}"
    );
    assert!(elapsed < Duration::from_millis(500), "100ms timeout took too long: {elapsed:?}");
    holder.join().expect("holder join");

    // Case 2: Caller sets a longer busy_timeout (7000ms > rusqlite's 5000ms default) while
    // exclusive lock is held for 5300ms. Must wait and succeed instead of failing at 5000ms.
    let db_long = dir.path().join("long_busy.sqlite");
    {
        let seed = rusqlite::Connection::open(&db_long).expect("seed raw");
        seed.execute_batch("PRAGMA journal_mode = DELETE; CREATE TABLE _init (x INT); DROP TABLE _init;")
            .expect("init rollback db");
    }
    let (locked_tx2, locked_rx2) = mpsc::channel();
    let db_long_holder = db_long.clone();
    let holder2 = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&db_long_holder).expect("holder2 open");
        conn.execute_batch("BEGIN EXCLUSIVE; CREATE TABLE _hold (x INT);")
            .expect("acquire exclusive lock 2");
        locked_tx2.send(()).expect("signal locked2");
        std::thread::sleep(Duration::from_millis(5_300));
        conn.execute_batch("ROLLBACK;").expect("release lock 2");
    });
    locked_rx2.recv().expect("wait locked2");

    let store = SqliteStore::open_with_busy_timeout(&db_long, 7_000)
        .expect("STOR-06: 7000ms busy_timeout must survive a 5300ms EXCLUSIVE lock during WAL pragma");
    assert_eq!(store.busy_timeout_ms().expect("busy_timeout_ms"), 7_000);
    holder2.join().expect("holder2 join");
    store.close().expect("close long");
}

/// STOR-03 (second pass): When a peer-synced ban overwrites an expired local ban sharing the same
/// `idempotency_key`, it must clear `trip_id`, `tried_for_ms`, and `accepted_by` so the peer row
/// is NOT listed in `list_own_bans_async` and does NOT suppress a subsequent local trip's outbox
/// delivery.
#[tokio::test]
async fn stor_03_peer_sync_overwriting_expired_local_ban_clears_local_ownership() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("stor03_peer_overwrite.sqlite")).expect("open");

    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let canary = CanaryId([0x77; 8]);
    let t0 = 1_700_000_000_000u64;
    let short_ttl = 60u64;
    let long_ttl = 3_600u64;

    // 1. Local trip -> nack once with accepted_by=["peer_sync"] -> re-claim -> ack delivered.
    let (local_trip_1, local_cmd_1, local_audit_1) =
        sample_trip_and_audit(ip, canary, t0, 1, short_ttl);
    store
        .record_trip_and_enqueue_atomic(
            &local_trip_1,
            std::slice::from_ref(&local_cmd_1),
            &local_audit_1,
        )
        .expect("local trip 1");
    let claimed_1 = store.claim_pending_outbox(t0, 10).expect("claim 1");
    assert_eq!(claimed_1.len(), 1);
    store
        .nack_claimed(
            &claimed_1[0],
            t0 + 500,
            5,
            "webhook: temp 503",
            &["peer_sync".to_owned()],
        )
        .expect("nack 1");
    let claimed_1b = store.claim_pending_outbox(t0 + 500, 10).expect("claim 1b");
    assert_eq!(claimed_1b.len(), 1);
    store.ack_claimed(&claimed_1b[0]).expect("ack 1b");

    let own_before = store.list_own_bans_async(t0 + 1_000).await.expect("own before");
    assert_eq!(own_before.len(), 1, "local ban must appear in own bans while active");

    // 2. Local ban expires at t0 + 60_000; peer sync reuses the exact same idempotency_key.
    let t1 = t0 + short_ttl * 1_000 + 5_000;
    let (_, peer_cmd, peer_audit) = sample_trip_and_audit(ip, canary, t1, 1, long_ttl);
    assert_eq!(peer_cmd.idempotency_key, local_cmd_1.idempotency_key);
    store
        .record_peer_sync_durable(&peer_cmd, &peer_audit)
        .expect("peer sync overwrite");

    assert!(
        store.claim_pending_outbox(t1, 10).expect("claim after peer overwrite").is_empty(),
        "peer-synced overwrite alone must stay delivered and not broadcast"
    );
    let active_after_peer = store
        .list_active_enforcements(t1 + 1_000, 10)
        .expect("active after peer");
    assert_eq!(active_after_peer.len(), 1, "peer ban must be active in ban table");
    let own_after_peer = store.list_own_bans_async(t1 + 1_000).await.expect("own after peer");
    assert!(
        own_after_peer.is_empty(),
        "STOR-03: peer-synced row overwriting expired local ban must NOT appear in list_own_bans, got {own_after_peer:?}"
    );

    // 3. New local trip arrives within WORTH_MS of the peer sync: must still enqueue immediately
    // with cleared stale delivery state (`!retried`, `accepted_by.is_empty()`).
    let t2 = t1 + 10_000;
    let (local_trip_2, local_cmd_2, local_audit_2) =
        sample_trip_and_audit(ip, canary, t2, 1, long_ttl);
    assert_eq!(local_cmd_2.idempotency_key, local_cmd_1.idempotency_key);
    store
        .record_trip_and_enqueue_atomic(
            &local_trip_2,
            std::slice::from_ref(&local_cmd_2),
            &local_audit_2,
        )
        .expect("local trip 2");

    let pending_2 = store.claim_pending_outbox(t2, 10).expect("claim local 2");
    assert_eq!(
        pending_2.len(),
        1,
        "STOR-03: peer row reusing expired local key suppressed new local outbox delivery"
    );
    assert_eq!(pending_2[0].idempotency_key, local_cmd_2.idempotency_key);
    assert_eq!(pending_2[0].created_at_ms, t2);
    assert_eq!(pending_2[0].next_attempt_ms, t2);
    assert!(pending_2[0].trip_id.is_some());
    assert!(!pending_2[0].retried);
    assert!(
        pending_2[0].accepted_by.is_empty(),
        "stale accepted_by from expired local ban leaked onto new delivery: {:?}",
        pending_2[0].accepted_by
    );

    let own_after_local_2 = store.list_own_bans_async(t2 + 1_000).await.expect("own after local 2");
    assert_eq!(own_after_local_2.len(), 1);
    store.close().expect("close");
}
