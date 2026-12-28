//! Which outbox rows are handed out first, and what a retry knows about the attempts before it.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::{SCHEMA_VERSION, SqliteStore};
use tempfile::TempDir;

fn enqueue(store: &SqliteStore, host: u8, created_at_ms: u64, ttl_secs: u64) {
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, host));
    let action = EnforcementAction::DropIp { ip, ttl_secs };
    let canary_id = CanaryId([host; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), 1, created_at_ms, ttl_secs);
    let trip = CanaryTripRecord {
        timestamp_ms: created_at_ms,
        actor: ActorKey::Ip(ip),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [host; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: created_at_ms,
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
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("enqueue");
}

fn claimed_hosts(store: &SqliteStore, now_ms: u64, limit: usize) -> Vec<u8> {
    let rows = store.claim_pending_outbox(now_ms, limit).expect("claim");
    rows.iter()
        .map(|row| match row.action {
            EnforcementAction::DropIp { ip: IpAddr::V4(v4), .. } => v4.octets()[3],
            ref other => panic!("unexpected action {other:?}"),
        })
        .collect()
}

/// A sink that is down must not keep new bans waiting behind the retries it causes, and a flood of
/// new bans must not keep the retries waiting for ever.
#[test]
fn new_commands_are_claimed_before_retries_which_keep_one_place() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("claim.sqlite")).expect("open");
    for host in 1..=4 {
        enqueue(&store, host, 1_000, 3_600);
    }
    for row in store.claim_pending_outbox(1_000, 10).expect("claim") {
        // The later the row, the longer it is overdue.
        let due = 3_000 - u64::try_from(row.id).expect("id") * 100;
        store.nack_outbox(row.id, due, 10, "sink down").expect("nack");
    }
    for host in 11..=16 {
        enqueue(&store, host, 5_000, 3_600);
    }

    assert_eq!(claimed_hosts(&store, 5_000, 4), [11, 12, 13, 4], "new rows first, one place for a retry");
    assert_eq!(claimed_hosts(&store, 5_000, 1), [11]);
    assert_eq!(
        claimed_hosts(&store, 5_000, 20),
        [11, 12, 13, 14, 15, 16, 4, 3, 2, 1],
        "everything due, retries by the time they were due"
    );
}

/// Self-healing puts dead letters back with their attempts at zero. They are retries all the same:
/// a sink that stays down would otherwise get in front of new bans every few minutes.
#[test]
fn a_requeued_dead_letter_is_still_a_retry() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("requeue.sqlite")).expect("open");
    for host in 1..=4 {
        enqueue(&store, host, 1_000, 3_600);
    }
    for row in store.claim_pending_outbox(1_000, 10).expect("claim") {
        assert!(!row.retried);
        store.nack_outbox(row.id, 1_000, 1, "sink down").expect("nack");
    }
    assert_eq!(store.requeue_unexpired_dead_letters(2_000).expect("requeue"), 4);
    for host in 11..=14 {
        enqueue(&store, host, 5_000, 3_600);
    }

    assert_eq!(claimed_hosts(&store, 5_000, 4), [11, 12, 13, 1]);
    let rows = store.claim_pending_outbox(5_000, 10).expect("claim");
    assert_eq!(rows.iter().filter(|row| row.retried).count(), 4);
    assert!(rows.iter().all(|row| row.attempts == 0));
}

/// Undoes everything since migration 5, leaving the database a 0.3.7 daemon would have written.
fn downgrade_to_v4(path: &Path) {
    let raw = rusqlite::Connection::open(path).expect("raw");
    raw.execute_batch(
        "ALTER TABLE enforcement_outbox DROP COLUMN accepted_by;
         ALTER TABLE enforcement_outbox DROP COLUMN tried_for_ms;
         DROP TABLE cidr_unbans;
         DROP TABLE driver_releases;
         DROP INDEX idx_sessions_actor;
         DELETE FROM schema_migrations WHERE version >= 5;",
    )
    .expect("downgrade");
}

#[test]
fn a_version_4_database_keeps_its_rows_when_it_is_upgraded() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("upgrade.sqlite");
    let store = SqliteStore::open(&path).expect("open");
    enqueue(&store, 1, 1_000, 3_600);
    let id = store.claim_pending_outbox(1_000, 1).expect("claim")[0].id;
    store.nack_outbox(id, 2_000, 10, "sink down").expect("nack");
    store.close().expect("close");
    downgrade_to_v4(&path);

    let store = SqliteStore::open(&path).expect("upgrade");
    let row = store.claim_pending_outbox(2_000, 1).expect("claim").remove(0);
    assert_eq!((row.id, row.attempts, row.last_error.as_deref()), (id, 1, Some("sink down")));
    assert!(row.accepted_by.is_empty(), "no sink is known to have it: {:?}", row.accepted_by);
    store.close().expect("close");

    let raw = rusqlite::Connection::open(&path).expect("raw");
    let version: u32 =
        raw.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0)).expect("version");
    assert_eq!((version, SCHEMA_VERSION), (6, 6));
    raw.execute("INSERT INTO cidr_unbans (network, unbanned_at_ms) VALUES ('2001:db8::/64', 1)", [])
        .expect("the unban times have a table");
}

/// Version 4 left entries in `pf` and in the Cloudflare list that nothing would ever remove.
#[tokio::test]
async fn an_upgrade_gives_the_entries_of_known_bans_an_end() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("upgrade.sqlite");
    let store = SqliteStore::open(&path).expect("open");
    enqueue(&store, 1, 1_000, 60);
    enqueue(&store, 2, 5_000, 3_600);
    store.close().expect("close");
    downgrade_to_v4(&path);

    let store = SqliteStore::open(&path).expect("upgrade");
    for driver in ["firewall_pf", "cloudflare_waf_list"] {
        let due = store.due_releases_async(driver, 10_000_000, 10).await.expect("due");
        let due: Vec<_> = due.iter().map(|r| (r.target.to_string(), r.due_ms, r.unban)).collect();
        assert_eq!(due, [("203.0.113.2/32".to_owned(), 3_605_000, false), ("203.0.113.1/32".to_owned(), 61_000, false)]);
    }
    // These end on their own.
    assert!(store.due_releases_async("firewall_nftables", 10_000_000, 10).await.expect("due").is_empty());
}

#[test]
fn a_retry_knows_who_has_the_command_until_the_command_changes() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("accepted.sqlite");
    let store = SqliteStore::open(&path).expect("open");
    let claim = |now_ms| store.claim_pending_outbox(now_ms, 1).expect("claim").remove(0);
    enqueue(&store, 1, 1_000, 60);

    let row = claim(1_000);
    let accepted = ["alert_sink".to_owned(), "webhook".to_owned()];
    store.nack_claimed(&row, 2_000, 2, "peer down", &accepted).expect("nack");
    assert_eq!(claim(2_000).accepted_by, accepted);

    // Out of attempts, then requeued: the same command, so the sinks that have it still do.
    store.nack_claimed(&claim(2_000), 3_000, 2, "peer down", &accepted).expect("nack");
    assert_eq!(store.requeue_unexpired_dead_letters(4_000).expect("requeue"), 1);
    let stale = claim(4_000);
    assert_eq!((stale.attempts, stale.accepted_by.as_slice()), (0, &accepted[..]));

    // The ban ended and the same offender came back: a new ban that nobody has been told about.
    // An attempt on the old one that ends only now must not count for it.
    enqueue(&store, 1, 100_000, 60);
    assert!(claim(100_000).accepted_by.is_empty());
    store.nack_claimed(&stale, 200_000, 2, "peer down", &accepted).expect("late nack");
    store.ack_claimed(&stale).expect("late ack");
    let fresh = claim(100_000);
    assert_eq!((fresh.created_at_ms, fresh.attempts, fresh.retried), (100_000, 0, false));
    assert!(fresh.accepted_by.is_empty());

    // Nobody took the new one either: the names of the old one must not come back with the retry.
    store.nack_claimed(&fresh, 101_000, 2, "peer down", &[]).expect("nack");
    let fresh = claim(101_000);
    assert!(fresh.retried && fresh.accepted_by.is_empty(), "{fresh:?}");

    store.ack_claimed(&fresh).expect("ack");
    assert!(store.claim_pending_outbox(300_000, 1).expect("claim").is_empty());
}
