//! Trips whose bans are in force while the database cannot be written. Real SQLite file, locked by a
//! second connection.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, OffenseRecord,
};
use haldir_enforce::{BanTable, BanVerdict, save_trip};
use haldir_storage::{SqliteStore, TripToSave};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::Semaphore;

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

struct Rig {
    dir: TempDir,
    store: SqliteStore,
    bans: Arc<BanTable>,
    other: Connection,
}

fn rig() -> Rig {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("save.sqlite");
    let store = SqliteStore::open_with_busy_timeout(&path, 50).expect("open");
    let other = Connection::open(&path).expect("second connection");
    Rig { dir, store, bans: Arc::new(BanTable::new(Vec::new())), other }
}

impl Rig {
    fn lock(&self) {
        self.other.execute_batch("BEGIN IMMEDIATE").expect("lock");
    }

    fn unlock(&self) {
        self.other.execute_batch("COMMIT").expect("unlock");
    }

    /// Bans an address in memory, as every surface does before it saves the trip.
    fn ban(&self, last: u8, ttl_secs: u64) -> TripToSave {
        self.ban_at(last, ttl_secs, now_ms())
    }

    fn ban_at(&self, last: u8, ttl_secs: u64, at_ms: u64) -> TripToSave {
        let action = EnforcementAction::DropIp { ip: ip(last), ttl_secs };
        let cmd = EnforcementCommand::new(action.clone(), None, at_ms, at_ms, ttl_secs);
        self.bans.apply_batch(std::slice::from_ref(&cmd), at_ms);
        let actor = ActorKey::Ip(ip(last));
        TripToSave {
            trip: CanaryTripRecord {
                timestamp_ms: at_ms,
                actor: actor.clone(),
                canary_id: CanaryId([last; 8]),
                kind: CanaryKind::Route,
                token_hash: [last; 32],
                source: "path".to_owned(),
                action: action.clone(),
                shadow_mode: false,
            },
            cmds: vec![cmd],
            audit: AuditRecord {
                timestamp_ms: at_ms,
                actor,
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: None,
                canary_kind: None,
                action: Some(action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "hard_canary_tripped".to_owned(),
            },
            offense: Some(OffenseRecord {
                network: ip(last).into(),
                offense_count: 1,
                last_ban_until_ms: at_ms + ttl_secs * 1_000,
                epoch_until_ms: at_ms + ttl_secs * 1_000,
            }),
            request: None,
            given_keys: Vec::new(),
        }
    }

    async fn save(&self, trip: TripToSave) {
        save_trip(&self.bans, &self.store, trip, None).await.expect("the first attempt was made");
    }

    /// Trips, bans to deliver and offence histories in the database.
    fn saved(&self) -> (u64, u64, u64) {
        let counts = self.store.count_rows().expect("counts");
        let offenses = self
            .other
            .query_row("SELECT count(*) FROM offense_history", [], |r| r.get::<_, u32>(0))
            .expect("offences");
        (counts.canary_trips, counts.outbox_pending, u64::from(offenses))
    }

    async fn wait_for_trips(&self, wanted: u64) {
        for _ in 0..400 {
            if self.saved().0 >= wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("not saved: {:?}", self.saved());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bans_made_while_the_database_is_locked_are_saved_once() {
    let rig = rig();
    rig.lock();
    for last in 1..=40 {
        rig.save(rig.ban(last, 3_600)).await;
    }
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    rig.unlock();

    rig.wait_for_trips(40).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(rig.saved(), (40, 40, 40));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ban_lifted_while_it_waits_does_not_come_back() {
    let rig = rig();
    rig.lock();
    rig.save(rig.ban(1, 3_600)).await;
    rig.save(rig.ban(2, 3_600)).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    // The database is locked, so only the memory knows of it.
    assert_eq!(rig.bans.unban_ip(ip(1)), 1);
    rig.unlock();

    rig.wait_for_trips(2).await;
    assert_eq!(rig.saved(), (2, 1, 1), "the trip stays on record, its ban and the offence do not");
    let kept = rig.store.list_active_enforcements(now_ms(), 10).expect("bans");
    assert!(matches!(kept[0].action, EnforcementAction::DropIp { ip: kept, .. } if kept == ip(2)));
}

/// NTP has set the clock back since, so the ban is dated later than the unban that lifts it.
#[tokio::test(flavor = "multi_thread")]
async fn a_ban_from_a_clock_that_was_ahead_is_not_saved_after_its_unban() {
    let rig = rig();
    rig.lock();
    let ahead = now_ms() + 1_200_000;
    rig.save(rig.ban_at(1, 600, ahead)).await;
    rig.save(rig.ban_at(2, 600, ahead)).await;
    // The first retry has failed as well, the next one comes in two seconds.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    rig.unlock();
    let unbanned_at = now_ms();
    assert_eq!(rig.bans.unban_ip_at(ip(1), unbanned_at), 1);
    rig.store.unban_at_async(ip(1).into(), unbanned_at).await.expect("unban");
    assert_eq!(rig.saved().0, 0, "both still wait");

    rig.wait_for_trips(2).await;
    let saved = rig.store.list_active_enforcements(now_ms(), 10).expect("bans");
    let restarted = BanTable::new(Vec::new());
    restarted.restore_unbans(rig.store.load_unbans_async(10).await.expect("unbans"));
    restarted.apply_batch(&saved, now_ms());
    let verdict = |last| restarted.check(&ActorKey::Ip(ip(last)), None, now_ms());
    assert_eq!(verdict(1), BanVerdict::Allow, "a restart brought back a ban that was lifted");
    assert_eq!(verdict(2), BanVerdict::Drop, "the other one is still in force");
}

/// Places are for bans that are still in force.
#[tokio::test(flavor = "multi_thread")]
async fn a_ban_that_ends_while_it_waits_gives_its_place_back() {
    let rig = rig();
    let places = Arc::new(Semaphore::new(1));
    rig.lock();
    let permit = Arc::clone(&places).try_acquire_owned().expect("place");
    let _ = save_trip(&rig.bans, &rig.store, rig.ban(1, 2), Some(permit)).await;
    assert_eq!(places.available_permits(), 0, "it waits");
    let _place = tokio::time::timeout(Duration::from_secs(5), places.acquire())
        .await
        .expect("given back when the ban is over");
    rig.unlock();
    assert_eq!(rig.saved(), (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trip_that_can_never_be_saved_is_not_tried_again() {
    let rig = rig();
    let places = Arc::new(Semaphore::new(1));
    let mut trip = rig.ban(1, 3_600);
    trip.trip.timestamp_ms = u64::MAX;
    let permit = Arc::clone(&places).try_acquire_owned().expect("place");
    let _ = save_trip(&rig.bans, &rig.store, trip, Some(permit)).await;
    let _place = tokio::time::timeout(Duration::from_millis(500), places.acquire())
        .await
        .expect("given up at once");
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_store_saves_what_still_waits() {
    let rig = rig();
    rig.lock();
    for last in 1..=5 {
        rig.save(rig.ban(last, 3_600)).await;
    }
    // Long enough for the pause between two attempts to grow.
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    rig.unlock();
    rig.store.close_async().await.expect("close");

    let path = rig.dir.path().join("save.sqlite");
    let bans = SqliteStore::open(&path).expect("reopen").list_active_enforcements(now_ms(), 10);
    assert_eq!(bans.expect("bans").len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_store_does_not_wait_for_a_database_that_stays_locked() {
    let rig = rig();
    rig.lock();
    for last in 1..=100 {
        rig.save(rig.ban(last, 3_600)).await;
    }
    let started = Instant::now();
    rig.store.close_async().await.expect("close");
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
}

/// In shadow mode nobody is banned, and each request of an attacker was a row: 3 MB per second.
#[tokio::test]
async fn one_client_cannot_fill_the_database_with_events_that_ban_nobody() {
    let rig = rig();
    let event = |last: u8| {
        let mut trip = rig.ban(last, 600);
        trip.trip.action = EnforcementAction::AuditOnly { reason: "shadow".to_owned() };
        trip.cmds.clear();
        trip.offense = None;
        trip
    };
    for _ in 0..600 { let _ = save_trip(&rig.bans, &rig.store, event(1), None).await; }
    let _ = save_trip(&rig.bans, &rig.store, event(2), None).await;
    let rows = || rig.store.count_rows().expect("counts").canary_trips;
    assert!((257..=259).contains(&rows()), "601 events left {} rows", rows());

    // What changes something is saved whatever came before.
    let before = rows();
    let _ = save_trip(&rig.bans, &rig.store, rig.ban(1, 600), None).await;
    let mut revoked = event(1);
    let action = EnforcementAction::RevokeCredential { canary_id: CanaryId([7; 8]), token_hash: [7; 32] };
    revoked.cmds = vec![EnforcementCommand::new(action, None, 1, now_ms(), 600)];
    let _ = save_trip(&rig.bans, &rig.store, revoked, None).await;
    assert_eq!(rows(), before + 2);
}

/// An unban from a clock that was ahead keeps new bans out until that is noticed. Each request of the client is
/// then a trip with a ban that never comes into force.
#[tokio::test]
async fn bans_that_an_unban_keeps_out_are_mere_events() {
    let rig = rig();
    rig.bans.unban_ip_at(ip(1), now_ms() + 7_200_000);
    for _ in 0..600 { let _ = save_trip(&rig.bans, &rig.store, rig.ban(1, 600), None).await; }
    assert_eq!(rig.bans.check(&ActorKey::Ip(ip(1)), None, now_ms()), BanVerdict::Allow);
    let rows = rig.store.count_rows().expect("counts").canary_trips;
    assert!((256..=258).contains(&rows), "600 refused bans left {rows} rows");
}
