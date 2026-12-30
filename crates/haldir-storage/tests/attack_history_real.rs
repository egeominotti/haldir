//! What `haldir top` reads to tell the story of an attacker: new events only, the request behind each, and
//! everything known of one address or of a banned network.

use std::net::IpAddr;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementAction,
    EnforcementCommand,
};
use haldir_storage::{HistoryOf, SavedRequest, SqliteStore, TripToSave};
use rusqlite::Connection;
use tempfile::TempDir;

const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("ip")
}

fn trip(at: u64, actor: ActorKey, action: EnforcementAction, path: Option<&str>) -> TripToSave {
    let ttl_secs = 3_600;
    let bans = !matches!(action, EnforcementAction::AuditOnly { .. });
    let cmds = if bans { vec![EnforcementCommand::new(action.clone(), None, at, at, ttl_secs)] } else { Vec::new() };
    TripToSave {
        trip: CanaryTripRecord {
            timestamp_ms: at,
            actor: actor.clone(),
            canary_id: CanaryId([1; 8]),
            kind: CanaryKind::Route,
            token_hash: [2; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        },
        cmds,
        audit: AuditRecord {
            timestamp_ms: at,
            actor,
            actor_class: ActorClass::Unknown,
            containment: ContainmentState::Monitored,
            offense_count: 1,
            canary_id: Some(CanaryId([1; 8])),
            canary_kind: Some(CanaryKind::Route),
            action: Some(action),
            decision: "audit_only".to_owned(),
            shadow_mode: false,
            reason: "hard_canary_tripped".to_owned(),
        },
        offense: None,
        request: path.map(|path| SavedRequest { method: Some("GET".to_owned()), path: path.to_owned() }),
    }
}

fn seen(at: u64, from: &str, path: Option<&str>) -> TripToSave {
    trip(at, ActorKey::Ip(ip(from)), EnforcementAction::AuditOnly { reason: "seen".to_owned() }, path)
}

struct Db {
    dir: TempDir,
    store: SqliteStore,
}

impl Db {
    fn open() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
        Self { dir, store }
    }

    async fn save(&self, trip: TripToSave) {
        self.store.record_trip_async(&trip).await.expect("save");
    }

    fn sql(&self, statement: &str) {
        Connection::open(self.dir.path().join("haldir.db")).expect("open").execute_batch(statement).expect("sql");
    }
}

#[tokio::test]
async fn events_come_with_their_request_and_only_the_new_ones_come_again() {
    let db = Db::open();
    db.save(seen(NOW - 2 * DAY, "203.0.113.1", None)).await;
    db.save(seen(NOW - 20, "203.0.113.2", Some("/.env"))).await;
    db.save(seen(NOW - 10, "203.0.113.3", None)).await;

    let first = db.store.load_events_async(None, NOW - DAY, 100).await.expect("read");
    let who: Vec<_> = first.events.iter().map(|ev| ev.record.actor.ip().expect("ip")).collect();
    assert_eq!(who, [ip("203.0.113.2"), ip("203.0.113.3")], "oldest first, nothing older than a day");
    assert_eq!(first.events[0].request, Some(SavedRequest { method: Some("GET".to_owned()), path: "/.env".to_owned() }));
    assert_eq!(first.events[1].request, None);
    assert!(!first.more);

    let last = first.events[1].id;
    assert!(db.store.load_events_async(Some(last), NOW - DAY, 100).await.expect("read").events.is_empty());
    // A trip saved late, after the database was busy, is new as well.
    db.save(seen(NOW - 15, "203.0.113.4", None)).await;
    let next = db.store.load_events_async(Some(last), NOW - DAY, 100).await.expect("read");
    assert_eq!(next.events.len(), 1);
    assert_eq!(next.events[0].record.actor.ip(), Some(ip("203.0.113.4")));
}

#[tokio::test]
async fn a_full_window_keeps_the_newest_events_and_says_so() {
    let db = Db::open();
    for n in 1..=5 {
        db.save(seen(NOW - 100 + n, &format!("203.0.113.{n}"), None)).await;
    }
    let read = db.store.load_events_async(None, NOW - DAY, 3).await.expect("read");
    let who: Vec<_> = read.events.iter().map(|ev| ev.record.actor.ip().expect("ip").to_string()).collect();
    assert_eq!(who, ["203.0.113.3", "203.0.113.4", "203.0.113.5"]);
    assert!(read.more);
    assert!(!db.store.load_events_async(None, NOW - DAY, 5).await.expect("read").more, "exactly full is not cut");
}

#[tokio::test]
async fn a_damaged_event_is_counted_and_a_damaged_request_costs_only_the_request() {
    let db = Db::open();
    db.save(seen(NOW - 30, "203.0.113.1", Some("/a"))).await;
    db.save(seen(NOW - 20, "203.0.113.2", Some("/b"))).await;
    db.sql("UPDATE audit_events SET record_json = '{\"broken' WHERE id = 1;
            UPDATE audit_events SET record_json = replace(record_json, '\"path\":\"/b\"', '\"path\":7') WHERE id = 2;");
    let read = db.store.load_events_async(None, NOW - DAY, 100).await.expect("read");
    assert_eq!((read.events.len(), read.unreadable), (1, 1));
    assert_eq!(read.events[0].request, None);
    // The next read must start after the damaged row, not report it for ever.
    assert_eq!(read.last_id, Some(2));
}

#[tokio::test]
async fn the_history_of_an_address_has_its_sessions_and_nobody_else() {
    let db = Db::open();
    let audit = || EnforcementAction::AuditOnly { reason: "seen".to_owned() };
    db.save(seen(NOW - 9 * DAY, "203.0.113.7", Some("/old"))).await;
    db.save(trip(NOW - 5, ActorKey::Session { ip: ip("203.0.113.7"), fingerprint: [9; 16] }, audit(), Some("/session"))).await;
    db.save(seen(NOW - 4, "203.0.113.70", Some("/somebody-else"))).await;
    db.save(trip(NOW - 3, ActorKey::Session { ip: ip("203.0.113.70"), fingerprint: [9; 16] }, audit(), None)).await;
    let paths = |events: &[haldir_storage::SavedEvent]| -> Vec<String> {
        events.iter().filter_map(|ev| ev.request.as_ref().map(|r| r.path.clone())).collect()
    };
    let all = db.store.load_events_of_async(HistoryOf::Address(ip("203.0.113.7")), 100).await.expect("read");
    assert_eq!(paths(&all.events), ["/old", "/session"], "older than a day too, oldest first");
    let one = db.store.load_events_of_async(HistoryOf::Address(ip("203.0.113.7")), 1).await.expect("read");
    assert_eq!((paths(&one.events), one.more), (vec!["/session".to_owned()], true));
}

#[tokio::test]
async fn the_history_of_a_pod_goes_on_after_a_restart() {
    let db = Db::open();
    let pod = |name: &str, pod_ip: Option<&str>| ActorKey::Workload {
        cluster: "c1".to_owned(),
        namespace: "shop".to_owned(),
        pod: name.to_owned(),
        pod_ip: pod_ip.map(ip),
    };
    let audit = || EnforcementAction::AuditOnly { reason: "seen".to_owned() };
    db.save(trip(NOW - 3, pod("web", None), audit(), None)).await;
    db.save(trip(NOW - 2, pod("web", Some("10.0.0.9")), audit(), None)).await;
    db.save(trip(NOW - 1, pod("web-2", None), audit(), None)).await;
    let whose = HistoryOf::Pod { cluster: "c1".to_owned(), namespace: "shop".to_owned(), pod: "web".to_owned() };
    assert_eq!(db.store.load_events_of_async(whose, 100).await.expect("read").events.len(), 2);
}

/// A network is banned because of one of its addresses, and the operator has to see which.
#[tokio::test]
async fn the_history_of_a_banned_network_is_what_led_to_the_ban() {
    let db = Db::open();
    let cidr = "2001:db8:7::/64".parse().expect("cidr");
    let from = ActorKey::Ip(ip("2001:db8:7::1234"));
    db.save(trip(NOW - 50, from, EnforcementAction::DropCidr { cidr, ttl_secs: 3_600 }, Some("/wp-login.php"))).await;
    db.save(seen(NOW - 40, "2001:db8:8::1", Some("/other-network"))).await;
    let read = db.store.load_events_of_async(HistoryOf::Network(cidr), 100).await.expect("read");
    assert_eq!(read.events.len(), 1);
    assert_eq!(read.events[0].record.actor.ip(), Some(ip("2001:db8:7::1234")));
}

#[tokio::test]
async fn bans_that_ended_are_counted_once_and_not_if_renewed() {
    let db = Db::open();
    let ban = |at: u64, last: u8| {
        let ip = ip(&format!("203.0.113.{last}"));
        trip(at, ActorKey::Ip(ip), EnforcementAction::DropIp { ip, ttl_secs: 3_600 }, None)
    };
    let hour = 3_600_000;
    db.save(ban(NOW - 30 * hour, 1)).await; // ended before the visit
    db.save(ban(NOW - 5 * hour, 2)).await; // ended since
    db.save(ban(NOW - 5 * hour, 3)).await;
    db.save(ban(NOW - hour / 2, 3)).await; // banned again, still in force
    db.save(ban(NOW - 6 * hour, 4)).await;
    db.save(ban(NOW - 4 * hour, 4)).await; // two bans of one address
    db.save(seen(NOW - 5 * hour, "203.0.113.5", None)).await; // never banned
    assert_eq!(db.store.count_ended_bans_async(NOW - 9 * hour, NOW).await.expect("count"), 2);
}
