//! What `haldir top` reads to tell the story of an attacker: new events only, the request behind each, and
//! everything known of one address or of a banned network.

use std::net::IpAddr;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState, EnforcementAction,
    EnforcementCommand,
};
use haldir_storage::{HistoryOf, SavedBan, SavedRequest, SqliteStore, TripToSave};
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
        given_keys: Vec::new(),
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

/// The keys lead from whoever uses one to whoever took it.
#[tokio::test]
async fn an_event_says_which_planted_keys_the_visitor_was_given() {
    let db = Db::open();
    let keys = vec![CanaryId(*b"aws\x01\x02\x03\x04\x05"), CanaryId([0xfe; 8]), CanaryId([0; 8])];
    for request in [None, Some("/.env")] {
        db.save(TripToSave { given_keys: keys.clone(), ..seen(NOW - 20, "203.0.113.2", request) }).await;
    }
    db.save(seen(NOW - 10, "203.0.113.3", Some("/"))).await;
    let read = db.store.load_events_async(None, NOW - DAY, 100).await.expect("read").events;
    assert_eq!(read.iter().map(|event| event.given_keys.len()).collect::<Vec<_>>(), [3, 3, 0]);
    assert_eq!(read[0].given_keys, keys);
    assert_eq!((&read[0].request, read[1].request.as_ref().map(|r| r.path.as_str())), (&None, Some("/.env")));
    // What a version without the field reads, after a rollback.
    let old = db.store.list_audit_events(9).expect("an older version reads it");
    assert_eq!(old.len(), 3);
    // Damage costs only the keys, and never the event.
    db.sql("UPDATE audit_events SET record_json = replace(record_json, '\"fefefefefefefefe\"', '7') WHERE id = 2;");
    let read = db.store.load_events_async(None, NOW - DAY, 100).await.expect("read");
    assert_eq!((read.unreadable, read.events[1].given_keys.len()), (0, 0));
    assert!(read.events[1].request.is_some());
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

async fn bans_of(db: &Db, targets: &[&str]) -> Vec<SavedBan> {
    let targets = targets.iter().map(|target| (*target).to_owned()).collect();
    db.store.load_bans_of_async(targets, 100).await.expect("read")
}

/// A network is banned because of one of its addresses, and the operator has to see which.
#[tokio::test]
async fn the_ban_of_a_network_comes_with_what_led_to_it() {
    let db = Db::open();
    let cidr = "2001:db8:7::/64".parse().expect("cidr");
    let from = ActorKey::Ip(ip("2001:db8:7::1234"));
    db.save(trip(NOW - 50, from, EnforcementAction::DropCidr { cidr, ttl_secs: 3_600 }, Some("/wp-login.php"))).await;
    db.save(seen(NOW - 40, "2001:db8:8::1", Some("/other-network"))).await;
    let [ban] = &bans_of(&db, &["2001:db8:7::/64", "2001:db8:8::1"]).await[..] else { panic!("one ban") };
    assert_eq!((ban.at_ms, ban.until_ms), (NOW - 50, NOW - 50 + 3_600_000));
    let event = ban.event.as_ref().expect("the event");
    assert_eq!(event.record.actor.ip(), Some(ip("2001:db8:7::1234")));
    assert_eq!(event.request.as_ref().map(|request| request.path.as_str()), Some("/wp-login.php"));
}

/// All that Haldir ordered for one event, for whomever, and nothing that was lifted since.
#[tokio::test]
async fn the_bans_of_somebody_are_found_whatever_they_look_like() {
    let db = Db::open();
    // An unban also deletes what claims to be from the future, so this needs the real time.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as u64;
    let (from, pod) = (ip("203.0.113.7"), "c1/shop/web");
    let workload = ActorKey::Workload {
        cluster: "c1".to_owned(), namespace: "shop".to_owned(), pod: "web".to_owned(), pod_ip: Some(ip("10.0.0.9")),
    };
    let isolate = EnforcementAction::IsolateWorkload {
        cluster: "c1".to_owned(), namespace: "shop".to_owned(), pod: "web".to_owned(), pod_ip: None,
    };
    let session = ActorKey::Session { ip: from, fingerprint: [9; 16] };
    let pages = |actor: &ActorKey| EnforcementAction::TarpitIp { actor: actor.clone(), ttl_secs: 3_600 };
    db.save(trip(now - 50, ActorKey::Ip(from), EnforcementAction::DropIp { ip: from, ttl_secs: 3_600 }, None)).await;
    db.save(trip(now - 40, session.clone(), pages(&session), None)).await;
    db.save(trip(now - 30, ActorKey::Ip(from), pages(&ActorKey::Ip(from)), None)).await;
    db.save(trip(now - 20, workload.clone(), isolate, None)).await;
    db.save(trip(now - 10, workload.clone(), pages(&workload), None)).await;
    db.save(seen(now - 5, "203.0.113.7", None)).await;
    let times = |bans: Vec<SavedBan>| bans.iter().map(|ban| now - ban.at_ms).collect::<Vec<_>>();
    assert_eq!(times(bans_of(&db, &["203.0.113.7", "203.0.113.0/24"]).await), [50, 40, 30], "oldest first");
    assert_eq!(times(bans_of(&db, &[pod]).await), [20, 10]);
    assert_eq!(times(db.store.load_bans_of_async(vec![pod.to_owned()], 1).await.expect("read")), [10], "the newest");

    db.store.unban_at_async("203.0.113.7/32".parse().expect("net"), now - 35).await.expect("unban");
    assert_eq!(times(bans_of(&db, &["203.0.113.7"]).await), [30]);
}

/// Versions up to 0.3.17 read the clock once for the trip and once for the event.
#[tokio::test]
async fn a_ban_finds_the_nearest_event_of_its_trip() {
    let db = Db::open();
    let from = ip("203.0.113.7");
    db.save(seen(NOW - 300, "203.0.113.7", Some("/earlier"))).await;
    let mut late = trip(NOW, ActorKey::Ip(from), EnforcementAction::DropIp { ip: from, ttl_secs: 60 }, Some("/.env"));
    late.audit.timestamp_ms = NOW - 3;
    db.save(late).await;
    let [ban] = &bans_of(&db, &["203.0.113.7"]).await[..] else { panic!("one ban") };
    let request = ban.event.as_ref().and_then(|event| event.request.as_ref());
    assert_eq!(request.map(|request| request.path.as_str()), Some("/.env"));
}

/// A row whose ban is over is used again. If another node does it, the old trip has nothing to do with it.
#[tokio::test]
async fn the_ban_of_another_node_does_not_borrow_an_event() {
    let db = Db::open();
    let from = ip("203.0.113.7");
    let action = EnforcementAction::DropIp { ip: from, ttl_secs: 3_600 };
    let first = trip(NOW - DAY, ActorKey::Ip(from), action, Some("/.env"));
    let again = EnforcementCommand { created_at_ms: NOW - 10, ..first.cmds[0].clone() };
    db.save(first).await;
    assert!(bans_of(&db, &["203.0.113.7"]).await[0].event.is_some());
    let audit = seen(NOW - 10, "203.0.113.7", None).audit;
    db.store.record_peer_sync_durable_async(&again, &audit).await.expect("save");
    let [ban] = &bans_of(&db, &["203.0.113.7"]).await[..] else { panic!("one ban") };
    assert_eq!((ban.at_ms, &ban.event), (NOW - 10, &None));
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
    // Fake pages first, as a session, then banned: one address, and still in force.
    let from = ip("203.0.113.6");
    let session = ActorKey::Session { ip: from, fingerprint: [1; 16] };
    for actor in [session, ActorKey::Ip(from)] {
        let pages = EnforcementAction::TarpitIp { actor: actor.clone(), ttl_secs: 1_800 };
        db.save(trip(NOW - 2 * hour, actor, pages, None)).await;
    }
    db.save(ban(NOW - hour / 2, 6)).await;
    assert_eq!(db.store.count_ended_bans_async(NOW - 9 * hour, NOW).await.expect("count"), 2);
}
