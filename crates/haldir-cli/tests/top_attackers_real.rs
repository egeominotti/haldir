#![deny(unsafe_code)]
//! Who touched a trap and what happened then, read from a real database.

mod top_support;

use haldir_cli::top::attackers::{Attacker, LetGo, Who};
use haldir_cli::top::bans::BanIndex;
use haldir_cli::top::story::{MAX_STORY_EVENTS, Story, Subject};
use haldir_cli::top::teller::read_story;
use haldir_cli::top::visits::{SinceVisit, last_visit, save_visit};
use haldir_cli::top::window::{EventWindow, WINDOW_MS};
use haldir_cli::top::wording::Proof;
use haldir_core::{ActorKey, CanaryKind, EnforcementAction};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use top_support::*;

/// Noon, so that times a few hours apart are on the same day.
const NOW: u64 = 1_800_014_400_000;
const MINUTE: u64 = 60_000;

struct Db {
    _dir: TempDir,
    store: SqliteStore,
}

fn db() -> Db {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    Db { _dir: dir, store }
}

async fn attackers(db: &Db) -> Vec<Attacker> {
    EventWindow::default().read(&db.store, NOW).await.expect("read").attackers.to_vec()
}

fn who(address: &str) -> Who {
    Who::Address(ip(address))
}

async fn story(db: &Db, subject: Subject) -> Story {
    read_story(Some(&db.store), &subject).await.expect("story")
}

fn alone(address: &str) -> Subject {
    Subject::Attacker(who(address), Vec::new())
}

fn session(address: &str, n: u8) -> ActorKey {
    ActorKey::Session { ip: ip(address), fingerprint: [n; 16] }
}

#[tokio::test]
async fn one_attacker_is_one_row_whatever_the_number_of_events_and_sessions() {
    let db = db();
    trip(NOW - 9 * MINUTE, "203.0.113.7", "semantic_canary_tripped").save(&db.store).await;
    for n in 0..5u8 {
        let mut one = trip(NOW - 8 * MINUTE + u64::from(n), "203.0.113.7", "exploit_trap:secret_file_probe").on("/.env");
        one.actor = session("203.0.113.7", n);
        one.save(&db.store).await;
    }
    trip(NOW - MINUTE, "198.51.100.4", "zero_rule_waf:syntactic_xss:a:b").save(&db.store).await;

    let rows = attackers(&db).await;
    let seen: Vec<_> = rows.iter().map(|row| (row.who.to_string(), row.contacts, row.what.as_str())).collect();
    assert_eq!(seen, [
        ("198.51.100.4".to_owned(), 1, "script injection (XSS)"),
        ("203.0.113.7".to_owned(), 6, "hidden link, then /.env"),
    ]);
}

/// The strongest sign of one attacker behind several addresses.
#[tokio::test]
async fn who_took_a_key_and_who_used_it_are_one_row() {
    let db = db();
    trip(NOW - 3 * MINUTE, "198.51.100.11", "exploit_trap:secret_file_probe").on("/.env").giving(&[2, 3, 4]).save(&db.store).await;
    trip(NOW - 2 * MINUTE, "203.0.113.22", "shadow_hard_canary").canary(3, CanaryKind::ApiKey).save(&db.store).await;
    trip(NOW - MINUTE, "192.0.2.1", "decoy_probe").canary(4, CanaryKind::Route).save(&db.store).await;
    let rows = attackers(&db).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((&rows[1].who, &rows[1].others), (&who("203.0.113.22"), &vec![who("198.51.100.11")]));
    assert_eq!(rows[1].contacts, 2);

    let told = story(&db, Subject::Attacker(rows[1].who.clone(), rows[1].others.clone())).await;
    let steps: Vec<_> = told.steps.iter().map(|step| step.text.as_str()).collect();
    assert!(steps[0].starts_with("198.51.100.11 ") && steps[1].starts_with("203.0.113.22 "), "{steps:?}");
    let [key] = &told.passed[..] else { panic!("one key: {:?}", told.passed) };
    assert_eq!((key.taken_by, key.used_by, key.what), (ip("198.51.100.11"), ip("203.0.113.22"), "API key"));
    assert_eq!((key.taken_ms, key.used_ms), (NOW - 3 * MINUTE, NOW - 2 * MINUTE));
}

/// They may have found it in the same published file.
#[tokio::test]
async fn a_key_that_was_planted_for_everybody_joins_nobody() {
    let db = db();
    for address in ["198.51.100.11", "203.0.113.22"] {
        trip(NOW - MINUTE, address, "hard_canary_tripped").canary(3, CanaryKind::BearerToken).save(&db.store).await;
    }
    let rows = attackers(&db).await;
    assert!(rows.len() == 2 && rows.iter().all(|row| row.others.is_empty()), "{rows:?}");
}

/// Keys are sold and used much later.
#[tokio::test]
async fn a_key_that_was_taken_last_week_still_names_its_taker() {
    let db = db();
    let taken = NOW - 7 * 24 * 60 * MINUTE;
    trip(taken, "198.51.100.11", "decoy_read:env").on("/actuator/env").giving(&[3]).save(&db.store).await;
    // Reading again does not change who had it first, and neither does a visitor who writes its number into a path.
    trip(taken + MINUTE, "198.51.100.11", "decoy_read:env").giving(&[3]).save(&db.store).await;
    trip(taken - MINUTE, "192.0.2.9", "decoy_read:env").on("/\"0303030303030303\"").giving(&[9]).save(&db.store).await;
    let mut hidden = trip(taken - MINUTE, "10.0.0.1", "unnamed_client_of_proxy_decoy_read:env").giving(&[3]);
    hidden.decision = "audit_only".to_owned();
    hidden.save(&db.store).await;
    for (ago, who) in [(9, "203.0.113.22"), (5, "192.0.2.1")] {
        trip(NOW - ago * MINUTE, who, "hard_canary_tripped").canary(3, CanaryKind::AwsAccessKey).save(&db.store).await;
    }
    let rows = attackers(&db).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((&rows[0].who, &rows[0].others), (&who("192.0.2.1"), &vec![who("198.51.100.11"), who("203.0.113.22")]));
    let told = story(&db, Subject::Attacker(rows[0].who.clone(), rows[0].others.clone())).await;
    assert_eq!(told.passed.iter().map(|key| (key.taken_ms, key.used_by)).collect::<Vec<_>>(), [(taken, ip("203.0.113.22")), (taken, ip("192.0.2.1"))]);
}

/// Somebody who is banned already, and who gets a new address for that, is found by the use as well.
#[tokio::test]
async fn a_key_used_by_a_banned_address_joins_too_and_ones_own_key_joins_nobody() {
    let db = db();
    trip(NOW - 9 * MINUTE, "198.51.100.11", "exploit_trap:secret_file_probe").giving(&[3]).save(&db.store).await;
    trip(NOW - 8 * MINUTE, "198.51.100.11", "planted_key_used_while_banned").canary(3, CanaryKind::BearerToken).save(&db.store).await;
    assert!(attackers(&db).await[0].others.is_empty());
    trip(NOW - 7 * MINUTE, "203.0.113.22", "planted_key_used_while_banned").canary(3, CanaryKind::BearerToken).save(&db.store).await;
    let rows = attackers(&db).await;
    assert_eq!((rows.len(), &rows[0].who, &rows[0].others), (1, &who("203.0.113.22"), &vec![who("198.51.100.11")]));
    assert_eq!(rows[0].what, "secret file, then fake access token");
}

/// Only somebody else who uses the key says something, and the first time they do. A proxy that names no visitor stands for many,
/// and an event that a decoy was read or taken names a key without its use.
#[tokio::test]
async fn a_story_names_each_key_that_changed_hands_once() {
    let db = db();
    let used = |ago, by, reason: &str| trip(NOW - ago * MINUTE, by, reason).canary(3, CanaryKind::BearerToken);
    trip(NOW - 9 * MINUTE, "198.51.100.11", "exploit_trap:secret_file_probe").giving(&[3]).save(&db.store).await;
    used(8, "198.51.100.11", "planted_key_used_while_banned").save(&db.store).await;
    for ago in [7, 5, 3] { used(ago, "203.0.113.22", "planted_key_used_while_banned").save(&db.store).await; }
    used(6, "192.0.2.50", "sealed_archive_taken").save(&db.store).await;
    used(4, "10.0.0.1", "unnamed_client_of_proxy_hard_canary_tripped").decided("audit_only").save(&db.store).await;
    let rows = attackers(&db).await;
    let row = rows.iter().find(|row| row.who == who("203.0.113.22")).expect("who used it");
    assert_eq!(row.others, [who("198.51.100.11")], "{rows:?}");
    let told = story(&db, Subject::Attacker(row.who.clone(), row.others.clone())).await;
    let passed: Vec<_> = told.passed.iter().map(|key| (key.taken_by, key.used_by, key.used_ms)).collect();
    assert_eq!(passed, [(ip("198.51.100.11"), ip("203.0.113.22"), NOW - 7 * MINUTE)]);
}

#[tokio::test]
async fn a_taker_who_is_saved_after_the_use_is_found_with_the_next_read() {
    let db = db();
    let mut window = EventWindow::default();
    trip(NOW - 2, "203.0.113.22", "hard_canary_tripped").canary(3, CanaryKind::ApiKey).save(&db.store).await;
    assert!(window.read(&db.store, NOW).await.expect("read").attackers[0].others.is_empty());
    trip(NOW - 5, "198.51.100.11", "exploit_trap:secret_file_probe").giving(&[3]).save(&db.store).await;
    assert_eq!(window.read(&db.store, NOW + 1).await.expect("read").attackers[0].others.len(), 1);
}

/// Two strangers who only ask for the same trap page share nothing.
#[tokio::test]
async fn the_same_trap_page_does_not_join_strangers() {
    let db = db();
    for address in ["198.51.100.11", "203.0.113.22"] {
        trip(NOW - MINUTE, address, "hard_canary_tripped").on("/backup.zip").save(&db.store).await;
    }
    assert_eq!(attackers(&db).await.len(), 2);
}

#[tokio::test]
async fn copies_from_other_nodes_and_bans_of_operators_are_no_attackers() {
    let db = db();
    let mut copy = trip(NOW - 2, "203.0.113.7", "peer_sync:node-b");
    copy.decision = "peer_synced".to_owned();
    copy.save(&db.store).await;
    trip(NOW - 1, "203.0.113.8", "operator_ban_cidr:api").save(&db.store).await;
    assert_eq!(attackers(&db).await, []);
}

#[tokio::test]
async fn shadow_mode_and_the_allowlist_are_told_apart_from_a_ban() {
    let db = db();
    let mut watched = trip(NOW - 2, "203.0.113.7", "shadow_decoy_probe");
    watched.shadow = true;
    watched.save(&db.store).await;
    trip(NOW - 1, "203.0.113.8", "allowlisted_decoy_probe").save(&db.store).await;
    let let_go: Vec<_> = attackers(&db).await.iter().map(|row| row.let_go).collect();
    assert_eq!(let_go, [Some(LetGo::Allowlisted), Some(LetGo::WatchingOnly)]);
}

#[tokio::test]
async fn the_story_names_the_request_that_led_to_the_ban() {
    let db = db();
    trip(NOW - 5 * MINUTE, "203.0.113.7", "semantic_canary_tripped").on("/assets/v2/x").save(&db.store).await;
    trip(NOW - 4 * MINUTE, "203.0.113.7", "exploit_trap:secret_file_probe").on("/.env").banning(3_600).save(&db.store).await;
    // Later contacts without a new ban are not the reason for it.
    trip(NOW - 3 * MINUTE, "203.0.113.7", "decoy_probe").on("/wp-login.php").save(&db.store).await;

    let told = story(&db, alone("203.0.113.7")).await;
    let [ban] = &told.bans[..] else { panic!("one ban: {:?}", told.bans) };
    let why = ban.why.as_ref().expect("a reason");
    assert_eq!((why.request.as_deref(), why.code.as_str()), (Some("GET /.env"), "exploit_trap:secret_file_probe"));
    assert_eq!((why.at_ms, &why.proof), (NOW - 4 * MINUTE, &Proof::Pattern));
    let steps: Vec<_> = told.steps.iter().map(|step| (step.by_haldir, step.text.as_str())).collect();
    assert_eq!(steps, [
        (false, "opened a hidden link that no page shows to people"),
        (false, "asked for /.env, where secrets are kept, and got a decoy"),
        (true, "banned for 1 h"),
        (false, "asked for a decoy page on /wp-login.php"),
    ]);
}

#[tokio::test]
async fn equal_steps_are_one_step_with_a_count_and_a_renewed_ban_is_no_new_step() {
    let db = db();
    for n in 0..40 {
        trip(NOW - 40 * 1_000 + n * 1_000, "203.0.113.7", "decoy_probe").on("/a").banning(3_600).save(&db.store).await;
    }
    let told = story(&db, alone("203.0.113.7")).await;
    assert_eq!(told.contacts, 40);
    assert_eq!(told.steps.iter().filter(|step| step.by_haldir).count(), 1, "{:?}", told.steps);
    assert!(told.steps.len() <= 3, "{:?}", told.steps);
    assert_eq!(told.steps.iter().filter(|step| !step.by_haldir).map(|step| step.times).sum::<usize>(), 40);
}

/// Rows of older versions have no request.
#[tokio::test]
async fn an_event_without_a_request_says_so() {
    let db = db();
    trip(NOW - 1, "203.0.113.7", "hard_canary_tripped").banning(60).save(&db.store).await;
    assert_eq!(story(&db, alone("203.0.113.7")).await.last.expect("event").request, None);
}

#[tokio::test]
async fn a_banned_network_tells_who_caused_the_ban() {
    let db = db();
    let cidr = "203.0.113.0/24".parse().expect("net");
    trip(NOW - 2, "203.0.113.7", "scanner_heuristic_drop")
        .doing(EnforcementAction::DropCidr { cidr, ttl_secs: 600 })
        .save(&db.store)
        .await;
    trip(NOW - 1, "203.0.113.99", "decoy_probe").save(&db.store).await;
    let told = story(&db, Subject::Network(cidr)).await;
    assert_eq!(told.contacts, 1, "{:?}", told.steps);
    assert!(told.steps[0].text.starts_with("203.0.113.7 "), "{:?}", told.steps);
}

#[tokio::test]
async fn a_ban_without_events_says_where_it_may_come_from() {
    let db = db();
    let why = read_story(Some(&db.store), &alone("203.0.113.7")).await.expect_err("no story");
    assert!(why.contains("another node"), "{why}");
    let why = read_story(None, &alone("203.0.113.7")).await.expect_err("no database");
    assert!(why.contains("No database"), "{why}");
}

#[tokio::test]
async fn a_very_long_story_is_cut_and_says_so() {
    let db = db();
    let total = MAX_STORY_EVENTS as u64 + 5;
    for n in 0..total {
        trip(NOW - total + n, "203.0.113.7", "decoy_probe").on(&format!("/{n}")).save(&db.store).await;
    }
    let told = story(&db, alone("203.0.113.7")).await;
    assert!(told.more);
    assert_eq!(told.contacts, MAX_STORY_EVENTS);
}

#[tokio::test]
async fn the_window_adds_new_events_forgets_old_ones_and_says_when_it_is_full() {
    let db = db();
    trip(NOW - WINDOW_MS - 1, "192.0.2.1", "decoy_probe").save(&db.store).await;
    trip(NOW - WINDOW_MS + MINUTE, "192.0.2.2", "decoy_probe").save(&db.store).await;
    let mut window = EventWindow::with_limit(3);
    let names = |read: &haldir_cli::top::window::WindowRead| -> Vec<String> {
        read.attackers.iter().map(|row| row.who.to_string()).collect()
    };
    let first = window.read(&db.store, NOW).await.expect("read");
    assert_eq!(names(&first), ["192.0.2.2"], "older than a day");
    let same = window.read(&db.store, NOW + 1).await.expect("read");
    assert!(std::sync::Arc::ptr_eq(&first.attackers, &same.attackers), "nothing new, nothing to do");

    trip(NOW, "192.0.2.3", "decoy_probe").save(&db.store).await;
    let later = window.read(&db.store, NOW + 2 * MINUTE).await.expect("read");
    assert_eq!((names(&later), later.starts_ms), (vec!["192.0.2.3".to_owned()], None));

    for n in 4..8 {
        trip(NOW + n, &format!("192.0.2.{n}"), "decoy_probe").save(&db.store).await;
    }
    let full = window.read(&db.store, NOW + 2 * MINUTE).await.expect("read");
    assert_eq!((names(&full).len(), full.starts_ms), (3, Some(NOW + 5)));
    let fresh = EventWindow::with_limit(3).read(&db.store, NOW + 2 * MINUTE).await.expect("read");
    assert_eq!((names(&fresh).len(), fresh.starts_ms), (3, Some(NOW + 5)), "full from the first read on");
}

#[test]
fn an_address_is_banned_with_its_network_too() {
    let now = now_ms();
    let index = BanIndex::new(&[ban("drop_ip", "203.0.113.7"), ban("tarpit_cidr", "2001:db8:1::/48"), ban("drop_cidr", "10.1.0.0/16")]);
    assert!(index.own(&who("203.0.113.7"), now).is_some());
    assert!(index.on(&who("203.0.113.8"), now).is_none());
    assert!(index.on(&who("2001:db8:1::9"), now).is_some_and(|hold| hold.tarpit));
    assert_eq!(index.around(ip("10.1.2.3"), now).map(|(net, _)| net.to_string()).as_deref(), Some("10.1.0.0/16"));
    assert!(index.on(&who("10.1.2.3"), now + 3_600_000).is_none(), "a ban that has ended is no ban");
}

/// One address can have a ban of its own and one for each session.
#[test]
fn the_ban_that_lasts_longest_counts() {
    let mut short = ban("tarpit_ip", "203.0.113.7 (session:85142c)");
    short.expires_at_ms = now_ms() + 60_000;
    let forever = haldir_cli::top::BanRow { expires_at_ms: 0, ..ban("drop_ip", "203.0.113.7") };
    for rows in [[short.clone(), forever.clone()], [forever, short]] {
        let hold = BanIndex::new(&rows).own(&who("203.0.113.7"), now_ms()).expect("banned");
        assert_eq!((hold.until_ms, hold.tarpit), (0, false));
    }
}

#[test]
fn the_last_visit_is_remembered_for_each_daemon() {
    let dir = TempDir::new().expect("tempdir");
    let state = dir.path().join("state/haldir");
    assert_eq!(last_visit(&state, "a"), None);
    save_visit(&state, "a", 5).expect("save");
    save_visit(&state, "b", 7).expect("save");
    save_visit(&state, "a", 9).expect("save");
    assert_eq!((last_visit(&state, "a"), last_visit(&state, "b")), (Some(9), Some(7)));
    std::fs::write(state.join("top-visits.json"), "{ broken").expect("write");
    assert_eq!(last_visit(&state, "a"), None, "a damaged file is a first visit");
    save_visit(&state, "a", 11).expect("save again");
    assert_eq!(last_visit(&state, "a"), Some(11));
}

#[cfg(unix)]
#[test]
fn the_visit_is_private_and_never_written_through_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, "precious").expect("victim");
    std::os::unix::fs::symlink(&victim, dir.path().join("top-visits.json")).expect("link");
    save_visit(dir.path(), "a", 5).expect("save");
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "precious");
    let mode = std::fs::symlink_metadata(dir.path().join("top-visits.json")).expect("file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn the_visit_line_counts_only_what_is_new() {
    let row = |last_ms| Attacker {
        who: who("203.0.113.7"),
        others: Vec::new(),
        contacts: 1,
        first_ms: 0,
        last_ms,
        what: String::new(),
        let_go: None,
    };
    let rows = [row(NOW - MINUTE), row(NOW - 20 * MINUTE)];
    let since = |ago, ended| SinceVisit { last_ms: Some(NOW - ago), opened_ms: NOW, ended };
    assert_eq!(since(10 * MINUTE, Some(2)).text(&rows), "Since your last visit (10 min ago): 1 attacker, 2 bans ended");
    assert_eq!(since(0, None).text(&rows), "Since your last visit (0 s ago): no attackers");
    let long = since(3 * WINDOW_MS, Some(1)).text(&rows);
    assert!(long.contains("In the last 24 h: 2 attackers; since then 1 ban ended"), "{long}");
}

/// The tools of a developer ask for the source map of a script, and a monitor for `/openapi.json`. That is no attack.
#[tokio::test]
async fn who_only_read_a_decoy_is_no_attacker_until_the_key_is_used() {
    let db = db();
    trip(NOW - 9 * MINUTE, "198.51.100.11", "decoy_read:sourcemap").decided("decoy_served").on("/assets/app.js.map").giving(&[3]).save(&db.store).await;
    trip(NOW - 8 * MINUTE, "198.51.100.12", "decoy_read:openapi").decided("decoy_served").on("/openapi.json").giving(&[4]).save(&db.store).await;
    trip(NOW - 7 * MINUTE, "198.51.100.12", "exploit_trap:secret_file_probe").on("/.env").giving(&[4]).save(&db.store).await;
    let rows = attackers(&db).await;
    assert_eq!(rows.iter().map(|row| (&row.who, row.contacts)).collect::<Vec<_>>(), [(&who("198.51.100.12"), 2)]);
    trip(NOW - MINUTE, "203.0.113.22", "hard_canary_tripped").canary(3, CanaryKind::ApiKey).save(&db.store).await;
    let rows = attackers(&db).await;
    assert_eq!((rows.len(), &rows[0].others), (2, &vec![who("198.51.100.11")]), "{rows:?}");
}

/// Only the event that is saved says when a key was taken, and it can be a later one. Nobody uses a key before it is taken.
#[tokio::test]
async fn no_key_is_taken_after_its_use() {
    let db = db();
    trip(NOW - 5 * MINUTE, "203.0.113.22", "hard_canary_tripped").canary(3, CanaryKind::ApiKey).save(&db.store).await;
    trip(NOW - MINUTE, "198.51.100.11", "exploit_trap:secret_file_probe").on("/.env").giving(&[3]).save(&db.store).await;
    let rows = attackers(&db).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let told = story(&db, Subject::Attacker(rows[0].who.clone(), rows[0].others.clone())).await;
    assert_eq!(told.passed.iter().map(|key| (key.taken_ms, key.used_ms)).collect::<Vec<_>>(), [(NOW - 5 * MINUTE, NOW - 5 * MINUTE)]);
}
