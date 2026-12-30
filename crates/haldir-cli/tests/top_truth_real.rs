#![deny(unsafe_code)]
//! `haldir top` says nothing that is not so: about whom a ban is, why it is there, and whether Haldir
//! blocks at all.

mod top_support;

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crossterm::event::KeyCode;
use haldir_cli::top::attackers::Who;
use haldir_cli::top::health::Database;
use haldir_cli::top::story::Subject;
use haldir_cli::top::teller::read_story;
use haldir_cli::top::visits::{last_visit, save_visit};
use haldir_cli::top::window::{EventWindow, WINDOW_MS};
use haldir_cli::top::{KeyOutcome, TuiState};
use haldir_core::{ActorKey, CanaryKind, EnforcementAction};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use top_support::*;

const MINUTE: u64 = 60_000;
const KEY: &str = "hard_canary_tripped";

fn open() -> (TempDir, SqliteStore) {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    (dir, store)
}

fn shown(state: &mut TuiState) -> String {
    text(&draw(state, 100, 40))
}

// --- Whether Haldir blocks ------------------------------------------------------------------

/// `shadow_mode` stops new bans, and the ones in force go on.
#[test]
fn watching_only_does_not_hide_the_bans_that_go_on() {
    let mut state = live_state();
    state.watching_only = Some(true);
    state.apply_bans(vec![ban("drop_ip", "203.0.113.7"), ban("revoke_credential", "canary:0102")], true);
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("WATCHING ONLY") && !frame.contains("Nobody is blocked"), "{frame}");
    assert!(frame.contains("Nobody new is blocked, but 1 ban and 1 revoked key go on"), "{frame}");
}

/// What Haldir itself advises to let everybody in: the bans stay, and count for nobody.
#[tokio::test]
async fn bans_that_the_allowlist_overrules_block_nobody() {
    let end = now_ms() + 25 * MINUTE + 30_000;
    let body = serde_json::json!({ "bans": [
        { "kind": "ip", "target": "203.0.113.7", "verdict": "drop", "expires_at_ms": end, "allowlisted": true },
        { "kind": "cidr", "target": "198.51.100.0/24", "verdict": "drop", "expires_at_ms": end, "allowlisted": true },
        { "kind": "credential", "target": "04".repeat(32), "verdict": "drop", "expires_at_ms": end, "allowlisted": true },
    ]});
    let app = axum::Router::new().route("/_haldir/admin/bans", axum::routing::get(move || async move { axum::Json(body) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let bans = haldir_cli::top::actions::poll_live_bans(&url, now_ms()).await.expect("bans");
    let mut state = live_state();
    state.watching_only = Some(true);
    state.apply_bans(bans, true);
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("Nobody is blocked."), "{frame}");
    press(&mut state, KeyCode::Char('b'));
    let frame = shown(&mut state);
    assert_eq!(frame.matches("let in by your allowlist").count(), 3, "{frame}");
    assert!(frame.contains("3 bans, 3 overruled by your allowlist") && !frame.contains("in force"), "{frame}");
    let KeyOutcome::ReadStory(subject) = press(&mut state, KeyCode::Enter) else { panic!("no story") };
    state.apply_story(&subject, Err(String::new()));
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("let in by your allowlist; without it banned until"), "{frame}");
    press(&mut state, KeyCode::Char('u'));
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("Lift the ban on 203.0.113.7? Your allowlist lets it in already"), "{frame}");
    assert!(!frame.contains("at once"), "{frame}");
}

/// The list of bans names the network. Only the last contact tells that this address is let in.
#[tokio::test]
async fn an_allowlisted_address_in_a_banned_network_is_not_banned() {
    let (_dir, store) = open();
    trip(now_ms() - MINUTE, "198.51.100.4", "allowlisted_decoy_probe").on("/shop").save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    state.apply_bans(vec![ban("drop_cidr", "198.51.100.0/24")], true);
    let frame = shown(&mut state);
    assert!(frame.contains("on the allowlist") && !frame.contains("banned,"), "{frame}");
}

#[test]
fn every_screen_names_the_mode_that_the_daemon_is_in() {
    for (file, watching_only, mode) in [
        ("inline (shadow)", Some(false), "inline"),
        ("inline", Some(true), "inline (shadow)"),
        ("inline (shadow)", Some(true), "inline (shadow)"),
        ("inline", None, "inline"),
    ] {
        let mut state = live_state();
        (state.mode_label, state.watching_only) = (file.to_owned(), watching_only);
        press(&mut state, KeyCode::Char('t'));
        let mut all = String::new();
        for _ in 0..6 {
            all.push_str(&shown(&mut state));
            press(&mut state, KeyCode::PageDown);
        }
        let line = all.lines().find(|line| line.trim_start().starts_with("mode")).expect("the mode").trim_end().to_owned();
        assert!(line.ends_with(&format!(" {mode}")), "file {file}, daemon {watching_only:?}: {line}");
        let dir = TempDir::new().expect("tempdir");
        let path = haldir_cli::top::export_snapshot_json(&state, dir.path()).expect("export");
        let json: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
        assert_eq!(json["mode"], mode, "file {file}, daemon {watching_only:?}");
    }
}

#[test]
fn the_advice_names_an_option_that_exists() {
    let mut state = live_state();
    state.database = Database::Unknown;
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("--sqlite-path"), "{frame}");
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr")
}

/// The file can say something else than the daemon does, until it is reloaded.
#[cfg(unix)]
#[tokio::test]
async fn the_daemon_says_itself_whether_it_only_watches() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = dir.path().join("haldir.toml");
    let admin = free_addr();
    let write = |shadow: bool| {
        let config = format!(
            "mode = \"forward_auth\"\nshadow_mode = {shadow}\n[http]\nlisten_addr = \"127.0.0.1:0\"\n\
             admin_listen_addr = \"{admin}\"\ncheck_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n\
             [storage]\nsqlite_path = \"{}/haldir.db\"\n",
            dir.path().display()
        );
        std::fs::write(&cfg, config).expect("config");
    };
    write(true);
    let daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_haldir"))
            .args(["run", "--config"])
            .arg(&cfg)
            .env("HALDIR_CANARY_SECRET", "11".repeat(32))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("run"),
    );
    let says = async |wanted: &str| {
        let started = Instant::now();
        loop {
            let answer = reqwest::get(format!("http://{admin}/metrics")).await;
            let metrics = match answer {
                Ok(answer) => answer.text().await.unwrap_or_default(),
                Err(err) => err.to_string(),
            };
            if metrics.lines().any(|line| line == wanted) {
                return;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "no `{wanted}` in:\n{metrics}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    says("haldir_shadow_mode 1").await;
    write(false);
    let sent = Command::new("kill").args(["-HUP", &daemon.0.id().to_string()]).status().expect("kill");
    assert!(sent.success());
    says("haldir_shadow_mode 0").await;
}

// --- Whom a ban is about, and why -----------------------------------------------------------

/// The operator lifted the ban and put the customer on the allowlist: the old ban explains nothing.
#[tokio::test]
async fn a_ban_that_was_lifted_is_not_the_reason_for_anything() {
    let (_dir, store) = open();
    let t = now_ms();
    trip(t - 120 * MINUTE, "203.0.113.7", "exploit_trap:secret_file_probe").on("/.env").banning(86_400).save(&store).await;
    store.unban_ip_async(ip("203.0.113.7")).await.expect("unban");
    trip(t - MINUTE, "203.0.113.7", "allowlisted_decoy_probe").on("/shop").save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    state.apply_bans(Vec::new(), true);
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("LAST ") && frame.contains("the address is on your allowlist"), "{frame}");
    assert!(!frame.contains("WHY ") && frame.contains("GET /shop"), "{frame}");
    assert!(frame.contains("banned for 24 h") || frame.contains("banned for 1 d"), "it stays in the story:\n{frame}");
}

/// Two addresses of one attacker were banned at different times.
#[tokio::test]
async fn a_story_never_shows_the_ban_of_another_address() {
    let (_dir, store) = open();
    let t = now_ms();
    trip(t - 51 * MINUTE, "198.51.100.11", "decoy_read:env").giving(&[3]).save(&store).await;
    for (ago, who) in [(50, "198.51.100.11"), (20, "203.0.113.22")] {
        trip(t - ago * MINUTE, who, KEY).canary(3, CanaryKind::ApiKey).on("/api").banning(3_600).save(&store).await;
    }
    // The first one was seen last, so the row is its own.
    trip(t - MINUTE, "198.51.100.11", "decoy_probe").on("/a").save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("198.51.100.11 · banned from") && frame.contains("(9 min left)"), "{frame}");
    assert!(frame.contains("WHY       198.51.100.11 used a fake API key"), "{frame}");
    let bans = frame.matches("banned for 1 h").count();
    assert_eq!(bans, 2, "each address has a step of its own:\n{frame}");
}

/// Up to version 0.3.18 the fake API gave every reader the same key.
#[tokio::test]
async fn readers_of_the_same_decoy_are_not_one_attacker() {
    let (_dir, store) = open();
    let t = now_ms();
    for n in 1..=5 {
        let reader = format!("192.0.2.{n}");
        trip(t - n * MINUTE, &reader, "internal_api:/admin/api/users").canary(3, CanaryKind::ApiKey).save(&store).await;
        let reader = format!("192.0.2.{}", 100 + n);
        trip(t - n * MINUTE, &reader, "decoy_service:redis:AUTH").canary(3, CanaryKind::AwsAccessKey).save(&store).await;
    }
    for (n, who) in ["198.51.100.11", "203.0.113.22"].into_iter().enumerate() {
        trip(t - n as u64, who, KEY).canary(3, CanaryKind::ApiKey).save(&store).await;
    }
    let rows = EventWindow::default().read(&store, t).await.expect("read").attackers;
    assert!(rows.len() == 12 && rows.iter().all(|row| row.others.is_empty()), "ten readers, and two who used the key: {rows:?}");
}

/// Another system reported two keys without saying who used them. It is no attacker, and neither is a proxy
/// that hides who came through it.
#[tokio::test]
async fn who_only_passes_a_key_on_joins_nobody() {
    let (_dir, store) = open();
    let t = now_ms();
    // Both keys had been given to the first one who used them.
    for (key, who) in [(1, "192.0.2.1"), (2, "192.0.2.2")] {
        trip(t - 20 * MINUTE, who, "exploit_trap:secret_file_probe").giving(&[key]).save(&store).await;
    }
    let source = || ActorKey::Workload {
        cluster: "external".to_owned(), namespace: "ingest".to_owned(), pod: "vault".to_owned(), pod_ip: None,
    };
    let hidden = "unnamed_client_of_proxy_hard_canary_tripped";
    for (ago, key, first, second) in [(9, 1, "192.0.2.1", true), (7, 2, "192.0.2.2", false)] {
        let used = |ago: u64, from: &str, code: &str| trip(t - ago * MINUTE, from, code).canary(key, CanaryKind::ApiKey);
        used(ago, first, KEY).save(&store).await;
        used(ago - 1, "10.0.0.1", hidden).save(&store).await;
        let mut report = used(ago - 1, "10.0.0.2", "external_canary_ingest:vault").by(source());
        report.at += u64::from(second);
        report.save(&store).await;
    }
    let rows = EventWindow::default().read(&store, t).await.expect("read").attackers;
    assert!(rows.iter().all(|row| row.others.is_empty()), "{rows:?}");
    assert_eq!(rows.len(), 4, "{rows:?}");
}

/// A program in a pod talked to an address, which was banned for it.
#[tokio::test]
async fn a_ban_from_the_kernel_is_explained_by_the_event_of_the_pod() {
    let (_dir, store) = open();
    let t = now_ms();
    let mut event = trip(t - 5 * MINUTE, "198.51.100.9", "kernel_canary_tripped").banning(3_600);
    event.actor = ActorKey::Workload {
        cluster: "prod".to_owned(), namespace: "shop".to_owned(), pod: "web-1".to_owned(), pod_ip: None,
    };
    event.save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    for (view, title) in [("", "prod/shop/web-1 · not banned"), ("b", "198.51.100.9 · banned from")] {
        view.chars().for_each(|key| drop(press(&mut state, KeyCode::Char(key))));
        open_story(&mut state, &store, KeyCode::Enter).await;
        let frame = shown(&mut state);
        assert!(frame.contains(title), "{frame}");
        assert!(frame.contains("ran a program that touched a file under watch"), "{frame}");
        assert!(frame.contains("198.51.100.9 banned for 1 h"), "the step names who was banned:\n{frame}");
        press(&mut state, KeyCode::Esc);
    }
}

/// The operator lifted the ban for `/.env`. Later a pod talked to the address, and the kernel banned it.
#[tokio::test]
async fn a_new_ban_is_not_explained_by_the_one_that_was_lifted() {
    let (_dir, store) = open();
    let (t, who) = (now_ms(), "198.51.100.9");
    trip(t - 110 * MINUTE, who, "exploit_trap:secret_file_probe").on("/.env").banning(14_400).save(&store).await;
    store.unban_at_async("198.51.100.9/32".parse().expect("net"), t - 60 * MINUTE).await.expect("unban");
    let mut state = live_state();
    load(&mut state, &store).await;
    // First a ban that nothing in the database explains.
    state.apply_bans(vec![ban("drop_ip", who)], true);
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("WHY No saved event explains this ban") && frame.contains("LAST asked for /.env"), "{frame}");
    press(&mut state, KeyCode::Esc);

    let pod = ActorKey::Workload {
        cluster: "prod".to_owned(), namespace: "shop".to_owned(), pod: "web-1".to_owned(), pod_ip: None,
    };
    trip(t - 10 * MINUTE, who, "kernel_canary_tripped").banning(3_600).by(pod).save(&store).await;
    load(&mut state, &store).await;
    press(&mut state, KeyCode::Char('b'));
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("WHY prod/shop/web-1 ran a program") && frame.contains("banned from"), "{frame}");
}

/// Three browsers of one IPv6 network were sent to fake pages, and then Haldir took the whole network.
#[tokio::test]
async fn the_ban_of_an_ipv6_network_names_the_event_behind_it() {
    let (_dir, store) = open();
    let t = now_ms();
    let (actor, ttl_secs) = (ActorKey::Session { ip: ip("2001:db8:1:2::9"), fingerprint: [3; 16] }, 1_800);
    let cidr = "2001:db8:1:2::/64".parse().expect("net");
    trip(t - 5 * MINUTE, "2001:db8:1:2::9", "semantic_canary_tripped")
        .on("/assets/x")
        .by(actor.clone())
        .doing(EnforcementAction::TarpitIp { actor, ttl_secs })
        .ordering(EnforcementAction::TarpitCidr { cidr, ttl_secs }, ttl_secs)
        .save(&store)
        .await;
    let mut state = live_state();
    load(&mut state, &store).await;
    let mut network = ban("tarpit_cidr", "2001:db8:1:2::/64");
    network.expires_at_ms = t + 25 * MINUTE;
    state.apply_bans(vec![network], true);
    // The list of bans names the network, and the first list the address in it.
    for (view, title) in [("b", "2001:db8:1:2::/64 · held in fake pages from"), ("", "its network 2001:db8:1:2::/64 is held")] {
        view.chars().for_each(|key| drop(press(&mut state, KeyCode::Char(key))));
        open_story(&mut state, &store, KeyCode::Enter).await;
        let frame = flowing(&shown(&mut state));
        assert!(frame.contains(title) && frame.contains("opened a hidden link"), "{frame}");
        assert!(frame.contains("WHY ") && !frame.contains("LAST "), "{frame}");
        assert!(frame.contains("with the network 2001:db8:1:2::/64"), "{frame}");
        press(&mut state, KeyCode::Esc);
        press(&mut state, KeyCode::Esc);
    }
}

/// A second browser of the same address opened the trap while the first one was held.
#[tokio::test]
async fn a_renewed_ban_does_not_start_with_its_renewal() {
    let (_dir, store) = open();
    let t = now_ms();
    for (ago, n) in [(25, 1), (5, 2)] {
        let actor = ActorKey::Session { ip: ip("203.0.113.7"), fingerprint: [n; 16] };
        trip(t - ago * MINUTE, "203.0.113.7", "semantic_canary_tripped")
            .by(actor.clone())
            .doing(EnforcementAction::TarpitIp { actor, ttl_secs: 1_800 })
            .save(&store)
            .await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("held in fake pages until") && frame.contains("WHY "), "{frame}");
    assert_eq!(frame.matches("sent to fake pages for 30 min").count(), 1, "{frame}");
}

/// The ban table lets a ban last from the latest request on. What is saved ends up to a minute earlier, and
/// for a pod up to the length of the isolation.
#[tokio::test]
async fn a_ban_that_outlives_its_saved_end_keeps_its_reason() {
    let (_dir, store) = open();
    let t = now_ms();
    let (cluster, namespace, pod) = ("prod".to_owned(), "shop".to_owned(), "web-1".to_owned());
    let actor = ActorKey::Workload { cluster: cluster.clone(), namespace: namespace.clone(), pod: pod.clone(), pod_ip: None };
    let isolate = EnforcementAction::IsolateWorkload { cluster, namespace, pod, pod_ip: None };
    let report = |ago: u64| trip(t - ago * MINUTE, "192.0.2.1", "kernel_canary_tripped").by(actor.clone()).doing(isolate.clone());
    report(70).ordering(isolate.clone(), 3_600).save(&store).await;
    report(50).save(&store).await;
    trip(t - 60 * MINUTE - 20_000, "203.0.113.7", "decoy_probe").on("/a").banning(3_600).save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    let until = |action, target, end| haldir_cli::top::BanRow { expires_at_ms: end, ..ban(action, target) };
    let bans = vec![until("isolate_pod", "prod/shop/web-1", t + 10 * MINUTE), until("drop_ip", "203.0.113.7", t + 20_000)];
    state.apply_bans(bans, true);
    press(&mut state, KeyCode::Char('b'));
    for why in ["ran a program that touched", "asked for a decoy page"] {
        open_story(&mut state, &store, KeyCode::Enter).await;
        let frame = shown(&mut state);
        assert!(frame.contains(&format!("WHY       {why}")) && !frame.contains("No saved event"), "{frame}");
        press(&mut state, KeyCode::Esc);
        press(&mut state, KeyCode::Down);
    }
}

/// So many addresses used the same key that a story does not tell what each of them did.
#[tokio::test]
async fn the_banned_one_of_many_addresses_is_always_explained() {
    let (_dir, store) = open();
    let t = now_ms();
    trip(t - 55 * MINUTE, "192.0.2.1", "decoy_read:env").giving(&[3]).save(&store).await;
    for n in 1..=40 {
        let used = trip(t - (50 - n) * MINUTE, &format!("192.0.2.{n}"), KEY).canary(3, CanaryKind::ApiKey);
        used.on("/api").banning(3_600).save(&store).await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    let mut only = ban("drop_ip", "192.0.2.35");
    only.expires_at_ms = t + 45 * MINUTE;
    state.apply_bans(vec![only], true);
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("WHY       192.0.2.35 used a fake API key"), "{frame}");
    assert!(frame.contains("older ones are not shown"), "the steps are not complete:\n{frame}");
}

/// This node was not there when the other one banned the address.
#[tokio::test]
async fn a_shared_ban_starts_when_it_arrives() {
    let (_dir, store) = open();
    let (t, action) = (now_ms(), EnforcementAction::DropIp { ip: ip("203.0.113.7"), ttl_secs: 7_200 });
    let mut event = trip(t - 30 * MINUTE, "203.0.113.7", "peer_anti_entropy:node-b:drop_ip").doing(action.clone());
    event.decision = "peer_anti_entropy".to_owned();
    let cmd = haldir_core::EnforcementCommand::new(action, None, 1, t - 70 * MINUTE, 7_200);
    store.record_peer_sync_durable_async(&cmd, &event.audit()).await.expect("save");
    let mut state = live_state();
    load(&mut state, &store).await;
    press(&mut state, KeyCode::Char('b'));
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    let minute = (t - 30 * MINUTE) / MINUTE % 1_440;
    let start = format!("{:02}:{:02} to ", minute / 60, minute % 60);
    assert!(frame.contains("203.0.113.7 · banned from ") && frame.contains(&start), "{start}\n{frame}");
}

/// Memory holds a ban that never reached the database. Nothing that is saved may stand in for it.
#[tokio::test]
async fn a_ban_that_is_not_saved_borrows_no_reason_and_no_start() {
    let (_dir, store) = open();
    let t = now_ms();
    // Over since hours; still in force, but shorter; and one of somebody else that ends at the same time.
    trip(t - 300 * MINUTE, "192.0.2.1", "decoy_probe").on("/a").banning(3_600).save(&store).await;
    trip(t - 5 * MINUTE, "192.0.2.2", "decoy_probe").on("/b").banning(1_800).save(&store).await;
    trip(t - 4 * MINUTE, "192.0.2.3", KEY).canary(3, CanaryKind::ApiKey).banning(3_600).save(&store).await;
    trip(t - 3 * MINUTE, "192.0.2.4", KEY).canary(3, CanaryKind::ApiKey).save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    let until = |target, minutes: u64| haldir_cli::top::BanRow { expires_at_ms: t + minutes * MINUTE, ..ban("drop_ip", target) };
    state.apply_bans(vec![until("192.0.2.1", 200), until("192.0.2.2", 200), until("192.0.2.4", 56)], true);
    press(&mut state, KeyCode::Char('b'));
    for why in ["No saved event explains", "asked for a decoy page on /b", "No saved event explains"] {
        open_story(&mut state, &store, KeyCode::Enter).await;
        let frame = shown(&mut state);
        assert!(frame.contains(&format!("WHY       {why}")), "{why}:\n{frame}");
        assert!(frame.contains("· banned until") && !frame.contains("banned from"), "{frame}");
        press(&mut state, KeyCode::Esc);
        press(&mut state, KeyCode::Down);
    }
}

#[tokio::test]
async fn who_is_banned_again_after_an_unban_has_a_second_step() {
    let (_dir, store) = open();
    let t = now_ms();
    trip(t - 90 * MINUTE, "203.0.113.7", "decoy_probe").on("/a").banning(14_400).save(&store).await;
    store.unban_at_async("203.0.113.7/32".parse().expect("net"), t - 60 * MINUTE).await.expect("unban");
    trip(t - 5 * MINUTE, "203.0.113.7", "decoy_probe").on("/b").banning(14_400).save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.matches("banned for 4 h").count() == 2 && frame.contains("banned from"), "{frame}");
}

/// The story of an address has what it did itself. Its network is banned because of a neighbour.
#[tokio::test]
async fn a_neighbour_explains_the_ban_and_is_not_part_of_the_story() {
    let (_dir, store) = open();
    let t = now_ms();
    let cidr = "198.51.100.0/24".parse().expect("net");
    trip(t - 9 * MINUTE, "198.51.100.66", "exploit_trap:secret_file_probe")
        .on("/.env")
        .doing(EnforcementAction::DropCidr { cidr, ttl_secs: 3_600 })
        .save(&store)
        .await;
    trip(t - 2 * MINUTE, "198.51.100.4", "decoy_probe").on("/a").save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("198.51.100.4 · its network 198.51.100.0/24 is banned from"), "{frame}");
    assert!(frame.contains("WHY       198.51.100.66 asked for /.env"), "{frame}");
    let (_, steps) = frame.split_once("STORY     1 event ").expect("one event");
    assert!(steps.contains("asked for a decoy page on /a") && !steps.contains("198.51.100.66"), "{frame}");
}

/// The bans of other nodes are saved without a trip of their own.
#[tokio::test]
async fn a_ban_of_another_node_names_the_node() {
    let (_dir, store) = open();
    let (t, action) = (now_ms(), EnforcementAction::DropIp { ip: ip("203.0.113.7"), ttl_secs: 3_600 });
    let mut event = trip(t - 9 * MINUTE, "203.0.113.7", "peer_sync:node-b:drop_ip").doing(action.clone());
    event.decision = "peer_synced".to_owned();
    let cmd = haldir_core::EnforcementCommand::new(action, None, 1, t - 10 * MINUTE, 3_600);
    store.record_peer_sync_durable_async(&cmd, &event.audit()).await.expect("save");
    let mut state = live_state();
    load(&mut state, &store).await;
    press(&mut state, KeyCode::Char('b'));
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert!(frame.contains("WHY       was banned by the node node-b"), "{frame}");
}

/// The saved list names a pod in fake pages without its cluster.
#[test]
fn a_pod_in_the_saved_list_is_no_planted_key() {
    let mut state = live_state();
    state.apply_bans(vec![ban("tarpit_ip", "pod:shop/web-1")], false);
    press(&mut state, KeyCode::Char('b'));
    let KeyOutcome::ReadStory(subject) = press(&mut state, KeyCode::Enter) else { panic!("no story") };
    assert_eq!(subject, Subject::Attacker(Who::Pod("pod:shop/web-1".to_owned()), Vec::new()));
    assert!(!shown(&mut state).contains("planted key"));
}

#[tokio::test]
async fn a_revoked_key_does_not_pretend_to_come_from_another_node() {
    let (_dir, store) = open();
    let why = read_story(Some(&store), &Subject::Other("canary:0102".to_owned())).await.expect_err("no story");
    assert!(!why.contains("another node") && why.contains("used this planted key"), "{why}");
    assert!(why.contains("if Haldir knows"), "the report of another system may not say who it was: {why}");
}

/// The kernel goes on reporting while the pod is isolated: these events order nothing.
#[tokio::test]
async fn a_pod_is_isolated_as_often_as_haldir_did_it() {
    let (_dir, store) = open();
    let t = now_ms();
    let (cluster, namespace, pod) = ("prod".to_owned(), "shop".to_owned(), "web-1".to_owned());
    let actor = ActorKey::Workload { cluster: cluster.clone(), namespace: namespace.clone(), pod: pod.clone(), pod_ip: None };
    let isolate = EnforcementAction::IsolateWorkload { cluster, namespace, pod, pod_ip: None };
    for (ago, orders) in [(300, true), (290, false), (280, false), (30, true), (20, false), (10, false)] {
        let mut event = trip(t - ago * MINUTE, "192.0.2.1", "kernel_canary_tripped").by(actor.clone()).doing(isolate.clone());
        if orders {
            event = event.ordering(isolate.clone(), 3_600);
        }
        event.save(&store).await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = shown(&mut state);
    assert_eq!(frame.matches("isolated by the network policy").count(), 2, "{frame}");
    let minute = (t - 30 * MINUTE) / MINUTE % 1_440;
    let start = format!("{:02}:{:02} to ", minute / 60, minute % 60);
    assert!(frame.contains("web-1 · banned from ") && frame.contains(&start), "{start}\n{frame}");
}

/// Its ban ended while the story was open.
#[tokio::test]
async fn a_network_that_is_free_again_cannot_be_lifted() {
    let (_dir, store) = open();
    let mut state = live_state();
    state.apply_bans(vec![ban("drop_cidr", "198.51.100.0/24")], true);
    press(&mut state, KeyCode::Char('b'));
    open_story(&mut state, &store, KeyCode::Enter).await;
    state.apply_bans(Vec::new(), true);
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.question, None);
    assert!(shown(&mut state).contains("198.51.100.0/24 is not banned"));
}

// --- What was seen --------------------------------------------------------------------------

/// Another window that was opened earlier and closed later must not turn the time back.
#[test]
fn an_older_visit_never_replaces_a_newer_one() {
    let dir = TempDir::new().expect("tempdir");
    let now = now_ms();
    save_visit(dir.path(), "a", now - MINUTE).expect("save");
    save_visit(dir.path(), "a", now - 9 * MINUTE).expect("save");
    assert_eq!(last_visit(dir.path(), "a"), Some(now - MINUTE));
    // A clock that ran ahead must not stop it for ever.
    save_visit(dir.path(), "b", now + WINDOW_MS).expect("save");
    save_visit(dir.path(), "b", now).expect("save");
    assert_eq!(last_visit(dir.path(), "b"), Some(now));
}

/// One damaged row must not keep "all is well" away for ever.
#[tokio::test]
async fn an_unreadable_event_is_forgotten_with_the_others_of_its_day() {
    let (dir, store) = open();
    let t = now_ms();
    trip(t - MINUTE, "203.0.113.7", "decoy_probe").save(&store).await;
    trip(t, "203.0.113.8", "decoy_probe").save(&store).await;
    let sql = rusqlite::Connection::open(dir.path().join("haldir.db")).expect("open");
    sql.execute("UPDATE audit_events SET record_json = '{' WHERE id = 1", []).expect("damage");
    let mut window = EventWindow::default();
    for (later, unreadable) in [(0, 1), (MINUTE, 1), (WINDOW_MS, 0)] {
        let read = window.read(&store, t + later).await.expect("read");
        assert_eq!(read.unreadable, unreadable, "after {later} ms");
    }
}
