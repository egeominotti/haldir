#![deny(unsafe_code)]
//! Regression tests for `haldir top`: acting on the right target, truthful numbers, and layouts
//! that stay readable on small and light terminals.

mod top_support;

use crossterm::event::KeyCode;
use haldir_cli::top::{
    DashboardState, KeyOutcome, MetricsSnapshot, Question, RenderOptions, View, export_snapshot_json, render_dashboard,
};
use haldir_core::CanaryKind;
use haldir_storage::SqliteStore;
use ratatui::style::Color;
use tempfile::TempDir;
use top_support::*;

/// The keys that open each view.
const VIEWS: [&str; 4] = ["", "b", "t", "?"];

fn open(dir: &TempDir) -> SqliteStore {
    SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite")
}

fn lift(target: &str) -> Option<Question> {
    Some(Question::Lift(target.parse().expect("target")))
}

// --- Acting on the right target -------------------------------------------------------------

#[tokio::test]
async fn the_story_keeps_its_attacker_when_newer_events_arrive() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    trip(t, "198.51.100.1", "decoy_probe").banning(3_600).save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;

    trip(t + 1, "203.0.113.66", "decoy_probe").banning(3_600).save(&store).await;
    load(&mut state, &store).await;
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("198.51.100.1") && !shown.contains("203.0.113.66"), "the story switched:\n{shown}");
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.question, lift("198.51.100.1"));
    let _ = store.close_async().await;
}

#[tokio::test]
async fn a_story_read_for_somebody_else_is_not_shown() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    record_waf(&store, t, "198.51.100.1").await;
    record_waf(&store, t + 1, "198.51.100.2").await;
    let mut state = live_state();
    load(&mut state, &store).await;
    let KeyOutcome::ReadStory(slow) = press(&mut state, KeyCode::Enter) else { panic!("no story") };
    press(&mut state, KeyCode::Esc);
    press(&mut state, KeyCode::Down);
    open_story(&mut state, &store, KeyCode::Enter).await;
    state.apply_story(&slow, Err("the answer to the first question".to_owned()));
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("198.51.100.1") && !shown.contains("the answer to the first"), "{shown}");
    let _ = store.close_async().await;
}

#[tokio::test]
async fn cursor_stays_on_the_same_attacker_when_newer_ones_arrive() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    record_waf(&store, t, "198.51.100.1").await;
    record_waf(&store, t + 1, "198.51.100.2").await;
    let mut state = live_state();
    load(&mut state, &store).await;
    press(&mut state, KeyCode::Down);
    assert_eq!(selected(&state), "198.51.100.1");

    record_waf(&store, t + 2, "203.0.113.66").await;
    load(&mut state, &store).await;
    assert_eq!(selected(&state), "198.51.100.1");

    // Going back to the top follows the newest attacker again.
    press(&mut state, KeyCode::Char('g'));
    record_waf(&store, t + 3, "203.0.113.77").await;
    load(&mut state, &store).await;
    assert_eq!(selected(&state), "203.0.113.77");
    let _ = store.close_async().await;
}

#[tokio::test]
async fn clicking_the_newest_attacker_pins_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    record_waf(&store, t, "198.51.100.1").await;
    let mut state = live_state();
    load(&mut state, &store).await;
    draw(&mut state, 110, 30);
    let list = state.hitboxes.list_rect.expect("list");
    click(&mut state, list.x + 2, list.y, 1_000);

    record_waf(&store, t + 1, "203.0.113.66").await;
    load(&mut state, &store).await;
    assert_eq!(selected(&state), "198.51.100.1");
    let _ = store.close_async().await;
}

#[tokio::test]
async fn double_click_in_a_scrolled_list_opens_the_clicked_row() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    for i in 0..50u64 {
        record_waf(&store, t + i, &format!("198.51.100.{}", i + 1)).await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    draw(&mut state, 110, 30);
    press(&mut state, KeyCode::Char('G'));
    draw(&mut state, 110, 30);
    let list = state.hitboxes.list_rect.expect("list");
    click(&mut state, list.x + 2, list.y + 2, 1_000);
    let clicked = selected(&state);
    draw(&mut state, 110, 30);
    // A new event may land between the two clicks as well.
    record_waf(&store, t + 90, "203.0.113.66").await;
    load(&mut state, &store).await;
    draw(&mut state, 110, 30);
    let KeyOutcome::ReadStory(subject) = click(&mut state, list.x + 2, list.y + 2, 1_200) else {
        panic!("a double click opens the story")
    };
    assert_eq!(subject.name(), clicked);
    let _ = store.close_async().await;
}

#[tokio::test]
async fn cursor_stays_on_the_same_ban_when_the_list_is_reordered() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    for (i, actor) in ["198.51.100.1", "198.51.100.2"].into_iter().enumerate() {
        trip(t + i as u64, actor, "decoy_probe").banning(3_600).save(&store).await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    press(&mut state, KeyCode::Char('b'));
    press(&mut state, KeyCode::Down);
    let before = state.selected_ban().expect("selected ban").target.clone();

    trip(t + 9, "203.0.113.66", "decoy_probe").banning(3_600).save(&store).await;
    load(&mut state, &store).await;
    assert_eq!(state.selected_ban().map(|ban| &ban.target), Some(&before));
    let _ = store.close_async().await;
}

#[test]
fn clicking_a_message_never_triggers_the_button_behind_it() {
    let mut state = live_state();
    press(&mut state, KeyCode::Char('x'));
    let buf = draw(&mut state, 100, 30);
    let footer = row(&buf, 29);
    let start = footer.find("Every message was delivered").expect("message visible");
    let col = footer[..start].chars().count() as u16;
    for x in col..100 {
        assert_eq!(click(&mut state, x, 29, 1_000), KeyOutcome::Continue, "column {x}");
        assert!(state.view() == View::Home && !state.paused, "column {x} hit a hidden button");
    }
}

#[test]
fn a_refused_action_is_not_shown_in_the_success_colour() {
    let mut state = live_state();
    press(&mut state, KeyCode::Char('u'));
    let buf = draw(&mut state, 120, 30);
    let painted: Vec<Color> = (0..120)
        .map(|x| &buf[(x, 29)])
        .filter(|c| !matches!(c.bg, Color::Reset | Color::Black))
        .map(|c| c.bg)
        .collect();
    assert!(!painted.is_empty(), "message not visible: {}", row(&buf, 29));
    assert!(!painted.contains(&Color::Green), "refusal painted as success: {}", row(&buf, 29));
}

#[test]
fn escape_never_quits_and_leads_back_to_the_first_screen() {
    let mut state = live_state();
    assert_eq!(press(&mut state, KeyCode::Esc), KeyOutcome::Continue);
    for key in ['b', 't', '?', 'b', 't'] {
        press(&mut state, KeyCode::Char(key));
    }
    for _ in 0..5 {
        assert_eq!(press(&mut state, KeyCode::Esc), KeyOutcome::Continue);
    }
    assert_eq!(state.view(), View::Home);
    press(&mut state, KeyCode::Char('/'));
    press(&mut state, KeyCode::Char('z'));
    press(&mut state, KeyCode::Enter);
    assert_eq!(press(&mut state, KeyCode::Esc), KeyOutcome::Continue);
    assert_eq!(state.search_query, "", "Esc ends the search");
    assert_eq!(press(&mut state, KeyCode::Char('q')), KeyOutcome::Quit);
}

#[test]
fn network_bans_can_be_lifted() {
    let mut state = live_state();
    state.apply_bans(vec![ban("tarpit_cidr", "2001:db8:cafe:1::/64")], true);
    press(&mut state, KeyCode::Char('b'));
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("network") && shown.contains("in fake pages, 29 min left"), "{shown}");
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.question, lift("2001:db8:cafe:1::/64"));
}

// --- Truthful numbers -----------------------------------------------------------------------

#[test]
fn request_rate_counts_each_request_once() {
    let mut state = live_state();
    state.metrics = MetricsSnapshot { check_tarpit: 50, waf_detections: 50, waf_sqli: 50, rehydrated_enforcements: 40, ..Default::default() };
    assert_eq!(state.total_decisions(), 50, "restored bans are not requests");
    state.trend.record(0, 1_000_000);
    state.trend.record(state.total_decisions(), 1_001_000);
    assert!((state.trend.per_second - 50.0).abs() < 1e-6, "{} a second", state.trend.per_second);
}

#[test]
fn the_rate_survives_a_restart_and_equal_timestamps() {
    let mut state = live_state();
    let trend = &mut state.trend;
    for (requests, at) in [(10_000, 1_000_000), (10_025, 1_001_000), (10_025, 1_002_000), (3, 1_003_000), (13, 1_005_000)] {
        trend.record(requests, at);
    }
    assert_eq!(trend.samples, [Some(25), Some(0), Some(0), Some(10)]);
    assert_eq!((trend.per_second, trend.peak), (5.0, 25.0));
    trend.record(20, 1_005_000);
    assert_eq!((trend.per_second, trend.peak), (0.0, 25.0), "no time has passed");
}

#[tokio::test]
async fn each_trap_hit_is_counted_once() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms() - 60_000;
    record_waf(&store, t, "198.51.100.1").await;
    trip(t + 1, "198.51.100.2", "hard_canary_tripped").save(&store).await;
    trip(t + 2, "198.51.100.3", "semantic_canary_tripped").canary(5, CanaryKind::SemanticNonce).save(&store).await;
    let mut state = live_state();
    state.metrics.waf_detections = 1;
    load(&mut state, &store).await;
    let counts = state.counts.expect("counts");
    assert_eq!((counts.canary_trips, state.total_traps()), (3, 3), "{counts:?}");
    let _ = store.close_async().await;
}

#[test]
fn llm_calls_and_held_back_leaks_are_visible() {
    let mut state = live_state();
    (state.metrics.llm_calls_http, state.metrics.llm_calls_ssh, state.metrics.response_dlp_blocks) = (4, 3, 6);
    press(&mut state, KeyCode::Char('t'));
    let shown = text(&draw(&mut state, 120, 200));
    assert!(shown.contains("7  calls to a language model"), "{shown}");
    assert!(shown.contains("6  data leaks held back"), "{shown}");
}

#[tokio::test]
async fn events_from_another_day_carry_their_date() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    trip(1_700_000_010_000, "198.51.100.1", "decoy_probe").save(&store).await; // 2023-11-14 22:13:30 UTC
    trip(now_ms() - 1_000, "198.51.100.1", "semantic_canary_tripped").save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    open_story(&mut state, &store, KeyCode::Enter).await;
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("2023-11-14 22:13:30  asked for a decoy page"), "{shown}");
    let _ = store.close_async().await;
}

#[test]
fn the_graph_shows_the_newest_samples_and_a_gap_on_narrow_terminals() {
    let mut state = live_state();
    for n in 0..60 {
        state.trend.record(1, n * 1_000);
    }
    state.trend.record(100, 60_000);
    state.trend.gap();
    press(&mut state, KeyCode::Char('t'));
    let shown = text(&draw(&mut state, 50, 60));
    assert!(shown.contains("█x"), "newest samples cut off:\n{shown}");
    assert!(shown.contains("x: no answer from Haldir"), "{shown}");
}

#[test]
fn the_clock_says_that_it_is_utc() {
    let mut state = live_state();
    assert!(row(&draw(&mut state, 80, 24), 0).contains(" UTC"));
}

// --- Layout ---------------------------------------------------------------------------------

#[test]
fn quit_and_help_are_always_on_screen() {
    for keys in VIEWS {
        for (width, height) in [(80, 24), (60, 24), (40, 12)] {
            let mut state = live_state();
            keys.chars().for_each(|key| drop(press(&mut state, KeyCode::Char(key))));
            let footer = row(&draw(&mut state, width, height), height - 1);
            assert!(footer.contains("? help") && footer.contains("q quit"), "'{keys}' {width}: {footer}");
        }
    }
}

#[test]
fn the_totals_reach_every_number_at_80x24() {
    let mut state = live_state();
    (state.metrics.waf_detections, state.metrics.persist_dropped) = (30, 77);
    press(&mut state, KeyCode::Char('t'));
    let mut all = String::new();
    for _ in 0..12 {
        all.push_str(&text(&draw(&mut state, 80, 24)));
        press(&mut state, KeyCode::PageDown);
    }
    for line in ["30  attacks recognised", "77  events not saved", "SOURCE", "http://127.0.0.1:9090/metrics"] {
        assert!(all.contains(line), "{line} not reachable:\n{all}");
    }
}

#[tokio::test]
async fn scrolling_the_totals_leaves_the_lists_alone() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for i in 0..5u64 {
        record_waf(&store, now_ms() - 60_000 + i, &format!("198.51.100.{}", i + 1)).await;
    }
    let mut state = live_state();
    load(&mut state, &store).await;
    let before = selected(&state);
    press(&mut state, KeyCode::Char('t'));
    draw(&mut state, 80, 24);
    press(&mut state, KeyCode::Down);
    press(&mut state, KeyCode::Esc);
    assert_eq!(selected(&state), before);
    let _ = store.close_async().await;
}

#[test]
fn the_full_ban_target_is_visible_at_80x24() {
    let target = "2001:db8:cafe:1234:5678:9abc:def0:1234 (session:6e68a3aa)";
    let mut state = live_state();
    state.apply_bans(vec![ban("drop_ip", target)], true);
    press(&mut state, KeyCode::Char('b'));
    let shown = text(&draw(&mut state, 80, 24));
    assert!(shown.contains(target), "{shown}");
}

#[test]
fn narrow_ban_lists_show_the_total_and_the_target() {
    let target = "sess:203.0.113.200:85142c";
    let mut state = live_state();
    state.apply_bans((0..14_210).map(|_| ban("tarpit_ip", target)).collect(), true);
    press(&mut state, KeyCode::Char('b'));
    let shown = text(&draw(&mut state, 60, 30));
    assert!(shown.contains("14210 in force") && shown.contains(target), "{shown}");
}

#[test]
fn every_cell_has_an_explicit_background_so_light_themes_stay_readable() {
    for keys in VIEWS {
        let mut state = live_state();
        keys.chars().for_each(|key| drop(press(&mut state, KeyCode::Char(key))));
        let buf = draw(&mut state, 100, 30);
        let bare = buf.content.iter().filter(|c| c.bg == Color::Reset).count();
        assert_eq!(bare, 0, "'{keys}': {bare} cells inherit the terminal background");
    }
}

#[test]
fn no_size_of_the_terminal_panics() {
    for keys in VIEWS {
        for (width, height) in [(1, 1), (18, 6), (20, 8), (21, 9), (33, 11), (300, 9)] {
            let mut state = live_state();
            state.apply_bans(vec![ban("drop_ip", "203.0.113.7")], true);
            keys.chars().for_each(|key| drop(press(&mut state, KeyCode::Char(key))));
            draw(&mut state, width, height);
            press(&mut state, KeyCode::Char('u'));
            draw(&mut state, width, height);
        }
    }
    assert!(text(&draw(&mut live_state(), 19, 8)).contains("too small"));
}

// --- Output that leaves the terminal --------------------------------------------------------

#[test]
fn plain_output_never_carries_terminal_escapes_from_attackers() {
    let dash = DashboardState {
        title: "T".to_owned(),
        online: true,
        mode_label: "inline".to_owned(),
        source_label: "s".to_owned(),
        error_note: None,
        metrics: Default::default(),
        store: None,
        maze: None,
        events: vec!["waf_alert:/x\u{1b}]0;PWN\u{7}\u{1b}[2J\u{9b}31m\u{202e}evil".to_owned()],
    };
    let out = render_dashboard(&dash, RenderOptions { use_color: false, clear_screen: false });
    let bad: Vec<char> = out
        .chars()
        .filter(|c| (c.is_control() && *c != '\n') || *c == '\u{202e}')
        .collect();
    assert!(bad.is_empty(), "raw control characters reached the terminal: {bad:?}");
}

#[cfg(unix)]
#[test]
fn snapshot_export_never_writes_through_a_planted_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let mut state = live_state();
    (state.last_updated_ms, state.now_ms) = (1_700_000_000_000, 1_700_000_000_000);
    let first = export_snapshot_json(&state, dir.path()).expect("first export");
    assert_eq!(std::fs::metadata(&first).expect("file").permissions().mode() & 0o777, 0o600);
    std::fs::remove_file(&first).expect("remove");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "precious").expect("victim");
    std::os::unix::fs::symlink(&victim, &first).expect("symlink");
    assert!(export_snapshot_json(&state, dir.path()).is_err(), "must refuse an existing path");
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "precious");
}

#[tokio::test]
async fn snapshot_export_lists_everything_whatever_the_search() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    record_waf(&store, now_ms() - 1_000, "198.51.100.1").await;
    let mut state = live_state();
    load(&mut state, &store).await;
    state.apply_bans(vec![ban("tarpit_ip", "198.51.100.1"), ban("drop_ip", "198.51.100.2")], true);
    (state.metrics.check_allow, state.search_query) = (42, "nothing-matches-this".to_owned());
    (state.last_updated_ms, state.now_ms) = (1_700_000_123_456, 1_700_000_123_456);
    let path = export_snapshot_json(&state, dir.path()).expect("export");
    assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("haldir-snapshot-1700000123456.json"));
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
    assert_eq!(json["active_bans"].as_array().map(Vec::len), Some(2));
    assert_eq!((json["attackers"][0]["who"].as_str(), json["attackers"][0]["contacts"].as_u64()), (Some("198.51.100.1"), Some(1)));
    assert_eq!((json["mode"].as_str(), json["bans_source"].as_str()), (Some("forward_auth"), Some("daemon")));
    assert_eq!((json["metrics"]["check_allow"].as_u64(), json["search_query"].as_str()), (Some(42), Some("nothing-matches-this")));
    let _ = store.close_async().await;
}
