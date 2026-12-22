#![deny(unsafe_code)]
//! Regression tests for `haldir top`: acting on the right target, truthful numbers, and layouts
//! that stay readable on small and light terminals.

mod top_support;

use crossterm::event::KeyCode;
use haldir_cli::top::{ActiveTab, EventFilter, KeyOutcome, export_snapshot_json};
use haldir_cli::top::{DashboardState, RenderOptions, render_dashboard};
use haldir_core::CanaryKind;
use haldir_storage::SqliteStore;
use ratatui::style::Color;
use tempfile::TempDir;
use top_support::*;

const TABS: [char; 4] = ['1', '2', '3', '4'];

fn open(dir: &TempDir) -> SqliteStore {
    SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite")
}

// --- Acting on the right target -------------------------------------------------------------

#[tokio::test]
async fn inspector_keeps_its_actor_when_newer_events_arrive() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    record_waf(&store, t, "198.51.100.1");
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    press(&mut state, KeyCode::Enter);
    assert!(state.show_detail);

    record_waf(&store, t + 1, "203.0.113.66");
    state.apply_store_view(Some(view(&store).await));

    assert_eq!(state.selected_actor_ip(), Some(ip("198.51.100.1")));
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("Unban 198.51.100.1"), "inspector switched actor:\n{shown}");
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.confirm_unban, Some("198.51.100.1".parse().expect("target")));
    let _ = store.close_async().await;
}

#[tokio::test]
async fn cursor_stays_on_the_same_event_when_newer_ones_arrive() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    record_waf(&store, t, "198.51.100.1");
    record_waf(&store, t + 1, "198.51.100.2");
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    press(&mut state, KeyCode::Down);
    assert_eq!(state.selected_actor_ip(), Some(ip("198.51.100.1")));

    record_waf(&store, t + 2, "203.0.113.66");
    state.apply_store_view(Some(view(&store).await));
    assert_eq!(state.selected_actor_ip(), Some(ip("198.51.100.1")));

    // Going back to the top follows the newest event again.
    press(&mut state, KeyCode::Char('g'));
    record_waf(&store, t + 3, "203.0.113.77");
    state.apply_store_view(Some(view(&store).await));
    assert_eq!(state.selected_actor_ip(), Some(ip("203.0.113.77")));
    let _ = store.close_async().await;
}

#[tokio::test]
async fn clicking_the_newest_event_pins_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    record_waf(&store, t, "198.51.100.1");
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    draw(&mut state, 110, 30);
    let list = state.hitboxes.list_rect.expect("list");
    click(&mut state, list.x + 2, list.y, 1_000);

    record_waf(&store, t + 1, "203.0.113.66");
    state.apply_store_view(Some(view(&store).await));
    assert_eq!(state.selected_actor_ip(), Some(ip("198.51.100.1")));
    let _ = store.close_async().await;
}

#[tokio::test]
async fn cursor_stays_on_the_same_ban_when_the_list_is_reordered() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    for (i, actor) in ["198.51.100.1", "198.51.100.2"].into_iter().enumerate() {
        let ts = t + i as u64;
        record_trip(&store, ts, actor, CanaryKind::Route, "path", "canary:route:path", &[drop_ip(actor, ts)]);
    }
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    press(&mut state, KeyCode::Char('2'));
    press(&mut state, KeyCode::Down);
    let before = state.selected_actor_ip().expect("selected ban");

    let ts = t + 9;
    record_trip(&store, ts, "203.0.113.66", CanaryKind::Route, "path", "canary:route:path", &[drop_ip("203.0.113.66", ts)]);
    state.apply_store_view(Some(view(&store).await));
    assert_eq!(state.selected_actor_ip(), Some(before));
    let _ = store.close_async().await;
}

#[test]
fn clicking_a_toast_never_triggers_the_button_behind_it() {
    let mut state = live_state();
    press(&mut state, KeyCode::Char('c'));
    let buf = draw(&mut state, 100, 30);
    let footer = row(&buf, 29);
    let start = footer.find("Filters cleared").expect("toast visible");
    let col = footer[..start].chars().count() as u16;
    for x in col..100 {
        assert_eq!(click(&mut state, x, 29, 1_000), KeyOutcome::Continue, "column {x}");
        assert!(!state.show_help && !state.paused, "column {x} hit a hidden button");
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
    assert!(!painted.is_empty(), "toast not visible: {}", row(&buf, 29));
    assert!(!painted.contains(&Color::Green), "refusal painted as success: {}", row(&buf, 29));
}

#[test]
fn escape_does_not_quit_from_the_normal_view() {
    let mut state = live_state();
    assert_eq!(press(&mut state, KeyCode::Esc), KeyOutcome::Continue);
    press(&mut state, KeyCode::Char('f'));
    assert_eq!(press(&mut state, KeyCode::Esc), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::All, "Esc clears the active filter");
    assert_eq!(press(&mut state, KeyCode::Char('q')), KeyOutcome::Quit);
}

#[test]
fn cidr_bans_can_be_unbanned_and_are_counted() {
    let mut state = live_state();
    state.bans = vec![ban("tarpit_cidr", "2001:db8:cafe:1::/64")];
    press(&mut state, KeyCode::Char('2'));
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("tarpit: 1"), "tarpit_cidr missing from the summary:\n{shown}");
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.confirm_unban, Some("2001:db8:cafe:1::/64".parse().expect("target")));
}

#[test]
fn the_filter_offers_only_what_bans_can_match() {
    let mut state = live_state();
    press(&mut state, KeyCode::Char('2'));
    let mut seen = Vec::new();
    for _ in 0..3 {
        press(&mut state, KeyCode::Char('f'));
        seen.push(state.filter);
    }
    assert_eq!(seen, [EventFilter::Tarpit, EventFilter::Block, EventFilter::All]);
}

// --- Truthful numbers -----------------------------------------------------------------------

#[test]
fn request_rate_counts_each_request_once() {
    let mut state = live_state();
    state.record_live_sample(1_000_000);
    state.metrics.check_tarpit = 50;
    state.metrics.waf_detections = 50;
    state.metrics.waf_sqli = 50;
    state.metrics.rehydrated_enforcements = 40;
    state.record_live_sample(1_001_000);
    assert!((state.current_rps - 50.0).abs() < 1e-6, "50 requests shown as {} req/s", state.current_rps);
    assert_eq!(state.total_decisions(), 50, "rehydrated bans are not decisions");
}

#[tokio::test]
async fn each_trap_hit_is_counted_once() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    record_waf(&store, t, "198.51.100.1");
    record_trip(&store, t + 1, "198.51.100.2", CanaryKind::Route, "path", "canary:route:path", &[]);
    record_trip(&store, t + 2, "198.51.100.3", CanaryKind::SemanticNonce, "query", "canary:semantic_nonce:query", &[]);
    let mut state = live_state();
    state.metrics.waf_detections = 1;
    state.apply_store_view(Some(view(&store).await));
    assert_eq!(state.total_traps(), 3, "one WAF hit, one route canary, one HTML-comment canary");

    press(&mut state, KeyCode::Char('3'));
    let shown = text(&draw(&mut state, 120, 40));
    assert!(shown.contains("HTML Comment     1"), "{shown}");
    assert!(shown.contains("Route / Env      1"), "{shown}");
    let _ = store.close_async().await;
}

#[test]
fn llm_calls_are_the_real_count() {
    let mut state = live_state();
    state.metrics.llm_calls_http = 4;
    state.metrics.llm_calls_ssh = 3;
    for tab in ['1', '4'] {
        press(&mut state, KeyCode::Char(tab));
        let shown = text(&draw(&mut state, 120, 40));
        assert!(shown.contains("LLM calls: 7"), "tab {tab} hides real LLM calls:\n{shown}");
    }
}

#[test]
fn response_dlp_blocks_are_visible() {
    let mut state = live_state();
    state.metrics.response_dlp_blocks = 6;
    assert!(text(&draw(&mut state, 120, 40)).contains("dlp:6"));
    press(&mut state, KeyCode::Char('3'));
    assert!(text(&draw(&mut state, 120, 40)).contains("Response DLP     6"));
}

#[tokio::test]
async fn events_from_another_day_carry_their_date() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    record_waf(&store, 1_700_000_010_000, "198.51.100.1"); // 2023-11-14 22:13:30 UTC
    record_waf(&store, now_ms(), "198.51.100.2");
    let v = view(&store).await;
    assert_eq!(v.event_rows[1].time, "11-14 22:13:30");
    assert_eq!(v.event_rows[0].time.len(), 8, "today needs no date: {}", v.event_rows[0].time);
    let mut state = live_state();
    state.apply_store_view(Some(v));
    press(&mut state, KeyCode::Down);
    press(&mut state, KeyCode::Enter);
    let shown = text(&draw(&mut state, 110, 30));
    assert!(shown.contains("2023-11-14 22:13:30"), "{shown}");
    let _ = store.close_async().await;
}

#[test]
fn the_sparkline_shows_the_newest_samples_on_narrow_terminals() {
    let mut state = live_state();
    for _ in 0..59 {
        state.push_sparkline(0);
    }
    state.push_sparkline(100);
    let shown = text(&draw(&mut state, 50, 40));
    assert!(shown.contains('█'), "newest sample cut off:\n{shown}");
}

#[test]
fn header_says_what_its_clock_and_timer_mean() {
    let mut state = live_state();
    let header = row(&draw(&mut state, 100, 30), 1);
    assert!(header.contains("UTC"), "{header}");
    assert!(!header.contains(":: up "), "this is not the daemon's uptime: {header}");
}

// --- Layout ---------------------------------------------------------------------------------

#[test]
fn quit_and_help_are_always_on_screen_at_80x24() {
    for tab in TABS {
        let mut state = live_state();
        press(&mut state, KeyCode::Char(tab));
        let footer = row(&draw(&mut state, 80, 24), 23);
        assert!(footer.contains("[?] Help") && footer.contains("[q] Quit"), "tab {tab}: {footer}");
    }
}

#[test]
fn traps_tab_reaches_every_number_at_80x24() {
    let mut state = live_state();
    state.metrics.waf_detections = 30;
    state.metrics.persist_dropped = 77;
    press(&mut state, KeyCode::Char('3'));
    let top = text(&draw(&mut state, 80, 24));
    for surface in ["Zero-Rule WAF", "Exploit Traps", "PQ-SSH Tarpit", "Tetragon/Ingest", "Response DLP"] {
        assert!(top.contains(surface), "{surface} not visible:\n{top}");
    }
    press(&mut state, KeyCode::Char('G'));
    let bottom = text(&draw(&mut state, 80, 24));
    assert!(bottom.contains("Persist Dropped") && bottom.contains("77"), "{bottom}");
}

#[tokio::test]
async fn scrolling_traps_leaves_other_tabs_alone() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for i in 0..5u64 {
        record_waf(&store, now_ms() + i, &format!("198.51.100.{}", i + 1));
    }
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    press(&mut state, KeyCode::Char('3'));
    draw(&mut state, 80, 24);
    press(&mut state, KeyCode::Down);
    press(&mut state, KeyCode::Char('f'));
    assert_eq!(state.event_scroll, 0, "Traps moved the Overview cursor");
    assert_eq!(state.filter, EventFilter::All, "Traps changed an invisible filter");
    let _ = store.close_async().await;
}

#[test]
fn small_cards_never_cut_a_number() {
    let mut state = live_state();
    state.metrics.check_tarpit = 30;
    state.metrics.rehydrated_enforcements = 7;
    let shown = text(&draw(&mut state, 80, 24));
    assert!(shown.contains("tarpit:30") && shown.contains("rehyd:7"), "{shown}");
}

#[test]
fn the_full_ban_target_is_visible_at_80x24() {
    let mut state = live_state();
    let target = "2001:db8:cafe:1234:5678:9abc:def0:1234 (session:6e68a3aa)";
    state.bans = vec![ban("tarpit_ip", target)];
    press(&mut state, KeyCode::Char('2'));
    let shown = text(&draw(&mut state, 80, 24));
    assert!(shown.contains(target), "{shown}");
}

#[test]
fn every_cell_has_an_explicit_background_so_light_themes_stay_readable() {
    for tab in TABS {
        let mut state = live_state();
        press(&mut state, KeyCode::Char(tab));
        let buf = draw(&mut state, 100, 30);
        let bare = buf.content.iter().filter(|c| c.bg == Color::Reset).count();
        assert_eq!(bare, 0, "tab {tab}: {bare} cells inherit the terminal background");
    }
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
    let dir = TempDir::new().expect("tempdir");
    let mut state = live_state();
    state.last_updated_ms = 1_700_000_000_000;
    state.started_at_ms = 1_700_000_000_000;
    let first = export_snapshot_json(&state, dir.path()).expect("first export");
    std::fs::remove_file(&first).expect("remove");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "precious").expect("victim");
    std::os::unix::fs::symlink(&victim, &first).expect("symlink");
    assert!(export_snapshot_json(&state, dir.path()).is_err(), "must refuse an existing path");
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "precious");
}

#[test]
fn snapshot_export_lists_every_ban_whatever_the_filter() {
    let dir = TempDir::new().expect("tempdir");
    let mut state = live_state();
    state.bans = vec![ban("tarpit_ip", "198.51.100.1"), ban("drop_ip", "198.51.100.2")];
    state.search_query = "nothing-matches-this".to_owned();
    let path = export_snapshot_json(&state, dir.path()).expect("export");
    let raw = std::fs::read_to_string(path).expect("read");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("json");
    assert_eq!(json["active_bans"].as_array().map(Vec::len), Some(2));
    assert_eq!(state.tab, ActiveTab::Overview);
}

#[tokio::test]
async fn double_click_in_a_scrolled_list_opens_the_clicked_row() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let t = now_ms();
    for i in 0..50u64 {
        record_waf(&store, t + i, &format!("198.51.100.{}", i + 1));
    }
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    draw(&mut state, 110, 30);
    press(&mut state, KeyCode::Char('G'));
    draw(&mut state, 110, 30);
    let list = state.hitboxes.list_rect.expect("list");
    click(&mut state, list.x + 2, list.y + 2, 1_000);
    let clicked = state.selected_actor_ip().expect("row");
    draw(&mut state, 110, 30);
    // A new event may land between the two clicks as well.
    record_waf(&store, t + 90, "203.0.113.66");
    state.apply_store_view(Some(view(&store).await));
    draw(&mut state, 110, 30);
    click(&mut state, list.x + 2, list.y + 2, 1_200);
    assert!(state.show_detail, "double click opens the Inspector");
    assert_eq!(state.selected_actor_ip(), Some(clicked));
    let _ = store.close_async().await;
}

/// At 60 columns every tab stays clickable and the header drops whole items, never half a word.
#[test]
fn narrow_header_and_tabs_stay_whole() {
    let mut state = live_state();
    state.paused = true;
    let buf = draw(&mut state, 60, 30);
    let header = row(&buf, 1);
    assert!(header.contains("PAUSED") && header.contains("LIVE"), "{header}");
    assert!(!header.contains("session") || header.contains("ms)"), "cut item: {header}");
    assert_eq!(state.hitboxes.tab_rects.len(), 4);
    for (tab, rect) in state.hitboxes.tab_rects.clone() {
        let shown: String = (rect.x..rect.right()).map(|x| buf[(x, rect.y)].symbol()).collect();
        assert!(shown.contains(&format!("[{}", tab.index() + 1)) && shown.contains(']'), "{shown}");
    }
}

/// A clipped `all 15` reads as fifteen requests per second when the real rate is 151.3.
#[test]
fn narrow_maze_cards_never_clip_a_number() {
    let mut state = live_state();
    state.tab = ActiveTab::Maze;
    state.current_rps = 151.3;
    state.metrics.ssh_tarpit_sessions = 1_420;
    state.metrics.tarpit_shed = 77_123;
    state.metrics.ssh_tarpit_shed = 45_678;
    for width in [60, 80, 100, 120] {
        let frame = text(&draw(&mut state, width, 30));
        assert!(frame.contains("1420") && frame.contains("122801"), "{width}:\n{frame}");
        assert!(!frame.contains("· all") || frame.contains("all 151.3 req/s"), "{width}:\n{frame}");
        assert!(!frame.contains("(http:") || frame.contains("(http:77123 ssh:45678)"), "{width}:\n{frame}");
    }
}

/// All five totals of the ban summary, and the whole target of a trapped actor, at 60 columns.
#[test]
fn narrow_ban_lists_show_totals_and_targets() {
    let target = "sess:203.0.113.200:85142c";
    let mut state = live_state();
    state.apply_live_bans((0..14_210).map(|_| ban("tarpit_ip", target)).collect());
    state.tab = ActiveTab::Bans;
    let summary = row(&draw(&mut state, 60, 30), 5);
    assert!(summary.contains("14210") && summary.contains("isolate:0"), "{summary}");
    state.tab = ActiveTab::Maze;
    let frame = text(&draw(&mut state, 60, 30));
    assert!(frame.contains(target), "{frame}");
}

/// Counts line up in one column, so surfaces can be compared at a glance.
#[test]
fn trap_surface_counts_are_aligned() {
    let mut state = live_state();
    state.tab = ActiveTab::Traps;
    state.metrics.waf_detections = 15_022;
    state.metrics.decoy_service_events = 912;
    let frame = text(&draw(&mut state, 80, 24));
    let column = |label: &str| {
        let line = frame.lines().find(|l| l.contains(label)).expect("surface row");
        line.chars().collect::<String>().split(label).next().expect("prefix").chars().count()
    };
    assert_eq!(column("Zero-Rule WAF"), column("Decoy TCP"), "{frame}");
    assert_eq!(column("Zero-Rule WAF"), column("MCP Bait"), "{frame}");
}

/// "Start the daemon" is the wrong advice for one that runs but does not answer, so the reason
/// comes first, also when older events fill the list.
#[tokio::test]
async fn offline_says_why() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    record_waf(&store, now_ms(), "198.51.100.7");
    let mut state = live_state();
    state.apply_store_view(Some(view(&store).await));
    state.online = false;
    state.error_note = Some("no answer from http://127.0.0.1:9090/metrics within 3.0 s".to_owned());
    let frame = text(&draw(&mut state, 80, 24));
    assert!(frame.contains("OFFLINE — no answer from http://127.0.0.1:9090"), "{frame}");
    state.error_note = None;
    assert!(text(&draw(&mut state, 120, 30)).contains("haldir run --config"));
}
