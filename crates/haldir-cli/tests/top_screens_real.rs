#![deny(unsafe_code)]
//! What the operator sees: is all well, who touched a trap, why somebody is banned, and what happens
//! to a ban when a key is pressed.

mod top_support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use haldir_cli::top::attackers::Attacker;
use haldir_cli::top::health::{Database, Level, assess};
use haldir_cli::top::{KeyOutcome, Question, TuiState, View};
use haldir_core::{CanaryKind, EnforcementAction};
use haldir_storage::{SqliteStore, StoreCounts};
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use tempfile::TempDir;
use top_support::*;

const MINUTE: u64 = 60_000;

struct Site {
    _dir: TempDir,
    store: SqliteStore,
    state: TuiState,
}

/// The day of the design: one attacker who found a hidden link and then a decoy, one with a fake
/// password that was only watched.
async fn site() -> Site {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let t = now_ms();
    let link = "semantic_canary_tripped";
    trip(t - 9 * MINUTE, "203.0.113.7", link).canary(5, CanaryKind::SemanticNonce).on("/assets/x").save(&store).await;
    trip(t - 8 * MINUTE, "203.0.113.7", "exploit_trap:secret_file_probe").on("/.env").banning(3_600).save(&store).await;
    trip(t - 7 * MINUTE, "198.51.100.4", "hard_canary_tripped").canary(6, CanaryKind::ApiKey).save(&store).await;
    let mut state = live_state();
    load(&mut state, &store).await;
    Site { _dir: dir, store, state }
}

fn shown(state: &mut TuiState) -> String {
    text(&draw(state, 80, 24))
}

fn has_colour(buf: &Buffer, colour: Color) -> bool {
    buf.content.iter().any(|cell| cell.fg == colour || cell.bg == colour)
}

fn keys(state: &mut TuiState, keys: &str) {
    keys.chars().for_each(|key| drop(press(state, KeyCode::Char(key))));
}

// --- Is all well ----------------------------------------------------------------------------

/// A ban that works is no alarm: red on a normal day teaches people to ignore red.
#[tokio::test]
async fn a_normal_day_says_that_all_is_well_and_shows_no_red() {
    let mut site = site().await;
    let buf = draw(&mut site.state, 80, 24);
    let frame = text(&buf);
    assert!(row(&buf, 0).contains("ALL WELL · blocking is on · nothing needs you"), "{frame}");
    for keys in ["", "b", "t"] {
        self::keys(&mut site.state, keys);
        let buf = draw(&mut site.state, 80, 24);
        assert!(!has_colour(&buf, Color::Red) && !has_colour(&buf, Color::Yellow), "'{keys}':\n{}", text(&buf));
    }
}

#[tokio::test]
async fn a_silent_daemon_is_red_says_why_and_marks_the_data_as_old() {
    let mut site = site().await;
    site.state.online = false;
    site.state.error_note = Some("no answer from http://127.0.0.1:9090/metrics within 3.0 s".to_owned());
    let buf = draw(&mut site.state, 80, 24);
    let frame = text(&buf);
    assert!(frame.contains("HALDIR DOES NOT ANSWER since") && has_colour(&buf, Color::Red), "{frame}");
    assert!(frame.contains("no answer from http://127.0.0.1:9090"), "the reason comes first:\n{frame}");
    assert!(flowing(&frame).contains("may be old") && flowing(&frame).contains("haldir run --config haldir.toml"), "{frame}");
    assert!(frame.contains("203.0.113.7") && !frame.contains("ALL WELL"), "{frame}");
}

#[tokio::test]
async fn an_unreadable_database_leaves_the_bans_and_says_how_to_fix_it() {
    let mut state = live_state();
    state.database = Database::NotOpened("/var/lib/haldir/haldir.db: unable to open database file".to_owned());
    state.apply_bans(vec![ban("drop_ip", "203.0.113.7")], true);
    let frame = shown(&mut state);
    assert!(frame.contains("DATABASE NOT OPENED") && frame.contains("sudo"), "{frame}");
    assert!(!frame.contains("Nobody touched"), "nobody knows that:\n{frame}");
    keys(&mut state, "b");
    assert!(shown(&mut state).contains("203.0.113.7"));
    let KeyOutcome::ReadStory(subject) = press(&mut state, KeyCode::Enter) else { panic!("no story") };
    state.apply_story(&subject, haldir_cli::top::teller::read_story(None, &subject).await);
    let frame = shown(&mut state);
    assert!(frame.contains("No database is open") && frame.contains("banned"), "{frame}");
}

#[test]
fn watching_only_is_said_at_once() {
    let mut state = live_state();
    state.watching_only = Some(true);
    let frame = shown(&mut state);
    assert!(frame.contains("WATCHING ONLY") && frame.contains("Nobody is blocked"), "{frame}");
    assert!(!frame.contains("ALL WELL"), "{frame}");
}

#[test]
fn without_a_configuration_nobody_claims_that_blocking_is_on() {
    let mut state = live_state();
    state.watching_only = None;
    let frame = shown(&mut state);
    assert!(frame.contains("ALL WELL") && !frame.contains("blocking is on"), "{frame}");
}

#[test]
fn undelivered_messages_say_what_to_do_and_x_asks_first() {
    let mut state = live_state();
    state.counts = Some(StoreCounts { outbox_dead_letter: 3, ..StoreCounts::default() });
    state.last_failure = Some("HTTP 403 from the firewall".to_owned());
    let frame = shown(&mut state);
    assert!(frame.contains("3 MESSAGES NOT DELIVERED") && frame.contains("Press x"), "{frame}");
    assert!(frame.contains("HTTP 403 from the firewall"), "{frame}");
    for (key, outcome) in [(KeyCode::Enter, KeyOutcome::Continue), (KeyCode::Char('y'), KeyOutcome::ConfirmRequeue)] {
        press(&mut state, KeyCode::Char('x'));
        assert_eq!(state.question, Some(Question::Resend(3)));
        assert_eq!(press(&mut state, key), outcome);
        assert_eq!(state.question, None);
    }
}

/// However many problems there are, the list stays, and what does not fit is counted.
#[tokio::test]
async fn many_problems_never_push_the_list_off_the_screen() {
    let mut site = site().await;
    let state = &mut site.state;
    state.online = false;
    state.counts = Some(StoreCounts { outbox_dead_letter: 3, ..StoreCounts::default() });
    (state.metrics.config_restart_required, state.metrics.persist_dropped) = (Some(2), 5);
    state.startup_notes = vec!["a note".to_owned()];
    let levels: Vec<Level> = assess(&state.vitals()).iter().map(|notice| notice.level).collect();
    assert!(levels.is_sorted() && levels[0] == Level::Act, "{levels:?}");
    let frame = shown(state);
    assert!(frame.contains("more on the totals page (t)") && frame.contains("203.0.113.7"), "{frame}");
    keys(state, "t");
    let frame = text(&draw(state, 80, 80));
    assert!(frame.contains("RESTART NEEDED") && frame.contains("5 EVENTS NOT SAVED") && frame.contains("a note"), "{frame}");
}

#[test]
fn a_few_unchecked_requests_are_no_news_and_many_are() {
    let mut state = live_state();
    (state.metrics.check_allow, state.metrics.inline_fail_open) = (1_000_000, 40);
    assert!(shown(&mut state).contains("ALL WELL"));
    state.metrics.inline_fail_open = 5_000;
    assert!(shown(&mut state).contains("5000 REQUESTS NOT CHECKED"));
}

// --- Who touched a trap ---------------------------------------------------------------------

#[tokio::test]
async fn the_first_screen_has_one_row_for_each_attacker_with_what_and_state() {
    let mut site = site().await;
    let frame = shown(&mut site.state);
    let line = |needle: &str| frame.lines().find(|line| line.contains(needle)).unwrap_or_default().to_owned();
    let banned = line("203.0.113.7");
    assert!(banned.contains("hidden link, then /.env") && banned.contains("2 events"), "{frame}");
    assert!(banned.contains("banned, 5") && banned.contains("min left"), "{frame}");
    let free = line("198.51.100.4");
    assert!(free.contains("fake API key") && free.contains("1 event ") && free.contains("not banned"), "{frame}");
    assert_eq!(frame.matches("203.0.113.7").count(), 1, "{frame}");
}

#[tokio::test]
async fn new_attackers_since_the_last_visit_are_marked_and_counted() {
    let mut site = site().await;
    site.state.since.last_ms = Some(now_ms() - 7 * MINUTE - 30_000);
    let frame = shown(&mut site.state);
    assert!(frame.contains("Since your last visit (7 min ago): 1 attacker"), "{frame}");
    assert_eq!(frame.lines().filter(|line| line.contains(" new ")).count(), 1, "{frame}");
}

#[test]
fn nobody_and_not_read_yet_are_different_answers() {
    let mut state = live_state();
    assert!(shown(&mut state).contains("Reading the last 24 hours"));
    state.apply_attackers(Vec::<Attacker>::new().into());
    assert!(shown(&mut state).contains("Nobody touched a trap in the last 24 hours"));
}

#[test]
fn a_full_window_says_where_it_starts() {
    let mut state = live_state();
    state.window_starts_ms = Some(state.now_ms - 3_600_000);
    state.apply_attackers(Vec::<Attacker>::new().into());
    let frame = shown(&mut state);
    assert!(frame.contains("Too many events for one list: it starts at"), "{frame}");
    assert!(!frame.contains("in the last 24 hours"), "nobody knows that:\n{frame}");
}

#[tokio::test]
async fn the_search_finds_addresses_and_what_they_touched() {
    let mut site = site().await;
    let state = &mut site.state;
    press(state, KeyCode::Char('/'));
    keys(state, ".ENZ");
    press(state, KeyCode::Backspace);
    keys(state, "v");
    let frame = shown(state);
    assert!(frame.contains("SEARCH .ENv_") && frame.contains("1 of 2 match"), "{frame}");
    assert!(frame.contains("203.0.113.7") && !frame.contains("198.51.100.4"), "{frame}");
    press(state, KeyCode::Enter);
    assert_eq!((selected(state).as_str(), state.search_editing), ("203.0.113.7", false));
    press(state, KeyCode::Char('/'));
    keys(state, "zzz");
    assert!(shown(state).contains("Nothing matches the search"));
    press(state, KeyCode::Esc);
    assert!(state.search_query.is_empty() && shown(state).contains("198.51.100.4"));
    press(state, KeyCode::Char('/'));
    let quit = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert_eq!(state.handle_key(quit), KeyOutcome::Quit, "Ctrl-C works while typing");
}

// --- Why somebody is banned -----------------------------------------------------------------

#[tokio::test]
async fn the_story_says_why_how_sure_and_what_happened() {
    let mut site = site().await;
    press(&mut site.state, KeyCode::Down);
    open_story(&mut site.state, &site.store, KeyCode::Enter).await;
    let frame = shown(&mut site.state);
    for part in [
        "203.0.113.7 · banned from", "WHY       asked for /.env, where secrets are kept", "PROOF     good",
        "REQUEST   GET /.env", "RULE      exploit_trap:secret_file_probe", "opened a hidden link", "banned for 1 h",
        "u lift the ban", "Esc back",
    ] {
        assert!(frame.contains(part), "{part} is missing:\n{frame}");
    }
    let at = |part: &str| frame.find(part).unwrap_or(usize::MAX);
    assert!(at("opened a hidden link") < at("banned for 1 h"), "{frame}");
}

#[tokio::test]
async fn an_old_event_says_that_its_path_was_not_recorded() {
    let mut site = site().await;
    open_story(&mut site.state, &site.store, KeyCode::Enter).await;
    let frame = shown(&mut site.state);
    assert!(frame.contains("198.51.100.4 · not banned") && frame.contains("path not recorded"), "{frame}");
    assert!(!frame.contains("lift the ban"), "there is none:\n{frame}");
}

// --- Lifting a ban --------------------------------------------------------------------------

/// The key that people press to get rid of a question must not change anything.
#[tokio::test]
async fn enter_never_lifts_a_ban_and_only_y_does() {
    let mut site = site().await;
    press(&mut site.state, KeyCode::Down);
    for key in [KeyCode::Enter, KeyCode::Char('n'), KeyCode::Esc, KeyCode::Char('q')] {
        press(&mut site.state, KeyCode::Char('u'));
        assert!(site.state.question.is_some());
        assert_eq!(press(&mut site.state, key), KeyOutcome::Continue, "{key:?}");
        assert_eq!(site.state.question, None, "{key:?}");
        assert!(shown(&mut site.state).contains("Nothing changed"), "{key:?}");
    }
    press(&mut site.state, KeyCode::Char('u'));
    for key in [KeyCode::Char(' '), KeyCode::Char('u'), KeyCode::Tab, KeyCode::Char('b')] {
        assert_eq!(press(&mut site.state, key), KeyOutcome::Continue);
        assert!(site.state.question.is_some(), "{key:?} is no answer");
    }
    let lifted = press(&mut site.state, KeyCode::Char('y'));
    assert_eq!(lifted, KeyOutcome::ConfirmUnban("203.0.113.7".parse().expect("target")));
}

#[tokio::test]
async fn the_question_leaves_the_reason_on_screen() {
    let mut site = site().await;
    press(&mut site.state, KeyCode::Down);
    open_story(&mut site.state, &site.store, KeyCode::Char('u')).await;
    for (width, height) in [(80, 24), (60, 24)] {
        let buf = draw(&mut site.state, width, height);
        let frame = text(&buf);
        assert!(frame.contains("Lift the ban on 203.0.113.7?"), "{width}:\n{frame}");
        assert!(frame.contains("asked for /.env") && frame.contains("GET /.env"), "{width}:\n{frame}");
        let footer = row(&buf, height - 1);
        assert!(footer.find("Enter  no") < footer.find("y  yes, lift the ban"), "{footer}");
        assert!(footer.contains("y  yes, lift the ban"), "{footer}");
    }
}

#[tokio::test]
async fn the_mouse_answers_only_on_the_buttons() {
    let mut site = site().await;
    let state = &mut site.state;
    press(state, KeyCode::Down);
    for (yes, outcome) in [(false, KeyOutcome::Continue), (true, KeyOutcome::ConfirmUnban("203.0.113.7".parse().expect("target")))] {
        press(state, KeyCode::Char('u'));
        draw(state, 80, 24);
        assert_eq!(click(state, 20, 5, 1_000), KeyOutcome::Continue);
        assert!(state.question.is_some(), "a click on the story is no answer");
        let button = if yes { state.hitboxes.yes_btn } else { state.hitboxes.no_btn }.expect("button");
        assert_eq!(click(state, button.x + 1, button.y, 2_000), outcome);
        assert_eq!(state.question, None);
    }
}

#[tokio::test]
async fn who_is_not_banned_cannot_be_unbanned() {
    let mut site = site().await;
    assert_eq!(press(&mut site.state, KeyCode::Char('u')), KeyOutcome::Continue);
    assert_eq!((site.state.question, site.state.view()), (None, View::Home));
    assert!(shown(&mut site.state).contains("198.51.100.4 is not banned"));
}

/// Lifting the ban of a network frees everybody in it, so the question must say so.
#[tokio::test]
async fn an_address_held_by_its_network_asks_about_the_network() {
    let mut site = site().await;
    site.state.apply_bans(vec![ban("drop_cidr", "198.51.100.0/24")], true);
    let row = shown(&mut site.state);
    assert!(row.lines().any(|line| line.contains("198.51.100.4") && line.contains("banned, 29 min left")), "{row}");
    press(&mut site.state, KeyCode::Char('u'));
    assert_eq!(site.state.question, Some(Question::Lift("198.51.100.0/24".parse().expect("target"))));
    let frame = flowing(&shown(&mut site.state));
    assert!(frame.contains("whole network 198.51.100.0/24 (256 addresses, 1 attacker in the last 24 h)"), "{frame}");
}

#[tokio::test]
async fn of_several_addresses_the_question_names_the_banned_one() {
    let mut site = site().await;
    let t = now_ms();
    trip(t - 3, "192.0.2.1", "exploit_trap:secret_file_probe").on("/.env").giving(&[8]).banning(600).save(&site.store).await;
    trip(t - 2, "192.0.2.2", "hard_canary_tripped").canary(8, CanaryKind::ApiKey).save(&site.store).await;
    load(&mut site.state, &site.store).await;
    assert!(shown(&mut site.state).contains("192.0.2.2 +1"));
    open_story(&mut site.state, &site.store, KeyCode::Char('u')).await;
    assert_eq!(site.state.question, Some(Question::Lift("192.0.2.1".parse().expect("target"))));
    let frame = shown(&mut site.state);
    assert!(frame.contains("ALSO      192.0.2.1 (banned") && flowing(&frame).contains("only one of them was given"), "{frame}");
    assert!(flowing(&frame).contains("192.0.2.1 took a fake API key at") && flowing(&frame).contains("and 192.0.2.2 used it at"), "{frame}");
    assert!(frame.contains("WHY       192.0.2.1 asked for /.env"), "{frame}");
}

// --- All bans -------------------------------------------------------------------------------

#[tokio::test]
async fn the_ban_list_has_bans_without_events_and_their_story_says_so() {
    let mut site = site().await;
    site.state.apply_bans(vec![ban("drop_ip", "192.0.2.200")], true);
    keys(&mut site.state, "b");
    assert!(shown(&mut site.state).contains("1 in force"));
    open_story(&mut site.state, &site.store, KeyCode::Enter).await;
    let frame = shown(&mut site.state);
    assert!(frame.contains("192.0.2.200 · banned until") && frame.contains("another node"), "{frame}");
}

#[tokio::test]
async fn the_story_of_a_banned_network_names_the_address_that_caused_it() {
    let mut site = site().await;
    let cidr = "192.0.2.0/24".parse().expect("net");
    let drop = EnforcementAction::DropCidr { cidr, ttl_secs: 600 };
    trip(now_ms() - 5, "192.0.2.77", "scanner_heuristic_drop").doing(drop).save(&site.store).await;
    load(&mut site.state, &site.store).await;
    keys(&mut site.state, "b");
    open_story(&mut site.state, &site.store, KeyCode::Enter).await;
    let frame = shown(&mut site.state);
    assert!(frame.contains("192.0.2.0/24 · banned from") && frame.contains("192.0.2.77 asked for many decoy"), "{frame}");
}

#[test]
fn saved_bans_are_never_shown_as_the_ones_in_force() {
    let mut state = live_state();
    state.apply_bans(vec![ban("drop_ip", "203.0.113.7")], false);
    keys(&mut state, "b");
    let frame = shown(&mut state);
    assert!(frame.contains("1 saved") && !frame.contains("in force"), "{frame}");
}

// --- Small, light and colourless terminals --------------------------------------------------

#[tokio::test]
async fn at_60_columns_nothing_that_matters_is_cut() {
    let mut site = site().await;
    for width in [60, 80, 120] {
        let frame = text(&draw(&mut site.state, width, 24));
        for part in ["ALL WELL", "nothing needs you", "203.0.113.7", "198.51.100.4", "not banned", "hidden link"] {
            assert!(frame.contains(part), "{part} at {width}:\n{frame}");
        }
    }
    let long = "2001:db8:cafe:1234:5678:9abc:def0:1234";
    trip(now_ms() - 1, long, "decoy_probe").banning(600).save(&site.store).await;
    load(&mut site.state, &site.store).await;
    let frame = text(&draw(&mut site.state, 60, 24));
    assert!(frame.contains(long) && frame.contains("banned"), "{frame}");
}

#[tokio::test]
async fn without_colours_the_selection_is_still_visible() {
    let mut site = site().await;
    site.state.color = false;
    let buf = draw(&mut site.state, 80, 24);
    assert!(buf.content.iter().all(|cell| (cell.fg, cell.bg) == (Color::Reset, Color::Reset)));
    let marked: Vec<u16> = (0..24).filter(|y| buf[(1, *y)].modifier.contains(Modifier::REVERSED)).collect();
    assert_eq!(marked.len(), 1);
    assert!(row(&buf, marked[0]).starts_with(" > 198.51.100.4"), "{}", row(&buf, marked[0]));
}

/// The names of paths come from the attacker.
#[tokio::test]
async fn text_of_attackers_never_reaches_the_terminal_raw() {
    let mut site = site().await;
    trip(now_ms() - 1, "192.0.2.9", "exploit_trap:secret_file_probe\u{1b}[2J")
        .on("/.env\u{1b}]0;x\u{7}\u{202e}")
        .save(&site.store)
        .await;
    load(&mut site.state, &site.store).await;
    let home = shown(&mut site.state);
    open_story(&mut site.state, &site.store, KeyCode::Enter).await;
    let frame = home + &shown(&mut site.state);
    assert!(frame.contains("192.0.2.9"));
    assert!(!frame.chars().any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'), "{frame:?}");
}

#[test]
fn a_paused_screen_says_so() {
    let mut state = live_state();
    press(&mut state, KeyCode::Char(' '));
    assert!(row(&draw(&mut state, 80, 24), 0).contains("PAUSED") && state.paused);
    press(&mut state, KeyCode::Char(' '));
    assert!(!row(&draw(&mut state, 80, 24), 0).contains("PAUSED"));
}

#[test]
fn the_demo_lifts_no_ban_and_plays_again_only_when_it_is_over() {
    let mut state = TuiState::new_demo("http://127.0.0.1:9090/metrics".to_owned(), now_ms());
    state.apply_bans(vec![ban("tarpit_ip", "198.51.100.77")], true);
    state.demo_line = Some("Demo: 198.51.100.77 reads fake pages".to_owned());
    assert!(shown(&mut state).contains("Demo: 198.51.100.77 reads fake pages"));
    keys(&mut state, "b");
    let footer = row(&draw(&mut state, 80, 24), 23);
    assert!(footer.contains("Enter why") && !footer.contains("lift the ban"), "{footer}");
    press(&mut state, KeyCode::Char('u'));
    assert_eq!(state.question, None);
    assert!(shown(&mut state).contains("In the demo no ban can be lifted"));
    state.toast = None;
    press(&mut state, KeyCode::Enter);
    let footer = row(&draw(&mut state, 80, 24), 23);
    assert!(footer.contains("Esc back") && !footer.contains("lift the ban"), "{footer}");
    press(&mut state, KeyCode::Esc);
    assert_eq!(press(&mut state, KeyCode::Char('r')), KeyOutcome::Continue);
    state.demo_done = true;
    press(&mut state, KeyCode::Esc);
    state.toast = None;
    let footer = row(&draw(&mut state, 80, 24), 23);
    assert!(footer.contains("r play again") && !footer.contains("lift a ban"), "{footer}");
    assert_eq!(press(&mut state, KeyCode::Char('r')), KeyOutcome::ReplayDemo);
}
