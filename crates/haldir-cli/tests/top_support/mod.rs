//! Real-SQLite and `TestBackend` helpers shared by the `haldir top` regression suites.
#![allow(dead_code)]

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use haldir_cli::top::{BanRow, KeyOutcome, StoreView, TuiState, read_store_view, render_root};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::SqliteStore;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64
}

pub fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("ip")
}

pub fn live_state() -> TuiState {
    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "forward_auth".to_owned(),
        1000,
        now_ms(),
    );
    state.online = true;
    state
}

/// Persists one trip plus its audit row exactly like the daemon's own surfaces do.
pub fn record_trip(
    store: &SqliteStore,
    ts: u64,
    actor: &str,
    kind: CanaryKind,
    source: &str,
    reason: &str,
    cmds: &[EnforcementCommand],
) {
    let action = EnforcementAction::AuditOnly { reason: reason.to_owned() };
    let trip = CanaryTripRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(ip(actor)),
        canary_id: CanaryId([7; 8]),
        kind,
        token_hash: [9; 32],
        source: source.to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: ts,
        actor: ActorKey::Ip(ip(actor)),
        actor_class: ActorClass::Unknown,
        containment: ContainmentState::Tarpitted,
        offense_count: 1,
        canary_id: Some(CanaryId([7; 8])),
        canary_kind: Some(kind),
        action: Some(action),
        decision: "tarpit".to_owned(),
        shadow_mode: false,
        reason: reason.to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, cmds, &audit).expect("record trip");
}

pub fn record_waf(store: &SqliteStore, ts: u64, actor: &str) {
    record_trip(
        store, ts, actor, CanaryKind::SemanticNonce,
        "zero_rule_waf:syntactic_sqli", "zero_rule_waf:syntactic_sqli:union:query", &[],
    );
}

pub fn drop_ip(actor: &str, ts: u64) -> EnforcementCommand {
    EnforcementCommand::new(
        EnforcementAction::DropIp { ip: ip(actor), ttl_secs: 3_600 }, None, ts, ts, 3_600,
    )
}

pub async fn view(store: &SqliteStore) -> StoreView {
    read_store_view(store).await.expect("store view")
}

pub fn ban(action: &str, target: &str) -> BanRow {
    BanRow {
        id: "ram-001".to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        status: "active (29m50s)".to_owned(),
        created: "LIVE RAM".to_owned(),
    }
}

pub fn draw(state: &mut TuiState, width: u16, height: u16) -> Buffer {
    let mut term = Terminal::new(TestBackend::new(width, height)).expect("backend");
    term.draw(|f| render_root(f, state)).expect("draw");
    term.backend().buffer().clone()
}

pub fn text(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        out.push_str(&row(buf, y));
        out.push('\n');
    }
    out
}

pub fn row(buf: &Buffer, y: u16) -> String {
    (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
}

pub fn press(state: &mut TuiState, code: KeyCode) -> KeyOutcome {
    state.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
}

pub fn click(state: &mut TuiState, col: u16, line: u16, at_ms: u64) -> KeyOutcome {
    let event = MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: col,
        row: line,
        modifiers: KeyModifiers::NONE,
    };
    state.handle_mouse(event, at_ms)
}
