//! Real-SQLite and `TestBackend` helpers shared by the `haldir top` regression suites.
#![allow(dead_code)]

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use haldir_cli::top::story::Subject;
use haldir_cli::top::teller::read_story;
use haldir_cli::top::window::EventWindow;
use haldir_cli::top::{BanRow, KeyOutcome, StoreView, TuiState, read_store_view, render_root};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_storage::{SavedRequest, SqliteStore, TripToSave};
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
        now_ms(),
    );
    state.online = true;
    state.last_answer_ms = Some(state.now_ms);
    state.watching_only = Some(false);
    state
}

/// One saved event. [`Trip::save`] writes it exactly like the daemon's own surfaces do.
pub struct Trip {
    pub at: u64,
    pub actor: ActorKey,
    pub kind: CanaryKind,
    pub canary: CanaryId,
    pub reason: String,
    pub path: Option<String>,
    pub action: EnforcementAction,
    pub decision: String,
    pub shadow: bool,
    /// What the daemon ordered besides, or for an action without a time of its own.
    pub orders: Vec<(EnforcementAction, u64)>,
    /// The planted keys that the visitor finds from then on.
    pub given: Vec<CanaryId>,
}

/// An address that only looked at a trap.
pub fn trip(at: u64, actor: &str, reason: &str) -> Trip {
    Trip {
        at,
        actor: ActorKey::Ip(ip(actor)),
        kind: CanaryKind::Route,
        canary: CanaryId([7; 8]),
        reason: reason.to_owned(),
        path: None,
        action: EnforcementAction::AuditOnly { reason: reason.to_owned() },
        decision: "tarpit".to_owned(),
        shadow: false,
        orders: Vec::new(),
        given: Vec::new(),
    }
}

impl Trip {
    pub fn by(mut self, actor: ActorKey) -> Self {
        self.actor = actor;
        self
    }

    pub fn ordering(mut self, action: EnforcementAction, ttl_secs: u64) -> Self {
        self.orders.push((action, ttl_secs));
        self
    }

    pub fn on(mut self, path: &str) -> Self {
        self.path = Some(path.to_owned());
        self
    }

    pub fn decided(mut self, decision: &str) -> Self {
        self.decision = decision.to_owned();
        self
    }

    pub fn doing(mut self, action: EnforcementAction) -> Self {
        self.action = action;
        self
    }

    /// Bans the address for so many seconds.
    pub fn banning(self, ttl_secs: u64) -> Self {
        let ip = self.actor.ip().expect("an address");
        self.doing(EnforcementAction::DropIp { ip, ttl_secs })
    }

    pub fn canary(mut self, id: u8, kind: CanaryKind) -> Self {
        (self.canary, self.kind) = (CanaryId([id; 8]), kind);
        self
    }

    pub fn giving(mut self, ids: &[u8]) -> Self {
        self.given = ids.iter().map(|id| CanaryId([*id; 8])).collect();
        self
    }

    pub fn audit(&self) -> AuditRecord {
        AuditRecord {
            timestamp_ms: self.at,
            actor: self.actor.clone(),
            actor_class: ActorClass::Unknown,
            containment: ContainmentState::Tarpitted,
            offense_count: 1,
            canary_id: Some(self.canary),
            canary_kind: Some(self.kind),
            action: Some(self.action.clone()),
            decision: self.decision.clone(),
            shadow_mode: self.shadow,
            reason: self.reason.clone(),
        }
    }

    pub async fn save(self, store: &SqliteStore) {
        let ttl_secs = match &self.action {
            EnforcementAction::DropIp { ttl_secs, .. }
            | EnforcementAction::DropCidr { ttl_secs, .. }
            | EnforcementAction::TarpitIp { ttl_secs, .. }
            | EnforcementAction::TarpitCidr { ttl_secs, .. } => Some(*ttl_secs),
            _ => None,
        };
        let own = ttl_secs.map(|ttl| (self.action.clone(), ttl));
        let cmds = own.into_iter().chain(self.orders.clone());
        let cmds = cmds.map(|(action, ttl)| EnforcementCommand::new(action, None, self.at, self.at, ttl));
        // The scanner of planted tokens names the place; every other surface names itself.
        let source = if self.reason.ends_with("canary_tripped") { "path" } else { self.reason.as_str() };
        let to_save = TripToSave {
            trip: CanaryTripRecord {
                timestamp_ms: self.at,
                actor: self.actor.clone(),
                canary_id: self.canary,
                kind: self.kind,
                token_hash: [9; 32],
                source: source.to_owned(),
                action: self.action.clone(),
                shadow_mode: self.shadow,
            },
            cmds: cmds.collect(),
            audit: self.audit(),
            offense: None,
            request: self.path.clone().map(|path| SavedRequest { method: Some("GET".to_owned()), path }),
            given_keys: self.given,
        };
        store.record_trip_async(&to_save).await.expect("record trip");
    }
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

pub fn drop_ip(actor: &str, ts: u64) -> EnforcementCommand {
    EnforcementCommand::new(
        EnforcementAction::DropIp { ip: ip(actor), ttl_secs: 3_600 }, None, ts, ts, 3_600,
    )
}

pub async fn record_waf(store: &SqliteStore, ts: u64, actor: &str) {
    trip(ts, actor, "zero_rule_waf:syntactic_sqli:union:query").on("/search").save(store).await;
}

pub async fn view(store: &SqliteStore) -> StoreView {
    read_store_view(store).await.expect("store view")
}

/// Reads the database the way a poll does.
pub async fn load(state: &mut TuiState, store: &SqliteStore) {
    let read = EventWindow::default().read(store, now_ms()).await.expect("events");
    state.apply_attackers(read.attackers);
    let view = view(store).await;
    state.counts = Some(view.summary.counts);
    state.apply_bans(view.ban_rows, false);
}

/// Presses a key that opens a story, and reads the story as the interface does.
pub async fn open_story(state: &mut TuiState, store: &SqliteStore, key: KeyCode) -> Subject {
    let KeyOutcome::ReadStory(subject) = press(state, key) else { panic!("{key:?} opened no story") };
    let told = read_story(Some(store), &subject).await;
    state.apply_story(&subject, told);
    subject
}

pub fn selected(state: &TuiState) -> String {
    state.selected_attacker().map(|attacker| attacker.who.to_string()).unwrap_or_default()
}

pub fn ban(action: &str, target: &str) -> BanRow {
    BanRow {
        id: "ram-001".to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        status: "active (29m50s)".to_owned(),
        created: "LIVE RAM".to_owned(),
        expires_at_ms: now_ms() + 1_790_000,
        allowlisted: false,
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

/// The text without the breaks at the end of the lines.
pub fn flowing(frame: &str) -> String {
    frame.split_whitespace().collect::<Vec<_>>().join(" ")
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
