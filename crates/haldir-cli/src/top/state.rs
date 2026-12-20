use std::collections::VecDeque;

use haldir_storage::StoreCounts;

pub const SPARKLINE_CAPACITY: usize = 60;
pub const HOP_LOG_CAPACITY: usize = 96;
pub const MAX_AUDIT_EVENTS: usize = 60;

/// Interactive dashboard tabs rendered inside `haldir top`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveTab {
    #[default]
    Overview,
    Bans,
    Traps,
    Maze,
}

impl ActiveTab {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Bans, Self::Traps, Self::Maze];

    pub const fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Bans => 1,
            Self::Traps => 2,
            Self::Maze => 3,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview", Self::Bans => "2 Active Bans",
            Self::Traps => "3 Traps & Canaries", Self::Maze => "4 Live Maze",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Bans, Self::Bans => Self::Traps,
            Self::Traps => Self::Maze, Self::Maze => Self::Overview,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Overview => Self::Maze, Self::Bans => Self::Overview,
            Self::Traps => Self::Bans, Self::Maze => Self::Traps,
        }
    }

    pub const fn from_digit(ch: char) -> Option<Self> {
        match ch {
            '1' => Some(Self::Overview), '2' => Some(Self::Bans),
            '3' => Some(Self::Traps), '4' => Some(Self::Maze), _ => None,
        }
    }
}

/// Parsed Prometheus counters and gauges exposed by Haldir's `/metrics` endpoint.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricsSnapshot {
    pub runtime_up: Option<f64>,
    pub rehydrated_enforcements: u64,
    pub check_allow: u64,
    pub check_tarpit: u64,
    pub check_block: u64,
    pub inline_fail_open: u64,
    pub inline_shed: u64,
    pub tarpit_shed: u64,
    pub vlm_trap_trips: u64,
    pub mcp_bait_trips: u64,
    pub waf_bridge_alerts: u64,
    pub exploit_traps: u64,
    pub ingest_canary_trips: u64,
    pub ingest_auth_failed: u64,
    pub persist_dropped: u64,
    pub ssh_tarpit_sessions: u64,
    pub ssh_tarpit_shed: u64,
    pub ssh_connections_shed: u64,
    pub ssh_sessions_shed: u64,
    pub ssh_proxy_v2_rejected: u64,
    pub ssh_sanitizer_blocked: u64,
    pub http_connections_shed: u64,
    pub proxy_v2_rejected: u64,
    pub tls_handshake_errors: u64,
}

/// One active delivered enforcement row formatted for the Active Bans table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanRow {
    pub id: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub created: String,
}

/// One structured audit event formatted for the scrollable Live Event Stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub time: String,
    pub decision: String,
    pub actor_class: String,
    pub actor: String,
    pub reason: String,
    pub shadow_mode: bool,
}

/// Optional snapshot queried from Haldir's SQLite WAL database.
#[derive(Debug, Clone, Default)]
pub struct StoreSnapshot {
    pub counts: StoreCounts,
    pub active_enforcements: usize,
    pub recent_events: Vec<String>,
}

/// Extended store payload used by the interactive `ratatui` dashboard.
#[derive(Debug, Clone, Default)]
pub struct StoreView {
    pub summary: StoreSnapshot,
    pub ban_rows: Vec<BanRow>,
    pub event_rows: Vec<EventRow>,
}

/// Progress telemetry for the self-contained deterministic zero-LLM maze demo.
#[derive(Debug, Clone, Default)]
pub struct MazeProgress {
    pub step: usize,
    pub total_steps: usize,
    pub remaining_fake_links: usize,
    pub llm_calls: u64,
    pub upstream_hits: u64,
    pub bait_comment: Option<String>,
    pub entry_trap_path: Option<String>,
    pub last_node_path: Option<String>,
}

/// Complete view model rendered by [`crate::top::plain::render_dashboard`].
#[derive(Debug, Clone)]
pub struct DashboardState {
    pub title: String,
    pub online: bool,
    pub mode_label: String,
    pub source_label: String,
    pub error_note: Option<String>,
    pub metrics: MetricsSnapshot,
    pub store: Option<StoreSnapshot>,
    pub maze: Option<MazeProgress>,
    pub events: Vec<String>,
}

/// Complete mutable UI state rendered by the interactive `ratatui` dashboard.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub tab: ActiveTab,
    pub online: bool,
    pub is_demo: bool,
    pub demo_done: bool,
    pub paused: bool,
    pub show_help: bool,
    pub mode_label: String,
    pub source_label: String,
    pub check_addr: Option<String>,
    pub sqlite_label: Option<String>,
    pub config_source: Option<String>,
    pub interval_ms: u64,
    pub started_at_ms: u64,
    pub last_updated_ms: u64,
    pub error_note: Option<String>,
    pub metrics: MetricsSnapshot,
    pub store: Option<StoreSnapshot>,
    pub bans: Vec<BanRow>,
    pub events: Vec<EventRow>,
    pub maze: Option<MazeProgress>,
    pub demo_tarpit_hits: u64,
    pub demo_html_trap_hits: u64,
    pub demo_hop_log: VecDeque<String>,
    pub sparkline: VecDeque<u64>,
    pub sparkline_title: String,
    pub event_scroll: usize,
    pub ban_selected: usize,
    pub hop_scroll: usize,
}

impl TuiState {
    pub fn new_live(
        source_label: String,
        mode_label: String,
        interval_ms: u64,
        started_at_ms: u64,
    ) -> Self {
        Self {
            tab: ActiveTab::Overview,
            online: false,
            is_demo: false,
            demo_done: false,
            paused: false,
            show_help: false,
            mode_label,
            source_label,
            check_addr: None,
            sqlite_label: None,
            config_source: None,
            interval_ms,
            started_at_ms,
            last_updated_ms: started_at_ms,
            error_note: None,
            metrics: MetricsSnapshot::default(),
            store: None,
            bans: Vec::new(),
            events: Vec::new(),
            maze: None,
            demo_tarpit_hits: 0,
            demo_html_trap_hits: 0,
            demo_hop_log: VecDeque::new(),
            sparkline: VecDeque::with_capacity(SPARKLINE_CAPACITY),
            sparkline_title: "ACTIVITY TREND (decisions + traps, last 60 ticks)".to_owned(),
            event_scroll: 0,
            ban_selected: 0,
            hop_scroll: 0,
        }
    }

    pub fn new_demo(source_label: String, interval_ms: u64, started_at_ms: u64) -> Self {
        let mut s =
            Self::new_live(source_label, "demo/zero-LLM".to_owned(), interval_ms, started_at_ms);
        s.tab = ActiveTab::Maze;
        s.online = true;
        s.is_demo = true;
        s.sparkline_title = "UNEXPLORED FAKE LINKS (maze growth per hop)".to_owned();
        s
    }

    pub fn effective_tarpit(&self) -> u64 {
        self.metrics.check_tarpit.saturating_add(self.demo_tarpit_hits)
    }

    pub fn total_decisions(&self) -> u64 {
        self.metrics
            .check_allow
            .saturating_add(self.effective_tarpit())
            .saturating_add(self.metrics.check_block)
            .saturating_add(self.metrics.rehydrated_enforcements)
    }

    pub fn total_traps(&self) -> u64 {
        self.demo_html_trap_hits
            .saturating_add(self.metrics.mcp_bait_trips)
            .saturating_add(self.metrics.vlm_trap_trips)
            .saturating_add(self.metrics.waf_bridge_alerts)
            .saturating_add(self.metrics.exploit_traps)
            .saturating_add(self.metrics.ssh_tarpit_sessions)
            .saturating_add(self.metrics.ingest_canary_trips)
    }

    pub fn push_sparkline(&mut self, value: u64) {
        if self.sparkline.len() >= SPARKLINE_CAPACITY {
            let _ = self.sparkline.pop_front();
        }
        self.sparkline.push_back(value);
    }

    pub fn push_hop(&mut self, entry: String) {
        if self.demo_hop_log.len() >= HOP_LOG_CAPACITY {
            let _ = self.demo_hop_log.pop_front();
        }
        self.demo_hop_log.push_back(entry);
    }

    pub fn apply_store_view(&mut self, view: Option<StoreView>) {
        match view {
            Some(v) => {
                self.store = Some(v.summary);
                self.bans = v.ban_rows;
                self.events = v.event_rows;
            }
            None => {
                self.store = None;
                self.bans.clear();
                self.events.clear();
            }
        }
        self.clamp_selections();
    }

    pub fn clamp_selections(&mut self) {
        self.ban_selected = self.ban_selected.min(self.bans.len().saturating_sub(1));
        self.event_scroll = self.event_scroll.min(self.events.len().saturating_sub(1));
        self.hop_scroll = self.hop_scroll.min(self.demo_hop_log.len().saturating_sub(1));
    }
}
