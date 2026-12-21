use std::collections::VecDeque;
use std::net::IpAddr;

use haldir_core::CoordinatedCampaign;

use super::filters::EventFilter;
pub use super::model::{
    BanRow, DashboardState, EventRow, MazeProgress, MetricsSnapshot, StoreSnapshot, StoreView,
};
use super::mouse::UiHitboxes;

pub const SPARKLINE_CAPACITY: usize = 60;
pub const HOP_LOG_CAPACITY: usize = 96;
pub const MAX_AUDIT_EVENTS: usize = 60;
pub const TOAST_TTL_MS: u64 = 5_000;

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
            Self::Overview => 0, Self::Bans => 1, Self::Traps => 2, Self::Maze => 3,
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

/// Complete mutable UI state rendered by the interactive `ratatui` dashboard.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub tab: ActiveTab,
    pub online: bool,
    pub is_demo: bool,
    pub demo_done: bool,
    pub paused: bool,
    pub show_help: bool,
    pub show_detail: bool,
    pub confirm_unban: Option<IpAddr>,
    pub confirm_requeue: bool,
    pub bans_live_ram: bool,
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
    pub campaigns: Vec<CoordinatedCampaign>,
    pub maze: Option<MazeProgress>,
    pub demo_tarpit_hits: u64,
    pub demo_html_trap_hits: u64,
    pub demo_hop_log: VecDeque<String>,
    pub sparkline: VecDeque<u64>,
    pub sparkline_title: String,
    pub prev_activity: Option<u64>,
    pub prev_sample_ms: Option<u64>,
    pub current_rps: f64,
    pub peak_rps: f64,
    pub filter: EventFilter,
    pub search_query: String,
    pub search_editing: bool,
    pub toast: Option<(String, u64)>,
    pub event_scroll: usize,
    pub ban_selected: usize,
    pub hop_scroll: usize,
    pub hitboxes: UiHitboxes,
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
            show_detail: false,
            confirm_unban: None,
            confirm_requeue: false,
            bans_live_ram: false,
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
            campaigns: Vec::new(),
            maze: None,
            demo_tarpit_hits: 0,
            demo_html_trap_hits: 0,
            demo_hop_log: VecDeque::new(),
            sparkline: VecDeque::with_capacity(SPARKLINE_CAPACITY),
            sparkline_title: "ACTIVITY DELTA (events/tick, last 60 ticks)".to_owned(),
            prev_activity: None,
            prev_sample_ms: None,
            current_rps: 0.0,
            peak_rps: 0.0,
            filter: EventFilter::All,
            search_query: String::new(),
            search_editing: false,
            toast: None,
            event_scroll: 0,
            ban_selected: 0,
            hop_scroll: 0,
            hitboxes: UiHitboxes::default(),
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

    pub fn effective_canary_trips(&self) -> u64 {
        if self.is_demo {
            self.demo_html_trap_hits
        } else {
            self.store.as_ref().map_or(0, |s| s.counts.canary_trips)
        }
    }

    pub fn total_decisions(&self) -> u64 {
        self.metrics
            .check_allow
            .saturating_add(self.effective_tarpit())
            .saturating_add(self.metrics.check_block)
            .saturating_add(self.metrics.rehydrated_enforcements)
    }

    pub fn total_traps(&self) -> u64 {
        self.effective_canary_trips()
            .saturating_add(self.metrics.mcp_bait_trips)
            .saturating_add(self.metrics.vlm_trap_trips)
            .saturating_add(self.metrics.waf_bridge_alerts)
            .saturating_add(self.metrics.waf_detections)
            .saturating_add(self.metrics.response_dlp_blocks)
            .saturating_add(self.metrics.exploit_traps)
            .saturating_add(self.metrics.internal_api_decoys)
            .saturating_add(self.metrics.decoy_service_events)
            .saturating_add(self.metrics.ssh_tarpit_sessions)
            .saturating_add(self.metrics.ssh_lateral_movement)
            .saturating_add(self.metrics.ingest_canary_trips)
    }

    /// Computes delta activity and live `req/s` rate without initial spike or restart underflow.
    pub fn record_live_sample(&mut self, now_ms: u64) {
        let activity = self.total_decisions().saturating_add(self.total_traps());
        match (self.prev_activity, self.prev_sample_ms) {
            (None, _) => {
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.current_rps = 0.0;
                self.push_sparkline(0);
            }
            (Some(prev), Some(prev_ms)) => {
                let delta = activity.saturating_sub(prev);
                let elapsed_ms = now_ms.saturating_sub(prev_ms);
                let rps = if elapsed_ms > 0 {
                    delta as f64 / (elapsed_ms as f64 / 1_000.0)
                } else {
                    0.0
                };
                self.current_rps = if rps.is_finite() { rps } else { 0.0 };
                if self.current_rps > self.peak_rps {
                    self.peak_rps = self.current_rps;
                }
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.push_sparkline(delta);
            }
            (Some(prev), None) => {
                let delta = activity.saturating_sub(prev);
                self.current_rps = 0.0;
                self.prev_activity = Some(activity);
                self.prev_sample_ms = Some(now_ms);
                self.push_sparkline(delta);
            }
        }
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
                self.campaigns = v.coordinated_campaigns;
                self.store = Some(v.summary);
                if !self.bans_live_ram { self.bans = v.ban_rows; }
                self.events = v.event_rows;
            }
            None => {
                self.campaigns.clear();
                self.store = None;
                if !self.bans_live_ram { self.bans.clear(); }
                self.events.clear();
            }
        }
        self.clamp_selections();
    }

    pub fn any_modal_open(&self) -> bool {
        self.show_help || self.show_detail || self.confirm_unban.is_some() || self.confirm_requeue
    }

    pub fn close_all_modals(&mut self) {
        self.show_help = false;
        self.show_detail = false;
        self.confirm_unban = None;
        self.confirm_requeue = false;
    }
}
