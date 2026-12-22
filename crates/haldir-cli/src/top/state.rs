use std::collections::VecDeque;

use haldir_core::CoordinatedCampaign;

pub use super::active_tab::ActiveTab;
use super::filters::EventFilter;
pub use super::model::{
    BanRow, DashboardState, EventRow, MazeProgress, MetricsSnapshot, StoreSnapshot, StoreView,
};
use super::mouse::UiHitboxes;
use super::selection::{InspectedRecord, ListView};
use super::toast::Toast;
use super::unban::UnbanTarget;

pub const SPARKLINE_CAPACITY: usize = 60;
pub const HOP_LOG_CAPACITY: usize = 96;
pub const MAX_AUDIT_EVENTS: usize = 60;

/// Complete mutable UI state rendered by the interactive `ratatui` dashboard.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub tab: ActiveTab,
    pub online: bool,
    /// No poll has finished yet, so neither "live" nor "offline" is known.
    pub connecting: bool,
    pub is_demo: bool,
    pub demo_done: bool,
    pub paused: bool,
    pub show_help: bool,
    pub show_detail: bool,
    pub inspected: Option<InspectedRecord>,
    pub confirm_unban: Option<UnbanTarget>,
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
    /// Interface clock; keeps running while polling is paused.
    pub now_ms: u64,
    pub error_note: Option<String>,
    /// Problems found at startup, for example an unusable configuration file or database.
    pub startup_notes: Vec<String>,
    /// Why the ban list or the database rows on screen are not the live ones.
    pub bans_note: Option<String>,
    pub store_note: Option<String>,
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
    pub toast: Option<Toast>,
    pub event_scroll: usize,
    pub ban_selected: usize,
    pub hop_scroll: usize,
    pub event_view: ListView,
    pub ban_view: ListView,
    pub hop_view: ListView,
    /// First visible line of the Traps side panel, and how far it can go.
    pub traps_scroll: usize,
    pub traps_max_scroll: usize,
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
            connecting: false,
            is_demo: false,
            demo_done: false,
            paused: false,
            show_help: false,
            show_detail: false,
            inspected: None,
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
            now_ms: started_at_ms,
            error_note: None,
            startup_notes: Vec::new(),
            bans_note: None,
            store_note: None,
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
            sparkline_title: "REQUESTS PER POLL".to_owned(),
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
            event_view: ListView::default(),
            ban_view: ListView::default(),
            hop_view: ListView::default(),
            traps_scroll: 0,
            traps_max_scroll: 0,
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

    pub fn push_hop(&mut self, entry: String) {
        if self.demo_hop_log.len() >= HOP_LOG_CAPACITY {
            let _ = self.demo_hop_log.pop_front();
        }
        self.demo_hop_log.push_back(entry);
    }

    pub fn apply_store_view(&mut self, view: Option<StoreView>) {
        let marks = self.mark_selection();
        match view {
            Some(v) => {
                self.campaigns = v.coordinated_campaigns;
                self.events = v.event_rows;
                if !self.bans_live_ram {
                    self.bans = v.ban_rows;
                }
                self.store = Some(StoreSnapshot { active_enforcements: self.bans.len(), ..v.summary });
            }
            None => {
                self.campaigns.clear();
                self.events.clear();
                if !self.bans_live_ram {
                    self.bans.clear();
                }
                self.store = None;
            }
        }
        self.restore_selection(marks);
    }

    /// Shows the bans the daemon enforces in memory instead of the saved ones.
    pub fn apply_live_bans(&mut self, bans: Vec<BanRow>) {
        let marks = self.mark_selection();
        self.bans_live_ram = true;
        self.bans = bans;
        self.restore_selection(marks);
    }

    pub fn any_modal_open(&self) -> bool {
        self.show_help || self.show_detail || self.confirm_unban.is_some() || self.confirm_requeue
    }

    pub fn close_all_modals(&mut self) {
        self.show_help = false;
        self.close_inspector();
        self.confirm_unban = None;
        self.confirm_requeue = false;
    }
}
