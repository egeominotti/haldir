use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::state::{ActiveTab, BanRow, EventRow, TOAST_TTL_MS, TuiState};
use super::ui::{BRAND, MUTED, SUBTLE, WARN};

/// Maximum length (in Unicode scalar values) accepted in the interactive `/` search bar.
pub const MAX_SEARCH_QUERY_CHARS: usize = 64;

/// Quick category filter cycled with `f` across events, active bans, and live maze views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EventFilter {
    #[default]
    All,
    Tarpit,
    Block,
    WafExploit,
    Shadow,
}

impl EventFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Tarpit,
            Self::Tarpit => Self::Block,
            Self::Block => Self::WafExploit,
            Self::WafExploit => Self::Shadow,
            Self::Shadow => Self::All,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Tarpit => "TARPIT",
            Self::Block => "BLOCK",
            Self::WafExploit => "WAF/EXPLOIT",
            Self::Shadow => "SHADOW",
        }
    }

    pub fn matches_event(self, ev: &EventRow) -> bool {
        let dec = ev.decision.to_ascii_lowercase();
        let reason = ev.reason.to_ascii_lowercase();
        match self {
            Self::All => true,
            Self::Tarpit => dec.contains("tarpit") || reason.contains("tarpit"),
            Self::Block => {
                dec.contains("block")
                    || dec.contains("drop")
                    || dec.contains("deny")
                    || dec.contains("isolate")
            }
            Self::WafExploit => {
                dec.contains("waf")
                    || dec.contains("exploit")
                    || reason.contains("waf")
                    || reason.contains("exploit")
            }
            Self::Shadow => ev.shadow_mode,
        }
    }

    pub fn matches_ban(self, ban: &BanRow) -> bool {
        let action = ban.action.to_ascii_lowercase();
        let target = ban.target.to_ascii_lowercase();
        match self {
            Self::All => true,
            Self::Tarpit => action.contains("tarpit"),
            Self::Block => {
                action.contains("drop") || action.contains("block") || action.contains("isolate")
            }
            Self::WafExploit => target.contains("waf") || target.contains("exploit"),
            Self::Shadow => action.contains("audit") || target.contains("shadow"),
        }
    }
}

/// Record currently highlighted for the `Enter` Incident Inspector modal.
#[derive(Debug, Clone, Copy)]
pub enum InspectTarget<'a> {
    Event(&'a EventRow),
    Ban(&'a BanRow),
}

/// Returns `true` when any event field contains `query` (ASCII case-insensitive).
pub fn event_matches_query(ev: &EventRow, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    [
        ev.time.as_str(),
        ev.decision.as_str(),
        ev.actor_class.as_str(),
        ev.actor.as_str(),
        ev.reason.as_str(),
    ]
    .iter()
    .any(|field| field.to_ascii_lowercase().contains(&q))
}

/// Returns `true` when any ban field contains `query` (ASCII case-insensitive).
pub fn ban_matches_query(ban: &BanRow, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    [
        ban.id.as_str(),
        ban.action.as_str(),
        ban.target.as_str(),
        ban.status.as_str(),
        ban.created.as_str(),
    ]
    .iter()
    .any(|field| field.to_ascii_lowercase().contains(&q))
}

/// Returns `true` for live events relevant to the `[4] Live Maze` production tarpit stream.
pub fn is_tarpit_or_ai_event(ev: &EventRow) -> bool {
    let dec = ev.decision.to_ascii_lowercase();
    let cls = ev.actor_class.to_ascii_lowercase();
    let reason = ev.reason.to_ascii_lowercase();
    dec.contains("tarpit")
        || cls.contains("aiagent")
        || reason.contains("tarpit")
        || reason.contains("waf_alert")
        || reason.contains("exploit_trap")
}

impl TuiState {
    pub fn has_active_filter(&self) -> bool {
        self.search_editing || !self.search_query.is_empty() || self.filter != EventFilter::All
    }

    pub fn filtered_events(&self) -> Vec<&EventRow> {
        self.events
            .iter()
            .filter(|ev| {
                self.filter.matches_event(ev) && event_matches_query(ev, &self.search_query)
            })
            .collect()
    }

    pub fn filtered_bans(&self) -> Vec<&BanRow> {
        self.bans
            .iter()
            .filter(|ban| {
                self.filter.matches_ban(ban) && ban_matches_query(ban, &self.search_query)
            })
            .collect()
    }

    pub fn live_maze_events(&self) -> Vec<&EventRow> {
        self.events
            .iter()
            .filter(|ev| {
                is_tarpit_or_ai_event(ev)
                    && self.filter.matches_event(ev)
                    && event_matches_query(ev, &self.search_query)
            })
            .collect()
    }

    pub fn selected_inspect_target(&self) -> Option<InspectTarget<'_>> {
        match self.tab {
            ActiveTab::Overview => {
                self.filtered_events().get(self.event_scroll).copied().map(InspectTarget::Event)
            }
            ActiveTab::Bans => {
                self.filtered_bans().get(self.ban_selected).copied().map(InspectTarget::Ban)
            }
            ActiveTab::Maze if self.maze.is_none() => {
                self.live_maze_events().get(self.hop_scroll).copied().map(InspectTarget::Event)
            }
            ActiveTab::Maze | ActiveTab::Traps => None,
        }
    }

    pub fn set_toast(&mut self, message: String, now_ms: u64) {
        self.toast = Some((message, now_ms.saturating_add(TOAST_TTL_MS)));
    }

    pub fn active_toast(&self, now_ms: u64) -> Option<&str> {
        let (msg, expires_at_ms) = self.toast.as_ref()?;
        (now_ms < *expires_at_ms).then_some(msg.as_str())
    }

    pub fn prune_toast(&mut self, now_ms: u64) {
        if self.toast.as_ref().is_some_and(|(_, exp)| now_ms >= *exp) {
            self.toast = None;
        }
    }

    pub fn reset_selections(&mut self) {
        self.ban_selected = 0;
        self.event_scroll = 0;
        self.hop_scroll = 0;
    }

    pub fn clamp_selections(&mut self) {
        let ban_len = self.filtered_bans().len();
        let event_len = self.filtered_events().len();
        let maze_len = if self.maze.is_some() {
            self.demo_hop_log.len()
        } else {
            self.live_maze_events().len()
        };
        self.ban_selected = self.ban_selected.min(ban_len.saturating_sub(1));
        self.event_scroll = self.event_scroll.min(event_len.saturating_sub(1));
        self.hop_scroll = self.hop_scroll.min(maze_len.saturating_sub(1));
    }
}

/// Renders the compact inline search & quick-filter bar when active.
pub(crate) fn render_filter_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let filter_style = if state.filter == EventFilter::All {
        Style::default().fg(SUBTLE)
    } else {
        Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD)
    };
    let search_val = if state.search_editing {
        format!("/{}_", state.search_query)
    } else if state.search_query.is_empty() {
        "/(none)".to_owned()
    } else {
        format!("/{}", state.search_query)
    };
    let search_style = if state.search_editing {
        Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD)
    } else if state.search_query.is_empty() {
        Style::default().fg(MUTED)
    } else {
        Style::default().fg(Color::Black).bg(BRAND).add_modifier(Modifier::BOLD)
    };
    let hint = if state.search_editing {
        "  [Enter apply · Esc clear]"
    } else {
        "  [/ search · f cycle · c clear]"
    };
    let line = Line::from(vec![
        Span::styled(" FILTER ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {} ", state.filter.label()), filter_style),
        Span::styled("  SEARCH ", Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" {search_val} "), search_style),
        Span::styled(hint, Style::default().fg(SUBTLE)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}
