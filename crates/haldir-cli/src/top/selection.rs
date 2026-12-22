use super::filters::{EventFilter, InspectTarget};
use super::state::{ActiveTab, BanRow, EventRow, TuiState};

/// Position of one list: the highlighted row, the first visible row, and whether the operator
/// chose that row with a click. An untouched cursor on the first row keeps following the newest.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListView {
    pub start: usize,
    pub pinned: bool,
}

/// Owned copy of the record open in the Inspector, so that new data cannot swap it.
#[derive(Debug, Clone)]
pub enum InspectedRecord {
    Event(EventRow),
    Ban(BanRow),
}

/// Rows the operator had selected before a refresh replaced the lists.
pub(crate) struct Marks {
    event: Option<EventRow>,
    hop: Option<EventRow>,
    ban: Option<BanRow>,
}

impl TuiState {
    pub(crate) fn mark_selection(&self) -> Marks {
        let chosen = |index: usize, view: ListView| index > 0 || view.pinned;
        Marks {
            event: chosen(self.event_scroll, self.event_view)
                .then(|| self.filtered_events().get(self.event_scroll).copied().cloned())
                .flatten(),
            hop: (self.maze.is_none() && chosen(self.hop_scroll, self.hop_view))
                .then(|| self.live_maze_events().get(self.hop_scroll).copied().cloned())
                .flatten(),
            ban: chosen(self.ban_selected, self.ban_view)
                .then(|| self.filtered_bans().get(self.ban_selected).copied().cloned())
                .flatten(),
        }
    }

    /// Puts each cursor back on the row it was on, and scrolls by the same amount so the row also
    /// stays at the same height on screen.
    pub(crate) fn restore_selection(&mut self, marks: Marks) {
        if let Some(old) = marks.event {
            let rows = self.filtered_events();
            let at = find_event(&rows, &old);
            follow_row(&mut self.event_scroll, &mut self.event_view, at);
        }
        if let Some(old) = marks.hop {
            let rows = self.live_maze_events();
            let at = find_event(&rows, &old);
            follow_row(&mut self.hop_scroll, &mut self.hop_view, at);
        }
        if let Some(old) = marks.ban {
            let rows = self.filtered_bans();
            let same = |b: &&BanRow| b.action == old.action && b.target == old.target;
            // An expired or lifted ban leaves the cursor where it was, on its neighbour.
            let at = rows
                .iter()
                .position(|b| same(b) && b.id == old.id)
                .or_else(|| rows.iter().position(same))
                .unwrap_or(self.ban_selected);
            follow_row(&mut self.ban_selected, &mut self.ban_view, at);
        }
        self.clamp_selections();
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

    /// Record an action applies to: the one open in the Inspector, otherwise the highlighted row.
    pub(crate) fn action_target(&self) -> Option<InspectTarget<'_>> {
        match &self.inspected {
            Some(InspectedRecord::Event(ev)) if self.show_detail => Some(InspectTarget::Event(ev)),
            Some(InspectedRecord::Ban(ban)) if self.show_detail => Some(InspectTarget::Ban(ban)),
            _ => self.selected_inspect_target(),
        }
    }

    pub(crate) fn open_inspector(&mut self) {
        let record = match self.selected_inspect_target() {
            Some(InspectTarget::Event(ev)) => InspectedRecord::Event(ev.clone()),
            Some(InspectTarget::Ban(ban)) => InspectedRecord::Ban(ban.clone()),
            None => return,
        };
        self.inspected = Some(record);
        self.show_detail = true;
    }

    pub(crate) fn close_inspector(&mut self) {
        self.show_detail = false;
        self.inspected = None;
    }

    pub(crate) fn set_tab(&mut self, tab: ActiveTab) {
        self.tab = tab;
        if tab == ActiveTab::Bans && !EventFilter::FOR_BANS.contains(&self.filter) {
            self.filter = EventFilter::All;
            self.reset_selections();
        }
    }

    pub(crate) fn cycle_filter(&mut self) {
        match self.tab {
            // Nothing on this tab is filtered; changing it here would only surprise later.
            ActiveTab::Traps => return,
            ActiveTab::Bans => self.filter = self.filter.next_for_bans(),
            ActiveTab::Overview | ActiveTab::Maze => self.filter = self.filter.next(),
        }
        self.reset_selections();
    }

    pub(crate) fn clear_filters(&mut self) {
        self.search_query.clear();
        self.search_editing = false;
        self.filter = EventFilter::All;
        self.reset_selections();
    }

    pub(crate) fn scroll_active(&mut self, delta: isize) {
        let step = delta.unsigned_abs();
        let now = self.active_pos();
        self.place_cursor(if delta < 0 { now.saturating_sub(step) } else { now.saturating_add(step) });
    }

    /// Moves the cursor (or the Traps panel) to `pos`, clamped to the last row.
    pub(crate) fn place_cursor(&mut self, pos: usize) {
        let pos = pos.min(self.active_len().saturating_sub(1));
        match self.tab {
            ActiveTab::Overview => (self.event_scroll, self.event_view.pinned) = (pos, false),
            ActiveTab::Bans => (self.ban_selected, self.ban_view.pinned) = (pos, false),
            ActiveTab::Maze => (self.hop_scroll, self.hop_view.pinned) = (pos, false),
            ActiveTab::Traps => self.traps_scroll = pos,
        }
    }

    /// Selects a clicked row and keeps it selected while new rows arrive.
    pub(crate) fn pin_row(&mut self, index: usize) -> bool {
        if self.tab == ActiveTab::Traps || index >= self.active_len() {
            return false;
        }
        self.place_cursor(index);
        match self.tab {
            ActiveTab::Overview => self.event_view.pinned = true,
            ActiveTab::Bans => self.ban_view.pinned = true,
            ActiveTab::Maze | ActiveTab::Traps => self.hop_view.pinned = true,
        }
        true
    }

    pub(crate) fn active_pos(&self) -> usize {
        match self.tab {
            ActiveTab::Overview => self.event_scroll,
            ActiveTab::Bans => self.ban_selected,
            ActiveTab::Maze => self.hop_scroll,
            ActiveTab::Traps => self.traps_scroll,
        }
    }

    fn active_len(&self) -> usize {
        match self.tab {
            ActiveTab::Overview => self.filtered_events().len(),
            ActiveTab::Bans => self.filtered_bans().len(),
            ActiveTab::Maze if self.maze.is_some() => self.demo_hop_log.len(),
            ActiveTab::Maze => self.live_maze_events().len(),
            ActiveTab::Traps => self.traps_max_scroll.saturating_add(1),
        }
    }

    pub fn reset_selections(&mut self) {
        (self.event_scroll, self.event_view) = (0, ListView::default());
        (self.ban_selected, self.ban_view) = (0, ListView::default());
        (self.hop_scroll, self.hop_view) = (0, ListView::default());
    }

    pub fn clamp_selections(&mut self) {
        let last = |len: usize| len.saturating_sub(1);
        self.ban_selected = self.ban_selected.min(last(self.filtered_bans().len()));
        self.event_scroll = self.event_scroll.min(last(self.filtered_events().len()));
        let hops = if self.maze.is_some() {
            self.demo_hop_log.len()
        } else {
            self.live_maze_events().len()
        };
        self.hop_scroll = self.hop_scroll.min(last(hops));
    }
}

/// Index of `old`, or the last row once newer events have pushed it out of the retained window.
fn find_event(rows: &[&EventRow], old: &EventRow) -> usize {
    rows.iter()
        .position(|ev| {
            ev.timestamp_ms == old.timestamp_ms
                && ev.actor == old.actor
                && ev.reason == old.reason
                && ev.decision == old.decision
        })
        .unwrap_or(rows.len().saturating_sub(1))
}

fn follow_row(cursor: &mut usize, view: &mut ListView, at: usize) {
    view.start = view.start.saturating_add(at).saturating_sub(*cursor);
    *cursor = at;
}
