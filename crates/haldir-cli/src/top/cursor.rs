//! The highlighted row of each list, and which rows a search leaves.

use super::attackers::Attacker;
use super::bans::{Banned, Hold};
use super::state::{BanRow, TuiState, View};

/// Maximum length (in Unicode scalar values) accepted in the interactive `/` search bar.
pub const MAX_SEARCH_QUERY_CHARS: usize = 64;

/// An untouched cursor on the first row keeps following the newest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cursor {
    pub row: usize,
    /// First visible row.
    pub start: usize,
    /// The operator chose this row with a click.
    pub pinned: bool,
}

impl Cursor {
    pub(crate) fn is_chosen(self) -> bool {
        self.row > 0 || self.pinned
    }

    /// Moves with its record, and scrolls by the same amount so that it stays at the same height.
    pub(crate) fn follow(&mut self, at: Option<usize>) {
        if let Some(at) = at {
            self.start = self.start.saturating_add(at).saturating_sub(self.row);
            self.row = at;
        }
    }

    /// Rows to draw. The list scrolls only when the cursor would leave it, so a clicked row stays
    /// under the pointer.
    pub(crate) fn window(&mut self, total: usize, height: usize) -> std::ops::Range<usize> {
        let height = height.max(1);
        self.row = self.row.min(total.saturating_sub(1));
        let lowest = self.row.saturating_add(1).saturating_sub(height);
        self.start = self.start.min(total.saturating_sub(height)).clamp(lowest, self.row);
        self.start..self.start.saturating_add(height).min(total)
    }
}

impl BanRow {
    /// `address`, `network`, `session`, `pod` or `credential`.
    pub(crate) fn kind(&self) -> &'static str {
        let session = self.target.contains("(session:") || self.target.starts_with("sess:");
        match self.banned() {
            Banned::Who(super::attackers::Who::Address(_)) if session => "session",
            Banned::Who(super::attackers::Who::Address(_)) => "address",
            Banned::Who(super::attackers::Who::Pod(_)) => "pod",
            Banned::Network(_) => "network",
            Banned::Credential => "credential",
        }
    }
}

impl TuiState {
    fn wanted(&self, text: &str) -> bool {
        self.search_query.is_empty() || text.to_lowercase().contains(&self.search_query.to_lowercase())
    }

    pub fn shown_attackers(&self) -> Vec<&Attacker> {
        let matches = |attacker: &&Attacker| {
            self.search_query.is_empty()
                || self.wanted(&attacker.what)
                || self.wanted(&attacker.who.to_string())
                || attacker.others.iter().any(|other| self.wanted(&other.to_string()))
        };
        self.known_attackers().iter().filter(matches).collect()
    }

    pub fn shown_bans(&self) -> Vec<&BanRow> {
        let now = self.clock_ms();
        let matches = |ban: &&BanRow| {
            !Hold::of(ban).is_over(now)
                && (self.search_query.is_empty() || self.wanted(&ban.target) || self.wanted(ban.kind()))
        };
        self.bans.iter().filter(matches).collect()
    }

    pub fn selected_attacker(&self) -> Option<&Attacker> {
        self.shown_attackers().get(self.home_cursor.row).copied()
    }

    pub fn selected_ban(&self) -> Option<&BanRow> {
        self.shown_bans().get(self.bans_cursor.row).copied()
    }

    fn active_cursor(&mut self) -> Option<&mut Cursor> {
        match self.view() {
            View::Home => Some(&mut self.home_cursor),
            View::Bans => Some(&mut self.bans_cursor),
            View::Story | View::Totals | View::Help => None,
        }
    }

    fn active_len(&self) -> usize {
        match self.view() {
            View::Home => self.shown_attackers().len(),
            View::Bans => self.shown_bans().len(),
            View::Story | View::Totals | View::Help => self.scroll_max.saturating_add(1),
        }
    }

    pub(crate) fn active_row(&self) -> usize {
        match self.view() {
            View::Home => self.home_cursor.row,
            View::Bans => self.bans_cursor.row,
            View::Story | View::Totals | View::Help => self.scroll,
        }
    }

    pub(crate) fn move_by(&mut self, delta: isize) {
        let step = delta.unsigned_abs();
        let now = self.active_row();
        self.move_to(if delta < 0 { now.saturating_sub(step) } else { now.saturating_add(step) });
    }

    /// Moves the cursor, or the text of a view without rows, to `row` or the last one.
    pub(crate) fn move_to(&mut self, row: usize) {
        let row = row.min(self.active_len().saturating_sub(1));
        match self.active_cursor() {
            Some(cursor) => (cursor.row, cursor.pinned) = (row, false),
            None => self.scroll = row,
        }
    }

    /// Selects a clicked row and keeps it selected while new rows arrive.
    pub(crate) fn pin(&mut self, row: usize) -> bool {
        let exists = row < self.active_len();
        match self.active_cursor() {
            Some(cursor) if exists => {
                (cursor.row, cursor.pinned) = (row, true);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn clear_search(&mut self) {
        self.search_query.clear();
        self.search_editing = false;
        self.reset_cursors();
    }

    pub(crate) fn reset_cursors(&mut self) {
        (self.home_cursor, self.bans_cursor) = (Cursor::default(), Cursor::default());
    }

    pub(crate) fn clamp_cursors(&mut self) {
        let last = |len: usize| len.saturating_sub(1);
        self.home_cursor.row = self.home_cursor.row.min(last(self.shown_attackers().len()));
        self.bans_cursor.row = self.bans_cursor.row.min(last(self.shown_bans().len()));
    }
}
