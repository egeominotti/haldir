use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::filters::{EventFilter, MAX_SEARCH_QUERY_CHARS};
use super::state::{ActiveTab, TuiState};

/// Result of handling one terminal keyboard or mouse event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    Continue,
    Quit,
    Refresh,
    ReplayDemo,
    ExportSnapshot,
    ConfirmUnban(IpAddr),
    ConfirmRequeue,
}

impl TuiState {
    /// Applies a single keyboard event to navigation, SOC search/filter, modals, or exit state.
    pub fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return KeyOutcome::Quit;
        }
        if self.search_editing {
            return self.handle_search_key(key);
        }
        if let Some(ip) = self.confirm_unban {
            match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    self.confirm_unban = None;
                    return KeyOutcome::ConfirmUnban(ip);
                }
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => {
                    self.confirm_unban = None;
                }
                _ => {}
            }
            return KeyOutcome::Continue;
        }
        if self.confirm_requeue {
            match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    self.confirm_requeue = false;
                    return KeyOutcome::ConfirmRequeue;
                }
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => {
                    self.confirm_requeue = false;
                }
                _ => {}
            }
            return KeyOutcome::Continue;
        }
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Char('?' | 'q') | KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ')
            ) {
                self.show_help = false;
            }
            return KeyOutcome::Continue;
        }
        if self.show_detail {
            if key.code == KeyCode::Char('u') {
                self.show_detail = false;
                self.request_unban_selected();
            } else if matches!(
                key.code,
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q' | ' ')
            ) {
                self.show_detail = false;
            }
            return KeyOutcome::Continue;
        }
        self.handle_normal_key(key)
    }

    fn handle_search_key(&mut self, key: KeyEvent) -> KeyOutcome {
        match key.code {
            KeyCode::Esc => {
                self.search_editing = false;
                self.search_query.clear();
                self.reset_selections();
            }
            KeyCode::Enter => {
                self.search_editing = false;
                self.clamp_selections();
            }
            KeyCode::Backspace => {
                let _ = self.search_query.pop();
                self.reset_selections();
            }
            KeyCode::Char(ch)
                if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !ch.is_control()
                    && self.search_query.chars().count() < MAX_SEARCH_QUERY_CHARS =>
            {
                self.search_query.push(ch);
                self.reset_selections();
            }
            _ => {}
        }
        KeyOutcome::Continue
    }

    fn handle_normal_key(&mut self, key: KeyEvent) -> KeyOutcome {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => KeyOutcome::Quit,
            KeyCode::Char('?') => {
                self.show_help = true;
                KeyOutcome::Continue
            }
            KeyCode::Char('/') => {
                if matches!(self.tab, ActiveTab::Overview | ActiveTab::Bans | ActiveTab::Maze) {
                    self.search_editing = true;
                }
                KeyOutcome::Continue
            }
            KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.reset_selections();
                KeyOutcome::Continue
            }
            KeyCode::Char('c') => {
                self.search_query.clear();
                self.search_editing = false;
                self.filter = EventFilter::All;
                self.reset_selections();
                self.set_toast("Filters cleared".to_owned(), self.last_updated_ms);
                KeyOutcome::Continue
            }
            KeyCode::Enter => {
                if self.selected_inspect_target().is_some() {
                    self.show_detail = true;
                }
                KeyOutcome::Continue
            }
            KeyCode::Char('e') => KeyOutcome::ExportSnapshot,
            KeyCode::Char('u') => {
                self.request_unban_selected();
                KeyOutcome::Continue
            }
            KeyCode::Char('x') => {
                self.request_requeue_dead_letters();
                KeyOutcome::Continue
            }
            KeyCode::Char(' ') => {
                self.paused = !self.paused;
                KeyOutcome::Continue
            }
            KeyCode::Char('r' | 'R') => {
                if self.is_demo {
                    if self.demo_done {
                        KeyOutcome::ReplayDemo
                    } else {
                        KeyOutcome::Continue
                    }
                } else {
                    KeyOutcome::Refresh
                }
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.tab = self.tab.next();
                KeyOutcome::Continue
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.tab = self.tab.prev();
                KeyOutcome::Continue
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.scroll_active(-1);
                KeyOutcome::Continue
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.scroll_active(1);
                KeyOutcome::Continue
            }
            KeyCode::PageUp => {
                self.scroll_active(-10);
                KeyOutcome::Continue
            }
            KeyCode::PageDown => {
                self.scroll_active(10);
                KeyOutcome::Continue
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.set_active_pos(0);
                KeyOutcome::Continue
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.set_active_pos(usize::MAX);
                KeyOutcome::Continue
            }
            KeyCode::Char(ch) => {
                if let Some(tab) = ActiveTab::from_digit(ch) {
                    self.tab = tab;
                }
                KeyOutcome::Continue
            }
            _ => KeyOutcome::Continue,
        }
    }

    pub(crate) fn scroll_active(&mut self, delta: isize) {
        let step = delta.unsigned_abs();
        let (slot, len) = self.active_cursor_mut();
        let max_idx = len.saturating_sub(1);
        *slot = if delta < 0 {
            slot.saturating_sub(step)
        } else {
            slot.saturating_add(step).min(max_idx)
        };
    }

    fn set_active_pos(&mut self, pos: usize) {
        let (slot, len) = self.active_cursor_mut();
        *slot = pos.min(len.saturating_sub(1));
    }

    fn active_cursor_mut(&mut self) -> (&mut usize, usize) {
        match self.tab {
            ActiveTab::Bans => {
                let len = self.filtered_bans().len();
                (&mut self.ban_selected, len)
            }
            ActiveTab::Maze => {
                let len = if self.maze.is_some() {
                    self.demo_hop_log.len()
                } else {
                    self.live_maze_events().len()
                };
                (&mut self.hop_scroll, len)
            }
            ActiveTab::Overview | ActiveTab::Traps => {
                let len = self.filtered_events().len();
                (&mut self.event_scroll, len)
            }
        }
    }
}
