use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::state::{ActiveTab, TuiState};

/// Result of handling one terminal keyboard event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    Continue,
    Quit,
    Refresh,
    ReplayDemo,
}

impl TuiState {
    /// Applies a single keyboard event to dashboard navigation, pause, help, or exit state.
    pub fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return KeyOutcome::Quit;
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
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => KeyOutcome::Quit,
            KeyCode::Char('?') => {
                self.show_help = true;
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

    fn scroll_active(&mut self, delta: isize) {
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
            ActiveTab::Bans => (&mut self.ban_selected, self.bans.len()),
            ActiveTab::Maze => (&mut self.hop_scroll, self.demo_hop_log.len()),
            ActiveTab::Overview | ActiveTab::Traps => (&mut self.event_scroll, self.events.len()),
        }
    }
}
