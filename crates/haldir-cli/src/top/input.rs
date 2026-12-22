use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::filters::MAX_SEARCH_QUERY_CHARS;
use super::state::{ActiveTab, TuiState};
use super::toast::ToastKind;
use super::unban::UnbanTarget;

/// Result of handling one terminal keyboard or mouse event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    Continue,
    Quit,
    Refresh,
    ReplayDemo,
    ExportSnapshot,
    ConfirmUnban(UnbanTarget),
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
        if let Some(target) = self.confirm_unban {
            match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                    self.confirm_unban = None;
                    return KeyOutcome::ConfirmUnban(target);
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
                self.request_unban_selected();
                self.close_inspector();
            } else if matches!(
                key.code,
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q' | ' ')
            ) {
                self.close_inspector();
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
            KeyCode::Char('q') => KeyOutcome::Quit,
            KeyCode::Esc => {
                // Never quits: one Esc too many while closing a window would end the session.
                if self.has_active_filter() {
                    self.clear_filters();
                }
                KeyOutcome::Continue
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                KeyOutcome::Continue
            }
            KeyCode::Char('/') => {
                self.start_search();
                KeyOutcome::Continue
            }
            KeyCode::Char('f') => {
                self.cycle_filter();
                KeyOutcome::Continue
            }
            KeyCode::Char('c') => {
                self.clear_filters();
                self.set_toast(ToastKind::Info, "Filters cleared");
                KeyOutcome::Continue
            }
            KeyCode::Enter => {
                self.open_inspector();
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
                self.set_tab(self.tab.next());
                KeyOutcome::Continue
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.set_tab(self.tab.prev());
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
                self.place_cursor(0);
                KeyOutcome::Continue
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.place_cursor(usize::MAX);
                KeyOutcome::Continue
            }
            KeyCode::Char(ch) => {
                if let Some(tab) = ActiveTab::from_digit(ch) {
                    self.set_tab(tab);
                }
                KeyOutcome::Continue
            }
            _ => KeyOutcome::Continue,
        }
    }

    pub(crate) fn start_search(&mut self) {
        self.search_editing = self.tab != ActiveTab::Traps;
    }
}
