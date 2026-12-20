use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;

use super::input::KeyOutcome;
use super::state::{ActiveTab, TuiState};

const DOUBLE_CLICK_MS: u64 = 450;
const WHEEL_SCROLL_STEP: isize = 3;

/// Clickable footer shortcut target tracked during each frame render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FooterAction {
    Search,
    Filter,
    Inspect,
    Unban,
    Requeue,
    Export,
    Pause,
    Help,
    Quit,
}

/// Exact rendered widget hit-boxes captured during [`super::ui::render_root`]
/// so mouse clicks and wheel events align pixel-for-pixel with the current terminal size.
#[derive(Debug, Clone, Default)]
pub struct UiHitboxes {
    pub tab_rects: Vec<(ActiveTab, Rect)>,
    pub list_rect: Option<Rect>,
    pub list_start_idx: usize,
    pub modal_rect: Option<Rect>,
    pub modal_primary_btn: Option<Rect>,
    pub modal_secondary_btn: Option<Rect>,
    pub footer_buttons: Vec<(Rect, FooterAction)>,
    pub last_click: Option<(u16, u16, u64)>,
}

impl UiHitboxes {
    /// Clears transient per-frame geometry while preserving `last_click` for double-click detection.
    pub fn reset_frame(&mut self) {
        self.tab_rects.clear();
        self.list_rect = None;
        self.list_start_idx = 0;
        self.modal_rect = None;
        self.modal_primary_btn = None;
        self.modal_secondary_btn = None;
        self.footer_buttons.clear();
    }
}

pub(crate) fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

impl TuiState {
    /// Handles terminal mouse clicks (tabs, rows, double-click/right-click inspect,
    /// modal buttons, footer shortcuts) and scroll-wheel navigation.
    pub fn handle_mouse(&mut self, mouse: MouseEvent, now_ms: u64) -> KeyOutcome {
        let (col, row) = (mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::ScrollUp => {
                if !self.any_modal_open() {
                    self.scroll_active(-WHEEL_SCROLL_STEP);
                }
                KeyOutcome::Continue
            }
            MouseEventKind::ScrollDown => {
                if !self.any_modal_open() {
                    self.scroll_active(WHEEL_SCROLL_STEP);
                }
                KeyOutcome::Continue
            }
            MouseEventKind::Down(MouseButton::Left) => self.handle_left_click(col, row, now_ms),
            MouseEventKind::Down(MouseButton::Right) => self.handle_right_click(col, row),
            _ => KeyOutcome::Continue,
        }
    }

    fn handle_left_click(&mut self, col: u16, row: u16, now_ms: u64) -> KeyOutcome {
        if self.any_modal_open() {
            return self.handle_modal_click(col, row);
        }

        if let Some((_, tab)) = self
            .hitboxes
            .tab_rects
            .iter()
            .find(|(_, rect)| rect_contains(*rect, col, row))
            .map(|(t, r)| (*r, *t))
        {
            self.tab = tab;
            self.search_editing = false;
            self.hitboxes.last_click = None;
            return KeyOutcome::Continue;
        }

        if let Some(action) = self
            .hitboxes
            .footer_buttons
            .iter()
            .find(|(rect, _)| rect_contains(*rect, col, row))
            .map(|(_, act)| *act)
        {
            self.hitboxes.last_click = None;
            return self.apply_footer_action(action);
        }

        if let Some(list_rect) = self.hitboxes.list_rect
            && rect_contains(list_rect, col, row)
        {
            let rel_row = usize::from(row.saturating_sub(list_rect.y));
            let target_idx = self.hitboxes.list_start_idx.saturating_add(rel_row);
            let is_double = self.hitboxes.last_click.is_some_and(|(_, prev_row, prev_ms)| {
                prev_row == row && now_ms.saturating_sub(prev_ms) <= DOUBLE_CLICK_MS
            });
            self.hitboxes.last_click = Some((col, row, now_ms));
            if self.select_list_index(target_idx) && is_double && self.selected_inspect_target().is_some() {
                self.show_detail = true;
            }
            return KeyOutcome::Continue;
        }

        self.hitboxes.last_click = None;
        KeyOutcome::Continue
    }

    fn handle_right_click(&mut self, col: u16, row: u16) -> KeyOutcome {
        if self.any_modal_open() {
            self.close_all_modals();
            return KeyOutcome::Continue;
        }
        if let Some(list_rect) = self.hitboxes.list_rect
            && rect_contains(list_rect, col, row)
        {
            let rel_row = usize::from(row.saturating_sub(list_rect.y));
            let target_idx = self.hitboxes.list_start_idx.saturating_add(rel_row);
            if self.select_list_index(target_idx) && self.selected_inspect_target().is_some() {
                self.show_detail = true;
            }
        }
        KeyOutcome::Continue
    }

    fn handle_modal_click(&mut self, col: u16, row: u16) -> KeyOutcome {
        let hit_primary = self
            .hitboxes
            .modal_primary_btn
            .is_some_and(|r| rect_contains(r, col, row));
        let hit_secondary = self
            .hitboxes
            .modal_secondary_btn
            .is_some_and(|r| rect_contains(r, col, row));
        let inside_modal = self
            .hitboxes
            .modal_rect
            .is_some_and(|r| rect_contains(r, col, row));

        if let Some(ip) = self.confirm_unban {
            if hit_primary {
                self.confirm_unban = None;
                return KeyOutcome::ConfirmUnban(ip);
            }
            if hit_secondary || !inside_modal {
                self.confirm_unban = None;
            }
            return KeyOutcome::Continue;
        }
        if self.confirm_requeue {
            if hit_primary {
                self.confirm_requeue = false;
                return KeyOutcome::ConfirmRequeue;
            }
            if hit_secondary || !inside_modal {
                self.confirm_requeue = false;
            }
            return KeyOutcome::Continue;
        }
        if self.show_detail {
            if hit_primary {
                self.show_detail = false;
                self.request_unban_selected();
            } else if hit_secondary || !inside_modal {
                self.show_detail = false;
            }
            return KeyOutcome::Continue;
        }
        if self.show_help && (hit_secondary || !inside_modal) {
            self.show_help = false;
        }
        KeyOutcome::Continue
    }

    fn apply_footer_action(&mut self, action: FooterAction) -> KeyOutcome {
        match action {
            FooterAction::Search => {
                if matches!(self.tab, ActiveTab::Overview | ActiveTab::Bans | ActiveTab::Maze) {
                    self.search_editing = true;
                }
                KeyOutcome::Continue
            }
            FooterAction::Filter => {
                self.filter = self.filter.next();
                self.reset_selections();
                KeyOutcome::Continue
            }
            FooterAction::Inspect => {
                if self.selected_inspect_target().is_some() {
                    self.show_detail = true;
                }
                KeyOutcome::Continue
            }
            FooterAction::Unban => {
                self.request_unban_selected();
                KeyOutcome::Continue
            }
            FooterAction::Requeue => {
                self.request_requeue_dead_letters();
                KeyOutcome::Continue
            }
            FooterAction::Export => KeyOutcome::ExportSnapshot,
            FooterAction::Pause => {
                self.paused = !self.paused;
                KeyOutcome::Continue
            }
            FooterAction::Help => {
                self.show_help = true;
                KeyOutcome::Continue
            }
            FooterAction::Quit => KeyOutcome::Quit,
        }
    }

    fn select_list_index(&mut self, index: usize) -> bool {
        match self.tab {
            ActiveTab::Bans => {
                let len = self.filtered_bans().len();
                if index < len {
                    self.ban_selected = index;
                    return true;
                }
            }
            ActiveTab::Overview => {
                let len = self.filtered_events().len();
                if index < len {
                    self.event_scroll = index;
                    return true;
                }
            }
            ActiveTab::Maze => {
                let len = if self.maze.is_some() {
                    self.demo_hop_log.len()
                } else {
                    self.live_maze_events().len()
                };
                if index < len {
                    self.hop_scroll = index;
                    return true;
                }
            }
            ActiveTab::Traps => {}
        }
        false
    }
}
