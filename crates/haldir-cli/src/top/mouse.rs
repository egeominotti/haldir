use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};

use super::input::KeyOutcome;
use super::state::{TuiState, View};

const DOUBLE_CLICK_MS: u64 = 450;
const WHEEL_SCROLL_STEP: isize = 3;

/// What a shortcut at the bottom of the screen does when it is clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FooterAction {
    Open,
    Back,
    Search,
    Bans,
    Totals,
    Lift,
    Resend,
    Export,
    Pause,
    Refresh,
    Help,
    Quit,
}

/// Where the last frame drew what can be clicked.
#[derive(Debug, Clone, Default)]
pub struct UiHitboxes {
    pub list_rect: Option<Rect>,
    pub list_start_idx: usize,
    pub yes_btn: Option<Rect>,
    pub no_btn: Option<Rect>,
    pub footer_buttons: Vec<(Rect, FooterAction)>,
    /// Line and time of the last click on a row, to tell a double click.
    pub last_click: Option<(u16, u64)>,
}

impl UiHitboxes {
    pub fn reset_frame(&mut self) {
        *self = Self { last_click: self.last_click, ..Self::default() };
    }
}

fn hit(rect: Option<Rect>, at: Position) -> bool {
    rect.is_some_and(|rect| rect.contains(at))
}

impl TuiState {
    pub fn handle_mouse(&mut self, mouse: MouseEvent, now_ms: u64) -> KeyOutcome {
        let at = Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::ScrollUp => self.move_by(-WHEEL_SCROLL_STEP),
            MouseEventKind::ScrollDown => self.move_by(WHEEL_SCROLL_STEP),
            MouseEventKind::Down(MouseButton::Left) => return self.left_click(at, now_ms),
            MouseEventKind::Down(MouseButton::Right) => return self.right_click(at),
            _ => {}
        }
        KeyOutcome::Continue
    }

    fn row_at(&self, at: Position) -> Option<usize> {
        let list = self.hitboxes.list_rect.filter(|list| list.contains(at))?;
        Some(self.hitboxes.list_start_idx.saturating_add(usize::from(at.y.saturating_sub(list.y))))
    }

    fn right_click(&mut self, at: Position) -> KeyOutcome {
        if self.question.is_some() {
            return self.answer(false);
        }
        match self.row_at(at) {
            Some(row) if self.pin(row) => self.open_story(),
            _ => KeyOutcome::Continue,
        }
    }

    fn left_click(&mut self, at: Position, now_ms: u64) -> KeyOutcome {
        let last_click = self.hitboxes.last_click.take();
        if self.question.is_some() {
            if hit(self.hitboxes.yes_btn, at) {
                return self.answer(true);
            }
            // The story behind stays readable: a click there is no answer.
            return if hit(self.hitboxes.no_btn, at) { self.answer(false) } else { KeyOutcome::Continue };
        }
        let button = self.hitboxes.footer_buttons.iter().find(|(rect, _)| rect.contains(at));
        if let Some((_, action)) = button {
            return self.apply_footer_action(*action);
        }
        if let Some(row) = self.row_at(at) {
            self.hitboxes.last_click = Some((at.y, now_ms));
            let double = last_click
                .is_some_and(|(line, clicked)| line == at.y && now_ms.saturating_sub(clicked) <= DOUBLE_CLICK_MS);
            // The second click must land on the row the first one highlighted.
            let same_record = self.active_row() == row;
            if self.pin(row) && double && same_record {
                return self.open_story();
            }
        }
        KeyOutcome::Continue
    }

    fn apply_footer_action(&mut self, action: FooterAction) -> KeyOutcome {
        match action {
            FooterAction::Open => return self.open_story(),
            FooterAction::Lift => return self.ask_lift(),
            FooterAction::Export => return KeyOutcome::ExportSnapshot,
            FooterAction::Quit => return KeyOutcome::Quit,
            FooterAction::Refresh if self.is_demo => return KeyOutcome::ReplayDemo,
            FooterAction::Refresh => return KeyOutcome::Refresh,
            FooterAction::Back => self.back(),
            FooterAction::Search => self.start_search(),
            FooterAction::Bans => self.toggle(View::Bans),
            FooterAction::Totals => self.toggle(View::Totals),
            FooterAction::Resend => self.ask_resend(),
            FooterAction::Pause => self.paused = !self.paused,
            FooterAction::Help => self.toggle(View::Help),
        }
        KeyOutcome::Continue
    }
}
