use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::cursor::MAX_SEARCH_QUERY_CHARS;
use super::state::{OpenStory, Question, TuiState, View};
use super::story::Subject;
use super::toast::ToastKind;
use super::unban::UnbanTarget;

/// What the caller has to do after a key or a click.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOutcome {
    Continue,
    Quit,
    Refresh,
    ReplayDemo,
    ExportSnapshot,
    /// Read the story of the subject and hand it to [`TuiState::apply_story`].
    ReadStory(Subject),
    ConfirmUnban(UnbanTarget),
    ConfirmRequeue,
}

impl TuiState {
    pub fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return KeyOutcome::Quit;
        }
        if self.search_editing {
            self.handle_search_key(key);
            return KeyOutcome::Continue;
        }
        if self.question.is_some() {
            return self.answer_with(key.code);
        }
        match key.code {
            KeyCode::Char('q') => return KeyOutcome::Quit,
            KeyCode::Esc => self.back(),
            KeyCode::Char('?') => self.toggle(View::Help),
            KeyCode::Char('t') => self.toggle(View::Totals),
            KeyCode::Char('b') => self.toggle(View::Bans),
            KeyCode::Char('/') => self.start_search(),
            KeyCode::Enter => return self.open_story(),
            KeyCode::Char('u') => return self.ask_lift(),
            KeyCode::Char('x') => self.ask_resend(),
            KeyCode::Char('e') => return KeyOutcome::ExportSnapshot,
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('r' | 'R') if !self.is_demo => return KeyOutcome::Refresh,
            KeyCode::Char('r' | 'R') if self.demo_done => return KeyOutcome::ReplayDemo,
            code => self.move_with(code),
        }
        KeyOutcome::Continue
    }

    fn move_with(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::Home | KeyCode::Char('g') => self.move_to(0),
            KeyCode::End | KeyCode::Char('G') => self.move_to(usize::MAX),
            _ => {}
        }
    }

    /// Only `y` means yes. The evidence behind the question can still be scrolled.
    fn answer_with(&mut self, code: KeyCode) -> KeyOutcome {
        match code {
            KeyCode::Char('y' | 'Y') => return self.answer(true),
            KeyCode::Enter | KeyCode::Esc | KeyCode::Char('n' | 'N' | 'q') => return self.answer(false),
            code => self.move_with(code),
        }
        KeyOutcome::Continue
    }

    pub(crate) fn answer(&mut self, yes: bool) -> KeyOutcome {
        match self.question.take() {
            Some(Question::Lift(target)) if yes => KeyOutcome::ConfirmUnban(target),
            Some(Question::Resend(_)) if yes => KeyOutcome::ConfirmRequeue,
            Some(Question::Lift(target)) => {
                self.set_toast(ToastKind::Info, format!("Nothing changed: the ban on {target} stays"));
                KeyOutcome::Continue
            }
            _ => KeyOutcome::Continue,
        }
    }

    fn handle_search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.clear_search(),
            KeyCode::Enter => {
                self.search_editing = false;
                self.clamp_cursors();
            }
            KeyCode::Backspace => {
                self.search_query.pop();
                self.reset_cursors();
            }
            KeyCode::Char(ch)
                if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !ch.is_control()
                    && self.search_query.chars().count() < MAX_SEARCH_QUERY_CHARS =>
            {
                self.search_query.push(ch);
                self.reset_cursors();
            }
            _ => {}
        }
    }

    /// Never quits: one Esc too many would end the session.
    pub(crate) fn back(&mut self) {
        if self.views.len() > 1 {
            self.views.pop();
            self.scroll = 0;
        } else if !self.search_query.is_empty() {
            self.clear_search();
        }
    }

    /// Opens a view, or closes it if it is already on screen.
    pub(crate) fn toggle(&mut self, view: View) {
        if self.view() == view {
            self.back();
        } else {
            self.show(view);
        }
    }

    fn show(&mut self, view: View) {
        // A view is open once at most, so Esc always leads towards the first screen.
        self.views.retain(|open| *open != view);
        self.views.push(view);
        self.scroll = 0;
    }

    pub(crate) fn start_search(&mut self) {
        if !matches!(self.view(), View::Home | View::Bans) {
            self.views = vec![View::Home];
        }
        self.search_editing = true;
    }

    fn selected_subject(&self) -> Option<Subject> {
        match self.view() {
            View::Home => self.selected_attacker().map(|a| Subject::Attacker(a.who.clone(), a.others.clone())),
            View::Bans => self.selected_ban().map(|ban| self.subject_of_ban(ban)),
            View::Story => self.story.as_ref().map(|open| open.subject.clone()),
            View::Totals | View::Help => None,
        }
    }

    pub(crate) fn open_story(&mut self) -> KeyOutcome {
        if self.view() == View::Story {
            return KeyOutcome::Continue;
        }
        let Some(subject) = self.selected_subject() else { return KeyOutcome::Continue };
        self.story = Some(OpenStory { subject: subject.clone(), told: None });
        self.show(View::Story);
        KeyOutcome::ReadStory(subject)
    }

    /// Asks before lifting a ban, with the story of the attacker on screen.
    pub(crate) fn ask_lift(&mut self) -> KeyOutcome {
        let Some(subject) = self.selected_subject() else {
            self.set_toast(ToastKind::Refused, "Select an attacker or a ban first");
            return KeyOutcome::Continue;
        };
        if self.is_demo {
            self.set_toast(ToastKind::Refused, "In the demo no ban can be lifted");
            return KeyOutcome::Continue;
        }
        match self.liftable(&subject) {
            Ok(target) => {
                let outcome = self.open_story();
                self.question = Some(Question::Lift(target));
                outcome
            }
            Err(why) => {
                self.set_toast(ToastKind::Refused, why);
                KeyOutcome::Continue
            }
        }
    }

    pub(crate) fn ask_resend(&mut self) {
        let undelivered = self.counts.map_or(0, |counts| counts.outbox_dead_letter);
        if self.is_demo || undelivered == 0 {
            self.set_toast(ToastKind::Refused, "Every message was delivered: nothing to send again");
        } else {
            self.question = Some(Question::Resend(undelivered));
        }
    }
}
