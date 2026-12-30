use std::sync::Arc;

use haldir_storage::StoreCounts;

use super::attackers::{Attacker, Who};
use super::bans::{BanIndex, Banned};
pub use super::model::{BanRow, DashboardState, MazeProgress, MetricsSnapshot, StoreSnapshot, StoreView};
use super::cursor::Cursor;
use super::discovery::SHADOW_LABEL;
use super::health::{Database, Vitals};
use super::mouse::UiHitboxes;
use super::story::{Story, Subject};
use super::toast::Toast;
use super::trend::Trend;
use super::unban::UnbanTarget;
use super::visits::SinceVisit;

/// What fills the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Home,
    Bans,
    Story,
    Totals,
    Help,
}

/// Something that happens only after `y`. Every other key, `Enter` included, means no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    Lift(UnbanTarget),
    Resend(u64),
}

/// The story on screen. It stays with the attacker it was opened for, whatever the lists do.
#[derive(Debug, Clone)]
pub struct OpenStory {
    pub subject: Subject,
    /// `None` until it is read.
    pub told: Option<Result<Story, String>>,
}

/// Complete state of the interactive screens.
#[derive(Debug, Clone)]
pub struct TuiState {
    /// Where `Esc` leads back to, the current view last. The first is always [`View::Home`].
    pub(crate) views: Vec<View>,
    pub question: Option<Question>,
    pub story: Option<OpenStory>,
    pub online: bool,
    /// No poll has finished yet, so nobody knows whether the daemon runs.
    pub connecting: bool,
    pub last_answer_ms: Option<u64>,
    pub is_demo: bool,
    pub demo_done: bool,
    pub demo_line: Option<String>,
    pub paused: bool,
    pub mode_label: String,
    pub source_label: String,
    pub check_addr: Option<String>,
    pub sqlite_label: Option<String>,
    pub config_source: Option<String>,
    /// `None` if neither the daemon nor a configuration says it.
    pub watching_only: Option<bool>,
    pub last_updated_ms: u64,
    /// When the list of attackers was read last.
    pub listed_ms: Option<u64>,
    /// Interface clock; keeps running while polling is paused.
    pub now_ms: u64,
    pub error_note: Option<String>,
    /// Problems found at startup, for example an unusable configuration file.
    pub startup_notes: Vec<String>,
    /// Why the bans on screen are not the ones the daemon enforces.
    pub bans_note: Option<String>,
    pub database: Database,
    pub metrics: MetricsSnapshot,
    pub counts: Option<StoreCounts>,
    /// Why the last message that was given up could not be delivered.
    pub last_failure: Option<String>,
    /// `None` until the events were read once.
    pub attackers: Option<Arc<Vec<Attacker>>>,
    pub window_starts_ms: Option<u64>,
    pub unreadable: usize,
    pub since: SinceVisit,
    pub bans: Vec<BanRow>,
    pub ban_index: BanIndex,
    pub bans_live: bool,
    pub trend: Trend,
    pub search_query: String,
    pub search_editing: bool,
    pub toast: Option<Toast>,
    pub home_cursor: Cursor,
    pub bans_cursor: Cursor,
    /// First visible line of a view without rows, and how far it can go.
    pub scroll: usize,
    pub scroll_max: usize,
    pub hitboxes: UiHitboxes,
    /// Off with `NO_COLOR`. Nothing is told by colour alone.
    pub color: bool,
}

impl TuiState {
    pub fn new_live(source_label: String, mode_label: String, opened_ms: u64) -> Self {
        Self {
            views: vec![View::Home],
            question: None,
            story: None,
            online: false,
            connecting: false,
            last_answer_ms: None,
            is_demo: false,
            demo_done: false,
            demo_line: None,
            paused: false,
            mode_label,
            source_label,
            check_addr: None,
            sqlite_label: None,
            config_source: None,
            watching_only: None,
            last_updated_ms: opened_ms,
            listed_ms: None,
            now_ms: opened_ms,
            error_note: None,
            startup_notes: Vec::new(),
            bans_note: None,
            database: Database::Open,
            metrics: MetricsSnapshot::default(),
            counts: None,
            last_failure: None,
            attackers: None,
            window_starts_ms: None,
            unreadable: 0,
            since: SinceVisit { last_ms: None, opened_ms, ended: None },
            bans: Vec::new(),
            ban_index: BanIndex::default(),
            bans_live: false,
            trend: Trend::default(),
            search_query: String::new(),
            search_editing: false,
            toast: None,
            home_cursor: Cursor::default(),
            bans_cursor: Cursor::default(),
            scroll: 0,
            scroll_max: 0,
            hitboxes: UiHitboxes::default(),
            color: true,
        }
    }

    pub fn new_demo(source_label: String, opened_ms: u64) -> Self {
        let mut state = Self::new_live(source_label, "demo".to_owned(), opened_ms);
        (state.online, state.is_demo, state.watching_only) = (true, true, Some(false));
        state
    }

    pub fn view(&self) -> View {
        self.views.last().copied().unwrap_or(View::Home)
    }

    pub(crate) fn known_attackers(&self) -> &[Attacker] {
        self.attackers.as_deref().map_or(&[], Vec::as_slice)
    }

    /// What the first lines are decided from.
    /// The mode as the daemon says it, which the file on disk may contradict until it is reloaded.
    pub(crate) fn mode(&self) -> String {
        let base = self.mode_label.strip_suffix(SHADOW_LABEL).unwrap_or(&self.mode_label);
        format!("{base}{}", if self.watching_only == Some(true) { SHADOW_LABEL } else { "" })
    }

    pub fn vitals(&self) -> Vitals {
        let counts = self.counts.unwrap_or_default();
        let watching = self.watching_only == Some(true);
        let (bans, revoked_keys) = if watching { self.ban_index.in_force(self.clock_ms()) } else { (0, 0) };
        Vitals {
            connecting: self.connecting,
            online: self.online,
            why_offline: self.error_note.clone(),
            last_answer_ms: self.last_answer_ms,
            source: self.source_label.clone(),
            watching_only: self.watching_only,
            bans,
            revoked_keys,
            database: self.database.clone(),
            undelivered: counts.outbox_dead_letter,
            last_failure: self.last_failure.clone(),
            restart_required: self.metrics.config_restart_required.is_some_and(|n| n > 0),
            unsaved: self.metrics.persist_dropped,
            unchecked: self.metrics.inline_fail_open,
            requests: self.total_decisions(),
            bans_note: self.bans_note.clone(),
            unreadable: self.unreadable,
            startup_notes: self.startup_notes.clone(),
        }
    }

    /// Replaces the first list. The cursor stays on its attacker.
    pub fn apply_attackers(&mut self, attackers: Arc<Vec<Attacker>>) {
        let chosen = self.home_cursor.is_chosen().then(|| self.selected_attacker().map(|a| a.who.clone())).flatten();
        self.attackers = Some(attackers);
        if let Some(who) = chosen {
            let rows = self.shown_attackers();
            // Gone from the window: the cursor stays where it is, on the neighbour.
            let at = rows.iter().position(|a| a.is(&who));
            self.home_cursor.follow(at);
        }
        self.clamp_cursors();
    }

    /// Replaces the bans. The cursor stays on its ban.
    pub fn apply_bans(&mut self, bans: Vec<BanRow>, live: bool) {
        let index = BanIndex::new(&bans);
        self.apply_indexed_bans(bans, index, live);
    }

    pub(crate) fn apply_indexed_bans(&mut self, bans: Vec<BanRow>, index: BanIndex, live: bool) {
        let chosen = self.bans_cursor.is_chosen().then(|| self.selected_ban().cloned()).flatten();
        (self.bans, self.ban_index, self.bans_live) = (bans, index, live);
        if let Some(old) = chosen {
            let rows = self.shown_bans();
            let same = |ban: &&BanRow| ban.action == old.action && ban.target == old.target;
            let at = rows.iter().position(|ban| same(ban) && ban.id == old.id);
            let at = at.or_else(|| rows.iter().position(same));
            self.bans_cursor.follow(at);
        }
        self.clamp_cursors();
    }

    /// Whom the story on screen is about, if one is.
    pub(crate) fn open_subject(&self) -> Option<Subject> {
        let open = self.story.as_ref().filter(|_| self.views.contains(&View::Story))?;
        Some(open.subject.clone())
    }

    /// Shows a story that was read, unless the operator has moved on to another one.
    pub fn apply_story(&mut self, subject: &Subject, told: Result<Story, String>) {
        if let Some(open) = self.story.as_mut().filter(|open| open.subject == *subject) {
            open.told = Some(told);
        }
    }

    pub(crate) fn subject_of_ban(&self, ban: &BanRow) -> Subject {
        match ban.banned() {
            Banned::Who(who) => {
                let row = self.known_attackers().iter().find(|attacker| attacker.is(&who));
                let all = row.map(|row| std::iter::once(&row.who).chain(&row.others)).into_iter().flatten();
                let others: Vec<Who> = all.filter(|other| **other != who).cloned().collect();
                Subject::Attacker(who, others)
            }
            Banned::Network(net) => Subject::Network(net),
            Banned::Credential => Subject::Other(ban.target.clone()),
        }
    }
}
