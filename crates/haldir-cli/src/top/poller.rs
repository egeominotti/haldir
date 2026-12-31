use std::sync::Arc;

use haldir_storage::{SqliteStore, StorageError, StoreCounts};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::actions::execute_requeue_dead_letters;
use super::bans::BanIndex;
use super::client::{now_unix_ms, poll_metrics};
use super::discovery::{DiscoveredConfig, read_saved_bans};
use super::live_bans::poll_live_bans_with_secret;
use super::state::{BanRow, MetricsSnapshot};
use super::story::{Story, Subject};
use super::teller::read_story;
use super::unban::{UnbanTarget, execute_live_unban};
use super::window::{EventWindow, WindowRead};

/// What one refresh read from the database.
pub(crate) struct Saved {
    pub(crate) window: WindowRead,
    pub(crate) counts: StoreCounts,
    pub(crate) last_failure: Option<String>,
    /// Read only if the daemon did not say which bans it enforces.
    pub(crate) bans: Option<(Vec<BanRow>, BanIndex)>,
}

/// Everything one refresh read, applied to the screen in a single step.
pub(crate) struct PollResult {
    pub(crate) online: bool,
    pub(crate) metrics: MetricsSnapshot,
    pub(crate) error_note: Option<String>,
    pub(crate) sampled_at_ms: u64,
    pub(crate) live_bans: Result<(Vec<BanRow>, BanIndex), String>,
    pub(crate) saved: Option<Result<Saved, StorageError>>,
}

pub(crate) enum Finished {
    Poll(Box<PollResult>),
    Action(Result<String, String>),
    Story(Subject, Box<Result<Story, String>>),
    EndedBans(u64),
}

enum Answer {
    Story(Subject, Box<Result<Story, String>>),
    EndedBans(Option<u64>),
}

/// Runs polls, reads and operator actions off the interface loop, so a slow or stopped daemon never
/// delays a key press.
pub(crate) struct Worker {
    cfg: Arc<DiscoveredConfig>,
    store: Option<SqliteStore>,
    window: Arc<Mutex<EventWindow>>,
    polls: JoinSet<PollResult>,
    actions: JoinSet<Result<String, String>>,
    reads: JoinSet<Answer>,
    /// Ask for one more poll when the running one ends.
    poll_again: bool,
    /// An action ended while a poll was running: what that poll read may predate the action.
    outdated: bool,
}

impl Worker {
    pub(crate) fn new(cfg: DiscoveredConfig, store: Option<SqliteStore>) -> Self {
        Self {
            cfg: Arc::new(cfg),
            store,
            window: Arc::default(),
            polls: JoinSet::new(),
            actions: JoinSet::new(),
            reads: JoinSet::new(),
            poll_again: false,
            outdated: false,
        }
    }

    pub(crate) fn is_polling(&self) -> bool {
        !self.polls.is_empty()
    }

    pub(crate) fn is_reading(&self) -> bool {
        !self.reads.is_empty()
    }

    /// Starts a poll, or schedules another one if a poll is already running.
    pub(crate) fn poll(&mut self) {
        if self.is_polling() {
            self.poll_again = true;
            return;
        }
        let (cfg, store, window) = (Arc::clone(&self.cfg), self.store.clone(), Arc::clone(&self.window));
        self.polls.spawn(async move { poll_once(&cfg, store.as_ref(), &window).await });
    }

    pub(crate) fn unban(&mut self, target: UnbanTarget) {
        let (cfg, store) = (Arc::clone(&self.cfg), self.store.clone());
        self.actions.spawn(async move { execute_live_unban(&cfg, store.as_ref(), target).await });
    }

    pub(crate) fn requeue_dead_letters(&mut self) {
        let store = self.store.clone();
        self.actions.spawn(async move { execute_requeue_dead_letters(store.as_ref()).await });
    }

    pub(crate) fn read_story(&mut self, subject: Subject) {
        let store = self.store.clone();
        self.reads.spawn(async move {
            let told = read_story(store.as_ref(), &subject).await;
            Answer::Story(subject, Box::new(told))
        });
    }

    /// Counts the bans that ended between the last visit and this one.
    pub(crate) fn count_ended_bans(&mut self, from_ms: u64, to_ms: u64) {
        let Some(store) = self.store.clone() else { return };
        self.reads.spawn(async move {
            // The screen waits for the events, not for this.
            Answer::EndedBans(store.count_ended_bans_async(from_ms, to_ms).await.ok())
        });
    }

    /// Waits for the next poll, read or action to end; never returns while nothing is running.
    pub(crate) async fn finished(&mut self) -> Finished {
        loop {
            tokio::select! {
                Some(done) = self.actions.join_next() => {
                    self.outdated = self.is_polling();
                    self.poll();
                    return Finished::Action(
                        done.unwrap_or_else(|err| Err(format!("Action interrupted: {err}"))),
                    );
                }
                Some(done) = self.reads.join_next() => match done {
                    Ok(Answer::Story(subject, told)) => return Finished::Story(subject, told),
                    Ok(Answer::EndedBans(Some(ended))) => return Finished::EndedBans(ended),
                    _ => {}
                },
                Some(done) = self.polls.join_next() => {
                    let outdated = std::mem::take(&mut self.outdated);
                    if std::mem::take(&mut self.poll_again) {
                        self.poll();
                    }
                    match done {
                        Ok(result) if !outdated => return Finished::Poll(Box::new(result)),
                        _ => {}
                    }
                }
                else => std::future::pending::<()>().await,
            }
        }
    }

    /// Ends the session: drops the running poll, but lets a requested action finish and returns
    /// how it went, since the operator has already confirmed it.
    pub(crate) async fn close(mut self) -> Vec<String> {
        self.polls.shutdown().await;
        self.reads.shutdown().await;
        let mut outcomes = Vec::new();
        while let Some(done) = self.actions.join_next().await {
            outcomes.push(match done {
                Ok(Ok(message) | Err(message)) => message,
                Err(err) => format!("Action interrupted: {err}"),
            });
        }
        if let Some(store) = self.store {
            let _ = store.close_async().await;
        }
        outcomes
    }
}

pub(crate) async fn poll_once(
    cfg: &DiscoveredConfig,
    store: Option<&SqliteStore>,
    window: &Mutex<EventWindow>,
) -> PollResult {
    let (online, metrics, error_note) = poll_metrics(&cfg.metrics_url).await;
    let sampled_at_ms = now_unix_ms();
    let live_bans = if online {
        poll_live_bans_with_secret(&cfg.admin_base_url(), cfg.ingest_secret_env.as_deref(), sampled_at_ms).await
    } else {
        Err("the daemon does not answer".to_owned())
    };
    let saved = match store {
        Some(store) => Some(read_saved(store, &mut *window.lock().await, sampled_at_ms, live_bans.is_err()).await),
        None => None,
    };
    let live_bans = live_bans.map(with_index);
    PollResult { online, metrics, error_note, sampled_at_ms, live_bans, saved }
}

/// There can be 100,000 bans, so the interface loop does not do this.
fn with_index(bans: Vec<BanRow>) -> (Vec<BanRow>, BanIndex) {
    let index = BanIndex::new(&bans);
    (bans, index)
}

async fn read_saved(
    store: &SqliteStore,
    window: &mut EventWindow,
    now_ms: u64,
    with_bans: bool,
) -> Result<Saved, StorageError> {
    let counts = store.count_rows_async().await?;
    let last_failure = match counts.outbox_dead_letter {
        0 => None,
        _ => store.list_dead_letter_outbox_async(1).await?.pop().and_then(|row| row.last_error),
    };
    let bans = if with_bans { Some(with_index(read_saved_bans(store).await?)) } else { None };
    let window = window.read(store, now_ms).await?;
    Ok(Saved { window, counts, last_failure, bans })
}
