use std::sync::Arc;

use haldir_storage::{SqliteStore, StorageError};
use tokio::task::JoinSet;

use super::actions::execute_requeue_dead_letters;
use super::client::{now_unix_ms, poll_metrics};
use super::discovery::{DiscoveredConfig, read_store_view, read_store_without_bans};
use super::live_bans::poll_live_bans;
use super::state::{BanRow, MetricsSnapshot, StoreView, TuiState};
use super::unban::{UnbanTarget, execute_live_unban};

/// Everything one refresh read, applied to the screen in a single step.
pub(crate) struct PollResult {
    online: bool,
    metrics: MetricsSnapshot,
    error_note: Option<String>,
    sampled_at_ms: u64,
    live_bans: Result<Vec<BanRow>, String>,
    view: Option<Result<StoreView, StorageError>>,
}

pub(crate) enum Finished {
    Poll(Box<PollResult>),
    Action(Result<String, String>),
}

/// Runs polls and operator actions off the interface loop, so a slow or stopped daemon never
/// delays a key press.
pub(crate) struct Worker {
    cfg: Arc<DiscoveredConfig>,
    store: Option<SqliteStore>,
    polls: JoinSet<PollResult>,
    actions: JoinSet<Result<String, String>>,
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
            polls: JoinSet::new(),
            actions: JoinSet::new(),
            poll_again: false,
            outdated: false,
        }
    }

    pub(crate) fn is_polling(&self) -> bool {
        !self.polls.is_empty()
    }

    /// Starts a poll, or schedules another one if a poll is already running.
    pub(crate) fn poll(&mut self) {
        if self.is_polling() {
            self.poll_again = true;
            return;
        }
        let (cfg, store) = (Arc::clone(&self.cfg), self.store.clone());
        self.polls.spawn(async move { poll_once(&cfg, store.as_ref()).await });
    }

    pub(crate) fn unban(&mut self, target: UnbanTarget) {
        let (cfg, store) = (Arc::clone(&self.cfg), self.store.clone());
        self.actions.spawn(async move { execute_live_unban(&cfg, store.as_ref(), target).await });
    }

    pub(crate) fn requeue_dead_letters(&mut self) {
        let store = self.store.clone();
        self.actions.spawn(async move { execute_requeue_dead_letters(store.as_ref()).await });
    }

    /// Waits for the next poll or action to end; never returns while nothing is running.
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

async fn poll_once(cfg: &DiscoveredConfig, store: Option<&SqliteStore>) -> PollResult {
    let (online, metrics, error_note) = poll_metrics(&cfg.metrics_url).await;
    let sampled_at_ms = now_unix_ms();
    let live_bans = if online {
        poll_live_bans(&cfg.admin_base_url(), sampled_at_ms).await
    } else {
        Err("daemon offline".to_owned())
    };
    let view = match store {
        Some(handle) if live_bans.is_ok() => Some(read_store_without_bans(handle).await),
        Some(handle) => Some(read_store_view(handle).await),
        None => None,
    };
    PollResult { online, metrics, error_note, sampled_at_ms, live_bans, view }
}

/// Puts one refresh on screen.
pub(crate) fn apply_poll(state: &mut TuiState, result: PollResult) {
    state.connecting = false;
    state.online = result.online;
    state.error_note = result.error_note;
    state.last_updated_ms = result.sampled_at_ms;
    if result.online {
        state.metrics = result.metrics;
    }

    match result.live_bans {
        Ok(bans) => {
            state.bans_note = None;
            state.apply_live_bans(bans);
        }
        Err(reason) => {
            state.bans_live_ram = false;
            let shown = match &result.view {
                Some(Ok(_)) => "showing saved bans",
                Some(Err(_)) => "showing the last list read",
                None => "no database open",
            };
            state.bans_note = Some(format!("Live ban list not available ({reason}): {shown}"));
        }
    }
    match result.view {
        Some(Err(err)) => {
            state.store_note = Some(format!("Database not readable ({err}): showing the last rows read"));
        }
        Some(Ok(view)) => {
            state.store_note = view.summary.note();
            state.apply_store_view(Some(view));
        }
        None => state.apply_store_view(None),
    }

    if result.online {
        state.record_live_sample(result.sampled_at_ms);
    } else {
        state.current_rps = 0.0;
        state.prev_activity = None;
        state.prev_sample_ms = None;
        state.push_sparkline(0);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::routing::{get, post};
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use super::*;
    use crate::top::discover_config;

    #[derive(Default)]
    struct Daemon {
        lifted: AtomicBool,
        /// Raised once a ban list has been read but not yet sent.
        list_read: Notify,
    }

    /// Real loopback daemon that takes `delay` to send a ban list it has already read.
    async fn slow_daemon(delay: Duration) -> (Worker, Arc<Daemon>) {
        let daemon = Arc::new(Daemon::default());
        let (bans, unban) = (Arc::clone(&daemon), Arc::clone(&daemon));
        let app = Router::new()
            .route("/metrics", get(|| async { "haldir_runtime_up 1\n" }))
            .route("/_haldir/admin/bans", get(move || async move {
                let entry = serde_json::json!({
                    "kind": "ip", "target": "198.51.100.7", "verdict": "drop", "expires_at_ms": 0
                });
                let rows = if bans.lifted.load(Ordering::SeqCst) { vec![] } else { vec![entry] };
                bans.list_read.notify_one();
                tokio::time::sleep(delay).await;
                Json(serde_json::json!({ "bans": rows }))
            }))
            .route("/_haldir/admin/unban", post(move || async move {
                unban.lifted.store(true, Ordering::SeqCst);
                Json(serde_json::json!({ "memory_removed": 1, "storage_removed": 0 }))
            }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/metrics", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (Worker::new(discover_config(None, Some(&url), None), None), daemon)
    }

    #[tokio::test]
    async fn a_list_read_before_an_unban_is_never_shown_after_it() {
        let (mut worker, daemon) = slow_daemon(Duration::from_millis(300)).await;
        worker.poll();
        daemon.list_read.notified().await;
        worker.unban("198.51.100.7".parse().expect("target"));
        assert!(matches!(worker.finished().await, Finished::Action(Ok(_))));
        let Finished::Poll(next) = worker.finished().await else { panic!("expected a poll") };
        assert_eq!(next.live_bans, Ok(vec![]), "the lifted ban came back on screen");
    }

    #[tokio::test]
    async fn the_ban_note_never_names_a_list_that_is_not_on_screen() {
        let failed = |view| PollResult {
            online: true,
            metrics: MetricsSnapshot::default(),
            error_note: None,
            sampled_at_ms: 1,
            live_bans: Err("HTTP 500".to_owned()),
            view,
        };
        let mut state = TuiState::new_live(String::new(), String::new(), 1000, 0);
        apply_poll(&mut state, failed(Some(Err(StorageError::StoreClosed))));
        let note = state.bans_note.clone().unwrap_or_default();
        assert!(note.contains("HTTP 500") && !note.contains("saved bans"), "{note}");
        apply_poll(&mut state, failed(None));
        assert!(state.bans_note.unwrap_or_default().contains("no database"));
    }

    #[tokio::test]
    async fn quitting_waits_for_a_confirmed_unban_and_reports_it() {
        let (mut worker, daemon) = slow_daemon(Duration::from_secs(30)).await;
        worker.poll();
        worker.unban("198.51.100.7".parse().expect("target"));
        let outcomes = tokio::time::timeout(Duration::from_secs(3), worker.close())
            .await
            .expect("quitting must not wait for the running poll");
        assert!(daemon.lifted.load(Ordering::SeqCst));
        assert!(matches!(&outcomes[..], [one] if one.starts_with("Unbanned 198.51.100.7")), "{outcomes:?}");
    }
}
