use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use haldir_storage::StorageError;

use super::apply::apply_poll;
use super::discover_config;
use super::health::Database;
use super::poller::{Finished, PollResult, Saved, Worker};
use super::state::{BanRow, MetricsSnapshot, TuiState};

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
    let bans = next.live_bans.expect("the daemon answers").0;
    assert_eq!(bans, [], "the lifted ban came back on screen");
}

fn failed(saved: Option<Result<Saved, StorageError>>) -> PollResult {
    PollResult {
        online: true,
        metrics: MetricsSnapshot::default(),
        error_note: None,
        sampled_at_ms: 1,
        live_bans: Err("HTTP 500".to_owned()),
        saved,
    }
}

#[test]
fn the_ban_note_never_names_a_list_that_is_not_on_screen() {
    let mut state = TuiState::new_live(String::new(), String::new(), 0);
    apply_poll(&mut state, failed(Some(Err(StorageError::StoreClosed))));
    let note = state.bans_note.clone().unwrap_or_default();
    assert!(note.contains("HTTP 500") && note.contains("none to show"), "{note}");
    assert!(matches!(state.database, Database::Failed(_)));

    state.apply_bans(vec![BanRow { target: "198.51.100.7".to_owned(), ..BanRow::default() }], true);
    apply_poll(&mut state, failed(Some(Err(StorageError::StoreClosed))));
    assert!(state.bans_note.unwrap_or_default().contains("the last ones read"));
}

#[test]
fn a_poll_without_an_answer_is_a_gap_and_not_a_zero() {
    let mut state = TuiState::new_live(String::new(), String::new(), 0);
    let poll = |online, allowed, at| PollResult {
        online,
        metrics: MetricsSnapshot { check_allow: allowed, ..MetricsSnapshot::default() },
        sampled_at_ms: at,
        ..failed(None)
    };
    for (online, allowed, at) in [(true, 10, 1_000), (true, 14, 3_000), (false, 0, 4_000), (true, 90, 5_000)] {
        apply_poll(&mut state, poll(online, allowed, at));
    }
    assert_eq!(state.trend.samples, [Some(4), None], "after a gap there is nothing to compare with");
    assert_eq!((state.trend.peak, state.metrics.check_allow), (2.0, 90));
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
