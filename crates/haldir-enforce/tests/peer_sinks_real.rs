//! Outbound peer drivers against real loopback listeners: one unreachable peer must not cost the
//! others their bans, and each configured URL must be asked for its own node.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::{any, post};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforceConfig, EnforcementAction, EnforcementCommand, PEER_SYNC_VERSION, PeerHealthResponse,
    PeerUnbanTarget,
};
use haldir_enforce::{
    BackoffConfig, OutboxWorker, PeerMeshClient, PeerSyncEnforcer, PeerTlsClientConfig,
};
use haldir_storage::SqliteStore;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const SECRET: &[u8] = b"peer-sinks-secret-0123456789abcdef";
const PEER_TIMEOUT: Duration = Duration::from_millis(400);

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{addr}")
}

/// Peers whose host accepts the connection and then never answers.
async fn silent_peers(count: usize) -> (Vec<String>, Vec<TcpListener>) {
    let mut urls = Vec::new();
    let mut held = Vec::new();
    for _ in 0..count {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind silent");
        urls.push(format!("http://{}", listener.local_addr().expect("addr")));
        held.push(listener);
    }
    (urls, held)
}

/// A peer that answers, and reports each request path it receives.
async fn healthy_peer() -> (String, mpsc::UnboundedReceiver<String>) {
    let (seen, received) = mpsc::unbounded_channel();
    let app = Router::new().fallback(post(move |req: Request| {
        let _ = seen.send(req.uri().path().to_owned());
        async { StatusCode::ACCEPTED }
    }));
    (serve(app).await, received)
}

async fn enqueue_drop(store: &SqliteStore, ip: IpAddr) {
    let id = CanaryId([1; 8]);
    let actor = ActorKey::Ip(ip);
    let action = EnforcementAction::DropIp { ip, ttl_secs: 3_600 };
    let cmd = EnforcementCommand::new(action.clone(), Some(id), 1, 1_000, 3_600);
    let trip = CanaryTripRecord {
        timestamp_ms: 1_000, actor: actor.clone(), canary_id: id, kind: CanaryKind::Route,
        token_hash: [1; 32], source: "peer_sinks".to_owned(), action: action.clone(), shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: 1_000, actor, actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked, offense_count: 1, canary_id: Some(id),
        canary_kind: Some(CanaryKind::Route), action: Some(action), decision: "deny_blocked".to_owned(),
        shadow_mode: false, reason: "peer_sinks".to_owned(),
    };
    store.record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit).await.expect("enqueue");
}

/// The worker gives a driver one time budget for the whole command. Five silent peers, asked one
/// after the other, used it up before the sixth was contacted at all.
#[tokio::test]
async fn silent_peers_do_not_keep_a_ban_from_a_healthy_one() {
    let (mut urls, _held) = silent_peers(5).await;
    let (healthy, mut received) = healthy_peer().await;
    urls.push(healthy);

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("outbox.db")).expect("store");
    enqueue_drop(&store, "198.51.100.7".parse().expect("ip")).await;
    let sink = PeerSyncEnforcer::new(&urls, SECRET.to_vec(), "node-a".to_owned(), PEER_TIMEOUT)
        .expect("peer sink");
    let worker = OutboxWorker::new(
        store.clone(),
        vec![Arc::new(sink)],
        BackoffConfig::from_enforce_config(&EnforceConfig::default()),
    )
    .with_enforcer_timeout(Duration::from_millis(1_500));

    let stats = worker.run_once(2_000).await.expect("run once");
    assert!(received.try_recv().is_ok(), "the healthy peer never received the ban");
    // The silent peers still count: the command stays queued and is sent again.
    assert_eq!((stats.claimed, stats.delivered, stats.failed), (1, 0, 1));
}

#[tokio::test]
async fn cluster_unban_reports_every_peer_in_order_within_one_timeout() {
    let (mut urls, _held) = silent_peers(4).await;
    let (healthy, _received) = healthy_peer().await;
    urls.push(healthy);
    let client = PeerMeshClient::new(
        &urls, SECRET.to_vec(), "node-a".to_owned(), PEER_TIMEOUT, &PeerTlsClientConfig::default(), None,
    )
    .expect("mesh client");

    let target = PeerUnbanTarget::Ip("198.51.100.7".parse().expect("ip"));
    let outcomes = tokio::time::timeout(PEER_TIMEOUT * 3, client.push_unban(target, 1_000))
        .await
        .expect("peers are not asked one after the other");
    assert_eq!(outcomes.iter().map(|o| o.peer_url.clone()).collect::<Vec<_>>(), urls);
    assert_eq!(outcomes.iter().map(|o| o.ok).collect::<Vec<_>>(), [false, false, false, false, true]);
}

/// A peer that has lifted what was asked may still block the address, through a ban that the other nodes
/// know nothing of. Older versions say nothing about it.
#[tokio::test]
async fn a_peer_that_still_blocks_the_target_is_not_reported_as_done() {
    let answers = [
        (json!({ "status": "unbanned", "still_covered_by": ["198.51.100.0/24"], "bans_inside": 0 }), false, "198.51.100.0/24"),
        (json!({ "status": "unbanned", "still_covered_by": [], "bans_inside": 2 }), true, "2 ban"),
        (json!({ "status": "unbanned", "not_lifted": [] }), true, "HTTP 202"),
        (json!({ "status": "unbanned", "sent_by_a_later_version": 1 }), true, "HTTP 202"),
    ];
    for (answer, ok, detail) in answers {
        let shown = answer.to_string();
        let app = Router::new().fallback(post(move || async move { (StatusCode::ACCEPTED, axum::Json(answer)) }));
        let client = PeerMeshClient::new(
            &[serve(app).await], SECRET.to_vec(), "node-a".to_owned(), PEER_TIMEOUT, &PeerTlsClientConfig::default(), None,
        )
        .expect("mesh client");
        let outcome = client.push_unban(PeerUnbanTarget::Ip("198.51.100.7".parse().expect("ip")), 1_000).await;
        assert_eq!(outcome[0].ok, ok, "{shown}: {outcome:?}");
        assert!(outcome[0].detail.contains(detail), "{shown}: {outcome:?}");
    }
}

/// `http://host/n10` starts with `http://host/n1`, so node 10 was asked through node 1.
#[tokio::test]
async fn a_peer_url_that_is_a_prefix_of_another_does_not_answer_for_it() {
    let app = Router::new().fallback(any(|req: Request| async move {
        let node_id = req.uri().path().split('/').nth(1).unwrap_or_default().to_owned();
        axum::Json(PeerHealthResponse {
            version: PEER_SYNC_VERSION, node_id, haldir_version: "test".to_owned(), uptime_secs: 1,
            active_bans: 0, outbox_pending: 0, outbox_delivered: 0, outbox_dead_letter: 0,
            landlock_enforced: false, peer_cert_days_remaining: None, anti_entropy_secs: 0,
            self_heal_enabled: false,
        })
    }));
    let base = serve(app).await;
    let urls = [format!("{base}/n1"), format!("{base}/n10")];
    let client = PeerMeshClient::new(
        &urls, SECRET.to_vec(), "node-a".to_owned(), PEER_TIMEOUT, &PeerTlsClientConfig::default(), None,
    )
    .expect("mesh client");
    for (asked, node) in [("/n1", "n1"), ("/n10", "n10"), ("/n10/", "n10"), ("/n10/_haldir/ingest/peer-sync", "n10")] {
        let (health, _) = client.fetch_health(&format!("{base}{asked}")).await.expect("health");
        assert_eq!(health.node_id, node, "asked for {asked}");
    }
    assert!(client.fetch_health(&format!("{base}/n100")).await.is_err(), "not a configured peer");
}
