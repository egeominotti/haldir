//! Regression tests for v0.3.20 audit enforcement findings (STOR-02, STOR-04, STOR-05).
//! Zero mocks: real SQLite WAL, real BanTable, and real loopback HTTP server.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{
    ApplyOutcome, BanTable, BanVerdict, CloudflareListEnforcer, EnforceError, Enforcer,
};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

type Delivery<'a> = Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>>;

/// STOR-02: An expired `TarpitIp` (`effective_ttl > 0 && now_ms >= expires_at_ms`) must be a no-op
/// (`ApplyOutcome::Unchanged`) across all three `ActorKey` arms (`Ip`, `Session`, `Workload`) and
/// must NEVER delete active longer-lived `DropIp`, `TarpitIp`, or permanent `IsolateWorkload` bans.
/// Explicit zero-TTL `TarpitIp` (`effective_ttl == 0`) must still remove non-newer rules.
#[test]
fn stor_02_expired_tarpit_does_not_delete_active_bans_across_all_actor_kinds() {
    let table = BanTable::new(Vec::new());
    let t_active = 1_000u64;
    let t_expired_cmd = 2_000u64; // Newer than active rule so remove_if_not_older WOULD delete!
    let now_ms = 20_000u64; // Past t_expired_cmd + 10s (12_000), well before t_active + 3600s.

    // 1. ActorKey::Ip — active DropIp must survive an expired TarpitIp.
    let ip_drop = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let active_drop = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: ip_drop, ttl_secs: 3_600 },
        None,
        1,
        t_active,
        3_600,
    );
    assert_eq!(table.apply(&active_drop, now_ms), ApplyOutcome::Applied);
    let expired_tarpit_ip = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip_drop), ttl_secs: 10 },
        None,
        2,
        t_expired_cmd,
        10,
    );
    assert_eq!(
        table.apply(&expired_tarpit_ip, now_ms),
        ApplyOutcome::Unchanged,
        "STOR-02: expired TarpitIp(Ip) must be a no-op"
    );
    assert_eq!(
        table.check(&ActorKey::Ip(ip_drop), None, now_ms),
        BanVerdict::Drop,
        "STOR-02: expired TarpitIp(Ip) deleted active DropIp!"
    );

    // 2. ActorKey::Ip — active TarpitIp must survive an expired TarpitIp.
    let ip_tarpit = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
    let active_tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip_tarpit), ttl_secs: 3_600 },
        None,
        1,
        t_active,
        3_600,
    );
    assert_eq!(table.apply(&active_tarpit, now_ms), ApplyOutcome::Applied);
    let expired_tarpit_ip2 = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip_tarpit), ttl_secs: 10 },
        None,
        2,
        t_expired_cmd,
        10,
    );
    assert_eq!(table.apply(&expired_tarpit_ip2, now_ms), ApplyOutcome::Unchanged);
    assert_eq!(
        table.check(&ActorKey::Ip(ip_tarpit), None, now_ms),
        BanVerdict::Tarpit,
        "STOR-02: expired TarpitIp(Ip) deleted active TarpitIp!"
    );

    // 3. ActorKey::Session — active session TarpitIp must survive an expired session TarpitIp.
    let session_actor = ActorKey::Session {
        ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13)),
        fingerprint: [0x5A; 16],
    };
    let active_session = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: session_actor.clone(), ttl_secs: 3_600 },
        None,
        1,
        t_active,
        3_600,
    );
    assert_eq!(table.apply(&active_session, now_ms), ApplyOutcome::Applied);
    let expired_session = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: session_actor.clone(), ttl_secs: 10 },
        None,
        2,
        t_expired_cmd,
        10,
    );
    assert_eq!(
        table.apply(&expired_session, now_ms),
        ApplyOutcome::Unchanged,
        "STOR-02: expired TarpitIp(Session) must be a no-op"
    );
    assert_eq!(
        table.check(&session_actor, None, now_ms),
        BanVerdict::Tarpit,
        "STOR-02: expired TarpitIp(Session) deleted active session TarpitIp!"
    );

    // 4. ActorKey::Workload — permanent IsolateWorkload (ttl_secs == 0) must survive expired TarpitIp.
    let workload_actor = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "payments".to_owned(),
        pod: "checkout-0".to_owned(),
        pod_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14))),
    };
    let permanent_isolate = EnforcementCommand::new(
        EnforcementAction::IsolateWorkload {
            cluster: "prod".to_owned(),
            namespace: "payments".to_owned(),
            pod: "checkout-0".to_owned(),
            pod_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14))),
        },
        None,
        1,
        t_active,
        0,
    );
    assert_eq!(table.apply(&permanent_isolate, now_ms), ApplyOutcome::Applied);
    let expired_workload = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: workload_actor.clone(), ttl_secs: 10 },
        None,
        2,
        t_expired_cmd,
        10,
    );
    assert_eq!(
        table.apply(&expired_workload, now_ms),
        ApplyOutcome::Unchanged,
        "STOR-02: expired TarpitIp(Workload) must be a no-op"
    );
    assert_eq!(
        table.check(&workload_actor, None, now_ms),
        BanVerdict::Drop,
        "STOR-02: expired TarpitIp(Workload) deleted permanent IsolateWorkload!"
    );

    // 5. Explicit zero-TTL TarpitIp (`effective_ttl == 0`) MUST still remove non-newer rules.
    for actor in [ActorKey::Ip(ip_drop), session_actor, workload_actor] {
        let clear = EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: actor.clone(), ttl_secs: 0 },
            None,
            3,
            3_000,
            0,
        );
        assert_eq!(table.apply(&clear, now_ms), ApplyOutcome::Applied, "zero-TTL clear for {actor:?}");
        assert_eq!(table.check(&actor, None, now_ms), BanVerdict::Allow);
    }
}

#[derive(Default)]
struct RecordingEnforcer {
    name: &'static str,
    host: bool,
    seen: Mutex<Vec<EnforcementCommand>>,
}

impl RecordingEnforcer {
    fn new(name: &'static str, host: bool) -> Self {
        Self { name, host, seen: Mutex::default() }
    }

    fn count_ip(&self, target: IpAddr) -> usize {
        self.seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|cmd| matches!(cmd.action, EnforcementAction::DropIp { ip, .. } if ip == target))
            .count()
    }
}

impl Enforcer for RecordingEnforcer {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Delivery<'a> {
        Box::pin(async move {
            self.seen.lock().expect("lock").push(cmd.clone());
            Ok(())
        })
    }

    fn anchors_ttl_at_delivery(&self) -> bool {
        self.host
    }
}

struct SlowFailingEnforcer(Duration);

impl Enforcer for SlowFailingEnforcer {
    fn name(&self) -> &'static str {
        "slow_failing"
    }

    fn execute<'a>(&'a self, _cmd: &'a EnforcementCommand) -> Delivery<'a> {
        Box::pin(async move {
            tokio::time::sleep(self.0).await;
            Err(EnforceError::Transport("remote sink down".to_owned()))
        })
    }
}

fn enqueue_drop(store: &SqliteStore, ip: IpAddr, canary: u8, created_at_ms: u64, ttl_secs: u64) {
    let action = EnforcementAction::DropIp { ip, ttl_secs };
    let canary_id = CanaryId([canary; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), 1, created_at_ms, ttl_secs);
    let trip = CanaryTripRecord {
        timestamp_ms: created_at_ms,
        actor: ActorKey::Ip(ip),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [canary; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: created_at_ms,
        actor: ActorKey::Ip(ip),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(canary_id),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("enqueue");
}

fn set_disk_full_trigger(db_path: &std::path::Path, full: bool) {
    let raw = rusqlite::Connection::open(db_path).expect("raw sqlite");
    raw.execute_batch(if full {
        "CREATE TRIGGER disk_full BEFORE UPDATE ON enforcement_outbox
         BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END"
    } else {
        "DROP TRIGGER disk_full"
    })
    .expect("toggle disk_full trigger");
}

/// STOR-04: `round.rs` must seed `told` from `self.known()` (not just `attempts`) so that
/// `keep_this_host_told` never re-fetches leftover entries from SQLite, re-runs host drivers, and
/// overwrites `self.known[R]` wiping already-accepted remote sinks (`alert_sink`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stor_04_keep_this_host_told_preserves_leftover_known_accepted_by() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("stor04.sqlite");
    let store = SqliteStore::open(&db_path).expect("open");

    let ip_leftover = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let ip_a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));

    // Enqueue R with created_at_ms = 5_000 and prevent SQLite UPDATE so Round 1 leaves R in
    // `worker.known` with `accepted_by = ["kernel", "alert_sink"], unsaved = true`, while SQLite
    // still sees R as `pending, attempts = 0, tried_for_ms = NULL`.
    enqueue_drop(&store, ip_leftover, 99, 5_000, 3_600);
    set_disk_full_trigger(&db_path, true);

    let kernel = Arc::new(RecordingEnforcer::new("kernel", true));
    let alert_sink = Arc::new(RecordingEnforcer::new("alert_sink", false));
    let failing = Arc::new(SlowFailingEnforcer(Duration::from_millis(80)));
    let worker = OutboxWorker::new(
        store.clone(),
        vec![
            Arc::clone(&kernel) as Arc<dyn Enforcer>,
            Arc::clone(&alert_sink) as Arc<dyn Enforcer>,
            failing,
        ],
        BackoffConfig {
            max_attempts: 10,
            initial_backoff_ms: 500,
            max_backoff_ms: 1_000,
            jitter_ms: 0,
            batch_limit: 1,
            poll_interval: Duration::from_millis(5),
        },
    );

    // Round 1: claims R, delivers to kernel + alert_sink, fails slow_failing, fails to save nack.
    let err = worker.run_once(5_000).await.expect_err("disk full blocks nack");
    assert!(err.to_string().contains("disk is full"), "{err}");
    assert_eq!(kernel.count_ip(ip_leftover), 1);
    assert_eq!(alert_sink.count_ip(ip_leftover), 1);

    // Re-enable writes and enqueue two earlier rows A & B so Round 2 hits `claimed == limit` (2)
    // without claiming R (leaving R inside `worker.known` while `keep_this_host_told` polls SQLite).
    set_disk_full_trigger(&db_path, false);
    enqueue_drop(&store, ip_a, 1, 1_000, 3_600);
    enqueue_drop(&store, ip_b, 2, 2_000, 3_600);

    // Round 2: claims [A, B] (limit = batch_limit(1) + known.len()(1) = 2). While slow_failing takes
    // ~160ms, keep_this_host_told polls claim_untried_async every 5ms and sees R still untried in DB.
    let stats2 = worker.run_once(5_000).await.expect("round 2");
    assert_eq!(stats2.claimed, 2);

    // Round 3: claims R and persists nack. Neither kernel nor alert_sink may have received R twice!
    let stats3 = worker.run_once(5_000).await.expect("round 3");
    assert_eq!(stats3.claimed, 1);

    assert_eq!(
        kernel.count_ip(ip_leftover),
        1,
        "STOR-04: keep_this_host_told re-delivered leftover row R to host driver"
    );
    assert_eq!(
        alert_sink.count_ip(ip_leftover),
        1,
        "STOR-04: keep_this_host_told wiped accepted remote sink from worker.known, violating InvAcceptedOnce"
    );
    store.close().expect("close");
}

struct CfServerState {
    posts: Mutex<Vec<Vec<Value>>>,
    op_completed: AtomicBool,
}

async fn cf_post_items(
    State(state): State<Arc<CfServerState>>,
    body: Bytes,
) -> (StatusCode, String) {
    let items: Vec<Value> = serde_json::from_slice(&body).expect("json array");
    state.posts.lock().expect("lock").push(items.clone());
    if items.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "success": false, "errors": [{ "message": "empty items payload" }] }).to_string(),
        );
    }
    (
        StatusCode::OK,
        json!({ "success": true, "result": { "operation_id": "op1" } }).to_string(),
    )
}

async fn cf_get_operation(
    State(state): State<Arc<CfServerState>>,
    Path(id): Path<String>,
) -> (StatusCode, String) {
    let status = if state.op_completed.load(Ordering::SeqCst) {
        "completed"
    } else {
        "running"
    };
    (
        StatusCode::OK,
        json!({ "success": true, "result": { "id": id, "status": status } }).to_string(),
    )
}

/// STOR-05: When `finish_change` resolves all commands from a delayed Cloudflare bulk operation,
/// `new_items` must NOT push an empty batch that sends an invalid `POST .../items` with body `[]`.
#[tokio::test]
async fn stor_05_cloudflare_does_not_post_empty_items_after_delayed_bulk_op_resolves_all() {
    let state = Arc::new(CfServerState {
        posts: Mutex::default(),
        op_completed: AtomicBool::new(false),
    });
    let app = Router::new()
        .route("/accounts/acct/rules/lists/list/items", post(cf_post_items))
        .route("/accounts/acct/rules/lists/bulk_operations/{id}", get(cf_get_operation))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let cf = CloudflareListEnforcer::new("acct", "list", "cf-tok", Some(&base)).expect("cf");
    let keeper = cf.entries().expect("entries");
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms");
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
            ttl_secs: 3_600,
        },
        None,
        1,
        now_ms,
        3_600,
    );

    // Call 1: submits POST with [198.51.100.77]; bulk op stays "running" past the short budget,
    // returning TryLater while storing `op1` in `last_change`.
    let first = keeper
        .tell_all(std::slice::from_ref(&cmd), Duration::from_millis(350))
        .await;
    assert_eq!(first.len(), 1);
    assert!(
        matches!(first[0], Err(EnforceError::TryLater(_))),
        "expected TryLater while bulk op still running, got {:?}",
        first[0]
    );
    assert_eq!(state.posts.lock().expect("lock").len(), 1);

    // Mark bulk op completed, then retry the same command.
    state.op_completed.store(true, Ordering::SeqCst);
    let second = keeper
        .tell_all(std::slice::from_ref(&cmd), Duration::from_secs(5))
        .await;
    assert_eq!(second.len(), 1);
    assert!(second[0].is_ok(), "retry after op completed should succeed, got {:?}", second[0]);

    let posts = state.posts.lock().expect("lock");
    assert_eq!(
        posts.len(),
        1,
        "STOR-05: Cloudflare sent an extra POST .../items (with empty `[]`) after bulk op resolved all commands: {posts:?}"
    );
}
