//! What the outbox worker sends to whom when some of the enforcement drivers fail or are slow.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforceConfig, EnforcementAction, EnforcementCommand,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{EnforceError, Enforcer, PeerSyncEnforcer};
use haldir_storage::{OutboxStatus, SqliteStore};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

type Delivery<'a> = Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>>;

/// Accepts every command and keeps it.
#[derive(Default)]
struct Accepting(Mutex<Vec<(Instant, EnforcementCommand)>>);

impl Accepting {
    fn seen(&self) -> Vec<EnforcementCommand> {
        self.0.lock().expect("lock").iter().map(|(_, cmd)| cmd.clone()).collect()
    }
}

impl Enforcer for Accepting {
    fn name(&self) -> &'static str {
        "accepting"
    }

    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Delivery<'a> {
        Box::pin(async move {
            self.0.lock().expect("lock").push((Instant::now(), cmd.clone()));
            Ok(())
        })
    }
}

/// [`Accepting`] as a driver of this host, like nftables and XDP.
#[derive(Default)]
struct Kernel(Accepting);

impl Enforcer for Kernel {
    fn name(&self) -> &'static str {
        "kernel"
    }

    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Delivery<'a> {
        self.0.execute(cmd)
    }

    fn anchors_ttl_at_delivery(&self) -> bool {
        true
    }
}

/// Refuses every command after `delay`, like a sink that is down.
struct Failing {
    delay: Duration,
}

impl Enforcer for Failing {
    fn name(&self) -> &'static str {
        "failing"
    }

    fn execute<'a>(&'a self, _cmd: &'a EnforcementCommand) -> Delivery<'a> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            Err(EnforceError::Transport("sink is down".to_owned()))
        })
    }
}

fn host(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
}

fn enqueue_drop(store: &SqliteStore, n: u8, created_at_ms: u64, ttl_secs: u64) {
    let ip = host(n);
    let action = EnforcementAction::DropIp { ip, ttl_secs };
    let canary_id = CanaryId([n; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), 1, created_at_ms, ttl_secs);
    let trip = CanaryTripRecord {
        timestamp_ms: created_at_ms,
        actor: ActorKey::Ip(ip),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [n; 32],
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

fn backoff(max_attempts: u32, max_backoff_ms: u64, batch_limit: usize) -> BackoffConfig {
    BackoffConfig {
        max_attempts,
        initial_backoff_ms: max_backoff_ms / 2,
        max_backoff_ms,
        jitter_ms: 0,
        batch_limit,
        poll_interval: Duration::from_millis(5),
    }
}

fn wall_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn open_store(dir: &TempDir) -> SqliteStore {
    SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open")
}

/// One sink is down and has 24 undelivered bans. Retrying a batch of 4 takes longer than the
/// longest backoff, so they are always due: a new ban must not wait until they are given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_sink_does_not_keep_a_new_ban_from_the_healthy_ones() {
    const FAILS_AFTER: Duration = Duration::from_millis(60);
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    let start_ms = wall_ms();
    for n in 1..=24 {
        enqueue_drop(&store, n, start_ms, 3_600);
    }
    for row in store.claim_pending_outbox(start_ms, 24).expect("claim") {
        store.nack_outbox(row.id, start_ms, 10, "sink is down").expect("nack");
    }

    let healthy = Arc::new(Accepting::default());
    let worker = OutboxWorker::new(
        store.clone(),
        vec![Arc::new(Failing { delay: FAILS_AFTER }), Arc::clone(&healthy) as Arc<dyn Enforcer>],
        backoff(10, 100, 4),
    );
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(worker.run_until_shutdown(stopped));

    tokio::time::sleep(Duration::from_millis(100)).await;
    let enqueued = Instant::now();
    enqueue_drop(&store, 200, wall_ms(), 3_600);
    let reached = loop {
        let seen = healthy.0.lock().expect("lock").iter().find_map(|(at, cmd)| {
            matches!(cmd.action, EnforcementAction::DropIp { ip, .. } if ip == host(200)).then_some(*at)
        });
        if let Some(at) = seen {
            break at.duration_since(enqueued);
        }
        assert!(enqueued.elapsed() < Duration::from_secs(20), "the ban never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    stop.send(true).expect("stop");
    running.await.expect("worker");

    // Two batches of four, with room for a slow machine: without the fix it takes seconds.
    assert!(reached < FAILS_AFTER * 4 * 2 + Duration::from_millis(300), "took {reached:?}");
}

/// With the usual batch of 64 rows, one round of retries can take many minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_batch_of_retries_gives_way_to_a_new_ban() {
    const FAILS_AFTER: Duration = Duration::from_millis(60);
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    let start_ms = wall_ms();
    for n in 1..=40 {
        enqueue_drop(&store, n, start_ms, 3_600);
    }
    for row in store.claim_pending_outbox(start_ms, 40).expect("claim") {
        store.nack_outbox(row.id, start_ms, 10, "sink is down").expect("nack");
    }
    let worker = OutboxWorker::new(store.clone(), vec![Arc::new(Failing { delay: FAILS_AFTER })], backoff(10, 100, 64))
        .with_enforcer_timeout(FAILS_AFTER * 3);

    let started = Instant::now();
    let first = worker.run_once(start_ms).await.expect("run");
    assert!(started.elapsed() < FAILS_AFTER * 10, "took {:?}", started.elapsed());
    assert_eq!(first.claimed, 40);
    assert!((1..10).contains(&first.failed), "{first:?}");

    // The rows left out are not lost, and the next round starts with them.
    let second = worker.run_once(start_ms).await.expect("run");
    assert_eq!(second.claimed, 40 - first.failed);
    assert_eq!(store.count_rows().expect("counts").outbox_pending, 40);
}

/// A scan can bring many bans at once. The kernel must not get them one by one, each after the
/// timeout of a remote sink that is down, and neither must a ban that comes in the meantime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_new_bans_reaches_the_kernel_before_a_dead_sink_has_had_its_time() {
    const FAILS_AFTER: Duration = Duration::from_millis(60);
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    for n in 1..=50 {
        enqueue_drop(&store, n, wall_ms(), 3_600);
    }
    let kernel = Arc::new(Kernel::default());
    let worker = OutboxWorker::new(
        store.clone(),
        // In the order that delays the kernel most.
        vec![Arc::new(Failing { delay: FAILS_AFTER }), Arc::clone(&kernel) as Arc<dyn Enforcer>],
        backoff(10, 60_000, 64),
    )
    .with_enforcer_timeout(FAILS_AFTER * 3);
    let (stop, stopped) = watch::channel(false);
    let started = Instant::now();
    let running = tokio::spawn(worker.run_until_shutdown(stopped));
    let has = async |count: usize| {
        while kernel.0.seen().len() < count {
            assert!(started.elapsed() < Duration::from_secs(20), "{} of {count}", kernel.0.seen().len());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        started.elapsed()
    };

    let burst = has(50).await;
    enqueue_drop(&store, 200, wall_ms(), 3_600);
    let late = has(51).await - burst;
    // One after the other they take 50 times as long as the sink, 3 seconds.
    assert!(burst < FAILS_AFTER * 10, "took {burst:?}");
    assert!(late < FAILS_AFTER * 10, "took {late:?}");

    // The remote sink still gets a try at every one of them, and the kernel is not told twice.
    while store.claim_pending_outbox(u64::from(u32::MAX) * 1_000, 100).expect("claim").iter().any(|row| !row.retried) {
        assert!(started.elapsed() < Duration::from_secs(20), "not every command was tried");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).expect("stop");
    running.await.expect("worker");
    assert_eq!(kernel.0.seen().len(), 51, "told twice");
}

/// A burst that is larger than a batch. The places in the next batch must not all go to rows that
/// the kernel has and the dead sink had no time for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_larger_than_a_batch_reaches_the_kernel_while_a_sink_is_dead() {
    const FAILS_AFTER: Duration = Duration::from_millis(60);
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    for n in 1..=200 {
        enqueue_drop(&store, n, wall_ms(), 3_600);
    }
    let kernel = Arc::new(Kernel::default());
    let drivers: Vec<Arc<dyn Enforcer>> = vec![Arc::new(Failing { delay: FAILS_AFTER }), Arc::clone(&kernel) as _];
    let worker = OutboxWorker::new(store, drivers, backoff(10, 60_000, 50)).with_enforcer_timeout(FAILS_AFTER * 3);
    for _ in 0..4 {
        worker.run_once(wall_ms()).await.expect("run");
    }
    assert_eq!(kernel.0.seen().len(), 200, "each batch has room for 50 that the kernel does not have");
}

fn peer(url: String) -> Arc<dyn Enforcer> {
    let secret = b"outbox-delivery-secret-0123456789".to_vec();
    Arc::new(PeerSyncEnforcer::new(&[url], secret, "node-a".to_owned(), Duration::from_secs(20)).expect("peer sink"))
}

/// A remote service that accepts the connection and never answers may take its whole time, again and
/// again. A new ban must not wait for that, and must not be lost for the service either if the process
/// is killed meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_ban_reaches_the_kernel_while_a_service_does_not_answer() {
    let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent_url = format!("http://{}", silent.local_addr().expect("addr"));
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    let kernel = Arc::new(Kernel::default());
    let drivers = vec![peer(silent_url), Arc::clone(&kernel) as Arc<dyn Enforcer>];
    let default = BackoffConfig::from_enforce_config(&EnforceConfig::default());
    let worker = OutboxWorker::new(store.clone(), drivers, default).with_enforcer_timeout(Duration::from_secs(4));
    enqueue_drop(&store, 1, wall_ms(), 3_600);
    let (_stop, stopped) = watch::channel(false);
    let running = tokio::spawn(worker.run_until_shutdown(stopped));
    let has = async |count: usize| {
        let started = Instant::now();
        while kernel.0.seen().len() < count {
            assert!(started.elapsed() < Duration::from_secs(20), "{} of {count}", kernel.0.seen().len());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        started.elapsed()
    };
    has(1).await;
    for n in 2..=8 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        enqueue_drop(&store, n, wall_ms(), 3_600);
        let took = has(usize::from(n)).await;
        assert!(took < Duration::from_secs(1), "ban {n} took {took:?}");
    }
    assert_eq!(kernel.0.seen().len(), 8, "told twice");
    // As if killed: the worker gets no chance to save anything.
    running.abort();
    let _ = running.await;
    store.close().expect("close");

    let (seen, mut received) = mpsc::unbounded_channel();
    let app = axum::Router::new().fallback(axum::routing::post(move || {
        let _ = seen.send(());
        async { axum::http::StatusCode::ACCEPTED }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let healthy_url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let store = open_store(&dir);
    let kernel = Arc::new(Kernel::default());
    let drivers = vec![peer(healthy_url), Arc::clone(&kernel) as Arc<dyn Enforcer>];
    let worker = OutboxWorker::new(store.clone(), drivers, backoff(10, 60_000, 64));
    let later = wall_ms() + 600_000;
    while worker.run_once(later).await.expect("run").claimed > 0 {}
    assert_eq!(store.count_rows().expect("counts").outbox_delivered, 8);
    let mut told = 0;
    while received.try_recv().is_ok() {
        told += 1;
    }
    assert_eq!((told, kernel.0.seen().len()), (8, 8));
}

/// The time a batch took counts: a row tried at its end is not due again before the backoff is over.
#[tokio::test]
async fn the_backoff_starts_when_the_attempt_ends() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    for n in 1..=3 {
        enqueue_drop(&store, n, 1_000, 3_600);
    }
    let sink = Arc::new(Failing { delay: Duration::from_millis(50) });
    let worker = OutboxWorker::new(store.clone(), vec![sink], backoff(10, 100, 4));
    worker.run_once(1_000).await.expect("run");

    let rows = store.claim_pending_outbox(u64::from(u32::MAX), 10).expect("claim");
    let waits: Vec<u64> = rows.iter().map(|row| row.next_attempt_ms - 1_000).collect();
    assert_eq!(waits.len(), 3);
    // 50 ms of backoff after attempts that end at about 50, 100 and 150 ms.
    assert!(waits[0] >= 100 && waits[1] >= 150 && waits[2] >= 200, "{waits:?}");
}

#[tokio::test]
async fn a_ban_that_ended_before_it_could_be_delivered_is_not_delivered() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    enqueue_drop(&store, 1, 1_000, 60);
    let sink = Arc::new(Accepting::default());
    let worker =
        OutboxWorker::new(store.clone(), vec![Arc::clone(&sink) as Arc<dyn Enforcer>], backoff(10, 100, 4));

    worker.run_once(1_000_000).await.expect("run");

    assert_eq!(sink.seen(), []);
    let counts = store.count_rows().expect("counts");
    assert_eq!((counts.outbox_pending, counts.outbox_dead_letter), (0, 0));
}

/// The kernel counts from the moment it is told. Others get the times the ban was decided with,
/// which signatures and idempotency keys cover.
#[tokio::test]
async fn a_late_ban_lasts_only_for_what_is_left_of_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    enqueue_drop(&store, 1, 1_000, 3_600);
    let (remote, kernel) = (Arc::new(Accepting::default()), Arc::new(Kernel(Accepting::default())));
    let drivers: Vec<Arc<dyn Enforcer>> = vec![Arc::clone(&remote) as _, Arc::clone(&kernel) as _];
    let now_ms = 1_000 + 59 * 60 * 1_000 + 1;
    OutboxWorker::new(store, drivers, backoff(10, 100, 4)).run_once(now_ms).await.expect("run");

    let sent = kernel.0.seen().remove(0);
    assert_eq!(sent.ttl_secs, 60, "59.99 s are left");
    assert_eq!(sent.action, EnforcementAction::DropIp { ip: host(1), ttl_secs: 60 });
    let sent = remote.seen().remove(0);
    assert_eq!((sent.created_at_ms, sent.ttl_secs), (1_000, 3_600));
    assert_eq!(sent.action, EnforcementAction::DropIp { ip: host(1), ttl_secs: 3_600 });
}

/// Slack does not recognise a repeated message: whoever has the command is not sent it again.
#[tokio::test]
async fn a_sink_that_has_the_command_is_not_sent_it_again_because_another_fails() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    enqueue_drop(&store, 1, 1_000, 3_600);
    let healthy = Arc::new(Accepting::default());
    let failing = Arc::new(Failing { delay: Duration::ZERO });
    let worker = OutboxWorker::new(
        store.clone(),
        vec![Arc::clone(&healthy) as Arc<dyn Enforcer>, failing],
        backoff(3, 100, 4),
    );

    for now_ms in [1_000, 2_000, 3_000] {
        worker.run_once(now_ms).await.expect("run");
    }
    assert_eq!(store.count_rows().expect("counts").outbox_dead_letter, 1);
    assert_eq!(healthy.seen().len(), 1, "repeated on every retry");

    assert_eq!(store.requeue_unexpired_dead_letters(4_000).expect("requeue"), 1);
    let stats = worker.run_once(4_000).await.expect("run");
    assert_eq!((stats.claimed, stats.failed), (1, 1), "the sink that is down is still tried");
    assert_eq!(healthy.seen().len(), 1, "repeated after the requeue");
    let row = store.claim_pending_outbox(9_000, 1).expect("claim").remove(0);
    assert_eq!((row.status, row.attempts), (OutboxStatus::Pending, 1));
}

/// As on a full disk: the outbox can be read, and what came of a delivery cannot be saved.
fn disk_is_full(dir: &TempDir, full: bool) {
    let db = rusqlite::Connection::open(dir.path().join("outbox.sqlite")).expect("second connection");
    db.execute_batch(if full {
        "CREATE TRIGGER disk_full BEFORE UPDATE ON enforcement_outbox
         BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END"
    } else {
        "DROP TRIGGER disk_full"
    })
    .expect("trigger");
}

/// Four times a second somebody would read about the same ban, for as long as the disk is full, and
/// never about the ban after it.
#[tokio::test]
async fn a_result_that_cannot_be_saved_repeats_no_alert_and_holds_up_no_other_ban() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    for n in 1..=5 {
        enqueue_drop(&store, n, 1_000 + u64::from(n), 3_600);
    }
    disk_is_full(&dir, true);
    let (alerts, kernel) = (Arc::new(Accepting::default()), Arc::new(Kernel::default()));
    let failing = Arc::new(Failing { delay: Duration::ZERO });
    let drivers: Vec<Arc<dyn Enforcer>> = vec![failing, Arc::clone(&alerts) as _, Arc::clone(&kernel) as _];
    // More bans than fit into one batch.
    let worker = OutboxWorker::new(store.clone(), drivers, backoff(10, 100, 2));

    for round in 0..8 {
        let err = worker.run_once(2_000 + round * 250).await.expect_err("nothing can be saved").to_string();
        assert!(err.contains("disk is full"), "{err}");
    }
    let told = |sink: &Accepting| {
        let mut hosts: Vec<IpAddr> = sink.seen().iter().filter_map(|cmd| match cmd.action {
            EnforcementAction::DropIp { ip, .. } => Some(ip),
            _ => None,
        }).collect();
        hosts.sort();
        hosts
    };
    let each_once: Vec<IpAddr> = (1..=5).map(host).collect();
    assert_eq!(told(&alerts), each_once);
    assert_eq!(told(&kernel.0), each_once);

    disk_is_full(&dir, false);
    for round in 0..4 {
        worker.run_once(5_000 + round * 250).await.expect("saved again");
    }
    assert_eq!((told(&alerts), told(&kernel.0)), (each_once.clone(), each_once));
    let rows = store.claim_pending_outbox(u64::from(u32::MAX), 10).expect("claim");
    assert_eq!(rows.len(), 5, "still due for the sink that fails");
    assert!(rows.iter().all(|row| row.attempts > 0 && row.accepted_by == ["kernel", "accepting"]), "{rows:?}");
}

/// Without a saved backoff the sink that is down would be asked again with every poll, and each
/// round leaves a line in a log that may be on the full disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_waits_longer_and_longer_while_nothing_can_be_saved() {
    struct Counting(Mutex<Vec<Instant>>);
    impl Enforcer for Counting {
        fn name(&self) -> &'static str {
            "counting"
        }
        fn execute<'a>(&'a self, _cmd: &'a EnforcementCommand) -> Delivery<'a> {
            self.0.lock().expect("lock").push(Instant::now());
            Box::pin(async { Err(EnforceError::Transport("sink is down".to_owned())) })
        }
    }
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);
    enqueue_drop(&store, 1, wall_ms(), 3_600);
    disk_is_full(&dir, true);
    let sink = Arc::new(Counting(Mutex::default()));
    let worker = OutboxWorker::new(store.clone(), vec![Arc::clone(&sink) as _], backoff(1_000, 10, 4));
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(worker.run_until_shutdown(stopped));
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let asked = sink.0.lock().expect("lock").len();
    // 5 ms, 10 ms, 20 ms and so on: 8 rounds in the first 1.3 s.
    assert!((2..=9).contains(&asked), "asked {asked} times");

    disk_is_full(&dir, false);
    let freed = Instant::now();
    let rounds = || sink.0.lock().expect("lock").iter().filter(|at| **at > freed).count();
    while rounds() < 20 {
        assert!(freed.elapsed() < Duration::from_secs(20), "{} rounds", rounds());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.send(true).expect("stop");
    running.await.expect("worker");
}
