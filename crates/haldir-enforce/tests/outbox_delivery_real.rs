//! What the outbox worker sends to whom when some of the enforcement drivers fail or are slow.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{EnforceError, Enforcer};
use haldir_storage::{OutboxStatus, SqliteStore};
use tempfile::TempDir;
use tokio::sync::watch;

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
