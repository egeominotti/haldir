//! A machine starts with its clock ahead, and NTP corrects it a moment later. What was banned in
//! between must not stay banned for the difference. Real SQLite file.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{BanTable, BanVerdict, EnforceError, Enforcer};
use haldir_storage::{DriverRelease, ENTRY_DRIVERS, ReleaseResult, SqliteStore};
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::sync::watch;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// Accepts every command and keeps it.
#[derive(Default)]
struct Accepting(Mutex<Vec<EnforcementCommand>>);

impl Enforcer for Accepting {
    fn name(&self) -> &'static str {
        "accepting"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            self.0.lock().expect("lock").push(cmd.clone());
            Ok(())
        })
    }
}

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

struct Rig {
    dir: TempDir,
    store: SqliteStore,
    bans: Arc<BanTable>,
    sink: Arc<Accepting>,
}

fn rig() -> Rig {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("clock.sqlite")).expect("open");
    Rig { dir, store, bans: Arc::new(BanTable::new(Vec::new())), sink: Arc::default() }
}

impl Rig {
    fn worker(&self) -> OutboxWorker {
        let backoff_cfg = BackoffConfig {
            max_attempts: 10,
            initial_backoff_ms: 100,
            max_backoff_ms: 60_000,
            jitter_ms: 0,
            batch_limit: 64,
            poll_interval: Duration::from_millis(25),
        };
        OutboxWorker::new(self.store.clone(), vec![Arc::clone(&self.sink) as _], backoff_cfg)
            .with_ban_table(Arc::clone(&self.bans), false)
    }

    /// Bans an address for an hour, in memory and in the database, when the clock says `at_ms`.
    fn ban(&self, last: u8, at_ms: u64) {
        let action = EnforcementAction::DropIp { ip: ip(last), ttl_secs: 3_600 };
        let cmd = EnforcementCommand::new(action.clone(), None, at_ms, at_ms, 3_600);
        self.bans.apply_batch(std::slice::from_ref(&cmd), at_ms);
        let actor = ActorKey::Ip(ip(last));
        let trip = CanaryTripRecord {
            timestamp_ms: at_ms,
            actor: actor.clone(),
            canary_id: CanaryId([last; 8]),
            kind: CanaryKind::Route,
            token_hash: [last; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: at_ms,
            actor,
            actor_class: ActorClass::Scanner,
            containment: ContainmentState::Blocked,
            offense_count: 1,
            canary_id: None,
            canary_kind: None,
            action: Some(action),
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "hard_canary_tripped".to_owned(),
        };
        self.store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("save");
    }

    /// As at every start: the ban table is made again from the database.
    fn restart(self) -> Self {
        self.store.close().expect("close");
        let store = SqliteStore::open(&self.dir.path().join("clock.sqlite")).expect("reopen");
        let bans = Arc::new(BanTable::new(Vec::new()));
        let saved = store.list_active_enforcements(now_ms(), 1_000).expect("saved bans");
        bans.apply_batch(&saved, now_ms());
        Self { store, bans, ..self }
    }

    fn verdict(&self, last: u8, at_ms: u64) -> BanVerdict {
        self.bans.check(&ActorKey::Ip(ip(last)), None, at_ms)
    }

    async fn releases(&self, last: u8) -> Vec<DriverRelease> {
        self.store.releases_of_async(IpNet::from(ip(last))).await.expect("releases")
    }
}

#[tokio::test]
async fn a_ban_made_while_the_clock_was_ahead_lasts_for_its_own_time() {
    let rig = rig();
    rig.ban(1, now_ms() + 30 * DAY);
    rig.worker().run_once(now_ms() + 30 * DAY).await.expect("delivered at once");
    let rig = rig.restart();
    assert_eq!(rig.verdict(1, now_ms() + 20 * DAY), BanVerdict::Drop, "the clock is right again");

    assert_eq!(rig.worker().correct_future_dates(now_ms()).await.expect("correct"), 1);

    let end = now_ms() + HOUR;
    assert_eq!(rig.verdict(1, end - 60_000), BanVerdict::Drop, "it is still a ban");
    assert_eq!(rig.verdict(1, end), BanVerdict::Allow);
    // The kernel and the edge lists may have been told the long time by the restart.
    let releases = rig.releases(1).await;
    assert_eq!(releases.len(), ENTRY_DRIVERS.len());
    assert!(releases.iter().all(|release| !release.unban && release.due_ms.abs_diff(end) < 60_000));

    let rig = rig.restart();
    assert_eq!(rig.verdict(1, end - 60_000), BanVerdict::Drop, "nor does a restart lose it");
    assert_eq!(rig.verdict(1, end), BanVerdict::Allow, "nor does it bring the long time back");
    assert_eq!(rig.worker().correct_future_dates(now_ms()).await.expect("correct"), 0, "once only");
    rig.worker().run_once(now_ms()).await.expect("run");
    assert_eq!(rig.sink.0.lock().expect("lock").len(), 1, "a sink that has it is not told again");
}

#[tokio::test]
async fn a_ban_saved_while_the_clock_was_ahead_is_delivered() {
    let rig = rig();
    rig.ban(1, now_ms() + 30 * DAY);
    let worker = rig.worker();
    assert_eq!(worker.run_once(now_ms()).await.expect("run").claimed, 0, "due in 30 days");

    worker.correct_future_dates(now_ms()).await.expect("correct");
    assert_eq!(worker.run_once(now_ms()).await.expect("run").delivered, 1);
    let sent = rig.sink.0.lock().expect("lock").remove(0);
    assert!(sent.created_at_ms <= now_ms(), "a peer refuses a ban from the future");
}

#[tokio::test]
async fn an_unban_made_while_the_clock_was_ahead_does_not_keep_new_bans_out() {
    let rig = rig();
    let ahead = now_ms() + 30 * DAY;
    rig.ban(1, ahead);
    rig.bans.unban_ip_at(ip(1), ahead + 1_000);
    rig.store.unban_at_async(IpNet::from(ip(1)), ahead + 1_000).await.expect("unban");

    rig.worker().correct_future_dates(now_ms()).await.expect("correct");
    assert_eq!(rig.verdict(1, now_ms()), BanVerdict::Allow);
    let releases = rig.releases(1).await;
    assert_eq!(releases.len(), ENTRY_DRIVERS.len());
    assert!(releases.iter().all(|release| release.unban && release.due_ms <= now_ms()));

    tokio::time::sleep(Duration::from_millis(5)).await;
    rig.ban(1, now_ms());
    assert_eq!(rig.verdict(1, now_ms()), BanVerdict::Drop);
}

/// The clock may also jump ahead for a moment while the daemon runs.
#[tokio::test]
async fn what_failed_while_the_clock_was_ahead_is_tried_again() {
    let rig = rig();
    let ahead = now_ms() + 30 * DAY;
    rig.ban(1, now_ms());
    let row = rig.store.claim_pending_outbox(now_ms(), 1).expect("claim").remove(0);
    rig.store.nack_claimed(&row, ahead, 10, "down", &[]).expect("failed");
    rig.store.unban_at_async(IpNet::from(ip(2)), now_ms()).await.expect("unban");
    let failed = rig.releases(2).await.into_iter().map(|release| {
        (release.id, ReleaseResult::Failed { retry_at_ms: ahead, reason: "down".to_owned() })
    });
    rig.store.settle_releases_async(failed.collect()).await.expect("settle");

    let worker = rig.worker();
    assert_eq!(worker.run_once(now_ms()).await.expect("run").claimed, 0, "due in 30 days");
    assert_eq!(worker.correct_future_dates(now_ms()).await.expect("correct"), 0, "the ban is right");
    assert_eq!(worker.run_once(now_ms()).await.expect("run").delivered, 1);
    assert!(rig.releases(2).await.iter().all(|release| release.due_ms <= now_ms()));
}

/// The clocks of peers may differ by five minutes, and so may the own one.
#[tokio::test]
async fn bans_with_a_plausible_date_are_left_alone() {
    let rig = rig();
    let now = now_ms();
    rig.ban(1, now - HOUR / 2);
    rig.ban(2, now + 200_000);
    assert_eq!(rig.worker().correct_future_dates(now).await.expect("correct"), 0);
    assert_eq!(rig.verdict(1, now + HOUR / 2 - 1), BanVerdict::Drop);
    assert_eq!(rig.verdict(1, now + HOUR / 2), BanVerdict::Allow);
    assert_eq!(rig.verdict(2, now + 200_000 + HOUR - 1), BanVerdict::Drop);
    let saved = rig.store.list_active_enforcements(now, 10).expect("saved");
    let mut dates: Vec<u64> = saved.iter().map(|cmd| cmd.created_at_ms).collect();
    dates.sort_unstable();
    assert_eq!(dates, [now - HOUR / 2, now + 200_000]);
    assert!(rig.releases(1).await.is_empty() && rig.releases(2).await.is_empty());
}

/// Without a battery the clock starts behind, and good bans seem to come from the future until NTP
/// has corrected it. They must not end early because of that.
#[tokio::test]
async fn nothing_is_corrected_right_after_a_start() {
    let rig = rig();
    let at_ms = now_ms() + 5 * HOUR;
    rig.ban(1, at_ms);
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(rig.worker().run_until_shutdown(stopped));
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop.send(true).expect("stop");
    tokio::time::timeout(Duration::from_secs(5), running).await.expect("stops").expect("join");

    let saved = rig.store.list_active_enforcements(at_ms, 10).expect("saved");
    assert_eq!(saved[0].created_at_ms, at_ms);
    assert_eq!(rig.verdict(1, at_ms + HOUR - 1), BanVerdict::Drop);
}
