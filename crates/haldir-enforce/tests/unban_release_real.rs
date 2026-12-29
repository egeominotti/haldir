//! How an address leaves the enforcement drivers again: after an unban, and when its ban ends.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{BanTable, EnforceError, Enforcer, EntryKeeper, NotLifted, Release, StillBanned};
use haldir_storage::{ENTRY_DRIVERS, SqliteStore};
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::sync::{Semaphore, watch};

type Answer<'a, T = ()> = Pin<Box<dyn Future<Output = Result<T, EnforceError>> + Send + 'a>>;

/// Keeps every command, and answers one only when `gate` has a permit for it.
struct Gated {
    seen: Mutex<Vec<EnforcementAction>>,
    gate: Semaphore,
}

impl Gated {
    fn new(permits: usize) -> Arc<Self> {
        Arc::new(Self { seen: Mutex::default(), gate: Semaphore::new(permits) })
    }

    fn hosts(&self) -> Vec<IpAddr> {
        let seen = self.seen.lock().expect("lock");
        seen.iter().filter_map(|action| match action {
            EnforcementAction::DropIp { ip, .. } => Some(*ip),
            _ => None,
        }).collect()
    }
}

impl Enforcer for Gated {
    fn name(&self) -> &'static str {
        "gated"
    }

    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Answer<'a> {
        Box::pin(async move {
            self.seen.lock().expect("lock").push(cmd.action.clone());
            self.gate.acquire().await.expect("open").forget();
            Ok(())
        })
    }
}

/// A target with one entry per address, like a kernel table or a list at a provider. It writes down
/// what happens to it, and answers a command only when `gate` has a permit for it. It refuses all of
/// them once `gate` is closed.
struct Entries {
    name: &'static str,
    lasting: bool,
    in_kernel: bool,
    events: Mutex<Vec<String>>,
    gate: Semaphore,
    down: Mutex<bool>,
    /// Another node that shares the target needs every entry until then.
    shared_until_ms: Mutex<u64>,
    /// Somebody else removed the table with all entries. Until it is made again nothing works.
    removed: Mutex<bool>,
    /// More than 1: it makes so many entries in one step, but not together with those in `refuses`.
    at_once: AtomicUsize,
    refuses: Mutex<Option<IpAddr>>,
}

impl Entries {
    fn new(name: &'static str, lasting: bool, in_kernel: bool) -> Arc<Self> {
        assert!(ENTRY_DRIVERS.contains(&name));
        let (events, gate) = (Mutex::default(), Semaphore::new(Semaphore::MAX_PERMITS));
        let (down, shared_until_ms) = (Mutex::new(false), Mutex::new(0));
        let (removed, at_once, refuses) = (Mutex::new(false), AtomicUsize::new(1), Mutex::new(None));
        Arc::new(Self { name, lasting, in_kernel, events, gate, down, shared_until_ms, removed, at_once, refuses })
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().expect("lock").clone()
    }

    fn note(&self, event: String) {
        self.events.lock().expect("lock").push(event);
    }
}

impl Enforcer for Entries {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute<'a>(&'a self, cmd: &'a EnforcementCommand) -> Answer<'a> {
        Box::pin(async move {
            let EnforcementAction::DropIp { ip, .. } = &cmd.action else { return Ok(()) };
            self.note(format!("asked to block {ip}"));
            let permit = self.gate.acquire().await;
            permit.map_err(|_| EnforceError::Transport("broken".to_owned()))?.forget();
            if *self.refuses.lock().expect("lock") == Some(*ip) {
                return Err(EnforceError::Transport("bad element".to_owned()));
            }
            if *self.removed.lock().expect("lock") {
                return Err(EnforceError::Transport("no such table".to_owned()));
            }
            self.note(format!("blocks {ip} for {}s", cmd.ttl_secs));
            Ok(())
        })
    }

    fn anchors_ttl_at_delivery(&self) -> bool {
        self.in_kernel
    }

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        Some(self)
    }
}

impl EntryKeeper for Entries {
    fn batch(&self) -> usize {
        if self.name == "crowdsec_lapi" { 2 } else { 1_000 }
    }

    fn is_lasting(&self) -> bool {
        self.lasting
    }

    fn is_in_kernel(&self) -> bool {
        self.in_kernel
    }

    fn at_once(&self) -> usize {
        self.at_once.load(Ordering::SeqCst)
    }

    fn make_all<'a>(&'a self, cmds: &'a [EnforcementCommand]) -> Answer<'a> {
        Box::pin(async move {
            assert!((2..=self.at_once()).contains(&cmds.len()), "{} at once", cmds.len());
            let hosts: Vec<IpAddr> = cmds.iter().filter_map(|cmd| match cmd.action {
                EnforcementAction::DropIp { ip, .. } => Some(ip),
                _ => None,
            }).collect();
            if self.refuses.lock().expect("lock").is_some_and(|bad| hosts.contains(&bad)) {
                self.note(format!("refuses {} at once", hosts.len()));
                return Err(EnforceError::Transport("bad element".to_owned()));
            }
            hosts.iter().for_each(|ip| self.note(format!("blocks {ip} together")));
            Ok(())
        })
    }

    fn remake<'a>(&'a self) -> Answer<'a, bool> {
        Box::pin(async move {
            let removed = std::mem::replace(&mut *self.removed.lock().expect("lock"), false);
            if removed {
                self.note("makes its table again".to_owned());
            }
            Ok(removed)
        })
    }

    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        matches!(cmd.action, EnforcementAction::DropIp { .. })
    }

    fn release<'a>(&'a self, releases: &'a [Release]) -> Answer<'a, StillBanned> {
        Box::pin(async move {
            if *self.down.lock().expect("lock") {
                return Err(EnforceError::Transport("connection refused".to_owned()));
            }
            assert!(releases.len() <= self.batch(), "{} at once", releases.len());
            for release in releases {
                self.note(format!("releases {} unban={}", release.target, release.unban));
            }
            let until_ms = *self.shared_until_ms.lock().expect("lock");
            let shared = releases.iter().filter(|release| !release.unban && wall_ms() < until_ms);
            Ok(shared.map(|release| (release.target, until_ms)).collect())
        })
    }
}

/// A worker that runs until it is stopped, with the ban table of its node.
struct Running {
    store: SqliteStore,
    bans: Arc<BanTable>,
    desk: haldir_enforce::ReleaseDesk,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    fn start(store: &SqliteStore, bans: Arc<BanTable>, drivers: &[&Arc<Entries>], restore: bool) -> Self {
        let drivers = drivers.iter().map(|driver| Arc::clone(driver) as Arc<dyn Enforcer>).collect();
        let worker =
            OutboxWorker::new(store.clone(), drivers, backoff()).with_ban_table(Arc::clone(&bans), restore);
        let desk = worker.release_desk();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(worker.run_until_shutdown(stopped));
        Self { store: store.clone(), bans, desk, stop, task }
    }

    /// Bans `ip` as the HTTP handlers do: in the table at once, and through the outbox.
    fn ban(&self, ip: IpAddr, created_at_ms: u64, ttl_secs: u64) {
        let action = EnforcementAction::DropIp { ip, ttl_secs };
        self.bans.apply(&EnforcementCommand::new(action.clone(), None, 1, created_at_ms, ttl_secs), wall_ms());
        enqueue(&self.store, action, created_at_ms, ttl_secs);
    }

    async fn unban(&self, ip: IpAddr, patience: Duration) -> Vec<NotLifted> {
        let at = wall_ms();
        self.bans.unban_ip_at(ip, at);
        self.store.unban_at_async(IpNet::from(ip), at).await.expect("unban");
        self.desk.not_lifted(IpNet::from(ip), patience).await
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        self.task.await.expect("worker");
    }
}

fn wall_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn open(dir: &TempDir) -> SqliteStore {
    SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open")
}

fn table() -> Arc<BanTable> {
    Arc::new(BanTable::new(Vec::new()))
}

fn host(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
}

fn enqueue(store: &SqliteStore, action: EnforcementAction, created_at_ms: u64, ttl_secs: u64) {
    let canary_id = CanaryId([7; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), 1, created_at_ms, ttl_secs);
    let actor = ActorKey::Ip(host(1));
    let trip = CanaryTripRecord {
        timestamp_ms: created_at_ms,
        actor: actor.clone(),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [7; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: created_at_ms,
        actor,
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

fn backoff() -> BackoffConfig {
    BackoffConfig {
        max_attempts: 5,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        jitter_ms: 0,
        batch_limit: 16,
        poll_interval: Duration::from_millis(5),
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The worker reads several rows at once. One that is unbanned while a sink takes its time over the
/// row before it must not be delivered any more: nothing would take it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_row_is_not_delivered_after_its_unban() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open");
    for n in 1..=3 {
        enqueue(&store, EnforcementAction::DropIp { ip: host(n), ttl_secs: 3_600 }, 1_000 + u64::from(n), 3_600);
    }
    let sink = Gated::new(0);
    let worker = OutboxWorker::new(store.clone(), vec![Arc::clone(&sink) as Arc<dyn Enforcer>], backoff());
    let round = tokio::spawn(async move { worker.run_once(2_000).await.expect("round") });

    until("the first row is being delivered", || sink.hosts() == [host(1)]).await;
    assert_eq!(store.unban_ip(host(2)).expect("unban"), 1);
    sink.gate.add_permits(3);

    let stats = round.await.expect("join");
    assert_eq!(sink.hosts(), [host(1), host(3)], "delivered although it was unbanned");
    assert_eq!((stats.claimed, stats.delivered), (3, 2));
}

/// The driver was asked to block the address just before the unban. Its answer comes later, and only
/// then may the entry be taken away: the other way round it would stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_waits_for_the_command_on_its_way_and_the_unban_for_the_release() {
    let dir = TempDir::new().expect("tempdir");
    let nft = Entries::new("firewall_nftables", false, true);
    let edge = Entries::new("crowdsec_lapi", false, false);
    nft.gate.forget_permits(Semaphore::MAX_PERMITS);
    let node = Running::start(&open(&dir), table(), &[&nft, &edge], false);
    node.ban(host(1), wall_ms(), 3_600);
    until("asked", || nft.events().len() == 1).await;

    let early = node.unban(host(1), Duration::from_millis(100)).await;
    assert_eq!(early, [NotLifted { driver: "firewall_nftables".to_owned(), reason: "no answer yet".to_owned() }]);
    nft.gate.add_permits(1);
    assert!(node.desk.not_lifted(IpNet::from(host(1)), Duration::from_secs(20)).await.is_empty());
    let releases = "releases 203.0.113.1/32 unban=true";
    let events = nft.events();
    assert!(events.len() == 3 && events[1].starts_with("blocks ") && events[2] == releases, "{events:?}");
    assert_eq!(edge.events(), [releases], "it never had the ban, and must not get it now");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_driver_that_fails_is_named_and_asked_again() {
    let dir = TempDir::new().expect("tempdir");
    let (xdp, edge) = (Entries::new("ebpf_xdp", false, true), Entries::new("cloudflare_waf_list", true, false));
    *edge.down.lock().expect("lock") = true;
    let node = Running::start(&open(&dir), table(), &[&xdp, &edge], false);
    node.ban(host(1), wall_ms(), 3_600);
    until("delivered", || xdp.events().len() == 2 && edge.events().len() == 2).await;

    let not_lifted = node.unban(host(1), Duration::from_secs(20)).await;
    assert_eq!(not_lifted.len(), 1, "{not_lifted:?}");
    assert_eq!(not_lifted[0].driver, "cloudflare_waf_list");
    assert!(not_lifted[0].reason.contains("connection refused"), "{not_lifted:?}");

    *edge.down.lock().expect("lock") = false;
    until("released later", || edge.events().iter().any(|e| e == "releases 203.0.113.1/32 unban=true")).await;
    node.stop().await;
}

/// The release of a driver that was down must not take away the entry of a newer ban.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_leaves_the_entry_of_a_newer_ban_alone_until_that_ends() {
    let dir = TempDir::new().expect("tempdir");
    let edge = Entries::new("cloudflare_waf_list", true, false);
    *edge.down.lock().expect("lock") = true;
    let node = Running::start(&open(&dir), table(), &[&edge], false);
    node.ban(host(1), wall_ms(), 3_600);
    until("delivered", || edge.events().len() == 2).await;
    assert_eq!(node.unban(host(1), Duration::from_secs(20)).await.len(), 1);

    let again = wall_ms() + 1;
    tokio::time::sleep(Duration::from_millis(2)).await;
    node.ban(host(1), again - 57_000, 60);
    assert_eq!(node.bans.list_active(wall_ms()), [], "issued before the unban");
    node.ban(host(1), again, 3);
    *edge.down.lock().expect("lock") = false;
    until("the new ban is delivered", || edge.events().iter().any(|e| e.starts_with("blocks 203.0.113.1 for 3s"))).await;
    assert!(node.bans.has_active_ip_rule(host(1), wall_ms()));
    assert!(!edge.events().iter().any(|e| e.starts_with("releases")), "{:?}", edge.events());

    until("released", || edge.events().iter().any(|e| e.starts_with("releases"))).await;
    assert!(!node.bans.has_active_ip_rule(host(1), wall_ms()), "released while the ban was in force");
    // The entry may still be the one of the ban that was lifted, with its later end.
    assert_eq!(edge.events().last().expect("event"), "releases 203.0.113.1/32 unban=true");
    node.stop().await;
}

/// A new ban does not move the release of nftables, XDP or CrowdSec, because their entries end by
/// themselves. So the one of the unban is still due, and would let the attacker through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_release_does_not_take_a_newer_ban_out_of_the_kernel() {
    let dir = TempDir::new().expect("tempdir");
    let nft = Entries::new("firewall_nftables", false, true);
    *nft.down.lock().expect("lock") = true;
    let node = Running::start(&open(&dir), table(), &[&nft], false);
    node.ban(host(1), wall_ms(), 3_600);
    until("delivered", || nft.events().len() == 2).await;
    assert_eq!(node.unban(host(1), Duration::from_secs(20)).await.len(), 1);

    tokio::time::sleep(Duration::from_millis(2)).await;
    node.ban(host(1), wall_ms(), 3_600);
    until("banned again", || nft.events().len() == 4).await;
    *nft.down.lock().expect("lock") = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !node.desk.not_lifted(IpNet::from(host(1)), Duration::ZERO).await.is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "the release is still due");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(nft.events().len(), 4, "{:?}", nft.events());
    node.stop().await;
}

/// pf and a Cloudflare list keep an address for ever. nftables, XDP and CrowdSec end it themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_ban_leaves_the_drivers_that_would_keep_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let (pf, nft) = (Entries::new("firewall_pf", true, true), Entries::new("firewall_nftables", false, true));
    let edge = Entries::new("cloudflare_waf_list", true, false);
    let node = Running::start(&store, table(), &[&pf, &nft, &edge], false);
    let start = wall_ms();
    node.ban(host(1), start - 3_598_000, 3_600);
    node.ban(host(2), start, 3_600);
    until("delivered", || [&pf, &nft, &edge].iter().all(|d| d.events().len() == 4)).await;
    // A restart in between changes nothing: when an entry has to go is saved before it is made.
    node.stop().await;
    let node = Running::start(&store, table(), &[&pf, &nft, &edge], false);
    for driver in [&pf, &edge] {
        until("released", || driver.events().len() == 5).await;
        assert!(wall_ms() >= start + 2_000, "released before the ban was over");
        assert_eq!(driver.events()[4], "releases 203.0.113.1/32 unban=false");
    }
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!((pf.events().len(), nft.events().len(), edge.events().len()), (5, 4, 5));
    node.stop().await;
}

/// A driver that needs several requests for each entry would never get through all of them within one
/// timeout, and one that waits after each batch would take minutes for a long list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_unbans_reach_a_slow_driver_in_small_batches_without_a_pause() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for n in 1..=9 {
        store.unban_at_async(IpNet::from(host(n)), wall_ms()).await.expect("unban");
    }
    let lapi = Entries::new("crowdsec_lapi", false, false);
    let start = std::time::Instant::now();
    let node = Running::start(&store, table(), &[&lapi], false);
    until("all released", || lapi.events().len() == 9).await;
    assert!(start.elapsed() < Duration::from_secs(3), "a pause of a second after each batch");
    node.stop().await;
}

/// The node that made the entry may be gone by the time its ban ends. Then nobody would remove it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_kept_for_another_node_is_looked_at_again_when_that_ban_ends() {
    let dir = TempDir::new().expect("tempdir");
    let edge = Entries::new("cloudflare_waf_list", true, false);
    let start = wall_ms();
    *edge.shared_until_ms.lock().expect("lock") = start + 3_000;
    let node = Running::start(&open(&dir), table(), &[&edge], false);
    node.ban(host(1), start - 3_599_000, 3_600);
    let releases = || edge.events().iter().filter(|e| e.starts_with("releases")).count();
    until("its own ban is over", || releases() == 1).await;
    until("the other one, too", || releases() == 2).await;
    assert!(wall_ms() >= start + 3_000);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(releases(), 2);
    node.stop().await;
}

/// `nft` may be missing, or hang until its timeout, and there may be thousands of saved bans.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kernel_driver_that_fails_is_not_asked_for_every_saved_ban() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for n in 1..=12 {
        enqueue(&store, EnforcementAction::DropIp { ip: host(n), ttl_secs: 3_600 }, wall_ms(), 3_600);
    }
    for row in store.claim_pending_outbox(wall_ms(), 12).expect("claim") {
        store.ack_claimed(&row).expect("ack");
    }
    let bans = table();
    bans.apply_batch(&store.list_active_enforcements(wall_ms(), 100).expect("saved"), wall_ms());
    let (nft, xdp) = (Entries::new("firewall_nftables", false, true), Entries::new("ebpf_xdp", false, true));
    nft.gate.close();
    let node = Running::start(&store, bans, &[&nft, &xdp], true);
    until("restored", || xdp.events().iter().filter(|e| e.starts_with("blocks")).count() == 12).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(nft.events().len(), 5, "{:?}", nft.events());
    node.stop().await;
}

/// Thousands of bans one by one take minutes. One that the target refuses must not hold up the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_bans_go_back_many_at_once_and_one_by_one_after_a_refusal() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for n in 1..=9 {
        enqueue(&store, EnforcementAction::DropIp { ip: host(n), ttl_secs: 3_600 }, wall_ms() - 1_000 + u64::from(n), 3_600);
    }
    for row in store.claim_pending_outbox(wall_ms(), 9).expect("claim") {
        store.ack_claimed(&row).expect("ack");
    }
    let bans = table();
    bans.apply_batch(&store.list_active_enforcements(wall_ms(), 100).expect("saved"), wall_ms());
    bans.unban_ip_at(host(8), wall_ms());
    let (nft, xdp) = (Entries::new("firewall_nftables", false, true), Entries::new("ebpf_xdp", false, true));
    for driver in [&nft, &xdp] {
        driver.at_once.store(4, Ordering::SeqCst);
    }
    *xdp.refuses.lock().expect("lock") = Some(host(3));
    let node = Running::start(&store, bans, &[&nft, &xdp], true);
    let blocks = |driver: &Entries| driver.events().iter().filter(|e| e.starts_with("blocks")).count();
    until("restored", || blocks(&nft) == 8 && blocks(&xdp) == 7).await;

    // The newest first: 9 8 7 6, of which 8 was lifted, then 5 4 3 2, then 1 alone.
    let together = |driver: &Entries| driver.events().iter().filter(|e| e.ends_with("together")).count();
    assert_eq!((together(&nft), nft.events().len()), (7, 9), "{:?}", nft.events());
    assert_eq!(together(&xdp), 3, "{:?}", xdp.events());
    assert!(xdp.events().contains(&"refuses 4 at once".to_owned()));
    assert!(!xdp.events().contains(&format!("blocks {} for 3600s", host(3))));
    node.stop().await;
}

/// The operator reloads the host firewall. Bans delivered long ago come back, not only the new one.
/// `edge` is still busy with one of them: its row is not settled, and the kernel had it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bans_come_back_after_somebody_else_emptied_the_kernel() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let (nft, edge) = (Entries::new("firewall_nftables", false, true), Entries::new("cloudflare_waf_list", true, false));
    let node = Running::start(&store, table(), &[&nft, &edge], true);
    let blocked = |n: u8| {
        let events = nft.events();
        let since = events.iter().rposition(|e| e == "makes its table again").map_or(0, |at| at + 1);
        events[since..].iter().any(|e| e.starts_with(&format!("blocks {} ", host(n))))
    };
    node.ban(host(1), wall_ms(), 3_600);
    node.ban(host(2), wall_ms(), 3_600);
    until("delivered", || edge.events().iter().filter(|e| e.starts_with("blocks")).count() == 2).await;
    node.unban(host(2), Duration::from_secs(5)).await;
    edge.gate.forget_permits(Semaphore::MAX_PERMITS);
    node.ban(host(3), wall_ms(), 3_600);
    until("told", || blocked(3) && edge.events().last().is_some_and(|e| e.starts_with("asked"))).await;

    *nft.removed.lock().expect("lock") = true;
    until("brought back", || nft.events().iter().any(|e| e.starts_with("makes")) && blocked(1) && blocked(3)).await;
    assert!(!blocked(2), "unbanned: {:?}", nft.events());
    edge.gate.add_permits(10);
    node.stop().await;
}

/// A reload can end shadow mode. The bans saved before it go to the kernel then, and are looked after
/// as if the daemon had been started without it, until another reload begins it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_kernel_is_looked_after_while_shadow_mode_is_off() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    enqueue(&store, EnforcementAction::DropIp { ip: host(1), ttl_secs: 3_600 }, wall_ms(), 3_600);
    for row in store.claim_pending_outbox(wall_ms(), 1).expect("claim") {
        store.ack_claimed(&row).expect("ack");
    }
    let bans = table();
    bans.apply_batch(&store.list_active_enforcements(wall_ms(), 100).expect("saved"), wall_ms());
    let nft = Entries::new("firewall_nftables", false, true);
    let worker = OutboxWorker::new(store, vec![Arc::clone(&nft) as _], backoff()).with_ban_table(bans, false);
    let switch = worker.kernel_switch();
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(worker.run_until_shutdown(stopped));
    let blocks = || nft.events().iter().filter(|e| e.starts_with("blocks")).count();
    let flush = || *nft.removed.lock().expect("lock") = true;

    flush();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(nft.events(), Vec::<String>::new(), "shadow mode");
    switch.set(true);
    until("the table and the ban are back", || blocks() == 1).await;
    assert_eq!(nft.events()[0], "makes its table again");
    // The same again, as with every other reload.
    switch.set(true);
    flush();
    until("looked after", || blocks() == 2).await;

    switch.set(false);
    flush();
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(blocks(), 2, "shadow mode");
    switch.set(true);
    until("on once more", || blocks() == 3).await;
    stop.send(true).expect("stop");
    task.await.expect("worker");
}

/// A reboot empties the kernel. The ban of a peer never was in there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delivered_bans_go_to_the_kernel_once_more_after_a_start() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let start = wall_ms();
    let drivers = [Entries::new("firewall_pf", true, true), Entries::new("cloudflare_waf_list", true, false)];
    let node = Running::start(&store, table(), &[&drivers[0], &drivers[1]], false);
    node.ban(host(1), start - 600_000, 3_600);
    node.ban(host(2), start, 3_600);
    until("delivered", || drivers.iter().all(|d| d.events().len() == 4)).await;
    node.stop().await;
    let action = EnforcementAction::DropIp { ip: host(3), ttl_secs: 3_600 };
    let peer = EnforcementCommand::new(action, None, 1, start, 3_600);
    let audit = AuditRecord {
        timestamp_ms: start,
        actor: ActorKey::Ip(host(3)),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: None,
        decision: "peer".to_owned(),
        shadow_mode: false,
        reason: "peer".to_owned(),
    };
    store.record_peer_sync_durable(&peer, &audit).expect("peer ban");

    for restore in [false, true] {
        let bans = table();
        bans.apply_batch(&store.list_active_enforcements(wall_ms(), 100).expect("saved"), wall_ms());
        assert_eq!(bans.list_active(wall_ms()).len(), 3);
        // Unbanned a moment after the start: the saved row does not bring it back.
        bans.unban_ip(host(2));
        let (pf, edge) = (Entries::new("firewall_pf", true, true), Entries::new("cloudflare_waf_list", true, false));
        let node = Running::start(&store, bans, &[&pf, &edge], restore);
        if restore {
            until("restored", || pf.events().len() == 2).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = pf.events();
        assert_eq!(events.len(), if restore { 2 } else { 0 }, "{events:?}");
        if let Some(told) = events.last() {
            let secs = told.strip_prefix("blocks 203.0.113.1 for ").and_then(|t| t.strip_suffix('s')).expect("a ban");
            assert!((2_900..=3_000).contains(&secs.parse::<u64>().expect("secs")), "not the time left: {told}");
        }
        assert!(edge.events().is_empty(), "a list at a provider does not forget: {:?}", edge.events());
        node.stop().await;
    }
}
