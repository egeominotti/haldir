//! The nftables driver and the worker with the real `nft` and the real kernel, in a network namespace
//! of its own: the firewall of the host is not touched. Skipped where that cannot be had, for example
//! on a Mac or without `nft`.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, FirewallBackend,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::{BanTable, Enforcer, FirewallCommandEnforcer, KernelSwitch, ReleaseDesk};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::sync::watch;

/// `test` runs once more alone in a child with an empty firewall. Returns whether this is the child.
fn alone_with_an_empty_firewall(test: &str) -> bool {
    if std::env::var_os("HALDIR_TEST_OWN_FIREWALL").is_some() {
        return true;
    }
    let path = format!("{}:/usr/sbin:/sbin", std::env::var("PATH").unwrap_or_default());
    // Root needs no user namespace, which some systems forbid.
    let own = ["-n", "-rn"].into_iter().find(|flags| {
        let tried = Command::new("unshare").args([flags, "nft", "list", "ruleset"]).env("PATH", &path).output();
        tried.is_ok_and(|out| out.status.success() && out.stdout.is_empty())
    });
    let Some(own) = own else {
        eprintln!("skipped: no nft, or no right to a network namespace");
        return false;
    };
    let out = Command::new("unshare")
        .arg(own)
        .arg(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--nocapture"])
        .env("HALDIR_TEST_OWN_FIREWALL", "1")
        .env("PATH", path)
        .output()
        .expect("run the test in a child");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
    false
}

fn nft(args: &[&str]) -> String {
    let out = Command::new("nft").args(args).output().expect("nft");
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("text")
}

fn listing() -> String {
    nft(&["list", "table", "inet", "haldir"])
}

/// The seconds after which `target` is let through again, if it is blocked.
fn blocked_secs(target: &str) -> Option<u64> {
    let out = Command::new("nft").args(["-j", "list", "table", "inet", "haldir"]).output().expect("nft");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let sets = json["nftables"].as_array()?.iter().filter_map(|item| item["set"]["elem"].as_array());
    sets.flatten().map(|entry| &entry["elem"]).find_map(|elem| {
        let val = match &elem["val"] {
            serde_json::Value::String(ip) => ip.clone(),
            val => format!("{}/{}", val["prefix"]["addr"].as_str()?, val["prefix"]["len"]),
        };
        (val == target).then(|| elem["expires"].as_u64())?
    })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}\n{}", listing());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn wall_ms() -> u64 {
    u64::try_from(std::time::UNIX_EPOCH.elapsed().expect("clock").as_millis()).expect("ms")
}

fn drop_action(target: &str, ttl_secs: u64) -> EnforcementAction {
    match target.parse() {
        Ok(ip) => EnforcementAction::DropIp { ip, ttl_secs },
        Err(_) => EnforcementAction::DropCidr { cidr: target.parse().expect("net"), ttl_secs },
    }
}

/// A node as the daemon wires it: a store, a ban table and the worker with the nftables driver.
struct Node {
    store: SqliteStore,
    bans: Arc<BanTable>,
    firewall: Arc<FirewallCommandEnforcer>,
    desk: ReleaseDesk,
    switch: KernelSwitch,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Node {
    async fn start(dir: &Path) -> Self {
        Self::start_in(dir, false).await
    }

    async fn start_in(dir: &Path, shadow_mode: bool) -> Self {
        let store = SqliteStore::open(&dir.join("haldir.sqlite")).expect("open");
        let bans = Arc::new(BanTable::new(Vec::new()));
        bans.apply_batch(&store.list_active_enforcements(wall_ms(), 1_000).expect("saved"), wall_ms());
        let firewall = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
        let firewall = Arc::new(firewall.with_ban_table(Arc::clone(&bans)));
        firewall.prepare().await.expect("prepare");
        let backoff = BackoffConfig {
            max_attempts: 5,
            initial_backoff_ms: 100,
            max_backoff_ms: 1_000,
            jitter_ms: 0,
            batch_limit: 64,
            poll_interval: Duration::from_millis(20),
        };
        let worker = OutboxWorker::new(store.clone(), vec![Arc::clone(&firewall) as _], backoff)
            .with_ban_table(Arc::clone(&bans), !shadow_mode);
        let (desk, switch) = (worker.release_desk(), worker.kernel_switch());
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(worker.run_until_shutdown(stopped));
        Self { store, bans, firewall, desk, switch, stop, task }
    }

    async fn stop(self) {
        self.stop.send(true).expect("stop");
        self.task.await.expect("worker");
    }

    /// Bans `target`, as if a trap was tripped `ago` seconds ago.
    fn ban(&self, target: &str, ttl_secs: u64, ago: u64) {
        let (action, created_at_ms) = (drop_action(target, ttl_secs), wall_ms() - ago * 1_000);
        let canary_id = CanaryId([7; 8]);
        let cmd = EnforcementCommand::new(action.clone(), Some(canary_id), 1, created_at_ms, ttl_secs);
        let actor = ActorKey::Ip([203, 0, 113, 1].into());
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
        self.bans.apply(&cmd, wall_ms());
        self.store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit(actor, action, created_at_ms)).expect("ban");
    }

    fn peer_ban(&self, target: &str, ttl_secs: u64) {
        let action = drop_action(target, ttl_secs);
        let cmd = EnforcementCommand::new(action.clone(), None, 9, wall_ms(), ttl_secs);
        self.bans.apply(&cmd, wall_ms());
        let actor = ActorKey::Ip([203, 0, 113, 1].into());
        self.store.record_peer_sync_durable(&cmd, &audit(actor, action, wall_ms())).expect("peer ban");
    }

    async fn unban(&self, target: &str) {
        let target: IpNet = target.parse().or_else(|_| format!("{target}/32").parse()).expect("net");
        let now_ms = wall_ms();
        self.bans.unban_cidr_at(target, now_ms);
        self.store.unban_at_async(target, now_ms).await.expect("unban");
        let not_lifted = self.desk.not_lifted(target, Duration::from_secs(10)).await;
        assert!(not_lifted.is_empty(), "{not_lifted:?}");
    }
}

fn audit(actor: ActorKey, action: EnforcementAction, timestamp_ms: u64) -> AuditRecord {
    AuditRecord {
        timestamp_ms,
        actor,
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "test".to_owned(),
    }
}

/// `(echo 'flush ruleset'; nft list ruleset) > /etc/nftables.conf`, as the manual of many
/// distributions tells it, and `systemctl restart nftables`.
fn save_ruleset(dir: &Path) {
    let saved = format!("flush ruleset\n{}", nft(&["list", "ruleset"]));
    std::fs::write(dir.join("nftables.conf"), saved).expect("save");
}

fn restart_nftables(dir: &Path) {
    nft(&["-f", dir.join("nftables.conf").to_str().expect("path")]);
}

const DAY: u64 = 86_400;

/// The saved file holds the bans of the day it was written. After each load the kernel has to block
/// what is banned now, and nobody else: not one who was unbanned, nor one whose ban is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_ruleset_brings_back_no_old_ban_and_loses_no_new_one() {
    if !alone_with_an_empty_firewall("a_saved_ruleset_brings_back_no_old_ban_and_loses_no_new_one") {
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    let node = Node::start(dir.path()).await;
    let (lifted, net_lifted, kept, shorter) = ("192.0.2.1", "198.51.100.0/24", "192.0.2.2", "192.0.2.3");
    for target in [lifted, net_lifted, kept, shorter] {
        node.ban(target, DAY, 0);
    }
    until("banned", || [lifted, net_lifted, kept, shorter].iter().all(|t| blocked_secs(t).is_some())).await;
    // Somebody who writes into the table by hand leaves out the timeout. That is not of Haldir.
    nft(&["add", "element", "inet", "haldir", "blocked_v4", "{ 192.0.2.99 }"]);
    save_ruleset(dir.path());
    for target in [lifted, net_lifted, shorter] {
        node.unban(target).await;
    }
    let (new, new_net) = ("192.0.2.4", "203.0.113.0/24");
    node.ban(new, DAY, 0);
    node.ban(new_net, DAY, 0);
    node.peer_ban(shorter, 600);
    until("banned", || blocked_secs(new).is_some() && blocked_secs(new_net).is_some()).await;
    assert_eq!([lifted, net_lifted, shorter].map(blocked_secs), [None; 3]);

    let right = || {
        [kept, new, new_net].iter().all(|t| blocked_secs(t).is_some_and(|secs| secs > DAY - 600))
            && [lifted, net_lifted].iter().all(|t| blocked_secs(t).is_none())
            && blocked_secs(shorter).is_none_or(|secs| secs <= 600)
            && listing().contains("192.0.2.99")
    };
    restart_nftables(dir.path());
    assert!(blocked_secs(lifted).is_some() && blocked_secs(new).is_none(), "as saved: {}", listing());
    until("what is banned now, while the daemon runs", right).await;

    node.stop().await;
    restart_nftables(dir.path());
    let node = Node::start(dir.path()).await;
    until("what is banned now, after a start", right).await;
    node.stop().await;
}

/// The usual file has no table of Haldir in it. A reload of Haldir alone brings nothing back twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flushed_ruleset_is_filled_again_and_a_reload_of_haldir_touches_no_entry() {
    let test = "a_flushed_ruleset_is_filled_again_and_a_reload_of_haldir_touches_no_entry";
    if !alone_with_an_empty_firewall(test) {
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    let node = Node::start(dir.path()).await;
    // The two prefixes overlap, so the kernel has the wide one in pieces.
    for (target, ttl_secs, ago) in [("192.0.2.1", DAY, 0), ("198.51.100.0/24", 3_600, 600), ("198.51.100.64/26", DAY, 0)] {
        node.ban(target, ttl_secs, ago);
    }
    let whole = || {
        blocked_secs("192.0.2.1").is_some()
            && blocked_secs("198.51.100.64/26").is_some_and(|secs| secs > 80_000)
            && blocked_secs("198.51.100.128/25").is_some_and(|secs| (2_900..=3_000).contains(&secs))
    };
    until("banned", whole).await;

    let keeper = node.firewall.entries().expect("keeps entries");
    let handle = || nft(&["-a", "-t", "list", "table", "inet", "haldir"]).lines().next().map(str::to_owned);
    let before = handle();
    let allowlist: Vec<IpNet> = vec!["203.0.113.9/32".parse().expect("net")];
    Enforcer::replace_allowlist(node.firewall.as_ref(), &allowlist);
    assert!(listing().contains("203.0.113.9"), "{}", listing());
    assert!(whole() && handle() == before, "{}", listing());
    assert!(!keeper.remake().await.expect("nothing to do"));

    nft(&["flush", "ruleset"]);
    until("brought back", || !nft(&["list", "ruleset"]).is_empty() && whole()).await;
    assert!(handle() != before && listing().contains("203.0.113.9"), "{}", listing());

    // Banned while it is allowlisted: not in the kernel before it leaves the allowlist.
    node.ban("203.0.113.9", DAY, 0);
    node.ban("192.0.2.2", DAY, 0);
    until("told", || blocked_secs("192.0.2.2").is_some()).await;
    assert_eq!(blocked_secs("203.0.113.9"), None, "{}", listing());
    Enforcer::replace_allowlist(node.firewall.as_ref(), &[]);
    until("banned like all others", || blocked_secs("203.0.113.9").is_some() && whole()).await;
    node.stop().await;
}

/// Shadow mode leaves the kernel alone. A reload brings the allowlist there, but no ban, also not one
/// that is saved from the time before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_of_haldir_in_shadow_mode_puts_no_ban_into_the_kernel() {
    if !alone_with_an_empty_firewall("a_reload_of_haldir_in_shadow_mode_puts_no_ban_into_the_kernel") {
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    let node = Node::start(dir.path()).await;
    let (net, address) = ("198.51.100.0/24", "192.0.2.1");
    node.ban(net, DAY, 0);
    node.ban(address, DAY, 0);
    until("banned", || [net, address].iter().all(|t| blocked_secs(t).is_some())).await;
    node.stop().await;

    // A reboot, after which the operator tries things out in shadow mode.
    nft(&["flush", "ruleset"]);
    let node = Node::start_in(dir.path(), true).await;
    let allowlist: Vec<IpNet> = vec!["203.0.113.9/32".parse().expect("net")];
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Enforcer::replace_allowlist(node.firewall.as_ref(), &allowlist);
        node.switch.set(false);
        assert!(listing().contains("203.0.113.9"), "{}", listing());
        assert_eq!([net, address].map(blocked_secs), [None; 2], "{}", listing());
    }

    Enforcer::replace_allowlist(node.firewall.as_ref(), &allowlist);
    node.switch.set(true);
    until("back when shadow mode ends", || [net, address].iter().all(|t| blocked_secs(t).is_some())).await;
    // It begins again: what is in the kernel stays there.
    node.switch.set(false);
    tokio::time::sleep(Duration::from_millis(200)).await;
    Enforcer::replace_allowlist(node.firewall.as_ref(), &allowlist);
    assert!([net, address].iter().all(|t| blocked_secs(t).is_some()), "{}", listing());
    node.stop().await;
}

/// What the operator is told to do so that everybody is let through at once: an allowlist of all
/// addresses. The kernel has to take it, and the bans count again as soon as it is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowlist_of_all_addresses_suspends_the_bans_in_the_kernel() {
    if !alone_with_an_empty_firewall("an_allowlist_of_all_addresses_suspends_the_bans_in_the_kernel") {
        return;
    }
    let dir = TempDir::new().expect("tempdir");
    let node = Node::start(dir.path()).await;
    let targets = ["198.51.100.0/24", "192.0.2.1", "2001:db8::1"];
    let whole = || targets.iter().all(|t| blocked_secs(t).is_some());
    for target in targets { node.ban(target, DAY, 0); }
    until("banned", whole).await;

    let all: Vec<IpNet> = ["0.0.0.0/0", "::/0"].map(|net| net.parse().expect("net")).to_vec();
    node.bans.replace_allowlist(all.clone());
    Enforcer::replace_allowlist(node.firewall.as_ref(), &all);
    let rules = nft(&["list", "chain", "inet", "haldir", "haldir_input"]);
    let first_drop = rules.find("drop").expect("drop rules");
    for all in ["ip saddr 0.0.0.0/0 accept", "ip6 saddr ::/0 accept"] {
        assert!(rules.find(all).is_some_and(|at| at < first_drop), "{rules}");
    }

    node.bans.replace_allowlist(Vec::new());
    Enforcer::replace_allowlist(node.firewall.as_ref(), &[]);
    until("banned again", whole).await;
    assert!(!listing().contains("saddr 0.0.0.0/0") && !listing().contains("saddr ::/0"), "{}", listing());
    node.stop().await;
}
