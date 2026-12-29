//! The nftables driver with a program called `nft` that this test puts first on `PATH`. It keeps
//! what it gets and changes no firewall.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, FirewallBackend,
};
use haldir_enforce::{
    BackoffConfig, BanTable, Enforcer, FirewallCommandEnforcer, OutboxWorker, Release, render_nft_bootstrap,
};
use haldir_storage::SqliteStore;
use ipnet::IpNet;

const NOW: u64 = 1_700_000_000_000;

/// `PATH` belongs to the whole process, so `test` runs once more alone in a child that has the
/// script as its `nft`. Returns the script's directory in the child and `None` in the parent.
fn alone_with_nft(test: &str, script: &str) -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("HALDIR_TEST_NFT_DIR") {
        return Some(PathBuf::from(dir));
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let nft = dir.path().join("nft");
    fs::write(&nft, format!("#!/bin/sh\ndir=$(dirname \"$0\")\n{script}\n")).expect("script");
    fs::set_permissions(&nft, fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--nocapture"])
        .env("HALDIR_TEST_NFT_DIR", dir.path())
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .output()
        .expect("run the test in a child");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
    None
}

/// Keeps every input that it accepts in a file of its own.
const KEEP: &str = r#"n=$(cat "$dir/count" 2>/dev/null || echo 0); echo $((n + 1)) > "$dir/count"; echo "$@" >> "$dir/args"; cat > "$dir/input.$n""#;

fn cmd(action: EnforcementAction, ttl_secs: u64) -> EnforcementCommand {
    EnforcementCommand::new(action, None, 1, NOW, ttl_secs)
}

fn save(store: &SqliteStore, cmd: &EnforcementCommand) {
    let (actor, canary_id) = (ActorKey::Ip([192, 0, 2, 1].into()), CanaryId([7; 8]));
    let trip = CanaryTripRecord {
        timestamp_ms: cmd.created_at_ms,
        actor: actor.clone(),
        canary_id,
        kind: CanaryKind::Route,
        token_hash: [7; 32],
        source: "path".to_owned(),
        action: cmd.action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: cmd.created_at_ms,
        actor,
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(canary_id),
        canary_kind: Some(CanaryKind::Route),
        action: Some(cmd.action.clone()),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, std::slice::from_ref(cmd), &audit).expect("saved");
}

fn drop_net(net: &str, ttl_secs: u64) -> EnforcementCommand {
    cmd(EnforcementAction::DropCidr { cidr: net.parse().expect("net"), ttl_secs }, ttl_secs)
}

#[tokio::test]
async fn bans_reach_nft_as_one_transaction_each() {
    let Some(dir) = alone_with_nft("bans_reach_nft_as_one_transaction_each", KEEP) else { return };
    let bans = Arc::new(BanTable::new(Vec::new()));
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false)
        .with_ban_table(Arc::clone(&bans));
    nft.prepare().await.expect("prepare");

    let ip: IpAddr = "192.0.2.77".parse().expect("ip");
    let tarpit = "203.0.113.9".parse().expect("ip");
    for command in [
        drop_net("192.0.2.0/24", 100),
        // Inside the banned prefix, but in the other set: nothing to rewrite.
        cmd(EnforcementAction::DropIp { ip, ttl_secs: 300 }, 300),
        // Overlaps and lasts longer, so the wide one is split around it.
        drop_net("192.0.2.64/26", 500),
        cmd(EnforcementAction::TarpitIp { actor: ActorKey::Ip(tarpit), ttl_secs: 600 }, 600),
        // Another family does not meet the others.
        drop_net("2001:db8::/32", u64::MAX),
    ] {
        bans.apply(&command, NOW);
        nft.execute(&command).await.expect("execute");
    }

    let input = |n: usize| fs::read_to_string(dir.join(format!("input.{n}"))).unwrap_or_default();
    let element = |set: &str, net: &str, secs: u64| format!("add element inet haldir {set} {{ {net} timeout {secs}s }}\n");
    let again = |set: &str, net: &str, secs: u64| {
        format!("{0}delete element inet haldir {set} {{ {net} }}\n{0}", element(set, net, secs))
    };
    assert_eq!(input(0), render_nft_bootstrap(&[]));
    assert_eq!(input(1), again("blocked_net_v4", "192.0.2.0/24", 100));
    assert_eq!(input(2), again("blocked_v4", "192.0.2.77", 300));
    assert_eq!(
        input(3),
        format!(
            "flush set inet haldir blocked_net_v4\n{}{}{}",
            element("blocked_net_v4", "192.0.2.0/26", 100),
            element("blocked_net_v4", "192.0.2.64/26", 500),
            element("blocked_net_v4", "192.0.2.128/25", 100),
        )
    );
    // Longer than `nft` can read as a number; three years instead of no ban at all.
    assert_eq!(input(4), again("blocked_net_v6", "2001:db8::/32", 99_999_999));
    assert_eq!(fs::read_to_string(dir.join("args")).expect("args"), "-f -\n".repeat(5), "one call per ban");
}

/// A prefix that Haldir no longer bans can still be in the kernel and overlap with a new one.
#[tokio::test]
async fn a_prefix_that_nft_refuses_is_added_by_writing_the_set_anew() {
    let test = "a_prefix_that_nft_refuses_is_added_by_writing_the_set_anew";
    let script = r#"cat > "$dir/last"; grep -q "flush set" "$dir/last" || { echo "Error: interval overlaps with an existing one" >&2; exit 1; }"#;
    let Some(dir) = alone_with_nft(test, script) else { return };
    let bans = Arc::new(BanTable::new(Vec::new()));
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let ban = drop_net("198.51.100.0/24", 60);

    let err = nft.execute(&ban).await.expect_err("nothing to write anew from").to_string();
    assert!(err.contains("interval overlaps"), "{err}");

    bans.apply(&ban, NOW);
    nft.with_ban_table(bans).execute(&ban).await.expect("written anew");
    assert_eq!(
        fs::read_to_string(dir.join("last")).expect("input"),
        "flush set inet haldir blocked_net_v4\nadd element inet haldir blocked_net_v4 { 198.51.100.0/24 timeout 60s }\n"
    );
}

/// The kernel gets what the ban table holds, not what the single command says.
#[tokio::test]
async fn a_short_or_late_ban_does_not_replace_a_longer_or_newer_one() {
    let test = "a_short_or_late_ban_does_not_replace_a_longer_or_newer_one";
    let Some(dir) = alone_with_nft(test, r#"cat > "$dir/last""#) else { return };
    let bans = Arc::new(BanTable::new(Vec::new()));
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false)
        .with_ban_table(Arc::clone(&bans));
    assert!(nft.anchors_ttl_at_delivery(), "nft counts the timeout from the moment it gets it");
    // As the worker does it: `created_at_ms` is the moment of delivery for this driver.
    let deliver = async |command: &EnforcementCommand, now_ms: u64| {
        let _ = fs::remove_file(dir.join("last"));
        nft.execute(&EnforcementCommand { created_at_ms: now_ms, ..command.clone() }).await.expect("execute");
        fs::read_to_string(dir.join("last")).ok()
    };
    let ip: IpAddr = "203.0.113.9".parse().expect("ip");
    let long = cmd(EnforcementAction::DropIp { ip, ttl_secs: 86_400 }, 86_400);
    let short = EnforcementCommand { created_at_ms: NOW + 1_000, ..cmd(EnforcementAction::DropIp { ip, ttl_secs: 60 }, 60) };
    bans.apply(&long, NOW);
    bans.apply(&short, NOW + 1_000);
    let input = deliver(&short, NOW + 1_000).await.expect("blocked");
    assert!(input.contains("{ 203.0.113.9 timeout 86399s }"), "{input}");

    let tarpit = cmd(EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), ttl_secs: 600 }, 600);
    bans.apply(&EnforcementCommand { created_at_ms: NOW + 2_000, ..tarpit }, NOW + 2_000);
    assert_eq!(deliver(&long, NOW + 3_000).await, None, "a drop would keep the address from the tarpit");
}

/// Blocked addresses stay in the table over a restart. One that the operator allowlists must be let
/// through at once, by a reload, and not when its ban ends.
#[tokio::test]
async fn a_reload_brings_the_allowlist_to_the_kernel() {
    let test = "a_reload_brings_the_allowlist_to_the_kernel";
    let changes_only = format!("case \"$*\" in *list*) exit 0;; esac\n{KEEP}");
    let Some(dir) = alone_with_nft(test, &changes_only) else { return };
    let allowlist: Vec<IpNet> = vec!["203.0.113.9/32".parse().expect("net")];
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);

    Enforcer::replace_allowlist(&nft, &allowlist);

    let input = fs::read_to_string(dir.join("input.0")).expect("nft was started");
    assert!(input.contains("ip saddr { 203.0.113.9/32 } accept\n"), "{input}");
    assert_eq!(input, render_nft_bootstrap(&allowlist));

    let logs_only = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), true);
    Enforcer::replace_allowlist(&logs_only, &allowlist);
    assert!(!dir.join("input.1").exists(), "a dry run starts nothing");
}

/// A banned prefix stays out of the kernel while it holds an allowlisted address. When that address
/// leaves the allowlist, the prefix was missing there until the next restart.
#[tokio::test]
async fn a_reload_brings_the_prefixes_that_the_allowlist_kept_out() {
    let test = "a_reload_brings_the_prefixes_that_the_allowlist_kept_out";
    let changes_only = format!("case \"$*\" in *list*) exit 0;; esac\n{KEEP}");
    let Some(dir) = alone_with_nft(test, &changes_only) else { return };
    let allowlist: Vec<IpNet> = vec!["198.51.100.7/32".parse().expect("net")];
    let bans = Arc::new(BanTable::new(allowlist.clone()));
    let now_ms = u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis()).expect("time");
    let ban = EnforcementCommand { created_at_ms: now_ms, ..drop_net("198.51.100.0/24", 3_600) };
    bans.apply(&ban, now_ms);
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, allowlist.clone(), false).with_ban_table(Arc::clone(&bans));
    let written = |n: usize| fs::read_to_string(dir.join(format!("input.{n}"))).expect("nft was started");

    Enforcer::replace_allowlist(&nft, &allowlist);
    let first = [written(0), written(1)].concat();
    assert!(first.contains("198.51.100.7/32") && !first.contains("add element"), "{first}");
    bans.replace_allowlist(Vec::new());
    Enforcer::replace_allowlist(&nft, &[]);
    let second = [written(2), written(3)].concat();
    assert!(second.contains("add element inet haldir blocked_net_v4 { 198.51.100.0/24 timeout 3"), "{second}");
}

/// `systemctl restart nftables` starts with `flush ruleset`, which removes the table of Haldir too.
#[tokio::test]
async fn a_table_that_somebody_else_removed_is_made_again_and_reported() {
    let test = "a_table_that_somebody_else_removed_is_made_again_and_reported";
    let script = r#"input=$([ "$1" = list ] || cat)
case "$input" in *"add table"*) : > "$dir/table";; esac
[ -e "$dir/table" ] || { echo "Error: No such file or directory" >&2; exit 1; }"#;
    let Some(dir) = alone_with_nft(test, script) else { return };
    let reload_firewall = || fs::remove_file(dir.join("table")).expect("a table");
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let keeper = nft.entries().expect("keeps entries");
    let ban = drop_net("198.51.100.0/24", 60);
    nft.prepare().await.expect("prepare");
    nft.execute(&ban).await.expect("a table");
    assert!(!keeper.remake().await.expect("nothing to do"));

    reload_firewall();
    nft.execute(&ban).await.expect_err("no table");
    assert!(keeper.remake().await.expect("made again"), "the bans have to be brought back");
    nft.execute(&ban).await.expect("a table");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");

    // A reload of Haldir finds it first and makes an empty one.
    reload_firewall();
    Enforcer::replace_allowlist(&nft, &[]);
    nft.check_prepared().await.expect("made again");
    assert!(keeper.remake().await.expect("nothing to make"), "the bans have to be brought back all the same");
    assert!(!keeper.remake().await.expect("nothing to do"));

    reload_firewall();
    let logs_only = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), true);
    assert!(!logs_only.entries().expect("keeps entries").remake().await.expect("a dry run starts nothing"));
    assert!(!dir.join("table").exists());
}

/// Like `nft`: a table that is made anew gets the next handle, and `list` shows it with `-a`. The
/// chain keeps what the last bootstrap wrote.
const WITH_HANDLES: &str = r#"case "$*" in *list*)
  case "$*" in *-t*) [ -e "$dir/old" ] && { echo "nft: unrecognized option: t" >&2; exit 1; };; esac
  [ -e "$dir/table" ] || { echo "Error: No such file or directory" >&2; exit 1; }
  case "$*" in *-a*) echo "table inet haldir { # handle $(cat "$dir/table")";; *) echo "table inet haldir {";; esac
  cat "$dir/elements" 2>/dev/null
  echo "}"
  [ -e "$dir/race" ] && rm -f "$dir/race" "$dir/table"
  exit 0;;
esac
cat > "$dir/input.$$"
[ -e "$dir/busy" ] && { echo "Error: Device or resource busy" >&2; exit 1; }
[ -e "$dir/slow" ] && { rm -f "$dir/slow"; sleep 1; }
if grep -q "add table" "$dir/input.$$"; then
  [ -e "$dir/table" ] || { echo x >> "$dir/made"; echo $((6 + $(wc -l < "$dir/made"))) > "$dir/table"; }
  cp "$dir/input.$$" "$dir/chain"
fi
[ -e "$dir/table" ] || { echo "Error: No such file or directory" >&2; exit 1; }
cat "$dir/input.$$" >> "$dir/all""#;

/// `nft list ruleset > /etc/nftables.conf` keeps the table of Haldir too, with the bans and the
/// allowlist of that day.
#[tokio::test]
async fn a_table_that_came_back_from_a_saved_ruleset_is_reported_as_well() {
    let test = "a_table_that_came_back_from_a_saved_ruleset_is_reported_as_well";
    let Some(dir) = alone_with_nft(test, WITH_HANDLES) else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let keeper = nft.entries().expect("keeps entries");
    nft.prepare().await.expect("prepare");
    assert!(!keeper.remake().await.expect("nothing to do"));

    // `systemctl restart nftables`: flushed and loaded from the file, a new table of the same name.
    fs::write(dir.join("table"), "8\n").expect("another table");
    fs::write(dir.join("chain"), "add rule inet haldir haldir_input ip saddr { 192.0.2.7/32 } accept\n").expect("old rules");
    assert!(keeper.remake().await.expect("it is there"), "the bans made since then are not in it");
    assert_eq!(fs::read_to_string(dir.join("chain")).expect("chain"), render_nft_bootstrap(&[]), "the old allowlist");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");
}

/// The driver takes no ban of an allowlisted address and does not remember it.
#[tokio::test]
async fn the_bans_are_brought_back_when_the_allowlist_gets_shorter() {
    let Some(_dir) = alone_with_nft("the_bans_are_brought_back_when_the_allowlist_gets_shorter", WITH_HANDLES) else { return };
    let net = |net: &str| -> IpNet { net.parse().expect("net") };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, vec![net("192.0.2.0/24")], false);
    let keeper = nft.entries().expect("keeps entries");
    nft.prepare().await.expect("prepare");
    assert!(!keeper.remake().await.expect("nothing to do"));

    let (all, longer, as_pieces) = (
        vec![net("192.0.2.0/24")],
        vec![net("192.0.2.0/24"), net("203.0.113.9/32")],
        vec![net("192.0.2.0/25"), net("192.0.2.128/25"), net("::ffff:203.0.113.9/128")],
    );
    for same_or_longer in [&all, &longer, &as_pieces] {
        Enforcer::replace_allowlist(&nft, same_or_longer);
        assert!(!keeper.remake().await.expect("nothing to do"), "{same_or_longer:?}");
    }
    Enforcer::replace_allowlist(&nft, &[net("192.0.2.0/25")]);
    assert!(keeper.remake().await.expect("nothing to make"), "banned addresses that left it stay open");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");
}

/// Such a file can also be loaded while the daemon is stopped. An entry of a ban that is over or
/// lifted would block its address until the old time is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_without_a_ban_leave_the_table_and_those_of_a_peer_get_its_time() {
    let test = "entries_without_a_ban_leave_the_table_and_those_of_a_peer_get_its_time";
    let Some(dir) = alone_with_nft(test, WITH_HANDLES) else { return };
    let elements = [
        "192.0.2.1 timeout 1d expires 20h", "192.0.2.2 timeout 1d expires 20h", "192.0.2.3 timeout 1d expires 20h",
        "192.0.2.4", "198.51.100.0/24 timeout 1d expires 20h", "203.0.113.0/25 timeout 1d expires 20h",
        "203.0.113.128/25 timeout 1d expires 20h", "2001:db8::1 timeout 1d expires 20h",
    ];
    fs::write(dir.join("elements"), format!("elements = {{ {} }}", elements.join(",\n\t\t     "))).expect("elements");
    let store = SqliteStore::open(&dir.join("haldir.sqlite")).expect("open");
    let now_ms = std::time::UNIX_EPOCH.elapsed().expect("time").as_millis() as u64;
    let bans = Arc::new(BanTable::new(Vec::new()));
    let ban = |action: EnforcementAction| EnforcementCommand::new(action, None, 1, now_ms, 3_600);
    let address = |ip: &str| ban(EnforcementAction::DropIp { ip: ip.parse().expect("ip"), ttl_secs: 3_600 });
    let own = [address("192.0.2.1"), drop_net("203.0.113.0/24", 3_600)];
    for cmd in &own {
        let cmd = EnforcementCommand { created_at_ms: now_ms, ..cmd.clone() };
        bans.apply(&cmd, now_ms);
        save(&store, &cmd);
    }
    bans.apply(&address("192.0.2.3"), now_ms);
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false).with_ban_table(Arc::clone(&bans));
    nft.prepare().await.expect("prepare");
    let backoff = BackoffConfig {
        max_attempts: 5, initial_backoff_ms: 100, max_backoff_ms: 1_000, jitter_ms: 0, batch_limit: 64,
        poll_interval: Duration::from_millis(20),
    };
    let worker = OutboxWorker::new(store, vec![Arc::new(nft) as _], backoff).with_ban_table(bans, true);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(worker.run_until_shutdown(stopped));

    // What `nft` was told last about a target.
    let last = |target: &str| {
        let all = fs::read_to_string(dir.join("all")).unwrap_or_default();
        all.lines().rfind(|line| line.contains(&format!("{{ {target} "))).map(str::to_owned).unwrap_or_default()
    };
    let removed = |target: &str| last(target).starts_with("delete element");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !["192.0.2.2", "198.51.100.0/24", "2001:db8::1"].iter().all(|target| removed(target)) {
        assert!(Instant::now() < deadline, "{}", fs::read_to_string(dir.join("all")).unwrap_or_default());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).expect("stop");
    task.await.expect("worker");
    let peer = last("192.0.2.3");
    assert!(peer.starts_with("add element") && (peer.contains("timeout 3600s") || peer.contains("timeout 35")), "{peer}");
    assert!(last("192.0.2.1").starts_with("add element"), "{}", last("192.0.2.1"));
    for untouched in ["192.0.2.4", "203.0.113.0/25", "203.0.113.128/25"] {
        assert_eq!(last(untouched), "", "not of Haldir, or a piece of a ban in force");
    }
}

/// The firewall is reloaded between the calls of `nft` that a reload of Haldir makes.
#[tokio::test]
async fn a_table_removed_in_the_middle_of_a_reload_of_haldir_is_reported_as_well() {
    let test = "a_table_removed_in_the_middle_of_a_reload_of_haldir_is_reported_as_well";
    let Some(dir) = alone_with_nft(test, WITH_HANDLES) else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let keeper = nft.entries().expect("keeps entries");
    nft.prepare().await.expect("prepare");
    assert!(!keeper.remake().await.expect("nothing to do"));
    Enforcer::replace_allowlist(&nft, &[]);
    assert!(!keeper.remake().await.expect("nothing to do"), "a reload alone removes nothing");

    fs::write(dir.join("race"), "").expect("race");
    Enforcer::replace_allowlist(&nft, &[]);
    nft.check_prepared().await.expect("the reload made an empty table");
    assert!(keeper.remake().await.expect("it is there"), "the bans have to be brought back");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");

    // An old `nft` does not tell one table from another.
    fs::write(dir.join("old"), "").expect("old");
    assert!(!keeper.remake().await.expect("nothing to do"));
    fs::write(dir.join("race"), "").expect("race");
    Enforcer::replace_allowlist(&nft, &[]);
    nft.check_prepared().await.expect("the reload made an empty table");
    assert!(keeper.remake().await.expect("it is there"), "the bans have to be brought back");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");
}

/// The worker finds the table gone and writes it with the allowlist of that moment. A reload brings a
/// new one meanwhile, and that has to be the last word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_allowlist_of_a_reload_is_not_overwritten_by_an_older_one() {
    let test = "the_allowlist_of_a_reload_is_not_overwritten_by_an_older_one";
    let Some(dir) = alone_with_nft(test, WITH_HANDLES) else { return };
    let nft = Arc::new(FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false));
    let allowlist: Vec<IpNet> = vec!["203.0.113.9/32".parse().expect("net")];
    fs::write(dir.join("slow"), "").expect("slow");
    let looking = tokio::spawn({
        let nft = Arc::clone(&nft);
        async move { nft.entries().expect("keeps entries").remake().await }
    });
    while dir.join("slow").exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Enforcer::replace_allowlist(nft.as_ref(), &allowlist);
    assert!(looking.await.expect("join").expect("made again"));
    assert_eq!(fs::read_to_string(dir.join("chain")).expect("chain"), render_nft_bootstrap(&allowlist));
}

/// Whoever was put on the allowlist, maybe a customer, must not wait for the end of the ban because
/// `nft` failed once.
#[tokio::test]
async fn an_allowlist_that_nft_refused_is_written_at_the_next_look() {
    let test = "an_allowlist_that_nft_refused_is_written_at_the_next_look";
    let Some(dir) = alone_with_nft(test, WITH_HANDLES) else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let keeper = nft.entries().expect("keeps entries");
    nft.prepare().await.expect("prepare");
    assert!(!keeper.remake().await.expect("nothing to do"));

    let allowlist: Vec<IpNet> = vec!["203.0.113.9/32".parse().expect("net")];
    fs::write(dir.join("busy"), "").expect("busy");
    Enforcer::replace_allowlist(&nft, &allowlist);
    keeper.remake().await.expect_err("still busy");
    fs::remove_file(dir.join("busy")).expect("free");
    keeper.remake().await.expect("written");
    assert_eq!(fs::read_to_string(dir.join("chain")).expect("chain"), render_nft_bootstrap(&allowlist));
}

/// Without the table nothing is blocked, so an unban at that moment has not failed.
#[tokio::test]
async fn an_unban_while_the_table_is_gone_succeeds_and_the_other_bans_come_back() {
    let test = "an_unban_while_the_table_is_gone_succeeds_and_the_other_bans_come_back";
    let script = r#"input=$([ "$1" = list ] || cat)
[ -e "$dir/broken" ] && { echo "Error: Operation not permitted" >&2; exit 1; }
case "$input" in *"add table"*) : > "$dir/table";; esac
[ -e "$dir/table" ] || { echo "Error: No such file or directory" >&2; exit 1; }"#;
    let Some(dir) = alone_with_nft(test, script) else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false);
    let keeper = nft.entries().expect("keeps entries");
    let unban = [Release { target: "192.0.2.1/32".parse().expect("net"), unban: true }];

    assert!(keeper.release(&unban).await.expect("nothing is blocked").is_empty());
    assert!(keeper.remake().await.expect("made again"), "the other bans have to be brought back");

    fs::write(dir.join("broken"), "").expect("write");
    keeper.release(&unban).await.expect_err("nobody knows what the kernel blocks");
}

/// After a reboot or a reload of the firewall there may be thousands.
#[tokio::test]
async fn many_bans_reach_nft_in_one_transaction() {
    let Some(dir) = alone_with_nft("many_bans_reach_nft_in_one_transaction", KEEP) else { return };
    let bans = Arc::new(BanTable::new(Vec::new()));
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false)
        .with_ban_table(Arc::clone(&bans));
    let keeper = nft.entries().expect("keeps entries");
    let now_ms = std::time::UNIX_EPOCH.elapsed().expect("time").as_millis() as u64;
    let address = |ip: &str| EnforcementAction::DropIp { ip: ip.parse().expect("ip"), ttl_secs: 3_600 };
    let mut cmds: Vec<_> = ["192.0.2.1", "192.0.2.2", "2001:db8::1"].map(|ip| cmd(address(ip), 3_600)).into();
    // These two overlap: `nft` would refuse the second.
    cmds.extend([drop_net("198.51.100.0/24", 3_600), drop_net("198.51.100.0/25", 7_200)]);
    cmds.iter_mut().for_each(|cmd| cmd.created_at_ms = now_ms);
    bans.apply_batch(&cmds, now_ms);

    assert!(keeper.at_once() >= cmds.len());
    keeper.make_all(&cmds).await.expect("made");

    let input = fs::read_to_string(dir.join("input.0")).expect("nft was started");
    assert!(!dir.join("input.1").exists(), "one transaction");
    for element in ["blocked_v4 { 192.0.2.1 timeout 3600s }", "blocked_v4 { 192.0.2.2 timeout 3600s }", "blocked_v6 { 2001:db8::1 timeout 3600s }"] {
        assert!(input.contains(element), "{element}: {input}");
    }
    let nets: Vec<&str> = input.lines().filter(|line| line.contains("blocked_net")).collect();
    assert_eq!(nets.len(), 3, "{nets:?}");
    assert_eq!(nets[0], "flush set inet haldir blocked_net_v4");
    assert!(nets[1..].iter().any(|line| line.contains("{ 198.51.100.0/25 timeout 7")), "{nets:?}");
    assert!(nets[1..].iter().any(|line| line.contains("{ 198.51.100.128/25 timeout 3")), "{nets:?}");
}

/// The worker started `nft` once for each ban, and paused after each 64 of them. A siege from 2,000 addresses went on for
/// a minute after all of them had been banned. One that `nft` refuses must not keep the others out of the kernel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_bans_reaches_nft_in_a_few_transactions() {
    let test = "a_burst_of_bans_reaches_nft_in_a_few_transactions";
    let script = format!(r#"[ "$1" = list ] && exit; input=$(cat); case "$input" in *" 10.9.0.77 "*) exit 1;; esac; printf '%s\n' "$input" | {{ {KEEP}; }}"#);
    let Some(dir) = alone_with_nft(test, &script) else { return };
    let now_ms = std::time::UNIX_EPOCH.elapsed().expect("time").as_millis() as u64;
    let store = SqliteStore::open(&dir.join("haldir.db")).expect("store");
    let bans = Arc::new(BanTable::new(Vec::new()));
    for n in 0..500_u16 {
        let ip = IpAddr::from([10, 9, (n >> 8) as u8, n as u8]);
        let mut ban = cmd(EnforcementAction::DropIp { ip, ttl_secs: 3_600 }, 3_600);
        ban.created_at_ms = now_ms;
        ban.idempotency_key = [(n >> 8) as u8; 32];
        ban.idempotency_key[0] = n as u8;
        bans.apply(&ban, now_ms);
        save(&store, &ban);
    }
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false).with_ban_table(Arc::clone(&bans));
    let backoff = BackoffConfig { max_attempts: 10, initial_backoff_ms: 60_000, max_backoff_ms: 60_000, jitter_ms: 0, batch_limit: 64, poll_interval: Duration::from_millis(250) };
    let worker = OutboxWorker::new(store, vec![Arc::new(nft)], backoff).with_ban_table(bans, false);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(worker.run_until_shutdown(stopped));
    let started = Instant::now();
    let made = || {
        let inputs = (0..).map_while(|n| fs::read_to_string(dir.join(format!("input.{n}"))).ok());
        let mut made: Vec<String> = inputs.flat_map(|input| input.lines().filter_map(|line| Some(line.strip_prefix("add element inet haldir blocked_v4 { ")?.split(' ').next()?.to_owned())).collect::<Vec<_>>()).collect();
        made.sort_unstable();
        made.dedup();
        made
    };
    while made().len() < 499 {
        assert!(started.elapsed() < Duration::from_secs(20), "{} of 499", made().len());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).expect("stop");
    running.await.expect("worker");
    let starts: usize = fs::read_to_string(dir.join("count")).expect("count").trim().parse().expect("number");
    // Eight batches, of which one had to be made one by one.
    assert!(starts <= 7 + 63, "{starts} transactions for 499 bans");
    assert!(!made().contains(&"10.9.0.77".to_owned()));
}

/// The table it made is empty, also if nobody waited for the answer.
#[tokio::test]
async fn a_table_made_by_an_nft_that_answers_too_late_is_reported_as_well() {
    let test = "a_table_made_by_an_nft_that_answers_too_late_is_reported_as_well";
    let script = r#"[ "$1" = list ] && { [ -e "$dir/table" ]; exit; }
: > "$dir/table"; exec sleep 30"#;
    let Some(dir) = alone_with_nft(test, script) else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false)
        .with_timeout(Duration::from_secs(1));
    let keeper = nft.entries().expect("keeps entries");
    keeper.remake().await.expect_err("no answer in time");
    assert!(dir.join("table").exists());
    assert!(keeper.remake().await.expect("it is there"), "the bans have to be brought back");
    assert!(!keeper.remake().await.expect("nothing to do"), "reported once");
}

#[tokio::test]
async fn an_nft_that_does_not_answer_is_given_up() {
    let Some(_dir) = alone_with_nft("an_nft_that_does_not_answer_is_given_up", "exec sleep 30") else { return };
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), false)
        .with_timeout(Duration::from_millis(200));
    let started = Instant::now();
    let err = nft.prepare().await.expect_err("no answer").to_string();
    assert!(err.contains("timed out after 200ms"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_dry_run_and_pf_need_no_table() {
    let Some(dir) = alone_with_nft("a_dry_run_and_pf_need_no_table", KEEP) else { return };
    for (backend, dry_run) in [(FirewallBackend::Nftables, true), (FirewallBackend::Pf, false), (FirewallBackend::None, false)] {
        FirewallCommandEnforcer::new(backend, Vec::<IpNet>::new(), dry_run).prepare().await.expect("nothing to do");
    }
    assert!(!dir.join("count").exists(), "nft was started");
}
