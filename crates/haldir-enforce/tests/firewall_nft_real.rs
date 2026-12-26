//! The nftables driver with a program called `nft` that this test puts first on `PATH`. It keeps
//! what it gets and changes no firewall.

use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, FirewallBackend};
use haldir_enforce::{BanTable, Enforcer, FirewallCommandEnforcer, render_nft_bootstrap};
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
    let Some(dir) = alone_with_nft(test, KEEP) else { return };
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
