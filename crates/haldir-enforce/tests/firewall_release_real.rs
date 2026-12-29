//! How nftables and pf let an address through again. `nft` and `pfctl` are scripts that this test
//! puts first on `PATH`: they keep what they get and change no firewall.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{EnforcementAction, EnforcementCommand, FirewallBackend};
use haldir_enforce::{BanTable, Enforcer, FirewallCommandEnforcer, Release};
use ipnet::IpNet;

/// `PATH` belongs to the whole process, so `test` runs once more alone in a child that has `script`
/// as its `nft` and `pfctl`. Returns the scripts' directory in the child and `None` in the parent.
fn alone_with(test: &str, script: &str) -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("HALDIR_TEST_FIREWALL_DIR") {
        return Some(PathBuf::from(dir));
    }
    let dir = tempfile::tempdir().expect("tempdir");
    for program in ["nft", "pfctl"] {
        let path = dir.path().join(program);
        fs::write(&path, format!("#!/bin/sh\ndir=$(dirname \"$0\")\n{script}\n")).expect("script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args([test, "--exact", "--nocapture"])
        .env("HALDIR_TEST_FIREWALL_DIR", dir.path())
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .output()
        .expect("run the test in a child");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
    None
}

/// Keeps the arguments and the input of the last call, and the arguments of all calls.
const KEEP: &str = r#"echo "$@" >> "$dir/calls"; echo "$@" > "$dir/args"; cat > "$dir/input""#;

fn read(dir: &std::path::Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).unwrap_or_default()
}

fn releases(targets: &[&str]) -> Vec<Release> {
    targets.iter().map(|net| Release { target: net.parse().expect("net"), unban: true }).collect()
}

fn driver(backend: FirewallBackend) -> FirewallCommandEnforcer {
    FirewallCommandEnforcer::new(backend, Vec::new(), false)
}

async fn release(driver: &FirewallCommandEnforcer, targets: &[&str]) -> Result<(), String> {
    let keeper = driver.entries().expect("keeps entries");
    let kept = keeper.release(&releases(targets)).await.map_err(|err| err.to_string())?;
    assert!(kept.is_empty());
    Ok(())
}

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn ban_net(bans: &BanTable, net: &str, ttl_secs: u64) {
    let action = EnforcementAction::DropCidr { cidr: net.parse().expect("net"), ttl_secs };
    bans.apply(&EnforcementCommand::new(action, None, 1, now_ms(), ttl_secs), now_ms());
}

/// `delete` refuses an element that is not there, which would make the whole transaction fail.
#[tokio::test]
async fn nft_removes_addresses_and_prefixes_from_both_sets_in_one_transaction() {
    let Some(dir) = alone_with("nft_removes_addresses_and_prefixes_from_both_sets_in_one_transaction", KEEP) else { return };
    let bans = Arc::new(BanTable::new(Vec::new()));
    ban_net(&bans, "198.51.100.0/24", 600);
    let nft = driver(FirewallBackend::Nftables).with_ban_table(bans);
    release(&nft, &["203.0.113.7/32", "2001:db8::7/128", "192.0.2.0/24", "2001:db8:1::/64"]).await.expect("release");
    let gone = |set: &str, target: &str| {
        format!("add element inet haldir {set} {{ {target} timeout 1s }}\ndelete element inet haldir {set} {{ {target} }}\n")
    };
    let expected: String = [
        ("blocked_v4", "203.0.113.7"),
        ("blocked_v6", "2001:db8::7"),
        ("blocked_net_v4", "203.0.113.7/32"),
        ("blocked_net_v6", "2001:db8::7/128"),
        ("blocked_net_v4", "192.0.2.0/24"),
        ("blocked_net_v6", "2001:db8:1::/64"),
    ]
    .iter()
    .map(|(set, target)| gone(set, target))
    .collect();
    assert_eq!(read(&dir, "input"), expected);
    assert_eq!((read(&dir, "args").trim(), read(&dir, "calls").lines().count()), ("-f -", 1));
}

/// 192.0.2.0/24 was added in pieces around 192.0.2.64/26. Removing the narrow one alone would open
/// it although the wide ban goes on, and the wide one is not in the set under its own name.
#[tokio::test]
async fn nft_writes_the_prefixes_anew_when_one_overlaps_with_a_ban_in_force() {
    let Some(dir) = alone_with("nft_writes_the_prefixes_anew_when_one_overlaps_with_a_ban_in_force", KEEP) else { return };
    for (released, stays) in [("192.0.2.64/26", "192.0.2.0/24"), ("192.0.2.0/24", "192.0.2.64/26"), ("192.0.2.70/32", "192.0.2.64/26")] {
        let bans = Arc::new(BanTable::new(Vec::new()));
        ban_net(&bans, stays, 600);
        ban_net(&bans, "2001:db8::/64", 600);
        let nft = driver(FirewallBackend::Nftables).with_ban_table(bans);
        release(&nft, &[released]).await.expect("release");
        let input = read(&dir, "input");
        let anew = format!("flush set inet haldir blocked_net_v4\nadd element inet haldir blocked_net_v4 {{ {stays} timeout 600s }}\n");
        assert!(input.ends_with(&anew), "{released}: {input}");
        assert!(!input.contains("v6"), "the other family is left alone: {input}");
        assert_eq!(input.contains("delete element inet haldir blocked_v4 { 192.0.2.70 }"), released.ends_with("/32"));
    }
}

/// The set can hold what the table no longer knows of, after a restart for example.
#[tokio::test]
async fn nft_writes_the_prefixes_anew_when_it_refuses_to_remove_one() {
    let test = "nft_writes_the_prefixes_anew_when_it_refuses_to_remove_one";
    let script = r#"cat > "$dir/input"; grep -q "flush set" "$dir/input" || { echo "Error: interval overlaps" >&2; exit 1; }"#;
    let Some(dir) = alone_with(test, script) else { return };
    let nft = driver(FirewallBackend::Nftables);
    let err = release(&nft, &["192.0.2.0/24"]).await.expect_err("nothing to write it from");
    assert!(err.contains("interval overlaps"), "{err}");
    let nft = nft.with_ban_table(Arc::new(BanTable::new(Vec::new())));
    release(&nft, &["192.0.2.0/24"]).await.expect("written anew");
    assert_eq!(read(&dir, "input"), "flush set inet haldir blocked_net_v4\n");
}

#[tokio::test]
async fn pfctl_removes_all_targets_from_the_table_of_haldir_with_one_command() {
    let Some(dir) = alone_with("pfctl_removes_all_targets_from_the_table_of_haldir_with_one_command", KEEP) else { return };
    let pf = driver(FirewallBackend::Pf);
    release(&pf, &["203.0.113.7/32", "2001:db8::7/128", "192.0.2.0/24"]).await.expect("release");
    assert_eq!(read(&dir, "args"), "-t haldir_blocked -T delete 203.0.113.7 2001:db8::7 192.0.2.0/24\n");

    // Written as the ban wrote it.
    let ip = "::ffff:203.0.113.7".parse().expect("ip");
    let ban = EnforcementCommand::new(EnforcementAction::DropIp { ip, ttl_secs: 60 }, None, 1, now_ms(), 60);
    pf.execute(&ban).await.expect("ban");
    // pf lets connections go on that were open before the ban, whatever its rules say.
    let calls = read(&dir, "calls");
    let of_ban: Vec<&str> = calls.lines().skip(1).collect();
    assert_eq!(of_ban, ["-t haldir_blocked -T add 203.0.113.7", "-k 203.0.113.7"]);

    let logs_only = FirewallCommandEnforcer::new(FirewallBackend::Pf, Vec::new(), true);
    release(&logs_only, &["192.0.2.0/24"]).await.expect("dry run");
    assert_eq!(read(&dir, "calls"), calls, "a dry run starts nothing");
}

#[tokio::test]
async fn pf_without_a_table_blocks_nobody_and_other_errors_are_reported() {
    let test = "pf_without_a_table_blocks_nobody_and_other_errors_are_reported";
    let script = r#"cat "$dir/says" >&2; exit 1"#;
    let Some(dir) = alone_with(test, script) else { return };
    let pf = driver(FirewallBackend::Pf);
    fs::write(dir.join("says"), "pfctl: Table does not exist.\n").expect("says");
    release(&pf, &["203.0.113.7/32"]).await.expect("nothing is blocked");
    fs::write(dir.join("says"), "pfctl: /dev/pf: Permission denied\n").expect("says");
    let err = release(&pf, &["203.0.113.7/32"]).await.expect_err("still blocked");
    assert!(err.contains("Permission denied"), "{err}");
}

/// Without its rule in `pf.conf` pf takes the bans into the table and blocks nobody. The answers are
/// those of FreeBSD 14.5.
#[tokio::test]
async fn pf_that_does_not_block_the_table_is_noticed() {
    let script = r#"if [ "$2" = info ]; then cat "$dir/info"; else cat "$dir/rules"; fi"#;
    let Some(dir) = alone_with("pf_that_does_not_block_the_table_is_noticed", script) else { return };
    let pf = driver(FirewallBackend::Pf);
    let says = |info: &str, rules: &str| {
        fs::write(dir.join("info"), format!("Status: {info} for 0 days 00:01:20           Debug: Urgent\n")).expect("info");
        fs::write(dir.join("rules"), rules).expect("rules");
    };
    let pass = "pass all flags S/SA keep state\n";
    says("Enabled", &format!("block drop in quick from <haldir_blocked> to any\n{pass}"));
    pf.check_prepared().await.expect("in place");
    says("Enabled", pass);
    let err = pf.check_prepared().await.expect_err("no rule").to_string();
    assert!(err.contains("no rule"), "{err}");
    says("Enabled", &format!("pass in quick from <haldir_blocked> to any\nblock drop in from ! <haldir_blocked> to any\n{pass}"));
    pf.check_prepared().await.expect_err("neither rule blocks the table");
    says("Disabled", "block drop in quick from <haldir_blocked> to any\n");
    let err = pf.check_prepared().await.expect_err("switched off").to_string();
    assert!(err.contains("not enabled"), "{err}");
}

/// Only pf keeps an address until it is told to remove it, and the lists of both are in the kernel.
#[test]
fn drivers_say_what_their_entries_need() {
    let ban = |net: &str| {
        let action = EnforcementAction::DropCidr { cidr: net.parse::<IpNet>().expect("net"), ttl_secs: 60 };
        EnforcementCommand::new(action, None, 1, now_ms(), 60)
    };
    for (backend, lasting) in [(FirewallBackend::Pf, true), (FirewallBackend::Nftables, false)] {
        let firewall = FirewallCommandEnforcer::new(backend, vec!["192.0.2.1/32".parse().expect("net")], false);
        assert!(haldir_storage::ENTRY_DRIVERS.contains(&firewall.name()), "an unban does not reach {}", firewall.name());
        let keeper = firewall.entries().expect("keeps entries");
        assert_eq!((keeper.is_lasting(), keeper.is_in_kernel()), (lasting, true));
        assert!(keeper.keeps(&ban("198.51.100.0/24")));
        assert!(!keeper.keeps(&ban("192.0.2.0/24")), "with an allowlisted address in it");
    }
}
