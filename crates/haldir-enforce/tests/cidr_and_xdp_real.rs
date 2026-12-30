use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, FirewallBackend};
use haldir_ebpf_common::{
    ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, XdpVerdict, evaluate_xdp_lookup,
};
use haldir_enforce::xdp::{expired_xdp_keys, plan_xdp_update_in_force};
use haldir_enforce::{
    AlertFormat, AlertSinkEnforcer, BanTable, BanVerdict, CloudflareListEnforcer,
    CrowdSecLapiEnforcer, Enforcer, FirewallCommandEnforcer, XdpMapKey, XdpMapWrite,
    plan_xdp_update, render_nft_bootstrap,
};
use ipnet::IpNet;
use tokio::net::TcpListener;

#[test]
fn ban_table_cidr_precedence_tombstone_and_list_active() {
    let allow_v6: IpNet = "2001:db8:abcd:1234::1/128".parse().expect("allow v6");
    let allow_v4: IpNet = "198.51.100.1/32".parse().expect("allow v4");
    let table = BanTable::new(vec![allow_v6, allow_v4]);

    let cidr_v6: IpNet = "2001:db8:abcd:1234::/64".parse().expect("cidr v6");
    let cidr_v4: IpNet = "198.51.100.0/24".parse().expect("cidr v4");
    let drop_v6 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: cidr_v6, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );
    let drop_v4 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: cidr_v4, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );
    table.apply(&drop_v6, 10_000);
    table.apply(&drop_v4, 10_000);

    // Non-allowlisted peers in the CIDR are dropped (including IPv4-mapped IPv6).
    let attacker_v6: IpAddr = "2001:db8:abcd:1234::dead".parse().expect("v6");
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let mapped_v4 = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x642a));
    assert_eq!(table.check(&ActorKey::Ip(attacker_v6), None, 11_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(attacker_v4), None, 11_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(mapped_v4), None, 11_000), BanVerdict::Drop);

    // Allowlist strictly beats CIDR drop.
    assert_eq!(
        table.check(&ActorKey::Ip("2001:db8:abcd:1234::1".parse().expect("ip")), None, 11_000),
        BanVerdict::Allow
    );
    assert_eq!(
        table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))), None, 11_000),
        BanVerdict::Allow
    );

    // Exact IP Tarpit overrides CIDR drop so trapped AI agents stay in the maze.
    let tarpit_v6: IpAddr = "2001:db8:abcd:1234::77".parse().expect("v6");
    let tarpit_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(tarpit_v6), ttl_secs: 300 },
        None,
        1,
        11_000,
        300,
    );
    table.apply(&tarpit_cmd, 11_000);
    assert_eq!(table.check(&ActorKey::Ip(tarpit_v6), None, 11_500), BanVerdict::Tarpit);

    // `list_active` exposes CIDR entries with kind="cidr".
    let active = table.list_active(11_500);
    assert!(active.iter().any(|b| b.kind == "cidr" && b.target == "2001:db8:abcd:1234::/64"));
    assert!(active.iter().any(|b| b.kind == "cidr" && b.target == "198.51.100.0/24"));

    // The allowlist lifts no ban. It says of each whether it still counts. A key counts for all addresses.
    let revoke = EnforcementAction::RevokeCredential { canary_id: haldir_core::CanaryId([4; 8]), token_hash: [4; 32] };
    table.apply(&EnforcementCommand::new(revoke, None, 1, 11_000, 600), 11_000);
    let let_in = |allowlist: &[&str]| {
        table.replace_allowlist(allowlist.iter().map(|net| net.parse().expect("net")).collect());
        let active = table.list_active(11_500);
        let mut let_in: Vec<String> = active.iter().filter(|ban| ban.allowlisted).map(|ban| ban.target.clone()).collect();
        let_in.sort();
        (active.len(), let_in)
    };
    let (all, before) = let_in(&[]);
    assert!(all >= 3 && before.is_empty(), "{all} {before:?}");
    assert_eq!(let_in(&["2001:db8:abcd:1234::77/128"]), (all, vec!["2001:db8:abcd:1234::77".to_owned()]));
    assert_eq!(let_in(&["::/0"]).1.len(), all - 2, "IPv4 addresses can still use the key, and one network is IPv4");
    assert_eq!(let_in(&["0.0.0.0/0", "::/0"]).1.len(), all);
    table.replace_allowlist(vec![allow_v6, allow_v4]);

    // Unban CIDR removes active rule and installs tombstone blocking stale replays.
    assert_eq!(table.unban_cidr_at(cidr_v6, 12_000), 1);
    assert_eq!(table.check(&ActorKey::Ip(attacker_v6), None, 12_500), BanVerdict::Allow);
    // Stale replay (created_at_ms <= 12_000) is ignored.
    table.apply(&drop_v6, 12_600);
    assert_eq!(table.check(&ActorKey::Ip(attacker_v6), None, 12_700), BanVerdict::Allow);
    // Fresh post-unban DropCidr (created_at_ms > 12_000) takes effect.
    let fresh_v6 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: cidr_v6, ttl_secs: 600 },
        None,
        2,
        13_000,
        600,
    );
    table.apply(&fresh_v6, 13_000);
    assert_eq!(table.check(&ActorKey::Ip(attacker_v6), None, 13_100), BanVerdict::Drop);
}

#[test]
fn plan_xdp_update_supports_ipv4_ipv6_cidr_and_mapped_mirror() {
    let v4_cidr: IpNet = "198.51.100.0/24".parse().expect("v4 cidr");
    let cmd_v4 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: v4_cidr, ttl_secs: 300 },
        None,
        1,
        1_000,
        300,
    );
    let writes_v4: Vec<XdpMapWrite> = plan_xdp_update(&cmd_v4, &[], 5_000)
        .expect("plan v4 cidr")
        .writes()
        .collect();
    assert_eq!(writes_v4.len(), 2, "IPv4 CIDR should mirror into ::ffff:x/120 IPv6 LPM trie");
    assert!(matches!(
        writes_v4[0],
        XdpMapWrite { key: XdpMapKey::CidrV4 { prefix_len: 24, .. }, entry }
            if entry.action == ACTION_DROP
    ));
    assert!(matches!(
        writes_v4[1],
        XdpMapWrite { key: XdpMapKey::CidrV6 { prefix_len: 120, .. }, entry }
            if entry.action == ACTION_DROP
    ));

    let v6_cidr: IpNet = "2001:db8:beef::/64".parse().expect("v6 cidr");
    let cmd_v6 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: v6_cidr, ttl_secs: 300 },
        None,
        1,
        1_000,
        300,
    );
    let writes_v6: Vec<XdpMapWrite> = plan_xdp_update(&cmd_v6, &[], 5_000)
        .expect("plan v6 cidr")
        .writes()
        .collect();
    assert_eq!(writes_v6.len(), 1);
    assert!(matches!(
        writes_v6[0],
        XdpMapWrite { key: XdpMapKey::CidrV6 { prefix_len: 64, .. }, entry }
            if entry.action == ACTION_DROP
    ));
}

/// nftables and pf drop a whole prefix, with the allowlisted address in it.
#[test]
fn a_prefix_around_an_allowlisted_address_never_reaches_the_os_firewall() {
    let allowlist: Vec<IpNet> =
        ["2001:db8:1::5/128", "192.0.2.10/32"].iter().map(|net| net.parse().expect("cidr")).collect();
    for backend in [FirewallBackend::Nftables, FirewallBackend::Pf] {
        let fw = FirewallCommandEnforcer::new(backend, allowlist.clone(), true);
        let args = |cidr: &str| {
            let action = EnforcementAction::DropCidr { cidr: cidr.parse().expect("cidr"), ttl_secs: 60 };
            fw.build_args(&EnforcementCommand::new(action, None, 1, 1_000, 60))
        };
        assert_eq!(args("2001:db8:1::/64"), None, "{backend:?}");
        assert_eq!(args("192.0.2.0/24"), None, "{backend:?}");
        assert_eq!(args("::ffff:192.0.2.0/120"), None, "{backend:?}");
        assert!(args("2001:db8:2::/64").is_some() && args("192.0.3.0/24").is_some(), "{backend:?}");
    }
}

/// A `DropIp` that comes late, retried because of another driver, must not cut off an address that
/// was sent to the tarpit in the meantime.
#[test]
fn a_late_command_writes_the_newest_decision_to_xdp() {
    let ip = IpAddr::from([203, 0, 113, 9]);
    let net: IpNet = "2001:db8:7::/64".parse().expect("cidr");
    let session = ActorKey::Session { ip, fingerprint: [7; 16] };
    let cmd = |action, created_at_ms, ttl| EnforcementCommand::new(action, None, 1, created_at_ms, ttl);
    let drop_ip = |created_at_ms, ttl_secs| cmd(EnforcementAction::DropIp { ip, ttl_secs }, created_at_ms, ttl_secs);
    let drop_net = cmd(EnforcementAction::DropCidr { cidr: net, ttl_secs: 600 }, 1_000, 600);
    // What the worker hands to a driver for `cmd` at `now_ms`, and what it writes, with the seconds.
    let write = |bans: &BanTable, cmd: &EnforcementCommand, now_ms: u64| {
        let sent = EnforcementCommand { created_at_ms: now_ms, ..cmd.clone() };
        plan_xdp_update_in_force(&sent, bans, &[], 5_000_000_000)
            .map(|update| (update.primary.entry.action, (update.primary.entry.expires_ns - 5_000_000_000) / 1_000_000_000))
    };

    for actor in [ActorKey::Ip(ip), session] {
        let bans = BanTable::new(Vec::new());
        let (old, tarpit) = (drop_ip(1_000, 600), cmd(EnforcementAction::TarpitIp { actor, ttl_secs: 900 }, 2_000, 900));
        for cmd in [&old, &tarpit] {
            bans.apply(cmd, cmd.created_at_ms);
        }
        assert_eq!(write(&bans, &old, 12_000), Some((ACTION_PASS_TO_TARPIT, 890)), "{:?}", tarpit.action);
        // A ban decided after that one drops again.
        let newer = drop_ip(3_000, 600);
        bans.apply(&newer, 3_000);
        assert_eq!(write(&bans, &tarpit, 12_000).map(|w| w.0), Some(ACTION_DROP), "{:?}", tarpit.action);
    }

    // The same for a prefix; and a shorter ban does not cut a longer one short.
    let bans = BanTable::new(Vec::new());
    let tarpit_net = cmd(EnforcementAction::TarpitCidr { cidr: net, ttl_secs: 60 }, 2_000, 60);
    for cmd in [&drop_net, &tarpit_net, &drop_ip(1_000, 3_600), &drop_ip(2_000, 60)] {
        bans.apply(cmd, cmd.created_at_ms);
    }
    assert_eq!(write(&bans, &drop_net, 3_000), Some((ACTION_PASS_TO_TARPIT, 598)));
    assert_eq!(write(&bans, &drop_ip(2_000, 60), 2_000), Some((ACTION_DROP, 3_599)));

    // Lifted or over: nothing comes back.
    assert!(bans.unban_ip_at(ip, 4_000) > 0);
    assert_eq!(write(&bans, &drop_ip(1_000, 3_600), 5_000), None);
    assert_eq!(write(&bans, &drop_net, 700_000), None);
}

/// The XDP program takes `now >= expires` as over, also for an entry that says 0.
#[test]
fn only_entries_that_xdp_no_longer_applies_are_purged() {
    let now_ns = 5_000;
    let entry = |expires_ns| BlockEntry::new(ACTION_DROP, expires_ns);
    let entries = [("over", entry(4_999)), ("ends now", entry(5_000)), ("active", entry(5_001)), ("zero", entry(0)), ("no end", entry(u64::MAX))];
    for (_, entry) in entries {
        let expired = !expired_xdp_keys([((), entry)], now_ns).is_empty();
        assert_eq!(expired, evaluate_xdp_lookup(false, Some(entry), now_ns) == XdpVerdict::Pass, "{entry:?}");
    }
    assert_eq!(expired_xdp_keys(entries, now_ns), ["over", "ends now", "zero"]);
}

#[test]
fn the_nft_bootstrap_creates_everything_and_touches_nothing_else() {
    let allowlist: Vec<IpNet> =
        ["10.1.0.0/16", "10.0.0.0/8", "127.0.0.1/8", "::1/128"].iter().map(|net| net.parse().expect("cidr")).collect();
    let rules = render_nft_bootstrap(&allowlist);
    let count = |needle: &str| rules.matches(needle).count();
    for (set, kind, flags) in [
        ("blocked_v4", "ipv4_addr", "timeout"),
        ("blocked_v6", "ipv6_addr", "timeout"),
        ("blocked_net_v4", "ipv4_addr", "interval, timeout"),
        ("blocked_net_v6", "ipv6_addr", "interval, timeout"),
    ] {
        assert_eq!(count(&format!("add set inet haldir {set} {{ type {kind}; flags {flags}; }}")), 1, "{rules}");
        let field = if kind == "ipv4_addr" { "ip saddr" } else { "ip6 saddr" };
        assert_eq!(count(&format!("add rule inet haldir haldir_input {field} @{set} drop")), 1, "{rules}");
    }
    assert_eq!((count("add table inet haldir\n"), count("add chain "), count("add rule ")), (1, 1, 7));
    // A ban of 127.0.0.1 must not cut the services of the host off from each other.
    // An address that is allowlisted after it was banned is still in its set. One set of networks
    // must not overlap, or `nft` refuses all of it.
    let first_drop = rules.find(" drop\n");
    for accepted in ["iifname \"lo\"", "ip saddr { 10.0.0.0/8, 127.0.0.0/8 }", "ip6 saddr { ::1/128 }"] {
        let rule = rules.find(&format!("add rule inet haldir haldir_input {accepted} accept\n"));
        assert!(rule.is_some() && rule < first_drop, "{accepted}: {rules}");
    }
    assert_eq!(render_nft_bootstrap(&[]).matches(" accept\n").count(), 1, "no rule for an empty list");
    // Rules are added again on every start: the old ones go first, and nothing but them.
    assert_eq!((count("flush chain inet haldir haldir_input\n"), count("flush "), count("delete ")), (1, 1, 0));
    assert!(rules.find("flush chain") < rules.find("add rule"));
    assert!(rules.lines().all(|line| line.contains(" inet haldir")), "{rules}");
}

#[tokio::test]
async fn drop_cidr_delivers_across_firewall_cloudflare_crowdsec_and_alerts() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(post(
            |State(log): State<Arc<Mutex<Vec<String>>>>, body: Bytes| async move {
                log.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(String::from_utf8_lossy(&body).into_owned());
                (StatusCode::OK, "{\"success\":true,\"result\":{}}")
            },
        ))
        .with_state(Arc::clone(&captured));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let cidr: IpNet = "2001:db8:cafe::/64".parse().expect("cidr");
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );

    // 1. Firewall dry-run (nftables + pf)
    for backend in [FirewallBackend::Nftables, FirewallBackend::Pf] {
        let fw = FirewallCommandEnforcer::new(backend, Vec::new(), true);
        fw.execute(&cmd).await.expect("firewall dry-run DropCidr");
    }

    // 2. Cloudflare List Enforcer
    let cf = CloudflareListEnforcer::new("acct", "list", "tok", Some(&base)).expect("cf");
    cf.execute(&cmd).await.expect("cloudflare DropCidr");

    // 3. CrowdSec LAPI Enforcer (`scope: "Range"`)
    let cs = CrowdSecLapiEnforcer::new(&base, "cs-key").expect("cs");
    cs.execute(&cmd).await.expect("crowdsec DropCidr");

    // 4. Alert Sink Enforcer (OCSF)
    let alert = AlertSinkEnforcer::new(&base, AlertFormat::Ocsf).expect("alert");
    alert.execute(&cmd).await.expect("alert DropCidr");

    srv.abort();
    let bodies = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(bodies.len(), 3, "expected CF + CrowdSec + OCSF HTTP payloads");
    assert!(bodies[0].contains("2001:db8:cafe::/64"), "CF payload missing CIDR: {}", bodies[0]);
    assert!(
        bodies[1].contains("\"scope\":\"Range\"") && bodies[1].contains("2001:db8:cafe::/64"),
        "CrowdSec payload missing Range CIDR: {}",
        bodies[1]
    );
    assert!(bodies[2].contains("2001:db8:cafe::/64"), "OCSF payload missing CIDR: {}", bodies[2]);
}

#[tokio::test]
async fn ban_table_tarpit_cidr_precedence_lpm_unban_and_xdp_pass_to_tarpit() {
    let allow_v6: IpNet = "2001:db8:cafe:1234::1/128".parse().expect("allow v6");
    let table = BanTable::new(vec![allow_v6]);

    // Broader /48 DropCidr + more specific /64 TarpitCidr -> deterministic LPM picks /64 Tarpit!
    let cidr_48: IpNet = "2001:db8:cafe::/48".parse().expect("cidr 48");
    let cidr_64: IpNet = "2001:db8:cafe:1234::/64".parse().expect("cidr 64");
    let drop_48 = EnforcementCommand::new(
        EnforcementAction::DropCidr { cidr: cidr_48, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );
    let tarpit_64 = EnforcementCommand::new(
        EnforcementAction::TarpitCidr { cidr: cidr_64, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );
    table.apply_batch(&[drop_48, tarpit_64.clone()], 10_000);

    // Peer in /64 gets Tarpit (longest prefix match), peer outside /64 in /48 gets Drop, allowlisted /128 gets Allow.
    let in_64: IpAddr = "2001:db8:cafe:1234::beef".parse().expect("in 64");
    let in_48_only: IpAddr = "2001:db8:cafe:9999::beef".parse().expect("in 48");
    let allowed: IpAddr = "2001:db8:cafe:1234::1".parse().expect("allowed");
    assert_eq!(table.check(&ActorKey::Ip(in_64), None, 11_000), BanVerdict::Tarpit);
    assert_eq!(table.check(&ActorKey::Ip(in_48_only), None, 11_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(allowed), None, 11_000), BanVerdict::Allow);

    // list_active reports kind="cidr", verdict="tarpit".
    let active = table.list_active(11_000);
    assert!(active.iter().any(|b| b.kind == "cidr" && b.verdict == "tarpit" && b.target == "2001:db8:cafe:1234::/64"));

    // XDP planner maps TarpitCidr to ACTION_PASS_TO_TARPIT (NEVER ACTION_DROP -> InvTarpitReachable).
    let writes: Vec<XdpMapWrite> = plan_xdp_update(&tarpit_64, &[allow_v6], 5_000)
        .expect("plan v6 tarpit cidr")
        .writes()
        .collect();
    assert_eq!(writes.len(), 1);
    assert!(matches!(
        writes[0],
        XdpMapWrite { key: XdpMapKey::CidrV6 { prefix_len: 64, .. }, entry }
            if entry.action == ACTION_PASS_TO_TARPIT
    ));

    // L3 firewall MUST skip TarpitCidr (never drop tarpitted actors).
    for backend in [FirewallBackend::Nftables, FirewallBackend::Pf] {
        let fw = FirewallCommandEnforcer::new(backend, Vec::new(), true);
        assert!(fw.build_args(&tarpit_64).is_none());
    }

    // CrowdSec (`Range`) and OCSF (`tarpit_cidr` + `subnet_uid`) deliver; Cloudflare skips TarpitCidr.
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(post(
            |State(log): State<Arc<Mutex<Vec<String>>>>, body: Bytes| async move {
                log.lock().unwrap_or_else(|e| e.into_inner()).push(String::from_utf8_lossy(&body).into_owned());
                (StatusCode::OK, "{\"success\":true,\"result\":{}}")
            },
        ))
        .with_state(Arc::clone(&captured));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let base = format!("http://{addr}");

    CloudflareListEnforcer::new("acct", "list", "tok", Some(&base)).expect("cf").execute(&tarpit_64).await.expect("cf skip");
    CrowdSecLapiEnforcer::new(&base, "cs-key").expect("cs").execute(&tarpit_64).await.expect("cs range");
    AlertSinkEnforcer::new(&base, AlertFormat::Ocsf).expect("alert").execute(&tarpit_64).await.expect("ocsf");
    srv.abort();

    let bodies = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(bodies.len(), 2, "Cloudflare must skip TarpitCidr; CrowdSec + OCSF must deliver: {bodies:?}");
    assert!(bodies[0].contains("\"scope\":\"Range\"") && bodies[0].contains("2001:db8:cafe:1234::/64"));
    assert!(bodies[1].contains("\"action\":\"tarpit_cidr\"") && bodies[1].contains("2001:db8:cafe:1234::/64"));

    // Unbanning /64 removes TarpitCidr and installs tombstone blocking stale replays.
    assert_eq!(table.unban_cidr_at(cidr_64, 12_000), 1);
    assert_eq!(table.check(&ActorKey::Ip(in_64), None, 12_500), BanVerdict::Drop); // falls back to /48
    assert_eq!(table.unban_cidr_at(cidr_48, 12_500), 1);
    assert_eq!(table.check(&ActorKey::Ip(in_64), None, 12_600), BanVerdict::Allow);
    table.apply(&tarpit_64, 12_700);
    assert_eq!(table.check(&ActorKey::Ip(in_64), None, 12_800), BanVerdict::Allow);
}
