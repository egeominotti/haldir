//! A repeat offender stays one across daemon restarts, until an operator lifts the ban.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions, unban_ip_cmd};
use haldir_core::{DeploymentMode, HaldirConfig, KeyRing, WafMode};
use tempfile::TempDir;

const ATTACKER: &str = "198.51.100.7";

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64
}

fn config(db: &Path) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Tarpit;
    cfg.classifier.tarpit_ttl_secs = 1;
    cfg.storage.sqlite_path = db.display().to_string();
    cfg
}

async fn start(cfg: &HaldirConfig) -> HaldirRuntime {
    let secrets =
        LoadedSecrets::from_parts(KeyRing::new(1, [0x5B; 32], Vec::new()), [0x33; 32], None, None, None);
    HaldirRuntime::start(cfg.clone(), secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start")
}

/// Waits for the last ban to end, then attacks. Returns the new ban in seconds.
async fn attack(rt: &HaldirRuntime, user_agent: &str) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !rt.ban_table().list_active(now_ms()).is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "the ban never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let url = format!("http://{}/_haldir/check", rt.check_addr().expect("check addr"));
    reqwest::Client::new()
        .get(url)
        .header("X-Forwarded-For", ATTACKER)
        .header("X-Forwarded-Uri", "/login?id=1%27+OR+%271%27=%271")
        .header("User-Agent", user_agent)
        .send()
        .await
        .expect("attack");
    let now = now_ms();
    let bans = rt.ban_table().list_active(now);
    assert_eq!(bans.len(), 1, "{bans:?}");
    (bans[0].expires_at_ms - now).div_ceil(1_000)
}

#[tokio::test]
async fn history_survives_a_restart_and_an_offline_unban_clears_it() {
    let dir = TempDir::new().expect("tempdir");
    let cfg = config(&dir.path().join("haldir.db"));

    let rt = start(&cfg).await;
    assert_eq!(attack(&rt, "agent/1").await, 1);
    rt.shutdown().await.expect("stop");

    let rt = start(&cfg).await;
    assert_eq!(attack(&rt, "agent/2").await, 2);
    rt.shutdown().await.expect("stop");

    // Nothing listens on this port any more, so only the database is changed.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr");
    let mut offline = cfg.clone();
    offline.http.admin_listen_addr = closed.to_string();
    let out = unban_ip_cmd(&dir.path().join("haldir.toml"), &offline, ATTACKER.parse().expect("ip"))
        .await
        .expect("unban");
    assert!(!out.live_daemon_notified);

    let rt = start(&cfg).await;
    assert_eq!(attack(&rt, "agent/3").await, 1);
    rt.shutdown().await.expect("stop");
}

/// The bans of the sessions stay after the unban of their prefix. At a start they are counted again,
/// and must not bring back what the operator lifted.
#[tokio::test]
async fn a_restart_does_not_bring_back_an_unbanned_prefix() {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = config(&dir.path().join("haldir.db"));
    cfg.classifier.tarpit_ttl_secs = 1_800;
    cfg.enforce.ipv6_prefix_ban_len = Some(64);
    let prefix = "2001:db8:0:9::/64".parse().expect("net");

    let rt = start(&cfg).await;
    let check = format!("http://{}/_haldir/check", rt.check_addr().expect("check addr"));
    let client = reqwest::Client::new();
    for n in 1..=3 {
        let request = client.get(&check).header("X-Forwarded-For", format!("2001:db8:0:9::{n}"));
        let request = request.header("X-Forwarded-Uri", "/login?id=1%27+OR+%271%27=%271");
        request.header("User-Agent", "agent/1").send().await.expect("attack");
    }
    assert!(rt.ban_table().has_active_cidr_rule(prefix, now_ms()), "three sessions ban the prefix");
    let admin = rt.admin_addr().expect("admin addr");
    let unban = client
        .post(format!("http://{admin}/_haldir/admin/unban"))
        .header("content-type", "application/json")
        .body(format!("{{\"cidr\":\"{prefix}\"}}"));
    assert!(unban.send().await.expect("unban").status().is_success());
    assert!(!rt.ban_table().has_active_cidr_rule(prefix, now_ms()));
    rt.shutdown().await.expect("stop");

    let rt = start(&cfg).await;
    assert!(rt.ban_table().active_session_count_for_cidr(prefix, now_ms()) >= 3, "the sessions stay banned");
    assert!(!rt.ban_table().has_active_cidr_rule(prefix, now_ms()), "the restart undid the unban");
    rt.shutdown().await.expect("stop");
}
