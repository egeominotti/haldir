#![deny(unsafe_code)]
//! `haldir top` against real loopback daemons, sockets and SQLite: an unban either happens or
//! changes nothing, and every failure is reported as a failure.

mod top_support;

use std::net::SocketAddr;
use std::process::{Child, Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use haldir_cli::top::actions::{execute_live_unban, poll_live_bans};
use haldir_cli::top::{DiscoveredConfig, discover_config};
use haldir_core::{CanaryKind, EnforcementAction, EnforcementCommand};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use tokio::net::TcpListener;
use top_support::*;

const ATTACKER: &str = "198.51.100.7";

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// Accepts connections and never answers, like a stopped or deadlocked daemon.
async fn serve_silence() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });
    addr
}

async fn unused_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").await.expect("bind").local_addr().expect("addr")
}

fn target_cfg(addr: SocketAddr) -> DiscoveredConfig {
    discover_config(None, Some(&format!("http://{addr}/metrics")), None)
}

fn banned_store(dir: &TempDir) -> SqliteStore {
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let t = now_ms();
    record_trip(&store, t, ATTACKER, CanaryKind::Route, "path", "canary:route:path", &[drop_ip(ATTACKER, t)]);
    store
}

fn active(store: &SqliteStore) -> usize {
    store.list_active_enforcements(now_ms(), 100).expect("list").len()
}

#[tokio::test]
async fn a_refused_unban_leaves_the_saved_ban_in_place() {
    let dir = TempDir::new().expect("tempdir");
    let store = banned_store(&dir);
    let addr = serve(Router::new().route(
        "/_haldir/admin/unban",
        post(|| async { (StatusCode::UNAUTHORIZED, "invalid webhook signature") }),
    ))
    .await;
    let res = execute_live_unban(&target_cfg(addr), Some(&store), ATTACKER.parse().expect("target")).await;
    let msg = res.expect_err("a 401 is a failure");
    assert!(msg.contains("401"), "{msg}");
    assert_eq!(active(&store), 1, "the refused unban deleted the saved ban");
}

#[tokio::test]
async fn an_unanswered_unban_is_a_failure_and_changes_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let store = banned_store(&dir);
    let addr = serve_silence().await;
    let res = execute_live_unban(&target_cfg(addr), Some(&store), ATTACKER.parse().expect("target")).await;
    assert!(res.is_err(), "no answer reported as success: {res:?}");
    assert_eq!(active(&store), 1);
}

#[tokio::test]
async fn with_the_daemon_stopped_the_saved_ban_is_removed_and_the_message_says_so() {
    let dir = TempDir::new().expect("tempdir");
    let store = banned_store(&dir);
    let cfg = target_cfg(unused_addr().await);
    let msg = execute_live_unban(&cfg, Some(&store), ATTACKER.parse().expect("target")).await.expect("offline unban");
    assert!(msg.to_lowercase().contains("daemon is not running"), "{msg}");
    assert_eq!(active(&store), 0);
    let again = execute_live_unban(&cfg, Some(&store), ATTACKER.parse().expect("target")).await;
    assert!(again.is_err(), "nothing was removed, yet: {again:?}");
}

/// The firewall and the lists elsewhere keep an address until the daemon has told them.
#[tokio::test]
async fn with_the_daemon_stopped_the_message_names_what_goes_on_blocking() {
    let dir = TempDir::new().expect("tempdir");
    let store = banned_store(&dir);
    let config = dir.path().join("haldir.toml");
    std::fs::write(&config, "[enforce]\nfirewall_backend = \"nftables\"\nfirewall_dry_run = false\n").expect("config");
    let cfg = discover_config(Some(&config), Some(&format!("http://{}/metrics", unused_addr().await)), None);
    let msg = execute_live_unban(&cfg, Some(&store), ATTACKER.parse().expect("target")).await.expect_err("still blocked");
    assert!(msg.contains("stays blocked by firewall_nftables"), "{msg}");
    assert_eq!(active(&store), 0, "the saved ban is gone all the same");
}

#[tokio::test]
async fn an_unban_that_removed_nothing_does_not_claim_success() {
    let addr = serve(Router::new().route(
        "/_haldir/admin/unban",
        post(|| async { r#"{"status":"unbanned","memory_removed":0,"storage_removed":0}"# }),
    ))
    .await;
    let res = execute_live_unban(&target_cfg(addr), None, ATTACKER.parse().expect("target")).await;
    assert!(res.is_err(), "claimed success: {res:?}");
}

#[tokio::test]
async fn an_address_still_covered_by_a_network_ban_is_not_reported_as_unbanned() {
    let addr = serve(Router::new().route(
        "/_haldir/admin/unban",
        post(|| async {
            r#"{"memory_removed":1,"storage_removed":0,"still_covered_by":["198.51.100.0/24"],"bans_inside":0}"#
        }),
    ))
    .await;
    let res = execute_live_unban(&target_cfg(addr), None, ATTACKER.parse().expect("target")).await;
    assert!(res.as_ref().is_err_and(|why| why.contains("198.51.100.0/24")), "claimed success: {res:?}");
}

#[tokio::test]
async fn cidr_bans_are_unbanned_by_prefix() {
    let seen = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&seen);
    let addr = serve(Router::new().route(
        "/_haldir/admin/unban",
        post(move |body: String| async move {
            *sink.lock().expect("lock") = body;
            r#"{"memory_removed":1,"storage_removed":0}"#
        }),
    ))
    .await;
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let t = now_ms();
    let cidr = "2001:db8:cafe:1::/64";
    let cmd = EnforcementCommand::new(
        EnforcementAction::TarpitCidr { cidr: cidr.parse().expect("cidr"), ttl_secs: 3_600 }, None, 1, t, 3_600,
    );
    record_trip(&store, t, ATTACKER, CanaryKind::Route, "path", "canary:route:path", &[cmd]);
    let msg = execute_live_unban(&target_cfg(addr), Some(&store), cidr.parse().expect("target")).await.expect("unban");
    assert!(msg.contains(cidr), "{msg}");
    assert_eq!(*seen.lock().expect("lock"), format!(r#"{{"cidr":"{cidr}"}}"#));
    assert_eq!(active(&store), 0);
}

#[tokio::test]
async fn very_long_live_ban_lists_are_read_completely() {
    let rows: Vec<String> = (0..60_000u32)
        .map(|i| format!(
            r#"{{"kind":"session","target":"10.{}.{}.{} (session:6e68a3aa)","verdict":"tarpit","expires_at_ms":0}}"#,
            i >> 16, (i >> 8) & 255, i & 255
        ))
        .chain([r#"{"kind":"cidr","target":"2001:db8::/64","verdict":"tarpit","expires_at_ms":0}"#.to_owned()])
        .collect();
    let body = format!(r#"{{"count":{},"bans":[{}]}}"#, rows.len(), rows.join(","));
    assert!(body.len() > 2 * 1024 * 1024);
    let addr = serve(Router::new().route("/_haldir/admin/bans", get(move || async move { body }))).await;
    let bans = poll_live_bans(&format!("http://{addr}"), now_ms()).await.expect("live list");
    assert_eq!(bans.len(), 60_001);
    assert_eq!(bans[60_000].action, "tarpit_cidr");
}

async fn top_once(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_haldir"))
            .env("NO_COLOR", "1")
            .arg("top")
            .arg("--once")
            .args(args)
            .output()
            .expect("run haldir top --once")
    })
    .await
    .expect("join")
}

#[tokio::test]
async fn once_fails_for_scripts_when_the_daemon_is_down() {
    let url = format!("http://{}/metrics", unused_addr().await);
    let out = top_once(vec!["--metrics-url".to_owned(), url]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("OFFLINE"), "the snapshot is still printed");
    assert!(!out.status.success(), "exit code 0 with the daemon down");
}

#[tokio::test]
async fn a_server_that_is_not_haldir_is_not_reported_as_up() {
    let addr = serve(Router::new().route("/metrics", get(|| async { "hello" }))).await;
    let out = top_once(vec!["--metrics-url".to_owned(), format!("http://{addr}/metrics")]).await;
    assert!(!String::from_utf8_lossy(&out.stdout).contains("STATUS: UP"));
    assert!(!out.status.success());
}

#[tokio::test]
async fn an_explicit_config_that_cannot_be_used_is_an_error() {
    let dir = TempDir::new().expect("tempdir");
    let broken = dir.path().join("broken.toml");
    std::fs::write(&broken, "mode = [broken").expect("write");
    for path in [dir.path().join("missing.toml"), broken] {
        let out = top_once(vec!["--config".to_owned(), path.display().to_string()]).await;
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && err.contains(&path.display().to_string()), "{path:?}: {err}");
        assert!(out.stdout.is_empty(), "must not poll a default daemon instead");
    }
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn inline_mode_counts_every_proxied_request() {
    let upstream = serve(Router::new().fallback(|| async { "ok" })).await;
    let (data, admin, check) = (unused_addr().await, unused_addr().await, unused_addr().await);
    let dir = TempDir::new().expect("tempdir");
    let cfg = dir.path().join("haldir.toml");
    std::fs::write(
        &cfg,
        format!(
            r#"mode = "inline"
shadow_mode = false
trusted_proxies = ["127.0.0.1/8"]
[http]
listen_addr = "{data}"
admin_listen_addr = "{admin}"
check_listen_addr = "{check}"
upstream_url = "http://{upstream}"
[waf]
enabled = true
mode = "tarpit"
login_attempt_limit = 2
[ssh]
enabled = false
[storage]
sqlite_path = "{}"
[llm]
enabled = false
[canary]
active_key_version = 1
secret_env = "HALDIR_CANARY_SECRET"
ingest_secret_env = "HALDIR_INGEST_SECRET"
[enforce]
firewall_backend = "none"
ebpf_enabled = false
"#,
            dir.path().join("haldir.db").display()
        ),
    )
    .expect("write config");
    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_haldir"))
            .args(["run", "--config"])
            .arg(&cfg)
            .env("HALDIR_CANARY_SECRET", "a".repeat(64))
            .env("HALDIR_INGEST_SECRET", "b".repeat(64))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn daemon"),
    );
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("client");
    let deadline = Instant::now() + Duration::from_secs(20);
    while client.get(format!("http://{admin}/healthz")).send().await.is_err() {
        assert!(Instant::now() < deadline, "daemon did not start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let hit = |path: &'static str, from: &'static str| {
        client
            .get(format!("http://{data}{path}"))
            .header("X-Forwarded-For", from)
            .header("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
            .send()
    };
    for _ in 0..5 {
        assert_eq!(hit("/shop/", "83.2.2.2").await.expect("proxied").status(), StatusCode::OK);
    }
    // First request trips the WAF, the second meets the resulting ban.
    for _ in 0..2 {
        let _ = hit("/s?q=1'+UNION+SELECT+username,password+FROM+users--", "45.9.1.7").await.expect("tarpit");
    }
    let metrics = client.get(format!("http://{admin}/metrics")).send().await.expect("metrics").text().await.expect("text");
    let m = haldir_cli::top::parse_prometheus_metrics(&metrics);
    assert_eq!((m.check_allow, m.check_tarpit, m.check_block), (5, 2, 0), "{metrics}");

    // An observe-only login path is reported once at the crossing and never blocked.
    for _ in 0..5 {
        let resp = client
            .post(format!("http://{data}/xmlrpc.php"))
            .header("X-Forwarded-For", "192.0.2.44")
            .send()
            .await
            .expect("proxied");
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let metrics = client.get(format!("http://{admin}/metrics")).send().await.expect("metrics").text().await.expect("text");
    let m = haldir_cli::top::parse_prometheus_metrics(&metrics);
    assert_eq!((m.waf_login, m.check_allow, m.check_tarpit), (1, 10, 2), "{metrics}");
}
