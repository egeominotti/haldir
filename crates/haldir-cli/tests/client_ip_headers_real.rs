//! A trusted proxy that writes one header with the visitor's address and passes on the others from the visitor must not
//! go unnoticed, and naming the one that it writes ends it without a restart.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions, init_tracing};
use haldir_core::{ActorKey, DeploymentMode, HaldirConfig, KeyRing, LogFormat};
use haldir_enforce::BanVerdict;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn secrets() -> LoadedSecrets {
    LoadedSecrets::from_parts(KeyRing::new(1, [0x43; 32], Vec::new()), [0x21; 32], None, None, None)
}

/// The status of `path` for a visitor whom the proxy at 127.0.0.1 describes with these headers.
async fn visit(site: SocketAddr, path: &str, headers: &[(&str, &str)]) -> u16 {
    let mut request = reqwest::Client::new().get(format!("http://{site}{path}"));
    for (name, value) in headers { request = request.header(*name, *value); }
    request.send().await.expect("answer").status().as_u16()
}

fn is_free(runtime: &HaldirRuntime, ip: &str) -> bool {
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64;
    runtime.ban_table().check(&ActorKey::Ip(ip.parse::<IpAddr>().expect("ip")), None, now_ms) == BanVerdict::Allow
}

async fn counted(runtime: &HaldirRuntime) -> u64 {
    let admin = runtime.admin_addr().expect("admin");
    let metrics = reqwest::get(format!("http://{admin}/metrics")).await.expect("metrics").text().await.expect("text");
    let line = metrics.lines().find_map(|line| line.strip_prefix("haldir_client_ip_headers_differ_total "));
    line.map_or(0, |count| count.parse().expect("number"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headers_that_name_different_visitors_are_told_and_can_be_settled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let app = listener.local_addr().expect("app addr");
    tokio::spawn(async move { axum::serve(listener, Router::new().fallback(|| async { "shop" })).await });
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("audit.jsonl");
    let mut cfg = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.upstream_url = Some(format!("http://{app}"));
    cfg.http.exploit_traps = true;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = dir.path().join("haldir.db").to_string_lossy().into_owned();
    cfg.observability.log_format = LogFormat::Json;
    cfg.observability.audit_jsonl_path = Some(log.to_string_lossy().into_owned());
    init_tracing(&cfg.observability).expect("init tracing");
    let runtime = HaldirRuntime::start(cfg.clone(), secrets(), RuntimeOptions { quiet: true, install_metrics: true }).await.expect("start");
    let (site, check) = (runtime.http_addr().expect("http"), runtime.check_addr().expect("check"));

    // As the shipped nginx configuration sends them, also when the visitor wrote a list of his own.
    for list in ["198.51.100.1", "203.0.113.5, 198.51.100.1", "unknown, 198.51.100.1"] {
        let same = [("X-Haldir-Client-IP", "198.51.100.1"), ("X-Real-IP", "198.51.100.1"), ("X-Forwarded-For", list)];
        assert_eq!(visit(site, "/shop", &same).await, 200);
        assert_eq!(visit(check, "/_haldir/check", &[&same[..], &[("X-Original-URI", "/shop")]].concat()).await, 200);
    }
    assert_eq!(visit(site, "/shop", &[("X-Forwarded-For", "198.51.100.1")]).await, 200);
    assert_eq!(counted(&runtime).await, 0);

    // A load balancer that appends to X-Forwarded-For and passes on the rest. The trap hits whom the attacker likes.
    let forged = [("X-Haldir-Client-IP", "198.51.100.77"), ("X-Forwarded-For", "198.51.100.66")];
    visit(site, "/.env", &forged).await;
    assert!(!is_free(&runtime, "198.51.100.77") && is_free(&runtime, "198.51.100.66"), "the order of the headers has changed");
    for _ in 0..3 {
        visit(site, "/shop", &[("X-Forwarded-For", "198.51.100.8"), ("X-Real-IP", "198.51.100.66")]).await;
        visit(check, "/_haldir/check", &[("X-Haldir-Client-IP", "nobody"), ("X-Real-IP", "198.51.100.66"), ("X-Original-URI", "/shop")]).await;
    }
    assert_eq!(counted(&runtime).await, 7);

    // Naming the header settles it, without a restart.
    cfg.http.client_ip_header = Some("X-Forwarded-For".to_owned());
    let summary = runtime.reload_config(cfg, secrets()).await.expect("reload");
    assert!(summary.restart_required.is_empty(), "{:?}", summary.restart_required);
    let forged = [("X-Haldir-Client-IP", "198.51.100.78"), ("X-Forwarded-For", "198.51.100.66")];
    visit(site, "/.env", &forged).await;
    assert!(is_free(&runtime, "198.51.100.78"), "somebody else was banned");
    assert!(!is_free(&runtime, "198.51.100.66"), "the attacker is free");
    let uri = ("X-Original-URI", "/shop");
    assert_eq!(visit(check, "/_haldir/check", &[&forged[..], &[uri]].concat()).await, 403);
    assert_eq!(counted(&runtime).await, 7, "nothing is left to choose");

    runtime.shutdown().await.expect("shutdown");
    let text = fs::read_to_string(&log).expect("log");
    let told: Vec<Value> = text.lines().filter(|line| line.contains("name different visitors")).map(|line| serde_json::from_str(line).expect("json")).collect();
    // One line in each minute, and the test may run across the end of one.
    assert!((1..=2).contains(&told.len()), "{told:?}");
    assert_eq!((&told[0]["level"], &told[0]["peer"]), (&"WARN".into(), &"127.0.0.1".into()), "{told:?}");
    assert_eq!((&told[0]["believed"], &told[0]["other"]), (&"x-haldir-client-ip".into(), &"x-forwarded-for".into()), "{told:?}");
    assert!(told[0].to_string().contains("http.client_ip_header"), "{told:?}");
}
