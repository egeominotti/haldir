use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use flate2::read::MultiGzDecoder;
use haldir_core::{
    BehaviorReaction, BehaviorSurface, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing,
    TarpitSinkMode, WafMode, parse_behavior_kv_line,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

fn read_gz_records(path: &std::path::Path) -> Vec<haldir_core::BehaviorKvRecord> {
    let mut dec = MultiGzDecoder::new(File::open(path).expect("open kv.gz"));
    let mut text = String::new();
    dec.read_to_string(&mut text).expect("decode kv.gz");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_behavior_kv_line(l).expect("parse kv"))
        .collect()
}

#[tokio::test]
async fn forward_auth_and_tarpit_sink_emit_linked_action_reaction_kv_chain() {
    let dir = TempDir::new().expect("tempdir");
    let kv_path = dir.path().join("forward_auth.kv.gz");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.inject_web_canaries = true;
    cfg.http.exploit_traps = true;
    cfg.http.tarpit_sink = TarpitSinkMode::Stealth;
    cfg.observability.behavior_kv_path = Some(kv_path.to_string_lossy().into_owned());

    let node_secret = [0x33u8; 32];
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x11u8; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret,
        metrics_renderer: None,
    };
    let mut server_cfg = HttpServerConfig::new(cfg);
    server_cfg.tarpit_chunk_delay = std::time::Duration::ZERO;
    let server = HaldirHttpServer::bind(server_cfg, deps).expect("bind");
    let main_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let client = reqwest::Client::new();
    let ua = "Mozilla/5.0 TestBot/1.0";
    // Turn 1: clean request via /_haldir/check -> allow_bait.
    let r1 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.44")
        .header("x-forwarded-uri", "/catalog/item-1")
        .header("x-forwarded-method", "GET")
        .header("user-agent", ua)
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), StatusCode::OK);

    // Turn 2: attacker probes /.env -> exploit_trap:secret_file_probe -> tarpit.
    let r2 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.44")
        .header("x-forwarded-uri", "/.env")
        .header("x-forwarded-method", "GET")
        .header("user-agent", ua)
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);

    // Turn 3: banned attacker returns to /_haldir/check -> banned_tarpit.
    let r3 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.44")
        .header("x-forwarded-uri", "/account")
        .header("x-forwarded-method", "GET")
        .header("user-agent", ua)
        .send()
        .await
        .expect("r3");
    assert_eq!(r3.status(), StatusCode::FORBIDDEN);

    // Turn 4: nginx forwards tarpitted attacker to Haldir's Goal-Sink listener -> sink_step.
    let r4 = client
        .get(format!("http://{main_addr}/account"))
        .header("x-forwarded-for", "198.51.100.44")
        .header("user-agent", ua)
        .send()
        .await
        .expect("r4");
    assert_eq!(r4.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("serve ok");

    let recs = read_gz_records(&kv_path);
    assert_eq!(recs.len(), 4, "expected 4 linked turns, got {recs:?}");
    assert_eq!(recs[0].surface, BehaviorSurface::Check);
    assert_eq!(recs[0].reaction, BehaviorReaction::AllowBait);
    assert!(recs[0].bait_injected);
    assert_eq!(recs[0].seq, 1);
    assert_eq!(recs[0].prev_rx, None);

    assert_eq!(recs[1].reaction, BehaviorReaction::Tarpit);
    assert_eq!(recs[1].prev_rx, Some(BehaviorReaction::AllowBait));
    assert!(recs[1].reason.contains("secret_file_probe"), "reason={}", recs[1].reason);

    assert_eq!(recs[2].reaction, BehaviorReaction::Tarpit);
    assert_eq!(recs[2].reason, "banned_tarpit");
    assert_eq!(recs[2].prev_rx, Some(BehaviorReaction::Tarpit));

    assert_eq!(recs[3].surface, BehaviorSurface::Sink);
    assert_eq!(recs[3].reaction, BehaviorReaction::SinkStep);
    assert!(recs[3].sink_stage.is_some());
    assert_eq!(recs[3].sid, recs[0].sid);
    assert_eq!(recs[3].seq, 4);
}

#[tokio::test]
async fn inline_proxy_emits_upstream_status_flags_and_waf_reactions_in_kv_log() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("up bind");
    let up_addr = up_listener.local_addr().expect("up addr");
    let up_app = Router::new()
        .route("/ok", get(|| async { (StatusCode::OK, "hello") }))
        .route("/missing", get(|| async { (StatusCode::NOT_FOUND, "nope") }));
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_app).await;
    });

    let dir = TempDir::new().expect("tempdir");
    let kv_path = dir.path().join("inline.kv.gz");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    cfg.http.inject_web_canaries = false;
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Tarpit;
    cfg.waf.syntactic_sqli = true;
    cfg.observability.behavior_kv_path = Some(kv_path.to_string_lossy().into_owned());

    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x22u8; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x55u8; 32],
        metrics_renderer: None,
    };
    let mut server_cfg = HttpServerConfig::new(cfg);
    server_cfg.tarpit_chunk_delay = std::time::Duration::ZERO;
    let server = HaldirHttpServer::bind(server_cfg, deps).expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let client = reqwest::Client::new();
    let r1 = client
        .get(format!("http://{addr}/ok"))
        .header("x-forwarded-for", "203.0.113.88")
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = client
        .get(format!("http://{addr}/missing"))
        .header("x-forwarded-for", "203.0.113.88")
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), StatusCode::NOT_FOUND);

    let r3 = client
        .get(format!("http://{addr}/ok?id=1%27%20UNION%20SELECT%201,2--"))
        .header("x-forwarded-for", "203.0.113.88")
        .send()
        .await
        .expect("r3");
    assert_eq!(r3.status(), StatusCode::OK); // served tarpit

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("serve ok");
    up_task.abort();

    let recs = read_gz_records(&kv_path);
    assert!(recs.len() >= 3, "expected >=3 records, got {recs:?}");
    assert_eq!(recs[0].surface, BehaviorSurface::Inline);
    assert_eq!(recs[0].reaction, BehaviorReaction::Allow);
    assert_eq!(recs[0].status_code, Some(200));

    assert_eq!(recs[1].surface, BehaviorSurface::Inline);
    assert_eq!(recs[1].status_code, Some(404));
    assert_ne!(recs[1].flags & haldir_core::status_flags_for_http_code(404), 0);

    assert!(recs.iter().any(|r| r.reaction == BehaviorReaction::WafTarpit && r.reason.contains("syntactic_sqli")));
}

#[tokio::test]
async fn waf_detect_emits_exactly_one_kv_row_without_duplicate_allow_on_check_and_inline() {
    // 1. ForwardAuth (/check) in shadow_mode = true with WAF detect: 1 request => 1 waf_detect row.
    let dir = TempDir::new().expect("tempdir");
    let kv_check = dir.path().join("check_detect.kv.gz");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: true,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Detect;
    cfg.waf.syntactic_sqli = true;
    cfg.observability.behavior_kv_path = Some(kv_check.to_string_lossy().into_owned());

    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x44u8; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x66u8; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg), deps).expect("bind check");
    let check_addr = server.check_addr().expect("check addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.77")
        .header("x-forwarded-uri", "/search?q=1%27%20UNION%20SELECT%201,2--")
        .header("x-forwarded-method", "GET")
        .send()
        .await
        .expect("check waf_detect");
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("serve ok");

    let recs = read_gz_records(&kv_check);
    assert_eq!(
        recs.len(),
        1,
        "waf_detect on /_haldir/check must emit exactly 1 row (no duplicate allow), got {recs:?}"
    );
    assert_eq!(recs[0].reaction, BehaviorReaction::WafDetect);
    assert!(recs[0].reason.contains("syntactic_sqli"));

    // 2. Inline reverse proxy in shadow_mode = true with WAF detect: 1 request => 1 waf_detect row.
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("up bind");
    let up_addr = up_listener.local_addr().expect("up addr");
    let up_app = Router::new().route("/search", get(|| async { (StatusCode::OK, "ok") }));
    let up_task = tokio::spawn(async move { let _ = axum::serve(up_listener, up_app).await; });

    let kv_inline = dir.path().join("inline_detect.kv.gz");
    let mut icfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: true,
        ..HaldirConfig::default()
    };
    icfg.http.listen_addr = "127.0.0.1:0".to_owned();
    icfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    icfg.http.upstream_url = Some(format!("http://{up_addr}"));
    icfg.waf.enabled = true;
    icfg.waf.mode = WafMode::Detect;
    icfg.waf.syntactic_sqli = true;
    icfg.observability.behavior_kv_path = Some(kv_inline.to_string_lossy().into_owned());

    let ideps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x45u8; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x67u8; 32],
        metrics_renderer: None,
    };
    let iserver = HaldirHttpServer::bind(HttpServerConfig::new(icfg), ideps).expect("bind inline");
    let iaddr = iserver.local_addr();
    let (ishut_tx, ishut_rx) = watch::channel(false);
    let itask = tokio::spawn(async move { iserver.serve(ishut_rx).await });

    let iresp = client
        .get(format!("http://{iaddr}/search?q=1%27%20UNION%20SELECT%201,2--"))
        .header("x-forwarded-for", "198.51.100.78")
        .send()
        .await
        .expect("inline waf_detect");
    assert_eq!(iresp.status(), StatusCode::OK);

    let _ = ishut_tx.send(true);
    itask.await.expect("join").expect("serve ok");
    up_task.abort();

    let irecs = read_gz_records(&kv_inline);
    assert_eq!(
        irecs.len(),
        1,
        "waf_detect on inline proxy must emit exactly 1 row (no duplicate allow), got {irecs:?}"
    );
    assert_eq!(irecs[0].reaction, BehaviorReaction::WafDetect);
}
