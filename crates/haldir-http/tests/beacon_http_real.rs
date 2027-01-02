use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{
    ActorKey, BeaconActionMode, CanaryEngine, DeploymentMode, FLAG_BEACON_CDP_AUTOMATION,
    FLAG_BEACON_DOM_CANARY, FLAG_BEACON_VERIFIED, FLAG_BEACON_WEBDRIVER, HaldirConfig, KeyRing,
    parse_behavior_kv_line,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_dummy_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn beacon_inline_serves_js_mints_nonce_logs_flags_and_tarpits_only_on_dom_canary() {
    let dir = tempdir().expect("tempdir");
    let kv_path = dir.path().join("behavior.kv.gz");
    let (up_addr, up_task) = spawn_dummy_upstream().await;

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        allowlist_cidrs: vec!["198.51.100.0/24".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    cfg.http.beacon.enabled = true;
    cfg.http.beacon.action = BeaconActionMode::TarpitOnCanary;
    cfg.observability.behavior_kv_path = Some(kv_path.to_string_lossy().into_owned());

    let store = SqliteStore::open(&dir.path().join("h.db")).expect("db");
    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let canary_engine =
        Arc::new(CanaryEngine::new(KeyRing::new(1, [0x44; 32], Vec::new()), Vec::new()));

    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine,
        store: Some(store),
        llm: None,
        ingest_secret: None,
        node_secret: [0x33; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg), deps).expect("bind");
    let http_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = reqwest::Client::new();
    let ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0";

    // 1. GET /_haldir/b/b.js serves minified zero-PII script
    let js_resp = client
        .get(format!("http://{http_addr}/_haldir/b/b.js"))
        .header("x-forwarded-for", "203.0.113.50")
        .send()
        .await
        .expect("b.js");
    assert_eq!(js_resp.status(), 200);
    let js_body = js_resp.text().await.expect("js text");
    assert!(js_body.contains("__haldirBeaconLoaded"));

    // 2. Playwright/CDP automation WITHOUT DOM canary -> 204, logs flags, NO ban under TarpitOnCanary
    let n1: serde_json::Value = client
        .get(format!("http://{http_addr}/_haldir/b/n"))
        .header("x-forwarded-for", "203.0.113.50")
        .header("user-agent", ua)
        .send()
        .await
        .expect("n1")
        .json()
        .await
        .expect("n1 json");
    let r1 = client
        .post(format!("http://{http_addr}/_haldir/b/t"))
        .header("x-forwarded-for", "203.0.113.50")
        .header("user-agent", ua)
        .json(&serde_json::json!({"n": n1["n"], "w": true, "c": true, "d": false, "u": ua, "t": 1200, "m": 0}))
        .send()
        .await
        .expect("t1");
    assert_eq!(r1.status(), 204);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_millis() as u64;
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.50".parse().expect("ip")), None, now_ms),
        BanVerdict::Allow,
        "automation telemetry without DOM canary must NOT ban under TarpitOnCanary"
    );

    // 3. Hard DOM canary trip -> 204 + tarpits 203.0.113.51!
    let n2: serde_json::Value = client
        .get(format!("http://{http_addr}/_haldir/b/n"))
        .header("x-forwarded-for", "203.0.113.51")
        .header("user-agent", ua)
        .send()
        .await
        .expect("n2")
        .json()
        .await
        .expect("n2 json");
    let r2 = client
        .post(format!("http://{http_addr}/_haldir/b/t"))
        .header("x-forwarded-for", "203.0.113.51")
        .header("user-agent", ua)
        .json(&serde_json::json!({"n": n2["n"], "w": true, "c": true, "d": true, "u": ua, "t": 8, "m": 0}))
        .send()
        .await
        .expect("t2");
    assert_eq!(r2.status(), 204);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.51".parse().expect("ip")), None, now_ms),
        BanVerdict::Tarpit,
        "DOM honeypot trip must tarpit attacker IP"
    );

    // 4. Allowlisted IP tripping DOM canary is NEVER banned
    let n3: serde_json::Value = client
        .get(format!("http://{http_addr}/_haldir/b/n"))
        .header("x-forwarded-for", "198.51.100.7")
        .header("user-agent", ua)
        .send()
        .await
        .expect("n3")
        .json()
        .await
        .expect("n3 json");
    let r3 = client
        .post(format!("http://{http_addr}/_haldir/b/t"))
        .header("x-forwarded-for", "198.51.100.7")
        .header("user-agent", ua)
        .json(&serde_json::json!({"n": n3["n"], "d": true}))
        .send()
        .await
        .expect("t3");
    assert_eq!(r3.status(), 204);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.7".parse().expect("ip")), None, now_ms),
        BanVerdict::Allow
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
    up_task.abort();

    // 5. Verify behavior.kv.gz contains valid v1 lines with FLAG_BEACON_* bits!
    let gz = std::fs::read(&kv_path).expect("read kv.gz");
    let mut dec = flate2::read::MultiGzDecoder::new(&gz[..]);
    let mut text = String::new();
    std::io::Read::read_to_string(&mut dec, &mut text).expect("gunzip");
    let records: Vec<_> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_behavior_kv_line(l).expect("valid v1 behavior kv"))
        .collect();
    assert!(
        records.iter().any(|r| {
            r.reason == "beacon:automation"
                && (r.flags & FLAG_BEACON_VERIFIED) != 0
                && (r.flags & FLAG_BEACON_WEBDRIVER) != 0
                && (r.flags & FLAG_BEACON_CDP_AUTOMATION) != 0
        }),
        "expected verified beacon:automation KV line with webdriver+cdp flags, got: {records:?}"
    );
    assert!(
        records.iter().any(|r| {
            r.reason == "beacon:dom_canary" && (r.flags & FLAG_BEACON_DOM_CANARY) != 0
        }),
        "expected verified beacon:dom_canary KV line with DOM canary flag, got: {records:?}"
    );
}
