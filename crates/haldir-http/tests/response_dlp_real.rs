use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::routing::get;
use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x41; 32];
const CANARY_SECRET: [u8; 32] = [0x6C; 32];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

async fn spawn_leaky_upstream() -> (SocketAddr, watch::Sender<bool>) {
    let app = Router::new()
        .route(
            "/0day-lfi",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                )
            }),
        )
        .route(
            "/0day-rce-id",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
                    "<html><body>uid=33(www-data) gid=33(www-data) groups=33(www-data)</body></html>",
                )
            }),
        )
        .route(
            "/0day-wp-config",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    "<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_USER', 'wp');\ndefine('DB_PASSWORD', 'Sup3rS3cr3t!');\n",
                )
            }),
        )
        .route(
            "/0day-oversize-lfi",
            get(|| async {
                let mut body = String::from(
                    "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                );
                body.push_str(&"A".repeat(90_000));
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    body,
                )
            }),
        )
        .route(
            "/benign-shop",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
                    "<html><body><h1>DM Luxury Catalogo</h1><p>Giacca in pelle 490 EUR</p></body></html>",
                )
            }),
        )
        .route(
            "/large-clean",
            get(|| async {
                let body = "CLEAN-CHUNK-".repeat(12_000);
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    body,
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });
    (addr, tx)
}

async fn send_http_get(addr: SocketAddr, path: &str, xff: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn build_inline_cfg(upstream: SocketAddr, mode: WafMode, shadow: bool, allowlist: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: shadow,
        allowlist_cidrs: allowlist,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream}"));
    cfg.http.inject_web_canaries = false;
    cfg.waf.response_dlp_enabled = true;
    cfg.waf.response_dlp_mode = mode;
    cfg.waf.response_dlp_max_bytes = 65_536;
    cfg
}

async fn start_proxy(
    cfg: HaldirConfig,
    store: Option<SqliteStore>,
) -> (SocketAddr, Arc<BanTable>, watch::Sender<bool>) {
    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg), deps).expect("bind haldir");
    let addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (addr, ban_table, tx)
}

#[tokio::test]
async fn inline_response_dlp_blocks_0day_lfi_rce_wp_config_and_persists_ban() {
    let (up_addr, up_stop) = spawn_leaky_upstream().await;
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("dlp.db")).expect("sqlite");
    let cfg = build_inline_cfg(up_addr, WafMode::Block, false, Vec::new());
    let (addr, ban_table, stop) = start_proxy(cfg, Some(store.clone())).await;

    // 1. Benign page passes untouched.
    let ok = send_http_get(addr, "/benign-shop", "198.51.100.10").await;
    assert!(ok.starts_with("HTTP/1.1 200"), "benign response blocked: {ok}");
    assert!(ok.contains("DM Luxury Catalogo"));

    // 2. Large clean response (> 64 KiB) streams intact without truncation.
    let large = send_http_get(addr, "/large-clean", "198.51.100.10").await;
    assert!(large.starts_with("HTTP/1.1 200"), "large clean response failed: {large}");
    assert!(large.len() > 140_000, "large clean stream truncated: {}", large.len());

    // 3. 0-day LFI leaking /etc/passwd is intercepted BEFORE leaving the server.
    let lfi = send_http_get(addr, "/0day-lfi", "198.51.100.50").await;
    assert!(lfi.starts_with("HTTP/1.1 502"), "expected 502 DLP block, got: {lfi}");
    assert!(!lfi.contains("root:x:0:0:"), "leaked /etc/passwd reached client!");
    let attacker_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()),
        BanVerdict::Drop,
        "attacker IP must be banned immediately after DLP trigger"
    );

    // 4. 0-day RCE `id` output is intercepted before reaching attacker.
    let rce = send_http_get(addr, "/0day-rce-id", "198.51.100.51").await;
    assert!(rce.starts_with("HTTP/1.1 502"), "expected 502 DLP block on RCE output, got: {rce}");
    assert!(!rce.contains("www-data"), "leaked RCE `id` output reached client!");

    // 5. Oversized (>64 KiB) upstream response leaking /etc/passwd in its prefix is STILL blocked.
    let over = send_http_get(addr, "/0day-oversize-lfi", "198.51.100.52").await;
    assert!(over.starts_with("HTTP/1.1 502"), "expected 502 DLP block on oversized leak, got: {over}");
    assert!(!over.contains("root:x:0:0:"));

    // 6. wp-config.php raw PHP leak is blocked.
    let wp = send_http_get(addr, "/0day-wp-config", "198.51.100.53").await;
    assert!(wp.starts_with("HTTP/1.1 502"), "expected 502 on wp-config leak, got: {wp}");
    assert!(!wp.contains("Sup3rS3cr3t!"));

    // Verify durable persistence to SQLite WAL.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let counts = store.count_rows_async().await.expect("counts");
    assert!(counts.canary_trips >= 4, "expected >=4 DLP trips persisted, got {}", counts.canary_trips);
    assert!(counts.audit_events >= 4, "expected >=4 DLP audit rows, got {}", counts.audit_events);

    let _ = stop.send(true);
    let _ = up_stop.send(true);
}

#[tokio::test]
async fn inline_response_dlp_detect_mode_and_allowlist_preserve_response() {
    let (up_addr, up_stop) = spawn_leaky_upstream().await;

    // Detect mode forwards response untouched and does NOT ban.
    let detect_cfg = build_inline_cfg(up_addr, WafMode::Detect, false, Vec::new());
    let (detect_addr, detect_bans, detect_stop) = start_proxy(detect_cfg, None).await;
    let resp = send_http_get(detect_addr, "/0day-lfi", "198.51.100.60").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "detect mode must forward intact: {resp}");
    assert!(resp.contains("root:x:0:0:"));
    assert_eq!(
        detect_bans.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 60))), None, now_ms()),
        BanVerdict::Allow
    );
    let _ = detect_stop.send(true);

    // Allowlisted IP bypasses even in Block mode.
    let allow_cfg = build_inline_cfg(
        up_addr,
        WafMode::Block,
        false,
        vec!["198.51.100.70/32".parse::<IpNet>().expect("cidr")],
    );
    let (allow_addr, allow_bans, allow_stop) = start_proxy(allow_cfg, None).await;
    let resp = send_http_get(allow_addr, "/0day-lfi", "198.51.100.70").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "allowlisted IP must bypass DLP: {resp}");
    assert!(resp.contains("root:x:0:0:"));
    assert_eq!(
        allow_bans.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 70))), None, now_ms()),
        BanVerdict::Allow
    );
    let _ = allow_stop.send(true);
    let _ = up_stop.send(true);
}
