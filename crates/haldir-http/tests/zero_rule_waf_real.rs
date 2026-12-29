use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::{any, get};
use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, HaldirConfig, KeyRing, WafMode,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x33; 32];
const CANARY_SECRET: [u8; 32] = [0x5B; 32];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn base_policy(mode: DeploymentMode, allowlist: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: allowlist,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("parse trusted cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 16;
    cfg.http.tarpit_permits = 16;
    cfg
}

fn make_deps(
    allowlist: Vec<IpNet>,
    store: Option<SqliteStore>,
) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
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
    (deps, ban_table)
}

async fn spawn_echo_upstream() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_any = Arc::clone(&hits);
    let hits_root = Arc::clone(&hits);
    let app = Router::new()
        .route(
            "/{*path}",
            any(move |body: Bytes| {
                let h = Arc::clone(&hits_any);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    if body.is_empty() {
                        (StatusCode::OK, Bytes::from_static(b"real-upstream-ok"))
                    } else {
                        (StatusCode::OK, body)
                    }
                }
            }),
        )
        .route(
            "/",
            get(move || {
                let h = Arc::clone(&hits_root);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Bytes::from_static(b"real-upstream-ok"))
                }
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
    (addr, hits, tx)
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect raw tcp");
    stream
        .write_all(raw_req.as_bytes())
        .await
        .expect("write raw http");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .expect("raw http read timeout");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn waf_disabled_by_default_passes_payloads_through() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    assert!(!policy.waf.enabled, "WAF must be strictly opt-in by default");

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. SQLi in query string passes untouched when WAF is disabled.
    let sqli_resp = client
        .get(format!("http://{local_addr}/api/login?user=%27+OR+%271%27=%271"))
        .header("X-Forwarded-For", "198.51.100.1")
        .send()
        .await
        .expect("send sqli");
    assert_eq!(sqli_resp.status(), StatusCode::OK);
    assert_eq!(sqli_resp.text().await.expect("body"), "real-upstream-ok");

    // 2. XSS in form-urlencoded POST passes untouched.
    let xss_body = "comment=%3Cscript%3Ealert(1)%3C/script%3E";
    let xss_resp = client
        .post(format!("http://{local_addr}/api/comment"))
        .header("X-Forwarded-For", "198.51.100.2")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(xss_body)
        .send()
        .await
        .expect("send xss");
    assert_eq!(xss_resp.status(), StatusCode::OK);
    assert_eq!(xss_resp.text().await.expect("body"), xss_body);

    // 3. Shell injection in JSON POST passes untouched.
    let shell_body = r#"{"cmd":"status; whoami"}"#;
    let shell_resp = client
        .post(format!("http://{local_addr}/api/run"))
        .header("X-Forwarded-For", "198.51.100.3")
        .header("Content-Type", "application/json")
        .body(shell_body)
        .send()
        .await
        .expect("send shell");
    assert_eq!(shell_resp.status(), StatusCode::OK);
    assert_eq!(shell_resp.text().await.expect("body"), shell_body);

    assert_eq!(hits.load(Ordering::SeqCst), 3);
    for ip in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        assert_eq!(
            ban_table.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Allow
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_waf_tarpit_traps_sqli_xss_shell_in_query_and_post_bodies() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("waf_tarpit.db")).expect("open sqlite");
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;

    let (deps, ban_table) = make_deps(Vec::new(), Some(store.clone()));
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. Obfuscated SQLi in query string -> tarpit.
    let sqli_resp = client
        .get(format!(
            "http://{local_addr}/api/items?id=1%27%2F*%2150000UNION*%2F%2F**%2FSELECT%2F**%2F1,2--"
        ))
        .header("X-Forwarded-For", "198.51.100.11")
        .send()
        .await
        .expect("send obfuscated sqli");
    assert_eq!(sqli_resp.status(), StatusCode::OK);
    let sqli_body = sqli_resp.text().await.expect("sqli tarpit body");
    assert!(!sqli_body.is_empty() && !sqli_body.contains("real-upstream-ok"));

    // 2. XSS in form-urlencoded POST body -> tarpit.
    let xss_resp = client
        .post(format!("http://{local_addr}/api/profile"))
        .header("X-Forwarded-For", "198.51.100.12")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("user=eve&bio=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E")
        .send()
        .await
        .expect("send form xss");
    assert_eq!(xss_resp.status(), StatusCode::OK);
    let xss_body = xss_resp.text().await.expect("xss tarpit body");
    assert!(!xss_body.is_empty() && !xss_body.contains("real-upstream-ok"));

    // 3. Shell injection in JSON POST body -> tarpit.
    let shell_resp = client
        .post(format!("http://{local_addr}/api/deploy"))
        .header("X-Forwarded-For", "198.51.100.13")
        .header("Content-Type", "application/json")
        .body(r#"{"branch":"main; cat /etc/passwd"}"#)
        .send()
        .await
        .expect("send json shell");
    assert_eq!(shell_resp.status(), StatusCode::OK);
    let shell_body = shell_resp.text().await.expect("shell tarpit body");
    assert!(!shell_body.is_empty() && !shell_body.contains("real-upstream-ok"));

    assert_eq!(hits.load(Ordering::SeqCst), 0, "upstream must not be hit by WAF-trapped attacks");

    // 4. Subsequent clean requests from each attacker IP are immediately routed to tarpit.
    for ip in ["198.51.100.11", "198.51.100.12", "198.51.100.13"] {
        assert_eq!(
            ban_table.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Tarpit
        );
        let followup = client
            .get(format!("http://{local_addr}/api/health"))
            .header("X-Forwarded-For", ip)
            .send()
            .await
            .expect("followup clean request");
        assert_eq!(followup.status(), StatusCode::OK);
        let body = followup.text().await.expect("followup body");
        assert!(!body.is_empty() && !body.contains("real-upstream-ok"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 5. Async SQLite persistence records durable TarpitIp outbox commands.
    let mut persisted_count = 0usize;
    for _ in 0..20 {
        let pending = store
            .claim_pending_outbox_async(now_ms() + 1_000, 16)
            .await
            .expect("claim outbox");
        persisted_count += pending
            .iter()
            .filter(|r| matches!(r.action, EnforcementAction::TarpitIp { .. }))
            .count();
        if persisted_count >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(persisted_count >= 3, "expected >=3 persisted TarpitIp outbox rows, got {persisted_count}");

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn inline_waf_block_returns_403_and_closes_connection() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    // Send raw HTTP/1.1 keep-alive request with SQLi payload and verify 403 + Connection: close.
    let raw_attack = "GET /api/login?id=1%27+OR+%271%27=%271 HTTP/1.1\r\n\
                      Host: localhost\r\n\
                      X-Forwarded-For: 198.51.100.21\r\n\
                      Connection: keep-alive\r\n\r\n";
    let raw_resp = send_raw_http(local_addr, raw_attack).await;
    assert!(raw_resp.starts_with("HTTP/1.1 403"), "expected 403, got: {raw_resp}");
    assert!(
        raw_resp.to_ascii_lowercase().contains("connection: close"),
        "expected connection: close header, got: {raw_resp}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.21".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // Subsequent clean request from the same IP is also blocked with 403 + Connection: close.
    let raw_clean = "GET /api/health HTTP/1.1\r\n\
                     Host: localhost\r\n\
                     X-Forwarded-For: 198.51.100.21\r\n\
                     Connection: keep-alive\r\n\r\n";
    let followup_resp = send_raw_http(local_addr, raw_clean).await;
    assert!(followup_resp.starts_with("HTTP/1.1 403"), "expected 403 followup, got: {followup_resp}");
    assert!(followup_resp.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_waf_detect_and_shadow_preserve_small_and_large_post_bodies() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut detect_policy = base_policy(DeploymentMode::Inline, Vec::new());
    detect_policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    detect_policy.waf.enabled = true;
    detect_policy.waf.mode = WafMode::Detect;
    detect_policy.waf.inspect_post_body_bytes = 8192;

    let mut shadow_policy = detect_policy.clone();
    shadow_policy.waf.mode = WafMode::Block;
    shadow_policy.shadow_mode = true;

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(detect_policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let reload = server.reload_handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // Build deterministic 24 KiB (> 16 KiB and > 8192 inspect cap) multi-chunk JSON body.
    let mut large_payload = Vec::with_capacity(24 * 1024);
    large_payload.extend_from_slice(br#"{"note":"benign-chunk-stream","data":""#);
    while large_payload.len() < 24 * 1024 - 2 {
        large_payload.extend_from_slice(b"0123456789abcdef_stream_payload_");
    }
    large_payload.truncate(24 * 1024 - 2);
    large_payload.extend_from_slice(br#""}"#);
    let expected_sha = sha256_hex(&large_payload);
    assert!(large_payload.len() > 16 * 1024);

    // --- Mode 1: WafMode::Detect ---
    let small_sqli = br#"{"q":"' OR '1'='1"}"#.to_vec();
    let r1 = client
        .post(format!("http://{local_addr}/api/search"))
        .header("X-Forwarded-For", "198.51.100.31")
        .header("Content-Type", "application/json")
        .body(small_sqli.clone())
        .send()
        .await
        .expect("detect small post");
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.bytes().await.expect("r1 bytes").as_ref(), small_sqli.as_slice());

    let chunks_detect: Vec<Result<Bytes, std::io::Error>> = large_payload
        .chunks(3000)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let r2 = client
        .post(format!("http://{local_addr}/api/upload-json"))
        .header("X-Forwarded-For", "198.51.100.31")
        .header("Content-Type", "application/json")
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(chunks_detect)))
        .send()
        .await
        .expect("detect large post");
    assert_eq!(r2.status(), StatusCode::OK);
    let r2_bytes = r2.bytes().await.expect("r2 bytes");
    assert_eq!(r2_bytes.len(), large_payload.len());
    assert_eq!(sha256_hex(&r2_bytes), expected_sha);

    // --- Mode 2: shadow_mode = true with WafMode::Block ---
    let fresh_engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    reload
        .apply(shadow_policy, fresh_engine, None)
        .expect("reload shadow policy");

    let r3 = client
        .post(format!("http://{local_addr}/api/search"))
        .header("X-Forwarded-For", "198.51.100.32")
        .header("Content-Type", "application/json")
        .body(small_sqli.clone())
        .send()
        .await
        .expect("shadow small post");
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.bytes().await.expect("r3 bytes").as_ref(), small_sqli.as_slice());

    let chunks_shadow: Vec<Result<Bytes, std::io::Error>> = large_payload
        .chunks(2500)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let r4 = client
        .post(format!("http://{local_addr}/api/upload-json"))
        .header("X-Forwarded-For", "198.51.100.32")
        .header("Content-Type", "application/json")
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(chunks_shadow)))
        .send()
        .await
        .expect("shadow large post");
    assert_eq!(r4.status(), StatusCode::OK);
    let r4_bytes = r4.bytes().await.expect("r4 bytes");
    assert_eq!(r4_bytes.len(), large_payload.len());
    assert_eq!(sha256_hex(&r4_bytes), expected_sha);

    assert_eq!(hits.load(Ordering::SeqCst), 4);
    for ip in ["198.51.100.31", "198.51.100.32"] {
        assert_eq!(
            ban_table.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Allow
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_waf_exclude_paths_and_traversal_defense() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    policy.waf.exclude_paths = vec!["/api/editor".to_owned()];

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. Excluded path /api/editor/save allows HTML payload through untouched.
    let editor_html = "<script>alert('preview')</script>";
    let ok_resp = client
        .post(format!("http://{local_addr}/api/editor/save"))
        .header("X-Forwarded-For", "198.51.100.40")
        .header("Content-Type", "text/html")
        .body(editor_html)
        .send()
        .await
        .expect("send excluded editor html");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(ok_resp.text().await.expect("editor body"), editor_html);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.40".parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // 2. Raw wire dot-segment traversal /api/editor/../login?u=' OR '1'='1 is STILL caught!
    let raw_traversal = "GET /api/editor/../login?u=%27%20OR%20%271%27=%271 HTTP/1.1\r\n\
                         Host: localhost\r\n\
                         X-Forwarded-For: 198.51.100.41\r\n\
                         Connection: close\r\n\r\n";
    let trav_resp = send_raw_http(local_addr, raw_traversal).await;
    assert!(trav_resp.starts_with("HTTP/1.1 403"), "traversal must be blocked, got: {trav_resp}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Percent-encoded traversal /api/editor/%2e%2e/login?u=' OR '1'='1 is ALSO caught!
    let raw_enc_traversal = "GET /api/editor/%2e%2e/login?u=%27%20OR%20%271%27=%271 HTTP/1.1\r\n\
                             Host: localhost\r\n\
                             X-Forwarded-For: 198.51.100.42\r\n\
                             Connection: close\r\n\r\n";
    let enc_resp = send_raw_http(local_addr, raw_enc_traversal).await;
    assert!(enc_resp.starts_with("HTTP/1.1 403"), "encoded traversal must be blocked, got: {enc_resp}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_waf_allowlist_and_benign_italian_woocommerce_zero_fp() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;
    let allowlist: Vec<IpNet> = vec!["10.50.0.0/16".parse().expect("allowlist cidr")];

    let mut policy = base_policy(DeploymentMode::Inline, allowlist.clone());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;

    let (deps, ban_table) = make_deps(allowlist, None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. Allowlisted IP bypasses WAF completely and is never banned.
    let allow_resp = client
        .get(format!("http://{local_addr}/api/admin?id=1%27+OR+%271%27=%271"))
        .header("X-Forwarded-For", "10.50.1.9")
        .send()
        .await
        .expect("allowlisted sqli");
    assert_eq!(allow_resp.status(), StatusCode::OK);
    assert_eq!(allow_resp.text().await.expect("body"), "real-upstream-ok");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("10.50.1.9".parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // 2. Realistic Italian WooCommerce checkout JSON -> 200 OK, zero FP.
    let woo_checkout =
        r#"{"billing_first_name":"D'Angelo","note":"3 < 5 pezzi, consegna dell'ordine"}"#;
    let checkout_resp = client
        .post(format!("http://{local_addr}/wc-api/checkout"))
        .header("X-Forwarded-For", "198.51.100.55")
        .header("Content-Type", "application/json")
        .body(woo_checkout)
        .send()
        .await
        .expect("woocommerce checkout");
    assert_eq!(checkout_resp.status(), StatusCode::OK);
    assert_eq!(checkout_resp.text().await.expect("checkout echo"), woo_checkout);

    // 3. Realistic Italian apostrophe search query -> 200 OK, zero FP.
    let search_resp = client
        .get(format!("http://{local_addr}/shop?s=Orologio+d%27oro"))
        .header("X-Forwarded-For", "198.51.100.55")
        .send()
        .await
        .expect("woocommerce search");
    assert_eq!(search_resp.status(), StatusCode::OK);
    assert_eq!(search_resp.text().await.expect("search body"), "real-upstream-ok");

    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.55".parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn forward_auth_check_waf_tarpit_block_and_adaptive_rate_limit() {
    let mut tarpit_policy = base_policy(DeploymentMode::ForwardAuth, Vec::new());
    tarpit_policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    tarpit_policy.waf.enabled = true;
    tarpit_policy.waf.mode = WafMode::Tarpit;
    tarpit_policy.waf.rate_limit_rpm = 3;

    let mut block_policy = tarpit_policy.clone();
    block_policy.waf.mode = WafMode::Block;

    let (deps, _ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(tarpit_policy), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let reload = server.reload_handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. Tarpit mode: SQLi on X-Forwarded-Uri triggers tarpit with ?tarpit_status=418.
    let sqli_check = client
        .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", "198.51.100.61")
        .header("X-Forwarded-Uri", "/api/products?id=1%27+OR+%271%27=%271")
        .send()
        .await
        .expect("check sqli tarpit");
    assert_eq!(sqli_check.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(sqli_check.headers().get("x-haldir-decision").expect("decision"), "tarpit");
    assert_eq!(sqli_check.headers().get("x-haldir-action").expect("action"), "tarpit");

    // 2. The HTTP version is the proxy's (nginx may use 1.0 for its subrequest), never the browser's.
    let raw_http10 = "GET /_haldir/check HTTP/1.0\r\n\
                      Host: localhost\r\n\
                      X-Forwarded-For: 198.51.100.62\r\n\
                      X-Forwarded-Uri: /index.html\r\n\
                      User-Agent: Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36\r\n\r\n";
    let http10_resp = send_raw_http(check_addr, raw_http10).await;
    assert!(http10_resp.starts_with("HTTP/1.0 200") || http10_resp.starts_with("HTTP/1.1 200"));
    assert!(http10_resp.to_ascii_lowercase().contains("x-haldir-decision: allow"));

    // 3. AdaptiveRateGuard burst (rate_limit_rpm = 3): first 3 pass, 4th triggers tarpit.
    for n in 1..=3 {
        let ok = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.63")
            .header("X-Forwarded-Uri", format!("/api/catalog?page={n}"))
            .send()
            .await
            .expect("within rpm");
        assert_eq!(ok.status(), StatusCode::OK, "request {n} should pass");
        assert_eq!(ok.headers().get("x-haldir-decision").expect("decision"), "allow");
    }
    let burst_4 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.63")
        .header("X-Forwarded-Uri", "/api/catalog?page=4")
        .send()
        .await
        .expect("exceed rpm");
    assert_eq!(burst_4.status(), StatusCode::FORBIDDEN);
    assert_eq!(burst_4.headers().get("x-haldir-decision").expect("decision"), "tarpit");
    assert_eq!(burst_4.headers().get("x-haldir-action").expect("action"), "tarpit");

    // 4. Block mode: XSS on X-Forwarded-Uri + AdaptiveRateGuard burst return block (403, no tarpit action).
    let fresh_engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    reload
        .apply(block_policy, fresh_engine, None)
        .expect("reload block policy");

    let xss_block = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.64")
        .header("X-Forwarded-Uri", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
        .send()
        .await
        .expect("check xss block");
    assert_eq!(xss_block.status(), StatusCode::FORBIDDEN);
    assert_eq!(xss_block.headers().get("x-haldir-decision").expect("decision"), "block");
    assert!(xss_block.headers().get("x-haldir-action").is_none());

    for n in 1..=3 {
        let ok = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.65")
            .header("X-Forwarded-Uri", format!("/api/feed?page={n}"))
            .send()
            .await
            .expect("within block rpm");
        assert_eq!(ok.status(), StatusCode::OK, "block-mode request {n} should pass");
    }
    let burst_block = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.65")
        .header("X-Forwarded-Uri", "/api/feed?page=4")
        .send()
        .await
        .expect("exceed block rpm");
    assert_eq!(burst_block.status(), StatusCode::FORBIDDEN);
    assert_eq!(burst_block.headers().get("x-haldir-decision").expect("decision"), "block");
    assert!(burst_block.headers().get("x-haldir-action").is_none());

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_waf_header_padding_cannot_blind_content_type_or_cookie() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. 75 benign X-Pad-N headers + Content-Type: application/json + Unicode-escaped XSS in JSON body.
    let mut req = client
        .post(format!("http://{local_addr}/api/profile"))
        .header("X-Forwarded-For", "198.51.100.71");
    for idx in 0..75 {
        req = req.header(format!("X-Pad-{idx}"), "1");
    }
    let resp = req
        .header("Content-Type", "application/json")
        .body(r#"{"bio":"\u003csvg/onload=alert(1)\u003e"}"#)
        .send()
        .await
        .expect("send padded json xss");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.71".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // 2. 75 benign X-Pad-N headers + SQLi in Cookie header must also be caught.
    let mut cookie_req = client
        .get(format!("http://{local_addr}/api/account"))
        .header("X-Forwarded-For", "198.51.100.72");
    for idx in 0..75 {
        cookie_req = cookie_req.header(format!("X-Pad-{idx}"), "1");
    }
    let cookie_resp = cookie_req
        .header("Cookie", "session=1'; DROP TABLE users--")
        .send()
        .await
        .expect("send padded cookie sqli");
    assert_eq!(cookie_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("198.51.100.72".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    assert_eq!(hits.load(Ordering::SeqCst), 0, "padded attacks must never reach upstream");

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn waf_adaptive_rate_guard_exempts_clean_static_assets_but_catches_attacks_and_dynamic_floods() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    policy.waf.rate_limit_rpm = 5;

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let inline_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // 1. Real shopper loading 20 WooCommerce gallery images & versioned CSS/JS via forward_auth
    //    AND 10 via inline mode MUST NEVER trip rate_limit_rpm = 5 (0% FP on real galleries).
    let shopper_ip = "198.51.100.81";
    for idx in 0..20 {
        let uri = match idx % 4 {
            0 => format!("/wp-content/uploads/2026/04/borsa-{idx}.jpg"),
            1 => format!("/wp-content/themes/store/style-{idx}.css?ver=11.3.2"),
            2 => format!("/wp-includes/js/chunk-{idx}.min.js?ver=6.7.2"),
            _ => format!("/wp-content/uploads/2026/04/thumb-{idx}.webp?w=800&q=80"),
        };
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", shopper_ip)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", &uri)
            .send()
            .await
            .expect("static check");
        assert_eq!(resp.status(), StatusCode::OK, "clean static asset #{idx} ({uri}) must never be rate-limited");
        assert_eq!(resp.headers().get("x-haldir-decision").expect("decision"), "allow");
    }
    for idx in 0..10 {
        let resp = client
            .get(format!("http://{inline_addr}/assets/gallery-{idx}.png?v=42"))
            .header("X-Forwarded-For", shopper_ip)
            .send()
            .await
            .expect("static inline");
        assert_eq!(resp.status(), StatusCode::OK, "inline static asset #{idx} must never be rate-limited");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 10);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(shopper_ip.parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // 2. Dynamic page bursts from the same shopper IP DO count and trip on request #6.
    for idx in 1..=5 {
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", shopper_ip)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", format!("/shop/product-{idx}"))
            .send()
            .await
            .expect("dynamic within rpm");
        assert_eq!(resp.status(), StatusCode::OK, "dynamic request #{idx} within rpm should pass");
    }
    let burst_dynamic = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", shopper_ip)
        .header("X-Forwarded-Method", "GET")
        .header("X-Forwarded-Uri", "/shop/product-6")
        .send()
        .await
        .expect("dynamic exceed rpm");
    assert_eq!(burst_dynamic.status(), StatusCode::FORBIDDEN);
    assert_eq!(burst_dynamic.headers().get("x-haldir-decision").expect("decision"), "block");

    // 3. PHP PATH_INFO spoof (/wp-login.php/fake.css) MUST STILL count toward rate_limit_rpm.
    let path_info_ip = "198.51.100.82";
    for idx in 1..=5 {
        let ok = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", path_info_ip)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", format!("/wp-login.php/fake-{idx}.css"))
            .send()
            .await
            .expect("path-info within rpm");
        assert_eq!(ok.status(), StatusCode::OK);
    }
    let path_info_6 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", path_info_ip)
        .header("X-Forwarded-Method", "GET")
        .header("X-Forwarded-Uri", "/wp-login.php/fake-6.css")
        .send()
        .await
        .expect("path-info exceed rpm");
    assert_eq!(path_info_6.status(), StatusCode::FORBIDDEN);

    // 4. POST to a static extension MUST STILL count toward rate_limit_rpm.
    let post_ip = "198.51.100.83";
    for idx in 1..=5 {
        let ok = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", post_ip)
            .header("X-Forwarded-Method", "POST")
            .header("X-Forwarded-Uri", format!("/wp-content/uploads/img-{idx}.jpg"))
            .send()
            .await
            .expect("post static within rpm");
        assert_eq!(ok.status(), StatusCode::OK);
    }
    let post_6 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", post_ip)
        .header("X-Forwarded-Method", "POST")
        .header("X-Forwarded-Uri", "/wp-content/uploads/img-6.jpg")
        .send()
        .await
        .expect("post static exceed rpm");
    assert_eq!(post_6.status(), StatusCode::FORBIDDEN);

    // 5. Syntactic SQLi in a static asset query string MUST STILL be caught immediately on request #1.
    let sqli_static = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.84")
        .header("X-Forwarded-Method", "GET")
        .header("X-Forwarded-Uri", "/wp-content/uploads/img.jpg?q=1%27+OR+%271%27=%271")
        .send()
        .await
        .expect("sqli static");
    assert_eq!(sqli_static.status(), StatusCode::FORBIDDEN);
    assert_eq!(sqli_static.headers().get("x-haldir-decision").expect("decision"), "block");

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

/// With a /64 there is a new address for every request.
#[tokio::test]
async fn the_rate_limit_counts_an_ipv6_client_by_its_ban_prefix() {
    for (prefix, passes) in [(Some(64), 3), (None, 8)] {
        let mut policy = base_policy(DeploymentMode::ForwardAuth, Vec::new());
        policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
        (policy.waf.enabled, policy.waf.mode, policy.waf.rate_limit_rpm) = (true, WafMode::Tarpit, 3);
        policy.enforce.ipv6_prefix_ban_len = prefix;
        let (deps, _) = make_deps(Vec::new(), None);
        let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
        let check_addr = server.check_addr().expect("check_addr");
        let (_shutdown, stopped) = watch::channel(false);
        tokio::spawn(server.serve(stopped));
        let client = reqwest::Client::new();
        let passed = async |ip: String| {
            let check = client.get(format!("http://{check_addr}/_haldir/check")).header("X-Forwarded-For", ip).header("X-Forwarded-Uri", "/api/catalog");
            usize::from(check.send().await.expect("check").status() == StatusCode::OK)
        };
        let (mut one_network, mut others) = (0, 0);
        for host in 1..=8 {
            one_network += passed(format!("2001:db8:cafe:1::{host}")).await;
            others += passed(format!("2001:db8:cafe:{}::1", 1 + host)).await + passed(format!("198.51.100.{host}")).await;
        }
        assert_eq!((one_network, others), (passes, 16), "{prefix:?}");
    }
}

#[tokio::test]
async fn forward_auth_script_probe_flood_catches_random_php_and_ipv6_rotation_with_zero_fp() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth, Vec::new());
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.exploit_traps = true;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    policy.waf.script_probe_threshold = 6;
    policy.enforce.ipv6_prefix_ban_len = Some(64);

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();

    // 1. Structural W^X, path-stutter, quarantine & hex webshells trap immediately on hit #1.
    for (idx, path) in [
        "/wp-content/uploads/2026/01/index.php",
        "/cache/cache/cache/cache/cache.php",
        "/wp-content/plugins/apikey/apikey.php.suspected",
        "/wp-admin/0x0.php",
    ]
    .iter()
    .enumerate()
    {
        let ip = format!("198.51.100.{}", 110 + idx);
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
            .header("X-Forwarded-For", &ip)
            .header("X-Forwarded-Uri", *path)
            .send()
            .await
            .expect("structural probe");
        assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT, "hit #1 must trap {path}");
    }

    // 2. Random-name webshell scanner (6 distinct .php files) trips ScriptProbeFlood on #6.
    let scanner = "198.51.100.120";
    for path in ["/po55.php", "/pu9.php", "/gck.php", "/tiakmlo.php", "/filefuns.php"] {
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
            .header("X-Forwarded-For", scanner)
            .header("X-Forwarded-Uri", path)
            .send()
            .await
            .expect("probe 1..5");
        assert_eq!(resp.status(), StatusCode::OK, "probe {path} before threshold should pass");
    }
    let hit6 = client
        .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", scanner)
        .header("X-Forwarded-Uri", "/moddofuns.php")
        .send()
        .await
        .expect("probe 6");
    assert_eq!(hit6.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(hit6.headers().get("x-haldir-decision").expect("decision"), "tarpit");
    assert_eq!(
        ban_table.check(&ActorKey::Ip(scanner.parse().expect("ip")), None, now_ms()),
        BanVerdict::Tarpit
    );

    // 3. Authenticated WP admin + core WP scripts NEVER trip ScriptProbeFlood (0% FP).
    let admin = "198.51.100.121";
    for idx in 1..=8 {
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
            .header("X-Forwarded-For", admin)
            .header("Cookie", "wordpress_logged_in_deadbeef=admin")
            .header("X-Forwarded-Uri", format!("/wp-admin/custom-tool-{idx}.php"))
            .send()
            .await
            .expect("wp admin");
        assert_eq!(resp.status(), StatusCode::OK, "authenticated WP admin #{idx} must pass");
    }
    for core_path in [
        "/index.php",
        "/wp-login.php",
        "/wp-cron.php",
        "/wp-admin/admin-ajax.php",
        "/wp-admin/edit.php",
        "/wp-admin/post.php",
        "/wp-admin/upload.php",
    ] {
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
            .header("X-Forwarded-For", "198.51.100.122")
            .header("X-Forwarded-Uri", core_path)
            .send()
            .await
            .expect("core wp");
        assert_eq!(resp.status(), StatusCode::OK, "core script {core_path} must pass");
    }

    // 4. IPv6 /64 privacy-address rotation across 6 distinct /128s trips on #6 & traps ::7!
    for idx in 1..=6u16 {
        let v6 = format!("2001:db8:cafe:babe::{idx}");
        let resp = client
            .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
            .header("X-Forwarded-For", &v6)
            .header("X-Forwarded-Uri", format!("/rand_{idx}.php"))
            .send()
            .await
            .expect("ipv6 probe");
        if idx < 6 {
            assert_eq!(resp.status(), StatusCode::OK);
        } else {
            assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT, "6th /64 IPv6 probe must trap");
        }
    }
    let v6_fresh = client
        .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", "2001:db8:cafe:babe::99")
        .header("X-Forwarded-Uri", "/")
        .send()
        .await
        .expect("ipv6 fresh");
    assert_eq!(v6_fresh.status(), StatusCode::IM_A_TEAPOT, "sibling /64 address must be tarpitted");

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn inline_not_found_probe_flood_catches_404_backup_scanners_with_zero_fp() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new().fallback(move |uri: axum::http::Uri| {
        let h = Arc::clone(&hits_clone);
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            if matches!(uri.path(), "/" | "/legit-app.php" | "/export.zip") {
                (StatusCode::OK, "real-upstream-ok")
            } else {
                (StatusCode::NOT_FOUND, "not found")
            }
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind 404 upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let (up_tx, mut up_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = up_rx.changed().await;
            })
            .await;
    });

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    policy.waf.script_probe_threshold = 6;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 2;

    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind inline");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();

    // 1. Real shopper hitting 8 broken product slugs + real 200 OK .zip/.php NEVER triggers 404 flood.
    let shopper = "198.51.100.130";
    for idx in 1..=8 {
        let r = client
            .get(format!("http://{local_addr}/prodotto/discontinued-{idx}/"))
            .header("X-Forwarded-For", shopper)
            .send()
            .await
            .expect("broken slug");
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
    let ok_zip = client
        .get(format!("http://{local_addr}/export.zip"))
        .header("X-Forwarded-For", shopper)
        .send()
        .await
        .expect("real zip");
    assert_eq!(ok_zip.status(), StatusCode::OK);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(shopper.parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // 2. Scanner probing 6 distinct missing backup/config/archive files trips NotFoundProbeFlood on #6.
    let scanner = "198.51.100.131";
    for p in ["/db1.zip", "/db2.tar", "/db3.bak", "/db4.old", "/db5.ini"] {
        let r = client
            .get(format!("http://{local_addr}{p}"))
            .header("X-Forwarded-For", scanner)
            .send()
            .await
            .expect("404 probe 1..5");
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "probe {p} before threshold should return 404");
    }
    let probe6 = client
        .get(format!("http://{local_addr}/db6.conf"))
        .header("X-Forwarded-For", scanner)
        .send()
        .await
        .expect("404 probe 6");
    assert_eq!(probe6.status(), StatusCode::OK, "6th 404 probe must switch to tarpit");
    let body6 = probe6.text().await.expect("tarpit body");
    assert!(!body6.contains("not found") && !body6.contains("real-upstream-ok"));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(scanner.parse().expect("ip")), None, now_ms()),
        BanVerdict::Tarpit
    );

    let hits_before_followup = hits.load(Ordering::SeqCst);
    let followup = client
        .get(format!("http://{local_addr}/"))
        .header("X-Forwarded-For", scanner)
        .send()
        .await
        .expect("followup");
    assert_eq!(followup.status(), StatusCode::OK);
    assert!(!followup.text().await.expect("followup body").contains("real-upstream-ok"));
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_followup, "banned scanner must never hit upstream again");

    let _ = shutdown_tx.send(true);
    let _ = up_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

async fn check_status(
    client: &reqwest::Client, check_addr: SocketAddr, ip: &str, uri: &str,
) -> StatusCode {
    client
        .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", ip)
        .header("X-Forwarded-Uri", uri)
        .send()
        .await
        .expect("forward_auth check")
        .status()
}

fn secret_file_policy() -> HaldirConfig {
    let mut policy =
        base_policy(DeploymentMode::ForwardAuth, vec!["198.51.100.200/32".parse().expect("cidr")]);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.exploit_traps = true;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    policy.waf.script_probe_threshold = 6;
    policy.waf.exclude_paths = vec!["/files".to_owned()];
    policy
}

#[tokio::test]
async fn forward_auth_secret_files_trap_once_and_ambiguous_files_need_six_distinct_probes() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open store");
    let policy = secret_file_policy();
    let (deps, ban_table) = make_deps(policy.allowlist_cidrs.clone(), Some(store.clone()));
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();

    // 1. Conclusive files contain a fresh visitor on the first request, unless allowlisted.
    for (idx, path) in
        ["/api/.env", "/.env.aws", "/public/sftp-config.json", "/.idea/deployment.xml", "/backup.zip"]
            .iter()
            .enumerate()
    {
        let ip = format!("198.51.100.{}", 10 + idx);
        assert_eq!(check_status(&client, check_addr, &ip, path).await, StatusCode::IM_A_TEAPOT, "{path}");
        assert_eq!(check_status(&client, check_addr, "198.51.100.200", path).await, StatusCode::OK);
    }
    let mut audits = Vec::new();
    for _ in 0..100 {
        audits = store.list_audit_events_async(50).await.expect("audits");
        if audits.len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(audits.len() >= 5, "expected 5 persisted trips, got {}", audits.len());
    assert!(audits.iter().all(|a| a.reason == "exploit_trap:secret_file_probe"), "{audits:?}");

    // 2. Ambiguous files pass until the sixth distinct one; repeats do not add up.
    let scanner = "198.51.100.30";
    for path in ["/.env.example", "/.gitignore", "/.gitignore", "/www.zip", "/.htaccess", "/app.bak"] {
        assert_eq!(check_status(&client, check_addr, scanner, path).await, StatusCode::OK, "{path}");
    }
    assert_eq!(
        check_status(&client, check_addr, scanner, "/.DS_Store").await,
        StatusCode::IM_A_TEAPOT
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(scanner.parse().expect("ip")), None, now_ms()),
        BanVerdict::Tarpit
    );

    // 3. Allowlisted visitors, excluded prefixes and ordinary downloads never add up.
    for idx in 0..8 {
        for (ip, path) in [
            ("198.51.100.200", format!("/old-{idx}.bak")),
            ("198.51.100.31", format!("/files/old-{idx}.bak")),
            ("198.51.100.32", format!("/downloads/backup-guide-{idx}.zip")),
            ("198.51.100.33", format!("/.well-known/acme-challenge/tok{idx}")),
        ] {
            assert_eq!(check_status(&client, check_addr, ip, &path).await, StatusCode::OK, "{path}");
        }
    }

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn forward_auth_first_request_verdicts_match_the_vm_end_to_end_lists() {
    let (deps, _ban_table) = make_deps(Vec::new(), None);
    let server =
        HaldirHttpServer::bind(HttpServerConfig::new(secret_file_policy()), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();

    let trapped = [
        "/.env", "/api/.env", "/backend/.env", "/httpdocs/.env", "/.env.aws", "/sftp-config.json",
        "/public/sftp-config.json", "/.vscode/sftp.json", "/.ftpconfig", "/.npmrc", "/.git/HEAD",
        "/.env.production",
    ];
    let allowed = [
        "/", "/shop/", "/cart/", "/checkout/", "/my-account/", "/blog/how-to-backup-your-photos/",
        "/downloads/backup-guide.zip", "/files/catalogue.zip", "/docs/environment/",
        "/.well-known/openid-configuration", "/.well-known/apple-app-site-association",
        "/robots.txt", "/sitemap.xml", "/assets/app.js.map", "/wp-json/wp/v2/posts?page=2",
        "/?s=env+jacket",
    ];
    let expected = trapped
        .iter()
        .map(|p| (*p, StatusCode::IM_A_TEAPOT))
        .chain(allowed.iter().map(|p| (*p, StatusCode::OK)));
    for (idx, (path, status)) in expected.enumerate() {
        let ip = format!("203.0.113.{}", idx + 1);
        assert_eq!(check_status(&client, check_addr, &ip, path).await, status, "{path}");
    }

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn shadow_mode_never_contains_secret_file_probes() {
    let mut policy = secret_file_policy();
    policy.shadow_mode = true;
    let (deps, ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();

    let visitor = "198.51.100.40";
    for path in [
        "/.env", "/api/.env", "/backup.zip", "/.gitignore", "/.htaccess", "/.DS_Store", "/a.bak",
        "/b.bak", "/c.bak", "/d.bak", "/e.bak",
    ] {
        assert_eq!(check_status(&client, check_addr, visitor, path).await, StatusCode::OK, "{path}");
    }
    assert_eq!(
        ban_table.check(&ActorKey::Ip(visitor.parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

/// WordPress in `/blog`, as a site of a network, or by Bedrock in `/wp`.
#[tokio::test]
async fn an_editor_of_a_wordpress_below_a_directory_is_no_scanner() {
    let (deps, _ban_table) = make_deps(Vec::new(), None);
    let server =
        HaldirHttpServer::bind(HttpServerConfig::new(secret_file_policy()), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));
    let client = reqwest::Client::new();
    let last_status = |ip: &'static str, cookie: &'static str, paths: Vec<String>| {
        let client = client.clone();
        async move {
            let mut last = StatusCode::OK;
            for path in paths {
                last = client
                    .get(format!("http://{check_addr}/_haldir/check?tarpit_status=418"))
                    .header("X-Forwarded-For", ip)
                    .header("X-Forwarded-Uri", path)
                    .header("Cookie", cookie)
                    .send()
                    .await
                    .expect("forward_auth check")
                    .status();
            }
            last
        }
    };
    let below = |dir: &str| {
        [
            "wp-login.php", "wp-admin/load-styles.php", "wp-admin/load-scripts.php", "wp-admin/admin-ajax.php",
            "wp-admin/edit.php", "wp-admin/post-new.php", "wp-admin/post.php", "wp-cron.php", "index.php",
        ].map(|script| format!("{dir}/{script}")).to_vec()
    };
    const SIGNED_IN: &str = "wordpress_logged_in_x=1";
    assert_eq!(last_status("198.51.100.50", SIGNED_IN, below("/blog")).await, StatusCode::OK);
    assert_eq!(last_status("198.51.100.51", "a=1", below("/wp")).await, StatusCode::OK);
    let plugin_pages = (0..8).map(|n| format!("/blog/wp-admin/network/tool-{n}.php")).collect();
    assert_eq!(last_status("198.51.100.52", SIGNED_IN, plugin_pages).await, StatusCode::OK);

    // Whoever looks for scripts gets no further by naming WordPress around them.
    for (ip, cookie, pattern) in [
        ("198.51.100.60", "a=1", "/dir#/wp-login.php"),
        ("198.51.100.61", "a=1", "/dir#/wp-admin/edit.php"),
        ("198.51.100.62", SIGNED_IN, "/dir#/wp-admin/edit.php"),
        ("198.51.100.63", SIGNED_IN, "/shell#.php/wp-admin/edit.php"),
        ("198.51.100.64", SIGNED_IN, "/shell#.php/wp-login.php"),
        ("198.51.100.65", SIGNED_IN, "/blog/shell#.php"),
        ("198.51.100.66", SIGNED_IN, "/blog/wp-admin/../shell#.php"),
        ("198.51.100.67", "a=1", "/blog/wp-admin/shell#.php"),
        ("198.51.100.68", SIGNED_IN, "/blog/wp-admin#/shell.php"),
        ("198.51.100.69", SIGNED_IN, "/blog/x#-wp-login.php"),
    ] {
        let paths = (0..6).map(|n| pattern.replace('#', &n.to_string())).collect();
        assert_eq!(last_status(ip, cookie, paths).await, StatusCode::IM_A_TEAPOT, "{pattern}");
    }

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

/// Sends the head of a request and each of `parts` after a pause.
async fn send_in_parts(addr: SocketAddr, head: &str, parts: &[&[u8]]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(head.as_bytes()).await.expect("write head");
    for part in parts {
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Refused requests end the connection.
        if stream.write_all(part).await.is_err() { break; }
    }
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).into_owned()
}

/// Many apps parse JSON whatever the label says. A file under the same label goes through, whole.
#[tokio::test]
async fn inline_waf_reads_json_under_the_label_of_a_picture_and_lets_pictures_pass() {
    let (upstream_addr, hits, upstream_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    let (deps, _ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let head = |ip: &str, label: &str, len: usize| {
        format!("POST /api/login HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {ip}\r\nContent-Type: {label}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
    };
    let attack: &[u8] = br#"{"user":"\u0027 or 1=1-- ","pass":"x"}"#;
    let (first, rest) = attack.split_at(5);
    for (n, (label, parts)) in [
        ("image/png", vec![attack]),
        ("application/octet-stream", vec![attack]),
        // Neither blanks in front nor small parts decide too early.
        ("image/png", vec![b" \r\n".as_slice(), b"\n", first, rest]),
    ].into_iter().enumerate() {
        let len = parts.iter().map(|part| part.len()).sum();
        let answer = send_in_parts(addr, &head(&format!("198.51.100.{}", 61 + n), label, len), &parts).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{label} {parts:?}: {answer}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // A picture, one that begins like JSON, text, and one that is larger than what is inspected.
    let client = reqwest::Client::new();
    let noise = |start: &[u8], len: usize| {
        let mut data = start.to_vec();
        data.extend((0..len).map(|i| (i * 7 + i / 251) as u8));
        data
    };
    let uploads = [noise(b"\x89PNG\r\n\x1a\n", 200_000), noise(b"{", 200_000), noise(b"[\x00\x01", 20), noise(b"", 100_000), b"' or 1=1-- ".to_vec(), br#"{"name":"L'Aquila"}"#.to_vec(), b"   ".to_vec()];
    for upload in &uploads {
        let answer = client.post(format!("http://{addr}/api/upload")).header("X-Forwarded-For", "198.51.100.70").header("Content-Type", "image/png")
            .body(upload.clone()).send().await.expect("upload");
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(answer.bytes().await.expect("echo") == upload.as_slice(), "{} bytes changed", upload.len());
    }
    let empty = client.post(format!("http://{addr}/api/upload")).header("X-Forwarded-For", "198.51.100.70").header("Content-Type", "image/png")
        .send().await.expect("no body");
    assert_eq!(empty.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), uploads.len() + 1);

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

/// A picture is passed on with its first byte, however slowly the rest comes.
#[tokio::test]
async fn inline_waf_does_not_hold_back_a_slow_picture() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = upstream.local_addr().expect("addr");
    let mut policy = base_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    let (deps, _ban_table) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let mut client = TcpStream::connect(addr).await.expect("connect");
    let head = "PUT /files/a.png HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 198.51.100.71\r\nContent-Type: image/png\r\nContent-Length: 100000\r\n\r\n";
    client.write_all(&[head.as_bytes(), b"\x89PNG\r\n\x1a\n"].concat()).await.expect("write");
    // Nothing more is sent, and the app has the first bytes all the same.
    let (mut app, _) = tokio::time::timeout(Duration::from_secs(2), upstream.accept()).await.expect("in time").expect("accept");
    let mut got = Vec::new();
    while !got.windows(8).any(|w| w == b"\x89PNG\r\n\x1a\n") {
        let read = tokio::time::timeout(Duration::from_secs(2), app.read_buf(&mut got)).await.expect("in time").expect("read");
        assert!(read > 0, "the app got only {got:?}");
    }
    drop((client, app));
    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}
