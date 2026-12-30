use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_TYPE, LINK};
use axum::routing::get;
use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, MazeTemplate,
    PassiveOnlySanitizer, derive_stealth_bait_prefix, stealth_json_names, stealth_link_rel,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::stealth_bait::{MAX_INLINE_JSON_CANARY_BYTES, mint_polymorphic_bait};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use ipnet::IpNet;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x63; 32];
const CANARY_SECRET: [u8; 32] = [0x9D; 32];

const FORBIDDEN_FINGERPRINTS: [&str; 6] = [
    "haldir",
    "x-api-schema-ref",
    "x-request-trace",
    "/_internal/audit/",
    "automated audit",
    "telemetry schema",
];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn base_policy(mode: DeploymentMode) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("trusted cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 32;
    cfg.http.tarpit_permits = 16;
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    cfg.http.maze_template = MazeTemplate::Wordpress;
    cfg.llm.enabled = false;
    cfg
}

fn test_deps() -> (HttpDeps, Arc<BanTable>, CanaryEngine) {
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine.clone()),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    (deps, ban_table, engine)
}

async fn spawn_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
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

async fn spawn_haldir(
    mut cfg: HttpServerConfig,
    deps: HttpDeps,
) -> (SocketAddr, SocketAddr, Option<SocketAddr>, watch::Sender<bool>) {
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let local = server.local_addr();
    let admin = server.admin_addr();
    let check = server.check_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (local, admin, check, tx)
}

fn assert_zero_fingerprints(surface: &str, headers: &reqwest::header::HeaderMap, body: &str) {
    for (name, val) in headers {
        let name_l = name.as_str().to_ascii_lowercase();
        let val_l = val.to_str().unwrap_or("").to_ascii_lowercase();
        for fp in FORBIDDEN_FINGERPRINTS {
            assert!(
                !name_l.contains(fp),
                "{surface}: header name `{name}` leaked fingerprint `{fp}`"
            );
            assert!(
                !val_l.contains(fp),
                "{surface}: header `{name}: {val_l}` leaked fingerprint `{fp}`"
            );
        }
    }
    let body_l = body.to_ascii_lowercase();
    for fp in FORBIDDEN_FINGERPRINTS {
        assert!(
            !body_l.contains(fp),
            "{surface}: body leaked fingerprint `{fp}`:\n{body}"
        );
    }
}

/// Whether an answer is a page of the WordPress that the maze plays.
fn is_wordpress(body: &str) -> bool { body.contains("content=\"WordPress ") || body.contains("/wp-") || body.contains("\"wp-") }

/// Where the bait link of this node leads.
fn bait_path(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let end = format!(">; rel=\"{}\"", stealth_link_rel(&NODE_SECRET));
    headers.get_all("link").iter().find_map(|v| {
        let s = v.to_str().ok()?.trim();
        Some(s.strip_prefix('<')?.strip_suffix(end.as_str())?.to_owned())
    })
}

#[tokio::test]
async fn test_zero_fingerprints_across_all_surfaces_and_forward_auth_check() {
    let upstream = Router::new()
        .route("/shop", get(|| async {
            (StatusCode::OK, [(CONTENT_TYPE, "text/html; charset=utf-8")], "<html><body><h1>Shop</h1></body></html>")
        }))
        .route("/api/catalog", get(|| async {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], r#"{"items":["widget"]}"#)
        }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let mut inline_policy = base_policy(DeploymentMode::Inline);
    inline_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    inline_policy.http.inject_web_canaries = true;
    inline_policy.http.inject_json_canaries = true;
    let (deps, _, _) = test_deps();
    let (proxy_addr, _admin, _check, shut_inline) =
        spawn_haldir(HttpServerConfig::new(inline_policy), deps).await;

    let mut fa_policy = base_policy(DeploymentMode::ForwardAuth);
    fa_policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    fa_policy.http.inject_web_canaries = true;
    let (fa_deps, _, _) = test_deps();
    let (standalone_addr, _fa_admin, check_addr, shut_fa) =
        spawn_haldir(HttpServerConfig::new(fa_policy), fa_deps).await;
    let check_addr = check_addr.expect("check_addr");

    let client = reqwest::Client::new();
    let expected_prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));

    // 1. Inline HTML, JSON, robots.txt, sitemap.xml, agent.json, llms.txt
    for (label, path) in [
        ("inline HTML /shop", "/shop"),
        ("inline JSON /api/catalog", "/api/catalog"),
        ("inline robots.txt", "/robots.txt"),
        ("inline sitemap.xml", "/sitemap.xml"),
        ("inline agent.json", "/.well-known/agent.json"),
        ("inline llms.txt", "/llms.txt"),
    ] {
        let resp = client
            .get(format!("http://{proxy_addr}{path}"))
            .header("X-Forwarded-For", "198.51.100.10")
            .send()
            .await
            .expect(label);
        assert_eq!(resp.status(), StatusCode::OK, "{label}");
        let hdrs = resp.headers().clone();
        let body = resp.text().await.expect("body");
        assert_zero_fingerprints(label, &hdrs, &body);
        PassiveOnlySanitizer::sanitize(&body, &format!("http://{proxy_addr}")).expect("passive surface");
        assert!(body.contains(&expected_prefix), "{label} missing stealth prefix: {body}");
    }

    // 2. Standalone landing page GET /
    let root_resp = client
        .get(format!("http://{standalone_addr}/"))
        .header("X-Forwarded-For", "198.51.100.10")
        .send()
        .await
        .expect("standalone /");
    assert_eq!(root_resp.status(), StatusCode::OK);
    let root_hdrs = root_resp.headers().clone();
    let root_body = root_resp.text().await.expect("root body");
    assert_zero_fingerprints("standalone /", &root_hdrs, &root_body);
    assert!(bait_path(&root_hdrs).is_some_and(|p| p.starts_with(&expected_prefix)));
    assert!(root_hdrs.contains_key("x-request-id"));

    // 3. ForwardAuth /_haldir/check headers (check Link + X-Request-Id; only internal x-haldir-decision is control-plane).
    let check_resp = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.10")
        .header("X-Original-URI", "/shop")
        .send()
        .await
        .expect("forward_auth check");
    assert_eq!(check_resp.status(), StatusCode::OK);
    assert!(!check_resp.headers().contains_key("x-api-schema-ref"));
    assert!(!check_resp.headers().contains_key("x-request-trace"));
    let check_path =
        bait_path(check_resp.headers()).expect("the bait link on check");
    assert!(check_path.starts_with(&expected_prefix));
    assert!(!check_path.contains("/_internal/audit/"));
    let req_id = check_resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id on check");
    assert!(!req_id.is_empty() && !check_path.contains(req_id), "the number of a request says nothing about the bait: {req_id} {check_path}");

    let _ = shut_inline.send(true);
    let _ = shut_fa.send(true);
    let _ = up_tx.send(true);
}

#[tokio::test]
async fn test_polymorphic_path_and_time_buckets_both_trip_and_trap() {
    let upstream = Router::new()
        .route("/shop", get(|| async {
            (StatusCode::OK, [(CONTENT_TYPE, "text/html; charset=utf-8")], "<html><body>Shop</body></html>")
        }))
        .route("/cart", get(|| async {
            (StatusCode::OK, [(CONTENT_TYPE, "text/html; charset=utf-8")], "<html><body>Cart</body></html>")
        }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.inject_web_canaries = true;
    let http_cfg = policy.http.clone();
    let (deps, ban_table, engine) = test_deps();
    let (proxy_addr, _admin, _check, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. Live HTTP polymorphism: /shop vs /cart emit distinct Link paths and X-Request-Id tokens.
    let shop_resp = client
        .get(format!("http://{proxy_addr}/shop"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("GET /shop");
    let cart_resp = client
        .get(format!("http://{proxy_addr}/cart"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("GET /cart");

    let shop_path = bait_path(shop_resp.headers()).expect("shop Link");
    let cart_path = bait_path(cart_resp.headers()).expect("cart Link");
    let shop_id = shop_resp.headers().get("x-request-id").and_then(|v| v.to_str().ok()).expect("shop id");
    let cart_id = cart_resp.headers().get("x-request-id").and_then(|v| v.to_str().ok()).expect("cart id");
    assert_ne!(shop_path, cart_path, "/shop and /cart must emit distinct stealth paths");
    assert_ne!(shop_id, cart_id, "/shop and /cart must emit distinct X-Request-Id tokens");

    // 2. Time-bucket polymorphism via mint_polymorphic_bait: bucket T-1 vs bucket T emit distinct tokens,
    // and BOTH historical and current tokens verify in CanaryEngine and trap live attackers!
    let now = now_ms();
    let historical = mint_polymorphic_bait(&NODE_SECRET, &engine, &http_cfg, "/shop", now.saturating_sub(120_000));
    let current = mint_polymorphic_bait(&NODE_SECRET, &engine, &http_cfg, "/shop", now);
    assert_ne!(historical.token, current.token, "distinct time buckets must rotate tokens");
    assert_ne!(historical.stealth_path, current.stealth_path);
    assert_ne!(historical.json_ld_api_key, current.json_ld_api_key);

    assert!(engine.scan_http_headers_and_uri_iter(&historical.stealth_path, None, []).is_some());
    assert!(engine.scan_http_headers_and_uri_iter(&current.stealth_path, None, []).is_some());

    // Live trap verification for both historical and current polymorphic tokens.
    for (ip, path) in [
        ("198.51.100.21", historical.stealth_path.as_str()),
        ("198.51.100.22", current.stealth_path.as_str()),
    ] {
        let trap = client
            .get(format!("http://{proxy_addr}{path}"))
            .header("X-Forwarded-For", ip)
            .send()
            .await
            .expect("follow polymorphic token");
        assert_eq!(trap.status(), StatusCode::OK);
        let body = trap.text().await.expect("tarpit body");
        assert!(is_wordpress(&body), "expected tarpit maze for {ip}");
        let parsed: IpAddr = ip.parse().expect("ip");
        assert_eq!(ban_table.check(&ActorKey::Ip(parsed), None, now_ms()), BanVerdict::Tarpit);
    }

    let _ = shutdown.send(true);
    let _ = up_tx.send(true);
}

#[tokio::test]
async fn test_preserves_upstream_link_and_custom_bait_path_prefix() {
    let wp_link = "<https://example.test/wp-json/>; rel=\"https://api.w.org/\"";
    let upstream = Router::new()
        .route("/wp-post", get(move || async move {
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "text/html; charset=utf-8"),
                    (LINK, wp_link),
                    (axum::http::HeaderName::from_static("x-request-id"), "wp-upstream-id"),
                ],
                "<html><body><article>Hello WordPress</article></body></html>",
            )
        }))
        .route("/api/wp", get(move || async move {
            (
                StatusCode::OK,
                [(CONTENT_TYPE, "application/json"), (LINK, wp_link)],
                r#"{"post":42}"#,
            )
        }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.inject_web_canaries = true;
    policy.http.bait_path_prefix = Some("/custom/meta".to_owned());
    let (deps, ban_table, _) = test_deps();
    let (proxy_addr, admin_addr, _check, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. HTML response preserves upstream WordPress Link AND appends the bait link with the custom prefix.
    let html_resp = client
        .get(format!("http://{proxy_addr}/wp-post"))
        .header("X-Forwarded-For", "198.51.100.30")
        .send()
        .await
        .expect("GET /wp-post");
    assert_eq!(html_resp.status(), StatusCode::OK);
    let links: Vec<String> = html_resp
        .headers()
        .get_all("link")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert_eq!(links.len(), 2, "expected upstream Link + appended bait link, got: {links:?}");
    assert!(links.iter().any(|l| l == wp_link), "upstream Link clobbered: {links:?}");
    let stealth_path = bait_path(html_resp.headers()).expect("bait link");
    assert!(stealth_path.starts_with("/custom/meta/"), "custom prefix ignored: {stealth_path}");
    assert_eq!(
        html_resp.headers().get("x-request-id").and_then(|v| v.to_str().ok()),
        Some("wp-upstream-id"),
        "existing upstream X-Request-Id must not be overwritten"
    );
    let html_body = html_resp.text().await.expect("html body");
    assert!(html_body.contains(&stealth_path));

    // 2. JSON response also preserves upstream Link and appends the bait link with the custom prefix.
    let json_resp = client
        .get(format!("http://{proxy_addr}/api/wp"))
        .header("X-Forwarded-For", "198.51.100.30")
        .send()
        .await
        .expect("GET /api/wp");
    let json_links: Vec<&str> = json_resp
        .headers()
        .get_all("link")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(json_links.contains(&wp_link));
    assert!(bait_path(json_resp.headers()).is_some_and(|p| p.starts_with("/custom/meta/")));

    // 3. Discovery surfaces and admin bait-snippet honor custom prefix /custom/meta.
    let robots = client
        .get(format!("http://{proxy_addr}/robots.txt"))
        .header("X-Forwarded-For", "198.51.100.30")
        .send()
        .await
        .expect("robots.txt")
        .text()
        .await
        .expect("robots body");
    assert!(robots.contains("Disallow: /custom/meta/"), "robots ignored custom prefix: {robots}");

    let snippet: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("bait-snippet")
        .json()
        .await
        .expect("snippet json");
    let snippet_path = snippet["audit_path"].as_str().expect("audit_path");
    assert!(snippet_path.starts_with("/custom/meta/"));
    assert_eq!(snippet["header_name"], "Link");
    assert_eq!(snippet["header_value"], format!("<{snippet_path}>; rel=\"{}\"", stealth_link_rel(&NODE_SECRET)));
    assert_eq!(snippet["request_id_header"], "X-Request-Id");

    // Following custom-prefix stealth path traps attacker!
    let trap = client
        .get(format!("http://{proxy_addr}{stealth_path}"))
        .header("X-Forwarded-For", "198.51.100.31")
        .send()
        .await
        .expect("follow custom prefix path");
    assert_eq!(trap.status(), StatusCode::OK);
    assert!(is_wordpress(&trap.text().await.expect("maze")));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))), None, now_ms()),
        BanVerdict::Tarpit
    );

    let _ = shutdown.send(true);
    let _ = up_tx.send(true);
}

#[tokio::test]
async fn test_opt_in_json_body_canaries_objects_arrays_oversized_and_trap() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let obj_payload = r#"{"user":"alice","role":"viewer"}"#;
    let arr_payload = r#"[{"id":1},{"id":2}]"#;
    let [added, id_name, ref_name] = stealth_json_names(&NODE_SECRET);
    let pre_traced_payload = format!(r#"{{"ok":true,"{added}":{{"id":"upstream-existing"}}}}"#);
    let pre_traced = pre_traced_payload.clone();
    // Build a > 256 KiB valid JSON object streamed in chunks without Content-Length.
    let big_value = "x".repeat(MAX_INLINE_JSON_CANARY_BYTES + 4096);
    let big_json = format!(r#"{{"blob":"{big_value}"}}"#);
    assert!(big_json.len() > MAX_INLINE_JSON_CANARY_BYTES);

    let big_for_route = big_json.clone();
    let upstream = Router::new()
        .route("/api/user", get({
            let hits = Arc::clone(&upstream_hits);
            move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, [(CONTENT_TYPE, "application/json")], obj_payload)
                }
            }
        }))
        .route("/api/vnd", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/vnd.api+json")], obj_payload)
        }))
        .route("/api/list", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], arr_payload)
        }))
        .route("/api/pretraced", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], pre_traced)
        }))
        .route("/api/huge", get(move || {
            let payload = big_for_route.clone();
            async move {
                let chunks: Vec<Result<Vec<u8>, std::io::Error>> = payload
                    .as_bytes()
                    .chunks(32 * 1024)
                    .map(|c| Ok(c.to_vec()))
                    .collect();
                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(futures_util::stream::iter(chunks)))
                    .expect("huge response")
            }
        }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;
    let client = reqwest::Client::new();

    // Part A: inject_json_canaries = false (default) leaves JSON body byte-for-byte untouched.
    let mut default_policy = base_policy(DeploymentMode::Inline);
    default_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    default_policy.http.inject_web_canaries = true;
    assert!(!default_policy.http.inject_json_canaries);
    let (deps_def, _, _) = test_deps();
    let (proxy_def, _, _, shut_def) =
        spawn_haldir(HttpServerConfig::new(default_policy), deps_def).await;

    let untouched = client
        .get(format!("http://{proxy_def}/api/user"))
        .header("X-Forwarded-For", "198.51.100.40")
        .send()
        .await
        .expect("default JSON");
    assert_eq!(untouched.status(), StatusCode::OK);
    assert!(bait_path(untouched.headers()).is_some());
    assert_eq!(untouched.text().await.expect("default json body"), obj_payload);
    let _ = shut_def.send(true);

    // Part B: inject_json_canaries = true injects the member of the node into JSON objects only.
    let mut optin_policy = base_policy(DeploymentMode::Inline);
    optin_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    optin_policy.http.inject_web_canaries = true;
    optin_policy.http.inject_json_canaries = true;
    let (deps_opt, ban_table, _) = test_deps();
    let (proxy_opt, _, _, shut_opt) =
        spawn_haldir(HttpServerConfig::new(optin_policy), deps_opt).await;

    // 1. A JSON object receives a member with the token and the path of the bait, the same as in `Link`.
    let obj_resp = client
        .get(format!("http://{proxy_opt}/api/user"))
        .header("X-Forwarded-For", "198.51.100.41")
        .send()
        .await
        .expect("opt-in JSON object");
    assert_eq!(obj_resp.status(), StatusCode::OK);
    let link_ref = bait_path(obj_resp.headers()).expect("Link header");
    let req_id = obj_resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("X-Request-Id")
        .to_owned();
    let obj_body = obj_resp.text().await.expect("object body");
    PassiveOnlySanitizer::sanitize(&obj_body, "http://127.0.0.1").expect("passive json");
    let parsed: Value = serde_json::from_str(&obj_body).expect("valid decorated json");
    assert_eq!(parsed["user"], "alice");
    assert_eq!(parsed["role"], "viewer");
    let trace_id = parsed[added][id_name].as_str().expect("the token").to_owned();
    let trace_ref = parsed[added][ref_name].as_str().expect("the path").to_owned();
    assert!(link_ref.ends_with(&trace_id) && !link_ref.contains(&req_id), "{trace_id} {link_ref} {req_id}");
    assert_eq!(trace_ref, link_ref);

    // 2. `+json` media type (application/vnd.api+json) also receives the member of the node.
    let vnd_json: Value = client
        .get(format!("http://{proxy_opt}/api/vnd"))
        .header("X-Forwarded-For", "198.51.100.41")
        .send()
        .await
        .expect("vnd+json")
        .json()
        .await
        .expect("parse vnd+json");
    assert!(vnd_json[added][ref_name].as_str().is_some());

    // 3. JSON array `[...]` is left untouched.
    let arr_body = client
        .get(format!("http://{proxy_opt}/api/list"))
        .header("X-Forwarded-For", "198.51.100.41")
        .send()
        .await
        .expect("JSON array")
        .text()
        .await
        .expect("array body");
    assert_eq!(arr_body, arr_payload);

    // 4. JSON object already containing the member of the node is left untouched.
    let pre_body = client
        .get(format!("http://{proxy_opt}/api/pretraced"))
        .header("X-Forwarded-For", "198.51.100.41")
        .send()
        .await
        .expect("pretraced JSON")
        .text()
        .await
        .expect("pretraced body");
    assert_eq!(pre_body, pre_traced_payload);

    // 5. > 256 KiB chunked JSON body fails open streaming untouched with zero data loss.
    let huge_resp = client
        .get(format!("http://{proxy_opt}/api/huge"))
        .header("X-Forwarded-For", "198.51.100.41")
        .send()
        .await
        .expect("huge JSON");
    assert_eq!(huge_resp.status(), StatusCode::OK);
    let huge_body = huge_resp.text().await.expect("huge body");
    assert_eq!(huge_body.len(), big_json.len());
    assert_eq!(huge_body, big_json);
    assert!(!huge_body.contains(added));

    // 6. Following the added path as a URL path traps attacker in tarpit with 0 additional upstream hits!
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let trap_ref = client
        .get(format!("http://{proxy_opt}{trace_ref}"))
        .header("X-Forwarded-For", "198.51.100.42")
        .send()
        .await
        .expect("follow the added path");
    assert_eq!(trap_ref.status(), StatusCode::OK);
    assert!(is_wordpress(&trap_ref.text().await.expect("tarpit body")));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))), None, now_ms()),
        BanVerdict::Tarpit
    );

    // 7. Submitting the added token as a query parameter ALSO traps attacker in tarpit!
    let trap_id = client
        .get(format!("http://{proxy_opt}/api/user?trace={trace_id}"))
        .header("X-Forwarded-For", "198.51.100.43")
        .send()
        .await
        .expect("replay the added token in a query");
    assert_eq!(trap_id.status(), StatusCode::OK);
    assert!(is_wordpress(&trap_id.text().await.expect("tarpit body")));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43))), None, now_ms()),
        BanVerdict::Tarpit
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before);

    let _ = shut_opt.send(true);
    let _ = up_tx.send(true);
}

/// the member of the node is added to the bytes the upstream sent: amounts, long decimals, key order and
/// repeated keys reach the client as they were.
#[tokio::test]
async fn test_json_body_canary_keeps_every_upstream_byte() {
    const ORIGINAL: &str = r#"{ "z":1, "balance":1000000000000000000001, "price":0.12345678901234567890, "a":1.10, "dup":1, "dup":2 }"#;
    let upstream = Router::new()
        .route("/api/balance", get(|| async { ([(CONTENT_TYPE, "application/json")], ORIGINAL) }))
        .route("/api/empty", get(|| async { ([(CONTENT_TYPE, "application/json")], "{}") }))
        .route("/api/blank", get(|| async { ([(CONTENT_TYPE, "application/json")], "{ }\n") }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;
    let [added, _, ref_name] = stealth_json_names(&NODE_SECRET);

    for dlp in [false, true] {
        let mut policy = base_policy(DeploymentMode::Inline);
        policy.http.upstream_url = Some(format!("http://{up_addr}"));
        policy.http.inject_json_canaries = true;
        policy.waf.response_dlp_enabled = dlp;
        let (deps, _, _) = test_deps();
        let (addr, _, _, stop) = spawn_haldir(HttpServerConfig::new(policy), deps).await;

        let body = reqwest::get(format!("http://{addr}/api/balance")).await.expect("get").text().await.expect("body");
        let expected_head = format!("{},\"{added}\":{{", &ORIGINAL[..ORIGINAL.len() - 1]);
        assert!(body.starts_with(&expected_head), "dlp={dlp}: the upstream bytes changed: {body}");
        let parsed: Value = serde_json::from_str(&body).expect("valid json");
        assert!(parsed[added][ref_name].as_str().is_some());

        for path in ["/api/empty", "/api/blank"] {
            let body = reqwest::get(format!("http://{addr}{path}")).await.expect("get").text().await.expect("body");
            let parsed: Value = serde_json::from_str(&body).expect("valid json from an empty object");
            let keys: Vec<&String> = parsed.as_object().expect("object").keys().collect();
            assert_eq!(keys, [added], "dlp={dlp} {path}: {body}");
        }
        let _ = stop.send(true);
    }
    let _ = up_tx.send(true);
}
