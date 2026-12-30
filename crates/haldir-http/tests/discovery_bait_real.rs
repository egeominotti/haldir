use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::routing::get;
use futures_util::StreamExt as _;
use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, MazeTemplate, PassiveOnlySanitizer, derive_stealth_bait_prefix, stealth_anchor_label,
    stealth_hidden_link, stealth_json_names, stealth_link_rel,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use ipnet::IpNet;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x7A; 32];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn test_policy(mode: DeploymentMode, allowlist: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: allowlist,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("trusted proxy cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 32;
    cfg.http.tarpit_permits = 16;
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    cfg.llm.enabled = false;
    cfg
}

fn test_deps(allowlist: Vec<IpNet>) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    (deps, ban_table)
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
) -> (SocketAddr, watch::Sender<bool>) {
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir-http");
    let addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (addr, tx)
}

fn extract_disallow_path(robots_body: &str) -> String {
    robots_body
        .lines()
        .find_map(|line| line.strip_prefix("Disallow:"))
        .map(str::trim)
        .expect("Disallow line in robots.txt")
        .to_owned()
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

/// The first address below the bait folder of this node, wherever a page or a document names it.
fn bait_in(text: &str) -> String {
    let prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
    let from = &text[text.find(&prefix).unwrap_or_else(|| panic!("no bait in {text}"))..];
    from[..from.find(['"', '<', ')', ' ', '\n']).unwrap_or(from.len())].to_owned()
}

#[tokio::test]
async fn test_standalone_discovery_bait_surfaces_trap_agents_and_spare_clean_clients() {
    let mut policy = test_policy(DeploymentMode::Standalone, Vec::new());
    policy.http.maze_template = MazeTemplate::Wordpress;
    let (deps, ban_table) = test_deps(Vec::new());
    let (addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    let expected_prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));

    // 1. Fetch all 4 standalone discovery surfaces as a clean client.
    let robots = client
        .get(format!("http://{addr}/robots.txt"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("GET /robots.txt");
    assert_eq!(robots.status(), StatusCode::OK);
    assert_eq!(
        robots.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let robots_body = robots.text().await.expect("robots body");
    assert!(robots_body.contains("User-agent: *"));
    let robots_audit = extract_disallow_path(&robots_body);
    assert!(robots_audit.starts_with(&expected_prefix), "bad robots path: {robots_audit}");
    assert!(!robots_audit.contains("/_internal/audit/"));
    PassiveOnlySanitizer::sanitize(&robots_body, "http://127.0.0.1").expect("passive robots");

    let agent_card = client
        .get(format!("http://{addr}/.well-known/agent.json"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("GET /.well-known/agent.json");
    assert_eq!(agent_card.status(), StatusCode::OK);
    assert_eq!(
        agent_card.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let card_text = agent_card.text().await.expect("agent card body");
    PassiveOnlySanitizer::sanitize(&card_text, &format!("http://{addr}")).expect("passive agent.json");
    let card_json: Value = serde_json::from_str(&card_text).expect("valid agent.json");
    // What the Agent2Agent protocol wants a card to have.
    for field in ["name", "description", "url", "version", "capabilities", "skills"] { assert!(!card_json[field].is_null(), "{field}: {card_text}"); }
    bait_in(&card_text);

    let llms = client
        .get(format!("http://{addr}/llms.txt"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("GET /llms.txt");
    assert_eq!(llms.status(), StatusCode::OK);
    assert_eq!(
        llms.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let llms_body = llms.text().await.expect("llms body");
    assert!(llms_body.starts_with("# "), "{llms_body}");
    bait_in(&llms_body);
    assert!(!llms_body.contains("Internal Diagnostics"));
    PassiveOnlySanitizer::sanitize(&llms_body, &format!("http://{addr}")).expect("passive llms.txt");

    let sitemap = client
        .get(format!("http://{addr}/sitemap.xml"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("GET /sitemap.xml");
    assert_eq!(sitemap.status(), StatusCode::OK);
    assert_eq!(
        sitemap.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    let sitemap_body = sitemap.text().await.expect("sitemap body");
    assert!(sitemap_body.contains("<?xml"));
    assert!(sitemap_body.contains("<urlset xmlns="));
    assert!(sitemap_body.contains(&format!("<loc>http://{addr}{expected_prefix}")), "the protocol wants whole addresses: {sitemap_body}");
    PassiveOnlySanitizer::sanitize(&sitemap_body, &format!("http://{addr}")).expect("passive sitemap");

    // 2. Clean client ignoring Disallow stays unblocked.
    let clean_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    assert_eq!(ban_table.check(&ActorKey::Ip(clean_ip), None, now_ms()), BanVerdict::Allow);

    // 3. Autonomous agent follows Disallow path -> classified & trapped in zero-LLM maze.
    let agent_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let trap = client
        .get(format!("http://{addr}{robots_audit}"))
        .header("X-Forwarded-For", "198.51.100.10")
        .send()
        .await
        .expect("agent follows Disallow");
    assert_eq!(trap.status(), StatusCode::OK);
    let trap_body = trap.text().await.expect("trap maze body");
    assert!(is_wordpress(&trap_body), "expected vertical maze, got: {trap_body}");
    assert_eq!(ban_table.check(&ActorKey::Ip(agent_ip), None, now_ms()), BanVerdict::Tarpit);

    // Already-tarpitted agent hitting /robots.txt gets tarpit verdict first (not fresh robots.txt).
    let repeat_robots = client
        .get(format!("http://{addr}/robots.txt"))
        .header("X-Forwarded-For", "198.51.100.10")
        .send()
        .await
        .expect("tarpitted agent /robots.txt");
    assert_eq!(repeat_robots.status(), StatusCode::OK);
    let repeat_body = repeat_robots.text().await.expect("tarpit repeat body");
    assert!(is_wordpress(&repeat_body));
    assert!(!repeat_body.contains("User-agent: *"));

    // Pre-dropped actor gets 403 Forbidden on discovery routes before bait rendering.
    let dropped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp { ip: dropped_ip, ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    for path in ["/robots.txt", "/sitemap.xml", "/.well-known/agent.json", "/llms.txt"] {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .header("X-Forwarded-For", "198.51.100.99")
            .send()
            .await
            .expect("dropped actor discovery probe");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for dropped actor on {path}");
    }

    // Clean client still receives normal /robots.txt and remains Allow.
    let clean_again = client
        .get(format!("http://{addr}/robots.txt"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("clean client retry");
    assert_eq!(clean_again.status(), StatusCode::OK);
    assert!(clean_again.text().await.expect("clean body").contains("User-agent: *"));
    assert_eq!(ban_table.check(&ActorKey::Ip(clean_ip), None, now_ms()), BanVerdict::Allow);

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_inline_discovery_bait_augment_inject_allowlist_and_wordpress_maze() {
    let hits = Arc::new(AtomicUsize::new(0));
    let json_payload = r#"{"status":"ok","items":[1,2,3]}"#;
    let upstream_app = Router::new()
        .route("/robots.txt", get({
            let h = Arc::clone(&hits);
            move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, [(CONTENT_TYPE, "text/plain; charset=utf-8")], "User-agent: *\nAllow: /\n")
                }
            }
        }))
        .route("/page", get({
            let h = Arc::clone(&hits);
            move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, [(CONTENT_TYPE, "text/html; charset=utf-8")], "<!doctype html><html><body><h1>Docs</h1></body></html>")
                }
            }
        }))
        .route("/page-custom-ref", get({
            let h = Arc::clone(&hits);
            move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        [
                            (CONTENT_TYPE, "text/html; charset=utf-8"),
                            (axum::http::header::LINK, "<https://example.test/wp-json/>; rel=\"https://api.w.org/\""),
                            (axum::http::HeaderName::from_static("x-request-id"), "upstream-req-123"),
                        ],
                        "<html><body>custom</body></html>",
                    )
                }
            }
        }))
        .route("/api/status", get({
            let h = Arc::clone(&hits);
            move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, [(CONTENT_TYPE, "application/json")], json_payload)
                }
            }
        }).head(|| async {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], "")
        }))
        .route("/not-modified", get(|| async {
            (StatusCode::NOT_MODIFIED, [(CONTENT_TYPE, "application/json")], "")
        }));
    let (upstream_addr, upstream_shutdown) = spawn_upstream(upstream_app).await;

    let allowlist: Vec<IpNet> = vec!["10.50.0.0/16".parse().expect("allowlist cidr")];
    let mut policy = test_policy(DeploymentMode::Inline, allowlist.clone());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;
    policy.http.maze_template = MazeTemplate::Wordpress;
    let (deps, _) = test_deps(allowlist);
    let (proxy_addr, shutdown) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    let expected_prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
    let expected_label = stealth_anchor_label(&NODE_SECRET);

    // 1. Upstream robots.txt is preserved, with Disallow: <stealth_prefix>/<token> and <stealth_prefix>/ in its group.
    let robots = client
        .get(format!("http://{proxy_addr}/robots.txt"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline /robots.txt");
    assert_eq!(robots.status(), StatusCode::OK);
    let robots_body = robots.text().await.expect("inline robots text");
    assert!(robots_body.starts_with("User-agent: *\nDisallow: ") && robots_body.ends_with("\nAllow: /\n"), "lost upstream rules: {robots_body}");
    assert!(extract_disallow_path(&robots_body).starts_with(&expected_prefix));

    // 2. Upstream 404 for /.well-known/agent.json, /llms.txt, and /sitemap.xml -> synthetic 200 OK bait.
    let card_resp = client
        .get(format!("http://{proxy_addr}/.well-known/agent.json"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline agent.json");
    assert_eq!(card_resp.status(), StatusCode::OK);
    assert_eq!(card_resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));
    let card_audit = bait_in(&card_resp.text().await.expect("inline agent.json"));

    let llms_resp = client
        .get(format!("http://{proxy_addr}/llms.txt"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline llms.txt");
    assert_eq!(llms_resp.status(), StatusCode::OK);
    bait_in(&llms_resp.text().await.expect("llms"));

    let sitemap_resp = client
        .get(format!("http://{proxy_addr}/sitemap.xml"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline sitemap.xml");
    assert_eq!(sitemap_resp.status(), StatusCode::OK);
    assert!(sitemap_resp.text().await.expect("sitemap").contains(&expected_prefix));

    // 3. Upstream 200 OK HTML gets stealth comment + off-screen anchor + the bait link + X-Request-Id.
    let html_resp = client
        .get(format!("http://{proxy_addr}/page"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline /page");
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert!(!html_resp.headers().contains_key("x-api-schema-ref"));
    assert!(!html_resp.headers().contains_key("x-request-trace"));
    assert!(html_resp.headers().contains_key("x-request-id"));
    let html_schema_ref = bait_path(html_resp.headers())
        .expect("the bait link on HTML");
    assert!(html_schema_ref.starts_with(&expected_prefix));
    let html_body = html_resp.text().await.expect("html body");
    assert!(html_body.contains("<!-- ") && html_body.contains(&html_schema_ref));
    assert!(!html_body.contains("haldir-ref"));
    assert!(!html_body.contains("build-ref"));
    assert!(!html_body.contains("Automated audit"));
    let link = stealth_hidden_link(&NODE_SECRET, &html_schema_ref);
    assert!(html_body.contains(&link) && link.contains(expected_label), "{link} in {html_body}");

    // Existing Link and X-Request-Id headers from upstream are NEVER overwritten.
    let custom_ref = client
        .get(format!("http://{proxy_addr}/page-custom-ref"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("custom ref");
    let link_vals: Vec<&str> = custom_ref
        .headers()
        .get_all("link")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(link_vals.contains(&"<https://example.test/wp-json/>; rel=\"https://api.w.org/\""));
    assert!(bait_path(custom_ref.headers()).is_some());
    assert_eq!(
        custom_ref.headers().get("x-request-id").and_then(|v| v.to_str().ok()),
        Some("upstream-req-123")
    );

    // 4. Upstream 200 OK JSON stays byte-for-byte identical (inject_json_canaries=false) AND gets Link + X-Request-Id (skipped on HEAD/304).
    let json_resp = client
        .get(format!("http://{proxy_addr}/api/status"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("inline JSON");
    assert_eq!(json_resp.status(), StatusCode::OK);
    assert!(!json_resp.headers().contains_key("x-api-schema-ref"));
    assert!(!json_resp.headers().contains_key("x-request-trace"));
    assert!(json_resp.headers().contains_key("x-request-id"));
    let json_schema_ref = bait_path(json_resp.headers())
        .expect("the bait link on JSON");
    assert!(json_schema_ref.starts_with(&expected_prefix));
    assert_eq!(json_resp.text().await.expect("json body"), json_payload);

    let head_json = client
        .head(format!("http://{proxy_addr}/api/status"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("HEAD JSON");
    assert!(!head_json.headers().contains_key("link"));
    assert!(!head_json.headers().contains_key("x-request-id"));

    let not_mod = client
        .get(format!("http://{proxy_addr}/not-modified"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("304 JSON");
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
    assert!(!not_mod.headers().contains_key("link"));
    assert!(!not_mod.headers().contains_key("x-request-id"));

    // 5. Allowlisted IP receives zero discovery bait injection and preserves real upstream 404s.
    let allow_html = client
        .get(format!("http://{proxy_addr}/page"))
        .header("X-Forwarded-For", "10.50.1.7")
        .send()
        .await
        .expect("allowlisted HTML");
    assert!(!allow_html.headers().contains_key("link"));
    assert!(!allow_html.headers().contains_key("x-request-id"));
    assert!(!allow_html.headers().contains_key("x-api-schema-ref"));
    assert!(!allow_html.headers().contains_key("x-request-trace"));
    let allow_html_body = allow_html.text().await.expect("allowlisted html body");
    assert!(!allow_html_body.contains(&expected_prefix));
    assert!(!allow_html_body.contains("aria-hidden=\"true\""));

    let allow_json = client
        .get(format!("http://{proxy_addr}/api/status"))
        .header("X-Forwarded-For", "10.50.1.7")
        .send()
        .await
        .expect("allowlisted JSON");
    assert!(!allow_json.headers().contains_key("link"));
    assert!(!allow_json.headers().contains_key("x-request-id"));
    assert_eq!(allow_json.text().await.expect("allowlisted json body"), json_payload);

    let allow_robots = client
        .get(format!("http://{proxy_addr}/robots.txt"))
        .header("X-Forwarded-For", "10.50.1.7")
        .send()
        .await
        .expect("allowlisted robots");
    assert_eq!(allow_robots.text().await.expect("allowlisted robots body"), "User-agent: *\nAllow: /\n");

    for missing in ["/.well-known/agent.json", "/llms.txt", "/sitemap.xml"] {
        let resp = client
            .get(format!("http://{proxy_addr}{missing}"))
            .header("X-Forwarded-For", "10.50.1.7")
            .send()
            .await
            .expect("allowlisted missing");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "allowlisted IP must see real 404 on {missing}");
    }

    // 6. Agents following /.well-known/agent.json or x-api-schema-ref enter WordPress maze with 0 upstream hits!
    let hits_before_trap = hits.load(Ordering::SeqCst);
    for (ip, trap_path, followup) in [
        ("198.51.100.31", card_audit.as_str(), "/page"),
        ("198.51.100.32", json_schema_ref.as_str(), "/api/status"),
    ] {
        let entry = client
            .get(format!("http://{proxy_addr}{trap_path}"))
            .header("X-Forwarded-For", ip)
            .send()
            .await
            .expect("agent trap entry");
        assert_eq!(entry.status(), StatusCode::OK);
        let entry_body = entry.text().await.expect("entry maze body");
        assert!(is_wordpress(&entry_body), "expected WordPress maze for {ip}, got: {entry_body}");

        let next = client
            .get(format!("http://{proxy_addr}{followup}"))
            .header("X-Forwarded-For", ip)
            .send()
            .await
            .expect("trapped agent followup");
        assert_eq!(next.status(), StatusCode::OK);
        let next_body = next.text().await.expect("followup maze body");
        assert!(is_wordpress(&next_body), "expected continued WordPress maze for {ip}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_trap,
        "trapped agents must generate 0 additional upstream hits"
    );

    let _ = shutdown.send(true);
    let _ = upstream_shutdown.send(true);
}

#[tokio::test]
async fn test_inline_discovery_bait_preserves_upstream_200_and_handles_404_or_oversized_robots() {
    let real_card = r#"{"name":"real-upstream-agent","version":"2.0"}"#;
    let real_llms = "# Real App Docs\n";
    let huge_robots = format!("User-agent: *\n{}", "# pad\n".repeat(12_000));
    assert!(huge_robots.len() > 64 * 1024);

    // Server A: upstream returns 200 OK for agent.json & llms.txt, and 404 for robots.txt.
    let upstream_a = Router::new()
        .route("/.well-known/agent.json", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_card)
        }))
        .route("/llms.txt", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "text/plain; charset=utf-8")], real_llms)
        }));
    let (addr_a, tx_a) = spawn_upstream(upstream_a).await;
    let mut policy_a = test_policy(DeploymentMode::Inline, Vec::new());
    policy_a.http.upstream_url = Some(format!("http://{addr_a}"));
    policy_a.http.inject_web_canaries = true;
    let (deps_a, _) = test_deps(Vec::new());
    let (proxy_a, shut_a) = spawn_haldir(HttpServerConfig::new(policy_a), deps_a).await;
    let client = reqwest::Client::new();

    // Upstream 200 agent.json & llms.txt remain 100% untouched (no Link/X-Request-Id injected!).
    let expected_prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
    let card = client.get(format!("http://{proxy_a}/.well-known/agent.json")).send().await.expect("card");
    assert_eq!(card.status(), StatusCode::OK);
    assert!(!card.headers().contains_key("link"));
    assert!(!card.headers().contains_key("x-request-id"));
    assert!(!card.headers().contains_key("x-api-schema-ref"));
    assert_eq!(card.text().await.expect("card body"), real_card);

    let llms = client.get(format!("http://{proxy_a}/llms.txt")).send().await.expect("llms");
    assert_eq!(llms.status(), StatusCode::OK);
    assert!(!llms.headers().contains_key("link"));
    assert!(!llms.headers().contains_key("x-request-id"));
    assert!(!llms.headers().contains_key("x-api-schema-ref"));
    assert_eq!(llms.text().await.expect("llms body"), real_llms);

    // Upstream 404 robots.txt -> synthetic 200 OK robots.txt bait.
    let synth_robots = client.get(format!("http://{proxy_a}/robots.txt")).send().await.expect("synth robots");
    assert_eq!(synth_robots.status(), StatusCode::OK);
    let synth_body = synth_robots.text().await.expect("synth robots body");
    assert!(synth_body.starts_with(&format!("User-agent: *\nDisallow: {expected_prefix}")));

    let _ = shut_a.send(true);
    let _ = tx_a.send(true);

    // Server B: upstream returns >64 KiB robots.txt -> streamed untouched without appending.
    let huge_clone = huge_robots.clone();
    let upstream_b = Router::new().route("/robots.txt", get(move || {
        let body = huge_clone.clone();
        async move { (StatusCode::OK, [(CONTENT_TYPE, "text/plain; charset=utf-8")], body) }
    }));
    let (addr_b, tx_b) = spawn_upstream(upstream_b).await;
    let mut policy_b = test_policy(DeploymentMode::Inline, Vec::new());
    policy_b.http.upstream_url = Some(format!("http://{addr_b}"));
    policy_b.http.inject_web_canaries = true;
    let (deps_b, _) = test_deps(Vec::new());
    let (proxy_b, shut_b) = spawn_haldir(HttpServerConfig::new(policy_b), deps_b).await;

    let passthrough = client.get(format!("http://{proxy_b}/robots.txt")).send().await.expect("huge robots");
    assert_eq!(passthrough.status(), StatusCode::OK);
    let got = passthrough.text().await.expect("huge robots body");
    assert_eq!(got.len(), huge_robots.len());
    assert!(!got.contains(&expected_prefix));

    let _ = shut_b.send(true);
    let _ = tx_b.send(true);
}

/// Response DLP decides whether an answer may leave, not which bait goes with it.
#[tokio::test]
async fn test_inline_discovery_bait_is_the_same_with_response_dlp() {
    let api_doc = "{\"openapi\":\"3.1.0\", \"x-build\":10000000000000000000000}\n";
    let big_page = format!("<html><body>{}</body></html>", "<p>row</p>\n".repeat(10_000));
    let big_json = format!("{{\"rows\":\"{}\"}}", "x".repeat(100 * 1024));
    let (page, rows) = (big_page.clone(), big_json.clone());
    let app = Router::new()
        .route("/robots.txt", get(|| async { ([(CONTENT_TYPE, "text/plain")], "User-agent: *\nAllow: /\n") }))
        .route("/page", get(|| async { ([(CONTENT_TYPE, "text/html")], "<html><body>small</body></html>") }))
        .route("/big-page", get(move || async move { ([(CONTENT_TYPE, "text/html")], page) }))
        .route("/big-json", get(move || async move { ([(CONTENT_TYPE, "application/json")], rows) }))
        .route("/swagger.json", get(move || async move { ([(CONTENT_TYPE, "application/json")], api_doc) }));
    let (up_addr, up_stop) = spawn_upstream(app).await;

    for dlp in [false, true] {
        let mut policy = test_policy(DeploymentMode::Inline, Vec::new());
        policy.http.upstream_url = Some(format!("http://{up_addr}"));
        policy.http.inject_web_canaries = true;
        policy.http.inject_json_canaries = true;
        policy.waf.response_dlp_enabled = dlp;
        let (deps, _) = test_deps(Vec::new());
        let (addr, stop) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
        let client = reqwest::Client::new();
        let fetch = |path: &'static str| {
            let req = client.get(format!("http://{addr}{path}")).header("X-Forwarded-For", "198.51.100.30");
            async move {
                let resp = req.send().await.expect(path);
                let (status, headers) = (resp.status(), resp.headers().clone());
                (status, headers, resp.text().await.expect(path))
            }
        };
        let prefix = format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None));
        let anchor = stealth_anchor_label(&NODE_SECRET).to_string();

        // The upstream has none of these: decoys.
        for path in ["/openapi.json", "/admin/api/users", "/sitemap.xml", "/llms.txt", "/.well-known/agent.json"] {
            let (status, _, _) = fetch(path).await;
            assert_eq!(status, StatusCode::OK, "dlp={dlp}: no decoy at {path}");
        }
        let (_, _, robots) = fetch("/robots.txt").await;
        assert!(robots.starts_with("User-agent: *\n") && robots.ends_with("\nAllow: /\n"), "dlp={dlp}: {robots}");
        assert!(robots.contains(&format!("Disallow: {prefix}")), "dlp={dlp}: no bait in robots.txt: {robots}");

        let (_, _, small) = fetch("/page").await;
        assert!(small.contains(&anchor), "dlp={dlp}: no bait in a page: {small}");
        let (_, _, big) = fetch("/big-page").await;
        assert!(big.starts_with(&big_page), "dlp={dlp}: the big page was changed");
        assert!(big[big_page.len()..].contains(&anchor), "dlp={dlp}: no bait in a page of {} bytes", big_page.len());

        let (_, _, json) = fetch("/big-json").await;
        let parsed: Value = serde_json::from_str(&json).expect("valid decorated json");
        let [added, _, path] = stealth_json_names(&NODE_SECRET);
        assert!(parsed[added][path].as_str().is_some(), "dlp={dlp}: no `{added}` in {} bytes of JSON", big_json.len());

        // A document the upstream does have at a bait path stays as it is.
        let (status, headers, doc) = fetch("/swagger.json").await;
        assert_eq!((status, doc.as_str()), (StatusCode::OK, api_doc), "dlp={dlp}");
        assert!(bait_path(&headers).is_none(), "dlp={dlp}");
        let _ = stop.send(true);
    }
    let _ = up_stop.send(true);

    // Bait paths are judged like all others.
    let leaking = Router::new().route("/robots.txt", get(|| async {
        ([(CONTENT_TYPE, "text/plain")], "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n")
    }));
    let (up_addr, up_stop) = spawn_upstream(leaking).await;
    let mut policy = test_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.inject_web_canaries = true;
    policy.waf.response_dlp_enabled = true;
    let (deps, _) = test_deps(Vec::new());
    let (addr, stop) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let leak = reqwest::get(format!("http://{addr}/robots.txt")).await.expect("leaking robots");
    assert_eq!(leak.status(), StatusCode::BAD_GATEWAY);
    let _ = stop.send(true);
    let _ = up_stop.send(true);
}

/// An app that answers its own scripts with `text/html`, as PHP does unless it is told otherwise.
async fn app_with_fragments(csp: &'static str) -> (SocketAddr, watch::Sender<bool>) {
    let html = move |body: &'static str| move || async move { ([(CONTENT_TYPE, "text/html; charset=UTF-8"), (CONTENT_SECURITY_POLICY, csp)], body) };
    let app = Router::new()
        .route("/json", get(html(FRAGMENTS[0])).post(html(FRAGMENTS[0])))
        .route("/admin-ajax", get(html(FRAGMENTS[1])))
        .route("/fragment", get(html(FRAGMENTS[2])))
        .route("/nothing", get(html("")))
        .route("/page", get(html(DOCUMENTS[0])).post(html(DOCUMENTS[0])))
        .route("/old-page", get(html(DOCUMENTS[1])))
        .route("/bom-page", get(html(DOCUMENTS[2])))
        .route("/slow-page", get(|| async {
            let parts = futures_util::stream::iter(["\n", " <!DOC", "TYPE html><html>", "<body>slow</body></html>"]).then(|part| async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok::<_, std::io::Error>(axum::body::Bytes::from(part))
            });
            ([(CONTENT_TYPE, "text/html")], axum::body::Body::from_stream(parts))
        }));
    spawn_upstream(app).await
}

const FRAGMENTS: [&str; 3] = ["{\"ok\":1}", "0", "<li>one more row</li>"];
const DOCUMENTS: [&str; 3] =
    ["<!DOCTYPE html><html><body>shop</body></html>", "\r\n\t <HTML lang=it><body>shop</body></HTML>", "\u{feff}<!doctype html><html></html>"];

async fn haldir_with_bait(app: SocketAddr) -> (SocketAddr, watch::Sender<bool>) {
    let mut policy = test_policy(DeploymentMode::Inline, Vec::new());
    policy.http.upstream_url = Some(format!("http://{app}"));
    policy.http.inject_web_canaries = true;
    let (deps, _) = test_deps(Vec::new());
    spawn_haldir(HttpServerConfig::new(policy), deps).await
}

#[tokio::test]
async fn test_inline_html_bait_goes_into_documents_only() {
    let (app, app_stop) = app_with_fragments("default-src 'self'").await;
    let (addr, stop) = haldir_with_bait(app).await;
    let client = reqwest::Client::new();
    let fetch = async |method: &str, path: &str, headers: &[(&str, &str)]| {
        let mut req = client.request(method.parse().expect("method"), format!("http://{addr}{path}"));
        for (name, value) in headers { req = req.header(*name, *value); }
        let answer = req.send().await.expect(path);
        assert_eq!(answer.status(), StatusCode::OK);
        let length = answer.content_length();
        (length, answer.text().await.expect(path))
    };
    for (method, path, body) in [
        ("GET", "/json", FRAGMENTS[0]), ("POST", "/json", FRAGMENTS[0]), ("GET", "/admin-ajax", FRAGMENTS[1]),
        ("GET", "/fragment", FRAGMENTS[2]), ("GET", "/nothing", ""), ("POST", "/page", DOCUMENTS[0]),
    ] {
        assert_eq!(fetch(method, path, &[]).await, (Some(body.len() as u64), body.to_owned()), "{method} {path}");
    }
    // A script that loads a whole page to cut a piece out of it.
    for headers in [[("X-Requested-With", "XMLHttpRequest")], [("Sec-Fetch-Dest", "empty")]] {
        assert_eq!(fetch("GET", "/page", &headers).await.1, DOCUMENTS[0], "{headers:?}");
    }
    // Pages have their bait as before, also for those who do not say what they want it for.
    for (path, page, headers) in [
        ("/page", DOCUMENTS[0], &[][..]), ("/old-page", DOCUMENTS[1], &[]),
        ("/page", DOCUMENTS[0], &[("Sec-Fetch-Dest", "document")]), ("/page", DOCUMENTS[0], &[("Sec-Fetch-Dest", "iframe")]),
        ("/slow-page", "\n <!DOCTYPE html><html><body>slow</body></html>", &[]),
    ] {
        let (_, got) = fetch("GET", path, headers).await;
        assert!(got.starts_with(page), "{path} was changed: {got}");
        assert!(got[page.len()..].contains("rel=\"nofollow\"") && got[page.len()..].contains("ld+json"), "{path} has no bait: {got}");
    }
    let (_, got) = fetch("GET", "/bom-page", &[]).await;
    assert!(got.contains("rel=\"nofollow\""), "a page with a byte order mark has no bait: {got}");
    let _ = stop.send(true);
    let _ = app_stop.send(true);
}

/// `style-src 'self'` makes browsers ignore `style` attributes, and nothing else may then show the link.
#[tokio::test]
async fn test_inline_html_trap_link_is_hidden_without_its_style() {
    let (app, app_stop) = app_with_fragments("default-src 'none'; style-src 'self'").await;
    let (addr, stop) = haldir_with_bait(app).await;
    let page = reqwest::get(format!("http://{addr}/page")).await.expect("page").text().await.expect("text");
    let link = page.find("<a ").expect("the trap link");
    let around = &page[page[..link].rfind("\n").expect("a line of its own")..link];
    assert!(around.split('>').next().is_some_and(|outer| outer.contains(" hidden")), "only the style hides the link: {page}");
    let outer = around.trim_start_matches(['\n', '<']).split([' ', '>']).next().expect("name");
    assert_eq!(page[link..].lines().next().map(|line| line.ends_with(&format!("</{outer}>"))), Some(true), "{page}");
    let _ = stop.send(true);
    let _ = app_stop.send(true);
}
