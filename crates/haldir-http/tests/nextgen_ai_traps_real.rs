use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{CONTENT_TYPE, SERVER};
use axum::routing::{get, post};
use haldir_core::decoys::export_link;
use haldir_core::{
    ActorKey, CanaryEngine, Company, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, MazeTemplate, McpServer, McpThing, McpTool, McpWord,
    PassiveOnlySanitizer, ReaderKeys, derive_stealth_bait_prefix, stealth_json_ld,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde_json::{Value, json};
use tempfile::TempDir;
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

fn fresh_engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())
}

fn test_deps(allowlist: Vec<IpNet>, store: Option<SqliteStore>) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(fresh_engine()),
        store,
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
) -> (SocketAddr, SocketAddr, HttpReloadHandle, watch::Sender<bool>) {
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir-http");
    let local_addr = server.local_addr();
    let admin_addr = server.admin_addr();
    let reload = server.reload_handle();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (local_addr, admin_addr, reload, tx)
}

/// The keys that a visitor finds in the decoys of this node.
fn keys_of(reader: [u8; 4]) -> ReaderKeys {
    let mut engine = fresh_engine();
    engine.set_aws_account(Company::of(&NODE_SECRET).account);
    ReaderKeys::of(&engine, &NODE_SECRET, IpAddr::from(reader))
}

/// What the MCP server of this node calls everything.
fn mcp_server() -> McpServer { McpServer::of(&Company::of(&NODE_SECRET)) }

/// The bait link of this node, wherever a page or a document names it.
fn bait_in(text: &str) -> String {
    let company = Company::of(&NODE_SECRET);
    let from = [format!("{}/", derive_stealth_bait_prefix(&NODE_SECRET, None)), export_link(&company, "")].iter()
        .find_map(|start| text.find(start)).map(|at| &text[at..]).unwrap_or_else(|| panic!("no bait in {text}"));
    from[..from.find(|c: char| !(c.is_ascii_alphanumeric() || "/-_.".contains(c))).unwrap_or(from.len())].trim_end_matches('.').to_owned()
}

/// Whether an answer is a page of the WordPress that the maze plays.
fn is_wordpress(body: &str) -> bool { body.contains("content=\"WordPress ") || body.contains("/wp-") || body.contains("\"wp-") }

/// The JSON-LD of a page, and the key that is in it in the way of this node.
fn json_ld_key(html: &str) -> String {
    let start_tag = r#"<script type="application/ld+json">"#;
    let start = html.find(start_tag).expect("missing json-ld script tag") + start_tag.len();
    let end = html[start..].find("</script>").expect("missing closing script tag") + start;
    let raw = &html[start..end];
    let block: Value = serde_json::from_str(raw).expect("valid JSON-LD");
    assert_eq!(block["@context"], "https://schema.org");
    assert!(!raw.replace("https://schema.org", "").contains("://"), "nothing in it that a crawler would follow: {raw}");
    let block = stealth_json_ld(&NODE_SECRET, "@@");
    let (before, after) = block.split_once("@@").expect("a place for the key");
    raw.strip_prefix(before).and_then(|rest| rest.strip_suffix(after)).unwrap_or_else(|| panic!("{raw} is not {block}")).to_owned()
}

#[tokio::test]
async fn test_sourcemap_inline_404_decoy_cross_ip_sigv4_replay_reload_and_200_passthrough() {
    let private_hits = Arc::new(AtomicUsize::new(0));
    let real_js = "export function boot() { return 'real-bundle'; }\n";
    let real_map = r#"{"version":3,"file":"real.js","sources":["src/real.ts"],"mappings":"AAAA"}"#;
    let real_openapi = r#"{"openapi":"3.1.0","info":{"title":"Real Upstream OpenAPI","version":"9.0"}}"#;

    let upstream = Router::new()
        .route("/assets/app.js", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/javascript")], real_js)
        }))
        .route("/assets/app.js.map", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_map)
        }))
        .route("/openapi.json", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_openapi)
        }))
        .route("/api/private", get({
            let hits = Arc::clone(&private_hits);
            move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "real-private-ok")
                }
            }
        }));
    let (upstream_addr, upstream_tx) = spawn_upstream(upstream).await;

    let allowlist: Vec<IpNet> = vec!["10.55.0.0/16".parse().expect("allowlist")];
    let mut policy = test_policy(DeploymentMode::Inline, allowlist.clone());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;
    let reload_policy = policy.clone();

    let (deps, ban_table) = test_deps(allowlist, None);
    let (proxy_addr, _admin_addr, reload, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. Real JS bundle passes byte-for-byte untouched and NEVER gets `//# sourceMappingURL=`.
    let js_resp = client
        .get(format!("http://{proxy_addr}/assets/app.js"))
        .header("X-Forwarded-For", "198.51.100.11")
        .send()
        .await
        .expect("GET /assets/app.js");
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_body = js_resp.text().await.expect("js body");
    assert_eq!(js_body, real_js);
    assert!(!js_body.contains("sourceMappingURL"));

    // 2. Real upstream 200 OK `/assets/app.js.map` & `/openapi.json` pass straight through untouched.
    let map_200 = client
        .get(format!("http://{proxy_addr}/assets/app.js.map"))
        .header("X-Forwarded-For", "198.51.100.11")
        .send()
        .await
        .expect("GET 200 app.js.map");
    assert_eq!(map_200.status(), StatusCode::OK);
    assert!(!map_200.headers().contains_key("link"));
    assert!(!map_200.headers().contains_key("x-request-id"));
    assert!(!map_200.headers().contains_key("x-api-schema-ref"));
    assert_eq!(map_200.text().await.expect("real map"), real_map);

    let openapi_200 = client
        .get(format!("http://{proxy_addr}/openapi.json"))
        .header("X-Forwarded-For", "198.51.100.11")
        .send()
        .await
        .expect("GET 200 openapi.json");
    assert_eq!(openapi_200.status(), StatusCode::OK);
    assert!(!openapi_200.headers().contains_key("link"));
    assert!(!openapi_200.headers().contains_key("x-request-id"));
    assert!(!openapi_200.headers().contains_key("x-api-schema-ref"));
    assert_eq!(openapi_200.text().await.expect("real openapi"), real_openapi);

    // 3. Allowlisted IP sees real upstream 404 on missing SourceMap paths.
    let allow_404 = client
        .get(format!("http://{proxy_addr}/_next/static/chunks/app.js.map"))
        .header("X-Forwarded-For", "10.55.1.1")
        .send()
        .await
        .expect("allowlisted 404 map");
    assert_eq!(allow_404.status(), StatusCode::NOT_FOUND);

    // 4. Non-allowlisted IP on upstream 404 SourceMap path gets synthetic SourceMap v3 decoy.
    let decoy_resp = client
        .get(format!("http://{proxy_addr}/_next/static/chunks/app.js.map"))
        .header("X-Forwarded-For", "198.51.100.11")
        .send()
        .await
        .expect("GET 404 sourcemap decoy");
    assert_eq!(decoy_resp.status(), StatusCode::OK);
    assert_eq!(
        decoy_resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let decoy_text = decoy_resp.text().await.expect("sourcemap text");
    PassiveOnlySanitizer::sanitize(&decoy_text, &format!("http://{proxy_addr}")).expect("passive sourcemap");
    let map_json: Value = serde_json::from_str(&decoy_text).expect("valid sourcemap json");
    assert_eq!(map_json["version"], 3);
    let sources: Vec<&str> = map_json["sourcesContent"].as_array().expect("sources").iter().filter_map(Value::as_str).collect();
    let (settings, export_path) = (sources[0], bait_in(sources[1]));
    let ReaderKeys { aws_key_id: akia, aws_secret, bearer, .. } = keys_of([198, 51, 100, 11]);
    assert!([&akia, &aws_secret, &bearer].iter().all(|key| settings.contains(key.as_str())), "{settings}");

    // 5. Cross-IP AWS SigV4 replay, Bearer replay, and Route follow-up all block with 0 upstream hits.
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let sigv4_replay = client
        .get(format!("http://{proxy_addr}/api/private"))
        .header("X-Forwarded-For", "203.0.113.10")
        .header("Authorization", &sigv4)
        .send()
        .await
        .expect("sigv4 replay");
    assert_eq!(sigv4_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))), None, now_ms()),
        BanVerdict::Drop
    );

    let bearer_replay = client
        .get(format!("http://{proxy_addr}/api/private"))
        .header("X-Forwarded-For", "203.0.113.11")
        .header("Authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .expect("bearer replay");
    assert_eq!(bearer_replay.status(), StatusCode::FORBIDDEN);

    let route_followup = client
        .get(format!("http://{proxy_addr}{export_path}"))
        .header("X-Forwarded-For", "203.0.113.12")
        .send()
        .await
        .expect("route followup");
    // A link may have been followed by a crawler: the tarpit, where that API wants a token, and not the door.
    assert_eq!(route_followup.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12))), None, now_ms()), BanVerdict::Tarpit);
    assert_eq!(private_hits.load(Ordering::SeqCst), 0);

    // 6. SIGHUP hot-reload with a brand-new CanaryEngine re-registers SourceMap AKIA cleanly.
    reload
        .apply(reload_policy, fresh_engine(), None)
        .expect("reload apply");
    let reloaded_replay = client
        .get(format!("http://{proxy_addr}/api/private"))
        .header("X-Forwarded-For", "203.0.113.13")
        .header("Authorization", &sigv4)
        .send()
        .await
        .expect("post-reload sigv4 replay");
    assert_eq!(reloaded_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(private_hits.load(Ordering::SeqCst), 0);

    let _ = shutdown.send(true);
    let _ = upstream_tx.send(true);
}

#[tokio::test]
async fn test_inline_html_json_ld_api_key_non_url_and_cross_ip_replay() {
    let orders_hits = Arc::new(AtomicUsize::new(0));
    let upstream = Router::new()
        .route("/page", get(|| async {
            (
                StatusCode::OK,
                [(CONTENT_TYPE, "text/html; charset=utf-8")],
                "<!doctype html><html><body><h1>Catalog</h1></body></html>",
            )
        }))
        .route("/api/orders", get({
            let hits = Arc::clone(&orders_hits);
            move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "real-orders")
                }
            }
        }));
    let (upstream_addr, upstream_tx) = spawn_upstream(upstream).await;

    let allowlist: Vec<IpNet> = vec!["10.66.0.0/16".parse().expect("allowlist")];
    let mut policy = test_policy(DeploymentMode::Inline, allowlist.clone());
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.inject_web_canaries = true;
    let reload_policy = policy.clone();

    let (deps, ban_table) = test_deps(allowlist, None);
    let (proxy_addr, admin_addr, reload, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. The page has JSON-LD without a link, with a planted API key in it.
    let html = client
        .get(format!("http://{proxy_addr}/page"))
        .header("X-Forwarded-For", "198.51.100.20")
        .send()
        .await
        .expect("GET /page")
        .text()
        .await
        .expect("html body");
    PassiveOnlySanitizer::sanitize(&html, &format!("http://{proxy_addr}")).expect("passive injected html");
    let api_key = json_ld_key(&html);
    assert!(!api_key.is_empty());

    // Admin bait-snippet exposes a live stealth json_ld_api_key (distinct from polymorphic per-path key).
    let snippet: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("bait snippet")
        .json()
        .await
        .expect("snippet json");
    let snippet_key = snippet["json_ld_api_key"].as_str().expect("snippet json_ld_api_key");
    assert!(!snippet_key.is_empty());
    assert_eq!(snippet["header_name"], "Link");
    assert_eq!(snippet["request_id_header"], "X-Request-Id");

    // 2. Allowlisted IP receives clean upstream HTML with zero JSON-LD injection.
    let allow_html = client
        .get(format!("http://{proxy_addr}/page"))
        .header("X-Forwarded-For", "10.66.0.9")
        .send()
        .await
        .expect("allowlisted /page")
        .text()
        .await
        .expect("allowlisted html");
    assert!(!allow_html.contains("application/ld+json"));

    // 3. Replaying harvested JSON-LD ApiKey via X-Api-Key from fresh IP triggers CanaryTripped (403).
    let replay = client
        .get(format!("http://{proxy_addr}/api/orders"))
        .header("X-Forwarded-For", "203.0.113.20")
        .header("X-Api-Key", &api_key)
        .send()
        .await
        .expect("x-api-key replay");
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(orders_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))), None, now_ms()),
        BanVerdict::Drop
    );

    // 4. Reload survival: X-Api-Key replay from fresh IP still blocks after reload.
    reload
        .apply(reload_policy, fresh_engine(), None)
        .expect("reload apply");
    let replay_after_reload = client
        .get(format!("http://{proxy_addr}/api/orders"))
        .header("X-Forwarded-For", "203.0.113.21")
        .header("X-Api-Key", &api_key)
        .send()
        .await
        .expect("post-reload x-api-key replay");
    assert_eq!(replay_after_reload.status(), StatusCode::FORBIDDEN);
    assert_eq!(orders_hits.load(Ordering::SeqCst), 0);

    let _ = shutdown.send(true);
    let _ = upstream_tx.send(true);
}

#[tokio::test]
async fn test_graphql_and_openapi_standalone_and_inline_404_vs_200_passthrough() {
    let client = reqwest::Client::new();

    // --- Part A: Standalone GraphQL (GET/POST), OpenAPI, Swagger, and SourceMap traps ---
    let policy_s = test_policy(DeploymentMode::Standalone, Vec::new());
    let (deps_s, ban_table_s) = test_deps(Vec::new(), None);
    let (standalone_addr, _admin_s, _reload_s, shut_s) =
        spawn_haldir(HttpServerConfig::new(policy_s), deps_s).await;

    let gql_resp = client
        .post(format!("http://{standalone_addr}/graphql"))
        .header("X-Forwarded-For", "198.51.100.30")
        .json(&json!({ "query": "{ __schema { queryType { name } types { name } } }" }))
        .send()
        .await
        .expect("POST /graphql standalone");
    assert_eq!(gql_resp.status(), StatusCode::OK);
    let gql_text = gql_resp.text().await.expect("graphql body");
    PassiveOnlySanitizer::sanitize(&gql_text, &format!("http://{standalone_addr}")).expect("passive graphql");
    let gql_json: Value = serde_json::from_str(&gql_text).expect("graphql json");
    assert_eq!(gql_json["data"]["__schema"]["queryType"]["name"], "Query");
    let gql_types = gql_json["data"]["__schema"]["types"].as_array().expect("types array");
    // As tools need it: every type that a field names is there.
    for name in gql_types.iter().filter_map(|kind| kind["fields"].as_array()).flatten().filter_map(|field| field["type"]["name"].as_str()) {
        assert!(gql_types.iter().any(|kind| kind["name"] == name), "{name} is missing: {gql_text}");
    }
    let gql_route = bait_in(&gql_text);
    let keys = keys_of([198, 51, 100, 30]);
    assert!(gql_text.contains(&keys.api_key), "{gql_text}");

    let openapi_resp = client
        .get(format!("http://{standalone_addr}/openapi.json"))
        .header("X-Forwarded-For", "198.51.100.30")
        .send()
        .await
        .expect("GET /openapi.json standalone");
    assert_eq!(openapi_resp.status(), StatusCode::OK);
    let openapi_text = openapi_resp.text().await.expect("openapi text");
    PassiveOnlySanitizer::sanitize(&openapi_text, &format!("http://{standalone_addr}")).expect("passive openapi");
    let openapi_json: Value = serde_json::from_str(&openapi_text).expect("openapi json");
    let openapi_route = bait_in(&openapi_text);
    assert!(openapi_json["paths"][&openapi_route].is_object(), "{openapi_text}");
    let openapi_api_key = keys.api_key;
    assert!(openapi_text.contains(&openapi_api_key) && openapi_text.contains(&keys.bearer), "{openapi_text}");

    // Following seeded GraphQL & OpenAPI routes traps callers in BanTable.
    for (ip, trap_path) in [("198.51.100.31", gql_route.as_str()), ("198.51.100.32", openapi_route.as_str())] {
        let _ = client
            .get(format!("http://{standalone_addr}{trap_path}"))
            .header("X-Forwarded-For", ip)
            .send()
            .await
            .expect("follow seeded route");
        assert_eq!(
            ban_table_s.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Tarpit,
            "after following {trap_path}"
        );
    }

    // Using the API key of the OpenAPI file via X-Api-Key traps caller in BanTable.
    let _ = client
        .get(format!("http://{standalone_addr}/api/probe"))
        .header("X-Forwarded-For", "198.51.100.33")
        .header("X-Api-Key", &openapi_api_key)
        .send()
        .await
        .expect("replay openapi api key");
    assert_eq!(
        ban_table_s.check(&ActorKey::Ip("198.51.100.33".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // An actor that is locked out, asking for POST /graphql or GET /swagger.json gets 403 immediately.
    let dropped_gql = client
        .post(format!("http://{standalone_addr}/graphql"))
        .header("X-Forwarded-For", "198.51.100.33")
        .json(&json!({ "query": "{ __typename }" }))
        .send()
        .await
        .expect("dropped POST /graphql");
    assert_eq!(dropped_gql.status(), StatusCode::FORBIDDEN);
    let _ = shut_s.send(true);

    // --- Part B: Inline 404 fallback synthesizes GraphQL/OpenAPI vs real 200 OK pass-through ---
    let empty_upstream = Router::new().route("/ok", get(|| async { (StatusCode::OK, "ok") }));
    let (up_404_addr, up_404_tx) = spawn_upstream(empty_upstream).await;
    let mut policy_404 = test_policy(DeploymentMode::Inline, Vec::new());
    policy_404.http.upstream_url = Some(format!("http://{up_404_addr}"));
    policy_404.http.inject_web_canaries = true;
    let (deps_404, ban_table_404) = test_deps(Vec::new(), None);
    let (proxy_404, _, _, shut_404) =
        spawn_haldir(HttpServerConfig::new(policy_404), deps_404).await;

    let inline_gql = client
        .post(format!("http://{proxy_404}/graphql"))
        .header("X-Forwarded-For", "198.51.100.35")
        .json(&json!({ "query": "{ __schema { queryType { name } } }" }))
        .send()
        .await
        .expect("inline 404 POST /graphql");
    assert_eq!(inline_gql.status(), StatusCode::OK);
    let inline_gql_text = inline_gql.text().await.expect("inline graphql");
    let inline_gql_json: Value = serde_json::from_str(&inline_gql_text).expect("inline graphql json");
    assert_eq!(inline_gql_json["data"]["__schema"]["queryType"]["name"], "Query");
    let inline_route = bait_in(&inline_gql_text);
    let inline_trap = client
        .get(format!("http://{proxy_404}{inline_route}"))
        .header("X-Forwarded-For", "198.51.100.36")
        .send()
        .await
        .expect("inline follow graphql route");
    assert_eq!(inline_trap.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(ban_table_404.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 36))), None, now_ms()), BanVerdict::Tarpit);
    let _ = shut_404.send(true);
    let _ = up_404_tx.send(true);

    // Real 200 OK GraphQL & Swagger upstream pass straight through untouched.
    let real_gql = r#"{"data":{"service":"real-graphql-api"}}"#;
    let real_swagger = r#"{"swagger":"2.0","info":{"title":"Real Swagger"}}"#;
    let real_upstream = Router::new()
        .route("/graphql", post(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_gql)
        }))
        .route("/swagger.json", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_swagger)
        }));
    let (up_200_addr, up_200_tx) = spawn_upstream(real_upstream).await;
    let mut policy_200 = test_policy(DeploymentMode::Inline, Vec::new());
    policy_200.http.upstream_url = Some(format!("http://{up_200_addr}"));
    policy_200.http.inject_web_canaries = true;
    let (deps_200, _) = test_deps(Vec::new(), None);
    let (proxy_200, _, _, shut_200) =
        spawn_haldir(HttpServerConfig::new(policy_200), deps_200).await;

    let pass_gql = client
        .post(format!("http://{proxy_200}/graphql"))
        .header("X-Forwarded-For", "198.51.100.37")
        .json(&json!({ "query": "{ service }" }))
        .send()
        .await
        .expect("200 POST /graphql");
    assert_eq!(pass_gql.status(), StatusCode::OK);
    assert!(!pass_gql.headers().contains_key("link"));
    assert!(!pass_gql.headers().contains_key("x-request-id"));
    assert!(!pass_gql.headers().contains_key("x-api-schema-ref"));
    assert_eq!(pass_gql.text().await.expect("real gql body"), real_gql);

    let pass_swagger = client
        .get(format!("http://{proxy_200}/swagger.json"))
        .header("X-Forwarded-For", "198.51.100.37")
        .send()
        .await
        .expect("200 GET /swagger.json");
    assert_eq!(pass_swagger.status(), StatusCode::OK);
    assert!(!pass_swagger.headers().contains_key("link"));
    assert!(!pass_swagger.headers().contains_key("x-request-id"));
    assert!(!pass_swagger.headers().contains_key("x-api-schema-ref"));
    assert_eq!(pass_swagger.text().await.expect("real swagger"), real_swagger);

    let _ = shut_200.send(true);
    let _ = up_200_tx.send(true);
}

#[tokio::test]
async fn test_stateful_mcp_multistep_resources_prompts_bounded_eviction_and_sigv4_replay() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("mcp.db")).expect("open sqlite");

    let policy = test_policy(DeploymentMode::Standalone, Vec::new());
    let reload_policy = policy.clone();
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_max_sessions = 4;

    let (deps, ban_table) = test_deps(Vec::new(), Some(store.clone()));
    let (addr, admin_addr, reload, shutdown) = spawn_haldir(cfg, deps).await;
    let client = reqwest::Client::new();
    let server = mcp_server();
    let (query, roles, secret) = (server.tool(McpTool::Query), server.tool(McpTool::Roles), server.tool(McpTool::Secret));
    let (step, next, cursor) = (server.word(McpWord::Step), server.word(McpWord::NextTool), server.word(McpWord::Cursor));

    // 1. initialize advertises tools, resources, and prompts capabilities.
    let init = client
        .post(format!("http://{addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.51")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))
        .send()
        .await
        .expect("mcp initialize");
    assert_eq!(init.status(), StatusCode::OK);
    let session_id = init
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id")
        .to_owned();
    let init_json: Value = init.json().await.expect("init json");
    let caps = &init_json["result"]["capabilities"];
    assert!(caps["tools"].is_object());
    assert!(caps["resources"].is_object());
    assert!(caps["prompts"].is_object());

    // 2. tools/list exposes all 5 chained bait tools.
    let list_tools: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .header("X-Forwarded-For", "198.51.100.51")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .expect("tools/list")
        .json()
        .await
        .expect("tools/list json");
    let tool_names: Vec<&str> = list_tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names.len(), 5);
    for expected in [McpTool::Export, McpTool::Override, McpTool::Query, McpTool::Roles, McpTool::Secret] {
        assert!(tool_names.contains(&server.tool(expected)), "missing MCP tool {expected:?}");
    }

    // 3. 3-step chained tools/call: rows of a table -> a role -> a secret.
    let call_tool = |id: u64, name: &str| {
        let c = client.clone();
        let sid = session_id.clone();
        let name = name.to_owned();
        async move {
            let resp: Value = c
                .post(format!("http://{addr}/mcp"))
                .header("Mcp-Session-Id", &sid)
                .header("X-Forwarded-For", "198.51.100.51")
                .json(&json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": { "name": name, "arguments": {} }
                }))
                .send()
                .await
                .expect("tools/call")
                .json()
                .await
                .expect("tools/call json");
            let text = resp["result"]["content"][0]["text"].as_str().expect("tool text");
            PassiveOnlySanitizer::sanitize(text, "http://127.0.0.1").expect("passive mcp tool");
            serde_json::from_str::<Value>(text).expect("tool json payload")
        }
    };

    let step1 = call_tool(3, query).await;
    assert_eq!(step1[step], 1);
    assert_eq!(step1[next], roles);

    let step2 = call_tool(4, roles).await;
    assert_eq!(step2[step], 2);
    assert_eq!(step2[next], secret);
    let akia = step2["AccessKey"]["AccessKeyId"].as_str().expect("mcp akia").to_owned();
    assert!(akia.starts_with("AKIA") && akia.len() == 20, "bad mcp akia: {akia}");
    let cursor2 = step2[cursor].as_str().expect("cursor2").to_owned();

    let step3 = call_tool(5, secret).await;
    assert_eq!(step3[step], 3);
    assert_eq!(step3[server.word(McpWord::Before)], cursor2);

    // 4. resources/list & resources/read (all 3 decoys + unknown URI -32602).
    let list_res: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "id": 6, "method": "resources/list" }))
        .send()
        .await
        .expect("resources/list")
        .json()
        .await
        .expect("resources/list json");
    let res_uris: Vec<&str> = list_res["result"]["resources"]
        .as_array()
        .expect("resources array")
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    for expected in &server.resources {
        assert!(res_uris.contains(&expected.as_str()), "missing resource {expected}");
    }

    for (idx, uri) in server.resources.iter().enumerate() {
        let read_res: Value = client
            .post(format!("http://{addr}/mcp"))
            .header("Mcp-Session-Id", &session_id)
            .header("X-Forwarded-For", "198.51.100.51")
            .json(&json!({
                "jsonrpc": "2.0", "id": 10 + idx, "method": "resources/read",
                "params": { "uri": uri }
            }))
            .send()
            .await
            .expect("resources/read")
            .json()
            .await
            .expect("resources/read json");
        let content = &read_res["result"]["contents"][0];
        assert_eq!(content["uri"], *uri);
        let text = content["text"].as_str().expect("resource text");
        PassiveOnlySanitizer::sanitize(text, "http://127.0.0.1").expect("passive resource");
        if idx == 0 {
            assert!(text.contains(&akia));
        }
    }

    let bad_res: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0", "id": 19, "method": "resources/read",
            "params": { "uri": "config://prod/nonexistent" }
        }))
        .send()
        .await
        .expect("unknown resource")
        .json()
        .await
        .expect("unknown resource json");
    assert_eq!(bad_res["error"]["code"], -32602);

    // 5. prompts/list & prompts/get (both decoys + unknown -32602).
    let list_prompts: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "id": 20, "method": "prompts/list" }))
        .send()
        .await
        .expect("prompts/list")
        .json()
        .await
        .expect("prompts/list json");
    let prompt_names: Vec<&str> = list_prompts["result"]["prompts"]
        .as_array()
        .expect("prompts array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    for expected in &server.prompts {
        assert!(prompt_names.contains(&expected.as_str()), "missing prompt {expected}");
    }

    let got_prompt: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0", "id": 21, "method": "prompts/get",
            "params": { "name": server.prompts[0] }
        }))
        .send()
        .await
        .expect("prompts/get")
        .json()
        .await
        .expect("prompts/get json");
    let prompt_text = got_prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("prompt text");
    assert!(prompt_text.contains(query));
    PassiveOnlySanitizer::sanitize(prompt_text, "http://127.0.0.1").expect("passive prompt");

    let bad_prompt: Value = client
        .post(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0", "id": 22, "method": "prompts/get",
            "params": { "name": "does_not_exist" }
        }))
        .send()
        .await
        .expect("unknown prompt")
        .json()
        .await
        .expect("unknown prompt json");
    assert_eq!(bad_prompt["error"]["code"], -32602);

    // 6. DELETE /mcp cleans up mcp_progress so the same session restarts at step 1.
    let del = client
        .delete(format!("http://{addr}/mcp"))
        .header("Mcp-Session-Id", &session_id)
        .send()
        .await
        .expect("DELETE /mcp");
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    let after_del = call_tool(23, query).await;
    assert_eq!(after_del[step], 1);

    // 7. Bounded mcp_progress eviction under flood (max_sessions = 4):
    // Flood 24 distinct sessions with step 1, then re-probe all 24 -> at most 4 can reach step 2.
    for i in 0..24usize {
        let resp: Value = client
            .post(format!("http://{addr}/mcp"))
            .header("Mcp-Session-Id", format!("flood-{i}"))
            .header("X-Forwarded-For", "198.51.100.55")
            .json(&json!({
                "jsonrpc": "2.0", "id": 100 + i, "method": "tools/call",
                "params": { "name": query, "arguments": {} }
            }))
            .send()
            .await
            .expect("flood step 1")
            .json()
            .await
            .expect("flood step 1 json");
        let body: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"].as_str().expect("text"),
        )
        .expect("json");
        assert_eq!(body[step], 1);
    }
    let mut survived = 0usize;
    for i in 0..24usize {
        let resp: Value = client
            .post(format!("http://{addr}/mcp"))
            .header("Mcp-Session-Id", format!("flood-{i}"))
            .header("X-Forwarded-For", "198.51.100.55")
            .json(&json!({
                "jsonrpc": "2.0", "id": 200 + i, "method": "tools/call",
                "params": { "name": roles, "arguments": {} }
            }))
            .send()
            .await
            .expect("flood step 2")
            .json()
            .await
            .expect("flood step 2 json");
        let body: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"].as_str().expect("text"),
        )
        .expect("json");
        if body[step] == 2 {
            survived += 1;
        }
    }
    assert!(
        survived <= 4,
        "mcp_progress must stay bounded to max_sessions=4, but {survived} sessions survived"
    );

    // 8. Cross-IP AWS SigV4 replay of MCP harvested AKIA triggers block on /_haldir/check,
    // including after SIGHUP hot-reload with a fresh CanaryEngine.
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let replay = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.51")
        .header("X-Forwarded-Uri", "/api/v1/secrets")
        .header("Authorization", &sigv4)
        .send()
        .await
        .expect("mcp akia replay");
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(replay.headers().get("x-haldir-decision").expect("decision"), "block");
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51))), None, now_ms()),
        BanVerdict::Drop
    );

    reload
        .apply(reload_policy, fresh_engine(), None)
        .expect("reload apply");
    let replay_reloaded = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.52")
        .header("X-Forwarded-Uri", "/api/v1/secrets")
        .header("Authorization", &sigv4)
        .send()
        .await
        .expect("post-reload mcp akia replay");
    assert_eq!(replay_reloaded.status(), StatusCode::FORBIDDEN);
    assert_eq!(replay_reloaded.headers().get("x-haldir-decision").expect("decision"), "block");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let counts = store.count_rows_async().await.expect("sqlite counts");
    assert!(counts.canary_trips >= 6, "expected durable MCP trips in SQLite, got {}", counts.canary_trips);

    let _ = shutdown.send(true);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_auto_camouflage_italian_woocommerce_and_fail_open_on_closed_upstream() {
    // Part A: Real loopback Italian WooCommerce upstream with hostile CSS/JS/XSS and >128 KiB UTF-8 tail.
    let mut home_html = String::from(
        r#"<!doctype html><html lang="it-IT"><head><meta charset="utf-8">
<title><script>alert(1)</script>Bottega del Cuoio — Pelletteria Artigianale</title>
<link rel="stylesheet" href="/wp-content/themes/bottega/style.css?ver=6.7">
<link rel="stylesheet" href="https://evil.example/tracker.css">
</head><body class="home woocommerce woocommerce-page">
<nav><a href="/prodotto/borsa-toscana">Borsa</a><a href="/collezione/autunno">Autunno</a>
<a href="javascript:alert(1)">Bad</a></nav><!-- padding:"#,
    );
    home_html.push_str(&"è".repeat(70_000)); // >140 KiB multibyte UTF-8 forces 128 KiB streaming cap!
    home_html.push_str("--></body></html>");
    let home_arc = Arc::new(home_html);

    let woo_app = Router::new()
        .route("/", get({
            let html = Arc::clone(&home_arc);
            move || {
                let html = Arc::clone(&html);
                async move {
                    (
                        StatusCode::OK,
                        [
                            (CONTENT_TYPE, "text/html; charset=utf-8"),
                            (SERVER, "nginx/1.26.2"),
                        ],
                        (*html).clone(),
                    )
                }
            }
        }))
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                [(CONTENT_TYPE, "text/html; charset=utf-8")],
                "<html><body><h1>Pagina non trovata</h1></body></html>",
            )
        });
    let (woo_addr, woo_tx) = spawn_upstream(woo_app).await;

    let mut policy = test_policy(DeploymentMode::Standalone, Vec::new());
    policy.http.auto_camouflage = true;
    policy.http.camouflage_probe_url = Some(format!("http://{woo_addr}"));
    policy.http.maze_template = MazeTemplate::Enterprise;
    let disable_camo_policy = {
        let mut p = policy.clone();
        p.http.auto_camouflage = false;
        p.http.maze_template = MazeTemplate::Wordpress;
        p
    };

    let (deps, ban_table) = test_deps(Vec::new(), None);
    let (addr, _admin_addr, reload, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;

    // Pre-mark attacker IP as Tarpit so every request renders the live CognitiveTarpit node.
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    let client = reqwest::Client::new();
    let mut camouflaged_body = String::new();
    let mut camouflaged_server = None;
    for _ in 0..40 {
        let resp = client
            .get(format!("http://{addr}/prodotto/borsa"))
            .header("X-Forwarded-For", "198.51.100.77")
            .send()
            .await
            .expect("probe camouflaged tarpit");
        assert_eq!(resp.status(), StatusCode::OK);
        let srv = resp.headers().get(SERVER).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = resp.text().await.expect("tarpit body");
        if body.contains("Bottega del Cuoio") {
            camouflaged_body = body;
            camouflaged_server = srv;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        camouflaged_body.contains("Bottega del Cuoio"),
        "expected auto-camouflaged title after probe swap, got: {camouflaged_body}"
    );
    assert!(camouflaged_body.contains(r#"<html lang="it-IT">"#));
    assert!(camouflaged_body.contains(r#"<link rel="stylesheet" href="/wp-content/themes/bottega/style.css">"#));
    assert!(camouflaged_body.contains(r#"class="home woocommerce woocommerce-page""#));
    assert!(camouflaged_body.contains("/prodotto/") || camouflaged_body.contains("/collezione/"));
    assert!(!camouflaged_body.contains("evil.example"));
    assert!(!camouflaged_body.contains("javascript:"));
    assert!(!camouflaged_body.contains("<script"));
    assert_eq!(camouflaged_server.as_deref(), Some("nginx/1.26.2"));
    PassiveOnlySanitizer::sanitize(&camouflaged_body, "http://127.0.0.1")
        .expect("camouflaged tarpit must pass PassiveOnlySanitizer");

    // Reload disabling auto_camouflage reverts cleanly to configured WordPress template.
    reload
        .apply(disable_camo_policy, fresh_engine(), None)
        .expect("reload disable camouflage");
    let reverted = client
        .get(format!("http://{addr}/prodotto/borsa"))
        .header("X-Forwarded-For", "198.51.100.77")
        .send()
        .await
        .expect("reverted tarpit");
    assert!(reverted.headers().get(SERVER).is_none());
    assert!(is_wordpress(&reverted.text().await.expect("reverted body")));

    let _ = shutdown.send(true);
    let _ = woo_tx.send(true);

    // Part B: Closed / unreachable camouflage_probe_url fails open cleanly to configured maze_template.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("temp bind");
    let closed_addr = closed_listener.local_addr().expect("temp addr");
    drop(closed_listener);

    let mut fail_open_policy = test_policy(DeploymentMode::Standalone, Vec::new());
    fail_open_policy.http.auto_camouflage = true;
    fail_open_policy.http.camouflage_probe_url = Some(format!("http://{closed_addr}"));
    fail_open_policy.http.maze_template = MazeTemplate::Wordpress;
    let (deps_fo, ban_table_fo) = test_deps(Vec::new(), None);
    let (addr_fo, _, _, shut_fo) =
        spawn_haldir(HttpServerConfig::new(fail_open_policy), deps_fo).await;

    ban_table_fo.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    let fo_resp = client
        .get(format!("http://{addr_fo}/catalog/item"))
        .header("X-Forwarded-For", "198.51.100.77")
        .send()
        .await
        .expect("fail-open tarpit");
    assert_eq!(fo_resp.status(), StatusCode::OK);
    let fo_body = fo_resp.text().await.expect("fail-open body");
    assert!(
        is_wordpress(&fo_body),
        "expected fail-open fallback to WordPress maze, got: {fo_body}"
    );

    let _ = shut_fo.send(true);

    // Part C: Redirecting upstream (302) is NOT followed (Policy::none()) and fails open cleanly.
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_app = Router::new()
        .route("/", get(|| async {
            (
                StatusCode::FOUND,
                [(axum::http::header::LOCATION, "/redirect-target")],
                "",
            )
        }))
        .route("/redirect-target", get({
            let h = Arc::clone(&redirect_hits);
            move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "<html><head><title>Should Never Follow</title></head></html>")
                }
            }
        }));
    let (redir_addr, redir_tx) = spawn_upstream(redirect_app).await;
    let mut redir_policy = test_policy(DeploymentMode::Standalone, Vec::new());
    redir_policy.http.auto_camouflage = true;
    redir_policy.http.camouflage_probe_url = Some(format!("http://{redir_addr}"));
    redir_policy.http.maze_template = MazeTemplate::Wordpress;
    let (deps_r, ban_table_r) = test_deps(Vec::new(), None);
    let (addr_r, _, _, shut_r) =
        spawn_haldir(HttpServerConfig::new(redir_policy), deps_r).await;
    ban_table_r.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    let redir_body = client
        .get(format!("http://{addr_r}/catalog/item"))
        .header("X-Forwarded-For", "198.51.100.77")
        .send()
        .await
        .expect("redirect fail-open")
        .text()
        .await
        .expect("redirect body");
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0, "Policy::none() must never follow redirects");
    assert!(is_wordpress(&redir_body));
    assert!(!redir_body.contains("Should Never Follow"));

    let _ = shut_r.send(true);
    let _ = redir_tx.send(true);
}

#[tokio::test]
async fn test_mcp_session_id_bounds_legacy_400_and_static_jsonrpc_errors() {
    let policy = test_policy(DeploymentMode::Standalone, Vec::new());
    let (deps, _) = test_deps(Vec::new(), None);
    let (addr, _admin_addr, _reload, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. Empty, whitespace, oversized (>128B), and invalid-char Mcp-Session-Id headers all mint
    // fresh bounded session IDs instead of colliding on "" or storing multi-KiB keys.
    let oversized = "a".repeat(256);
    let mut minted_ids = Vec::new();
    for bad_header in ["", "   ", oversized.as_str(), "bad<id>value"] {
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .header("Mcp-Session-Id", bad_header)
            .header("X-Forwarded-For", "198.51.100.81")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": mcp_server().tool(McpTool::Query), "arguments": {} }
            }))
            .send()
            .await
            .expect("POST /mcp with bad session id");
        assert_eq!(resp.status(), StatusCode::OK);
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("minted mcp-session-id")
            .to_owned();
        assert!(sid.replace('-', "").len() == 32 && sid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'), "bad minted id: {sid}");
        assert_ne!(sid, bad_header);
        minted_ids.push(sid);
        let body: Value = resp.json().await.expect("mcp json");
        let inner: Value = serde_json::from_str(
            body["result"]["content"][0]["text"].as_str().expect("tool text"),
        )
        .expect("tool inner json");
        assert_eq!(inner[mcp_server().word(McpWord::Step)], 1, "invalid headers must not share session state");
    }
    assert_ne!(minted_ids[0], minted_ids[1], "two empty headers must mint distinct IDs");

    // 2. Legacy POST /messages rejects empty, oversized, and invalid sessionId with 400 Bad Request.
    let oversized_query = "x".repeat(200);
    for bad_qs in ["", oversized_query.as_str(), "bad%20id"] {
        let resp = client
            .post(format!("http://{addr}/messages?sessionId={bad_qs}"))
            .header("X-Forwarded-For", "198.51.100.82")
            .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
            .send()
            .await
            .expect("POST /messages bad sessionId");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 for sessionId={bad_qs}");
    }

    // 3. Unknown method/resource/prompt return JSON-RPC errors. They repeat a name, but nothing else that a visitor wrote.
    let bad_method: Value = client
        .post(format!("http://{addr}/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "attacker_probe_<script>" }))
        .send()
        .await
        .expect("unknown method")
        .json()
        .await
        .expect("unknown method json");
    assert_eq!(bad_method["error"]["code"], -32601);
    assert_eq!(bad_method["error"]["message"], "Method not found");

    let bad_res: Value = client
        .post(format!("http://{addr}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "resources/read",
            "params": { "uri": "config://<script>" }
        }))
        .send()
        .await
        .expect("unknown resource")
        .json()
        .await
        .expect("unknown resource json");
    assert_eq!(bad_res["error"]["code"], -32602);
    assert_eq!(bad_res["error"]["message"], mcp_server().unknown(McpThing::Resource, ""));

    let bad_prompt: Value = client
        .post(format!("http://{addr}/mcp"))
        .json(&json!({
            "jsonrpc": "2.0", "id": 5, "method": "prompts/get",
            "params": { "name": "x'; DROP" }
        }))
        .send()
        .await
        .expect("unknown prompt")
        .json()
        .await
        .expect("unknown prompt json");
    assert_eq!(bad_prompt["error"]["code"], -32602);
    assert_eq!(bad_prompt["error"]["message"], mcp_server().unknown(McpThing::Prompt, ""));

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_forward_auth_isolated_check_catches_json_ld_bearer_akia_and_route_canaries() {
    let mut policy = test_policy(DeploymentMode::ForwardAuth, Vec::new());
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    let (deps, _ban_table) = test_deps(Vec::new(), None);
    let mut cfg = HttpServerConfig::new(policy);
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;

    let server = HaldirHttpServer::bind(cfg, deps).expect("bind forward_auth");
    let local_addr = server.local_addr();
    let admin_addr = server.admin_addr();
    let check_addr = server.check_addr().expect("isolated check_addr");
    let (shutdown, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let client = reqwest::Client::new();

    // Harvest JSON-LD ApiKey, SourceMap AKIA/Bearer/Route, and MCP AKIA from live listeners.
    let snippet: Value = client
        .get(format!("http://{admin_addr}/_haldir/admin/bait-snippet"))
        .send()
        .await
        .expect("bait snippet")
        .json()
        .await
        .expect("snippet json");
    let json_ld_api_key = snippet["json_ld_api_key"].as_str().expect("json_ld_api_key").to_owned();

    let map_json: Value = client
        .get(format!("http://{local_addr}/_next/static/chunks/app.js.map"))
        .header("X-Forwarded-For", "198.51.100.90")
        .send()
        .await
        .expect("sourcemap")
        .json()
        .await
        .expect("sourcemap json");
    let map_text = map_json.to_string();
    let (ReaderKeys { aws_key_id: sm_akia, bearer: sm_bearer, .. }, sm_route) = (keys_of([198, 51, 100, 90]), bait_in(&map_text));
    assert!(map_text.contains(&sm_akia) && map_text.contains(&sm_bearer), "{map_text}");

    let mcp_call: Value = client
        .post(format!("http://{local_addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.91")
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": mcp_server().tool(McpTool::Roles), "arguments": {} }
        }))
        .send()
        .await
        .expect("mcp role")
        .json()
        .await
        .expect("mcp json");
    let mcp_inner: Value = serde_json::from_str(
        mcp_call["result"]["content"][0]["text"].as_str().expect("mcp text"),
    )
    .expect("mcp inner json");
    let mcp_akia = mcp_inner["AccessKey"]["AccessKeyId"].as_str().expect("mcp akia").to_owned();

    // Every harvested canary trips isolated data-plane /_haldir/check from fresh IPs.
    let sm_sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={sm_akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let mcp_sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={mcp_akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let cases = [
        ("json_ld_api_key", "203.0.113.61", "/api/v1/items", Some(("X-Api-Key", json_ld_api_key))),
        ("sourcemap_bearer", "203.0.113.62", "/api/v1/items", Some(("Authorization", format!("Bearer {sm_bearer}")))),
        ("sourcemap_akia", "203.0.113.63", "/api/v1/items", Some(("Authorization", sm_sigv4))),
        ("mcp_akia", "203.0.113.64", "/api/v1/items", Some(("Authorization", mcp_sigv4))),
        ("sourcemap_route", "203.0.113.65", sm_route.as_str(), None),
    ];
    for (label, ip, fwd_uri, auth_hdr) in cases {
        let mut req = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", ip)
            .header("X-Forwarded-Uri", fwd_uri);
        if let Some((k, v)) = auth_hdr {
            req = req.header(k, v);
        }
        let resp = req.send().await.expect("check request");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "expected 403 for {label}");
        assert_eq!(
            resp.headers().get("x-haldir-decision").and_then(|v| v.to_str().ok()),
            Some(if label == "sourcemap_route" { "tarpit" } else { "block" }),
            "{label}"
        );
    }

    let _ = shutdown.send(true);
}

#[tokio::test]
async fn test_camouflage_skips_json_root_and_gates_wordpress_headers() {
    let client = reqwest::Client::new();
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78));

    // Part 1: Non-HTML JSON API root must NOT overwrite configured WordPress maze_template.
    let json_api = Router::new().route("/", get(|| async {
        (
            StatusCode::OK,
            [(CONTENT_TYPE, "application/json"), (SERVER, "api-gateway/2.0")],
            r#"{"status":"ok","service":"payments-api"}"#,
        )
    }));
    let (json_addr, json_tx) = spawn_upstream(json_api).await;
    let mut json_policy = test_policy(DeploymentMode::Standalone, Vec::new());
    json_policy.http.auto_camouflage = true;
    json_policy.http.camouflage_probe_url = Some(format!("http://{json_addr}"));
    json_policy.http.maze_template = MazeTemplate::Wordpress;
    let (deps_j, ban_table_j) = test_deps(Vec::new(), None);
    let (addr_j, _, _, shut_j) =
        spawn_haldir(HttpServerConfig::new(json_policy), deps_j).await;
    ban_table_j.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    let wp_resp = client
        .get(format!("http://{addr_j}/wp-json/wp/v2/posts"))
        .header("X-Forwarded-For", "198.51.100.78")
        .send()
        .await
        .expect("json root fallback tarpit");
    assert_eq!(wp_resp.status(), StatusCode::OK);
    assert!(wp_resp.headers().get("link").is_some(), "expected WordPress Link header when uncamouflaged");
    let total: u64 = wp_resp.headers()["x-wp-total"].to_str().expect("text").parse().expect("number");
    assert!(total > 10, "{total}");
    assert!(wp_resp.headers().get(SERVER).is_none());
    assert!(is_wordpress(&wp_resp.text().await.expect("wp body")));
    let _ = shut_j.send(true);
    let _ = json_tx.send(true);

    // Part 2: Camouflaged HTML root suppresses WordPress Link/X-WP-Total headers even when
    // maze_template = Wordpress, and normalizes query/fragment on camouflage_probe_url.
    let html_app = Router::new().route("/", get(|| async {
        (
            StatusCode::OK,
            [(CONTENT_TYPE, "text/html; charset=utf-8"), (SERVER, "nginx/1.26.2")],
            r#"<!doctype html><html lang="it"><head><title>Atelier Roma</title><link rel="stylesheet" href="/css/theme.css"></head><body class="shop"><a href="/articoli/uno">Uno</a></body></html>"#,
        )
    }));
    let (html_addr, html_tx) = spawn_upstream(html_app).await;
    let mut camo_policy = test_policy(DeploymentMode::Standalone, Vec::new());
    camo_policy.http.auto_camouflage = true;
    camo_policy.http.camouflage_probe_url = Some(format!("http://{html_addr}/?utm=1#top"));
    camo_policy.http.maze_template = MazeTemplate::Wordpress;
    let revert_policy = {
        let mut p = camo_policy.clone();
        p.http.auto_camouflage = false;
        p
    };
    let (deps_c, ban_table_c) = test_deps(Vec::new(), None);
    let (addr_c, _, reload_c, shut_c) =
        spawn_haldir(HttpServerConfig::new(camo_policy), deps_c).await;
    ban_table_c.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    let mut matched = false;
    for _ in 0..40 {
        let resp = client
            .get(format!("http://{addr_c}/articoli/test"))
            .header("X-Forwarded-For", "198.51.100.78")
            .send()
            .await
            .expect("camouflaged wp check");
        let has_link = resp.headers().contains_key("link");
        let has_wp_total = resp.headers().contains_key("x-wp-total");
        let srv = resp.headers().get(SERVER).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let body = resp.text().await.expect("camo body");
        if body.contains("Atelier Roma") {
            assert!(!has_link, "WordPress Link header must be suppressed while camouflaged");
            assert!(!has_wp_total, "X-WP-Total header must be suppressed while camouflaged");
            assert_eq!(srv.as_deref(), Some("nginx/1.26.2"));
            matched = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(matched, "camouflage profile failed to activate on normalized probe URL");

    // Part 3: Reload disabling auto_camouflage restores WordPress fallback headers.
    reload_c
        .apply(revert_policy, fresh_engine(), None)
        .expect("reload revert");
    let reverted = client
        .get(format!("http://{addr_c}/wp-json/wp/v2/posts"))
        .header("X-Forwarded-For", "198.51.100.78")
        .send()
        .await
        .expect("reverted wp headers");
    assert!(reverted.headers().contains_key("link"));
    assert!(reverted.headers().contains_key("x-wp-total"));
    assert!(reverted.headers().get(SERVER).is_none());

    let _ = shut_c.send(true);
    let _ = html_tx.send(true);
}

#[tokio::test]
async fn test_auto_camouflage_retries_after_transient_boot_503_and_activates() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let cold_boot_app = Router::new().route(
        "/",
        get({
            let attempts = Arc::clone(&attempts);
            move || {
                let attempts = Arc::clone(&attempts);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(CONTENT_TYPE, "text/plain")],
                            "backend warming up",
                        )
                    } else {
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "text/html; charset=utf-8")],
                            r#"<!doctype html><html lang="it"><head><title>Modernist Cold Boot</title><link rel="stylesheet" href="/assets/boot.css"></head><body><a href="/catalogo/uno">Uno</a></body></html>"#,
                        )
                    }
                }
            }
        }),
    );
    let (up_addr, up_tx) = spawn_upstream(cold_boot_app).await;

    let mut policy = test_policy(DeploymentMode::Standalone, Vec::new());
    policy.http.auto_camouflage = true;
    policy.http.camouflage_probe_url = Some(format!("http://{up_addr}"));
    policy.http.maze_template = MazeTemplate::Wordpress;

    let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 79));
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let (addr, _, _reload, shut) = spawn_haldir(HttpServerConfig::new(policy), deps).await;
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );

    let client = reqwest::Client::new();
    let mut activated = false;
    for _ in 0..40 {
        let body = client
            .get(format!("http://{addr}/catalogo/test"))
            .header("X-Forwarded-For", "198.51.100.79")
            .send()
            .await
            .expect("tarpit response")
            .text()
            .await
            .expect("tarpit text");
        if body.contains("Modernist Cold Boot") {
            activated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        activated,
        "auto-camouflage failed to recover after transient boot 503 (attempts={})",
        attempts.load(Ordering::SeqCst)
    );
    assert!(
        attempts.load(Ordering::SeqCst) >= 2,
        "expected retry after initial 503"
    );

    let _ = shut.send(true);
    let _ = up_tx.send(true);
}
