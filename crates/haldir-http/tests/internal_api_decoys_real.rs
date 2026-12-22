use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use haldir_core::{
    ActorKey, AuditRecord, CanaryEngine, CanaryKind, ContainmentState, DeploymentMode,
    HaldirConfig, KeyRing, KillChainLayer, KillChainStage, PassiveOnlySanitizer,
    classify_audit_event, correlate_audit_records,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x51; 32];
const CANARY_SECRET: [u8; 32] = [0x8B; 32];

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

async fn wait_for_audit_events(
    store: &SqliteStore,
    predicate: impl Fn(&[AuditRecord]) -> bool,
) -> Vec<AuditRecord> {
    for _ in 0..100 {
        let events = store.list_audit_events_async(200).await.expect("list audit events");
        if predicate(&events) {
            return events;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    store.list_audit_events_async(200).await.expect("final list audit events")
}

#[tokio::test]
async fn test_standalone_internal_api_decoys_audit_and_canary_replays() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("internal_api_standalone.db")).expect("sqlite");

    let policy = test_policy(DeploymentMode::Standalone, Vec::new());
    let reload_policy = policy.clone();
    let (deps, ban_table) = test_deps(Vec::new(), Some(store.clone()));
    let (addr, _admin_addr, reload, shutdown) =
        spawn_haldir(HttpServerConfig::new(policy), deps).await;
    let client = reqwest::Client::new();

    // 1. GET /admin/api/users serves realistic paginated JSON with zero "haldir", passes sanitizer,
    //    does NOT immediately block the first read, and seeds live ApiKey/BearerToken/Route canaries.
    let users_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    let users_resp = client
        .get(format!("http://{addr}/admin/api/users"))
        .header("X-Forwarded-For", users_ip.to_string())
        .send()
        .await
        .expect("GET /admin/api/users");
    assert_eq!(users_resp.status(), StatusCode::OK);
    assert_eq!(
        users_resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let users_text = users_resp.text().await.expect("users text");
    assert!(!users_text.to_ascii_lowercase().contains("haldir"), "leaked brand: {users_text}");
    PassiveOnlySanitizer::sanitize(&users_text, "http://127.0.0.1").expect("passive users decoy");

    let users_json: Value = serde_json::from_str(&users_text).expect("valid users json");
    assert_eq!(users_json["page"], 1);
    assert_eq!(users_json["total"], 3);
    let users = users_json["users"].as_array().expect("users array");
    let usernames: Vec<&str> = users.iter().filter_map(|u| u["username"].as_str()).collect();
    assert_eq!(usernames, vec!["svc-billing", "ops-deploy", "audit-bot"]);
    let users_api_key = users[0]["api_key"].as_str().expect("svc-billing api_key").to_owned();
    let users_bearer = users[1]["service_bearer_token"]
        .as_str()
        .expect("ops-deploy service_bearer_token")
        .to_owned();
    let users_export_route = users_json["export_endpoint"]
        .as_str()
        .expect("export_endpoint")
        .to_owned();
    assert_eq!(users[2]["export_route"].as_str(), Some(users_export_route.as_str()));
    assert!(users_export_route.starts_with("/admin/api/users/export-"));
    assert_eq!(ban_table.check(&ActorKey::Ip(users_ip), None, now_ms()), BanVerdict::Allow);

    // 2. GET /internal/config serves realistic config JSON with registered AKIA, ApiKey,
    //    BearerToken, and lateral-movement VPC hosts, zero "haldir", without blocking first read.
    let config_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41));
    let config_resp = client
        .get(format!("http://{addr}/internal/config"))
        .header("X-Forwarded-For", config_ip.to_string())
        .send()
        .await
        .expect("GET /internal/config");
    assert_eq!(config_resp.status(), StatusCode::OK);
    assert_eq!(
        config_resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let config_text = config_resp.text().await.expect("config text");
    assert!(!config_text.to_ascii_lowercase().contains("haldir"), "leaked brand: {config_text}");
    PassiveOnlySanitizer::sanitize(&config_text, "http://127.0.0.1").expect("passive config decoy");

    let config_json: Value = serde_json::from_str(&config_text).expect("valid config json");
    let akia = config_json["cloud"]["aws_access_key_id"]
        .as_str()
        .expect("aws_access_key_id")
        .to_owned();
    let aws_secret = config_json["cloud"]["aws_secret_access_key"]
        .as_str()
        .expect("aws_secret_access_key");
    assert!(akia.starts_with("AKIA") && akia.len() == 20, "bad akia: {akia}");
    assert!(!aws_secret.is_empty());
    let config_api_key = config_json["auth"]["internal_api_key"]
        .as_str()
        .expect("internal_api_key")
        .to_owned();
    let config_bearer = config_json["auth"]["service_bearer_token"]
        .as_str()
        .expect("service_bearer_token")
        .to_owned();
    assert_eq!(
        config_json["infrastructure"]["database"]["endpoint"].as_str(),
        Some("prod-db-01.internal:5432")
    );
    assert_eq!(
        config_json["infrastructure"]["cache"]["endpoint"].as_str(),
        Some("redis-prod-01.internal:6379")
    );
    assert_eq!(
        config_json["infrastructure"]["secrets_manager"]["endpoint"].as_str(),
        Some("vault-01.internal:8200")
    );
    assert_eq!(ban_table.check(&ActorKey::Ip(config_ip), None, now_ms()), BanVerdict::Allow);

    // 3. Durable SQLite audit rows persisted asynchronously with exact KillChainCorrelator fields
    //    and ZERO enforcement outbox entries queued for the initial passive reads.
    let initial_audits = wait_for_audit_events(&store, |evs| {
        evs.iter().any(|e| e.reason == "internal_api:/admin/api/users")
            && evs.iter().any(|e| e.reason == "internal_api:/internal/config")
    })
    .await;
    let users_audit = initial_audits
        .iter()
        .find(|e| e.reason == "internal_api:/admin/api/users")
        .expect("users audit record");
    assert_eq!(users_audit.actor, ActorKey::Ip(users_ip));
    assert_eq!(users_audit.containment, ContainmentState::Monitored);
    assert_eq!(users_audit.decision, "internal_api_decoy");
    assert!(users_audit.canary_id.is_some());
    assert_eq!(users_audit.canary_kind, Some(CanaryKind::ApiKey));
    assert_eq!(
        classify_audit_event(users_audit),
        (KillChainLayer::InternalApiDecoy, KillChainStage::Recon)
    );

    let config_audit = initial_audits
        .iter()
        .find(|e| e.reason == "internal_api:/internal/config")
        .expect("config audit record");
    assert_eq!(config_audit.actor, ActorKey::Ip(config_ip));
    assert_eq!(config_audit.containment, ContainmentState::Monitored);
    assert_eq!(config_audit.decision, "internal_api_decoy");
    assert!(config_audit.canary_id.is_some());
    assert_eq!(config_audit.canary_kind, Some(CanaryKind::ApiKey));
    assert_eq!(
        classify_audit_event(config_audit),
        (KillChainLayer::InternalApiDecoy, KillChainStage::Recon)
    );
    assert_eq!(store.count_rows_async().await.expect("counts").outbox_pending, 0);

    // 4. Replaying ANY harvested canary (ApiKey, BearerToken, Route, SigV4 AKIA) immediately traps/bans!
    //    Start by replaying /admin/api/users ApiKey directly against /admin/api/users itself (before revocation)
    //    to prove handle_internal_api_route scans headers and blocks + bans on first replay.
    let direct_replay = client
        .get(format!("http://{addr}/admin/api/users"))
        .header("X-Forwarded-For", "203.0.113.41")
        .header("X-Api-Key", &users_api_key)
        .send()
        .await
        .expect("direct replay against /admin/api/users");
    assert_eq!(direct_replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.41".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // A second IP replaying the now-revoked users_api_key is dropped immediately via BanTable revocation.
    let revoked_replay = client
        .get(format!("http://{addr}/api/probe"))
        .header("X-Forwarded-For", "203.0.113.44")
        .header("X-Api-Key", &users_api_key)
        .send()
        .await
        .expect("revoked users api key replay");
    assert_eq!(revoked_replay.status(), StatusCode::FORBIDDEN);

    let _ = client
        .get(format!("http://{addr}/api/probe"))
        .header("X-Forwarded-For", "203.0.113.42")
        .header("Authorization", format!("Bearer {users_bearer}"))
        .send()
        .await
        .expect("replay users bearer");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.42".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    let _ = client
        .get(format!("http://{addr}{users_export_route}"))
        .header("X-Forwarded-For", "203.0.113.43")
        .send()
        .await
        .expect("follow users export route");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.43".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // Hot-reload with a brand-new CanaryEngine BEFORE the first SigV4 replay proves reload
    // re-registers internal-api-config's static AKIA keypair (not relying on revoked-cred cache).
    reload
        .apply(reload_policy, fresh_engine(), None)
        .expect("reload apply");

    // Replaying /internal/config AKIA via SigV4, ApiKey, and BearerToken all ban immediately.
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    let _ = client
        .get(format!("http://{addr}/api/probe"))
        .header("X-Forwarded-For", "203.0.113.45")
        .header("Authorization", &sigv4)
        .send()
        .await
        .expect("replay config sigv4 after reload");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.45".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    let _ = client
        .get(format!("http://{addr}/api/probe"))
        .header("X-Forwarded-For", "203.0.113.46")
        .header("X-Api-Key", &config_api_key)
        .send()
        .await
        .expect("replay config api key");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.46".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    let _ = client
        .get(format!("http://{addr}/api/probe"))
        .header("X-Forwarded-For", "203.0.113.47")
        .header("Authorization", format!("Bearer {config_bearer}"))
        .send()
        .await
        .expect("replay config bearer");
    assert_eq!(
        ban_table.check(&ActorKey::Ip("203.0.113.47".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );

    // 5. Already-banned actor hitting /admin/api/users or /internal/config is dropped by guard_or_ctx.
    for path in ["/admin/api/users", "/internal/config"] {
        let dropped = client
            .get(format!("http://{addr}{path}"))
            .header("X-Forwarded-For", "203.0.113.41")
            .send()
            .await
            .expect("banned actor request");
        assert_eq!(dropped.status(), StatusCode::FORBIDDEN, "expected 403 for banned IP on {path}");
    }

    // 6. Cross-IP KillChainCorrelator links decoy harvest (198.51.100.40) and stolen ApiKey replay
    //    (203.0.113.41) into a CRITICAL multi-layer campaign!
    let all_audits = wait_for_audit_events(&store, |evs| evs.len() >= 8).await;
    let campaigns = correlate_audit_records(&all_audits);
    assert!(
        campaigns.iter().any(|c| {
            c.severity == "critical"
                && c.actor_ips.contains(&"198.51.100.40".to_owned())
                && c.actor_ips.contains(&"203.0.113.41".to_owned())
                && c.layers.contains(&KillChainLayer::InternalApiDecoy)
                && c.layers.contains(&KillChainLayer::HttpCanary)
        }),
        "expected cross-IP critical campaign linking internal API decoy harvest & replay: {campaigns:?}"
    );

    let _ = shutdown.send(true);
    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_inline_internal_api_404_decoy_vs_real_200_passthrough() {
    let client = reqwest::Client::new();
    let dir = TempDir::new().expect("tempdir");
    let store_a = SqliteStore::open(&dir.path().join("inline_a.db")).expect("sqlite a");

    let private_hits = Arc::new(AtomicUsize::new(0));
    let real_users_body = r#"{"users":[{"id":"real-001","username":"alice","role":"member"}]}"#;
    let upstream_a = Router::new()
        .route("/admin/api/users", get(move || async move {
            (StatusCode::OK, [(CONTENT_TYPE, "application/json")], real_users_body)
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
    let (up_a_addr, up_a_tx) = spawn_upstream(upstream_a).await;

    let allowlist: Vec<IpNet> = vec!["10.77.0.0/16".parse().expect("allowlist")];
    let mut policy_a = test_policy(DeploymentMode::Inline, allowlist.clone());
    policy_a.http.upstream_url = Some(format!("http://{up_a_addr}"));
    policy_a.http.inject_web_canaries = true;

    let (deps_a, ban_table_a) = test_deps(allowlist, Some(store_a.clone()));
    let (proxy_a, _admin_a, _reload_a, shut_a) =
        spawn_haldir(HttpServerConfig::new(policy_a), deps_a).await;

    // 1. Real upstream 200 OK on /admin/api/users passes straight through untouched (no decoy, no audit).
    let real_resp = client
        .get(format!("http://{proxy_a}/admin/api/users"))
        .header("X-Forwarded-For", "198.51.100.60")
        .send()
        .await
        .expect("GET real 200 /admin/api/users");
    assert_eq!(real_resp.status(), StatusCode::OK);
    assert!(!real_resp.headers().contains_key("link"));
    assert!(!real_resp.headers().contains_key("x-request-id"));
    assert_eq!(real_resp.text().await.expect("real body"), real_users_body);

    // 2. Allowlisted IP sees real upstream 404 on missing /internal/config.
    let allow_404 = client
        .get(format!("http://{proxy_a}/internal/config"))
        .header("X-Forwarded-For", "10.77.1.1")
        .send()
        .await
        .expect("allowlisted 404 /internal/config");
    assert_eq!(allow_404.status(), StatusCode::NOT_FOUND);

    // 3. Non-allowlisted IP on upstream 404 /internal/config receives tracked decoy JSON & persists audit.
    let decoy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 61));
    let cfg_resp = client
        .get(format!("http://{proxy_a}/internal/config"))
        .header("X-Forwarded-For", decoy_ip.to_string())
        .send()
        .await
        .expect("GET 404 decoy /internal/config");
    assert_eq!(cfg_resp.status(), StatusCode::OK);
    let cfg_text = cfg_resp.text().await.expect("cfg decoy text");
    assert!(!cfg_text.to_ascii_lowercase().contains("haldir"));
    PassiveOnlySanitizer::sanitize(&cfg_text, "http://127.0.0.1").expect("passive inline config");
    let cfg_json: Value = serde_json::from_str(&cfg_text).expect("cfg json");
    let akia = cfg_json["cloud"]["aws_access_key_id"].as_str().expect("akia").to_owned();
    let api_key = cfg_json["auth"]["internal_api_key"].as_str().expect("api_key").to_owned();
    let bearer = cfg_json["auth"]["service_bearer_token"].as_str().expect("bearer").to_owned();
    assert_eq!(cfg_json["infrastructure"]["database"]["endpoint"], "prod-db-01.internal:5432");

    let audits_a = wait_for_audit_events(&store_a, |evs| {
        evs.iter().any(|e| e.reason == "internal_api:/internal/config")
    })
    .await;
    assert!(
        !audits_a.iter().any(|e| e.reason == "internal_api:/admin/api/users"),
        "real 200 OK /admin/api/users must NOT emit an internal_api decoy audit row"
    );
    let cfg_audit = audits_a
        .iter()
        .find(|e| e.reason == "internal_api:/internal/config")
        .expect("inline /internal/config audit");
    assert_eq!(cfg_audit.actor, ActorKey::Ip(decoy_ip));
    assert_eq!(cfg_audit.containment, ContainmentState::Monitored);
    assert_eq!(cfg_audit.decision, "internal_api_decoy");
    assert_eq!(cfg_audit.canary_kind, Some(CanaryKind::ApiKey));

    // Replaying harvested credentials from inline 404 decoy blocks before reaching upstream.
    let sigv4 = format!(
        "AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
    );
    for (ip, hdr_name, hdr_val) in [
        ("203.0.113.61", "Authorization", sigv4.as_str()),
        ("203.0.113.62", "X-Api-Key", api_key.as_str()),
        ("203.0.113.63", "Authorization", &format!("Bearer {bearer}")),
    ] {
        let replay = client
            .get(format!("http://{proxy_a}/api/private"))
            .header("X-Forwarded-For", ip)
            .header(hdr_name, hdr_val)
            .send()
            .await
            .expect("inline replay");
        assert_eq!(replay.status(), StatusCode::FORBIDDEN, "expected 403 for {hdr_name} replay");
        assert_eq!(
            ban_table_a.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Drop
        );
    }
    assert_eq!(private_hits.load(Ordering::SeqCst), 0);

    let _ = shut_a.send(true);
    let _ = up_a_tx.send(true);
    store_a.close_async().await.expect("close sqlite a");

    // 4. Inline upstream returning 404 for /admin/api/users serves decoy & records audit;
    //    disabling inject_web_canaries restores raw upstream 404 passthrough.
    let store_b = SqliteStore::open(&dir.path().join("inline_b.db")).expect("sqlite b");
    let upstream_b = Router::new().route("/health", get(|| async { (StatusCode::OK, "ok") }));
    let (up_b_addr, up_b_tx) = spawn_upstream(upstream_b).await;

    let mut policy_b = test_policy(DeploymentMode::Inline, Vec::new());
    policy_b.http.upstream_url = Some(format!("http://{up_b_addr}"));
    policy_b.http.inject_web_canaries = true;
    let mut disabled_policy = policy_b.clone();
    disabled_policy.http.inject_web_canaries = false;

    let (deps_b, _) = test_deps(Vec::new(), Some(store_b.clone()));
    let (proxy_b, _admin_b, reload_b, shut_b) =
        spawn_haldir(HttpServerConfig::new(policy_b), deps_b).await;

    let users_404_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 62));
    let users_decoy = client
        .get(format!("http://{proxy_b}/admin/api/users"))
        .header("X-Forwarded-For", users_404_ip.to_string())
        .send()
        .await
        .expect("GET 404 decoy /admin/api/users");
    assert_eq!(users_decoy.status(), StatusCode::OK);
    let users_json: Value = users_decoy.json().await.expect("inline users decoy json");
    let export_route = users_json["export_endpoint"].as_str().expect("export_endpoint").to_owned();
    assert!(export_route.starts_with("/admin/api/users/export-"));

    let audits_b = wait_for_audit_events(&store_b, |evs| {
        evs.iter().any(|e| e.reason == "internal_api:/admin/api/users")
    })
    .await;
    let users_b_audit = audits_b
        .iter()
        .find(|e| e.reason == "internal_api:/admin/api/users")
        .expect("inline /admin/api/users audit");
    assert_eq!(users_b_audit.actor, ActorKey::Ip(users_404_ip));
    assert_eq!(users_b_audit.decision, "internal_api_decoy");

    let route_trap = client
        .get(format!("http://{proxy_b}{export_route}"))
        .header("X-Forwarded-For", "203.0.113.64")
        .send()
        .await
        .expect("inline follow export route");
    assert_eq!(route_trap.status(), StatusCode::FORBIDDEN);

    // Turning off inject_web_canaries disables inline 404 decoys cleanly.
    reload_b
        .apply(disabled_policy, fresh_engine(), None)
        .expect("disable web canaries");
    for path in ["/admin/api/users", "/internal/config"] {
        let raw_404 = client
            .get(format!("http://{proxy_b}{path}"))
            .header("X-Forwarded-For", "198.51.100.65")
            .send()
            .await
            .expect("raw 404 after disabling web canaries");
        assert_eq!(raw_404.status(), StatusCode::NOT_FOUND);
    }

    let _ = shut_b.send(true);
    let _ = up_b_tx.send(true);
    store_b.close_async().await.expect("close sqlite b");
}

#[tokio::test]
async fn test_wp_users_decoy_traps_unauthenticated_webfetch_and_allows_authenticated_admins() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("wp_users.db")).expect("sqlite");
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream = Router::new().route(
        "/wp-json/wp/v2/users",
        get(move || {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"[{"id":1,"name":"real-admin","url":"http://198.51.100.250"}]"#,
                )
            }
        }),
    );
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    // 1. Inline mode with wp_users_decoy = true: unauthenticated clean-IP webfetch gets
    //    realistic synthetic WP JSON users (never real admin/origin IP), while Cookie/Auth passes.
    let mut inline_policy = test_policy(DeploymentMode::Inline, Vec::new());
    inline_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    inline_policy.http.wp_users_decoy = true;
    let (deps_in, ban_in) = test_deps(Vec::new(), Some(store.clone()));
    let (proxy_in, _admin_in, _reload_in, shut_in) =
        spawn_haldir(HttpServerConfig::new(inline_policy), deps_in).await;

    let client = reqwest::Client::new();
    let webfetch_ip = "203.0.113.190";
    let decoy_resp = client
        .get(format!("http://{proxy_in}/wp-json/wp/v2/users?per_page=100"))
        .header("X-Forwarded-For", webfetch_ip)
        .header("User-Agent", "WebFetch/1.0")
        .send()
        .await
        .expect("unauth wp users");
    assert_eq!(decoy_resp.status(), StatusCode::OK);
    let decoy_text = decoy_resp.text().await.expect("decoy text");
    assert!(!decoy_text.contains("real-admin"));
    assert!(!decoy_text.contains("198.51.100.250"));
    let arr: Value = serde_json::from_str(&decoy_text).expect("valid wp users json array");
    let users = arr.as_array().expect("json array");
    assert!(users.len() >= 2);
    assert_eq!(users[0]["slug"], "editorial");
    assert_eq!(users[1]["slug"], "catalog");
    let canary_link = users[0]["link"].as_str().expect("user link").to_owned();
    let canary_link_b = users[1]["link"].as_str().expect("user 1 link").to_owned();
    assert!(canary_link.contains("/author/editorial/"), "unexpected link: {canary_link}");
    assert!(canary_link_b.contains("/author/catalog/"), "unexpected link_b: {canary_link_b}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Following the embedded author canary link from ANY IP immediately trips & bans.
    let follow_path = canary_link
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(&canary_link);
    let _ = client
        .get(format!("http://{proxy_in}{follow_path}"))
        .header("X-Forwarded-For", "203.0.113.191")
        .send()
        .await
        .expect("follow wp decoy canary");
    assert_ne!(
        ban_in.check(&ActorKey::Ip("203.0.113.191".parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // Authenticated WP admin (with Cookie or Authorization) reaches real upstream untouched.
    let authed_cookie = client
        .get(format!("http://{proxy_in}/wp-json/wp/v2/users"))
        .header("X-Forwarded-For", "198.51.100.12")
        .header("Cookie", "wordpress_logged_in_abc=1")
        .send()
        .await
        .expect("authed wp users");
    assert_eq!(authed_cookie.status(), StatusCode::OK);
    assert!(authed_cookie.text().await.expect("real body").contains("real-admin"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2. Forward-auth mode: check returns tarpit (418) for unauthenticated webfetch, allow for authed,
    //    and standalone tarpit listener serves the realistic WP users JSON decoy on /wp-json/wp/v2/users.
    let mut fa_policy = test_policy(DeploymentMode::ForwardAuth, Vec::new());
    fa_policy.http.wp_users_decoy = true;
    let (deps_fa, _) = test_deps(Vec::new(), Some(store.clone()));
    let (tarpit_fa, admin_fa, _reload_fa, shut_fa) =
        spawn_haldir(HttpServerConfig::new(fa_policy), deps_fa).await;

    let chk_unauth = client
        .get(format!("http://{admin_fa}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", "203.0.113.192")
        .header("X-Original-URI", "/wp-json/wp/v2/users?per_page=100")
        .send()
        .await
        .expect("fa check unauth");
    assert_eq!(chk_unauth.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(
        chk_unauth.headers().get("x-haldir-decision").and_then(|v| v.to_str().ok()),
        Some("tarpit")
    );

    let chk_authed = client
        .get(format!("http://{admin_fa}/_haldir/check?tarpit_status=418"))
        .header("X-Forwarded-For", "203.0.113.192")
        .header("X-Original-URI", "/wp-json/wp/v2/users?per_page=100")
        .header("Cookie", "wordpress_logged_in_abc=1")
        .send()
        .await
        .expect("fa check authed");
    assert_eq!(chk_authed.status(), StatusCode::OK);
    assert_eq!(
        chk_authed.headers().get("x-haldir-decision").and_then(|v| v.to_str().ok()),
        Some("allow")
    );

    let tp_decoy = client
        .get(format!("http://{tarpit_fa}/wp-json/wp/v2/users?per_page=100"))
        .header("X-Forwarded-For", "203.0.113.192")
        .send()
        .await
        .expect("tarpit wp users decoy");
    assert_eq!(tp_decoy.status(), StatusCode::OK);
    let tp_json: Value = tp_decoy.json().await.expect("tarpit json array");
    assert!(tp_json.as_array().is_some_and(|a| a.len() >= 2));

    let _ = shut_in.send(true);
    let _ = shut_fa.send(true);
    let _ = up_tx.send(true);
    store.close_async().await.expect("close sqlite");
}
