use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, WafMode,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig, PeerInfo};
use ipnet::IpNet;
use tokio::sync::watch;
use tower::ServiceExt as _;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[tokio::test]
async fn edl_blocklist_feed_auth_etag_formats_allowlist_and_reload() {
    let allow: IpNet = "198.51.100.5/32".parse().expect("allow");
    let mut policy = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        allowlist_cidrs: vec![allow],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    policy.waf.rate_guard_max_tracked_ips = 16_384;

    let ban_table = Arc::new(BanTable::new(vec![allow]));
    let ts = now_ms();
    ban_table.apply_batch(
        &[
            EnforcementCommand::new(
                EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), ttl_secs: 600 },
                None, 1, ts, 600,
            ),
            EnforcementCommand::new(
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
                    ttl_secs: 600,
                },
                None, 1, ts, 600,
            ),
            EnforcementCommand::new(
                EnforcementAction::TarpitIp {
                    actor: ActorKey::Session {
                        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30)),
                        fingerprint: [7u8; 16],
                    },
                    ttl_secs: 600,
                },
                None, 1, ts, 600,
            ),
            EnforcementCommand::new(
                EnforcementAction::DropCidr { cidr: "192.0.2.0/24".parse().expect("cidr"), ttl_secs: 600 },
                None, 1, ts, 600,
            ),
            // Supernet covering allowlisted 198.51.100.5/32 must be excluded from upstream EDL!
            EnforcementCommand::new(
                EnforcementAction::DropCidr { cidr: "198.51.100.0/24".parse().expect("cidr"), ttl_secs: 600 },
                None, 1, ts, 600,
            ),
            EnforcementCommand::new(
                EnforcementAction::DropIp { ip: "2001:db8:dead::9".parse().expect("v6"), ttl_secs: 600 },
                None, 1, ts, 600,
            ),
        ],
        ts,
    );

    let canary_engine = Arc::new(CanaryEngine::new(KeyRing::new(1, [9u8; 32], Vec::new()), Vec::new()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::clone(&canary_engine),
        store: None,
        llm: None,
        ingest_secret: Some(b"admin-ingest-secret-xyz".to_vec()),
        node_secret: [9u8; 32],
        metrics_renderer: None,
    };
    let server_cfg = HttpServerConfig::new(policy.clone())
        .with_blocklist_feed_token(Some(b"edl-feed-token-v1".to_vec()));
    let server = HaldirHttpServer::bind(server_cfg, deps).expect("bind server");
    let admin_addr = server.admin_addr();
    let reload = server.reload_handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let client = reqwest::Client::new();
    let base = format!("http://{admin_addr}");

    // 1. Bearer auth returns default drop-only plain feed with deterministic ETag
    let r1 = client
        .get(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("get feed");
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    assert_eq!(r1.headers().get("x-haldir-feed-entries").and_then(|v| v.to_str().ok()), Some("3"));
    let etag = r1.headers().get("etag").and_then(|v| v.to_str().ok()).expect("etag").to_owned();
    let body = r1.text().await.expect("body");
    assert_eq!(body, "192.0.2.0/24\n203.0.113.10\n2001:db8:dead::9\n");

    // 2. Conditional GET with If-None-Match returns 304 Not Modified
    let r304 = client
        .get(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .header("If-None-Match", &etag)
        .send()
        .await
        .expect("get 304");
    assert_eq!(r304.status(), reqwest::StatusCode::NOT_MODIFIED);
    assert_eq!(r304.text().await.expect("empty"), "");

    // 3. HEAD returns 200 with exact Content-Length and empty body
    let r_head = client
        .head(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("head feed");
    assert_eq!(r_head.status(), reqwest::StatusCode::OK);
    assert_eq!(
        r_head.headers().get("content-length").and_then(|v| v.to_str().ok()),
        Some(body.len().to_string().as_str())
    );

    // 4. Basic auth (OPNsense / pfSense / Palo Alto style: base64("opnsense:edl-feed-token-v1")) succeeds
    let basic = "Basic b3Buc2Vuc2U6ZWRsLWZlZWQtdG9rZW4tdjE=";
    let r_basic = client
        .get(format!("{base}/_haldir/admin/blocklist.txt?family=v4&format=cidr"))
        .header("Authorization", basic)
        .send()
        .await
        .expect("basic auth");
    assert_eq!(r_basic.status(), reqwest::StatusCode::OK);
    assert_eq!(r_basic.text().await.expect("v4 cidr"), "192.0.2.0/24\n203.0.113.10/32\n");

    // 5. Wrong Bearer token fails closed with 401 even on loopback
    let r_bad = client
        .get(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer wrong-token")
        .send()
        .await
        .expect("bad bearer");
    assert_eq!(r_bad.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 6. Least-privilege: feed token MUST NOT authorize POST /_haldir/admin/unban
    let r_unban = client
        .post(format!("{base}/_haldir/admin/unban"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .header("Content-Type", "application/json")
        .body(r#"{"ip":"203.0.113.10"}"#)
        .send()
        .await
        .expect("unban rejected");
    assert_eq!(r_unban.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 7. Nginx format + verdict=all includes tarpit IP but still excludes allowlisted supernet & NAT session
    let r_nginx = client
        .get(format!("{base}/_haldir/admin/blocklist.txt?family=v6&format=nginx"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("nginx v6");
    assert_eq!(r_nginx.status(), reqwest::StatusCode::OK);
    assert_eq!(r_nginx.text().await.expect("nginx"), "deny 2001:db8:dead::9;\n");

    let r_all = client
        .get(format!("{base}/_haldir/admin/blocklist.txt?verdict=all&family=v4"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("verdict all");
    let all_text = r_all.text().await.expect("all text");
    assert!(all_text.contains("203.0.113.20\n"));
    assert!(!all_text.contains("203.0.113.30"));
    assert!(!all_text.contains("198.51.100"));

    // 8. Invalid query param fails closed with 400
    let r_inv = client
        .get(format!("{base}/_haldir/admin/blocklist.txt?format=xml"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("invalid query");
    assert_eq!(r_inv.status(), reqwest::StatusCode::BAD_REQUEST);

    // 9. Live SIGHUP reload rotates feed token & resizes rate_guard_max_tracked_ips without restart
    let mut updated = policy.clone();
    updated.waf.rate_guard_max_tracked_ips = 65_536;
    let diff = reload
        .apply_with_all_secrets_and_feed(
            updated,
            (*canary_engine).clone(),
            Some(b"admin-ingest-secret-xyz".to_vec()),
            None,
            None,
            Some(b"edl-feed-token-v2".to_vec()),
        )
        .expect("reload ok");
    assert!(!diff.requires_restart(), "unexpected restart_required: {:?}", diff.restart_required);

    let r_old = client
        .get(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer edl-feed-token-v1")
        .send()
        .await
        .expect("old token rejected");
    assert_eq!(r_old.status(), reqwest::StatusCode::UNAUTHORIZED);

    let r_new = client
        .get(format!("{base}/_haldir/admin/blocklist.txt"))
        .header("Authorization", "Bearer edl-feed-token-v2")
        .send()
        .await
        .expect("new token accepted");
    assert_eq!(r_new.status(), reqwest::StatusCode::OK);

    // 10. STIX 2.1 bundle feed (`GET /_haldir/admin/stix-bundle.json`) honors auth, ETag/304, and allowlist
    let stix_r = client
        .get(format!("{base}/_haldir/admin/stix-bundle.json"))
        .header("Authorization", "Bearer edl-feed-token-v2")
        .send()
        .await
        .expect("get stix");
    assert_eq!(stix_r.status(), reqwest::StatusCode::OK);
    assert_eq!(
        stix_r.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/stix+json;version=2.1")
    );
    let stix_etag = stix_r.headers().get("etag").and_then(|v| v.to_str().ok()).expect("stix etag").to_owned();
    let stix_body = stix_r.text().await.expect("stix body");
    assert!(stix_body.contains("\"spec_version\": \"2.1\""));
    assert!(stix_body.contains("203.0.113.10"));
    assert!(!stix_body.contains("198.51.100."), "allowlisted subnet must never leak into STIX");
    let stix_304 = client
        .get(format!("{base}/_haldir/admin/stix-bundle.json"))
        .header("Authorization", "Bearer edl-feed-token-v2")
        .header("If-None-Match", &stix_etag)
        .send()
        .await
        .expect("stix 304");
    assert_eq!(stix_304.status(), reqwest::StatusCode::NOT_MODIFIED);

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn edl_feed_enforces_allowed_cidrs_for_non_loopback_peers() {
    let mut policy = HaldirConfig::default();
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.blocklist_feed_allowed_cidrs = vec!["10.99.0.0/24".parse().expect("cidr")];

    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [4u8; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [4u8; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_blocklist_feed_token(Some(b"fw-pull-tok".to_vec())),
        deps,
    )
    .expect("bind");
    let router = server.control_admin_router();

    // Non-allowed peer -> 403 even with valid Bearer token
    let mut req_denied = axum::http::Request::builder()
        .uri("/_haldir/admin/blocklist.txt")
        .header("Host", "127.0.0.1:9090")
        .header("Authorization", "Bearer fw-pull-tok")
        .body(axum::body::Body::empty())
        .expect("req");
    req_denied.extensions_mut().insert(PeerInfo::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), None));
    let resp_denied = router.clone().oneshot(req_denied).await.expect("resp");
    assert_eq!(resp_denied.status(), axum::http::StatusCode::FORBIDDEN);

    // Allowed peer WITHOUT token -> 401
    let mut req_no_tok = axum::http::Request::builder()
        .uri("/_haldir/admin/blocklist.txt")
        .header("Host", "127.0.0.1:9090")
        .body(axum::body::Body::empty())
        .expect("req");
    req_no_tok.extensions_mut().insert(PeerInfo::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 5)), None));
    let resp_no_tok = router.clone().oneshot(req_no_tok).await.expect("resp");
    assert_eq!(resp_no_tok.status(), axum::http::StatusCode::UNAUTHORIZED);

    // Allowed peer WITH valid Bearer token -> 200
    let mut req_ok = axum::http::Request::builder()
        .uri("/_haldir/admin/blocklist.txt")
        .header("Host", "127.0.0.1:9090")
        .header("Authorization", "Bearer fw-pull-tok")
        .body(axum::body::Body::empty())
        .expect("req");
    req_ok.extensions_mut().insert(PeerInfo::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 5)), None));
    let resp_ok = router.oneshot(req_ok).await.expect("resp");
    assert_eq!(resp_ok.status(), axum::http::StatusCode::OK);
}
