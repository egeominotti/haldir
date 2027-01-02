use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use serde_json::Value;
use tokio::sync::watch;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn spawn_wp_server(
    ban_table: Arc<BanTable>,
) -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), haldir_http::HttpError>>,
) {
    let mut policy = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.wp_users_decoy = true;
    policy.http.allowed_origin = "https://shop.example".to_owned();

    let canary_engine =
        Arc::new(CanaryEngine::new(KeyRing::new(1, [7u8; 32], Vec::new()), Vec::new()));
    let deps = HttpDeps {
        ban_table,
        canary_engine,
        store: None,
        llm: None,
        ingest_secret: Some(b"test-ingest-secret".to_vec()),
        node_secret: [7u8; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind server");
    let tarpit_addr = server.local_addr();
    let check_addr = server.check_addr().expect("check addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move { server.serve(shutdown_rx).await });
    (tarpit_addr, check_addr, shutdown_tx, task)
}

#[tokio::test]
async fn root_rest_route_serves_wp_users_decoy_not_shipping_front_page() {
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let (tarpit_addr, check_addr, shutdown_tx, task) = spawn_wp_server(ban_table).await;
    let client = reqwest::Client::new();

    for uri in ["/?rest_route=/wp/v2/users", "/?rest_route=%2Fwp%2Fv2%2Fusers"] {
        let chk = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.77")
            .header("X-Original-URI", uri)
            .header("X-Forwarded-Method", "GET")
            .send()
            .await
            .expect("check");
        assert_eq!(
            chk.headers().get("x-haldir-action").and_then(|v| v.to_str().ok()),
            Some("tarpit"),
            "forward_auth must route {uri} to wp_users_decoy"
        );

        let resp = client
            .get(format!("http://{tarpit_addr}{uri}"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", "198.51.100.77")
            .send()
            .await
            .expect("tarpit");
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "{uri}");
        assert_eq!(
            resp.headers().get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/json; charset=UTF-8"),
            "{uri} must return WP REST JSON, not Page::Front HTML"
        );
        assert_eq!(
            resp.headers().get("x-wp-total").and_then(|v| v.to_str().ok()),
            Some("2"),
            "{uri}"
        );
        let body = resp.text().await.expect("body");
        assert!(!body.contains("<html") && !body.contains("/openapi.json"), "leaked front page on {uri}: {body}");
        let users: Value = serde_json::from_str(&body).expect("json array");
        assert_eq!(users.as_array().map(Vec::len), Some(2), "{uri}: {body}");
    }

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn wp_users_subpaths_match_real_wordpress_semantics_for_clean_and_trapped_ips() {
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let trapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    ban_table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp { actor: ActorKey::Ip(trapped_ip), ttl_secs: 600 },
            None,
            1,
            now_ms(),
            600,
        ),
        now_ms(),
    );
    let (tarpit_addr, _check_addr, shutdown_tx, task) = spawn_wp_server(ban_table).await;
    let client = reqwest::Client::new();

    for client_ip in ["198.51.100.77", "198.51.100.88"] {
        // 1. Collection returns 2-element array + X-WP-Total: 2
        let list_resp = client
            .get(format!("http://{tarpit_addr}/wp-json/wp/v2/users"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", client_ip)
            .send()
            .await
            .expect("list");
        assert_eq!(list_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            list_resp.headers().get("x-wp-total").and_then(|v| v.to_str().ok()),
            Some("2")
        );
        let list_json: Value = serde_json::from_str(&list_resp.text().await.expect("list text"))
            .expect("list json");
        let items = list_json.as_array().expect("users array");
        assert_eq!(items.len(), 2);
        let id1 = items[0]["id"].as_u64().expect("id1");
        let id2 = items[1]["id"].as_u64().expect("id2");

        // 2. Single existing user ID returns single JSON object (NOT array) and NO X-WP-Total
        for (idx, id) in [(0usize, id1), (1usize, id2)] {
            for uri in [
                format!("/wp-json/wp/v2/users/{id}"),
                format!("/?rest_route=/wp/v2/users/{id}"),
            ] {
                let single = client
                    .get(format!("http://{tarpit_addr}{uri}"))
                    .header("Host", "shop.example")
                    .header("X-Forwarded-For", client_ip)
                    .send()
                    .await
                    .expect("single");
                assert_eq!(single.status(), reqwest::StatusCode::OK, "ip={client_ip} uri={uri}");
                assert!(
                    single.headers().get("x-wp-total").is_none(),
                    "single user response must not emit X-WP-Total ({uri})"
                );
                let body = single.text().await.expect("single body");
                let obj: Value = serde_json::from_str(&body).expect("single json");
                assert!(obj.is_object(), "expected single object for {uri}, got: {body}");
                assert_eq!(obj["id"].as_u64(), Some(id), "{uri}");
                assert_eq!(obj["slug"], items[idx]["slug"], "{uri}");
            }
        }

        // 3. Unknown numeric ID returns 404 rest_user_invalid_id
        let missing = client
            .get(format!("http://{tarpit_addr}/wp-json/wp/v2/users/99999"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", client_ip)
            .send()
            .await
            .expect("missing");
        assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND, "ip={client_ip}");
        assert!(missing.headers().get("x-wp-total").is_none());
        let missing_json: Value =
            serde_json::from_str(&missing.text().await.expect("missing text")).expect("json");
        assert_eq!(missing_json["code"], "rest_user_invalid_id");
        assert_eq!(missing_json["data"]["status"], 404);

        // 4. /users/me (and rest_route=/wp/v2/users/me) returns 401 rest_not_logged_in
        for uri in ["/wp-json/wp/v2/users/me", "/?rest_route=/wp/v2/users/me"] {
            let me = client
                .get(format!("http://{tarpit_addr}{uri}"))
                .header("Host", "shop.example")
                .header("X-Forwarded-For", client_ip)
                .send()
                .await
                .expect("me");
            assert_eq!(me.status(), reqwest::StatusCode::UNAUTHORIZED, "ip={client_ip} uri={uri}");
            assert!(me.headers().get("x-wp-total").is_none());
            let me_json: Value =
                serde_json::from_str(&me.text().await.expect("me text")).expect("me json");
            assert_eq!(me_json["code"], "rest_not_logged_in", "{uri}");
            assert_eq!(me_json["data"]["status"], 401, "{uri}");
        }

        // 5. Unknown non-numeric subpath returns 404 rest_no_route
        let bad = client
            .get(format!("http://{tarpit_addr}/wp-json/wp/v2/users/bogus"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", client_ip)
            .send()
            .await
            .expect("bad");
        assert_eq!(bad.status(), reqwest::StatusCode::NOT_FOUND, "ip={client_ip}");
        let bad_json: Value =
            serde_json::from_str(&bad.text().await.expect("bad text")).expect("bad json");
        assert_eq!(bad_json["code"], "rest_no_route");
    }

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn wp_users_sitemap_is_blocked_without_banning_crawlers_and_post_sitemaps_stay_allowed() {
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let (tarpit_addr, check_addr, shutdown_tx, task) =
        spawn_wp_server(Arc::clone(&ban_table)).await;
    let client = reqwest::Client::new();

    // Unauthenticated users sitemap routes are intercepted by wp_users_decoy
    for uri in [
        "/wp-sitemap-users-1.xml",
        "/wp-sitemap-users-2.xml",
        "/index.php/wp-sitemap-users-1.xml",
        "/?sitemap=users",
        "/index.php?sitemap=users&paged=1",
    ] {
        let chk = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.79")
            .header("X-Original-URI", uri)
            .header("X-Forwarded-Method", "GET")
            .send()
            .await
            .expect("check");
        assert_eq!(
            chk.headers().get("x-haldir-action").and_then(|v| v.to_str().ok()),
            Some("tarpit"),
            "expected wp_users_decoy intercept for {uri}"
        );

        let resp = client
            .get(format!("http://{tarpit_addr}{uri}"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", "198.51.100.79")
            .send()
            .await
            .expect("tarpit");
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(
            resp.headers().get("x-robots-tag").and_then(|v| v.to_str().ok()),
            Some("noindex"),
            "{uri}"
        );
        let body = resp.text().await.expect("body");
        assert!(
            !body.contains("/author/"),
            "sitemap 404 must not inject canary author links that could ban search bots ({uri}): {body}"
        );
    }

    // Crawler/client IP must NOT be banned for requesting wp-sitemap-users-1.xml
    assert_eq!(
        ban_table.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 79))), None, now_ms()),
        haldir_enforce::BanVerdict::Allow
    );

    // Normal post/index sitemaps and authenticated admins stay untouched (allow)
    for (uri, cookie) in [
        ("/wp-sitemap.xml", None),
        ("/wp-sitemap-posts-post-1.xml", None),
        ("/wp-sitemap-taxonomies-product_cat-1.xml", None),
        ("/wp-sitemap-users-1.xml", Some("wordpress_logged_in_abc=1")),
    ] {
        let mut req = client
            .get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.79")
            .header("X-Original-URI", uri)
            .header("X-Forwarded-Method", "GET");
        if let Some(c) = cookie {
            req = req.header("Cookie", c);
        }
        let chk = req.send().await.expect("check");
        assert_eq!(
            chk.headers().get("x-haldir-decision").and_then(|v| v.to_str().ok()),
            Some("allow"),
            "expected allow for {uri} cookie={cookie:?}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}
