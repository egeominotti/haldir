//! Zero-Mock regression tests for v0.3.20 `haldir-http` audit fixes (`H-01`..`H-11`, `WAF-04` part 2, `AUDIT-14`).

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use haldir_core::decoys::{api_root, archive_pin};
use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, Company, DEFAULT_HTTP_API_KEY_SCOPE,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, ReaderKeys,
    TarpitSinkMode, WafMode, derive_stealth_bait_prefix,
};
use haldir_enforce::{
    BanTable, BanVerdict, HEADER_SIGNATURE_256, HEADER_TIMESTAMP, PEER_SYNC_PATH,
    PEER_SYNC_VERSION, PeerSyncEnvelope, compute_v2_hmac_header,
};
use haldir_http::{
    HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig, is_wp_users_enum_request,
    parse_x509_serial_and_not_after_unix,
};
use haldir_llm::{LlmBackendConfig, OpenAiCompatLlm, TierEndpointConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x47; 32];
const CANARY_SECRET: [u8; 32] = [0x6E; 32];
const PEER_SECRET: &[u8] = b"audit-v0320-peer-secret-0123456789abcdef";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn fresh_engine_with(secret: [u8; 32]) -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, secret, Vec::new()), Vec::new())
}

async fn serve_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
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

struct SpawnedServer {
    local: SocketAddr,
    admin: SocketAddr,
    check: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    bans: Arc<BanTable>,
    reload: HttpReloadHandle,
    _stop: watch::Sender<bool>,
}

async fn spawn_server(
    mut cfg: HttpServerConfig,
    engine: CanaryEngine,
    store: Option<SqliteStore>,
    llm: Option<Arc<dyn haldir_llm::DeceptionLlm>>,
) -> SpawnedServer {
    cfg.tarpit_chunk_delay = Duration::ZERO;
    cfg.tarpit_max_chunks = 4;
    let bans = Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&bans),
        canary_engine: Arc::new(engine),
        store,
        llm,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let local = server.local_addr();
    let admin = server.admin_addr();
    let check = server.check_addr();
    let peer = server.peer_addr();
    let reload = server.reload_handle();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(stopped).await;
    });
    SpawnedServer { local, admin, check, peer, bans, reload, _stop: stop }
}

fn base_policy(mode: DeploymentMode) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: Vec::new(),
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inject_web_canaries = false;
    cfg.http.inject_json_canaries = false;
    cfg.llm.enabled = false;
    cfg
}

async fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn http_status(raw: &str) -> u16 {
    raw.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status in response: {raw}"))
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn make_peer_envelope(ip: &str) -> PeerSyncEnvelope {
    let action = EnforcementAction::DropIp { ip: ip.parse().expect("ip"), ttl_secs: 600 };
    let created = now_ms();
    let key = EnforcementCommand::new(action.clone(), None, 1, created, 600).idempotency_key;
    PeerSyncEnvelope {
        version: PEER_SYNC_VERSION,
        origin_node_id: "remote-peer-audit-01".to_owned(),
        idempotency_key_hex: key.iter().map(|b| format!("{b:02x}")).collect(),
        action,
        created_at_ms: created,
        ttl_secs: 600,
    }
}

async fn post_signed_peer_sync(
    client: &reqwest::Client,
    addr: SocketAddr,
    env: &PeerSyncEnvelope,
) -> reqwest::Response {
    let body = serde_json::to_vec(env).expect("json");
    let ts = now_ms() / 1_000;
    let sig = compute_v2_hmac_header(PEER_SECRET, ts, "POST", PEER_SYNC_PATH, &body).expect("sig");
    client
        .post(format!("http://{addr}{PEER_SYNC_PATH}"))
        .header("content-type", "application/json")
        .header(HEADER_TIMESTAMP, ts.to_string())
        .header(HEADER_SIGNATURE_256, sig)
        .body(body)
        .send()
        .await
        .expect("post peer-sync")
}

#[tokio::test]
async fn h01_forward_auth_hash_fragment_and_uppercase_scheme_do_not_bypass_inspection() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.wp_users_decoy = true;
    policy.http.exploit_traps = true;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;

    let engine = fresh_engine_with(CANARY_SECRET);
    let canary_tok = engine.mint_stateless(CanaryKind::ApiKey, CanaryId([0xA1; 8]), DEFAULT_HTTP_API_KEY_SCOPE);
    let srv = spawn_server(HttpServerConfig::new(policy), engine, None, None).await;
    let check = srv.check.expect("check addr");

    let attacks = [
        ("sqli after hash", "/search?a=1#&q=' OR 1=1--".to_owned()),
        ("wp_users after hash", "/?a=1#&rest_route=/wp/v2/users".to_owned()),
        ("dot-env after hash", "/foo#../../.env".to_owned()),
        ("query canary after hash", format!("/search?x=1#&tok={canary_tok}")),
        ("uppercase HTTP origin", "HTTP://shop.example/search?q=' OR 1=1--".to_owned()),
        ("uppercase HTTPS query-only", "HTTPS://shop.example?q=' OR 1=1--".to_owned()),
    ];
    for (idx, (label, uri)) in attacks.iter().enumerate() {
        let ip = format!("198.51.100.{}", 10 + idx);
        let req = format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: {ip}\r\nX-Original-URI: {uri}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http(check, req.as_bytes()).await;
        assert_eq!(http_status(&resp), 403, "{label}: bypassed check! resp={resp}");
    }

    // Benign request remains allowed.
    let clean = "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.99\r\nX-Original-URI: /products?page=2\r\nConnection: close\r\n\r\n";
    assert_eq!(http_status(&send_raw_http(check, clean.as_bytes()).await), 200);
}

#[tokio::test]
async fn h02_peer_sync_omitted_from_admin_when_peer_listen_addr_set_and_cidr_gated_otherwise() {
    let client = reqwest::Client::new();

    // 1. Both separated (`check_listen_addr = Some`) and combined (`check_listen_addr = None`) admin routers
    //    MUST NOT mount `/_haldir/ingest/peer-sync` when `peer_listen_addr` is configured.
    for with_check in [true, false] {
        let mut policy = base_policy(DeploymentMode::ForwardAuth);
        policy.http.check_listen_addr = with_check.then(|| "127.0.0.1:0".to_owned());
        policy.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
        policy.http.peer_allowed_cidrs = vec!["198.51.100.0/24".parse().expect("cidr")];
        policy.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
        let cfg = HttpServerConfig::new(policy).with_peer_secret(Some(PEER_SECRET.to_vec()));
        let srv = spawn_server(cfg, fresh_engine_with(CANARY_SECRET), None, None).await;

        let env = make_peer_envelope("203.0.113.10");
        let resp = post_signed_peer_sync(&client, srv.admin, &env).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "with_check={with_check}: admin_listen_addr MUST NOT expose /_haldir/ingest/peer-sync when peer_listen_addr is set"
        );
        assert_eq!(
            srv.bans.check(&ActorKey::Ip("203.0.113.10".parse().expect("ip")), None, now_ms()),
            BanVerdict::Allow
        );
    }

    // 2. When `peer_listen_addr` is None AND `peer_allowed_cidrs` excludes 127.0.0.1, admin peer-sync rejects with 403.
    let mut gated_policy = base_policy(DeploymentMode::ForwardAuth);
    gated_policy.http.peer_listen_addr = None;
    gated_policy.http.peer_allowed_cidrs = vec!["198.51.100.0/24".parse().expect("cidr")];
    let gated_cfg = HttpServerConfig::new(gated_policy).with_peer_secret(Some(PEER_SECRET.to_vec()));
    let gated_srv = spawn_server(gated_cfg, fresh_engine_with(CANARY_SECRET), None, None).await;
    let resp = post_signed_peer_sync(&client, gated_srv.admin, &make_peer_envelope("203.0.113.11")).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "admin peer-sync must enforce peer_allowed_cidrs");
    assert_eq!(
        gated_srv.bans.check(&ActorKey::Ip("203.0.113.11".parse().expect("ip")), None, now_ms()),
        BanVerdict::Allow
    );

    // 3. When `peer_listen_addr` is None and `peer_allowed_cidrs` is empty, legacy admin peer-sync still works.
    let mut legacy_policy = base_policy(DeploymentMode::ForwardAuth);
    legacy_policy.http.peer_listen_addr = None;
    let legacy_cfg = HttpServerConfig::new(legacy_policy).with_peer_secret(Some(PEER_SECRET.to_vec()));
    let legacy_srv = spawn_server(legacy_cfg, fresh_engine_with(CANARY_SECRET), None, None).await;
    let resp = post_signed_peer_sync(&client, legacy_srv.admin, &make_peer_envelope("203.0.113.12")).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert_eq!(
        legacy_srv.bans.check(&ActorKey::Ip("203.0.113.12".parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop
    );
}

#[tokio::test]
async fn h03_revoked_credentials_enforced_across_all_headers_schemes_and_deep_cookies() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;
    let check = srv.check.expect("check addr");

    let revoked_secret = "revoked-secret-token-v0320";
    let token_hash: [u8; 32] = Sha256::digest(revoked_secret.as_bytes()).into();
    let revoke = EnforcementAction::RevokeCredential { canary_id: CanaryId([0xB3; 8]), token_hash };
    srv.bans.apply(&EnforcementCommand::new(revoke, None, 1, now_ms(), 600), now_ms());

    let basic_pwd_padded = b64_encode(format!("alice:{revoked_secret}").as_bytes());
    let basic_pwd_unpadded = basic_pwd_padded.trim_end_matches('=').to_owned();
    let basic_user_only = b64_encode(format!("{revoked_secret}:").as_bytes());
    let mut deep_cookie = String::new();
    for i in 0..40 {
        deep_cookie.push_str(&format!("pad{i}=val{i}; "));
    }
    deep_cookie.push_str(&format!("session={revoked_secret}"));

    let cases: [(&str, &str, String); 10] = [
        ("X-Auth-Token", "X-Auth-Token", revoked_secret.to_owned()),
        ("Api-Key", "Api-Key", revoked_secret.to_owned()),
        ("X-Access-Token", "X-Access-Token", revoked_secret.to_owned()),
        ("Private-Token", "Private-Token", revoked_secret.to_owned()),
        ("X-Vault-Token", "X-Vault-Token", revoked_secret.to_owned()),
        ("X-Api-Key", "X-Api-Key", revoked_secret.to_owned()),
        ("Authorization Token", "Authorization", format!("Token {revoked_secret}")),
        ("Authorization Basic pwd padded", "Authorization", format!("Basic {basic_pwd_padded}")),
        ("Authorization Basic pwd unpadded", "Authorization", format!("Basic {basic_pwd_unpadded}")),
        ("Cookie #41", "Cookie", deep_cookie),
    ];

    let client = reqwest::Client::new();
    for (idx, (label, hdr_name, hdr_val)) in cases.iter().enumerate() {
        let resp = client
            .get(format!("http://{check}/_haldir/check"))
            .header("X-Forwarded-For", format!("198.51.100.{}", 120 + idx))
            .header("X-Original-URI", "/api/data")
            .header(*hdr_name, hdr_val.as_str())
            .send()
            .await
            .expect("check");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{label} bypassed RevokeCredential!");
    }

    // Also test username slot in Basic auth.
    let resp = client
        .get(format!("http://{check}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.140")
        .header("X-Original-URI", "/api/data")
        .header("Authorization", format!("Basic {basic_user_only}"))
        .send()
        .await
        .expect("check basic user");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "Basic username bypassed RevokeCredential!");

    // Oversize Basic (>512 B) with unrelated content must not panic and must allow clean actor.
    let oversize = "A".repeat(600);
    let clean = client
        .get(format!("http://{check}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.141")
        .header("X-Original-URI", "/api/data")
        .header("Authorization", format!("Basic {oversize}"))
        .send()
        .await
        .expect("check oversize");
    assert_eq!(clean.status(), StatusCode::OK);
}

type RobotsGroup = (Vec<String>, Vec<(bool, String)>);

/// Blank-line / 1994-spec parser (like Python `urllib.robotparser` / Bingbot) where blank lines end records.
fn may_fetch_blank_line_records(robots: &str, crawler: &str, path: &str) -> bool {
    let mut groups: Vec<RobotsGroup> = Vec::new();
    let mut cur_agents: Vec<String> = Vec::new();
    let mut cur_rules: Vec<(bool, String)> = Vec::new();
    let flush = |groups: &mut Vec<RobotsGroup>, agents: &mut Vec<String>, rules: &mut Vec<(bool, String)>| {
        if !agents.is_empty() {
            groups.push((std::mem::take(agents), std::mem::take(rules)));
        }
    };
    for line in robots.trim_start_matches('\u{feff}').lines() {
        if line.trim().is_empty() {
            flush(&mut groups, &mut cur_agents, &mut cur_rules);
            continue;
        }
        let Some((field, value)) = line.split('#').next().unwrap_or("").split_once(':') else { continue };
        let val = value.trim().to_owned();
        match field.trim().to_ascii_lowercase().as_str() {
            "user-agent" => {
                if !cur_rules.is_empty() {
                    flush(&mut groups, &mut cur_agents, &mut cur_rules);
                }
                cur_agents.push(val.to_ascii_lowercase());
            }
            "allow" => cur_rules.push((true, val)),
            "disallow" => cur_rules.push((false, val)),
            _ => {}
        }
    }
    flush(&mut groups, &mut cur_agents, &mut cur_rules);
    let wanted = crawler.to_ascii_lowercase();
    let matched: Vec<_> = groups.iter().filter(|(a, _)| a.iter().any(|n| n == &wanted)).collect();
    let active = if matched.is_empty() {
        groups.iter().filter(|(a, _)| a.iter().any(|n| n == "*")).collect::<Vec<_>>()
    } else {
        matched
    };
    active.first().is_none_or(|(_, rules)| {
        rules
            .iter()
            .find(|(_, rule)| !rule.is_empty() && path.starts_with(rule.as_str()))
            .is_none_or(|(allow, _)| *allow)
    })
}

#[tokio::test]
async fn h04_robots_bait_protects_groups_with_crawl_delay_sitemap_host_and_blank_lines() {
    let prefix = derive_stealth_bait_prefix(&NODE_SECRET, None);
    let sample_trap = format!("{prefix}/sample_trap_token");
    let cases = [
        (
            "wildcard crawl-delay then Googlebot",
            "User-agent: *\nCrawl-delay: 5\n\nUser-agent: Googlebot\nDisallow: /private/\n",
        ),
        (
            "Bingbot crawl-delay then wildcard",
            "User-agent: Bingbot\nCrawl-delay: 10\n\nUser-agent: *\nDisallow: /admin/\n",
        ),
        (
            "wildcard sitemap then Googlebot",
            "User-agent: *\nSitemap: https://shop.example/sitemap.xml\n\nUser-agent: Googlebot\nDisallow: /private/\n",
        ),
        (
            "wildcard host then Googlebot",
            "User-agent: *\nHost: shop.example\n\nUser-agent: Googlebot\nDisallow: /private/\n",
        ),
    ];

    for (label, robots_body) in cases {
        let app = Router::new().route(
            "/robots.txt",
            get(move || async move {
                (
                    StatusCode::OK,
                    [
                        (CONTENT_TYPE, "text/plain"),
                        (ETAG, "\"rob-1\""),
                        (HeaderName::from_static("content-digest"), "sha-256=:AAAA:"),
                    ],
                    robots_body,
                )
            }),
        );
        let (up_addr, _up_stop) = serve_upstream(app).await;
        let mut policy = base_policy(DeploymentMode::Inline);
        policy.http.upstream_url = Some(format!("http://{up_addr}"));
        policy.http.inject_web_canaries = true;
        let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;

        let resp = reqwest::Client::new()
            .get(format!("http://{}/robots.txt", srv.local))
            .header("X-Forwarded-For", "198.51.100.200")
            .send()
            .await
            .expect("GET robots.txt");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(ETAG), "{label}: mutated robots.txt kept stale ETag");
        assert!(!resp.headers().contains_key("content-digest"), "{label}: mutated robots.txt kept stale Content-Digest");
        let text = resp.text().await.expect("robots body");

        for bot in ["Googlebot", "Bingbot", "SomeOtherBot"] {
            assert!(
                !may_fetch_blank_line_records(&text, bot, &sample_trap),
                "{label}: {bot} could fetch trap under blank-line parser!\n{text}"
            );
        }
    }
}

#[tokio::test]
async fn h05_response_dlp_tarpit_escalates_rotating_nat_sessions_to_ip() {
    let clean_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&clean_hits);
    let app = Router::new()
        .route("/leak", get(|| async { ([(CONTENT_TYPE, "text/plain")], PASSWD) }))
        .route(
            "/clean",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    ([(CONTENT_TYPE, "text/plain")], "clean-ok")
                }
            }),
        );
    let (up_addr, _up_stop) = serve_upstream(app).await;

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("h05.db")).expect("sqlite");
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.nat_safe_inline_blocking = true;
    policy.classifier.nat_escalation_sessions = 3;
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Tarpit;
    policy.http.tarpit_sink = TarpitSinkMode::Off;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), Some(store.clone()), None).await;
    let client = reqwest::Client::new();
    let attacker = "198.51.100.77";

    for ua in ["RotatingBot/1.0", "RotatingBot/2.0", "RotatingBot/3.0"] {
        let resp = client
            .get(format!("http://{}/leak", srv.local))
            .header("X-Forwarded-For", attacker)
            .header("User-Agent", ua)
            .send()
            .await
            .expect("leak req");
        let body = resp.text().await.expect("body");
        assert!(!body.contains("root:x:0:0:"), "leaked passwd for {ua}");
    }

    let attacker_ip: IpAddr = attacker.parse().expect("ip");
    assert!(
        srv.bans.has_active_ip_rule(attacker_ip, now_ms()),
        "DLP tarpit MUST escalate 3 rotating NAT sessions to an IP-level tarpit"
    );

    // 4th brand-new UA from same IP must NOT reach `/clean`!
    let fourth = client
        .get(format!("http://{}/clean", srv.local))
        .header("X-Forwarded-For", attacker)
        .header("User-Agent", "BrandNewUA/4.0")
        .send()
        .await
        .expect("fourth req");
    let fourth_body = fourth.text().await.expect("fourth body");
    assert_ne!(fourth_body, "clean-ok");
    assert_eq!(clean_hits.load(Ordering::SeqCst), 0, "escalated IP reached upstream /clean");

    tokio::time::sleep(Duration::from_millis(150)).await;
    let active_rows = store.list_active_enforcements(now_ms(), 50).expect("active enforcements");
    assert!(
        active_rows.iter().any(|c| matches!(c.action, EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), .. } if ip == attacker_ip)),
        "escalated IP tarpit must be persisted in SQLite outbox/enforcements"
    );
}

#[tokio::test]
async fn h06_and_waf04_dlp_identity_encoding_request_range_boundary_and_delayed_stream() {
    let app = Router::new()
        .route(
            "/leak-identity",
            get(|| async {
                ([(CONTENT_TYPE, "text/plain"), (CONTENT_ENCODING, "identity")], PASSWD)
            }),
        )
        .route(
            "/leak-identity-multi",
            get(|| async {
                ([(CONTENT_TYPE, "text/plain"), (CONTENT_ENCODING, "IDENTITY, identity")], PASSWD)
            }),
        )
        .route(
            "/leak-gzip",
            get(|| async {
                ([(CONTENT_TYPE, "text/plain"), (CONTENT_ENCODING, "gzip")], PASSWD)
            }),
        )
        .route(
            "/req-range-script",
            get(|headers: HeaderMap| async move {
                assert!(headers.contains_key("request-range"));
                (
                    StatusCode::OK,
                    [
                        (CONTENT_TYPE, "text/plain"),
                        (CONTENT_RANGE, "bytes 5-120/121"),
                    ],
                    &PASSWD[5..121],
                )
            }),
        )
        .route(
            "/exact-window",
            get(|| async {
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (CONTENT_TYPE, "text/plain"),
                        (CONTENT_RANGE, "bytes 0-65535/100000"),
                    ],
                    "A".repeat(65_536),
                )
            }),
        )
        .route(
            "/under-window",
            get(|| async {
                (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (CONTENT_TYPE, "text/plain"),
                        (CONTENT_RANGE, "bytes 0-65534/100000"),
                    ],
                    "A".repeat(65_535),
                )
            }),
        )
        .route(
            "/delayed-leak",
            get(|| async {
                let chunks: Vec<(Duration, &'static str)> = vec![
                    (Duration::ZERO, "<html><body>clean-prefix"),
                    (Duration::from_millis(5_200), PASSWD),
                    (Duration::from_millis(50), "NEVER_SENT_TAIL"),
                ];
                let stream = futures_util::stream::unfold(chunks.into_iter(), |mut iter| async move {
                    let (delay, data) = iter.next()?;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    Some((Ok::<_, std::io::Error>(Bytes::from_static(data.as_bytes())), iter))
                });
                ([(CONTENT_TYPE, "text/html")], Body::from_stream(stream))
            }),
        );

    let (up_addr, _up_stop) = serve_upstream(app).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Block;
    policy.waf.response_dlp_max_bytes = 65_536;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;

    // 1. Content-Encoding: identity (single and comma-separated case-insensitive) IS inspected & blocked!
    for (idx, path) in ["/leak-identity", "/leak-identity-multi"].iter().enumerate() {
        let ip = format!("198.51.100.{}", 150 + idx);
        let req = format!("GET {path} HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {ip}\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(srv.local, req.as_bytes()).await;
        assert_eq!(http_status(&resp), 502, "{path}: expected 502 DLP block, got: {resp}");
        assert!(!resp.contains("root:x:0:0:"));
        assert_eq!(
            srv.bans.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms()),
            BanVerdict::Drop
        );
    }

    // 2. Truly compressed Content-Encoding: gzip stays uninspected.
    let gzip_req = "GET /leak-gzip HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 198.51.100.155\r\nConnection: close\r\n\r\n";
    assert_eq!(http_status(&send_raw_http(srv.local, gzip_req.as_bytes()).await), 200);

    // 3. Obsolete Request-Range on 200+Content-Range script is refused with 416.
    let rr_req = "GET /req-range-script HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 198.51.100.156\r\nRequest-Range: bytes=5-120\r\nConnection: close\r\n\r\n";
    assert_eq!(http_status(&send_raw_http(srv.local, rr_req.as_bytes()).await), 416);

    // 4. Exact Range 0-65535 (65536 bytes == max_bytes) MUST pass 206, while 0-65534 MUST be refused 416.
    let exact_req = "GET /exact-window HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 198.51.100.157\r\nRange: bytes=0-65535\r\nConnection: close\r\n\r\n";
    let exact_resp = send_raw_http(srv.local, exact_req.as_bytes()).await;
    assert_eq!(http_status(&exact_resp), 206, "exact 0-65535 range was falsely refused: {exact_resp}");

    let under_req = "GET /under-window HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 198.51.100.158\r\nRange: bytes=0-65534\r\nConnection: close\r\n\r\n";
    assert_eq!(http_status(&send_raw_http(srv.local, under_req.as_bytes()).await), 416);

    // 5. Delayed leak arriving AFTER the 5s DLP_BUFFER_TIMEOUT MUST STILL detect, abort remaining chunks, and ban!
    let delayed_ip = "198.51.100.159";
    let delayed_req = format!(
        "GET /delayed-leak HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {delayed_ip}\r\nConnection: close\r\n\r\n"
    );
    let mut delayed_stream = TcpStream::connect(srv.local).await.expect("connect delayed");
    delayed_stream.write_all(delayed_req.as_bytes()).await.expect("write delayed");
    let mut delayed_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), delayed_stream.read_to_end(&mut delayed_buf))
        .await
        .expect("delayed read timeout");
    let delayed_resp = String::from_utf8_lossy(&delayed_buf);
    assert!(
        !delayed_resp.contains("root:x:0:0:"),
        "delayed leak chunk reached client after DLP_BUFFER_TIMEOUT!\n{delayed_resp}"
    );
    assert!(
        !delayed_resp.contains("NEVER_SENT_TAIL"),
        "post-leak chunks were not aborted!\n{delayed_resp}"
    );
    assert_eq!(
        srv.bans.check(&ActorKey::Ip(delayed_ip.parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop,
        "delayed leak after DLP_BUFFER_TIMEOUT MUST ban attacker"
    );
}

#[tokio::test]
async fn h07_tarpit_llm_never_receives_client_host_as_allowed_origin() {
    let llm_calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&llm_calls);
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let calls = Arc::clone(&calls_clone);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let inner = json!({
                    "body": "<html><body><a href=\"http://evil.attacker.example/exfil\">Next</a></body></html>"
                })
                .to_string();
                let body = json!({
                    "choices": [{
                        "message": {
                            "content": inner
                        }
                    }]
                });
                (StatusCode::OK, [(CONTENT_TYPE, "application/json")], body.to_string())
            }
        }),
    );
    let (llm_addr, _llm_stop) = serve_upstream(llm_app).await;

    let llm_cfg = LlmBackendConfig {
        tier1: Some(
            TierEndpointConfig::new(format!("http://{llm_addr}/v1"), "local-test")
                .with_timeout(Duration::from_secs(3)),
        ),
        ..LlmBackendConfig::default()
    };
    let llm: Arc<dyn haldir_llm::DeceptionLlm> =
        Arc::new(OpenAiCompatLlm::new(llm_cfg).expect("build OpenAiCompatLlm"));

    let mut policy = base_policy(DeploymentMode::Standalone);
    policy.http.tarpit_sink = TarpitSinkMode::Off;
    policy.http.allowed_origin = "http://127.0.0.1:8080".to_owned();
    policy.llm.enabled = true;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, Some(llm)).await;

    // Pre-tarpit IP so request goes straight into `serve_tarpit_node` -> `maybe_generate_llm_http_body`.
    let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    let cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp { actor: ActorKey::Ip(attacker), ttl_secs: 600 },
        None, 1, now_ms(), 600,
    );
    srv.bans.apply(&cmd, now_ms());

    let req = "GET /dashboard HTTP/1.1\r\nHost: evil.attacker.example\r\nX-Forwarded-For: 198.51.100.88\r\nConnection: close\r\n\r\n";
    let resp = send_raw_http(srv.local, req.as_bytes()).await;
    assert_eq!(http_status(&resp), 200);
    assert!(llm_calls.load(Ordering::SeqCst) >= 1, "expected LLM backend to be invoked");
    assert!(
        !resp.contains("evil.attacker.example/exfil"),
        "untrusted client Host was passed as allowed_origin to LLM sanitizer!\n{resp}"
    );
}

#[test]
fn h08_wp_users_decoy_matches_subpaths_index_php_and_slashless_rest_route() {
    let headers = HeaderMap::new();
    let should_match = [
        ("/wp-json/wp/v2/users", None),
        ("/wp-json/wp/v2/users/", None),
        ("/wp-json/wp/v2/users/1", None),
        ("/wp-json/wp/v2/users/42", None),
        ("/index.php/wp-json/wp/v2/users", None),
        ("/index.php/wp-json/wp/v2/users/", None),
        ("/index.php/wp-json/wp/v2/users/1", None),
        ("/INDEX.PHP/WP-JSON/WP/V2/USERS/7", None),
        ("/", Some("rest_route=/wp/v2/users")),
        ("/", Some("rest_route=/wp/v2/users/1")),
        ("/", Some("rest_route=wp/v2/users")),
        ("/", Some("rest_route=wp/v2/users/1")),
        ("/index.php", Some("a=1&rest_route=wp/v2/%75sers")),
    ];
    for (path, query) in should_match {
        assert!(
            is_wp_users_enum_request("GET", path, query, &headers),
            "expected WP users match for path={path:?} query={query:?}"
        );
    }

    let should_not_match = [
        ("/wp-json/wp/v2/usersettings", None),
        ("/index.php/wp-json/wp/v2/usersettings", None),
        ("/index.php2/wp-json/wp/v2/users", None),
        ("/", Some("rest_route=/wp/v2/usersettings")),
        ("/", Some("rest_route=wp/v2/usersettings")),
        ("/wp-json/wp/v2/posts", None),
    ];
    for (path, query) in should_not_match {
        assert!(
            !is_wp_users_enum_request("GET", path, query, &headers),
            "unexpected WP users match for path={path:?} query={query:?}"
        );
    }
}

#[tokio::test]
async fn h09_dlp_block_empty_502_and_inline_tarpit_preserves_host_proto_accept() {
    let app = Router::new()
        .route("/leak", get(|| async { ([(CONTENT_TYPE, "text/plain")], PASSWD) }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "missing") });
    let (up_addr, _up_stop) = serve_upstream(app).await;

    // 1. DLP Block mode emits stealth empty 502 Bad Gateway + Connection: close (no text body!).
    let mut block_policy = base_policy(DeploymentMode::Inline);
    block_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    block_policy.waf.response_dlp_enabled = true;
    block_policy.waf.response_dlp_mode = WafMode::Block;
    let block_srv = spawn_server(HttpServerConfig::new(block_policy), fresh_engine_with(CANARY_SECRET), None, None).await;

    let req = "GET /leak HTTP/1.1\r\nHost: realshop.example\r\nX-Forwarded-For: 198.51.100.170\r\nConnection: close\r\n\r\n";
    let resp = send_raw_http(block_srv.local, req.as_bytes()).await;
    assert_eq!(http_status(&resp), 502);
    let (head, body) = resp.split_once("\r\n\r\n").expect("http framing");
    assert!(body.is_empty(), "502 DLP block must have empty body, got: {body:?}");
    assert!(head.to_ascii_lowercase().contains("connection: close"), "missing Connection: close:\n{head}");

    // 2. DLP Tarpit AND inline 404-flood tarpit preserve Host, X-Forwarded-Proto, and Accept
    //    even when `allowed_origin` is default loopback (`http://127.0.0.1:8080`) and `tarpit_sink = Off`!
    let mut tarpit_policy = base_policy(DeploymentMode::Inline);
    tarpit_policy.http.upstream_url = Some(format!("http://{up_addr}"));
    tarpit_policy.http.allowed_origin = "http://127.0.0.1:8080".to_owned();
    tarpit_policy.http.tarpit_sink = TarpitSinkMode::Off;
    tarpit_policy.http.maze_template = haldir_core::MazeTemplate::Wordpress;
    tarpit_policy.waf.response_dlp_enabled = true;
    tarpit_policy.waf.response_dlp_mode = WafMode::Tarpit;
    tarpit_policy.waf.enabled = true;
    tarpit_policy.waf.mode = WafMode::Tarpit;
    tarpit_policy.waf.script_probe_threshold = 2;

    let tarpit_srv = spawn_server(HttpServerConfig::new(tarpit_policy), fresh_engine_with(CANARY_SECRET), None, None).await;

    // 2a. DLP Tarpit response
    let dlp_req = "GET /leak HTTP/1.1\r\nHost: realshop.example\r\nX-Forwarded-For: 198.51.100.171\r\nX-Forwarded-Proto: https\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    let dlp_resp = send_raw_http(tarpit_srv.local, dlp_req.as_bytes()).await;
    assert_eq!(http_status(&dlp_resp), 200);
    let (dlp_head, dlp_body) = dlp_resp.split_once("\r\n\r\n").expect("dlp framing");
    assert!(
        dlp_head.to_ascii_lowercase().contains("content-type: application/json"),
        "DLP tarpit ignored Accept: application/json:\n{dlp_head}"
    );
    assert!(
        !dlp_resp.contains("127.0.0.1:8080"),
        "DLP tarpit leaked default loopback origin:\n{dlp_resp}"
    );
    assert!(
        dlp_resp.contains("https://realshop.example"),
        "DLP tarpit did not preserve Host + X-Forwarded-Proto:\n{dlp_head}\n{dlp_body}"
    );

    // 2b. Inline 404-flood tarpit response (2 distinct 404 backup/sql probes)
    let probe1 = "GET /backup.zip HTTP/1.1\r\nHost: realshop.example\r\nX-Forwarded-For: 198.51.100.172\r\nX-Forwarded-Proto: https\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    assert_eq!(http_status(&send_raw_http(tarpit_srv.local, probe1.as_bytes()).await), 404);
    let probe2 = "GET /dump.sql HTTP/1.1\r\nHost: realshop.example\r\nX-Forwarded-For: 198.51.100.172\r\nX-Forwarded-Proto: https\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    let flood_resp = send_raw_http(tarpit_srv.local, probe2.as_bytes()).await;
    assert_eq!(http_status(&flood_resp), 200);
    let (flood_head, flood_body) = flood_resp.split_once("\r\n\r\n").expect("flood framing");
    assert!(
        flood_head.to_ascii_lowercase().contains("content-type: application/json"),
        "404-flood tarpit ignored Accept: application/json:\n{flood_head}"
    );
    assert!(
        !flood_resp.contains("127.0.0.1:8080"),
        "404-flood tarpit leaked default loopback origin:\n{flood_resp}"
    );
    assert!(
        flood_resp.contains("https://realshop.example"),
        "404-flood tarpit did not preserve Host + X-Forwarded-Proto:\n{flood_head}\n{flood_body}"
    );
}

#[tokio::test]
async fn h10_peer_sighup_enabling_mtls_shuts_out_existing_keepalive_connection() {
    let dir = TempDir::new().expect("tempdir");
    let run_openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(dir.path())
            .output()
            .expect("run openssl");
        assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    };
    std::fs::write(dir.path().join("ext.cnf"), "subjectAltName=IP:127.0.0.1\n").expect("ext");
    run_openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "1", "-subj", "/CN=PeerCA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    ]);
    run_openssl(&[
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "srv.key", "-out", "srv.csr",
    ]);
    run_openssl(&[
        "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", "ext.cnf", "-out", "srv.pem",
    ]);

    let ca_pem = dir.path().join("ca.pem").to_string_lossy().into_owned();
    let srv_pem = dir.path().join("srv.pem").to_string_lossy().into_owned();
    let srv_key = dir.path().join("srv.key").to_string_lossy().into_owned();

    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.peer_tls_cert_path = Some(srv_pem.clone());
    policy.http.peer_tls_key_path = Some(srv_key.clone());
    policy.http.peer_tls_client_ca_path = None;
    policy.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());

    let mut mtls_policy = policy.clone();
    mtls_policy.http.peer_tls_client_ca_path = Some(ca_pem.clone());

    let cfg = HttpServerConfig::new(policy).with_peer_secret(Some(PEER_SECRET.to_vec()));
    let srv = spawn_server(cfg, fresh_engine_with(CANARY_SECRET), None, None).await;
    let peer_addr = srv.peer.expect("peer addr");

    // Open a SINGLE persistent HTTP/1.1 keep-alive TLS connection WITHOUT a client certificate.
    let mut roots = rustls::RootCertStore::empty();
    let ca_bytes = std::fs::read(&ca_pem).expect("read ca");
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(cert.expect("ca der")).expect("add root");
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = TcpStream::connect(peer_addr).await.expect("connect peer");
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut tls = connector.connect(server_name, tcp).await.expect("tls handshake");

    // Request 1 BEFORE reload succeeds over the unauthenticated TLS connection.
    let req = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req).await.expect("write req1");
    let mut buf1 = [0u8; 1024];
    let n1 = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf1))
        .await
        .expect("read1 timeout")
        .expect("read1");
    let resp1 = String::from_utf8_lossy(&buf1[..n1]);
    assert_eq!(http_status(&resp1), 200, "req1 before mTLS reload failed: {resp1}");

    // SIGHUP-equivalent hot reload enables mandatory mTLS (`peer_tls_client_ca_path = Some(...)`).
    srv.reload
        .apply_with_peer_secret(mtls_policy, fresh_engine_with(CANARY_SECRET), None, Some(PEER_SECRET.to_vec()))
        .expect("apply mTLS reload");

    // Request 2 on the EXACT SAME pre-existing keep-alive connection MUST be shut out (403 + Connection: close)!
    tls.write_all(req).await.expect("write req2");
    let mut buf2 = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut buf2))
        .await
        .expect("read2 timeout");
    let resp2 = String::from_utf8_lossy(&buf2);
    assert_eq!(
        http_status(&resp2),
        403,
        "pre-existing keep-alive peer connection bypassed SIGHUP mandatory mTLS!\n{resp2}"
    );
    assert!(
        resp2.to_ascii_lowercase().contains("connection: close"),
        "expected Connection: close on shut-out peer:\n{resp2}"
    );
}

fn decrypt_openssl_archive(archive: &[u8], pin: &str) -> String {
    let mut child = Command::new("openssl")
        .args(["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", &format!("pass:{pin}")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn openssl");
    child.stdin.take().expect("stdin").write_all(archive).expect("write");
    let out = child.wait_with_output().expect("wait openssl");
    assert!(out.status.success(), "openssl decrypt failed");
    String::from_utf8(out.stdout).expect("utf8 archive")
}

fn collect_json_strings(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr.iter().flat_map(collect_json_strings).collect(),
        Value::Object(map) => map.values().flat_map(collect_json_strings).collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn h11_archive_regenerates_on_key_rotation_edge_control_and_body_validators_stripped() {
    let validators = [
        ("etag", "\"etag-1\""),
        ("content-md5", "AAAA"),
        ("digest", "sha-256=AAAA"),
        ("content-digest", "sha-256=:AAAA:"),
        ("repr-digest", "sha-256=:AAAA:"),
    ];
    let app = Router::new()
        .route(
            "/",
            get(move || async move {
                let mut resp = (
                    StatusCode::OK,
                    [(CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<!doctype html><html><body><p>Hello</p></body></html>",
                )
                    .into_response();
                for (k, v) in validators {
                    resp.headers_mut()
                        .insert(HeaderName::from_static(k), HeaderValue::from_static(v));
                }
                resp
            }),
        )
        .route(
            "/api/item",
            get(move || async move {
                let mut resp = (StatusCode::OK, [(CONTENT_TYPE, "application/json")], r#"{"ok":true}"#).into_response();
                for (k, v) in validators {
                    resp.headers_mut()
                        .insert(HeaderName::from_static(k), HeaderValue::from_static(v));
                }
                resp
            }),
        )
        .route(
            "/api/list",
            get(move || async move {
                let mut resp = (StatusCode::OK, [(CONTENT_TYPE, "application/json")], r#"[1,2,3]"#).into_response();
                resp.headers_mut().insert(ETAG, HeaderValue::from_static("\"arr-1\""));
                resp
            }),
        )
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                [
                    (HeaderName::from_static("edge-control"), "!no-store, max-age=3600"),
                    (HeaderName::from_static("x-served-by"), "web-9"),
                ],
                "missing",
            )
        });

    let (up_addr, _up_stop) = serve_upstream(app).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.exploit_traps = true;
    policy.http.inject_web_canaries = true;
    policy.http.inject_json_canaries = true;

    let engine_a = fresh_engine_with([0x11; 32]);
    let engine_b = fresh_engine_with([0x22; 32]);
    let srv = spawn_server(HttpServerConfig::new(policy.clone()), fresh_engine_with([0x11; 32]), None, None).await;
    let client = reqwest::Client::new();

    // 1. Edge-Control MUST be stripped from dressed 404 decoys while X-Served-By is kept.
    let openapi = client
        .get(format!("http://{}/openapi.json", srv.local))
        .header("X-Forwarded-For", "198.51.100.180")
        .send()
        .await
        .expect("openapi decoy");
    assert_eq!(openapi.status(), StatusCode::OK);
    assert_eq!(openapi.headers().get("x-served-by").and_then(|v| v.to_str().ok()), Some("web-9"));
    assert!(
        !openapi.headers().contains_key("edge-control"),
        "Edge-Control leaked onto decoy response!"
    );

    // 2. HTML and JSON inline mutations MUST strip ETag, Content-MD5, Digest, Content-Digest, Repr-Digest.
    for path in ["/", "/api/item"] {
        let resp = client
            .get(format!("http://{}{path}", srv.local))
            .header("X-Forwarded-For", "198.51.100.181")
            .header(ACCEPT, "text/html,application/json")
            .send()
            .await
            .expect("mutated path");
        assert_eq!(resp.status(), StatusCode::OK);
        for hdr in ["etag", "content-md5", "digest", "content-digest", "repr-digest"] {
            assert!(
                !resp.headers().contains_key(hdr),
                "{path}: mutated response kept stale {hdr}!"
            );
        }
    }
    // Unmutated JSON array keeps its original ETag.
    let list_resp = client
        .get(format!("http://{}/api/list", srv.local))
        .header("X-Forwarded-For", "198.51.100.181")
        .send()
        .await
        .expect("list path");
    assert_eq!(list_resp.headers().get(ETAG).and_then(|v| v.to_str().ok()), Some("\"arr-1\""));

    // 3. Sealed archive regenerates immediately when SIGHUP rotates the CanaryEngine key!
    let company = Company::of(&NODE_SECRET);
    let root = api_root(&company);
    let pin = archive_pin(&company);
    let visitor = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 185));

    // Trigger /.env to enter tarpit and fetch archive under engine_a.
    let _ = client
        .get(format!("http://{}/.env", srv.local))
        .header("X-Forwarded-For", visitor.to_string())
        .send()
        .await
        .expect(".env");
    let keys_a = ReaderKeys::of(&engine_a, &NODE_SECRET, visitor);
    let idx_body = client
        .get(format!("http://{}{root}", srv.local))
        .header("X-Forwarded-For", visitor.to_string())
        .send()
        .await
        .expect("index")
        .text()
        .await
        .expect("idx text");
    let list_at = collect_json_strings(&serde_json::from_str(&idx_body).expect("idx json"))
        .into_iter()
        .find_map(|s| s.find(&root).map(|at| s[at..].to_owned()))
        .expect("list route");
    let listed_body = client
        .get(format!("http://{}{list_at}", srv.local))
        .header("X-Forwarded-For", visitor.to_string())
        .bearer_auth(&keys_a.bearer)
        .send()
        .await
        .expect("list")
        .text()
        .await
        .expect("list text");
    let archive_name = collect_json_strings(&serde_json::from_str(&listed_body).expect("list json"))
        .into_iter()
        .find(|s| s.ends_with(".enc") || s.ends_with(".aes"))
        .expect("archive filename");

    let arch_a_bytes = client
        .get(format!("http://{}{list_at}/{archive_name}", srv.local))
        .header("X-Forwarded-For", visitor.to_string())
        .bearer_auth(&keys_a.bearer)
        .send()
        .await
        .expect("archive A")
        .bytes()
        .await
        .expect("bytes A");
    let sql_a = decrypt_openssl_archive(&arch_a_bytes, &pin);
    let inside_a = ReaderKeys::of_the_archive(&engine_a, &NODE_SECRET);
    assert!(
        [&inside_a.bearer, &inside_a.api_key].iter().any(|k| sql_a.contains(k.as_str())),
        "archive A missing engine_a key"
    );

    // Rotate CanaryEngine via reload.apply (key B).
    srv.reload.apply(policy, fresh_engine_with([0x22; 32]), None).expect("reload engine_b");
    let keys_b = ReaderKeys::of(&engine_b, &NODE_SECRET, visitor);
    let arch_b_bytes = client
        .get(format!("http://{}{list_at}/{archive_name}", srv.local))
        .header("X-Forwarded-For", visitor.to_string())
        .bearer_auth(&keys_b.bearer)
        .send()
        .await
        .expect("archive B")
        .bytes()
        .await
        .expect("bytes B");
    let sql_b = decrypt_openssl_archive(&arch_b_bytes, &pin);
    let inside_b = ReaderKeys::of_the_archive(&engine_b, &NODE_SECRET);
    assert!(
        [&inside_b.bearer, &inside_b.api_key].iter().any(|k| sql_b.contains(k.as_str())),
        "archive B was NOT regenerated after CanaryEngine SIGHUP rotation!"
    );
    assert!(
        !sql_b.contains(&inside_a.bearer) && !sql_b.contains(&inside_a.api_key),
        "archive B still contained stale engine_a keys!"
    );
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn build_synthetic_x509(v3: bool, serial: &[u8], not_before: (u8, &[u8]), not_after: (u8, &[u8])) -> Vec<u8> {
    let mut tbs = Vec::new();
    if v3 {
        let ver = der_tlv(0x02, &[0x02]);
        tbs.extend_from_slice(&der_tlv(0xa0, &ver));
    }
    tbs.extend_from_slice(&der_tlv(0x02, serial));
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // signature alg
    tbs.extend_from_slice(&der_tlv(0x30, &[])); // issuer
    let mut validity = Vec::new();
    validity.extend_from_slice(&der_tlv(not_before.0, not_before.1));
    validity.extend_from_slice(&der_tlv(not_after.0, not_after.1));
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    let mut cert = Vec::new();
    cert.extend_from_slice(&der_tlv(0x30, &tbs));
    cert.extend_from_slice(&der_tlv(0x30, &[])); // sig alg
    cert.extend_from_slice(&der_tlv(0x03, &[0x00])); // sig bits
    der_tlv(0x30, &cert)
}

#[test]
fn audit14_x509_der_parser_adversarial_and_malformed_inputs_never_panic() {
    // 1. Valid X.509 v3 (UTCTime <50 -> 2030-01-01T00:00:00Z = 1893456000) & v1 (UTCTime >=50 -> 1999 & GeneralizedTime -> 2055).
    let v3 = build_synthetic_x509(true, &[0x00, 0xAB, 0xCD, 0x01], (0x17, b"260101000000Z"), (0x17, b"300101000000Z"));
    let (serial, not_after) = parse_x509_serial_and_not_after_unix(&v3).expect("valid v3");
    assert_eq!(serial, "ABCD01");
    assert_eq!(not_after, 1_893_456_000);

    let v1_gen = build_synthetic_x509(false, &[0x01, 0x02], (0x17, b"990101000000Z"), (0x18, b"20550615123045Z"));
    let (serial_g, not_after_g) = parse_x509_serial_and_not_after_unix(&v1_gen).expect("valid v1 gen");
    assert_eq!(serial_g, "102");
    assert!(not_after_g > 2_600_000_000);

    // 2. Truncation sweep over every strict prefix of valid DER certs.
    for valid in [&v3, &v1_gen] {
        for cut in 0..valid.len() {
            let _ = parse_x509_serial_and_not_after_unix(&valid[..cut]);
        }
    }

    // 3. Single-byte adversarial mutation sweep.
    for idx in 0..v3.len() {
        for mut_byte in [0x00u8, 0x7f, 0x80, 0x84, 0x85, 0xff, v3[idx] ^ 0xff] {
            let mut mutated = v3.clone();
            mutated[idx] = mut_byte;
            let _ = parse_x509_serial_and_not_after_unix(&mutated);
        }
    }

    // 4. Targeted malformed DER edge cases (empty, indefinite len, length overflow, >4 len bytes, bad timestamps, non-UTF8).
    let malformed: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x30],
        vec![0x30, 0x80, 0x00, 0x00],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00],
        vec![0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00],
        vec![0x30; 512],
        vec![0xff; 64],
        build_synthetic_x509(true, &[], (0x17, b"260101000000Z"), (0x17, b"300101000000Z")),
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, b"300101000000")), // missing Z
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, b"301301000000Z")), // month 13
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, b"300132000000Z")), // day 32
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, b"300101240000Z")), // hour 24
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, b"30\xff\xfe01000000Z")), // non-UTF8
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x17, "3\u{00e9}010100000Z".as_bytes())), // multibyte UTF-8
        build_synthetic_x509(true, &[0x01], (0x17, b"260101000000Z"), (0x18, b"203001010000Z")), // short gen time
    ];
    for (idx, bad) in malformed.iter().enumerate() {
        assert!(
            parse_x509_serial_and_not_after_unix(bad).is_none(),
            "malformed case #{idx} unexpectedly parsed"
        );
    }

    // 5. Deterministic PRNG fuzz corpus (4,096 random/DER-biased buffers, lengths 0..512).
    let mut rng: u64 = 0x5EED_CAFE_BEEF_0320;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for i in 0..4_096usize {
        let len = (next_u64() as usize) % 512;
        let mut buf = Vec::with_capacity(len);
        for j in 0..len {
            let b = if i % 2 == 0 && j == 0 {
                0x30
            } else if i % 3 == 0 && j % 4 == 0 {
                [0x30, 0x02, 0xa0, 0x17, 0x18, 0x80, 0x81, 0x84][(next_u64() as usize) % 8]
            } else {
                (next_u64() & 0xff) as u8
            };
            buf.push(b);
        }
        let _ = parse_x509_serial_and_not_after_unix(&buf);
    }
}

#[tokio::test]
async fn p2_forward_auth_origin_hash_fragment_without_slash_does_not_bypass() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.exploit_traps = true;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;
    let check = srv.check.expect("check addr");

    let cases = [
        ("http origin + hash SQLi", "http://shop.example#&q=' OR 1=1--"),
        ("HTTPS origin + hash SQLi", "HTTPS://shop.example#&q=' OR 1=1--"),
        ("http origin + hash dot-env", "http://shop.example#../../.env"),
    ];
    for (idx, (label, uri)) in cases.iter().enumerate() {
        let ip = format!("198.51.100.{}", 210 + idx);
        let req = format!(
            "GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: {ip}\r\nX-Original-URI: {uri}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http(check, req.as_bytes()).await;
        assert_eq!(http_status(&resp), 403, "{label}: bypassed forward-auth check!\n{resp}");
    }
}

#[tokio::test]
async fn p2_delayed_dlp_coalesces_one_byte_chunks_linearly_and_still_blocks_leak() {
    const ONE_BYTE_CHUNKS: usize = 20_000;

    let app = Router::new()
        .route(
            "/delayed-clean-1byte",
            get(|| async {
                let stream = futures_util::stream::unfold(0usize, |step| async move {
                    if step == 0 {
                        Some((Ok::<_, std::io::Error>(Bytes::from_static(b"clean-prefix")), 1))
                    } else if step <= ONE_BYTE_CHUNKS {
                        if step == 1 {
                            tokio::time::sleep(Duration::from_millis(5_200)).await;
                        }
                        Some((Ok(Bytes::from_static(b"a")), step + 1))
                    } else {
                        None
                    }
                });
                ([(CONTENT_TYPE, "text/plain")], Body::from_stream(stream))
            }),
        )
        .route(
            "/delayed-leak-1byte",
            get(|| async {
                let mut chunks: Vec<u8> = vec![b'x'; 1_200];
                chunks.extend_from_slice(PASSWD.as_bytes());
                let total = chunks.len();
                let stream = futures_util::stream::unfold((0usize, chunks), move |(step, bytes)| async move {
                    if step == 0 {
                        Some((Ok::<_, std::io::Error>(Bytes::from_static(b"<html><body>clean-prefix")), (1, bytes)))
                    } else if step <= total {
                        if step == 1 {
                            tokio::time::sleep(Duration::from_millis(5_200)).await;
                        }
                        let b = bytes[step - 1];
                        Some((Ok(Bytes::copy_from_slice(&[b])), (step + 1, bytes)))
                    } else if step == total + 1 {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        Some((Ok(Bytes::from_static(b"NEVER_SENT_TAIL")), (step + 1, bytes)))
                    } else {
                        None
                    }
                });
                ([(CONTENT_TYPE, "text/html")], Body::from_stream(stream))
            }),
        );

    let (up_addr, _up_stop) = serve_upstream(app).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Block;
    policy.waf.response_dlp_max_bytes = 32_768;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;
    let addr = srv.local;

    let clean_fut = async move {
        let client = reqwest::Client::new();
        let mut resp = client
            .get(format!("http://{addr}/delayed-clean-1byte"))
            .header("X-Forwarded-For", "198.51.100.220")
            .send()
            .await
            .expect("send clean 1byte");
        assert_eq!(resp.status(), StatusCode::OK);
        let first = resp.chunk().await.expect("first chunk").expect("prefix chunk");
        assert!(first.starts_with(b"clean-prefix"));
        let tail_started = std::time::Instant::now();
        let mut total_bytes = first.len();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(4), resp.chunk())
            .await
            .expect("1-byte delayed tail exceeded linear latency budget (O(N^2) regression!)")
            .expect("chunk ok")
        {
            total_bytes += chunk.len();
        }
        (total_bytes, tail_started.elapsed())
    };

    let leak_ip = "198.51.100.221";
    let leak_fut = async move {
        let req = format!(
            "GET /delayed-leak-1byte HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {leak_ip}\r\nConnection: close\r\n\r\n"
        );
        let mut stream = TcpStream::connect(addr).await.expect("connect leak 1byte");
        stream.write_all(req.as_bytes()).await.expect("write leak 1byte");
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
            .await
            .expect("leak 1byte timeout");
        String::from_utf8_lossy(&buf).into_owned()
    };

    let ((total_bytes, tail_elapsed), leak_resp) = tokio::join!(clean_fut, leak_fut);
    assert_eq!(total_bytes, "clean-prefix".len() + ONE_BYTE_CHUNKS);
    assert!(
        tail_elapsed < Duration::from_secs(2),
        "20,000 1-byte delayed chunks took {:?} (expected linear < 2s)",
        tail_elapsed
    );
    assert!(
        !leak_resp.contains("root:x:0:0:"),
        "1-byte delayed leak reached client!\n{leak_resp}"
    );
    assert!(
        !leak_resp.contains("NEVER_SENT_TAIL"),
        "post-leak tail was not aborted!\n{leak_resp}"
    );
    assert_eq!(
        srv.bans.check(&ActorKey::Ip(leak_ip.parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop,
        "1-byte delayed leak must ban attacker"
    );
}

#[tokio::test]
async fn p2_delayed_dlp_holds_back_split_leak_across_flush_delay() {
    let app = Router::new().route(
        "/delayed-split-leak",
        get(|| async {
            let parts: Vec<(Duration, &'static [u8])> = vec![
                (Duration::ZERO, b"<html><body>clean-prefix"),
                (Duration::from_millis(5_200), b"root:x:0:0:root:"),
                (Duration::from_millis(120), b"/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"),
                (Duration::from_millis(120), b"NEVER_SENT_TAIL"),
            ];
            let stream = futures_util::stream::unfold(parts.into_iter(), |mut iter| async move {
                let (delay, data) = iter.next()?;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Some((Ok::<_, std::io::Error>(Bytes::from_static(data)), iter))
            });
            ([(CONTENT_TYPE, "text/html")], Body::from_stream(stream))
        }),
    );

    let (up_addr, _up_stop) = serve_upstream(app).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Block;
    policy.waf.response_dlp_max_bytes = 32_768;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;
    let leak_ip = "198.51.100.222";
    let req = format!(
        "GET /delayed-split-leak HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {leak_ip}\r\nConnection: close\r\n\r\n"
    );
    let mut stream = TcpStream::connect(srv.local).await.expect("connect split leak");
    stream.write_all(req.as_bytes()).await.expect("write split leak");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .expect("split leak timeout");
    let resp = String::from_utf8_lossy(&buf);
    assert!(
        !resp.contains("root:x:0:0:"),
        "partial delayed leak flushed across coalesce delay!\n{resp}"
    );
    assert!(!resp.contains("NEVER_SENT_TAIL"), "post-leak tail was not aborted!\n{resp}");
    assert_eq!(
        srv.bans.check(&ActorKey::Ip(leak_ip.parse().expect("ip")), None, now_ms()),
        BanVerdict::Drop,
        "split delayed leak must ban attacker"
    );
}

#[tokio::test]
async fn p3_http2_authority_preserved_for_inline_dlp_and_404_flood_tarpits() {
    let app = Router::new()
        .route("/leak", get(|| async { ([(CONTENT_TYPE, "text/plain")], PASSWD) }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "missing") });
    let (up_addr, _up_stop) = serve_upstream(app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.enable_http2 = true;
    policy.http.allowed_origin = "http://127.0.0.1:8080".to_owned();
    policy.http.tarpit_sink = TarpitSinkMode::Off;
    policy.http.maze_template = haldir_core::MazeTemplate::Wordpress;
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Tarpit;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    policy.waf.script_probe_threshold = 2;

    let srv = spawn_server(HttpServerConfig::new(policy), fresh_engine_with(CANARY_SECRET), None, None).await;
    let tcp = TcpStream::connect(srv.local).await.expect("connect h2c");
    let (mut h2, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .expect("h2c handshake");
    tokio::spawn(conn);

    // 1. HTTP/2 inline DLP tarpit with `:authority: realshop.example` and NO `Host` header.
    let dlp_req = axum::http::Request::get("http://realshop.example/leak")
        .header("X-Forwarded-For", "198.51.100.231")
        .header("X-Forwarded-Proto", "https")
        .header(ACCEPT, "application/json")
        .body(Body::empty())
        .expect("dlp h2 req");
    let dlp_resp = h2.send_request(dlp_req).await.expect("h2 dlp resp");
    assert_eq!(dlp_resp.status(), StatusCode::OK);
    let dlp_ct = dlp_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let dlp_bytes = axum::body::to_bytes(Body::new(dlp_resp.into_body()), usize::MAX)
        .await
        .expect("dlp body");
    let dlp_body = String::from_utf8_lossy(&dlp_bytes);
    assert!(dlp_ct.contains("application/json"), "HTTP/2 DLP tarpit content-type={dlp_ct:?}");
    assert!(!dlp_body.contains("127.0.0.1:8080"), "HTTP/2 DLP tarpit leaked loopback origin:\n{dlp_body}");
    assert!(
        dlp_body.replace("\\/", "/").contains("https://realshop.example"),
        "HTTP/2 DLP tarpit lost :authority host:\n{dlp_body}"
    );

    // 2. HTTP/2 inline 404-flood tarpit with `:authority: realshop.example` and NO `Host` header.
    let probe1 = axum::http::Request::get("http://realshop.example/backup.zip")
        .header("X-Forwarded-For", "198.51.100.232")
        .header("X-Forwarded-Proto", "https")
        .header(ACCEPT, "application/json")
        .body(Body::empty())
        .expect("probe1");
    assert_eq!(h2.send_request(probe1).await.expect("probe1 resp").status(), StatusCode::NOT_FOUND);

    let probe2 = axum::http::Request::get("http://realshop.example/dump.sql")
        .header("X-Forwarded-For", "198.51.100.232")
        .header("X-Forwarded-Proto", "https")
        .header(ACCEPT, "application/json")
        .body(Body::empty())
        .expect("probe2");
    let flood_resp = h2.send_request(probe2).await.expect("probe2 resp");
    assert_eq!(flood_resp.status(), StatusCode::OK);
    let flood_ct = flood_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let flood_bytes = axum::body::to_bytes(Body::new(flood_resp.into_body()), usize::MAX)
        .await
        .expect("flood body");
    let flood_body = String::from_utf8_lossy(&flood_bytes);
    assert!(flood_ct.contains("application/json"), "HTTP/2 404-flood tarpit content-type={flood_ct:?}");
    assert!(!flood_body.contains("127.0.0.1:8080"), "HTTP/2 404-flood tarpit leaked loopback origin:\n{flood_body}");
    assert!(
        flood_body.replace("\\/", "/").contains("https://realshop.example"),
        "HTTP/2 404-flood tarpit lost :authority host:\n{flood_body}"
    );
}
