//! Slow login brute force over the real forward-auth listener (`/_haldir/check`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig};
use tokio::sync::watch;

const LIMIT: u32 = 5;

fn policy() -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("trusted cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Tarpit;
    cfg.waf.login_attempt_limit = LIMIT;
    cfg
}

fn engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())
}

struct Haldir {
    check_addr: SocketAddr,
    ban_table: Arc<BanTable>,
    reload: HttpReloadHandle,
    client: reqwest::Client,
    _shutdown: watch::Sender<bool>,
}

impl Haldir {
    fn start(policy: HaldirConfig) -> Self {
        let ban_table = Arc::new(BanTable::new(policy.allowlist_cidrs.clone()));
        let deps = HttpDeps {
            ban_table: Arc::clone(&ban_table),
            canary_engine: Arc::new(engine()),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: [0x33; 32],
            metrics_renderer: None,
        };
        let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
        let (tx, rx) = watch::channel(false);
        let haldir = Self {
            check_addr: server.check_addr().expect("check addr"),
            ban_table,
            reload: server.reload_handle(),
            client: reqwest::Client::new(),
            _shutdown: tx,
        };
        tokio::spawn(server.serve(rx));
        haldir
    }

    async fn check(&self, ip: &str, method: &str, uri: &str) -> StatusCode {
        self.client
            .get(format!("http://{}/_haldir/check", self.check_addr))
            .header("X-Forwarded-For", ip)
            .header("X-Forwarded-Method", method)
            .header("X-Forwarded-Uri", uri)
            .send()
            .await
            .expect("check")
            .status()
    }

    /// How many of `n` login submissions are let through to the backend.
    async fn allowed(&self, ip: &str, uri: &str, n: u32) -> u32 {
        let mut allowed = 0;
        for _ in 0..n {
            allowed += u32::from(self.check(ip, "POST", uri).await == StatusCode::OK);
        }
        allowed
    }

    fn verdict(&self, ip: &str) -> BanVerdict {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64;
        self.ban_table.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now)
    }
}

#[tokio::test]
async fn login_posts_over_the_limit_are_tarpitted_and_page_views_never_count() {
    let haldir = Haldir::start(policy());
    for _ in 0..LIMIT * 4 {
        assert_eq!(haldir.check("198.51.100.10", "GET", "/wp-login.php").await, StatusCode::OK);
    }
    assert_eq!(haldir.allowed("198.51.100.10", "/wp-login.php", LIMIT + 3).await, LIMIT);
    assert_eq!(haldir.verdict("198.51.100.10"), BanVerdict::Tarpit);

    // Every spelling and every login path of one client share one counter.
    let mut allowed = 0;
    for uri in ["/login", "//LOGIN/", "/blog/wp-login.php/x.css", "/api/auth/login?a=1", "/sign-in"] {
        allowed += haldir.allowed("198.51.100.11", uri, 1).await;
    }
    assert_eq!(allowed, LIMIT);
    assert_eq!(haldir.allowed("198.51.100.11", "/login", 1).await, 0);

    // Someone else is unaffected.
    assert_eq!(haldir.allowed("198.51.100.12", "/login", LIMIT).await, LIMIT);
}

#[tokio::test]
async fn observe_only_paths_pass_until_a_reload_enforces_them() {
    let haldir = Haldir::start(policy());
    assert_eq!(haldir.allowed("198.51.100.20", "/xmlrpc.php", LIMIT * 4).await, LIMIT * 4);
    assert_eq!(haldir.verdict("198.51.100.20"), BanVerdict::Allow);
    assert_eq!(haldir.allowed("198.51.100.20", "/login", LIMIT).await, LIMIT, "counted apart");

    let mut strict = policy();
    strict.waf.login_extra_paths = vec!["xmlrpc".to_owned()];
    haldir.reload.apply(strict, engine(), None).expect("reload");
    assert_eq!(haldir.allowed("198.51.100.21", "/xmlrpc.php", LIMIT + 2).await, LIMIT);
}

#[tokio::test]
async fn allowlist_exclusions_shadow_mode_and_a_zero_limit_are_honoured() {
    let mut cfg = policy();
    cfg.allowlist_cidrs = vec!["192.0.2.0/24".parse().expect("cidr")];
    cfg.waf.exclude_paths = vec!["/partner".to_owned()];
    let haldir = Haldir::start(cfg);
    let many = LIMIT * 3;
    assert_eq!(haldir.allowed("192.0.2.7", "/login", many).await, many);
    assert_eq!(haldir.allowed("198.51.100.30", "/partner/login", many).await, many);

    let mut shadow = policy();
    shadow.shadow_mode = true;
    let mut detect = policy();
    detect.waf.mode = WafMode::Detect;
    let mut off = policy();
    off.waf.login_attempt_limit = 0;
    for cfg in [shadow, detect, off] {
        let haldir = Haldir::start(cfg);
        assert_eq!(haldir.allowed("198.51.100.31", "/login", many).await, many);
        assert_eq!(haldir.verdict("198.51.100.31"), BanVerdict::Allow);
    }
}

#[tokio::test]
async fn rotating_addresses_inside_an_ipv6_prefix_share_one_counter() {
    let mut cfg = policy();
    cfg.enforce.ipv6_prefix_ban_len = Some(64);
    let haldir = Haldir::start(cfg);
    let mut allowed = 0;
    for host in 1..=LIMIT + 2 {
        allowed += haldir.allowed(&format!("2001:db8:cafe:1::{host:x}"), "/login", 1).await;
    }
    assert_eq!(allowed, LIMIT);
    assert_eq!(haldir.allowed("2001:db8:cafe:2::1", "/login", 1).await, 1, "a neighbour is not");
}
