//! `http.inline_proxy_permits` are shared fairly between clients and come back from clients that
//! stop reading, whatever the protocol. The upstream may be quiet for as long as it likes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{StatusCode, Version};
use futures_util::StreamExt;
use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

/// Stands for the 60 seconds of the default configuration.
/// Longer than a visitor waits for a permit.
const UNREAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than any test waits for an unread response to end.
const NEVER: Duration = Duration::from_secs(600);
const VISITOR: &str = "203.0.113.77";

/// Raw upstream. `/big` never ends, `/quiet` pauses for three unread timeouts between two events,
/// `/slow` answers after 700 ms, `/picture` after 100 ms, `/ws/flood` and `/ws/quiet` do the same after switching protocols.
async fn spawn_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(async move { let _ = answer(sock).await; });
        }
    });
    addr
}

async fn answer(mut sock: TcpStream) -> std::io::Result<()> {
    const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let mut head = vec![0u8; 8192];
    let n = sock.read(&mut head).await?;
    let head = String::from_utf8_lossy(&head[..n]).into_owned();
    match head.split(' ').nth(1).unwrap_or("/") {
        "/big" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
            let chunk = format!("10000\r\n{}\r\n", "b".repeat(0x10000));
            loop { sock.write_all(chunk.as_bytes()).await?; }
        }
        "/quiet" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst\n\n\r\n").await?;
            sleep(UNREAD_TIMEOUT * 3).await;
            sock.write_all(b"8\r\nsecond\n\n\r\n0\r\n\r\n").await
        }
        "/slow" => {
            sleep(Duration::from_millis(700)).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").await
        }
        // Without its last chunk: the app dies.
        "/cut" => sock.write_all(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4000\r\n{}\r\n", "x".repeat(0x4000)).as_bytes()).await,
        "/picture" => {
            sleep(Duration::from_millis(100)).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone").await
        }
        "/ws/flood" => {
            sock.write_all(SWITCH.as_bytes()).await?;
            loop { sock.write_all(&[b'f'; 0x10000]).await?; }
        }
        "/ws/quiet" => {
            sock.write_all(SWITCH.as_bytes()).await?;
            sleep(UNREAD_TIMEOUT * 3).await;
            sock.write_all(b"late").await?;
            sock.read(&mut [0u8; 16]).await.map(|_| ())
        }
        _ => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await,
    }
}

struct Proxy {
    addr: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    upstream: SocketAddr,
    bans: Arc<BanTable>,
    _stop: watch::Sender<bool>,
}

/// Starts Haldir in front of [`spawn_upstream`]. Loopback is a trusted proxy, so each test names its
/// clients with `X-Forwarded-For`.
async fn spawn_proxy(permits: usize, unread_timeout: Duration, adjust: impl FnOnce(&mut HaldirConfig)) -> Proxy {
    spawn_proxy_with(permits, |cfg| {
        cfg.unread_response_timeout = unread_timeout;
        adjust(&mut cfg.policy);
    })
    .await
}

async fn spawn_proxy_with(permits: usize, adjust: impl FnOnce(&mut HttpServerConfig)) -> Proxy {
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    let upstream = spawn_upstream().await;
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = permits;
    let mut cfg = HttpServerConfig::new(policy);
    adjust(&mut cfg);
    let bans = Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone()));
    let deps = HttpDeps {
        ban_table: Arc::clone(&bans),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x42; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    Proxy { addr, upstream, bans, _stop: stop }
}

/// Sends one HTTP/1.1 request and reads no further than the end of the response head.
async fn open(proxy: &Proxy, client: &str, path: &str) -> (TcpStream, u16) {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(32 * 1024).expect("small receive buffer");
    let mut stream = socket.connect(proxy.addr).await.expect("connect");
    let upgrade = if path.starts_with("/ws/") {
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
    } else {
        ""
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: {client}\r\n{upgrade}\r\n");
    stream.write_all(request.as_bytes()).await.expect("send request");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("response head"));
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head.split(' ').nth(1).and_then(|code| code.parse().ok()).expect("status code");
    (stream, status)
}

async fn status_for(proxy: &Proxy, client: &str) -> u16 {
    open(proxy, client, "/").await.1
}

/// The holder of the only permit is allowlisted: it does not make way for anybody.
async fn spawn_proxy_with_one_permit() -> Proxy {
    spawn_proxy(1, UNREAD_TIMEOUT, |cfg| cfg.allowlist_cidrs = vec!["198.51.100.1/32".parse().expect("cidr")]).await
}

/// Asserts that the only permit is taken now, and is given back by a client that never reads.
async fn assert_permit_comes_back(proxy: &Proxy, what: &str) {
    assert_eq!(status_for(proxy, VISITOR).await, 503, "{what} does not hold the permit");
    let deadline = Instant::now() + UNREAD_TIMEOUT * 6;
    while status_for(proxy, VISITOR).await != 200 {
        assert!(Instant::now() < deadline, "{what} kept its permit although nobody reads it");
        sleep(Duration::from_millis(50)).await;
    }
}

fn h2_client() -> reqwest::Client {
    h2_client_with_window(65_535)
}

fn h2_client_with_window(stream_window: u32) -> reqwest::Client {
    reqwest::Client::builder()
        .http2_prior_knowledge()
        .http2_initial_stream_window_size(stream_window)
        .build()
        .expect("h2 client")
}

async fn h2_open(client: &reqwest::Client, proxy: &Proxy, client_ip: &str, path: &str) -> reqwest::Response {
    let resp = client
        .get(format!("http://{}{path}", proxy.addr))
        .header("X-Forwarded-For", client_ip)
        .send()
        .await
        .expect("h2 response head");
    assert_eq!(resp.version(), Version::HTTP_2);
    resp
}

#[tokio::test]
async fn one_client_cannot_take_every_inline_permit() {
    let proxy = spawn_proxy(8, NEVER, |cfg| cfg.allowlist_cidrs = vec!["192.0.2.0/24".parse().expect("cidr")]).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(open(&proxy, "198.51.100.1", "/big").await);
    }
    assert_eq!(status_for(&proxy, VISITOR).await, 200, "one client took the proxy down for the others");
    let served = held.iter().filter(|(_, status)| *status == 200).count();
    assert_eq!(served, 2, "a quarter of 8 permits is 2");

    // What a client gives back can be used again.
    held.clear();
    let deadline = Instant::now() + Duration::from_secs(5);
    while status_for(&proxy, "198.51.100.1").await != 200 {
        assert!(Instant::now() < deadline, "the share of closed connections was not given back");
        sleep(Duration::from_millis(20)).await;
    }

    // An allowlisted client is limited only by the permits there are.
    for n in 1..=8 {
        let (stream, status) = open(&proxy, "192.0.2.5", "/big").await;
        assert_eq!(status, 200, "allowlisted request {n} was refused");
        held.push((stream, status));
    }
    assert_eq!(status_for(&proxy, VISITOR).await, 503, "8 permits serve no 9th request");
}

#[tokio::test]
async fn a_small_bulkhead_still_serves_every_client() {
    let proxy = spawn_proxy(1, NEVER, |_| {}).await;
    assert_eq!(status_for(&proxy, VISITOR).await, 200);
}

#[tokio::test]
async fn one_h2_connection_cannot_take_every_inline_permit() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let attacker = h2_client();
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(h2_open(&attacker, &proxy, "198.51.100.1", "/big").await);
    }
    assert_eq!(status_for(&proxy, VISITOR).await, 200, "one connection took the proxy down for the others");
    assert_eq!(held.iter().filter(|resp| resp.status() == StatusCode::OK).count(), 2);
}

/// Without a length, HTTP/1.0 has only the end of the connection to tell a cut answer from a whole one.
#[tokio::test]
async fn an_answer_that_the_app_cuts_does_not_end_like_a_whole_one() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    for (path, whole) in [("/", true), ("/cut", false)] {
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        client.write_all(format!("GET {path} HTTP/1.0\r\nHost: app.test\r\nX-Forwarded-For: {VISITOR}\r\n\r\n").as_bytes()).await.expect("send");
        let mut answer = Vec::new();
        let end = client.read_to_end(&mut answer).await;
        assert_eq!(end.is_ok(), whole, "{path}: {end:?} after {} bytes", answer.len());
        assert!(answer.starts_with(b"HTTP/1.0 200") && (whole || answer.len() > 0x4000), "{path}: {} bytes", answer.len());
    }
}

/// The server gives up as soon as the client says that it has no more to send, and half an answer passed for a whole one.
#[tokio::test]
async fn an_answer_is_not_cut_without_a_sign_when_the_client_says_its_end() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client.write_all(format!("GET /quiet HTTP/1.0\r\nHost: app.test\r\nX-Forwarded-For: {VISITOR}\r\n\r\n").as_bytes()).await.expect("send");
    let mut begin = [0u8; 12];
    client.read_exact(&mut begin).await.expect("begin");
    client.shutdown().await.expect("shutdown");
    let mut answer = Vec::new();
    let end = client.read_to_end(&mut answer).await;
    assert!(end.is_err() || answer.ends_with(b"second\n\n"), "{}", String::from_utf8_lossy(&answer));
}

/// A browser asks for all pictures of a page at once over HTTP/2. With 64 permits, 14 of 30 were refused on a site on
/// which nobody else was.
#[tokio::test]
async fn whoever_has_its_share_waits_for_one_of_its_own() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let browser = h2_client();
    let mut page = tokio::task::JoinSet::new();
    let began = Instant::now();
    for _ in 0..12 {
        let get = browser.get(format!("http://{}/picture", proxy.addr)).header("X-Forwarded-For", "198.51.100.1");
        page.spawn(async move { get.send().await.expect("answer").status().as_u16() });
    }
    // The six other permits are for others all the time.
    sleep(Duration::from_millis(150)).await;
    for _ in 0..3 { assert_eq!(status_for(&proxy, VISITOR).await, 200); }
    assert_eq!(page.join_all().await, [200; 12]);
    assert!(began.elapsed() >= Duration::from_millis(550), "a quarter of 8 permits is 2, so there are six rounds");
}

#[tokio::test]
async fn websocket_tunnels_count_towards_the_same_share() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let (_response, first) = open(&proxy, "198.51.100.1", "/big").await;
    let (_tunnel, second) = open(&proxy, "198.51.100.1", "/ws/quiet").await;
    assert_eq!((first, second), (200, 101));
    for path in ["/ws/quiet", "/big"] {
        assert_eq!(open(&proxy, "198.51.100.1", path).await.1, 503, "{path} went beyond the share");
    }
    assert_eq!(open(&proxy, VISITOR, "/ws/quiet").await.1, 101);
}

fn ban(proxy: &Proxy, client: &str, tarpit: bool) {
    let (ip, now) = (client.parse().expect("address"), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as u64);
    let action = if tarpit { EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), ttl_secs: 600 } } else { EnforcementAction::DropIp { ip, ttl_secs: 600 } };
    proxy.bans.apply(&EnforcementCommand::new(action, None, 1, now, 600), now);
}

/// Whoever is banned while it waits for a permit got its tunnel nevertheless.
#[tokio::test]
async fn who_is_banned_while_it_waits_gets_no_tunnel() {
    let proxy = spawn_proxy_with_one_permit().await;
    for (tarpit, expected) in [(false, 403), (true, 200)] {
        let visitor = async {
            sleep(Duration::from_millis(200)).await;
            open(&proxy, VISITOR, "/ws/quiet").await.1
        };
        let banned = async {
            sleep(Duration::from_millis(400)).await;
            ban(&proxy, VISITOR, tarpit);
        };
        // Has the permit for 700 ms.
        let (_first, status, ()) = tokio::join!(open(&proxy, "198.51.100.1", "/slow"), visitor, banned);
        assert_eq!(status, expected, "tarpit: {tarpit}");
        proxy.bans.unban_ip(VISITOR.parse().expect("address"));
    }
}

/// A tunnel can last an hour, and nothing in it asks whether its client was banned meanwhile.
#[tokio::test]
async fn a_tunnel_ends_soon_after_its_client_was_banned() {
    let proxy = spawn_proxy(16, NEVER, |cfg| cfg.allowlist_cidrs = vec!["198.51.100.1/32".parse().expect("cidr")]).await;
    let mut tunnels = Vec::new();
    for client in ["198.51.100.1", "198.51.100.2", "198.51.100.3", VISITOR] {
        let (tunnel, status) = open(&proxy, client, "/ws/quiet").await;
        assert_eq!(status, 101);
        tunnels.push(tunnel);
    }
    for (client, tarpit) in [("198.51.100.1", false), ("198.51.100.2", false), ("198.51.100.3", true)] { ban(&proxy, client, tarpit); }
    // The app says nothing for 15 s.
    let mut over = Vec::new();
    for mut tunnel in tunnels { over.push(tokio::spawn(async move { matches!(timeout(Duration::from_secs(8), tunnel.read(&mut [0u8; 8])).await, Ok(Ok(0) | Err(_))) })); }
    let mut ended = Vec::new();
    for tunnel in over { ended.push(tunnel.await.expect("tunnel")); }
    assert_eq!(ended, [false, true, true, false], "allowlisted, dropped, in the tarpit, not banned");
}

#[tokio::test]
async fn an_ipv6_client_is_counted_by_its_ban_prefix() {
    let proxy = spawn_proxy(8, NEVER, |cfg| cfg.enforce.ipv6_prefix_ban_len = Some(64)).await;
    let mut held = Vec::new();
    for host in 1..=8 {
        held.push(open(&proxy, &format!("2001:db8:0:1::{host}"), "/big").await);
    }
    assert_eq!(status_for(&proxy, "2001:db8:0:2::1").await, 200, "one IPv6 prefix took the proxy down");
    assert_eq!(held.iter().filter(|(_, status)| *status == 200).count(), 2);
}

#[tokio::test]
async fn an_unread_http1_response_gives_its_permit_back_and_ends_with_an_error() {
    let proxy = spawn_proxy_with_one_permit().await;
    let (mut stalled, status) = open(&proxy, "198.51.100.1", "/big").await;
    assert_eq!(status, 200);
    assert_permit_comes_back(&proxy, "an unread HTTP/1.1 response").await;

    let mut rest = Vec::new();
    let end = timeout(Duration::from_secs(10), stalled.read_to_end(&mut rest)).await.expect("the response ends");
    assert!(!rest.ends_with(b"0\r\n\r\n"), "a cut response must not look complete");
    // Without chunks or a length, only a reset tells an HTTP/1.0 client that something is missing.
    assert!(end.is_err(), "the connection must be reset, not closed");
}

#[tokio::test]
async fn an_unread_h2_response_gives_its_permit_back_and_ends_with_an_error() {
    let proxy = spawn_proxy_with_one_permit().await;
    let client = h2_client();
    let mut stalled = h2_open(&client, &proxy, "198.51.100.1", "/big").await;
    assert_eq!(stalled.status(), StatusCode::OK);
    assert_permit_comes_back(&proxy, "an unread HTTP/2 response").await;

    let end = timeout(Duration::from_secs(10), async {
        loop {
            match stalled.chunk().await {
                Ok(Some(_)) => {}
                other => break other.map(|_| ()),
            }
        }
    });
    assert!(end.await.expect("the response ends").is_err(), "a cut response must not look complete");
}

/// No large response is needed: a stream without a window blocks on the first byte.
#[tokio::test]
async fn an_h2_stream_without_a_window_gives_its_permit_back() {
    let proxy = spawn_proxy_with_one_permit().await;
    let client = h2_client_with_window(0);
    let stalled = h2_open(&client, &proxy, "198.51.100.1", "/").await;
    assert_eq!(stalled.status(), StatusCode::OK);
    assert_permit_comes_back(&proxy, "an HTTP/2 stream without a window").await;
}

#[tokio::test]
async fn an_unread_websocket_tunnel_gives_its_permit_back() {
    let proxy = spawn_proxy_with_one_permit().await;
    let (_stalled, status) = open(&proxy, "198.51.100.1", "/ws/flood").await;
    assert_eq!(status, 101);
    assert_permit_comes_back(&proxy, "an unread WebSocket tunnel").await;
}

#[tokio::test]
async fn a_quiet_upstream_is_never_cut() {
    let proxy = spawn_proxy(8, UNREAD_TIMEOUT, |_| {}).await;
    let http1 = async {
        let (mut stream, status) = open(&proxy, "198.51.100.1", "/quiet").await;
        assert_eq!(status, 200);
        let mut body = Vec::new();
        while !body.ends_with(b"0\r\n\r\n") {
            body.push(stream.read_u8().await.expect("a quiet HTTP/1.1 stream was cut"));
        }
        assert!(String::from_utf8_lossy(&body).contains("second"));
    };
    let http2 = async {
        let body = h2_open(&h2_client(), &proxy, "198.51.100.2", "/quiet").await.text().await;
        assert_eq!(body.expect("a quiet HTTP/2 stream was cut"), "first\n\nsecond\n\n");
    };
    let websocket = async {
        let (mut tunnel, status) = open(&proxy, "198.51.100.3", "/ws/quiet").await;
        assert_eq!(status, 101);
        let mut late = [0u8; 4];
        tunnel.read_exact(&mut late).await.expect("a quiet WebSocket tunnel was cut");
        assert_eq!(&late, b"late");
    };
    timeout(Duration::from_secs(30), async { tokio::join!(http1, http2, websocket) }).await.expect("all three end");
}

/// The server holds more than 400 KiB of an HTTP/1.1 response in user space. A client that needs longer
/// than the timeout to empty that is slow, but it is reading.
#[tokio::test]
async fn a_slow_client_that_goes_on_reading_is_never_cut() {
    const SLOW_TIMEOUT: Duration = Duration::from_secs(2);
    const BYTES_PER_TIMEOUT: u128 = 360 * 1024;
    let proxy = spawn_proxy(8, SLOW_TIMEOUT, |_| {}).await;
    let started = Instant::now();
    let http1 = async {
        let (mut stream, _) = open(&proxy, "198.51.100.1", "/big").await;
        let (mut part, mut read) = (vec![0u8; 16 * 1024], 0u128);
        while started.elapsed() < SLOW_TIMEOUT * 4 {
            while read < BYTES_PER_TIMEOUT * started.elapsed().as_millis() / SLOW_TIMEOUT.as_millis() {
                stream.read_exact(&mut part).await.expect("a slow HTTP/1.1 client was cut");
                read += 16 * 1024;
            }
            sleep(Duration::from_millis(20)).await;
        }
    };
    let http2 = async {
        let mut resp = h2_open(&h2_client(), &proxy, "198.51.100.2", "/big").await;
        while started.elapsed() < SLOW_TIMEOUT * 4 {
            let part = resp.chunk().await.expect("a slow HTTP/2 client was cut");
            assert!(part.is_some(), "the endless body ended");
            sleep(SLOW_TIMEOUT / 4).await;
        }
    };
    tokio::join!(http1, http2);
}

async fn visitor_is_served(proxy: &Proxy) -> bool {
    let Ok(mut stream) = TcpStream::connect(proxy.addr).await else { return false };
    let request = format!("GET / HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: {VISITOR}\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(request.as_bytes()).await;
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    answer.starts_with(b"HTTP/1.1 200")
}

/// A browser keeps an HTTP/2 connection it no longer uses for minutes, and answers every ping on it.
#[tokio::test]
async fn idle_h2_connections_do_not_lock_new_visitors_out() {
    // Room for 8 + 1 + 64 connections.
    let proxy = spawn_proxy_with(8, |cfg| {
        cfg.policy.http.tarpit_permits = 1;
        cfg.idle_timeout = Duration::from_secs(3);
    })
    .await;
    // Each loads its certificates first. On a slow machine that took so long that the first connections were idle for too long
    // before the last one was there.
    let browsers: Vec<_> = (0..73).map(|_| {
        reqwest::Client::builder().http2_prior_knowledge().pool_idle_timeout(None).build().expect("h2 client")
    }).collect();
    for (n, browser) in browsers.iter().enumerate() {
        let page = h2_open(browser, &proxy, &format!("198.51.100.{n}"), "/").await;
        assert_eq!(page.text().await.expect("page"), "ok");
    }
    assert!(!visitor_is_served(&proxy).await, "the test does not fill the connection cap");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !visitor_is_served(&proxy).await {
        assert!(Instant::now() < deadline, "73 browsers that do nothing keep everybody else out");
        sleep(Duration::from_millis(200)).await;
    }
    // A browser that comes back gets a new connection without noticing.
    let page = h2_open(&browsers[0], &proxy, "198.51.100.0", "/").await;
    assert_eq!(page.text().await.expect("page"), "ok");
}

/// One HTTP/2 connection that is not replaced when it closes, and the task that ends with it.
async fn h2_connection(proxy: &Proxy) -> (http2::SendRequest<Body>, JoinHandle<hyper::Result<()>>) {
    let stream = TcpStream::connect(proxy.addr).await.expect("connect");
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.expect("h2 handshake");
    (sender, tokio::spawn(conn))
}

async fn h2_send(conn: &mut http2::SendRequest<Body>, proxy: &Proxy, path: &str) -> hyper::Response<hyper::body::Incoming> {
    let request = hyper::Request::get(format!("http://{}{path}", proxy.addr)).header("X-Forwarded-For", VISITOR);
    let answer = conn.send_request(request.body(Body::empty()).expect("request")).await;
    answer.expect("the connection was closed while it was in use")
}

/// An event stream and a slow download use their connection for as long as they last.
#[tokio::test]
async fn an_h2_connection_in_use_is_kept_and_an_unused_one_is_closed() {
    const IDLE: Duration = Duration::from_millis(700);
    let proxy = spawn_proxy_with(8, |cfg| cfg.idle_timeout = IDLE).await;
    let (mut conn, mut ended) = h2_connection(&proxy).await;

    // Silent for several idle timeouts between its two events.
    let events = h2_send(&mut conn, &proxy, "/quiet").await;
    let events = axum::body::to_bytes(Body::new(events.into_body()), 1024).await.expect("event stream");
    assert_eq!(events, "first\n\nsecond\n\n");

    let mut download = Body::new(h2_send(&mut conn, &proxy, "/big").await.into_body()).into_data_stream();
    let started = Instant::now();
    while started.elapsed() < IDLE * 3 {
        download.next().await.expect("the endless body ended").expect("a download was cut");
        sleep(Duration::from_millis(20)).await;
    }
    let page = h2_send(&mut conn, &proxy, "/").await;
    assert_eq!(axum::body::to_bytes(Body::new(page.into_body()), 16).await.expect("page"), "ok");
    drop(download);

    let unused = Instant::now();
    timeout(IDLE * 5, &mut ended).await.expect("an unused connection stays open").expect("join").expect("clean end");
    assert!(unused.elapsed() >= IDLE / 2, "closed after {:?}", unused.elapsed());
}

/// The limit must not cost a request that is on its way when it is reached.
#[tokio::test]
async fn no_h2_request_is_lost_to_the_idle_limit() {
    const IDLE: Duration = Duration::from_millis(30);
    let proxy = spawn_proxy_with(8, |cfg| cfg.idle_timeout = IDLE).await;
    let browser = h2_client();
    for n in 0..80u32 {
        let page = h2_open(&browser, &proxy, VISITOR, "/").await;
        assert_eq!(page.text().await.expect("page"), "ok", "request {n}");
        // From 1 ms before the limit to 1 ms after it.
        sleep(IDLE - Duration::from_millis(1) + Duration::from_micros(u64::from(n) * 25)).await;
    }
}

#[tokio::test]
async fn a_connection_that_sends_no_request_is_closed() {
    let proxy = spawn_proxy_with(8, |cfg| {
        cfg.header_read_timeout = Duration::from_millis(500);
        cfg.idle_timeout = Duration::from_millis(500);
    })
    .await;
    for sent in ["", "PRI * HTTP/2.0\r\n"] {
        let mut stream = TcpStream::connect(proxy.addr).await.expect("connect");
        stream.write_all(sent.as_bytes()).await.expect("send");
        let mut answer = Vec::new();
        let closed = timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
        assert!(closed.is_ok(), "still open after {sent:?}");
    }
    // A client that speaks HTTP/2 and never asks for anything.
    let (_silent, ended) = h2_connection(&proxy).await;
    timeout(Duration::from_secs(10), ended).await.expect("still open").expect("join").expect("clean end");
}

/// A front proxy sends the request to the app only if the connection to Haldir is refused.
#[tokio::test]
async fn a_stopping_haldir_refuses_new_connections_at_once() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    // A response in progress, for which the shutdown waits.
    let (_kept, status) = open(&proxy, VISITOR, "/big").await;
    assert_eq!(status, 200);
    proxy._stop.send(true).expect("haldir is running");
    sleep(Duration::from_millis(300)).await;
    let late = TcpStream::connect(proxy.addr).await;
    assert!(late.is_err(), "the kernel accepted a connection that nobody will answer");
}

/// A front proxy keeps connections open and would send its next requests on them until the last moment.
#[tokio::test]
async fn a_stopping_haldir_finishes_what_it_has_begun_and_nothing_else() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let (mut idle_http1, _) = open(&proxy, "198.51.100.1", "/slow").await;
    idle_http1.read_exact(&mut [0u8; 4]).await.expect("body");
    let (mut conn, idle_h2) = h2_connection(&proxy).await;
    h2_send(&mut conn, &proxy, "/").await;

    let busy = |mut conn: http2::SendRequest<Body>| {
        let proxy = &proxy;
        async move {
            let http1 = async {
                let mut stream = TcpStream::connect(proxy.addr).await.expect("connect");
                let request = "GET /slow HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.2\r\n\r\n";
                stream.write_all(request.as_bytes()).await.expect("send");
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.expect("the request in progress was cut");
                let answer = String::from_utf8_lossy(&answer).to_ascii_lowercase();
                assert!(answer.contains("connection: close") && answer.ends_with("done"), "{answer}");
            };
            let h2 = async {
                let answer = h2_send(&mut conn, proxy, "/slow").await;
                assert_eq!(axum::body::to_bytes(Body::new(answer.into_body()), 16).await.expect("body"), "done");
            };
            tokio::join!(http1, h2);
        }
    };
    let (busy_h2, busy_h2_ended) = h2_connection(&proxy).await;
    let stop = async {
        sleep(Duration::from_millis(300)).await;
        proxy._stop.send(true).expect("haldir is running");
        // Long before the end of the drain, and before the answers in progress.
        let closed = timeout(Duration::from_millis(300), async {
            assert_eq!(idle_http1.read(&mut [0u8; 1]).await.expect("clean end"), 0, "HTTP/1.1");
            idle_h2.await.expect("join").expect("clean end of HTTP/2");
        });
        closed.await.expect("an idle connection stays open while haldir stops");
    };
    tokio::join!(busy(busy_h2), stop);
    timeout(Duration::from_millis(300), busy_h2_ended).await.expect("closes after its answer").expect("join").expect("clean end");
    drop(conn);
}

/// A phone that loses the network sends no FIN. While the upstream is quiet, only TCP keep-alive notices.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_visitor_who_vanished_is_noticed_while_the_upstream_is_quiet() {
    let proxy = spawn_proxy(8, NEVER, |_| {}).await;
    let (_events, status) = open(&proxy, VISITOR, "/quiet").await;
    assert_eq!(status, 200);
    let (_tunnel, status) = open(&proxy, VISITOR, "/ws/quiet").await;
    assert_eq!(status, 101);
    sleep(Duration::from_millis(500)).await; // all that was sent is acknowledged

    // Haldir's ends: towards the two visitors (local port) and towards the upstream (remote port).
    let table = std::fs::read_to_string("/proc/net/tcp").expect("socket table");
    let sockets: Vec<Vec<&str>> = table.lines().map(|line| line.split_whitespace().collect()).collect();
    for (side, column, port) in [("visitor", 1, proxy.addr.port()), ("upstream", 2, proxy.upstream.port())] {
        let port = format!(":{port:04X}");
        let ends: Vec<_> = sockets.iter().filter(|f| f.len() > 5 && f[3] == "01" && f[column].ends_with(&port)).collect();
        assert_eq!(ends.len(), 2, "{side}: {ends:?}");
        for end in ends {
            assert!(end[5].starts_with("02:"), "{side}: no keep-alive timer: {end:?}");
        }
    }
}

/// Node and Apache close a connection that was idle for 5 s, also if a request is just arriving on it.
#[tokio::test]
async fn no_request_goes_out_on_a_connection_the_upstream_is_closing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream = listener.local_addr().expect("upstream addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut buf, mut answered) = ([0u8; 4096], None::<Instant>);
                while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {
                    if answered.is_some_and(|at| at.elapsed() >= Duration::from_secs(5)) { return; }
                    if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() { return; }
                    answered = Some(Instant::now());
                }
            });
        }
    });
    let proxy = spawn_proxy(8, NEVER, |cfg| cfg.http.upstream_url = Some(format!("http://{upstream}"))).await;
    for _ in 0..3 {
        assert_eq!(status_for(&proxy, VISITOR).await, 200);
        sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1, "a connection in use has to be kept");
    sleep(Duration::from_secs(5)).await;
    assert_eq!(status_for(&proxy, VISITOR).await, 200, "the request met a closing connection");
}
