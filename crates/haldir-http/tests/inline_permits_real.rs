//! `http.inline_proxy_permits` are shared fairly between clients and come back from clients that
//! stop reading, whatever the protocol. The upstream may be quiet for as long as it likes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{StatusCode, Version};
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

/// Stands for the 60 seconds of the default configuration.
const UNREAD_TIMEOUT: Duration = Duration::from_millis(900);
/// Longer than any test waits for an unread response to end.
const NEVER: Duration = Duration::from_secs(600);
const VISITOR: &str = "203.0.113.77";

/// Raw upstream. `/big` never ends, `/quiet` pauses for three unread timeouts between two events,
/// `/ws/flood` and `/ws/quiet` do the same after switching protocols.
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
    _stop: watch::Sender<bool>,
}

/// Starts Haldir in front of [`spawn_upstream`]. Loopback is a trusted proxy, so each test names its
/// clients with `X-Forwarded-For`.
async fn spawn_proxy(permits: usize, unread_timeout: Duration, adjust: impl FnOnce(&mut HaldirConfig)) -> Proxy {
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{}", spawn_upstream().await));
    policy.http.inline_proxy_permits = permits;
    adjust(&mut policy);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x42; 32],
        metrics_renderer: None,
    };
    let mut cfg = HttpServerConfig::new(policy);
    cfg.unread_response_timeout = unread_timeout;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    Proxy { addr, _stop: stop }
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
    let proxy = spawn_proxy(1, UNREAD_TIMEOUT, |_| {}).await;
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
    let proxy = spawn_proxy(1, UNREAD_TIMEOUT, |_| {}).await;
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
    let proxy = spawn_proxy(1, UNREAD_TIMEOUT, |_| {}).await;
    let client = h2_client_with_window(0);
    let stalled = h2_open(&client, &proxy, "198.51.100.1", "/").await;
    assert_eq!(stalled.status(), StatusCode::OK);
    assert_permit_comes_back(&proxy, "an HTTP/2 stream without a window").await;
}

#[tokio::test]
async fn an_unread_websocket_tunnel_gives_its_permit_back() {
    let proxy = spawn_proxy(1, UNREAD_TIMEOUT, |_| {}).await;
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
