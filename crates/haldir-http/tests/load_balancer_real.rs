//! Behind a TCP load balancer that names the client with the PROXY protocol, each connection is that of one visitor.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

const SEATS: usize = 32;

async fn site() -> (SocketAddr, watch::Sender<bool>) { site_with(|_| {}).await }

async fn site_with(adjust: impl FnOnce(&mut HaldirConfig)) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { while let Ok((mut sock, _)) = listener.accept().await { tokio::spawn(async move {
        let _ = sock.read(&mut [0u8; 4096]).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    }); } });
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline, shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.proxy_protocol_v2 = true;
    adjust(&mut policy);
    let mut cfg = HttpServerConfig::new(policy);
    // Nothing in here may be rescued by a timeout.
    cfg.idle_timeout = Duration::from_secs(600);
    cfg.max_connections = Some(SEATS);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

/// A connection of `client`, as the load balancer passes it on.
async fn connect(site: SocketAddr, client: u8) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(site).await?;
    let mut head = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    head.extend([203, 0, 113, client, 192, 0, 2, 1, 0x9c, 0x40, 0x00, 0x50]);
    stream.write_all(&head).await?;
    Ok(stream)
}

/// Four addresses have asked for one page on each of eight HTTP/2 connections, and do nothing more. All of them counted
/// as the load balancer, which never makes way: nobody else came in until they had been idle for a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_make_way_also_behind_a_load_balancer() {
    let (site, _stop) = site().await;
    let mut held = Vec::new();
    for n in 0..SEATS as u8 {
        let mut stream = connect(site, 1 + n % 4).await.expect("connect");
        // GET / with :scheme http, :path /, :authority shop
        stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").await.expect("preface");
        stream.write_all(b"\x00\x00\x09\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x04shop").await.expect("request");
        held.push(stream);
    }
    sleep(Duration::from_millis(700)).await;
    for visitor in 100..104 {
        let came = Instant::now();
        let visit = async {
            let (mut stream, mut answer) = (connect(site, visitor).await?, String::new());
            stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await?;
            stream.read_to_string(&mut answer).await?;
            Ok::<_, std::io::Error>(answer)
        };
        let answer = timeout(Duration::from_secs(5), visit).await.expect("in time").expect("answer");
        assert!(answer.starts_with("HTTP/1.1 200"), "visitor {visitor} got {answer:?} after {:?}", came.elapsed());
    }
}

/// The same for a client with an address of IPv6, and one request on it. `None` if there is no answer.
async fn ask_from(site: SocketAddr, client: &str) -> Option<TcpStream> {
    let mut stream = TcpStream::connect(site).await.expect("connect");
    let mut head = b"\r\n\r\n\0\r\nQUIT\n\x21\x21\x00\x24".to_vec();
    for ip in [client, "2001:db8::1"] { head.extend(ip.parse::<std::net::Ipv6Addr>().expect("address").octets()); }
    head.extend([0x9c, 0x40, 0x00, 0x50]);
    let _ = stream.write_all(&head).await;
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\n\r\n").await;
    let read = timeout(Duration::from_secs(5), stream.read(&mut [0u8; 64])).await.expect("in time");
    matches!(read, Ok(1..)).then_some(stream)
}

/// Whoever has a /64 has as many addresses as it wants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connections_of_an_ipv6_client_are_counted_by_its_ban_prefix() {
    let limit = |prefix| move |cfg: &mut HaldirConfig| (cfg.http.max_connections_per_ip, cfg.enforce.ipv6_prefix_ban_len) = (3, prefix);
    for (prefix, most) in [(Some(64), 3), (None, 6)] {
        let (site, _stop) = site_with(limit(prefix)).await;
        let mut held = Vec::new();
        for host in 1..=6 { held.extend(ask_from(site, &format!("2001:db8:1:2::{host}")).await); }
        assert_eq!(held.len(), most, "with {prefix:?}");
        assert!(ask_from(site, "2001:db8:1:3::1").await.is_some(), "a neighbour");
        for client in 1..=6 {
            // IPv4 is counted by the address, as ever.
            let mut stream = connect(site, client).await.expect("connect");
            stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\n\r\n").await.expect("request");
            assert!(matches!(timeout(Duration::from_secs(5), stream.read(&mut [0u8; 64])).await, Ok(Ok(1..))), "203.0.113.{client}");
            held.push(stream);
        }
    }
}
