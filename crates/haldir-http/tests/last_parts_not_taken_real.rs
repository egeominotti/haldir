//! Answers whose end keeps its permit because its client has no share of the room for that end any more. Once the client had
//! taken 16 KiB of it, nobody waited for that client any more, and it could keep the permit without taking anything.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

const PAGE: usize = 30 * 1024;

/// 64 permits, and 8 MiB for the ends of all answers.
async fn site() -> (SocketAddr, watch::Sender<bool>) {
    let image = |len: usize| get(move || async move { ([(CONTENT_TYPE, "image/png")], vec![b'x'; len]) });
    let app = Router::new().route("/page", image(PAGE)).route("/big", image(1 << 20)).route("/", get(|| async { "ok" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, trusted_proxies: Vec::new(), ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    let mut cfg = HttpServerConfig::new(policy).with_memory_limit(Some(128 << 20));
    // Nobody is kept out for want of a connection.
    cfg.max_connections = Some(2_000);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (addr, (stop, stopped)) = (server.local_addr(), watch::channel(false));
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

fn frame(kind: u8, flags: u8, stream: u32, body: &[u8]) -> Vec<u8> {
    [&(body.len() as u32).to_be_bytes()[1..], &[kind, flags], &stream.to_be_bytes(), body].concat()
}

fn ask(path: &str, stream: u32) -> Vec<u8> {
    let field = |name: &str, value: &str| [&[0, name.len() as u8], name.as_bytes(), &[value.len() as u8], value.as_bytes()].concat();
    frame(1, 5, stream, &[field(":method", "GET"), field(":scheme", "http"), field(":authority", "shop"), field(":path", path)].concat())
}

fn window(size: u32) -> Vec<u8> { frame(4, 0, 0, &[&[0, 4], size.to_be_bytes().as_slice()].concat()) }

/// Asks for so many pages while its line stands still, so that all of them are on their way at once. Then it takes `each` bytes
/// of each of them, for `long`, and answers pings.
async fn hold(from: SocketAddr, site: SocketAddr, pages: u32, each: u32, long: Duration) {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(4096).expect("size");
    socket.bind(from).expect("address");
    let Ok(stream) = socket.connect(site).await else { return };
    let (mut read, mut write) = stream.into_split();
    let first = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(), &window(65_535), &frame(8, 0, 0, &0x7000_0000_u32.to_be_bytes()), &ask("/big", 1)].concat();
    if write.write_all(&first).await.is_err() { return; }
    sleep(Duration::from_millis(300)).await;
    for n in 0..pages { if write.write_all(&ask("/page", 2 * n + 3)).await.is_err() { return; } }
    sleep(Duration::from_millis(400)).await;
    if write.write_all(&[window(each), frame(3, 0, 1, &8_u32.to_be_bytes())].concat()).await.is_err() { return; }
    let goes_on = async {
        let (mut buf, mut rest) = (vec![0; 4096], Vec::new());
        while let Ok(n @ 1..) = read.read(&mut buf).await {
            rest.extend_from_slice(&buf[..n]);
            while rest.len() >= 9 {
                let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
                if rest.len() < 9 + len { break; }
                let one: Vec<u8> = rest.drain(..9 + len).collect();
                let answer = match (one[3], one[4] & 1) { (6, 0) => frame(6, 1, 0, &one[9..]), (4, 0) => frame(4, 1, 0, &[]), _ => continue };
                if write.write_all(&answer).await.is_err() { return; }
            }
        }
    };
    let _ = timeout(long, goes_on).await;
}

async fn visit(from: SocketAddr, site: SocketAddr) -> String {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.bind(from).expect("address");
    let mut stream = socket.connect(site).await.expect("connect");
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await;
    let mut answer = String::new();
    match timeout(Duration::from_secs(4), stream.read_to_string(&mut answer)).await {
        Ok(Ok(_)) => answer.lines().next().unwrap_or("closed").to_owned(),
        Ok(Err(err)) => err.to_string(),
        Err(_) => "no answer".to_owned(),
    }
}

/// Four addresses fill half of the room with 60 pages each. Then others ask for some pages each, of which three have a
/// share and the rest a permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn who_takes_nothing_makes_way() {
    let (holders, pages) = (34, 6);
    let (site, _stop) = site().await;
    let began = Instant::now();
    for n in 1..=4 {
        tokio::spawn(async move { loop { hold(SocketAddr::from(([127, 0, 2, n], 0)), site, 60, 0, Duration::from_secs(50)).await; } });
        sleep(Duration::from_millis(1_000)).await;
    }
    for n in 1..=holders {
        tokio::spawn(async move {
            sleep(Duration::from_millis(u64::from(n) * 40)).await;
            loop { hold(SocketAddr::from(([127, 0, 3, n], 0)), site, pages, 20_000, Duration::from_secs(18)).await; }
        });
    }
    sleep(Duration::from_millis(3_000)).await;
    let mut visits = tokio::task::JoinSet::new();
    for n in 0..60_u8 {
        visits.spawn(async move {
            sleep(Duration::from_millis(u64::from(n) * 750)).await;
            let came = began.elapsed();
            (n, came, visit(SocketAddr::from(([127, 0, 5, n + 1], 0)), site).await)
        });
    }
    let mut all = visits.join_all().await;
    all.sort_by_key(|(n, ..)| *n);
    let line: String = all.iter().map(|(_, _, got)| if got == "HTTP/1.1 200 OK" { '+' } else { '-' }).collect();
    let served = all.iter().filter(|(_, _, got)| got == "HTTP/1.1 200 OK").count();
    println!("{holders} holders with {pages} pages: {served} of {} visitors served: {line} {:?}", all.len(), all.iter().find(|(_, _, got)| got != "HTTP/1.1 200 OK"));
    assert!(served >= 57, "{served}");
}
