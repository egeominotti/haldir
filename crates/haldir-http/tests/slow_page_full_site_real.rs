//! A visitor on a slow line over HTTP/2 whose pictures are all on their way already, on a site whose connections are all
//! taken. The app was done with them, so the connection passed for an unused one, and was cut in the middle of the page.
//! Visitors come from 127.0.0.1, the others from 127.0.1.x.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};

const PICTURE: usize = 30 * 1024;
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// `/events` sends one event and then nothing, `/picture` has [`PICTURE`] bytes, everything else answers `ok`.
async fn app(mut sock: TcpStream) -> std::io::Result<()> {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte).await? == 0 { return Ok(()); }
        head.push(byte[0]);
    }
    match String::from_utf8_lossy(&head).split(' ').nth(1).unwrap_or("/") {
        "/events" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst\n\n\r\n").await?;
            sleep(Duration::from_secs(600)).await;
            Ok(())
        }
        "/picture" => {
            sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {PICTURE}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            sock.write_all(&[b'x'; PICTURE]).await
        }
        _ => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await,
    }
}

async fn site(seats: usize) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { while let Ok((sock, _)) = listener.accept().await { tokio::spawn(app(sock)); } });
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, trusted_proxies: Vec::new(), ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.max_connections_per_ip = 10_000;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.header_read_timeout = Duration::from_secs(600);
    cfg.idle_timeout = Duration::from_secs(600);
    cfg.max_connections = Some(seats);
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

async fn connect_from(last: u8, site: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from(([127, 0, 1, last], 0)))?;
    socket.connect(site).await
}

/// A line that carries no more than `rate` bytes a second to the client.
async fn slow_line(server: SocketAddr, rate: usize) -> SocketAddr {
    let near = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = near.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((client, _)) = near.accept().await {
            let socket = TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(16 * 1024).expect("buffer");
            let server = socket.connect(server).await.expect("connect");
            let ((mut from_client, mut to_client), (mut from_server, mut to_server)) = (client.into_split(), server.into_split());
            tokio::spawn(async move { let _ = tokio::io::copy(&mut from_client, &mut to_server).await; });
            tokio::spawn(async move {
                let (mut buf, began, mut carried) = (vec![0; 4096], Instant::now(), 0);
                while let Ok(n @ 1..) = from_server.read(&mut buf).await {
                    if to_client.write_all(&buf[..n]).await.is_err() { return; }
                    carried += n;
                    let due = Duration::from_secs_f64(carried as f64 / rate as f64);
                    if due > began.elapsed() { sleep(due - began.elapsed()).await; }
                }
            });
        }
    });
    addr
}

/// All pictures of a page over one HTTP/2 connection. Says how many are whole, why the others are not, and how long it took.
async fn page(addr: SocketAddr, many: usize) -> (usize, Vec<String>, Duration) {
    let began = Instant::now();
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (send, conn) = h2::client::Builder::new().initial_window_size(6 << 20).initial_connection_window_size(15 << 20).handshake::<_, bytes::Bytes>(tcp).await.expect("h2");
    tokio::spawn(async move { let _ = conn.await; });
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..many {
        let Ok(mut send) = send.clone().ready().await else { all.spawn(async { Err("not even asked".to_owned()) }); continue };
        let req = axum::http::Request::builder().uri("http://shop/picture").body(()).expect("request");
        let Ok((answer, _)) = send.send_request(req, true) else { all.spawn(async { Err("not even asked".to_owned()) }); continue };
        all.spawn(async move {
            let answer = answer.await.map_err(|err| format!("no head: {err}"))?;
            if answer.status() != 200 { return Err(format!("status {}", answer.status())); }
            let (mut body, mut got) = (answer.into_body(), 0);
            while let Some(part) = body.data().await {
                let part = part.map_err(|err| format!("cut: {err}"))?;
                got += part.len();
                let _ = body.flow_control().release_capacity(part.len());
            }
            if got == PICTURE { Ok(()) } else { Err("cut without an error".to_owned()) }
        });
    }
    let done = all.join_all().await;
    let whole = done.iter().filter(|one| one.is_ok()).count();
    let mut errors: Vec<String> = done.into_iter().filter_map(Result::err).collect();
    errors.sort();
    errors.dedup();
    (whole, errors, began.elapsed())
}

/// Every seat but that of the visitor is in use by somebody whose request is open, and others would like to come: a busy
/// site, without any attacker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_is_whole_while_others_wait_for_a_connection() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut all = Vec::new();
    for rate in [100 * 1024, 400 * 1024] {
        const SEATS: usize = 32;
        let (site, _stop) = site(SEATS).await;
        let mut busy = Vec::new();
        for n in 0..SEATS - 1 {
            let mut stream = connect_from(1 + n as u8 / 4, site).await.expect("connect");
            stream.write_all(b"GET /events HTTP/1.1\r\nHost: shop\r\n\r\n").await.expect("send");
            assert!(stream.read(&mut [0u8; 1024]).await.expect("event") > 0);
            busy.push(stream);
        }
        let line = slow_line(site, rate).await;
        let visit = tokio::spawn(page(line, 40));
        sleep(Duration::from_millis(1_000)).await;
        // One more visitor each 300 ms.
        let others = tokio::spawn(async move {
            for n in 0..200u8 {
                tokio::spawn(async move {
                    let Ok(mut stream) = connect_from(100 + n % 100, site).await else { return };
                    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await;
                    let _ = timeout(Duration::from_secs(3), stream.read_to_end(&mut Vec::new())).await;
                });
                sleep(Duration::from_millis(300)).await;
            }
        });
        let (whole, errors, took) = visit.await.expect("visit");
        others.abort();
        println!("busy site, {} KiB/s: {whole} of 40 pictures whole after {took:?}, {errors:?}", rate / 1024);
        all.push(whole);
    }
    assert_eq!(all, [40; 2]);
}

/// Strangers take all connections, ask for nothing, and come back as soon as they are cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_is_whole_while_strangers_take_all_connections() {
    const SEATS: usize = 128;
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut all = Vec::new();
    for (rate, many) in [(200 * 1024, SEATS + 64); 3] {
        let (site, _stop) = site(SEATS).await;
        let mut strangers = tokio::task::JoinSet::new();
        for n in 0..many {
            strangers.spawn(async move {
                loop {
                    let Ok(mut stream) = connect_from(1 + (n % 48) as u8, site).await else { sleep(Duration::from_millis(10)).await; continue };
                    let _ = stream.read(&mut [0u8; 1]).await;
                }
            });
        }
        sleep(Duration::from_millis(700)).await;
        let line = slow_line(site, rate).await;
        let (whole, errors, took) = page(line, 40).await;
        println!("{many} strangers, {} KiB/s: {whole} of 40 pictures whole after {took:?}, {errors:?}", rate / 1024);
        all.push(whole);
    }
    assert_eq!(all, [40; 3]);
}
