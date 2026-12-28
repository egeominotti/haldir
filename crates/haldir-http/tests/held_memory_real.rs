//! What Haldir holds for connections whose other end does not take it. Linux counts the buffers of
//! the sockets towards the `MemoryMax` of the service, so one address with its 64 connections must
//! not be able to fill it.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use futures_util::StreamExt;
use haldir_core::policy::WafMode;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const FILE: usize = 48 * MIB;
/// So little that Haldir gets rid of all of it at once, and more than fits into the buffers of a [`visitor`].
const PAGE: usize = 18 * KIB;

struct Site { addr: SocketAddr, app: SocketAddr, given: Arc<AtomicUsize>, _stop: watch::Sender<bool> }

/// Each test opens hundreds of connections, and many shells allow 1,024 files.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// `/big` never ends and counts what Haldir took of it, `/file` has [`FILE`] bytes, `/stuck` reads
/// nothing after the head, `/page` is [`PAGE`] bytes, `/count` answers how many bytes it was sent.
async fn app(mut sock: TcpStream, given: Arc<AtomicUsize>) -> std::io::Result<()> {
    SockRef::from(&sock).set_send_buffer_size(16 * KIB)?;
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte).await? == 0 { return Ok(()); }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let part = [b'x'; 16 * KIB];
    match head.split(' ').nth(1).unwrap_or("/") {
        "/big" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 99999999999\r\n\r\n").await?;
            loop { given.fetch_add(sock.write(&part).await?, Ordering::Relaxed); }
        }
        "/file" => {
            sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {FILE}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            for _ in 0..FILE / part.len() { sock.write_all(&part).await?; }
            Ok(())
        }
        "/page" => {
            sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {PAGE}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            sock.write_all(&[b'x'; PAGE]).await
        }
        "/early" => {
            given.fetch_add(1, Ordering::Relaxed);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await?;
            let mut buf = vec![0u8; 64 * KIB];
            while sock.read(&mut buf).await? > 0 {}
            given.fetch_sub(1, Ordering::Relaxed);
            Ok(())
        }
        "/stops" => {
            let (mut got, mut buf) = (0, vec![0u8; 256 * KIB]);
            while got < 20 * MIB { got += sock.read(&mut buf).await?; }
            sleep(Duration::from_secs(600)).await;
            Ok(())
        }
        "/stuck" => { sleep(Duration::from_secs(600)).await; Ok(()) }
        _ => {
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).and_then(|n| n.parse().ok()).unwrap_or(0);
            let (mut got, mut buf) = (0, vec![0u8; 64 * KIB]);
            while got < length { match sock.read(&mut buf).await? { 0 => break, n => got += n } }
            let body = got.to_string();
            sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await
        }
    }
}

async fn site(permits: usize) -> Site {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(8 * 1024).expect("small receive buffer");
    socket.bind("127.0.0.1:0".parse().expect("addr")).expect("bind app");
    let listener: TcpListener = socket.listen(1024).expect("listen");
    let upstream = listener.local_addr().expect("app addr");
    let given = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&given);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(app(sock, Arc::clone(&count)));
        }
    });
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = permits;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    let cfg = HttpServerConfig::new(policy);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    Site { addr, app: upstream, given, _stop: stop }
}

/// A visitor with small buffers of their own, so that almost all that is held is held by Haldir.
async fn visitor(site: &Site, head: &str) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(8 * 1024).expect("small receive buffer");
    socket.set_send_buffer_size(8 * 1024).expect("small send buffer");
    let mut stream = socket.connect(site.addr).await.expect("connect");
    stream.write_all(head.as_bytes()).await.expect("send");
    stream
}

/// Waits until the count stands still.
async fn settled(count: &AtomicUsize) -> usize {
    let mut last = 0;
    loop {
        sleep(Duration::from_millis(700)).await;
        let now = count.load(Ordering::Relaxed);
        if now == last && now > 0 { return now; }
        last = now;
    }
}

fn get(path: &str, client: usize) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 203.0.113.{client}\r\n\r\n")
}

fn post(path: &str, client: usize, length: usize) -> String {
    format!("POST {path} HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 203.0.113.{client}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_that_nobody_reads_hold_little() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let mut open = Vec::new();
    for n in 0..150 { open.push(visitor(&site, &get("/big", n)).await); }
    let held = settled(&site.given).await / MIB;
    // Elsewhere an answer may have more under way: see `UNWRITTEN` in `line.rs`.
    let most = if cfg!(target_os = "linux") { 50 } else { 75 };
    assert!(held < most, "150 unread downloads hold {held} MiB");
}

/// The first part is read fast, which is when Linux makes the buffers large.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_that_stop_after_a_fast_start_hold_little() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let (mut open, mut read) = (Vec::new(), 0);
    for n in 0..100 {
        let socket = TcpSocket::new_v4().expect("socket");
        let mut stream = socket.connect(site.addr).await.expect("connect");
        stream.write_all(get("/big", n).as_bytes()).await.expect("send");
        let mut buf = vec![0u8; 256 * KIB];
        for _ in 0..80 { read += stream.read(&mut buf).await.expect("read"); }
        SockRef::from(&stream).set_recv_buffer_size(4 * KIB).expect("shrink");
        open.push(stream);
    }
    // The visitor's own kernel holds some of it too, at most what it announced at the start.
    let held = settled(&site.given).await.saturating_sub(read) / MIB;
    assert!(held < 60, "100 stopped downloads hold {held} MiB after {} MiB were read", read / MIB);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_downloads_that_nobody_reads_hold_little() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let field = |name: &str, value: &str| {
        let mut out = vec![0, name.len() as u8];
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
        out
    };
    let frame = |kind: u8, flags: u8, stream: u32, body: &[u8]| {
        let mut out = (body.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(body);
        out
    };
    let mut open = Vec::new();
    for n in 0..4 {
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame(4, 0, 0, &[0, 4, 0x7f, 0xff, 0xff, 0xff]));
        bytes.extend(frame(8, 0, 0, &(0x7fff_0000u32 - 65_535).to_be_bytes()));
        for stream in 0..50u32 {
            let head = [
                field(":method", "GET"), field(":scheme", "http"), field(":authority", "shop"), field(":path", "/big"),
                field("x-forwarded-for", &format!("203.0.113.{n}")),
            ]
            .concat();
            bytes.extend(frame(1, 5, 2 * stream + 1, &head));
        }
        let mut stream = visitor(&site, "").await;
        stream.write_all(&bytes).await.expect("requests");
        open.push(stream);
    }
    let held = settled(&site.given).await / MIB;
    assert!(held < 50, "200 unread HTTP/2 downloads hold {held} MiB");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_that_the_app_does_not_read_hold_little() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let sent = Arc::new(AtomicUsize::new(0));
    for n in 0..150 {
        let mut stream = visitor(&site, &post("/stuck", n, 1 << 30)).await;
        let sent = Arc::clone(&sent);
        tokio::spawn(async move {
            while let Ok(n) = stream.write(&[b'x'; 16 * KIB]).await { sent.fetch_add(n, Ordering::Relaxed); }
        });
    }
    let held = settled(&sent).await / MIB;
    assert!(held < 60, "150 uploads that go nowhere hold {held} MiB");
}

/// How many connections of this site the system still has although Haldir has closed them, and what it has not got rid
/// of on them, in bytes.
fn left_behind(site: &Site) -> (usize, usize) {
    let (table, port) = (std::fs::read_to_string("/proc/net/tcp").expect("table"), format!(":{:04X}", site.addr.port()));
    let queued = table.lines().skip(1).filter_map(|line| {
        let field: Vec<&str> = line.split_whitespace().collect();
        let queue = usize::from_str_radix(field.get(4)?.split(':').next()?, 16).ok()?;
        (field.get(1)?.ends_with(&port) && *field.get(9)? == "0" && queue > 1).then_some(queue)
    });
    queued.fold((0, 0), |(connections, bytes), queue| (connections + 1, bytes + queue))
}

/// Haldir is done with such a connection, but the memory of the service holds what the visitor has not taken. No limit
/// counted these, and one address could open and leave thousands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_connections_leave_nothing_behind() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let mut open = Vec::new();
    for n in 0..60 { open.push(visitor(&site, &get("/page", n).replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n")).await); }
    sleep(Duration::from_secs(1)).await;
    assert_eq!(left_behind(&site), (0, 0), "connections and bytes");
    sleep(Duration::from_secs(3)).await;
    for mut stream in open {
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut got)).await.expect("in time").expect("whole");
        assert!(got.len() > PAGE, "whoever is slow gets all: {}", got.len());
    }
}

/// The first part is read fast, which is when Linux makes the buffers large.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_that_stop_after_a_fast_start_hold_little() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let (sent, addr) = (Arc::new(AtomicUsize::new(0)), site.addr);
    // One after the other took a minute on a busy machine. Then the first ones were ended, and what they sent was thrown away.
    let mut fast = tokio::task::JoinSet::new();
    for first in 0..10 {
        let sent = Arc::clone(&sent);
        fast.spawn(async move {
            for n in (first..100).step_by(10) {
                let mut stream = TcpStream::connect(addr).await.expect("connect");
                stream.write_all(post("/stops", n, 1 << 30).as_bytes()).await.expect("send");
                for _ in 0..19 * 16 { stream.write_all(&[b'x'; 64 * KIB]).await.expect("upload"); }
                SockRef::from(&stream).set_send_buffer_size(4 * KIB).expect("shrink");
                let sent = Arc::clone(&sent);
                tokio::spawn(async move {
                    while let Ok(n) = stream.write(&[b'x'; 16 * KIB]).await { sent.fetch_add(n, Ordering::Relaxed); }
                });
            }
        });
    }
    while let Some(done) = fast.join_next().await { done.expect("upload"); }
    let held = settled(&sent).await.saturating_sub(100 * MIB) / MIB;
    assert!(held < 60, "100 stopped uploads hold {held} MiB");
}

/// A body is read into memory to be inspected before it is sent on. One client gets only a share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_client_cannot_have_all_bodies_inspected_at_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(16).await;
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(TcpStream::connect(site.addr).await.expect("connect"))).await.expect("h2");
    tokio::spawn(conn);
    let busy = Arc::new(AtomicUsize::new(0));
    for _ in 0..40 {
        let mut sender = sender.clone();
        let busy = Arc::clone(&busy);
        tokio::spawn(async move {
            let parts = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"comment="))]).chain(futures_util::stream::pending());
            let req = hyper::Request::post("http://shop/count").header("x-forwarded-for", "203.0.113.77")
                .header("content-type", "application/x-www-form-urlencoded").body(Body::from_stream(parts)).expect("request");
            // The answer to an unfinished request can be followed by a reset, which may arrive first.
            let refused = sender.send_request(req).await.map_or(true, |resp| resp.status() == StatusCode::SERVICE_UNAVAILABLE);
            if refused { busy.fetch_add(1, Ordering::Relaxed); }
        });
    }
    // The others wait for 2.5 s. Well before the 5 s after which an unfinished body is refused.
    sleep(Duration::from_millis(3_500)).await;
    let refused = busy.load(Ordering::Relaxed);
    let mut other = visitor(&site, &post("/count", 9, 5)).await;
    other.write_all(b"hello").await.expect("body");
    let mut answer = String::new();
    timeout(Duration::from_secs(2), other.read_to_string(&mut answer)).await.expect("other clients go on").expect("read");
    assert!(answer.ends_with("\r\n\r\n5"), "{answer}");
    assert_eq!(refused, 36, "a quarter of 16 slots is 4");
}

/// The app may answer before it has read the whole body. Then the request is over, also for a client
/// that keeps the body open: otherwise it holds a connection to the app that counts for no limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answered_request_does_not_go_on_uploading() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(TcpStream::connect(site.addr).await.expect("connect"))).await.expect("h2");
    tokio::spawn(conn);
    for _ in 0..50 {
        let mut sender = sender.clone();
        let parts = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 12 * KIB]))]).chain(futures_util::stream::pending());
        let req = hyper::Request::post("http://shop/early").header("x-forwarded-for", "203.0.113.77").body(Body::from_stream(parts)).expect("request");
        let resp = sender.send_request(req).await.expect("answer");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(Body::new(resp.into_body()), 100).await.expect("body");
        assert_eq!(&body[..], b"ok");
    }
    sleep(Duration::from_millis(500)).await;
    assert_eq!(site.given.load(Ordering::Relaxed), 0, "connections to the app that are still open");
}

/// When the receive buffer was made small while an upload came in, Linux dropped what was on its way, and sent it again after
/// 0.2 s: 19 of 20 uploads from a proxy on the same machine took ten times as long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_from_the_same_machine_do_not_stand_still() {
    const LENGTH: usize = 8 * MIB;
    async fn upload(to: SocketAddr, client: usize) -> Duration {
        let mut stream = TcpStream::connect(to).await.expect("connect");
        let start = std::time::Instant::now();
        stream.write_all(post("/count", client, LENGTH).as_bytes()).await.expect("send");
        for _ in 0..LENGTH / (64 * KIB) { stream.write_all(&[b'x'; 64 * KIB]).await.expect("upload"); }
        let mut answer = String::new();
        timeout(Duration::from_secs(10), stream.read_to_string(&mut answer)).await.expect("in time").expect("answer");
        assert!(answer.ends_with(&format!("\r\n\r\n{LENGTH}")), "{answer}");
        start.elapsed()
    }
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let (mut direct, mut times) = (Duration::ZERO, Vec::new());
    for n in 0..20 { direct = direct.max(upload(site.app, n).await); times.push(upload(site.addr, n).await); }
    // Haldir takes some times as long as that, on a slow machine too.
    let stood_still = times.iter().filter(|time| **time > Duration::from_millis(150) + 5 * direct).count();
    assert!(stood_still <= 2, "{stood_still} of 20 stood still, {direct:?} without Haldir: {times:?}");
}

/// Small buffers must not make a large file slow or incomplete, also while many others stand still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_files_pass_whole_and_fast_while_others_stand_still() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let site = site(1024).await;
    let mut still = Vec::new();
    for n in 0..150 { still.push(visitor(&site, &get("/big", n)).await); }
    settled(&site.given).await;

    let mut down = TcpStream::connect(site.addr).await.expect("connect");
    down.write_all(get("/file", 200).as_bytes()).await.expect("send");
    let (mut got, mut buf) = (0, vec![0u8; 256 * KIB]);
    let start = std::time::Instant::now();
    while got < FILE { match timeout(Duration::from_secs(5), down.read(&mut buf)).await.expect("download goes on").expect("read") { 0 => break, n => got += n } }
    let download = start.elapsed();
    assert!(got >= FILE, "{got} of {FILE} bytes");

    let mut up = TcpStream::connect(site.addr).await.expect("connect");
    up.write_all(post("/count", 201, FILE).as_bytes()).await.expect("send");
    let start = std::time::Instant::now();
    for _ in 0..FILE / (64 * KIB) { up.write_all(&[b'x'; 64 * KIB]).await.expect("upload"); }
    let mut answer = String::new();
    timeout(Duration::from_secs(20), up.read_to_string(&mut answer)).await.expect("answer").ok();
    let upload = start.elapsed();
    println!("48 MiB: download {download:?}, upload {upload:?}");
    assert!(answer.contains(&FILE.to_string()), "{answer}");
    assert!(download < Duration::from_secs(5) && upload < Duration::from_secs(5), "download {download:?}, upload {upload:?}");
}
