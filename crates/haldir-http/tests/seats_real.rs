//! A few addresses must not hold all seats by small means, and who has to go must not lose what it was sent.
//! Strangers come from 127.0.0.1 and visitors from ::1.

use std::net::{Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::time::{Instant, sleep, timeout};

const ICON: usize = 20 * 1024;
const PHOTO: usize = 1024 * 1024;

/// Each test opens hundreds of connections, and many shells allow 1,024 files.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());
/// What the app carried out.
static ORDERS: AtomicUsize = AtomicUsize::new(0);

/// `/events` sends one event and then nothing, `/order` takes a while, `/photo.jpg` has [`PHOTO`] bytes and
/// `/icon.png` [`ICON`], everything else answers `ok`.
async fn app(mut sock: TcpStream) -> std::io::Result<()> {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte).await? == 0 { return Ok(()); }
        head.push(byte[0]);
    }
    let sized = |bytes: usize| format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n");
    match String::from_utf8_lossy(&head).split(' ').nth(1).unwrap_or("/") {
        "/events" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst\n\n\r\n").await?;
            sleep(Duration::from_secs(600)).await;
            Ok(())
        }
        "/order" => {
            sleep(Duration::from_millis(1_500)).await;
            ORDERS.fetch_add(1, Ordering::SeqCst);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await
        }
        "/photo.jpg" => { sock.write_all(sized(PHOTO).as_bytes()).await?; sock.write_all(&vec![b'x'; PHOTO]).await }
        "/icon.png" => { sock.write_all(sized(ICON).as_bytes()).await?; sock.write_all(&[b'x'; ICON]).await }
        _ => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await,
    }
}

async fn site(seats: usize) -> (SocketAddr, watch::Sender<bool>) { site_with(seats, 1_024, None).await }

/// The certificate and its key are files in `tls`.
async fn site_with(seats: usize, permits: usize, tls: Option<&Path>) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { while let Ok((sock, _)) = listener.accept().await { tokio::spawn(app(sock)); } });
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, trusted_proxies: Vec::new(), ..HaldirConfig::default() };
    policy.http.listen_addr = "[::]:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = permits;
    policy.http.max_connections_per_ip = 10_000;
    if let Some(dir) = tls {
        let file = |name: &str| Some(dir.join(name).to_str().expect("path").to_owned());
        (policy.http.tls_cert_path, policy.http.tls_key_path) = (file("cert.pem"), file("key.pem"));
    }
    let mut cfg = HttpServerConfig::new(policy);
    // Nothing in here may be rescued by a timeout.
    cfg.header_read_timeout = Duration::from_secs(600);
    cfg.idle_timeout = Duration::from_secs(600);
    cfg.max_connections = Some(seats);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = SocketAddr::from(([127, 0, 0, 1], server.local_addr().port()));
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

fn for_visitors(site: SocketAddr) -> SocketAddr { SocketAddr::from((Ipv6Addr::LOCALHOST, site.port())) }

async fn visit(site: SocketAddr) -> String {
    let mut answer = String::new();
    let mut stream = TcpStream::connect(for_visitors(site)).await.expect("connect");
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await;
    match timeout(Duration::from_secs(3), stream.read_to_string(&mut answer)).await {
        Ok(Ok(_)) => answer.lines().next().unwrap_or("closed").to_owned(),
        Ok(Err(err)) => err.to_string(),
        Err(_) => "no answer".to_owned(),
    }
}

/// Takes `count` seats with streams on which nothing happens. They do not make way.
async fn event_streams(site: SocketAddr, count: usize) -> Vec<TcpStream> {
    let mut held = Vec::new();
    for _ in 0..count {
        let mut stream = TcpStream::connect(site).await.expect("connect");
        stream.write_all(b"GET /events HTTP/1.1\r\nHost: shop\r\n\r\n").await.expect("send");
        assert!(stream.read(&mut [0u8; 1024]).await.expect("event") > 0);
        held.push(stream);
    }
    held
}

/// Such an answer is under way for a while, so its connection does not have to go at once. With one after the other
/// it never had to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_fetches_an_icon_now_and_then_does_not_keep_its_seats_for_ever() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site(32).await;
    for n in 0..32u64 {
        tokio::spawn(async move {
            sleep(Duration::from_millis(n * 10)).await;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let Ok(mut stream) = TcpStream::connect(site).await else { continue };
                'conn: while stream.write_all(b"GET /icon.png HTTP/1.1\r\nHost: shop\r\n\r\n").await.is_ok() {
                    let mut got = 0;
                    while got < ICON { match stream.read(&mut buf).await { Ok(n) if n > 0 => got += n, _ => break 'conn } }
                    sleep(Duration::from_millis(350)).await;
                }
            }
        });
    }
    sleep(Duration::from_millis(1_500)).await;
    for visitor in 0..6 { assert_eq!(visit(site).await, "HTTP/1.1 200 OK", "visitor {visitor}"); }
}

/// Streams on which nothing happens have all permits, and those who wait for one have the rest of the seats, for longer
/// than a visitor waits for a seat. Five addresses are needed, and other systems than Linux have only one of their own.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn those_who_only_wait_for_a_permit_do_not_keep_a_visitor_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site_with(80, 64, None).await;
    for n in 0..80u8 {
        tokio::spawn(async move {
            loop {
                let socket = TcpSocket::new_v4().expect("socket");
                socket.bind(SocketAddr::from(([127, 0, 1, 1 + n % 5], 0))).expect("bind");
                let Ok(mut stream) = socket.connect(site).await else { continue };
                if stream.write_all(b"GET /events HTTP/1.1\r\nHost: shop\r\n\r\n").await.is_err() { continue; }
                while stream.read(&mut [0u8; 1024]).await.is_ok_and(|n| n > 0) {}
            }
        });
    }
    sleep(Duration::from_millis(700)).await;
    let mut visits = tokio::task::JoinSet::new();
    for n in 0..12 { visits.spawn(async move { sleep(Duration::from_millis(n * 300)).await; visit(site).await }); }
    assert_eq!(visits.join_all().await, ["HTTP/1.1 200 OK"; 12]);
}

/// HTTP/2 connections that never ask for anything, and send a frame that nobody knows every 300 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_never_asks_does_not_keep_its_seat_with_other_frames() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site(32).await;
    for n in 0..32u64 {
        tokio::spawn(async move {
            sleep(Duration::from_millis(n * 10)).await;
            let mut frame = vec![0u8; 9 + 16 * 1024];
            frame[..4].copy_from_slice(&[0x00, 0x40, 0x00, 0x42]);
            loop {
                let Ok(mut stream) = TcpStream::connect(site).await else { continue };
                let _ = stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").await;
                while stream.write_all(&frame).await.is_ok() { sleep(Duration::from_millis(300)).await; }
            }
        });
    }
    sleep(Duration::from_millis(1_500)).await;
    for visitor in 0..6 { assert_eq!(visit(site).await, "HTTP/1.1 200 OK", "visitor {visitor}"); }
}

/// A line on which everything takes `delay` in each direction.
async fn long_line(site: SocketAddr, delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let far = TcpStream::connect(site).await.expect("connect");
            let ((near_in, near_out), (far_in, far_out)) = (near.into_split(), far.into_split());
            for (mut from, mut to) in [(near_in, far_out), (far_in, near_out)] {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = from.read(&mut buf).await {
                        if tx.send((Instant::now() + delay, buf[..n].to_vec())).is_err() || n == 0 { break; }
                    }
                });
                tokio::spawn(async move {
                    while let Some((at, data)) = rx.recv().await {
                        tokio::time::sleep_until(at).await;
                        if data.is_empty() || to.write_all(&data).await.is_err() { break; }
                    }
                });
            }
        }
    });
    addr
}

/// The visitor has the page and sends an order, while somebody else needs the seat. Browsers send it again if they are
/// told that nothing was done with it, and only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_order_on_a_connection_that_has_to_go_is_not_carried_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site(16).await;
    let _held = event_streams(site, 15).await;
    let line = long_line(site, Duration::from_millis(50)).await;
    let io = TokioIo::new(TcpStream::connect(line).await.expect("connect"));
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io).await.expect("h2");
    tokio::spawn(conn);
    let page = hyper::Request::get("http://shop/").body(Body::empty()).expect("request");
    assert_eq!(sender.send_request(page).await.expect("page").status(), 200);
    let newcomer = tokio::spawn(visit(site));
    let order = hyper::Request::post("http://shop/order").header("content-type", "application/octet-stream").body(Body::from("order")).expect("request");
    let answer = sender.send_request(order).await.expect_err("refused");
    let reason = std::error::Error::source(&answer).and_then(|err| err.downcast_ref::<h2::Error>()).and_then(h2::Error::reason);
    assert_eq!(reason, Some(h2::Reason::REFUSED_STREAM), "{answer:?}");
    assert_eq!(newcomer.await.expect("join"), "HTTP/1.1 200 OK");
    sleep(Duration::from_secs(2)).await;
    assert_eq!(ORDERS.load(Ordering::SeqCst), 0);
}

/// Strangers ask for something small, are told to go, and stay. The room for those who leave is for others too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_who_do_not_go_leave_a_visitor_time_for_the_end_of_a_picture() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site(64).await;
    for _ in 0..200 {
        tokio::spawn(async move {
            loop {
                let Ok(mut stream) = TcpStream::connect(site).await else { sleep(Duration::from_millis(10)).await; continue };
                if stream.write_all(b"GET /a.css HTTP/1.1\r\nHost: shop\r\n\r\n").await.is_err() { continue; }
                while stream.read(&mut [0u8; 1024]).await.is_ok_and(|n| n > 0) {}
                sleep(Duration::from_millis(600)).await;
            }
        });
    }
    sleep(Duration::from_millis(700)).await;
    for turn in 0..3 {
        let socket = TcpSocket::new_v6().expect("socket");
        socket.set_recv_buffer_size(8 * 1024).expect("small buffer");
        let mut stream = socket.connect(for_visitors(site)).await.expect("connect");
        stream.write_all(b"GET /photo.jpg HTTP/1.1\r\nHost: shop\r\n\r\n").await.expect("send");
        let (mut got, mut part) = (0, vec![0u8; 8 * 1024]);
        while got < PHOTO {
            let n = timeout(Duration::from_secs(5), stream.read(&mut part)).await.expect("goes on").unwrap_or_else(|err| panic!("turn {turn}: {err} after {got} bytes"));
            assert!(n > 0, "turn {turn}: closed after {got} bytes");
            assert!(got > 0 || part.starts_with(b"HTTP/1.1 200"), "turn {turn}: {}", String::from_utf8_lossy(&part[..n]));
            got += n;
            sleep(Duration::from_millis(30)).await;
        }
    }
}

/// How many of 200 strangers have to go in a second, who send `first` and no more, while 64 seats are there.
async fn gone_per_second(first: &'static [u8]) -> usize {
    let _alone = ONE_AT_A_TIME.lock().await;
    let dir = tempfile::tempdir().expect("directory");
    let made = std::process::Command::new("openssl").current_dir(dir.path())
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-days", "2", "-subj", "/CN=shop"]).output().expect("openssl");
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    let (site, _stop) = site_with(64, 1_024, Some(dir.path())).await;
    let went = Arc::new(AtomicUsize::new(0));
    for _ in 0..200 {
        let went = Arc::clone(&went);
        tokio::spawn(async move {
            loop {
                let Ok(mut stream) = TcpStream::connect(site).await else { sleep(Duration::from_millis(10)).await; continue };
                if stream.write_all(first).await.is_err() { continue; }
                while stream.read(&mut [0u8; 4096]).await.is_ok_and(|n| n > 0) {}
                went.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    sleep(Duration::from_secs(1)).await;
    let before = went.load(Ordering::SeqCst);
    sleep(Duration::from_secs(2)).await;
    (went.load(Ordering::SeqCst) - before) / 2
}

/// One byte of TLS was enough to hold a seat for 0.5 s instead of 0.1 s, and visitors waited for seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_only_begins_with_tls_goes_as_early_as_who_says_nothing() {
    let gone = gone_per_second(&[0x16]).await;
    assert!(gone > 2 * 128, "{gone} per second, and with 0.5 s for each there would be 128");
}

/// The whole first message of TLS, and then nothing. A visitor needs one round trip for the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_stops_in_the_handshake_goes_soon_if_there_are_many() {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("versions")
        .with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
    let mut client = rustls::ClientConnection::new(Arc::new(config), "shop".try_into().expect("name")).expect("client");
    let mut hello = Vec::new();
    client.write_tls(&mut hello).expect("hello");
    let gone = gone_per_second(hello.leak()).await;
    assert!((160..=270).contains(&gone), "{gone} per second, and with 0.5 s for each there would be 128, with 0.25 s 256");
}

/// A front proxy sends the request to the app instead as soon as it hears that Haldir is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_waits_for_a_seat_hears_at_once_that_haldir_stops() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, stop) = site(8).await;
    let _held = event_streams(site, 8).await;
    let waiting = tokio::spawn(visit(site));
    sleep(Duration::from_millis(200)).await;
    let stopped = Instant::now();
    stop.send(true).expect("stop");
    let answer = waiting.await.expect("join");
    assert!(stopped.elapsed() < Duration::from_millis(500), "{answer} {:?} after the stop", stopped.elapsed());
}

/// On macOS each of these is an error of `accept`, and Haldir made a pause after each one, as if it had no more files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_connects_and_is_gone_at_once_does_not_keep_others_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site(1_344).await;
    let gone = tokio::spawn(async move {
        loop {
            for _ in 0..10 { if let Ok(stream) = TcpStream::connect(site).await { let _ = stream.set_zero_linger(); } }
            sleep(Duration::from_millis(100)).await;
        }
    });
    sleep(Duration::from_secs(2)).await;
    for turn in 0..5 {
        let came = Instant::now();
        assert_eq!(visit(site).await, "HTTP/1.1 200 OK", "visitor {turn}");
        assert!(came.elapsed() < Duration::from_millis(500), "visitor {turn} waited {:?}", came.elapsed());
    }
    gone.abort();
}
