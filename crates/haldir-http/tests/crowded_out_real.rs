//! Clients that take places and do nothing with them must not keep other visitors out.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use futures_util::StreamExt;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

const PERMITS: usize = 64;
/// `inline_proxy_permits` + `tarpit_permits` + 64, see [`site`].
const SEATS: usize = PERMITS + 1 + 64;

const PAGE: usize = 60 * 1024;

/// Each test opens hundreds of connections, and many shells allow 1,024 files.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// `/big` never ends, `/events` sends one event and then nothing, `/upload` reads for ever, `/early` refuses a
/// body at once and closes like most servers, `/abrupt` like the others, `/page` has [`PAGE`] bytes, `/report` takes
/// one to three seconds, `/slowest` 14, everything else answers `ok`.
async fn app(mut sock: TcpStream) -> std::io::Result<()> {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte).await? == 0 { return Ok(()); }
        head.push(byte[0]);
    }
    match String::from_utf8_lossy(&head).split(' ').nth(1).unwrap_or("/") {
        "/big" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 99999999999\r\n\r\n").await?;
            loop { sock.write_all(&[b'x'; 16 * 1024]).await?; }
        }
        "/events" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst\n\n\r\n").await?;
            sleep(Duration::from_secs(600)).await;
            Ok(())
        }
        "/upload" => {
            let mut buf = vec![0u8; 64 * 1024];
            while sock.read(&mut buf).await? > 0 {}
            Ok(())
        }
        "/early" => {
            sock.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntoo big").await?;
            sock.shutdown().await?;
            let mut buf = vec![0u8; 64 * 1024];
            let _ = timeout(Duration::from_millis(500), async { while sock.read(&mut buf).await? > 0 {} Ok::<_, std::io::Error>(()) }).await;
            Ok(())
        }
        // With the rest of the body unread, the kernel sends a reset right behind the answer.
        "/abrupt" => {
            sock.read_exact(&mut byte).await?;
            sock.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\n\r\ntoo big").await
        }
        "/page" => {
            sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {PAGE}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            sock.write_all(&[b'x'; PAGE]).await
        }
        "/report" => {
            static ASKED: AtomicU64 = AtomicU64::new(0);
            sleep(Duration::from_millis(1_000 + ASKED.fetch_add(1, Ordering::Relaxed) * 337 % 2_000)).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await
        }
        "/slowest" => {
            sleep(Duration::from_secs(14)).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await
        }
        "/gone" => sock.read_exact(&mut byte).await.map(drop),
        _ => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await,
    }
}

async fn site() -> (SocketAddr, watch::Sender<bool>) { site_behind(true).await }

/// Connections of a trusted front proxy never make way, so some tests come without one.
async fn site_behind(proxy: bool) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { while let Ok((sock, _)) = listener.accept().await { tokio::spawn(app(sock)); } });
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: if proxy { vec!["127.0.0.0/8".parse().expect("cidr")] } else { Vec::new() },
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = PERMITS;
    policy.http.tarpit_permits = 1;
    policy.http.max_connections_per_ip = 10_000;
    let mut cfg = HttpServerConfig::new(policy);
    // Nothing in here may be rescued by a timeout.
    cfg.header_read_timeout = Duration::from_secs(600);
    cfg.idle_timeout = Duration::from_secs(600);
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

async fn send(site: SocketAddr, request: String) -> TcpStream {
    let mut stream = TcpStream::connect(site).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("send");
    stream
}

fn get(path: &str, client: usize) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 203.0.113.{client}\r\nConnection: close\r\n\r\n")
}

/// What a visitor gets who just opens the page.
async fn visit(site: SocketAddr, client: usize) -> String {
    let mut answer = String::new();
    let mut stream = send(site, get("/", client)).await;
    match timeout(Duration::from_secs(3), stream.read_to_string(&mut answer)).await {
        Ok(Ok(_)) => answer.lines().next().unwrap_or("closed").to_owned(),
        Ok(Err(err)) => err.to_string(),
        Err(_) => "no answer".to_owned(),
    }
}

async fn http2_client(site: SocketAddr) -> SendRequest<Body> {
    let io = TokioIo::new(TcpStream::connect(site).await.expect("connect"));
    let (sender, conn) = http2::handshake(TokioExecutor::new(), io).await.expect("h2");
    tokio::spawn(conn);
    sender
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_that_ask_for_nothing_make_way() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site_behind(false).await;
    let mut held = Vec::new();
    for n in 0..SEATS { held.push(send(site, format!("GET / HTTP/1.1\r\nHost: shop\r\nX-Slow: {n}\r\n")).await); }
    sleep(Duration::from_millis(300)).await;
    for client in 1..=30 { assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "visitor {client}"); }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_goes_on_while_idle_connections_make_way() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site_behind(false).await;
    let mut download = send(site, get("/big", 9)).await;
    let mut buf = vec![0u8; 256 * 1024];
    assert!(download.read(&mut buf).await.expect("first part") > 0);
    let mut held = Vec::new();
    for _ in 0..3 * SEATS { held.push(TcpStream::connect(site).await.expect("connect")); }
    let mut got = 0;
    while got < 20 * 1024 * 1024 {
        let n = timeout(Duration::from_secs(5), download.read(&mut buf)).await.expect("goes on").expect("read");
        assert!(n > 0, "ended after {got} bytes");
        got += n;
    }
}

/// One client may hold a quarter of the permits, so four hold them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_clients_cannot_hold_all_permits() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for (path, version) in [("/big", 1), ("/big", 2), ("/events", 1), ("/events", 2)] {
        let (site, _stop) = site().await;
        let (mut plain, mut streams) = (Vec::new(), Vec::new());
        for n in 0..PERMITS {
            if version == 1 { plain.push(send(site, get(path, n % 4)).await); continue; }
            let mut sender = http2_client(site).await;
            let req = hyper::Request::get(format!("http://shop{path}")).header("x-forwarded-for", format!("203.0.113.{}", n % 4)).body(Body::empty()).expect("request");
            let resp = sender.send_request(req).await.expect("answer");
            assert_eq!(resp.status(), StatusCode::OK);
            streams.push((sender, resp));
        }
        sleep(Duration::from_millis(300)).await;
        for client in 10..14 { assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "{path}, HTTP/{version}"); }
    }
}

/// With many addresses nobody holds more than the others. Then it is about who keeps Haldir waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_and_downloads_that_stand_still_make_way_and_event_streams_do_not() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut events = send(site, get("/events", 100)).await;
    let mut held = Vec::new();
    for n in 0..PERMITS - 1 {
        held.push(if n % 2 == 0 {
            send(site, get("/big", n)).await
        } else {
            send(site, format!("POST /upload HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 203.0.113.{n}\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000000\r\n\r\nstart")).await
        });
    }
    sleep(Duration::from_millis(2500)).await;
    for client in 200..206 { assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "visitor {client}"); }
    let mut buf = vec![0u8; 4096];
    let n = events.read(&mut buf).await.expect("event");
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200 OK"));
    let more = timeout(Duration::from_millis(500), events.read(&mut buf)).await;
    assert!(!matches!(more, Ok(Ok(0) | Err(_))), "a quiet event stream was ended: {more:?}");
}

/// The visitor is still sending when the app says no. A closed connection would destroy the answer.
/// As many addresses as there are permits, each with one download it does not read: nobody holds more than
/// the visitor would. The visitor comes as soon as all slots are taken and one of them has stood still for two seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_addresses_with_one_download_each_do_not_keep_a_visitor_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = Vec::new();
    for client in 0..PERMITS { held.push(send(site, get("/big", 100 + client)).await); }
    sleep(Duration::from_millis(1_000)).await;
    for client in 1..=8 { assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "visitor {client}"); }
}

/// All of them come at once, and the visitor right behind them. None has stood still for long yet, but one
/// will have in a moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_right_behind_a_crowd_waits_a_moment_and_is_served() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = Vec::new();
    for client in 0..PERMITS { held.push(send(site, get("/big", 100 + client)).await); }
    for client in 1..=3 { assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "visitor {client}"); }
}

/// 4 KB every 0.45 s, without end: an upload like that of somebody on a slow line.
fn slow_upload() -> Body {
    Body::from_stream(futures_util::stream::unfold((), |()| async {
        sleep(Duration::from_millis(450)).await;
        Some((Ok::<_, std::io::Error>(vec![b'a'; 4_200]), ()))
    }))
}

/// Clients that all want `path` so many times at once and read nothing, again and again. After `first`, five visitors
/// come, one after the other, and each is served within `longest`.
async fn visitors_among(path: &'static str, clients: usize, downloads: usize, first: Duration, longest: Duration) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = tokio::task::JoinSet::new();
    // Of several clients behind a proxy, some share a connection: there are fewer of those than clients.
    let mut lines = Vec::new();
    for _ in 0..clients.min(PERMITS * 5 / 4) { lines.push(http2_client(site).await); }
    for client in 0..clients {
        let sender = &lines[client % lines.len()];
        for _ in 0..downloads {
            let mut sender = sender.clone();
            held.spawn(async move {
                loop {
                    let upload = path == "/upload";
                    let req = hyper::Request::builder().method(if upload { "POST" } else { "GET" }).uri(format!("http://shop{path}"));
                    let req = req.header("x-forwarded-for", format!("203.0.113.{}", 10 + client)).header("content-type", "application/octet-stream");
                    let Ok(unread) = sender.send_request(req.body(if upload { slow_upload() } else { Body::empty() }).expect("request")).await else { return };
                    if unread.status() == StatusCode::OK && path == "/big" { std::future::pending::<()>().await; }
                }
            });
        }
    }
    sleep(first).await;
    for client in 1..=5 {
        let came = Instant::now();
        assert_eq!(visit(site, client).await, "HTTP/1.1 200 OK", "visitor {client}");
        assert!(came.elapsed() < longest, "visitor {client} waited {:?}", came.elapsed());
    }
}

/// Four times as many downloads as permits, from clients that hold a few each. A visitor who has none does not
/// queue behind all that they still want.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_comes_before_the_queue_of_those_who_hold_permits() {
    // Two rounds in which somebody has to stand still long enough: half a second each, or a whole one, see `SHORT` in `rules.rs`.
    let longest = if cfg!(target_os = "linux") { 1_200 } else { 2_400 };
    visitors_among("/big", PERMITS / 4, PERMITS / 4, Duration::from_millis(200), Duration::from_millis(longest)).await;
}

/// More clients than permits: many of them have none either, and the visitor comes after those.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_gets_a_turn_among_more_clients_than_permits() {
    // Where standing still is noticed after a second, and not after half of one, only half as many have to go while a
    // visitor waits: see `SHORT` in `rules.rs`.
    let each = if cfg!(target_os = "linux") { 8 } else { 2 };
    visitors_among("/big", PERMITS * 5 / 4, each, Duration::from_millis(200), Duration::from_millis(2_600)).await;
}

/// Everybody waits for the app, so nobody has to go, and about 32 permits come free in a second. 192 requests want them.
/// They went to anybody who waited, and a visitor got none. For the app that is a busy site, so the visitor has to queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permit_that_comes_free_is_for_whoever_has_had_least() {
    visitors_among("/report", PERMITS * 3 / 4, 4, Duration::from_secs(4), Duration::from_millis(2_600)).await;
}

/// 170 addresses with eight requests each for a page that takes the app 15 seconds: they had all permits, and none came
/// free. Nobody has far more than the others, and nobody keeps Haldir waiting. But each wants several at a time, and
/// they stay. For the first ten seconds they could be the visitors of a busy site: see `STAYS` in `crowd.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_pages_for_many_addresses_do_not_keep_a_visitor_out() {
    visitors_among("/slowest", PERMITS * 2 / 3, 8, Duration::from_secs(12), Duration::from_millis(900)).await;
}

/// The same with uploads that go on slowly. One such client is a visitor on a slow line, but not hundreds with several.
/// On a busy machine some of them stand still for half a second, and another one gets the place. Then none is old enough
/// after 10 s, and what tells the crowd is that they have wanted several things for 15.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_uploads_from_many_addresses_do_not_keep_a_visitor_out() {
    visitors_among("/upload", PERMITS * 2 / 3, 8, Duration::from_secs(16), Duration::from_millis(900)).await;
}

/// Each request that waits costs memory. Of 1,280 requests 64 have a permit and 512 may wait, eight for each permit; the
/// others hear at once that there is no room, but not the visitor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_so_many_requests_wait_for_a_permit() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut asked = tokio::task::JoinSet::new();
    for client in 0..PERMITS * 5 / 4 {
        let sender = http2_client(site).await;
        for _ in 0..PERMITS / 4 {
            let mut sender = sender.clone();
            asked.spawn(async move {
                let req = hyper::Request::get("http://shop/big").header("x-forwarded-for", format!("203.0.113.{}", 100 + client));
                let answer = sender.send_request(req.body(Body::empty()).expect("request")).await.expect("answer");
                if answer.status() == StatusCode::OK { std::future::pending::<()>().await; }
                assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
            });
        }
    }
    let mut refused = 0;
    let _ = timeout(Duration::from_millis(400), async { while asked.join_next().await.is_some_and(|one| one.is_ok()) { refused += 1; } }).await;
    assert!((620..=704).contains(&refused), "{refused} were refused at once");
    let came = std::time::Instant::now();
    let end = visit(site, 1).await;
    // Where standing still is noticed after a second, and not after half of one, its turn can come just too late: see
    // `SHORT` in `rules.rs`. But it was let in, and waited like the others.
    let waited = cfg!(not(target_os = "linux")) && came.elapsed() >= Duration::from_secs(2);
    assert!(end == "HTTP/1.1 200 OK" || waited, "{end} after {:?}", came.elapsed());
}

/// They take all connections, ask for nothing, and come back as soon as they are cut.
fn strangers(site: SocketAddr) -> JoinSet<()> {
    let mut strangers = JoinSet::new();
    // The queue of macOS for new connections has 128 places.
    for _ in 0..SEATS + 64 {
        strangers.spawn(async move {
            loop {
                let Ok(mut stream) = TcpStream::connect(site).await else { sleep(Duration::from_millis(10)).await; continue };
                let _ = stream.read(&mut [0u8; 1]).await;
            }
        });
    }
    strangers
}

/// Haldir is done with an answer once the system has it, but on a long line most of it is still under way then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_under_way_to_a_visitor_is_not_cut() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site_behind(false).await;
    let _strangers = strangers(site);
    sleep(Duration::from_millis(500)).await;
    for turn in 0..5 {
        let socket = TcpSocket::new_v4().expect("socket");
        socket.set_recv_buffer_size(8 * 1024).expect("small buffer");
        let mut stream = socket.connect(site).await.expect("connect");
        stream.write_all(b"GET /page HTTP/1.1\r\nHost: shop\r\n\r\n").await.expect("send");
        let (mut got, mut part) = (0, vec![0u8; 8 * 1024]);
        while got < PAGE {
            match timeout(Duration::from_secs(5), stream.read(&mut part)).await.expect("in time") {
                Ok(n) if n > 0 => got += n,
                end => panic!("turn {turn}: {end:?} after {got} bytes"),
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Strangers take all connections, ask for nothing, and come back as soon as they are cut. A phone needs a fifth of
/// a second until it can ask. Whoever comes after it must not cost it the connection before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_on_a_long_line_has_time_to_ask() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site_behind(false).await;
    let _strangers = strangers(site);
    sleep(Duration::from_millis(500)).await;
    for turn in 0..5 {
        let mut stream = TcpStream::connect(site).await.expect("connect");
        sleep(Duration::from_millis(200)).await;
        let asked = stream.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await;
        let mut answer = [0u8; 15];
        let got = timeout(Duration::from_secs(5), stream.read_exact(&mut answer)).await.expect("an answer in time");
        assert!(asked.is_ok() && got.is_ok() && &answer == b"HTTP/1.1 200 OK", "turn {turn}: {asked:?} {got:?}");
    }
}

/// The lobby was full, no seat came free for as long as anybody waits there, and all of them were dropped. After that
/// nobody was let in any more until Haldir was started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newcomers_are_let_in_again_after_all_who_waited_have_gone() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut seats = Vec::new();
    for _ in 0..SEATS { seats.push(send(site, String::new()).await); }
    let mut crowd = JoinSet::new();
    for _ in 0..300 { crowd.spawn(TcpStream::connect(site)); }
    let _crowd = crowd.join_all().await;
    sleep(Duration::from_secs(4)).await;
    seats.truncate(SEATS / 2);
    assert_eq!(visit(site, 1).await, "HTTP/1.1 200 OK");
}

/// All connections are in use and none of them has to go. One that comes free a moment later is for whoever came
/// in between; if none does, all are refused at the same time and do not wait for each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_waits_a_moment_for_a_connection_that_comes_free() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = Vec::new();
    for _ in 0..SEATS { held.push(TcpStream::connect(site).await.expect("connect")); }
    sleep(Duration::from_millis(300)).await;
    for client in 1..=5 {
        let gone = held.pop();
        let (answer, ()) = tokio::join!(visit(site, client), async { sleep(Duration::from_millis(30)).await; drop(gone); });
        assert_eq!(answer, "HTTP/1.1 200 OK", "visitor {client}");
        held.push(TcpStream::connect(site).await.expect("connect"));
        sleep(Duration::from_millis(100)).await;
    }
    let came = Instant::now();
    let refused = futures_util::future::join_all((1..=20).map(|client| visit(site, client))).await;
    assert!(refused.iter().all(|answer| answer != "HTTP/1.1 200 OK"), "{refused:?}");
    assert!(came.elapsed() < Duration::from_secs(3), "20 refusals took {:?}", came.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_before_the_end_of_an_upload_arrives() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    for client in 1..=10 {
        const LENGTH: usize = 8 * 1024 * 1024;
        let mut stream = send(site, format!("POST /early HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 203.0.113.{client}\r\nContent-Type: application/octet-stream\r\nContent-Length: {LENGTH}\r\n\r\n")).await;
        for part in 0..LENGTH / (64 * 1024) { stream.write_all(&[b'x'; 64 * 1024]).await.unwrap_or_else(|err| panic!("part {part}: {err}")); }
        let mut buf = vec![0u8; 4096];
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf)).await.expect("answer").expect("read");
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 413"), "{}", String::from_utf8_lossy(&buf[..n]));
    }
    // A client that never ends does not keep the connection for good. HTTP/2 needs none of this.
    let mut sender = http2_client(site).await;
    let parts = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"start"))]).chain(futures_util::stream::pending());
    let req = hyper::Request::post("http://shop/early").header("x-forwarded-for", "203.0.113.50").header("content-type", "application/octet-stream").body(Body::from_stream(parts)).expect("request");
    assert_eq!(sender.send_request(req).await.expect("answer").status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Servers in Python and Rust, among others, close without reading on. The answer has arrived before
/// Haldir notices that nobody takes the rest of the request.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_of_an_app_that_closes_without_reading_on_arrives() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut sender = http2_client(site).await;
    for client in 1..=40 {
        for (path, status) in [("/abrupt", StatusCode::PAYLOAD_TOO_LARGE), ("/gone", StatusCode::BAD_GATEWAY), ("/", StatusCode::OK)] {
            let parts = futures_util::stream::iter((0..40).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 64 * 1024]))));
            let req = hyper::Request::post(format!("http://shop{path}")).header("x-forwarded-for", format!("203.0.113.{client}"))
                .header("content-type", "application/octet-stream").header("content-length", 40 * 64 * 1024).body(Body::from_stream(parts)).expect("request");
            let answer = timeout(Duration::from_secs(10), sender.send_request(req)).await.expect("in time").expect("answer");
            assert_eq!(answer.status(), status, "{path} for client {client}");
        }
    }
}
