//! On a busy site some requests have to make way. That must not hit visitors who do their part, nor cost
//! the next ones anything.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

const PERMITS: usize = 64;
const FILE: usize = 1024 * 1024;

/// Each test opens hundreds of connections, and many shells allow 1,024 files.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// Reads the whole request. `/slow/<ms>` answers after that time, `/file` has [`FILE`] bytes, `/endless` never
/// ends, everything else is answered at once.
async fn app(mut sock: TcpStream) -> std::io::Result<()> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") { head.push(sock.read_u8().await?); }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).and_then(|n| n.parse().ok()).unwrap_or(0);
    sock.read_exact(&mut vec![0u8; length]).await?;
    let path = head.split(' ').nth(1).unwrap_or("/");
    if path == "/file" {
        sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {FILE}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        sock.write_all(&vec![b'x'; FILE]).await?;
        return sock.shutdown().await;
    }
    if path == "/endless" {
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 99999999999\r\n\r\n").await?;
        loop { sock.write_all(&[b'x'; 16 * 1024]).await?; }
    }
    if let Some(ms) = path.strip_prefix("/slow/") { sleep(Duration::from_millis(ms.parse().unwrap_or(0))).await; }
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await
}

/// Loopback is a trusted proxy, so each request names its client with `X-Forwarded-For`.
async fn site() -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { while let Ok((sock, _)) = listener.accept().await { tokio::spawn(app(sock)); } });
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = PERMITS;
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
    (addr, stop)
}

/// The status and the length of the body, or how the answer ended.
type Answer = std::io::Result<(u16, usize)>;

async fn ask(stream: &mut TcpStream, path: &str, client: &str) -> Answer {
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: {client}\r\n\r\n").as_bytes()).await?;
    answer(stream).await
}

async fn answer(stream: &mut TcpStream) -> Answer {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") { head.push(stream.read_u8().await?); }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).and_then(|n| n.parse().ok()).unwrap_or(0);
    stream.read_exact(&mut vec![0u8; length]).await?;
    Ok((head.split(' ').nth(1).and_then(|code| code.parse().ok()).unwrap_or(0), length))
}

async fn connect(site: SocketAddr) -> TcpStream { TcpStream::connect(site).await.expect("connect") }

/// Takes a file at about half a megabyte a second, with little room for what comes. Six of them take 2 s.
async fn download(site: SocketAddr, client: &str) -> std::io::Result<usize> {
    let socket = TcpSocket::new_v4()?;
    socket.set_recv_buffer_size(16 * 1024)?;
    let mut stream = socket.connect(site).await?;
    stream.write_all(format!("GET /file HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    let (mut got, mut part) = (0, vec![0u8; 8 * 1024]);
    loop {
        match stream.read(&mut part).await? { 0 => return Ok(got), n => got += n }
        sleep(Duration::from_millis(15)).await;
    }
}

/// Takes the place of `requests` visitors for whom the app works.
fn busy(site: SocketAddr, requests: usize) -> JoinSet<Answer> {
    let mut busy = JoinSet::new();
    for n in 0..requests { busy.spawn(async move { ask(&mut connect(site).await, "/slow/60000", &format!("203.0.113.{n}")).await }); }
    busy
}

/// Others come and go, for ever. Ends with the first answer that is not `expected`.
async fn visitors(site: SocketAddr, expected: &[u16]) -> Answer {
    sleep(Duration::from_millis(500)).await;
    for n in 0.. {
        let answer = ask(&mut connect(site).await, "/", &format!("192.0.2.{}", n % 250)).await;
        if !matches!(answer, Ok((status, _)) if expected.contains(&status)) { return answer; }
        sleep(Duration::from_millis(100)).await;
    }
    Ok((0, 0))
}

/// Passes one connection on, to the visitor no faster than `bytes_per_sec`.
async fn slow_line(site: SocketAddr, bytes_per_sec: u32) -> SocketAddr {
    let line = TcpListener::bind("127.0.0.1:0").await.expect("bind line");
    let addr = line.local_addr().expect("line addr");
    tokio::spawn(async move {
        let (mut from_visitor, mut to_visitor) = line.accept().await.expect("visitor").0.into_split();
        let socket = TcpSocket::new_v4().expect("socket");
        socket.set_recv_buffer_size(16 * 1024).expect("small receive buffer");
        let (mut from_site, mut to_site) = socket.connect(site).await.expect("site").into_split();
        tokio::spawn(async move { let _ = tokio::io::copy(&mut from_visitor, &mut to_site).await; });
        let mut part = vec![0u8; 512];
        while let Ok(n @ 1..) = from_site.read(&mut part).await {
            to_visitor.write_all(&part[..n]).await.expect("visitor");
            sleep(Duration::from_secs(1) * u32::try_from(n).expect("length") / bytes_per_sec).await;
        }
    });
    addr
}

/// A front proxy uses its connections again, for anybody. One whose request had to make way must not go
/// on refusing the requests that follow on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_whose_request_made_way_refuses_nobody_else() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = JoinSet::new();
    // Four clients with their full share: each has far more than a visitor who comes now, and gives up four.
    for n in 0..PERMITS {
        held.spawn(async move {
            let mut kept = connect(site).await;
            let made_way = !matches!(ask(&mut kept, "/slow/3000", &format!("203.0.113.{}", n % 4)).await, Ok((200, _)));
            // The end of the connection is fine: the proxy opens another one.
            (made_way, ask(&mut kept, "/", &format!("192.0.2.{n}")).await.ok())
        });
    }
    sleep(Duration::from_millis(500)).await;
    let mut visitors = JoinSet::new();
    for n in 0..20 { visitors.spawn(async move { ask(&mut connect(site).await, "/slow/1000", &format!("198.51.100.{n}")).await }); }
    while let Some(visitor) = visitors.join_next().await { assert_eq!(visitor.expect("join").expect("answer").0, 200); }
    let mut made_way = 0;
    while let Some(ended) = held.join_next().await {
        let (gone, next) = ended.expect("join");
        made_way += usize::from(gone);
        assert!(!matches!(next, Some((503, _))), "the next visitor on this connection got {next:?}");
    }
    assert!(made_way >= 16, "only {made_way} requests made way");
}

/// The visitor has sent the whole form, and the app takes its time. It is not the visitor who keeps Haldir waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_form_that_the_app_works_on_does_not_make_way() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = JoinSet::new();
    for n in 0..PERMITS - 2 { held.spawn(async move { ask(&mut connect(site).await, "/slow/6000", &format!("203.0.113.{n}")).await }); }
    let mut forms = JoinSet::new();
    for (client, length) in [(1, 500), (2, 100_500)] {
        forms.spawn(async move {
            let mut stream = connect(site).await;
            stream.set_nodelay(true).expect("nodelay");
            let head = format!("POST /slow/4000 HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 198.51.100.{client}\r\nContent-Length: {length}\r\n\r\n");
            stream.write_all(head.as_bytes()).await.expect("head");
            for part in vec![b'a'; length].chunks(10_000) {
                sleep(Duration::from_millis(50)).await;
                stream.write_all(part).await.expect("body");
            }
            (length, answer(&mut stream).await)
        });
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(3500) {
        // All places are in use by requests that wait for the app, so some of these are refused.
        let _ = ask(&mut connect(site).await, "/", "192.0.2.1").await;
        sleep(Duration::from_millis(100)).await;
    }
    while let Some(form) = forms.join_next().await {
        let (length, answer) = form.expect("join");
        assert!(matches!(answer, Ok((200, _))), "the form of {length} bytes got {answer:?}");
    }
}

/// More visitors than places, but each is done after a tenth of a second. So the next one has a place within
/// moments, and nobody has to be cut for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_that_is_full_for_a_moment_cuts_and_refuses_nobody() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut visitors = JoinSet::new();
    let end = Instant::now() + Duration::from_secs(3);
    for n in 0..PERMITS - 2 {
        visitors.spawn(async move {
            while Instant::now() < end {
                let answer = ask(&mut connect(site).await, "/slow/100", &format!("203.0.113.{n}")).await;
                assert!(matches!(answer, Ok((200, _))), "a page got {answer:?}");
            }
        });
    }
    for _ in 0..6 {
        visitors.spawn(async move {
            sleep(Duration::from_millis(200)).await;
            let got = download(site, "198.51.100.1").await;
            assert!(matches!(got, Ok(n) if n > FILE), "a picture ended with {got:?}");
        });
    }
    while let Some(visitor) = visitors.join_next().await { visitor.expect("visitor"); }
}

/// All places are in use, for long. A visitor who takes what comes does not lose a picture to the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_that_move_do_not_make_way_for_newcomers() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let mut held = JoinSet::new();
    for n in 0..PERMITS - 6 { held.spawn(async move { ask(&mut connect(site).await, "/slow/6000", &format!("203.0.113.{n}")).await }); }
    sleep(Duration::from_millis(200)).await;
    let mut pictures = JoinSet::new();
    for _ in 0..6 { pictures.spawn(download(site, "198.51.100.1")); }
    sleep(Duration::from_millis(200)).await;
    for n in 0..10 { let _ = ask(&mut connect(site).await, "/", &format!("192.0.2.{n}")).await; }
    while let Some(picture) = pictures.join_next().await {
        let got = picture.expect("join");
        assert!(matches!(got, Ok(n) if n > FILE), "a picture ended with {got:?}");
    }
}

/// All places are in use, and no visitor has more than others. On a slow line it takes a second until the next lot
/// of an answer goes out, or the next part of each of 8 pictures on one HTTP/2 connection. But the line is never still.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_on_a_slow_line_does_not_make_way_while_it_moves() {
    const STREAMS: usize = 8;
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let _busy = busy(site, PERMITS - 1 - STREAMS);
    let mut downloads = JoinSet::new();
    let line = slow_line(site, 100_000).await;
    downloads.spawn(async move { format!("HTTP/1.1: {:?}", ask(&mut connect(line).await, "/file", "198.51.100.1").await) });
    let line = slow_line(site, 100_000).await;
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(connect(line).await)).await.expect("h2");
    tokio::spawn(conn);
    for n in 0..STREAMS {
        let mut sender = sender.clone();
        downloads.spawn(async move {
            let req = hyper::Request::get("http://shop/file").body(Body::empty()).expect("request");
            let mut body = match sender.send_request(req).await { Ok(resp) => Body::new(resp.into_body()).into_data_stream(), Err(err) => return format!("HTTP/2 stream {n}: {err}") };
            let mut got = 0;
            loop { match body.next().await { Some(Ok(part)) => got += part.len(), end => return format!("HTTP/2 stream {n}: {got} bytes, then {end:?}") } }
        });
    }
    tokio::select! {
        ended = downloads.join_next() => panic!("a download ended early: {:?}", ended.expect("downloads").expect("join")),
        answer = visitors(site, &[200, 503]) => panic!("a visitor got {answer:?}"),
        () = sleep(Duration::from_secs(7)) => {}
    }
}

/// A phone changes its cell, a player has enough for now. That is no reason to cut the visitor while places are free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pause_of_some_seconds_costs_nothing_while_places_are_free() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let _busy = busy(site, PERMITS / 2);
    let mut pauses = JoinSet::new();
    pauses.spawn(async move {
        let mut stream = connect(site).await;
        stream.write_all(b"GET /endless HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 198.51.100.1\r\n\r\n").await.expect("send");
        let mut part = vec![0u8; 256 * 1024];
        stream.read_exact(&mut part).await.expect("first part");
        sleep(Duration::from_secs(4)).await;
        for n in 0..100 { stream.read_exact(&mut part).await.unwrap_or_else(|err| panic!("part {n} of the download: {err}")); }
    });
    pauses.spawn(async move {
        let mut stream = connect(site).await;
        stream.write_all(b"POST / HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 198.51.100.2\r\nContent-Length: 200000\r\n\r\n").await.expect("send");
        for _ in 0..2 {
            stream.write_all(&[b'x'; 100_000]).await.expect("half of the upload");
            sleep(Duration::from_secs(4)).await;
        }
        let answer = answer(&mut stream).await;
        assert!(matches!(answer, Ok((200, _))), "the upload got {answer:?}");
    });
    let all_done = async { while let Some(done) = pauses.join_next().await { done.expect("pause"); } };
    tokio::select! {
        answer = visitors(site, &[200]) => panic!("a visitor got {answer:?}"),
        () = all_done => {}
    }
}

/// A front proxy sends the requests of all its visitors over one HTTP/2 connection. That one moves all the time, but
/// a visitor who takes nothing keeps Haldir waiting all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visitors_who_stand_still_make_way_also_on_the_busy_connection_of_a_proxy() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (site, _stop) = site().await;
    let (sender, conn) = http2::Builder::new(TokioExecutor::new()).initial_connection_window_size(1 << 30)
        .handshake(TokioIo::new(connect(site).await)).await.expect("h2");
    tokio::spawn(conn);
    let open = |path: &str, client: String| {
        let req = hyper::Request::get(format!("http://shop{path}")).header("x-forwarded-for", client).body(Body::empty()).expect("request");
        let mut sender = sender.clone();
        async move { sender.send_request(req).await.map(|resp| (resp.status().as_u16(), Body::new(resp.into_body()).into_data_stream())) }
    };
    let (_, mut moving) = open("/endless", "198.51.100.1".to_owned()).await.expect("download");
    let moving = tokio::spawn(async move { while let Some(part) = moving.next().await { part.expect("a download that moves"); } });
    let mut still = Vec::new();
    for n in 0..PERMITS - 1 { still.push(open("/endless", format!("203.0.113.{n}")).await.expect("download")); }
    sleep(Duration::from_secs(1)).await;
    for n in 0..10 { assert_eq!(open("/", format!("192.0.2.{n}")).await.expect("answer").0, 200, "visitor {n}"); }
    assert!(!moving.is_finished(), "the one who takes what comes was cut");
}
