//! Nobody attacks, but the site is full because its app is slow. Rules against attackers with slow pages once cut and
//! refused the visitors of such a site: of 252 pages 92 were served, and nobody got to the third page of a visit.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use futures_util::StreamExt;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

const PERMITS: usize = 32;

/// It has as many workers as Haldir lets requests through. Like those of PHP-FPM, they work on for somebody who has gone.
struct App { workers: Semaphore, chats_cut: AtomicUsize, connections: AtomicUsize }

/// `/slow/<ms>` takes so long on one worker, and `/wait/<ms>` without any. `/events` sends one event and then nothing, `/half` the beginning of an
/// answer, all else answers at once.
async fn serve(app: Arc<App>, mut sock: TcpStream) -> std::io::Result<()> {
    app.connections.fetch_add(1, Ordering::Relaxed);
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte).await? == 0 { return Ok(()); }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")?.trim().parse().ok()).unwrap_or(0);
    tokio::io::copy(&mut (&mut sock).take(length), &mut tokio::io::sink()).await?;
    let path = head.split(' ').nth(1).unwrap_or("/");
    if let Some(ms) = path.strip_prefix("/slow/").and_then(|ms| ms.parse().ok()) {
        let _worker = app.workers.acquire().await.expect("open");
        sleep(Duration::from_millis(ms)).await;
    }
    if let Some(ms) = path.strip_prefix("/wait/").and_then(|ms| ms.parse().ok()) { sleep(Duration::from_millis(ms)).await; }
    if path == "/half" {
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await?;
        let _ = sock.read(&mut byte).await;
        return Ok(());
    }
    if path == "/events" {
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst\n\n\r\n").await?;
        let _ = sock.read(&mut byte).await;
        app.chats_cut.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await
}

fn deps(cfg: &HttpServerConfig) -> HttpDeps {
    HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    }
}

/// A site behind a front proxy, whose connections carry the requests of all visitors.
struct Site { addr: SocketAddr, app: Arc<App>, lines: Vec<SendRequest<Body>>, _stop: watch::Sender<bool> }

async fn site() -> Arc<Site> { site_with(|_| ()).await }

async fn site_with(change: impl FnOnce(&mut HaldirConfig)) -> Arc<Site> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    let app = Arc::new(App { workers: Semaphore::new(PERMITS), chats_cut: AtomicUsize::new(0), connections: AtomicUsize::new(0) });
    let shared = Arc::clone(&app);
    tokio::spawn(async move { while let Ok((sock, _)) = listener.accept().await { tokio::spawn(serve(Arc::clone(&shared), sock)); } });
    let mut policy = HaldirConfig {
        mode: DeploymentMode::Inline, shadow_mode: false,
        trusted_proxies: vec!["127.0.0.0/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    policy.http.inline_proxy_permits = PERMITS;
    policy.http.max_connections_per_ip = 10_000;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    policy.waf.inspect_post_body_bytes = 64 * 1024;
    change(&mut policy);
    let cfg = HttpServerConfig::new(policy);
    let deps = deps(&cfg);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let addr = server.local_addr();
    let (stop, stopped) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    let mut lines = Vec::new();
    for _ in 0..8 {
        let io = TokioIo::new(TcpStream::connect(addr).await.expect("connect"));
        let (sender, conn) = http2::handshake(TokioExecutor::new(), io).await.expect("h2");
        tokio::spawn(conn);
        lines.push(sender);
    }
    Arc::new(Site { addr, app, lines, _stop: stop })
}

impl Site {
    async fn answer(&self, visitor: usize, path: &str) -> hyper::Response<Incoming> {
        let mut line = self.lines[visitor % self.lines.len()].clone();
        let client = format!("10.0.{}.{}", visitor / 250, visitor % 250);
        let req = hyper::Request::get(format!("http://shop{path}")).header("x-forwarded-for", client);
        line.send_request(req.body(Body::empty()).expect("request")).await.expect("answer")
    }

    async fn get(&self, visitor: usize, path: &str) -> StatusCode { self.answer(visitor, path).await.status() }
}

/// New visitors come evenly for so many seconds, `rate` in each. Says for how many of them `visit` was a success by then.
async fn successful<F: Future<Output = bool> + Send + 'static>(seconds: u64, rate: usize, visit: impl Fn(usize) -> F) -> usize {
    let (began, mut visitors) = (Instant::now(), JoinSet::new());
    let end = began + Duration::from_secs(seconds);
    for n in 0..rate * usize::try_from(seconds).expect("small") {
        tokio::time::sleep_until(began + Duration::from_secs(1).mul_f64(n as f64 / rate as f64)).await;
        visitors.spawn(visit(n));
    }
    let mut successful = 0;
    while let Ok(Some(one)) = tokio::time::timeout_at(end, visitors.join_next()).await { successful += usize::from(one.expect("visitor")); }
    successful
}

/// More come than the app can serve. Whoever is cut keeps a worker busy, and nobody has anything of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_site_serves_as_many_slow_pages_as_its_app_can() {
    let site = site().await;
    let served = successful(26, 8, |n| { let site = Arc::clone(&site); async move { site.get(n, "/slow/6000").await == StatusCode::OK } }).await;
    // In the last 6 of 26 seconds the app begins with pages that are not ready by then.
    let could = PERMITS * 20 / 6;
    assert!(served * 10 >= could * 9, "{served} pages of {could}");
}

/// Each has sent an order, and the five calls of its page are under way too. After three seconds a rule against strangers
/// who want several slow pages took them for a crowd, and ended the oldest request of each for the next visitor: the order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_that_make_six_slow_calls_at_a_time_are_not_cut_for_newcomers() {
    let site = site().await;
    let ask = |n: usize, path: &'static str| { let site = Arc::clone(&site); async move { site.get(n, path).await == StatusCode::OK } };
    let mut pages = JoinSet::new();
    for n in (0..5).flat_map(|n| [n; 6]).chain([5, 6]) { pages.spawn(ask(n, "/slow/6000")); }
    sleep(Duration::from_millis(3_200)).await;
    let mut newcomers = JoinSet::new();
    for n in 10..18 { newcomers.spawn(ask(n, "/slow/100")); }
    assert!(pages.join_all().await.into_iter().all(|served| served), "one was cut");
    newcomers.join_all().await;
    assert!(ask(20, "/").await);
}

/// Each of these pages has ten permits, and a newcomer none. That was taken for far too many: as soon as the site was full,
/// one call after the other was cut that the app worked on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_that_make_ten_slow_calls_at_a_time_are_not_cut_for_newcomers() {
    let site = site_with(|policy| policy.http.inline_proxy_permits = 64).await;
    let ask = |n: usize, path: &'static str| { let site = Arc::clone(&site); async move { site.get(n, path).await == StatusCode::OK } };
    let mut pages = JoinSet::new();
    for n in (0..6).flat_map(|n| [n; 10]).chain(6..10) { pages.spawn(ask(n, "/slow/2500")); }
    sleep(Duration::from_millis(1_200)).await;
    let mut newcomers = JoinSet::new();
    for n in 10..18 { newcomers.spawn(ask(n, "/slow/100")); }
    assert!(pages.join_all().await.into_iter().all(|served| served), "one was cut");
    newcomers.join_all().await;
}

/// It came first to newcomers, who alone fill the site, and nobody was served twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_full_site_visitors_get_to_their_third_page() {
    let site = site().await;
    let visits = successful(20, 40, |n| {
        let site = Arc::clone(&site);
        async move {
            for _ in 0..3 {
                if site.get(n, "/slow/1000").await != StatusCode::OK { return false; }
                sleep(Duration::from_millis(500)).await;
            }
            true
        }
    }).await;
    assert!(visits >= 30, "only {visits} visitors got all three pages");
}

/// The app finishes an order also if its visitor is cut, who then sends it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_loses_a_form_that_the_app_works_on() {
    let site = site().await;
    let mut forms = JoinSet::new();
    for n in 0..PERMITS {
        let addr = site.addr;
        forms.spawn(async move {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let form = format!("POST /slow/4000 HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 10.1.0.{n}\r\nContent-Length: 7\r\nConnection: close\r\n\r\norder=1");
            stream.write_all(form.as_bytes()).await.expect("form");
            let mut answer = String::new();
            let end = stream.read_to_string(&mut answer).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "form {n} got {answer:?} and {end:?}");
        });
    }
    sleep(Duration::from_millis(1_200)).await;
    let mut more = JoinSet::new();
    for n in 0..8 { let site = Arc::clone(&site); more.spawn(async move { site.get(n, "/").await }); }
    while let Some(form) = forms.join_next().await { form.expect("a form was lost"); }
}

/// The WAF reads the beginning of each form. Over the connections of a proxy nobody told Haldir that it went on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_form_that_arrives_slowly_does_not_make_way_while_the_waf_reads_it() {
    let site = site().await;
    let mut forms = JoinSet::new();
    for n in 0..PERMITS + 8 {
        let site = Arc::clone(&site);
        forms.spawn(async move {
            if n >= PERMITS { sleep(Duration::from_millis(1_500)).await; }
            let parts = futures_util::stream::unfold(0, |part| async move {
                if part == 30 { return None; }
                sleep(Duration::from_millis(100)).await;
                Some((Ok::<_, std::io::Error>(format!("field{part}={}&", "a".repeat(1_600))), part + 1))
            });
            let req = hyper::Request::post("http://shop/order").header("x-forwarded-for", format!("10.2.0.{n}"));
            let req = req.header("content-type", "application/x-www-form-urlencoded").body(Body::from_stream(parts)).expect("request");
            let mut line = site.lines[n % site.lines.len()].clone();
            assert_eq!(line.send_request(req).await.expect("answer").status(), StatusCode::OK, "form {n}");
        });
    }
    while let Some(form) = forms.join_next().await { form.expect("a form was refused"); }
}

/// Haldir reads the answer of the app before it hands it on, for up to five seconds. Whose place was needed by then
/// kept it all the same over HTTP/2, and the visitor for whom that was did not wait so long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_is_free_at_once_although_haldir_still_reads_the_answer() {
    for change in [(|policy| policy.waf.response_dlp_enabled = true) as fn(&mut HaldirConfig), |policy| policy.http.inject_json_canaries = true] {
        let site = site_with(|policy| { change(policy); policy.http.inline_proxy_permits = 64; }).await;
        let mut halves: JoinSet<()> = JoinSet::new();
        // Four clients have all places: with 16 each they are so far ahead of a visitor that one makes way.
        for n in 0..80 {
            let site = Arc::clone(&site);
            halves.spawn(async move { loop { if site.get(100 + n % 4, "/half").await != StatusCode::OK { sleep(Duration::from_millis(50)).await; } } });
        }
        sleep(Duration::from_millis(500)).await;
        let came = Instant::now();
        assert_eq!(site.get(9, "/").await, StatusCode::OK);
        assert!(came.elapsed() < Duration::from_secs(1), "after {:?}", came.elapsed());
    }
}

/// Six places are free, but not for whoever had once asked for something slow. And chats of others were cut for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_had_a_slow_page_gets_the_next_one_at_once() {
    let site = site().await;
    let mut chats = Vec::new();
    for n in 0..PERMITS - 3 { chats.push(site.answer(1_000 + n, "/events").await); }
    assert_eq!(site.get(1, "/slow/6000").await, StatusCode::OK);
    let came = Instant::now();
    assert_eq!(site.get(1, "/").await, StatusCode::OK);
    assert!(came.elapsed() < Duration::from_millis(500), "after {:?}", came.elapsed());
    assert_eq!(site.app.chats_cut.load(Ordering::Relaxed), 0);
    assert!(chats.iter().all(|chat| chat.status() == StatusCode::OK));
}

/// When all places are taken by quiet chats, one ends for the next visitor. Its page has to hear of that: only then
/// does it connect again. Over HTTP/2 the stream just stayed as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_page_of_a_chat_that_was_ended_hears_of_it() {
    let site = site().await;
    let mut chats = JoinSet::new();
    for n in 0..PERMITS {
        let chat = site.answer(1_000 + n, "/events").await;
        assert_eq!(chat.status(), StatusCode::OK);
        let mut events = Body::new(chat.into_body()).into_data_stream();
        chats.spawn(async move { while let Some(Ok(_)) = events.next().await {} });
    }
    sleep(Duration::from_secs(21)).await;
    assert_eq!(site.get(1, "/").await, StatusCode::OK);
    let heard = timeout(Duration::from_secs(2), chats.join_next()).await;
    assert!(heard.is_ok(), "{} was cut towards the app, and its page knows nothing of it", site.app.chats_cut.load(Ordering::Relaxed));
}

/// They have an open stream and look at something new every three seconds. To Haldir they were strangers who never make a
/// pause: it ended the streams and refused parts of their pages, for others who had only just come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visitors_with_an_open_stream_are_not_taken_for_strangers() {
    let site = site().await;
    let mut visitors = JoinSet::new();
    for n in 0..8 {
        let site = Arc::clone(&site);
        visitors.spawn(async move {
            let _stream = site.answer(n, "/events").await;
            let (mut lost, mut cut) = (0, 0);
            for turn in 0..5 {
                let next = Instant::now() + Duration::from_secs(3);
                let page = futures_util::future::join_all((0..4).map(|_| site.get(n, "/slow/700"))).await;
                if turn == 4 { lost = page.into_iter().filter(|status| *status != StatusCode::OK).count(); }
                cut = site.app.chats_cut.load(Ordering::Relaxed);
                tokio::time::sleep_until(next).await;
            }
            (lost, cut)
        });
    }
    // Until the last pages are there, the site is full.
    sleep(Duration::from_millis(11_500)).await;
    let others = successful(4, 40, |n| { let site = Arc::clone(&site); async move { site.get(1_000 + n, "/slow/600").await == StatusCode::OK } }).await;
    let (lost, cut) = visitors.join_all().await.into_iter().fold((0, 0), |all, one| (all.0 + one.0, all.1.max(one.1)));
    println!("{others} pages of others, {lost} of 32 parts lost, {cut} streams cut");
    assert_eq!((lost, cut), (0, 0));
}

/// Twenty addresses want forty things each. They pause before they count as strangers, so what they want next came before
/// whatever a new visitor wants, and there was no room to wait: of 50 visitors one was served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn visitors_are_served_beside_strangers_who_make_pauses() {
    // With the WAF, its limit of requests per minute would end this.
    let site = site_with(|policy| policy.waf.enabled = false).await;
    let mut strangers = JoinSet::new();
    for n in 0..20 {
        let site = Arc::clone(&site);
        strangers.spawn(async move {
            sleep(Duration::from_millis(3_500 * n as u64 / 20)).await;
            loop {
                let ask = |_| { let site = Arc::clone(&site); async move { loop { if site.get(1_000 + n, "/slow/100").await != StatusCode::OK { sleep(Duration::from_millis(100)).await; } } } };
                let _ = timeout(Duration::from_millis(2_900), (0..40).map(ask).collect::<JoinSet<()>>().join_all()).await;
                sleep(Duration::from_millis(600)).await;
            }
        });
    }
    sleep(Duration::from_secs(4)).await;
    let served = successful(10, 5, |n| { let site = Arc::clone(&site); async move { site.get(n, "/slow/100").await == StatusCode::OK } }).await;
    assert!(served >= 40, "{served} of 50 visitors");
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("short").to_be_bytes();
    [&length[1..], &[kind, flags], &stream.to_be_bytes(), payload].concat()
}

/// Somebody asks for a slow page. On the same connection 3,000 other requests are given up as soon as they are sent. Says
/// whether the page came, or else the connection was closed for all.
async fn page_beside_requests_given_up(site: &Site) -> bool {
    const HEADERS: u8 = 1;
    let mut all = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", &frame(4, 0, 0, &[])[..]].concat();
    // GET, http, and a path that is no part of the static table.
    let slow = [&[0x82, 0x86, 0x04, 9][..], b"/slow/500", &[0x01, 4], b"shop"].concat();
    all.extend(frame(HEADERS, 5, 1, &slow));
    for n in 1..=3_000 {
        all.extend(frame(HEADERS, 5, 2 * n + 1, &[0x82, 0x86, 0x84]));
        all.extend(frame(3, 0, 2 * n + 1, &8_u32.to_be_bytes()));
    }
    let mut sock = TcpStream::connect(site.addr).await.expect("connect");
    sock.write_all(&all).await.expect("send");
    loop {
        let mut head = [0; 9];
        if timeout(Duration::from_secs(5), sock.read_exact(&mut head)).await.expect("in time").is_err() { return false; }
        let mut payload = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        if sock.read_exact(&mut payload).await.is_err() || head[3] == 7 { return false; }
        let (stream, ends) = (u32::from_be_bytes([head[5], head[6], head[7], head[8]]), head[4] & 1 != 0);
        if stream == 1 && head[3] <= HEADERS && ends { return true; }
    }
}

/// A proxy brings the requests of many visitors on one connection, and passes on when one of them gives up. More than twenty
/// at once ended the connection, and all others lost what they waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_gives_up_many_requests_does_not_end_those_of_others_behind_the_same_proxy() {
    let site = site().await;
    for _ in 0..5 { assert!(page_beside_requests_given_up(&site).await); }
}

/// The connection is all theirs, and this keeps them from having work begun for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_gives_up_many_requests_at_once_loses_its_connection() {
    let site = site_with(|policy| policy.trusted_proxies.clear()).await;
    for _ in 0..5 { assert!(!page_beside_requests_given_up(&site).await); }
}

/// Haldir had begun with each of them before it looked whether anybody still wanted it, and opened a connection to the app.
/// Those filled the queue of the app, and one address with 20 connections kept everybody from the site.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_hears_nothing_of_requests_that_are_given_up_at_once() {
    let site = site().await;
    for _ in 0..5 { assert!(page_beside_requests_given_up(&site).await); }
    sleep(Duration::from_millis(300)).await;
    let connections = site.app.connections.load(Ordering::Relaxed);
    println!("{connections} connections to the app for 5 pages and 15,000 requests that were given up");
    // Of some, the end comes with the next read.
    assert!(connections < 150, "{connections} connections to the app");
}

/// Somebody asks for slow pages, and gives up after five milliseconds. The places were free again at once, but the app worked on
/// each of these requests, and visitors waited behind thousands of them. Those that wished for a WebSocket were forgotten at first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_gives_up_while_the_app_works_does_not_bring_it_more_and_more() {
    for kind in ["HTTP/2", "HTTP/1.1", "WebSocket"] {
        let site = site_with(|policy| policy.waf.enabled = false).await;
        let mut attack = JoinSet::new();
        for _ in 0..20 {
            let site = Arc::clone(&site);
            attack.spawn(async move {
                let wish = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
                let head = format!("GET /slow/100 HTTP/1.1\r\nHost: shop\r\nX-Forwarded-For: 10.0.0.1\r\n{}\r\n", if kind == "WebSocket" { wish } else { "" });
                loop {
                    if kind == "HTTP/2" {
                        let _ = timeout(Duration::from_millis(5), site.get(1, "/slow/100")).await;
                    } else if let Ok(mut sock) = TcpStream::connect(site.addr).await {
                        let _ = sock.write_all(head.as_bytes()).await;
                        sleep(Duration::from_millis(5)).await;
                    }
                }
            });
        }
        let mut longest = Duration::ZERO;
        for n in 0..20 {
            sleep(Duration::from_millis(100)).await;
            let began = Instant::now();
            assert_eq!(site.get(100 + n, "/slow/100").await, StatusCode::OK, "{kind}");
            longest = longest.max(began.elapsed());
        }
        attack.shutdown().await;
        let connections = site.app.connections.load(Ordering::Relaxed);
        println!("{kind}: visitors waited for up to {longest:.1?}, and the app had {connections} connections");
        // The share of one address is a fourth of the places.
        assert!(longest < Duration::from_secs(1) && connections < 1_000, "{kind}: {longest:?}, {connections} connections");
    }
}

/// Four addresses can have all places. They ask for something slow and give up, or keep it. While the app went on with what they
/// had given up, nobody else could have those places: of 150 visitors 75 were served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_gives_up_slow_pages_does_not_keep_their_places() {
    for (waf, gives_up) in [(true, true), (false, true), (true, false)] {
        let site = site_with(|policy| { policy.http.inline_proxy_permits = 64; policy.waf.enabled = waf; }).await;
        let mut attack = JoinSet::new();
        for n in 0..4 {
            let site = Arc::clone(&site);
            attack.spawn(async move {
                loop {
                    let next = Instant::now() + Duration::from_millis(5_050);
                    let all = futures_util::future::join_all((0..16).map(|_| site.get(n, "/wait/30000")));
                    let _ = timeout(Duration::from_millis(if gives_up { 100 } else { 60_000 }), all).await;
                    tokio::time::sleep_until(next).await;
                }
            });
        }
        sleep(Duration::from_millis(1_500)).await;
        let served = successful(10, 10, |n| { let site = Arc::clone(&site); async move { site.get(100 + n, "/").await == StatusCode::OK } }).await;
        assert!(served >= 98, "waf {waf}, they give up {gives_up}: {served} of 100 visitors");
    }
}

/// Nobody attacks. Each page of a small site asks for news, whose answer comes late, and its visitor leaves for the next one.
/// The places of all those questions stayed taken for five seconds, and pages lost a sixth of their parts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_goes_from_page_to_page_loses_nothing_although_each_asks_for_news() {
    for (visitors, one_address, stays) in [(40, false, 5_000), (30, false, 3_000), (8, true, 3_000)] {
        let site = site_with(|policy| { policy.http.inline_proxy_permits = 64; policy.waf.enabled = false; }).await;
        let mut all = JoinSet::new();
        for n in 0..visitors {
            let site = Arc::clone(&site);
            all.spawn(async move {
                sleep(Duration::from_millis(stays * n as u64 / visitors as u64)).await;
                let (mut lost, mut longest, who) = (0, Duration::ZERO, if one_address { 1 } else { n });
                let until = Instant::now() + Duration::from_secs(15);
                while Instant::now() < until {
                    let (began, leaves) = (Instant::now(), Instant::now() + Duration::from_millis(stays));
                    // They are asked for again as soon as there are some.
                    let news = async { loop { site.get(who, "/wait/25000").await; sleep(Duration::from_millis(200)).await; } };
                    let page = async {
                        let first = site.get(who, "/").await;
                        let parts = futures_util::future::join_all((0..5).map(|_| site.get(who, "/wait/50"))).await;
                        let refused = parts.iter().chain([&first]).filter(|status| **status != StatusCode::OK).count();
                        let took = began.elapsed();
                        tokio::time::sleep_until(leaves).await;
                        (refused, took)
                    };
                    let (refused, took) = tokio::select! { got = page => got, () = news => unreachable!("they never end") };
                    (lost, longest) = (lost + refused, longest.max(took));
                }
                (lost, longest)
            });
        }
        let all = all.join_all().await;
        let (lost, longest) = (all.iter().map(|one| one.0).sum::<usize>(), all.iter().map(|one| one.1).max().expect("one"));
        println!("{visitors} visitors, one address {one_address}: {lost} parts lost, longest page {longest:.1?}");
        assert!(lost == 0 && longest < Duration::from_secs(1), "{visitors} visitors, one address {one_address}: {lost} parts lost, longest page {longest:.1?}");
    }
}

/// Each of some addresses keeps many requests open for something slow, and gives each up a little after it was sent.
/// Visitors come. Says how many requests the app got in ten seconds, and how many visitors were served.
async fn slow_things_given_up(addresses: usize, each: usize, gives_up_ms: u64, permits: usize, (theirs, ours): (&'static str, &'static str)) -> (usize, usize) {
    let site = site_with(|policy| { policy.http.inline_proxy_permits = permits; policy.waf.enabled = false; }).await;
    let mut attack = JoinSet::new();
    for n in 0..addresses * each {
        let site = Arc::clone(&site);
        attack.spawn(async move {
            sleep(Duration::from_millis(n as u64 % 100)).await;
            loop { let _ = timeout(Duration::from_millis(gives_up_ms), site.get(n % addresses, theirs)).await; }
        });
    }
    sleep(Duration::from_millis(1_500)).await;
    let before = site.app.connections.load(Ordering::Relaxed);
    let shared = Arc::clone(&site);
    let served = successful(10, 10, move |n| { let site = Arc::clone(&shared); async move { site.get(100 + n, ours).await == StatusCode::OK } }).await;
    let app = site.app.connections.load(Ordering::Relaxed) - before;
    println!("{addresses} addresses x {each}, {theirs} given up after {gives_up_ms} ms, {permits} permits: the app got {app} requests in 10 s, {served} of 100 visitors have {ours}");
    (app, served)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_few_addresses_bring_the_app_no_more_than_the_permits_each_second() {
    // The app has a worker for each permit, and could serve 1,067 of these in that time.
    let (_, served) = slow_things_given_up(8, 40, 150, PERMITS, ("/slow/300", "/slow/100")).await;
    let (app, _) = slow_things_given_up(16, 40, 150, PERMITS, ("/wait/30000", "/")).await;
    assert!(served >= 90 && app < 2 * 10 * PERMITS, "{served} visitors, {app} requests");
}

/// After a newsletter a thousand visitors come in the same moment. The standard library asks the kernel for a queue of
/// 128, and whoever finds it full tries again a second later: that was one in three. Other systems allow no longer one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_crowd_finds_room_before_anybody_is_let_in() {
    let allowed = std::fs::read_to_string("/proc/sys/net/core/somaxconn").expect("limit of the machine");
    let crowd = allowed.trim().parse::<usize>().expect("number").min(1000);
    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some("http://127.0.0.1:9".to_owned());
    let cfg = HttpServerConfig::new(policy);
    let deps = deps(&cfg);
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let site = server.local_addr();
    let mut all = JoinSet::new();
    for _ in 0..crowd {
        all.spawn(async move { timeout(Duration::from_millis(900), TcpStream::connect(site)).await.ok()?.ok() });
    }
    let inside = all.join_all().await.into_iter().flatten().count();
    assert_eq!(inside, crowd);
}
