//! What Haldir holds of answers whose clients take nothing of them, or a single byte. Over HTTP/2 a client says for each
//! answer how much of it may come, and its connection goes on all the same. The attacker keeps its bytes once for all
//! connections, so that what this process takes is taken by Haldir. Each case has a process of its own: one that has had much
//! memory keeps some of it, and the next case would seem to take less.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::watch;
use tokio::time::sleep;

const MIB: usize = 1024 * 1024;
/// So many connections one address may have, and so many requests at a time each of them.
const CONNECTIONS: usize = 64;
const STREAMS: u32 = 128;

fn in_use() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).expect("line");
    line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") * 1024
}

async fn site(mode: DeploymentMode, unread_timeout: Duration) -> (SocketAddr, watch::Sender<bool>) {
    let text = |line: &str, len: usize| -> &'static str { Box::leak(line.repeat(len / line.len()).into_boxed_str()) };
    let (page, robots) = (text("<p>shop</p>\n", 15 * 1024), text("Disallow: /private\n", 57 * 1024));
    let json: &'static str = Box::leak(format!("{{\"rows\":\"{}\"}}", "x".repeat(200 * 1024)).into_boxed_str());
    let app = Router::new()
        .route("/page", get(move || async move { ([(CONTENT_TYPE, "text/plain")], page) }))
        .route("/list", get(move || async move { ([(CONTENT_TYPE, "application/json")], json) }))
        .route("/robots.txt", get(move || async move { ([(CONTENT_TYPE, "text/plain")], robots) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app addr");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let mut policy = HaldirConfig { mode, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    (policy.http.inject_json_canaries, policy.http.inject_web_canaries) = (true, true);
    policy.http.tarpit_idle_timeout_secs = policy.http.tarpit_idle_timeout_secs.min(unread_timeout.as_secs());
    // As the installer sets it.
    let mut cfg = HttpServerConfig::new(policy).with_memory_limit(Some(512 << 20));
    cfg.unread_response_timeout = unread_timeout;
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

/// All requests of one connection, which may be sent `window` bytes of each answer.
fn requests(window: u8, method: &str, path: &str, more: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let field = |(name, value): (&str, &str)| [&[0, name.len() as u8], name.as_bytes(), &[value.len() as u8], value.as_bytes()].concat();
    let fields = [(":method", method), (":scheme", "http"), (":authority", "shop"), (":path", path), ("content-type", "application/json")];
    let head: Vec<u8> = fields.into_iter().chain(more.iter().copied()).flat_map(field).collect();
    let mut all = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(), &frame(4, 0, 0, &[0, 4, 0, 0, 0, window])].concat();
    for stream in (0..STREAMS).map(|n| 2 * n + 1) {
        all.extend(frame(1, if body.is_empty() { 5 } else { 4 }, stream, &head));
        for (n, part) in body.chunks(16 * 1024).enumerate() { all.extend(frame(0, u8::from((n + 1) * 16 * 1024 >= body.len()), stream, part)); }
    }
    all
}

/// How often the site has ended an answer.
static ENDED: AtomicUsize = AtomicUsize::new(0);

/// Sends `requests` and then answers pings like a client that is there.
async fn attack(from: SocketAddr, site: SocketAddr, requests: Arc<Vec<u8>>) {
    let socket = TcpSocket::new_v4().expect("socket");
    socket.bind(from).expect("address");
    let Ok(stream) = socket.connect(site).await else { return };
    let (mut read, mut write) = stream.into_split();
    let (to_send, mut answers) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let sends = async move {
        for part in requests.chunks(16 * 1024) { if write.write_all(part).await.is_err() { return; } }
        let _ = write.write_all(&frame(4, 1, 0, &[])).await;
        while let Some(answer) = answers.recv().await { if write.write_all(&answer).await.is_err() { return; } }
    };
    let reads = async move {
        let (mut buf, mut rest) = (vec![0; 4096], Vec::new());
        while let Ok(n @ 1..) = read.read(&mut buf).await {
            rest.extend_from_slice(&buf[..n]);
            while rest.len() >= 9 {
                let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
                if rest.len() < 9 + len { break; }
                let one: Vec<u8> = rest.drain(..9 + len).collect();
                if one[3] == 3 { ENDED.fetch_add(1, Ordering::Relaxed); }
                if one[3] == 6 && one[4] & 1 == 0 { let _ = to_send.send(frame(6, 1, 0, &one[9..])); }
            }
        }
    };
    tokio::join!(sends, reads);
}

const PAGE: (DeploymentMode, &str, &str) = (DeploymentMode::Inline, "GET", "/page");
const LIST: (DeploymentMode, &str, &str) = (DeploymentMode::Inline, "GET", "/list");
const ROBOTS: (DeploymentMode, &str, &str) = (DeploymentMode::Inline, "GET", "/robots.txt");
const VERIFY: (DeploymentMode, &str, &str) = (DeploymentMode::Inline, "GET", "{check}");
const TRAP: (DeploymentMode, &str, &str) = (DeploymentMode::Standalone, "GET", "/wiki/page");
const MCP: (DeploymentMode, &str, &str) = (DeploymentMode::Standalone, "POST", "/mcp");
const MCP_FORWARD: (DeploymentMode, &str, &str) = (DeploymentMode::ForwardAuth, "POST", "/mcp");
const TARGETS: [(DeploymentMode, &str, &str); 7] = [PAGE, LIST, ROBOTS, VERIFY, TRAP, MCP, MCP_FORWARD];

/// Where this node has the page that asks what a picture shows.
fn check_path() -> String { haldir_core::decoys::check_path(&haldir_core::Company::of(&[0x42; 32])) }

fn body_of(target: (DeploymentMode, &str, &str), long_id: bool) -> Vec<u8> {
    match (target.1, long_id) {
        ("GET", _) => Vec::new(),
        (_, false) => br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec(),
        (_, true) => format!("{{\"jsonrpc\":\"2.0\",\"id\":[{}],\"method\":\"ping\"}}", vec!["1e15"; 13_000].join(",")).into_bytes(),
    }
}

/// One case, if [`held`] has started this process for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_case() {
    let Ok(case) = std::env::var("UNREAD_CASE") else { return };
    let mut case = case.split(' ').map(|part| part.parse::<usize>().expect("number"));
    let mut next = || case.next().expect("part");
    let (target, long_id, window, addresses, seconds) = (TARGETS[next()], next() == 1, next(), next(), next());
    let (site, _stop) = site(target.0, Duration::from_secs(60)).await;
    let requests = Arc::new(requests(window as u8, target.1, &target.2.replace("{check}", &check_path()), &[], &body_of(target, long_id)));
    let before = in_use();
    for n in 0..addresses * CONNECTIONS {
        tokio::spawn(attack(SocketAddr::from(([127, 0, 0, 2 + (n / CONNECTIONS) as u8], 0)), site, Arc::clone(&requests)));
        if n % 16 == 0 { sleep(Duration::from_millis(1)).await; }
    }
    let (began, mut most) = (Instant::now(), 0);
    while began.elapsed() < Duration::from_secs(seconds as u64) { most = most.max(in_use()); sleep(Duration::from_millis(20)).await; }
    println!("held {} MiB", most.saturating_sub(before) / MIB);
}

/// The most that Haldir holds for `addresses` that leave all answers of `target` unread, with 0 bytes and 1 byte of each.
async fn held(target: (DeploymentMode, &str, &str), long_id: bool, addresses: usize, seconds: usize) -> [usize; 2] {
    let number = TARGETS.iter().position(|one| *one == target).expect("target");
    let one = |window: usize| async move {
        let case = format!("{number} {} {window} {addresses} {seconds}", usize::from(long_id));
        let out = std::process::Command::new(std::env::current_exe().expect("this program")).args(["--exact", "one_case", "--nocapture"])
            .env("UNREAD_CASE", case).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("run");
        let out = tokio::task::spawn_blocking(move || out.wait_with_output()).await.expect("wait").expect("output");
        let text = String::from_utf8_lossy(&out.stdout);
        let held = text.lines().find_map(|line| line.split("held ").nth(1)?.strip_suffix(" MiB")?.parse().ok());
        held.unwrap_or_else(|| panic!("{text}{}", String::from_utf8_lossy(&out.stderr)))
    };
    let (none, a_byte) = tokio::join!(one(0), one(1));
    println!("{target:?}, long id: {long_id}, {addresses} addresses: {none} and {a_byte} MiB");
    [none, a_byte]
}

/// The connections and their requests, and with the app the quarter of all permits that one address may have, for each of
/// which 512 KiB are set aside. It was 115 to 475 MiB for one address before, and up to 1,963 MiB with long ids.
const LITTLE: usize = 150;

#[tokio::test]
async fn answers_of_the_app_are_counted_until_they_are_taken() {
    let (page, list, robots) = tokio::join!(held(PAGE, false, 1, 6), held(LIST, false, 1, 6), held(ROBOTS, false, 1, 6));
    assert!([page, list, robots].concat().iter().all(|most| *most < LITTLE), "for one address");
}

#[tokio::test]
async fn answers_of_haldir_itself_are_counted_until_they_are_taken() {
    let verify = held(VERIFY, false, 13, 10).await;
    let (trap, mcp, forward) = tokio::join!(held(TRAP, false, 2, 10), held(MCP, false, 2, 10), held(MCP_FORWARD, false, 2, 10));
    assert!([verify, trap, mcp, forward].concat().iter().all(|most| *most < LITTLE));
}

/// The answer repeats the `id` of the question, which could be anything: 64 KiB of `1e15` came back as 240 KiB of
/// `1000000000000000.0`. An open session kept 32 of them.
#[tokio::test]
async fn an_mcp_answer_repeats_only_a_short_id() {
    assert!(held(MCP, true, 1, 12).await.iter().all(|most| *most < LITTLE), "for one address");
}

/// Its connection goes on, and nobody else would ever give back what the answer holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_nobody_takes_is_ended() {
    for target in TARGETS {
        let (site, _stop) = site(target.0, Duration::from_secs(1)).await;
        for window in [0, 1] {
            ENDED.store(0, Ordering::Relaxed);
            let requests = requests(window, target.1, &target.2.replace("{check}", &check_path()), &[], &body_of(target, false));
            let client = tokio::spawn(attack(SocketAddr::from(([127, 0, 0, 200], 0)), site, Arc::new(requests)));
            let began = Instant::now();
            // Without a place the answer is a short one, and that has to end as well.
            while ENDED.load(Ordering::Relaxed) < STREAMS as usize && began.elapsed() < Duration::from_secs(20) { sleep(Duration::from_millis(20)).await; }
            println!("{target:?}, {window} bytes of each answer: {} ended after {:?}", ENDED.load(Ordering::Relaxed), began.elapsed());
            assert!(!client.is_finished(), "its connection is gone");
            assert_eq!(ENDED.load(Ordering::Relaxed), STREAMS as usize, "{target:?}, {window} bytes of each answer");
            client.abort();
        }
    }
}
