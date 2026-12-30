//! What Haldir holds for a flood of small requests over HTTP/2. The head of a request may be 16 KiB, and one of 2 KB on the
//! line takes 110 KB of memory if it is all tiny headers. Each connection can bring 128 requests at once.
#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, TarpitSinkMode};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};

const MIB: usize = 1024 * 1024;
/// Four addresses with as many as one may have.
const CONNECTIONS: usize = 240;
const STREAMS: u32 = 128;
const HEADERS: usize = 440;

static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// An app that takes a request and never answers.
async fn silent_app() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let addr = listener.local_addr().expect("app addr");
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((sock, _)) = listener.accept().await { open.push(sock); }
    });
    addr
}

/// With `known`, all addresses of the attacker are in the tarpit already.
async fn site(mode: DeploymentMode, known: bool) -> (SocketAddr, watch::Sender<bool>) {
    let mut policy = HaldirConfig { mode, shadow_mode: false, ..HaldirConfig::default() };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.upstream_url = Some(format!("http://{}", silent_app().await));
    policy.http.inline_proxy_permits = 128;
    policy.http.tarpit_permits = 128;
    policy.http.tarpit_sink = TarpitSinkMode::Stealth;
    let cfg = HttpServerConfig::new(policy);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_millis() as u64;
    for n in (2..6).filter(|_| known) {
        let actor = ActorKey::Ip([127, 0, 0, n].into());
        let command = EnforcementCommand::new(EnforcementAction::TarpitIp { actor, ttl_secs: 600 }, None, 1, now, 600);
        deps.ban_table.apply(&command, now);
    }
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (addr, (stop, stopped)) = (server.local_addr(), watch::channel(false));
    tokio::spawn(async move { let _ = server.serve(stopped).await; });
    (addr, stop)
}

/// All requests of one connection for `path`, as they go over the line. Those with a body never send it. The attacker keeps this once for all connections, so that what
/// the process takes is taken by Haldir.
fn requests(path: &str) -> Vec<u8> {
    let method = if path == "/" { "GET" } else { "POST" };
    let field = |name: &[u8], value: &[u8]| [&[0, name.len() as u8], name, &[value.len() as u8], value].concat();
    let frame = |kind: u8, flags: u8, stream: u32, body: &[u8]| [&(body.len() as u32).to_be_bytes()[1..], &[kind, flags], &stream.to_be_bytes(), body].concat();
    let mut head = [field(b":method", method.as_bytes()), field(b":scheme", b"http"), field(b":authority", b"shop"), field(b":path", path.as_bytes())].concat();
    let sign = |n: usize| b"abcdefghijklmnopqrstuvwxyz0123456789"[n % 36];
    for n in 0..HEADERS { head.extend(field(&[b'g' + (n / 36) as u8, sign(n)], b"")); }
    let mut all = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(), &frame(4, 0, 0, &[])].concat();
    for stream in 0..STREAMS { all.extend(frame(1, if path == "/" { 5 } else { 4 }, 2 * stream + 1, &head)); }
    all
}

/// The memory of this process that is in use.
fn in_use() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).expect("line");
    line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") * 1024
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_small_requests_takes_little_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    flood("/", DeploymentMode::Inline, false).await;
}

/// Where this node has the page that asks what a picture shows.
fn check_path() -> String { haldir_core::decoys::check_path(&haldir_core::Company::of(&[0x42; 32])) }

/// Haldir answers these itself. It read their bodies, and nobody counted who waited for one: 60 connections of a single
/// address took 625 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_requests_for_traps_takes_little_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    flood(&check_path(), DeploymentMode::Inline, false).await;
    flood("/shop", DeploymentMode::Inline, true).await;
    for path in ["/mcp", "/messages?sessionId=0123456789abcdef", "/shop"] { flood(path, DeploymentMode::Standalone, false).await; }
}

async fn flood(path: &str, mode: DeploymentMode, known: bool) {
    let (site, _stop) = site(mode, known).await;
    let (requests, answered, done) = (Arc::new(requests(path)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let before = in_use();
    let watch = std::thread::spawn({
        let done = Arc::clone(&done);
        move || {
            let mut most = 0;
            while !done.load(Ordering::Relaxed) { most = most.max(in_use()); std::thread::sleep(Duration::from_millis(5)); }
            most
        }
    });
    let mut all = tokio::task::JoinSet::new();
    for n in 0..CONNECTIONS {
        let (requests, answered) = (Arc::clone(&requests), Arc::clone(&answered));
        all.spawn(async move {
            let socket = TcpSocket::new_v4().expect("socket");
            socket.bind(SocketAddr::from(([127, 0, 0, 2 + (n / 60) as u8], 0))).expect("address");
            let (mut read, mut write) = socket.connect(site).await.expect("connect").into_split();
            // Haldir may have ended the connection, which is as good.
            tokio::spawn(async move { let _ = write.write_all(&requests).await; sleep(Duration::from_secs(8)).await; });
            let mut buf = [0; 16 * 1024];
            let until = tokio::time::Instant::now() + Duration::from_secs(6);
            while let Ok(Ok(got @ 1..)) = tokio::time::timeout_at(until, read.read(&mut buf)).await { answered.fetch_add(got, Ordering::Relaxed); }
        });
    }
    timeout(Duration::from_secs(20), all.join_all()).await.expect("nobody waits for ever");
    done.store(true, Ordering::Relaxed);
    // What another test had may have been given back meanwhile.
    let most = watch.join().expect("watch").saturating_sub(before) / MIB;
    println!("{path}: {most} MiB, {} KB of answers", answered.load(Ordering::Relaxed) / 1024);
    assert!(answered.load(Ordering::Relaxed) > 100 * 1024, "the flood arrived");
    assert!(most < 130, "{} requests for {path} took {most} MiB", CONNECTIONS * STREAMS as usize);
}
