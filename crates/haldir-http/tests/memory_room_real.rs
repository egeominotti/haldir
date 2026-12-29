//! With 512 MB the slots were taken while half of the memory was free, and visitors under attack got `503`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig, MemoryInUse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const LIMIT: u64 = 256 << 20;
/// That many requests always fit into it.
const FEW: usize = 256;
/// And no more than these, if each of them takes as much as it can.
const MOST: usize = 320;
const ALL: usize = 400;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_requests_are_open_at_a_time_while_there_is_memory() {
    // The app answers nobody until it is told to.
    let (open, (answer, may)) = (Arc::new(AtomicUsize::new(0)), watch::channel(false));
    let counted = Arc::clone(&open);
    let app = Router::new().route("/", get(move || async move {
        counted.fetch_add(1, Ordering::SeqCst);
        let _ = may.clone().wait_for(|go| *go).await;
        counted.fetch_sub(1, Ordering::SeqCst);
        "ok"
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let upstream = listener.local_addr().expect("app address");
    tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

    let mut policy = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    (policy.http.listen_addr, policy.http.admin_listen_addr) = ("127.0.0.1:0".to_owned(), "127.0.0.1:0".to_owned());
    policy.http.upstream_url = Some(format!("http://{upstream}"));
    // Else one address gets no more than its share.
    policy.allowlist_cidrs = vec!["127.0.0.1/32".parse().expect("address")];
    let in_use = Arc::new(AtomicU64::new(LIMIT / 4));
    let look = Arc::clone(&in_use);
    let cfg = HttpServerConfig::new(policy).with_memory_limit(Some(LIMIT)).with_memory_in_use(Some(MemoryInUse::new(move || Some(look.load(Ordering::SeqCst)))));
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7A; 32], Vec::new()), Vec::new())),
        store: None, llm: None, ingest_secret: None, node_secret: [0x42; 32], metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir");
    let (site, (stop, stopped)) = (server.local_addr(), watch::channel(false));
    let serving = tokio::spawn(server.serve(stopped));

    for (used, expected) in [(LIMIT / 4, MOST), (LIMIT / 10 * 9, FEW), (LIMIT / 4, MOST)] {
        in_use.store(used, Ordering::SeqCst);
        answer.send_replace(false);
        sleep(Duration::from_millis(50)).await;
        let mut visits = tokio::task::JoinSet::new();
        for _ in 0..ALL {
            // One after the other: more than the system lets wait at once would try again after a second.
            let mut line = TcpStream::connect(site).await.expect("connect");
            visits.spawn(async move {
                line.write_all(b"GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n").await.expect("ask");
                let mut answer = String::new();
                line.read_to_string(&mut answer).await.expect("answer");
                assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("ok"), "{answer}");
            });
        }
        // Until no more come, and not longer than anybody waits for a place.
        let (mut before, begun) = (0, Instant::now());
        while begun.elapsed() < Duration::from_secs(2) && (before == 0 || before != open.load(Ordering::SeqCst)) {
            before = open.load(Ordering::SeqCst);
            sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(open.load(Ordering::SeqCst), expected, "with {used} bytes in use");
        answer.send_replace(true);
        while let Some(visit) = timeout(Duration::from_secs(10), visits.join_next()).await.expect("nobody waits for ever") { visit.expect("visit"); }
    }
    stop.send(true).expect("stop");
    serving.await.expect("join").expect("serve");
}
