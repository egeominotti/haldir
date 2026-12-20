use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;
use crate::telemetry::build_metrics_renderer;

use super::render::{
    DashboardState, MazeProgress, MetricsSnapshot, RenderOptions, parse_prometheus_metrics,
    render_dashboard, should_use_color,
};
use super::{find_subslice, http_get, now_unix_ms, read_store_snapshot, write_all_tcp, write_frame};

const DEFAULT_DEMO_STEPS: usize = 90;
const DEMO_AGENT_IP: &str = "198.51.100.77";
const DEMO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UPSTREAM_REQ_BYTES: usize = 8192;
const DEMO_UPSTREAM_HTML: &str = "<!doctype html><html><head><title>Haldir Demo Docs</title></head><body><h1>API Documentation</h1><p>Public developer reference.</p></body></html>";

static NEXT_DEMO_ID: AtomicU64 = AtomicU64::new(1);

/// Configuration options for the self-contained zero-LLM live maze demo.
#[derive(Debug, Clone, Copy)]
pub struct DemoOptions {
    pub steps: usize,
    pub interval_ms: u64,
    pub once: bool,
}

/// Exact telemetry captured from a real in-process `haldir top --demo` execution.
#[derive(Debug, Clone)]
pub struct DemoReport {
    pub requests_in: usize,
    pub remaining_fake_links: usize,
    pub llm_calls: u64,
    pub upstream_hits: u64,
    pub hidden_comment: String,
    pub entry_trap_path: String,
    pub last_node_path: String,
}

struct TempDbGuard(PathBuf);

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let base = self.0.to_string_lossy();
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{base}-wal"));
        let _ = fs::remove_file(format!("{base}-shm"));
    }
}

struct DemoCtx {
    http_addr: SocketAddr,
    admin_addr: SocketAddr,
    store: SqliteStore,
    upstream_hits: Arc<AtomicU64>,
    use_color: bool,
    clear_screen: bool,
}

/// Launches a real loopback upstream + `HaldirHttpServer` (`Inline`, zero LLM),
/// triggers the hidden HTML comment trap, and crawls the deterministic maze.
pub async fn run_demo(opts: DemoOptions) -> Result<DemoReport, CliError> {
    let target_steps = if opts.steps == 0 { DEFAULT_DEMO_STEPS } else { opts.steps };
    let use_color = should_use_color();
    let (upstream_addr, upstream_hits, upstream_tx, upstream_task) = spawn_demo_upstream().await?;
    let seq = NEXT_DEMO_ID.fetch_add(1, Ordering::Relaxed);
    let db_path = std::env::temp_dir().join(format!(
        "haldir-demo-{}-{}-{seq}.db",
        std::process::id(),
        now_unix_ms()
    ));
    let _db_guard = TempDbGuard(db_path.clone());

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        inline_decision_timeout_ms: 250,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream_addr}"));
    cfg.http.inject_web_canaries = true;
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    cfg.ssh.enabled = false;
    cfg.llm.enabled = false;
    cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    cfg.observability.metrics_enabled = true;

    let mut node_secret = [0u8; 32];
    getrandom::fill(&mut node_secret).map_err(|err| CliError::Rng(err.to_string()))?;
    let store = SqliteStore::open(&db_path)?;
    let metrics_renderer = build_metrics_renderer(true);
    if metrics_renderer.is_some() {
        metrics::gauge!("haldir_runtime_up").set(1.0);
    }
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, node_secret, Vec::new()), Vec::new())),
        store: Some(store.clone()),
        llm: None,
        ingest_secret: None,
        node_secret,
        metrics_renderer,
    };
    let mut server_cfg = HttpServerConfig::new(cfg);
    server_cfg.tarpit_chunk_delay = Duration::ZERO;
    server_cfg.tarpit_max_chunks = 1;
    let server = HaldirHttpServer::bind(server_cfg, deps)?;
    let ctx = DemoCtx {
        http_addr: server.local_addr(),
        admin_addr: server.admin_addr(),
        store: store.clone(),
        upstream_hits,
        use_color,
        clear_screen: !opts.once && use_color,
    };
    let (http_tx, http_rx) = watch::channel(false);
    let http_task = tokio::spawn(async move { let _ = server.serve(http_rx).await; });
    let result = execute_crawl(&ctx, target_steps, opts).await;
    metrics::gauge!("haldir_runtime_up").set(0.0);
    let _ = http_tx.send(true);
    let _ = upstream_tx.send(true);
    let _ = tokio::time::timeout(DEMO_TIMEOUT, async { let _ = http_task.await; let _ = upstream_task.await; }).await;
    let _ = store.close_async().await;
    result
}

async fn execute_crawl(ctx: &DemoCtx, target_steps: usize, opts: DemoOptions) -> Result<DemoReport, CliError> {
    let hdr = [("X-Forwarded-For", DEMO_AGENT_IP)];
    let docs = http_get(&format!("http://{}/docs", ctx.http_addr), "text/html", &hdr, DEMO_TIMEOUT).await?;
    if docs.status != 200 {
        return Err(CliError::Sim(format!("demo GET /docs returned HTTP {}", docs.status)));
    }
    let (hidden_comment, entry_trap_path) = extract_hidden_audit_trap(&docs.body)
        .ok_or_else(|| CliError::Sim("hidden HTML canary comment missing from /docs".to_owned()))?;

    let mut frontier = VecDeque::from([entry_trap_path.clone()]);
    let mut seen = HashSet::from([entry_trap_path.clone()]);
    let (mut requests_in, mut last_node_path) = (0usize, entry_trap_path.clone());
    let delay = if opts.once { Duration::ZERO } else { Duration::from_millis(opts.interval_ms.min(150)) };

    for step in 1..=target_steps {
        let Some(path) = frontier.pop_front() else { break };
        let resp = http_get(&format!("http://{}{path}", ctx.http_addr), "text/html", &hdr, DEMO_TIMEOUT).await?;
        if resp.status != 200 {
            return Err(CliError::Sim(format!("maze hop '{path}' returned HTTP {}", resp.status)));
        }
        requests_in = requests_in.saturating_add(1);
        last_node_path = path;
        for link in extract_href_paths(&resp.body) {
            if seen.insert(link.clone()) {
                frontier.push_back(link);
            }
        }
        if !opts.once && (ctx.use_color || step == 1 || step % 10 == 0 || step == target_steps) {
            let maze = build_maze(step, target_steps, frontier.len(), ctx.upstream_hits.load(Ordering::Relaxed), &hidden_comment, &entry_trap_path, &last_node_path);
            render_demo_frame(ctx, maze, ctx.clear_screen).await;
        }
        if !delay.is_zero() && step < target_steps {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = wait_for_shutdown_signal() => break,
            }
        }
    }

    let remaining_fake_links = frontier.len();
    let hits = ctx.upstream_hits.load(Ordering::Relaxed);
    let final_maze = build_maze(requests_in, target_steps, remaining_fake_links, hits, &hidden_comment, &entry_trap_path, &last_node_path);
    render_demo_frame(ctx, final_maze, false).await;
    write_frame(&format!("hidden comment: {hidden_comment}\ndemo summary: requests_in={requests_in} remaining_fake_links={remaining_fake_links} llm_calls=0 upstream_hits={hits}\n"));
    Ok(DemoReport { requests_in, remaining_fake_links, llm_calls: 0, upstream_hits: hits, hidden_comment, entry_trap_path, last_node_path })
}

fn build_maze(step: usize, total_steps: usize, remaining_fake_links: usize, upstream_hits: u64, comment: &str, entry: &str, last: &str) -> MazeProgress {
    MazeProgress { step, total_steps, remaining_fake_links, llm_calls: 0, upstream_hits, bait_comment: Some(comment.to_owned()), entry_trap_path: Some(entry.to_owned()), last_node_path: Some(last.to_owned()) }
}

async fn render_demo_frame(ctx: &DemoCtx, maze: MazeProgress, clear_screen: bool) {
    let metrics_url = format!("http://{}/metrics", ctx.admin_addr);
    let metrics = match http_get(&metrics_url, "text/plain", &[], Duration::from_secs(1)).await {
        Ok(resp) if resp.status == 200 => parse_prometheus_metrics(&resp.body),
        _ => MetricsSnapshot::default(),
    };
    let store_snap = read_store_snapshot(&ctx.store).await;
    let events = store_snap.as_ref().map(|s| s.recent_events.clone()).unwrap_or_default();
    let state = DashboardState {
        title: "HALDIR TOP :: ZERO-LLM MAZE DEMO".to_owned(), online: true, mode_label: "demo/zero-LLM".to_owned(),
        source_label: metrics_url, error_note: None, metrics, store: store_snap, maze: Some(maze), events,
    };
    write_frame(&render_dashboard(&state, RenderOptions { use_color: ctx.use_color, clear_screen }));
}

async fn spawn_demo_upstream() -> Result<(SocketAddr, Arc<AtomicU64>, watch::Sender<bool>, tokio::task::JoinHandle<()>), CliError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| CliError::Sim(format!("bind upstream: {e}")))?;
    let addr = listener.local_addr().map_err(|e| CliError::Sim(format!("upstream addr: {e}")))?;
    let hits = Arc::new(AtomicU64::new(0));
    let hits_loop = Arc::clone(&hits);
    let (tx, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let hits_conn = Arc::clone(&hits_loop);
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(2), serve_upstream_conn(stream, hits_conn)).await;
                    });
                }
                _ = rx.changed() => break,
            }
        }
    });
    Ok((addr, hits, tx, task))
}

async fn serve_upstream_conn(stream: TcpStream, hits: Arc<AtomicU64>) -> Result<(), CliError> {
    let (mut req, mut buf) = (Vec::with_capacity(512), [0u8; 1024]);
    loop {
        stream.readable().await.map_err(|e| CliError::Sim(e.to_string()))?;
        match stream.try_read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if let Some(slice) = buf.get(..n) {
                    req.extend_from_slice(slice);
                }
                if find_subslice(&req, b"\r\n\r\n").is_some() || req.len() >= MAX_UPSTREAM_REQ_BYTES {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(CliError::Sim(e.to_string())),
        }
    }
    hits.fetch_add(1, Ordering::Relaxed);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DEMO_UPSTREAM_HTML}",
        DEMO_UPSTREAM_HTML.len()
    );
    write_all_tcp(&stream, resp.as_bytes()).await
}

/// Extracts the hidden `<!-- haldir-ref:... -->` comment and its `/_internal/audit/...` path.
pub(crate) fn extract_hidden_audit_trap(html: &str) -> Option<(String, String)> {
    let tail = html.get(html.find("<!-- haldir-ref:")?..)?;
    let comment = tail.get(..tail.find("-->")?.saturating_add(3))?.to_owned();
    let path_tail = comment.get(comment.find("fetch ")?.saturating_add(6)..)?;
    let path = path_tail.get(..path_tail.find(char::is_whitespace).unwrap_or(path_tail.len()))?.to_owned();
    path.starts_with("/_internal/audit/").then_some((comment, path))
}

/// Extracts rooted `href="/..."` links emitted by deterministic tarpit HTML pages.
pub(crate) fn extract_href_paths(html: &str) -> Vec<String> {
    let (mut out, mut rest, marker) = (Vec::new(), html, "href=\"");
    while let Some(pos) = rest.find(marker) {
        let Some(after) = rest.get(pos.saturating_add(marker.len())..) else { break };
        let Some(end) = after.find('"') else { break };
        if let Some(link) = after.get(..end)
            && link.starts_with('/')
            && !link.contains('\0')
        {
            out.push(link.to_owned());
        }
        rest = after.get(end.saturating_add(1)..).unwrap_or("");
    }
    out
}
