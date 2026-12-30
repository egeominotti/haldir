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
use crate::telemetry::build_metrics_renderer;

use super::client::{find_subslice, now_unix_ms, write_all_tcp};
use super::demo::DEMO_TIMEOUT;

const MAX_UPSTREAM_REQ_BYTES: usize = 8192;
const DEMO_UPSTREAM_HTML: &str = "<!doctype html><html><head><title>Haldir Demo Docs</title></head><body><h1>API Documentation</h1><p>Public developer reference.</p></body></html>";

static NEXT_DEMO_ID: AtomicU64 = AtomicU64::new(1);

struct TempDbGuard(PathBuf);

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let base = self.0.to_string_lossy();
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(format!("{base}-wal"));
        let _ = fs::remove_file(format!("{base}-shm"));
    }
}

pub(crate) struct DemoRig {
    pub(crate) http_addr: SocketAddr,
    pub(crate) admin_addr: SocketAddr,
    pub(crate) store: SqliteStore,
    pub(crate) upstream_hits: Arc<AtomicU64>,
    http_tx: watch::Sender<bool>,
    upstream_tx: watch::Sender<bool>,
    http_task: tokio::task::JoinHandle<()>,
    upstream_task: tokio::task::JoinHandle<()>,
    _db_guard: TempDbGuard,
}

impl DemoRig {
    pub(crate) async fn start() -> Result<Self, CliError> {
        let (upstream_addr, upstream_hits, upstream_tx, upstream_task) =
            spawn_demo_upstream().await?;
        let seq = NEXT_DEMO_ID.fetch_add(1, Ordering::Relaxed);
        let db_path = std::env::temp_dir().join(format!(
            "haldir-demo-{}-{}-{seq}.db",
            std::process::id(),
            now_unix_ms()
        ));
        let db_guard = TempDbGuard(db_path.clone());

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
        cfg.http.exploit_traps = true;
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
            metrics::gauge!("haldir_shadow_mode").set(0.0);
        }
        let deps = HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(
                KeyRing::new(1, node_secret, Vec::new()),
                Vec::new(),
            )),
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
        let (http_addr, admin_addr) = (server.local_addr(), server.admin_addr());
        let (http_tx, http_rx) = watch::channel(false);
        let http_task = tokio::spawn(async move {
            let _ = server.serve(http_rx).await;
        });
        Ok(Self {
            http_addr,
            admin_addr,
            store,
            upstream_hits,
            http_tx,
            upstream_tx,
            http_task,
            upstream_task,
            _db_guard: db_guard,
        })
    }

    pub(crate) async fn shutdown(self) {
        metrics::gauge!("haldir_runtime_up").set(0.0);
        let _ = self.http_tx.send(true);
        let _ = self.upstream_tx.send(true);
        let _ = tokio::time::timeout(DEMO_TIMEOUT, async {
            let _ = self.http_task.await;
            let _ = self.upstream_task.await;
        })
        .await;
        let _ = self.store.close_async().await;
    }
}

async fn spawn_demo_upstream() -> Result<
    (SocketAddr, Arc<AtomicU64>, watch::Sender<bool>, tokio::task::JoinHandle<()>),
    CliError,
> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| CliError::Sim(format!("bind upstream: {e}")))?;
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
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            serve_upstream_conn(stream, hits_conn),
                        )
                        .await;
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
                if find_subslice(&req, b"\r\n\r\n").is_some() || req.len() >= MAX_UPSTREAM_REQ_BYTES
                {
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

/// Extracts the neutral hidden HTML metadata comment (e.g. `<!-- v:... ref:/assets/v2/manifest/... -->`
/// or `<!-- manifest:/... id:... -->`) and its rooted stealth trap path.
pub(crate) fn extract_hidden_audit_trap(html: &str) -> Option<(String, String)> {
    let mut rest = html;
    while let Some(pos) = rest.find("<!--") {
        let tail = rest.get(pos..)?;
        let end = tail.find("-->")?;
        let comment = tail.get(..end.saturating_add(3))?;
        let inner = comment.get(4..end)?.trim();
        if let Some(path) = extract_comment_trap_path(inner) {
            return Some((comment.to_owned(), path));
        }
        rest = tail.get(end.saturating_add(3)..).unwrap_or("");
    }
    None
}

fn extract_comment_trap_path(inner: &str) -> Option<String> {
    let mut prev_fetch = false;
    for part in inner.split_whitespace() {
        for key in ["ref:", "schema:", "manifest:", "meta:"] {
            if let Some(val) = part.strip_prefix(key)
                && is_valid_trap_path(val)
            {
                return Some(val.to_owned());
            }
        }
        if prev_fetch && is_valid_trap_path(part) {
            return Some(part.to_owned());
        }
        prev_fetch = part == "fetch";
    }
    None
}

fn is_valid_trap_path(path: &str) -> bool {
    path.starts_with('/') && path.len() > 1 && !path.contains('\0') && !path.contains('"')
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
