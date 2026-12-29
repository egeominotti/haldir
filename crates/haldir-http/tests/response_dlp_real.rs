use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use haldir_core::{ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x41; 32];
const CANARY_SECRET: [u8; 32] = [0x6C; 32];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

async fn spawn_leaky_upstream() -> (SocketAddr, watch::Sender<bool>) {
    let app = Router::new()
        .route(
            "/0day-lfi",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                )
            }),
        )
        .route(
            "/0day-rce-id",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
                    "<html><body>uid=33(www-data) gid=33(www-data) groups=33(www-data)</body></html>",
                )
            }),
        )
        .route(
            "/0day-wp-config",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    "<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_USER', 'wp');\ndefine('DB_PASSWORD', 'Sup3rS3cr3t!');\n",
                )
            }),
        )
        .route(
            "/0day-oversize-lfi",
            get(|| async {
                let mut body = String::from(
                    "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                );
                body.push_str(&"A".repeat(90_000));
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    body,
                )
            }),
        )
        .route(
            "/benign-shop",
            get(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
                    "<html><body><h1>DM Luxury Catalogo</h1><p>Giacca in pelle 490 EUR</p></body></html>",
                )
            }),
        )
        .route(
            "/large-clean",
            get(|| async {
                let body = "CLEAN-CHUNK-".repeat(12_000);
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
                    body,
                )
            }),
        );
    serve_upstream(app).await
}

async fn serve_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });
    (addr, tx)
}

async fn send_http_get(addr: SocketAddr, path: &str, xff: &str) -> String {
    send_http_get_with(addr, path, xff, "Connection: close\r\n").await
}

/// `extra` is a block of complete header lines and has to ask for the connection to be closed.
async fn send_http_get_with(addr: SocketAddr, path: &str, xff: &str, extra: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nX-Forwarded-For: {xff}\r\n{extra}\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("read timeout")
        .expect("read");
    String::from_utf8_lossy(&buf).into_owned()
}

fn build_inline_cfg(upstream: SocketAddr, mode: WafMode, shadow: bool, allowlist: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: shadow,
        allowlist_cidrs: allowlist,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream}"));
    cfg.http.inject_web_canaries = false;
    cfg.waf.response_dlp_enabled = true;
    cfg.waf.response_dlp_mode = mode;
    cfg.waf.response_dlp_max_bytes = 65_536;
    cfg
}

async fn start_proxy(
    cfg: HaldirConfig,
    store: Option<SqliteStore>,
) -> (SocketAddr, Arc<BanTable>, watch::Sender<bool>) {
    let ban_table = Arc::new(BanTable::new(cfg.allowlist_cidrs.clone()));
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg), deps).expect("bind haldir");
    let addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (addr, ban_table, tx)
}

#[tokio::test]
async fn inline_response_dlp_blocks_0day_lfi_rce_wp_config_and_persists_ban() {
    let (up_addr, up_stop) = spawn_leaky_upstream().await;
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("dlp.db")).expect("sqlite");
    let cfg = build_inline_cfg(up_addr, WafMode::Block, false, Vec::new());
    let (addr, ban_table, stop) = start_proxy(cfg, Some(store.clone())).await;

    // 1. Benign page passes untouched.
    let ok = send_http_get(addr, "/benign-shop", "198.51.100.10").await;
    assert!(ok.starts_with("HTTP/1.1 200"), "benign response blocked: {ok}");
    assert!(ok.contains("DM Luxury Catalogo"));

    // 2. Large clean response (> 64 KiB) streams intact without truncation.
    let large = send_http_get(addr, "/large-clean", "198.51.100.10").await;
    assert!(large.starts_with("HTTP/1.1 200"), "large clean response failed: {large}");
    assert!(large.len() > 140_000, "large clean stream truncated: {}", large.len());

    // 3. 0-day LFI leaking /etc/passwd is intercepted BEFORE leaving the server.
    let lfi = send_http_get(addr, "/0day-lfi", "198.51.100.50").await;
    assert!(lfi.starts_with("HTTP/1.1 502"), "expected 502 DLP block, got: {lfi}");
    assert!(!lfi.contains("root:x:0:0:"), "leaked /etc/passwd reached client!");
    let attacker_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    assert_eq!(
        ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()),
        BanVerdict::Drop,
        "attacker IP must be banned immediately after DLP trigger"
    );

    // 4. 0-day RCE `id` output is intercepted before reaching attacker.
    let rce = send_http_get(addr, "/0day-rce-id", "198.51.100.51").await;
    assert!(rce.starts_with("HTTP/1.1 502"), "expected 502 DLP block on RCE output, got: {rce}");
    assert!(!rce.contains("www-data"), "leaked RCE `id` output reached client!");

    // 5. Oversized (>64 KiB) upstream response leaking /etc/passwd in its prefix is STILL blocked.
    let over = send_http_get(addr, "/0day-oversize-lfi", "198.51.100.52").await;
    assert!(over.starts_with("HTTP/1.1 502"), "expected 502 DLP block on oversized leak, got: {over}");
    assert!(!over.contains("root:x:0:0:"));

    // 6. wp-config.php raw PHP leak is blocked.
    let wp = send_http_get(addr, "/0day-wp-config", "198.51.100.53").await;
    assert!(wp.starts_with("HTTP/1.1 502"), "expected 502 on wp-config leak, got: {wp}");
    assert!(!wp.contains("Sup3rS3cr3t!"));

    // Verify durable persistence to SQLite WAL.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let counts = store.count_rows_async().await.expect("counts");
    assert!(counts.canary_trips >= 4, "expected >=4 DLP trips persisted, got {}", counts.canary_trips);
    assert!(counts.audit_events >= 4, "expected >=4 DLP audit rows, got {}", counts.audit_events);

    let _ = stop.send(true);
    let _ = up_stop.send(true);
}

#[tokio::test]
async fn inline_response_dlp_detect_mode_and_allowlist_preserve_response() {
    let (up_addr, up_stop) = spawn_leaky_upstream().await;

    // Detect mode forwards response untouched and does NOT ban.
    let detect_cfg = build_inline_cfg(up_addr, WafMode::Detect, false, Vec::new());
    let (detect_addr, detect_bans, detect_stop) = start_proxy(detect_cfg, None).await;
    let resp = send_http_get(detect_addr, "/0day-lfi", "198.51.100.60").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "detect mode must forward intact: {resp}");
    assert!(resp.contains("root:x:0:0:"));
    assert_eq!(
        detect_bans.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 60))), None, now_ms()),
        BanVerdict::Allow
    );
    let _ = detect_stop.send(true);

    // Allowlisted IP bypasses even in Block mode.
    let allow_cfg = build_inline_cfg(
        up_addr,
        WafMode::Block,
        false,
        vec!["198.51.100.70/32".parse::<IpNet>().expect("cidr")],
    );
    let (allow_addr, allow_bans, allow_stop) = start_proxy(allow_cfg, None).await;
    let resp = send_http_get(allow_addr, "/0day-lfi", "198.51.100.70").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "allowlisted IP must bypass DLP: {resp}");
    assert!(resp.contains("root:x:0:0:"));
    assert_eq!(
        allow_bans.check(&ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 70))), None, now_ms()),
        BanVerdict::Allow
    );
    let _ = allow_stop.send(true);
    let _ = up_stop.send(true);
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n";

fn verdict(bans: &BanTable, ip: &str) -> BanVerdict {
    bans.check(&ActorKey::Ip(ip.parse::<IpAddr>().expect("ip")), None, now_ms())
}

fn assert_leak_blocked(case: &str, reply: &str, bans: &BanTable, ip: &str) {
    assert!(reply.starts_with("HTTP/1.1 502"), "{case}: expected the DLP block, got: {reply}");
    assert!(!reply.contains("x:0:0:"), "{case}: the leak reached the client: {reply}");
    assert_eq!(verdict(bans, ip), BanVerdict::Drop, "{case}: no ban");
}

/// The upstream URL has its dot segments resolved, so the raw path says nothing about the endpoint
/// that answers; and an app may well leak from a path of its own below `/mcp/`.
#[tokio::test]
async fn inline_response_dlp_inspects_mcp_and_sse_paths() {
    let rpc = "{\"jsonrpc\":\"2.0\", \"id\":1, \"result\":{\"total\":10000000000000000000000}}\n";
    let app = Router::new()
        .route("/0day-lfi", get(|| async { ([(CONTENT_TYPE, "text/plain")], PASSWD) }))
        .route("/mcp/export", get(|| async { ([(CONTENT_TYPE, "text/plain")], PASSWD) }))
        .route("/mcp", post(move || async move { ([(CONTENT_TYPE, "application/json")], rpc) }));
    let (up_addr, up_stop) = serve_upstream(app).await;
    let mut cfg = build_inline_cfg(up_addr, WafMode::Block, false, Vec::new());
    cfg.http.inject_web_canaries = true;
    cfg.http.inject_json_canaries = true;
    let (addr, bans, stop) = start_proxy(cfg, None).await;

    for (n, path) in ["/mcp/../0day-lfi", "/mcp/%2e%2e/0day-lfi", "/sse/../0day-lfi", "/mcp/export"].iter().enumerate() {
        let ip = format!("198.51.100.{}", 80 + n);
        let reply = send_http_get(addr, path, &ip).await;
        assert_leak_blocked(path, &reply, &bans, &ip);
    }

    // JSON-RPC is checked, not decorated: a client may reject members it does not know.
    let answer = reqwest::Client::new()
        .post(format!("http://{addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.89")
        .body("{}")
        .send()
        .await
        .expect("mcp call");
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(!answer.headers().contains_key("link"));
    assert_eq!(answer.text().await.expect("mcp body"), rpc);

    let _ = stop.send(true);
    let _ = up_stop.send(true);
}

/// A compressed body cannot be inspected, so no client-chosen suffix may ask for one.
#[tokio::test]
async fn inline_response_dlp_asks_for_identity_whatever_the_path_looks_like() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = Arc::clone(&seen);
    let app = Router::new().route("/index.php/a.css", get(move |headers: HeaderMap| {
        let accepted = headers.get(ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
        log.lock().expect("log").push(accepted.clone());
        async move {
            let plain = [(CONTENT_TYPE, "text/plain")];
            if accepted.contains("gzip") {
                (plain, [(CONTENT_ENCODING, "gzip")], PASSWD).into_response()
            } else {
                (plain, PASSWD).into_response()
            }
        }
    }));
    let (up_addr, up_stop) = serve_upstream(app).await;
    let (addr, bans, stop) =
        start_proxy(build_inline_cfg(up_addr, WafMode::Block, false, Vec::new()), None).await;

    let extra = "Accept-Encoding: gzip\r\nConnection: close\r\n";
    let reply = send_http_get_with(addr, "/index.php/a.css", "198.51.100.90", extra).await;
    assert_eq!(*seen.lock().expect("log"), ["identity"]);
    assert_leak_blocked("static suffix", &reply, &bans, "198.51.100.90");

    // An upgrade request the upstream answers like any other GET is no way around it either.
    let upgrade = "Accept-Encoding: gzip\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    let reply = send_http_get_with(addr, "/index.php/a.css", "198.51.100.91", upgrade).await;
    assert_leak_blocked("upgrade request", &reply, &bans, "198.51.100.91");
    assert_eq!(*seen.lock().expect("log"), ["identity", "identity"]);

    let _ = stop.send(true);
    let _ = up_stop.send(true);
}

/// Answers `bytes=A-` and `bytes=A-B` like a static file handler, and two ranges as multipart. Like
/// Apache it also takes the obsolete `Request-Range`.
fn ranged(headers: &HeaderMap, mime: &'static str, body: &str) -> axum::response::Response {
    let (asked, multipart) = match headers.get(RANGE) {
        Some(range) => (Some(range), "multipart/byteranges; boundary=sep"),
        None => (headers.get("request-range"), "multipart/x-byteranges; boundary=sep"),
    };
    let Some(spec) = asked.and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("bytes=")) else {
        return ([(CONTENT_TYPE, mime)], body.to_owned()).into_response();
    };
    let slice = |one: &str| {
        let (from, to) = one.split_once('-').expect("range");
        let from: usize = from.parse().expect("range start");
        let to = to.parse().unwrap_or(usize::MAX).min(body.len() - 1);
        (format!("bytes {from}-{to}/{}", body.len()), body[from..=to].to_owned())
    };
    if spec.contains(',') {
        let mut parts = String::new();
        for (range, bytes) in spec.split(',').map(slice) {
            parts.push_str(&format!("--sep\r\nContent-Type: {mime}\r\nContent-Range: {range}\r\n\r\n{bytes}\r\n"));
        }
        parts.push_str("--sep--\r\n");
        return (StatusCode::PARTIAL_CONTENT, [(CONTENT_TYPE, multipart)], parts).into_response();
    }
    let (range, bytes) = slice(spec);
    (StatusCode::PARTIAL_CONTENT, [(CONTENT_TYPE, mime.to_owned()), (CONTENT_RANGE, range)], bytes).into_response()
}

fn ranged_upstream() -> Router {
    Router::new()
        .route("/passwd", get(|h: HeaderMap| async move { ranged(&h, "text/plain", PASSWD) }))
        .route("/notes", get(|h: HeaderMap| async move { ranged(&h, "text/plain", &"clean notes\n".repeat(20)) }))
        .route("/long", get(|h: HeaderMap| async move { ranged(&h, "text/html", &"clean page\n".repeat(10_000)) }))
        .route("/video", get(|h: HeaderMap| async move { ranged(&h, "video/mp4", &"frame".repeat(100)) }))
        .route("/unlabelled", get(|| async {
            (StatusCode::PARTIAL_CONTENT, [(CONTENT_TYPE, "text/plain")], PASSWD.split_once(':').expect("passwd").1)
        }))
        // A download script that slices the file itself but leaves the status at 200.
        .route("/script", get(|h: HeaderMap| async move {
            let mut answer = ranged(&h, "text/plain", PASSWD);
            *answer.status_mut() = StatusCode::OK;
            answer
        }))
        .route("/past-end", get(|| async {
            (StatusCode::RANGE_NOT_SATISFIABLE, [(CONTENT_TYPE, "text/plain"), (CONTENT_RANGE, "bytes */240")], "past the end")
        }))
        .route("/first-page", get(|| async {
            (StatusCode::PARTIAL_CONTENT, [(CONTENT_TYPE, "application/json")], "[{\"id\":1}]")
        }))
        .route("/rows", get(|| async {
            let headers = [(CONTENT_TYPE, "application/json"), (CONTENT_RANGE, "0-9/100")];
            (StatusCode::PARTIAL_CONTENT, headers, "[{\"id\":1},{\"id\":2}]")
        }))
}

/// A byte range the client picked can leave out the bytes that give a leak away.
#[tokio::test]
async fn inline_response_dlp_refuses_byte_ranges_it_cannot_judge() {
    let (up_addr, up_stop) = serve_upstream(ranged_upstream()).await;
    let (addr, bans, stop) =
        start_proxy(build_inline_cfg(up_addr, WafMode::Block, false, Vec::new()), None).await;
    let ask = |path: &'static str, range: &'static str, ip: &'static str| async move {
        send_http_get_with(addr, path, ip, &format!("{range}\r\nConnection: close\r\n")).await
    };

    let refused = [
        ("/passwd", "Range: bytes=5-", "198.51.100.101"),
        ("/passwd", "Range: bytes=0-7,9-", "198.51.100.102"),
        ("/passwd", "Range: bytes=0-20", "198.51.100.103"),
        ("/passwd", "Request-Range: bytes=5-", "198.51.100.104"),
        ("/passwd", "Request-Range: bytes=0-7,9-", "198.51.100.105"),
        ("/unlabelled", "Range: bytes=5-", "198.51.100.106"),
        ("/script", "Range: bytes=5-", "198.51.100.112"),
        ("/notes", "Range: bytes=5-", "198.51.100.110"),
        ("/long", "Range: bytes=5-", "198.51.100.111"),
    ];
    for (path, range, ip) in refused {
        let reply = ask(path, range, ip).await;
        assert!(reply.starts_with("HTTP/1.1 416"), "{path} {range}: {reply}");
        assert!(reply.ends_with("\r\n\r\n"), "{path} {range}: a refused range must carry no body: {reply}");
        assert_eq!(verdict(&bans, ip), BanVerdict::Allow, "{path} {range}: asking for a range is no offence");
    }
    // Everything the whole answer would have shown is there: judged like it.
    let reply = ask("/passwd", "Range: bytes=0-", "198.51.100.107").await;
    assert_leak_blocked("whole range", &reply, &bans, "198.51.100.107");

    // Link-preview crawlers send `bytes=0-N` for pages; media players and paged APIs need their slices.
    let passed = [
        ("/notes", "Range: bytes=0-", 240),
        ("/notes", "Range: bytes=0-524287", 240),
        ("/long", "Range: bytes=0-99999", 100_000),
        ("/video", "Range: bytes=100-199", 100),
        ("/rows", "Range: 0-9", 19),
        // Not asked for a range: the app just calls a page of its list partial.
        ("/first-page", "Accept: */*", 10),
    ];
    for (path, range, len) in passed {
        let reply = ask(path, range, "198.51.100.108").await;
        assert!(reply.starts_with("HTTP/1.1 206"), "{path} {range}: {reply}");
        let (head, body) = reply.split_once("\r\n\r\n").expect("head and body");
        assert_eq!(head.to_ascii_lowercase().contains("content-range: "), path != "/first-page", "{path}: {head}");
        assert_eq!(body.len(), len, "{path} {range}");
    }
    // The upstream's own 416 tells a resuming client how long the file is.
    let past = ask("/past-end", "Range: bytes=240-", "198.51.100.108").await;
    assert!(past.starts_with("HTTP/1.1 416") && past.contains("bytes */240"), "{past}");
    assert!(past.ends_with("past the end"), "{past}");
    let _ = stop.send(true);

    // Reporting only: nothing is withheld, in `detect` as in shadow mode.
    for (mode, shadow) in [(WafMode::Detect, false), (WafMode::Block, true)] {
        let (addr, _, stop) = start_proxy(build_inline_cfg(up_addr, mode, shadow, Vec::new()), None).await;
        let extra = "Range: bytes=5-\r\nConnection: close\r\n";
        let reply = send_http_get_with(addr, "/passwd", "198.51.100.109", extra).await;
        assert!(reply.starts_with("HTTP/1.1 206"), "{mode:?} shadow={shadow}: {reply}");
        assert!(reply.contains("daemon:x:1:1:"));
        let _ = stop.send(true);
    }
    let _ = up_stop.send(true);
}

/// A page of which each part comes `apart` after the last one.
async fn page_in_parts(parts: Vec<&'static str>, apart: Duration) -> (SocketAddr, watch::Sender<bool>) {
    let app = Router::new().route("/page", get(move || {
        let parts = parts.clone();
        async move {
            let stream = futures_util::stream::unfold((parts.into_iter(), true), move |(mut parts, first)| async move {
                let part = parts.next()?;
                if !first { tokio::time::sleep(apart).await; }
                Some((Ok::<_, std::io::Error>(Bytes::from(part)), (parts, false)))
            });
            ([(CONTENT_TYPE, "text/html")], Body::from_stream(stream))
        }
    }));
    serve_upstream(app).await
}

/// When the first part of the page arrived, when its end, and all of it.
async fn read_page(addr: SocketAddr, ip: &str) -> (Duration, Duration, String) {
    let began = std::time::Instant::now();
    let mut answer = reqwest::Client::new().get(format!("http://{addr}/page")).header("X-Forwarded-For", ip).send().await.expect("page");
    let first = answer.chunk().await.expect("first part").expect("not empty");
    let (after, mut all) = (began.elapsed(), first.to_vec());
    while let Some(part) = answer.chunk().await.expect("part") { all.extend_from_slice(&part); }
    (after, began.elapsed(), String::from_utf8_lossy(&all).into_owned())
}

/// Streamed pages and chat answers live from their parts coming at once. Who only reports has no reason to hold them back.
#[tokio::test]
async fn inline_response_dlp_that_only_reports_delays_nothing() {
    let parts = vec!["<html><body>shell", "<p>slow part</p>", "<p>slower part</p></body></html>"];
    let (up_addr, up_stop) = page_in_parts(parts.clone(), Duration::from_millis(1_500)).await;
    for (mode, shadow) in [(WafMode::Detect, false), (WafMode::Block, true), (WafMode::Tarpit, true)] {
        let (addr, _bans, stop) = start_proxy(build_inline_cfg(up_addr, mode, shadow, Vec::new()), None).await;
        let (first, whole, page) = read_page(addr, "198.51.100.120").await;
        assert!(first < Duration::from_millis(1_000), "{mode:?}, shadow {shadow}: the first part came after {first:?}");
        assert!(whole >= Duration::from_millis(3_000), "{mode:?}, shadow {shadow}: {whole:?}");
        assert_eq!(page, parts.concat(), "{mode:?}, shadow {shadow}");
        let _ = stop.send(true);
    }
    let _ = up_stop.send(true);
}

/// What blocks has to see the leak before the visitor does, however slowly it comes.
#[tokio::test]
async fn inline_response_dlp_that_blocks_waits_for_a_leak_in_parts() {
    let parts = vec!["<html><body>", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"];
    let (up_addr, up_stop) = page_in_parts(parts, Duration::from_millis(1_500)).await;
    let (addr, bans, stop) = start_proxy(build_inline_cfg(up_addr, WafMode::Block, false, Vec::new()), None).await;
    let reply = send_http_get(addr, "/page", "198.51.100.121").await;
    assert_leak_blocked("in parts", &reply, &bans, "198.51.100.121");
    let _ = stop.send(true);
    let _ = up_stop.send(true);
}
