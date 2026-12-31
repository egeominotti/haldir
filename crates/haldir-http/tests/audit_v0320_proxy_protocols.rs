//! Zero-Mock regression tests for v0.3.20 audit findings `HTTP-PROXY-01`..`HTTP-PROXY-05`.
//!
//! All tests use real loopback TCP/UDP sockets, real `HaldirHttpServer`, real `quinn`/`h3`,
//! and bind strictly to `127.0.0.1:0` so they run identically on macOS and Linux.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x7A; 32];

const WS_101: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

fn generate_cert(dir: &Path, stem: &str) -> (String, String, Vec<u8>) {
    let at = |name: &str| dir.join(format!("{stem}-{name}")).to_string_lossy().into_owned();
    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().expect("openssl");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    run(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "1", "-subj", "/CN=CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", &at("ca.key"), "-out", &at("ca.crt"),
    ]);
    std::fs::write(
        at("ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .expect("ext");
    run(&[
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-subj", "/CN=site", "-keyout", &at("key"), "-out", &at("csr"),
    ]);
    run(&[
        "x509", "-req", "-in", &at("csr"), "-CA", &at("ca.crt"), "-CAkey", &at("ca.key"),
        "-CAcreateserial", "-days", "1", "-extfile", &at("ext"), "-out", &at("crt"),
    ]);
    (at("crt"), at("key"), std::fs::read(at("ca.crt")).expect("ca"))
}

fn bind_haldir(cfg: HttpServerConfig) -> HaldirHttpServer {
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(cfg.policy.allowlist_cidrs.clone())),
        canary_engine: Arc::new(CanaryEngine::new(
            KeyRing::new(1, CANARY_SECRET, Vec::new()),
            Vec::new(),
        )),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    HaldirHttpServer::bind(cfg, deps).expect("bind haldir")
}

fn inline_cfg(upstream: SocketAddr) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: Vec::new(),
        allowlist_cidrs: Vec::new(),
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream}"));
    cfg.http.enable_websocket = true;
    cfg.http.inject_web_canaries = false;
    cfg
}

fn quic_client_config(ca: &[u8], transport: quinn::TransportConfig) -> quinn::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca).expect("parse ca"))
        .expect("add ca");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(Arc::new(transport));
    cfg
}

async fn connect_quic(
    addr: SocketAddr,
    ca: &[u8],
    transport: quinn::TransportConfig,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("bind"))
        .map_err(|e| format!("endpoint: {e}"))?;
    endpoint.set_default_client_config(quic_client_config(ca, transport));
    let conn = endpoint
        .connect(addr, "127.0.0.1")
        .map_err(|e| format!("connect: {e}"))?
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    Ok((endpoint, conn))
}

fn proxy_v2_ipv4(src: Ipv4Addr, src_port: u16) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(28);
    hdr.extend_from_slice(b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A");
    hdr.push(0x21); // v2 + PROXY
    hdr.push(0x11); // AF_INET + STREAM
    hdr.extend_from_slice(&12u16.to_be_bytes());
    hdr.extend_from_slice(&src.octets());
    hdr.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    hdr.extend_from_slice(&src_port.to_be_bytes());
    hdr.extend_from_slice(&8080u16.to_be_bytes());
    hdr
}

async fn spawn_ws_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws upstream");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = sock.read(&mut buf).await else { return };
                    if n == 0 { return; }
                    head.extend_from_slice(&buf[..n]);
                }
                let head_str = String::from_utf8_lossy(&head);
                let first_line = head_str.lines().next().unwrap_or("");
                if first_line.contains(" /ws") {
                    if sock.write_all(WS_101.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut echo = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut echo).await {
                        if n == 0 || sock.write_all(&echo[..n]).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    addr
}

async fn open_ws(addr: SocketAddr, prefix: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    if !prefix.is_empty() {
        stream.write_all(prefix).await.expect("write prefix");
    }
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    stream.write_all(req.as_bytes()).await.expect("write upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let byte = timeout(Duration::from_secs(3), stream.read_u8())
            .await
            .expect("upgrade head timeout")
            .expect("upgrade head eof");
        head.push(byte);
    }
    let head_str = String::from_utf8_lossy(&head);
    assert!(head_str.starts_with("HTTP/1.1 101 "), "expected 101, got {head_str:?}");
    stream.write_all(b"ping").await.expect("ws write");
    let mut pong = [0u8; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut pong))
        .await
        .expect("ws echo timeout")
        .expect("ws echo read");
    assert_eq!(&pong, b"ping");
    stream
}

async fn try_http_get(addr: SocketAddr, prefix: &[u8], wait: Duration) -> Result<String, &'static str> {
    let mut stream = match timeout(wait, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        _ => return Err("connect_failed"),
    };
    if !prefix.is_empty() && stream.write_all(prefix).await.is_err() {
        return Err("prefix_write_failed");
    }
    let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port());
    if stream.write_all(req.as_bytes()).await.is_err() {
        return Err("write_failed");
    }
    let mut resp = Vec::new();
    match timeout(wait, stream.read_to_end(&mut resp)).await {
        Ok(Ok(0)) => Err("closed_empty"),
        Ok(Ok(_)) => Ok(String::from_utf8_lossy(&resp).into_owned()),
        Ok(Err(_)) => Err("read_error"),
        Err(_) => Err("timeout"),
    }
}

/// HTTP-PROXY-01: Upgraded WebSocket tunnels MUST continue holding `per_ip_guard`, `pv2_ip_guard`,
/// and `conn_permit` (`max_connections`), release them promptly on tunnel close, and terminate
/// cleanly when `shutdown_rx` transitions to `true`.
#[tokio::test]
async fn http_proxy_01_websocket_holds_connection_guards_and_closes_on_shutdown() {
    let upstream = spawn_ws_echo_upstream().await;

    // Part A: Per-IP connection cap MUST stay enforced across upgraded WebSockets.
    let mut policy_a = inline_cfg(upstream);
    policy_a.http.max_connections_per_ip = 2;
    policy_a.http.inline_proxy_permits = 16;
    let mut cfg_a = HttpServerConfig::new(policy_a);
    cfg_a.max_connections = Some(8);
    let server_a = bind_haldir(cfg_a);
    let addr_a = server_a.local_addr();
    let (tx_a, rx_a) = watch::channel(false);
    let task_a = tokio::spawn(server_a.serve(rx_a));

    let ws1 = open_ws(addr_a, &[]).await;
    let _ws2 = open_ws(addr_a, &[]).await;
    let third = try_http_get(addr_a, &[], Duration::from_secs(2)).await;
    assert!(
        third.is_err(),
        "3rd TCP connection bypassed max_connections_per_ip=2 while 2 WebSockets were active: {third:?}"
    );

    // Dropping one WebSocket releases its per-IP guard so a new connection succeeds.
    drop(ws1);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(resp) = try_http_get(addr_a, &[], Duration::from_millis(500)).await
            && resp.starts_with("HTTP/1.1 200 ")
        {
            break;
        }
        assert!(Instant::now() < deadline, "per-IP guard not released after WebSocket closed");
        sleep(Duration::from_millis(50)).await;
    }
    let _ = tx_a.send(true);
    let _ = timeout(Duration::from_secs(3), task_a).await.expect("server_a shutdown");

    // Part B: PROXY v2 per-IP guard MUST stay enforced across upgraded WebSockets.
    let mut policy_b = inline_cfg(upstream);
    policy_b.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    policy_b.http.proxy_protocol_v2 = true;
    policy_b.http.max_connections_per_ip = 2;
    policy_b.http.inline_proxy_permits = 16;
    let mut cfg_b = HttpServerConfig::new(policy_b);
    cfg_b.max_connections = Some(8);
    let server_b = bind_haldir(cfg_b);
    let addr_b = server_b.local_addr();
    let (tx_b, rx_b) = watch::channel(false);
    let task_b = tokio::spawn(server_b.serve(rx_b));

    let pv2 = proxy_v2_ipv4(Ipv4Addr::new(203, 0, 113, 55), 40001);
    let pv2_ws1 = open_ws(addr_b, &pv2).await;
    let _pv2_ws2 = open_ws(addr_b, &pv2).await;
    let pv2_third = try_http_get(addr_b, &pv2, Duration::from_secs(2)).await;
    assert!(
        pv2_third.is_err(),
        "3rd PROXY v2 connection bypassed max_connections_per_ip=2 while 2 WebSockets were active: {pv2_third:?}"
    );
    drop(pv2_ws1);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(resp) = try_http_get(addr_b, &pv2, Duration::from_millis(500)).await
            && resp.starts_with("HTTP/1.1 200 ")
        {
            break;
        }
        assert!(Instant::now() < deadline, "PROXY v2 per-IP guard not released after WebSocket closed");
        sleep(Duration::from_millis(50)).await;
    }
    let _ = tx_b.send(true);
    let _ = timeout(Duration::from_secs(3), task_b).await.expect("server_b shutdown");

    // Part C: Global `max_connections` conn_permit held across `101` AND graceful shutdown terminates active WebSockets.
    let mut policy_c = inline_cfg(upstream);
    policy_c.allowlist_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
    policy_c.http.inline_proxy_permits = 16;
    let mut cfg_c = HttpServerConfig::new(policy_c);
    cfg_c.max_connections = Some(2);
    let server_c = bind_haldir(cfg_c);
    let addr_c = server_c.local_addr();
    let (tx_c, rx_c) = watch::channel(false);
    let task_c = tokio::spawn(server_c.serve(rx_c));

    let mut c_ws1 = open_ws(addr_c, &[]).await;
    let mut c_ws2 = open_ws(addr_c, &[]).await;
    // With 2 active WebSockets holding both `conn_permit`s, a 3rd connection MUST NOT bypass `max_connections = 2`.
    let overbooked = try_http_get(addr_c, &[], Duration::from_secs(3)).await;
    assert!(
        overbooked.is_err(),
        "3rd connection overbooked max_connections=2 while 2 WebSockets were active: {overbooked:?}"
    );

    // Trigger graceful shutdown: server must finish within 2s drain deadline AND close both active WebSockets!
    let stop_started = Instant::now();
    tx_c.send(true).expect("send shutdown");
    let srv_res = timeout(Duration::from_secs(3), task_c)
        .await
        .expect("server_c did not shut down within deadline");
    assert!(srv_res.expect("join").is_ok());
    assert!(
        stop_started.elapsed() < Duration::from_millis(2500),
        "shutdown took too long: {:?}",
        stop_started.elapsed()
    );

    for (idx, sock) in [(1, &mut c_ws1), (2, &mut c_ws2)] {
        let mut buf = [0u8; 64];
        let closed = timeout(Duration::from_secs(1), async {
            let _ = sock.write_all(b"after-shutdown").await;
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => true,
                Ok(n) => panic!("WebSocket {idx} still echoed {} bytes after shutdown!", n),
            }
        })
        .await;
        assert_eq!(closed, Ok(true), "WebSocket {idx} stayed open after graceful shutdown");
    }
}

/// HTTP-PROXY-02: WebSocket upgrade MUST require HTTP/1.1 (rejecting HTTP/3 and HTTP/1.0 upgrade
/// attempts) and MUST reject requests with `Content-Length > 0`, `Transfer-Encoding`, or a
/// non-empty body BEFORE opening any upstream connection.
#[tokio::test]
async fn http_proxy_02_websocket_requires_http11_and_rejects_body_or_content_length() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca) = generate_cert(dir.path(), "ws-h3");

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_ws_upgrades = Arc::new(AtomicUsize::new(0));
    let upstream_saw_cl = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&upstream_hits);
    let upgrades_c = Arc::clone(&upstream_ws_upgrades);
    let cl_c = Arc::clone(&upstream_saw_cl);

    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = up_listener.local_addr().expect("up addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let (hits, upgrades, cl) = (Arc::clone(&hits_c), Arc::clone(&upgrades_c), Arc::clone(&cl_c));
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = sock.read(&mut buf).await else { return };
                    if n == 0 { return; }
                    head.extend_from_slice(&buf[..n]);
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let lower = String::from_utf8_lossy(&head).to_ascii_lowercase();
                if lower.contains("\r\ncontent-length:") {
                    cl.fetch_add(1, Ordering::SeqCst);
                }
                if lower.contains("\r\nupgrade: websocket") {
                    upgrades.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.write_all(WS_101.as_bytes()).await;
                    let mut echo = [0u8; 64];
                    if let Ok(n) = sock.read(&mut echo).await && n > 0 {
                        let _ = sock.write_all(&echo[..n]).await;
                    }
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain")
                        .await;
                }
            });
        }
    });

    let mut policy = inline_cfg(up_addr);
    policy.http.tls_cert_path = Some(cert);
    policy.http.tls_key_path = Some(key);
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let server = bind_haldir(HttpServerConfig::new(policy));
    let h3_addr = server.http3_addr().expect("h3 addr");
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(server.serve(rx));

    // Also start a plaintext listener for HTTP/1.0 and HTTP/1.1 raw framing tests.
    let plain_server = bind_haldir(HttpServerConfig::new(inline_cfg(up_addr)));
    let plain_addr = plain_server.local_addr();
    let (ptx, prx) = watch::channel(false);
    let plain_task = tokio::spawn(plain_server.serve(prx));

    // Part A: HTTP/3 request carrying `Upgrade: websocket` + `Connection: Upgrade` MUST NOT trigger
    // a WebSocket upgrade or emit illegal `:status: 101` over HTTP/3.
    let (endpoint, conn) = connect_quic(h3_addr, &ca, quinn::TransportConfig::default())
        .await
        .expect("quic connect");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3 client");
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let h3_req = axum::http::Request::builder()
        .method("GET")
        .uri(format!("https://127.0.0.1:{}/ws", h3_addr.port()))
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(())
        .expect("h3 req");
    let mut h3_stream = send_req.send_request(h3_req).await.expect("h3 send");
    h3_stream.finish().await.expect("h3 finish");
    let h3_resp = timeout(Duration::from_secs(3), h3_stream.recv_response())
        .await
        .expect("h3 resp timeout")
        .expect("h3 resp");
    assert_eq!(
        h3_resp.status(),
        StatusCode::OK,
        "HTTP/3 with Upgrade: websocket must be forwarded as plain GET (200), not 101"
    );
    assert_eq!(
        upstream_ws_upgrades.load(Ordering::SeqCst),
        0,
        "HTTP/3 must never open an upstream WebSocket upgrade"
    );
    drive.abort();
    endpoint.wait_idle().await;

    // Part B: HTTP/1.0 with `Upgrade: websocket` MUST NOT trigger a WebSocket upgrade.
    let mut h10 = TcpStream::connect(plain_addr).await.expect("connect h10");
    h10.write_all(
        b"GET /ws HTTP/1.0\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .expect("write h10");
    let mut h10_resp = Vec::new();
    timeout(Duration::from_secs(3), h10.read_to_end(&mut h10_resp))
        .await
        .expect("h10 read timeout")
        .expect("h10 read");
    let h10_str = String::from_utf8_lossy(&h10_resp);
    assert!(
        !h10_str.contains(" 101 "),
        "HTTP/1.0 must never receive 101 Switching Protocols: {h10_str:?}"
    );
    assert_eq!(
        upstream_ws_upgrades.load(Ordering::SeqCst),
        0,
        "HTTP/1.0 must never open an upstream WebSocket upgrade"
    );

    // Part C: HTTP/1.1 WebSocket upgrade with non-zero Content-Length MUST return 400 + Connection: close
    // WITHOUT opening any upstream connection.
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let mut cl_client = TcpStream::connect(plain_addr).await.expect("connect cl");
    cl_client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 10\r\n\r\n0123456789",
        )
        .await
        .expect("write cl");
    let mut cl_resp = Vec::new();
    timeout(Duration::from_secs(3), cl_client.read_to_end(&mut cl_resp))
        .await
        .expect("cl read timeout")
        .expect("cl read");
    let cl_str = String::from_utf8_lossy(&cl_resp);
    assert!(
        cl_str.starts_with("HTTP/1.1 400 ") && cl_str.to_ascii_lowercase().contains("connection: close"),
        "WS upgrade with Content-Length: 10 must return 400 Connection: close, got: {cl_str:?}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        hits_before,
        "WS upgrade with Content-Length: 10 must be rejected BEFORE opening upstream connection"
    );

    // Part D: HTTP/1.1 WebSocket upgrade with Transfer-Encoding: chunked MUST return 400 + Connection: close
    // WITHOUT opening any upstream connection.
    let mut te_client = TcpStream::connect(plain_addr).await.expect("connect te");
    te_client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await
        .expect("write te");
    let mut te_resp = Vec::new();
    timeout(Duration::from_secs(3), te_client.read_to_end(&mut te_resp))
        .await
        .expect("te read timeout")
        .expect("te read");
    let te_str = String::from_utf8_lossy(&te_resp);
    assert!(
        te_str.starts_with("HTTP/1.1 400 ") && te_str.to_ascii_lowercase().contains("connection: close"),
        "WS upgrade with Transfer-Encoding: chunked must return 400 Connection: close, got: {te_str:?}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        hits_before,
        "WS upgrade with Transfer-Encoding must be rejected BEFORE opening upstream connection"
    );

    // Part E: Valid HTTP/1.1 WebSocket upgrade with Content-Length: 0 succeeds and strips Content-Length upstream.
    let cl_hits_before = upstream_saw_cl.load(Ordering::SeqCst);
    let mut cl0 = TcpStream::connect(plain_addr).await.expect("connect cl0");
    cl0.write_all(
        b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n",
    )
    .await
    .expect("write cl0");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(Duration::from_secs(3), cl0.read_u8()).await.expect("cl0 timeout").expect("cl0 eof"));
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101 "),
        "WS upgrade with Content-Length: 0 must still succeed"
    );
    assert_eq!(
        upstream_saw_cl.load(Ordering::SeqCst),
        cl_hits_before,
        "Content-Length: 0 must be stripped before forwarding WS upgrade upstream"
    );

    let _ = tx.send(true);
    let _ = ptx.send(true);
    let _ = timeout(Duration::from_secs(3), srv_task).await;
    let _ = timeout(Duration::from_secs(3), plain_task).await;
}

/// HTTP-PROXY-03: Once an upstream WebSocket server closes (`FIN`), a client that keeps writing
/// MUST NOT have its writes silently discarded by `AppSocket`, MUST terminate promptly, and MUST
/// release its `InlinePermit`!
#[tokio::test]
async fn http_proxy_03_websocket_terminates_when_upstream_closes_while_client_writes() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = up_listener.local_addr().expect("up addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = sock.read(&mut buf).await else { return };
                    if n == 0 { return; }
                    head.extend_from_slice(&buf[..n]);
                }
                let first_line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_owned();
                if first_line.contains(" /ws/close-early") {
                    let _ = sock.write_all(WS_101.as_bytes()).await;
                    let mut initial = [0u8; 4];
                    let _ = sock.read_exact(&mut initial).await;
                    // Upstream closes immediately after receiving initial frame!
                    drop(sock);
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    let mut policy = inline_cfg(up_addr);
    policy.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    policy.http.inline_proxy_permits = 1;
    let server = bind_haldir(HttpServerConfig::new(policy));
    let addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(server.serve(rx));

    let mut ws = TcpStream::connect(addr).await.expect("connect ws");
    ws.write_all(
        b"GET /ws/close-early HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.10\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .expect("write upgrade");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(Duration::from_secs(3), ws.read_u8()).await.expect("head timeout").expect("head eof"));
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101 "));

    // Trigger upstream close.
    ws.write_all(b"hi!!").await.expect("send initial");
    // Wait until client receives upstream's FIN (EOF on read half).
    let mut eof_buf = [0u8; 16];
    let eof = timeout(Duration::from_secs(3), ws.read(&mut eof_buf))
        .await
        .expect("read eof timeout")
        .expect("read eof");
    assert_eq!(eof, 0, "expected upstream FIN propagated to client");

    // Now the malicious client keeps writing data forever after upstream closed!
    let writer = tokio::spawn(async move {
        let payload = vec![b'x'; 8 * 1024];
        for _ in 0..80 {
            if ws.write_all(&payload).await.is_err() {
                return true;
            }
            sleep(Duration::from_millis(50)).await;
        }
        false
    });

    // The tunnel must fail on the closed upstream socket and release the sole inline permit promptly!
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut visitor_ok = false;
    while Instant::now() < deadline {
        let mut visitor = TcpStream::connect(addr).await.expect("connect visitor");
        visitor
            .write_all(b"GET /ok HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 203.0.113.99\r\nConnection: close\r\n\r\n")
            .await
            .expect("write visitor");
        let mut resp = Vec::new();
        if timeout(Duration::from_millis(500), visitor.read_to_end(&mut resp)).await.is_ok()
            && String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 ")
        {
            visitor_ok = true;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert!(
        visitor_ok,
        "InlinePermit stayed pinned after upstream WebSocket closed while client kept writing!"
    );
    let writer_failed = timeout(Duration::from_secs(3), writer)
        .await
        .expect("writer task did not finish")
        .expect("writer join");
    assert!(
        writer_failed,
        "client writes were silently discarded forever after upstream closed!"
    );

    let _ = tx.send(true);
    let _ = timeout(Duration::from_secs(3), srv_task).await;
}

/// HTTP-PROXY-04: `h3::server::builder()...build(streams)` MUST time out on `header_read_timeout`
/// AND race against `shutdown_rx` when a peer sets `initial_max_streams_uni = 0` with keepalives.
#[tokio::test]
async fn http_proxy_04_http3_setup_times_out_and_respects_shutdown_with_zero_uni_streams() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca) = generate_cert(dir.path(), "h3-uni0");
    let upstream = spawn_ws_echo_upstream().await;

    // Part A: `header_read_timeout` evicts QUIC peers with `initial_max_streams_uni = 0` + PING keepalives.
    let mut policy_a = inline_cfg(upstream);
    policy_a.http.tls_cert_path = Some(cert.clone());
    policy_a.http.tls_key_path = Some(key.clone());
    policy_a.http.enable_http3 = true;
    policy_a.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let mut cfg_a = HttpServerConfig::new(policy_a);
    cfg_a.header_read_timeout = Duration::from_millis(300);
    cfg_a.idle_timeout = Duration::from_secs(30);
    cfg_a.max_connections = Some(2);
    let server_a = bind_haldir(cfg_a);
    let h3_addr_a = server_a.http3_addr().expect("h3 addr");
    let (tx_a, rx_a) = watch::channel(false);
    let task_a = tokio::spawn(server_a.serve(rx_a));

    let stalled_transport = || {
        let mut t = quinn::TransportConfig::default();
        t.max_concurrent_uni_streams(0u32.into());
        t.keep_alive_interval(Some(Duration::from_millis(50)));
        t
    };

    let (_ep1, conn1) = connect_quic(h3_addr_a, &ca, stalled_transport())
        .await
        .expect("quic 1");
    let (_ep2, conn2) = connect_quic(h3_addr_a, &ca, stalled_transport())
        .await
        .expect("quic 2");

    // Both stalled connections must be closed promptly after `header_read_timeout` (300ms).
    timeout(Duration::from_secs(2), async {
        tokio::join!(conn1.closed(), conn2.closed());
    })
    .await
    .expect("HTTP/3 connections with initial_max_streams_uni=0 hung past header_read_timeout");

    // Now a legitimate HTTP/3 visitor succeeds (proving both `conn_permit`s were released!).
    let (good_ep, good_conn) = connect_quic(h3_addr_a, &ca, quinn::TransportConfig::default())
        .await
        .expect("good quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(good_conn))
        .await
        .expect("h3 client");
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = axum::http::Request::get(format!("https://127.0.0.1:{}/", h3_addr_a.port()))
        .body(())
        .expect("req");
    let mut stream = send_req.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let resp = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("resp timeout")
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    drive.abort();
    good_ep.wait_idle().await;

    let _ = tx_a.send(true);
    let _ = timeout(Duration::from_secs(3), task_a).await;

    // Part B: Shutdown interrupts pending `h3::server::builder().build(streams)` immediately
    // even when `header_read_timeout` is very long (30s).
    let mut policy_b = inline_cfg(upstream);
    policy_b.http.tls_cert_path = Some(cert);
    policy_b.http.tls_key_path = Some(key);
    policy_b.http.enable_http3 = true;
    policy_b.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let mut cfg_b = HttpServerConfig::new(policy_b);
    cfg_b.header_read_timeout = Duration::from_secs(30);
    let server_b = bind_haldir(cfg_b);
    let h3_addr_b = server_b.http3_addr().expect("h3 addr b");
    let (tx_b, rx_b) = watch::channel(false);
    let task_b = tokio::spawn(server_b.serve(rx_b));

    let (_ep_b, conn_b) = connect_quic(h3_addr_b, &ca, stalled_transport())
        .await
        .expect("quic b");
    sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    tx_b.send(true).expect("shutdown b");
    timeout(Duration::from_millis(1000), async {
        let _ = conn_b.closed().await;
        let _ = task_b.await;
    })
    .await
    .expect("shutdown hung waiting on HTTP/3 build(streams) with initial_max_streams_uni=0");
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "shutdown took {:?} instead of interrupting build(streams) immediately",
        started.elapsed()
    );
}

/// Builds a compressed HTTP/3 `HEADERS` frame (~2 KiB wire) whose QPACK expansion exceeds
/// 64 KiB (`HeaderTooLong`) using 1-byte QPACK static-table indexed entries (`age: 0`, index 2).
fn qpack_header_too_long_frame() -> Vec<u8> {
    let mut fields = vec![0, 0, 0xC0 | 17, 0xC0 | 23, 0xC0 | 1, 0x50, 4];
    fields.extend_from_slice(b"site");
    // Each `0xC0 | 2` decodes to `age: 0` (3 + 1 + 32 = 36 bytes in QPACK field section size).
    // 2000 * 36 = 72,000 bytes > 65,536 (64 KiB) while wire length is only ~2,011 bytes!
    fields.resize(fields.len() + 2000, 0xC0 | 2);
    let len = (0x8000_0000 | u32::try_from(fields.len()).expect("len")).to_be_bytes();
    [&[1u8][..], &len[..], &fields[..]].concat()
}

/// HTTP-PROXY-05: When QPACK decoding fails with `HeaderTooLong` inside `head.await` and the
/// peer advertises zero send window so the server's `431` response cannot be written, `head.await`
/// MUST time out on `header_read_timeout`, releasing `counted` and allowing the idle QUIC
/// connection and its permit to close cleanly.
#[tokio::test]
async fn http_proxy_05_http3_qpack_header_too_long_with_zero_window_times_out() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca) = generate_cert(dir.path(), "h3-qpack431");
    let upstream = spawn_ws_echo_upstream().await;

    let mut policy = inline_cfg(upstream);
    policy.http.tls_cert_path = Some(cert);
    policy.http.tls_key_path = Some(key);
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let mut cfg = HttpServerConfig::new(policy);
    cfg.header_read_timeout = Duration::from_millis(300);
    cfg.idle_timeout = Duration::from_millis(700);
    cfg.unread_response_timeout = Duration::from_secs(60);
    cfg.max_connections = Some(1);
    let server = bind_haldir(cfg);
    let h3_addr = server.http3_addr().expect("h3 addr");
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(server.serve(rx));

    // Measure exact server SETTINGS frame size so we can give the connection just enough
    // receive window for `h3::server::builder().build(streams)` to finish, leaving 0 bytes
    // of window when `head.await` later tries to write a `431` response on the bidi stream.
    let settings_len = {
        let (probe_ep, probe_conn) = connect_quic(h3_addr, &ca, quinn::TransportConfig::default())
            .await
            .expect("probe quic");
        let mut probe_ctrl = probe_conn.open_uni().await.expect("probe ctrl");
        probe_ctrl.write_all(&[0, 4, 0]).await.expect("probe settings");
        let mut total = 0usize;
        while let Ok(Ok(mut uni)) = timeout(Duration::from_millis(100), probe_conn.accept_uni()).await {
            let mut buf = [0u8; 256];
            while let Ok(Ok(Some(n))) = timeout(Duration::from_millis(50), uni.read(&mut buf)).await {
                total += n;
            }
        }
        probe_conn.close(0u32.into(), b"done");
        probe_ep.wait_idle().await;
        assert!(total > 0, "server SETTINGS must be non-empty");
        total
    };
    sleep(Duration::from_millis(50)).await;

    // Allow exactly `settings_len` bytes on the connection window and never read server_uni,
    // so `build(streams)` succeeds and exhausts the connection window down to 0 bytes!
    let mut transport = quinn::TransportConfig::default();
    let exact_window = u32::try_from(settings_len).expect("small settings");
    transport.receive_window(exact_window.into());
    transport.stream_receive_window(exact_window.into());
    transport.keep_alive_interval(Some(Duration::from_millis(80)));

    let (_ep, conn) = connect_quic(h3_addr, &ca, transport).await.expect("quic");
    let mut control = conn.open_uni().await.expect("control uni");
    control.write_all(&[0, 4, 0]).await.expect("client settings");
    let _server_uni = timeout(Duration::from_secs(2), conn.accept_uni())
        .await
        .expect("server control stream timeout")
        .expect("server control stream");

    // Prove `build(streams)` completed cleanly (connection stays alive past `header_read_timeout`).
    sleep(Duration::from_millis(450)).await;
    assert!(
        conn.close_reason().is_none(),
        "build(streams) must have completed before sending the QPACK HeaderTooLong frame"
    );

    // Send the ~2 KiB QPACK bomb (> 64 KiB expanded -> HeaderTooLong). `h3` tries to write
    // `431` inside `head.await` into a 0-byte connection window, blocking until `header_read_timeout`.
    let (mut s2_send, _s2_recv) = conn.open_bi().await.expect("stream 2");
    s2_send
        .write_all(&qpack_header_too_long_frame())
        .await
        .expect("write qpack bomb");
    s2_send.finish().expect("finish s2");

    // Server must time out `head.await` in ~300ms, finish stream 2's task, and close the idle
    // QUIC connection after `idle_timeout` (~700ms), well within 3s!
    timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("HTTP/3 QPACK HeaderTooLong with zero send window hung head.await and pinned the QUIC connection forever!");

    // And a fresh legitimate HTTP/3 client MUST be able to acquire the sole `max_connections = 1` slot!
    let (good_ep, good_conn) = connect_quic(h3_addr, &ca, quinn::TransportConfig::default())
        .await
        .expect("good quic after qpack timeout");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(good_conn))
        .await
        .expect("h3 client");
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = axum::http::Request::get(format!("https://127.0.0.1:{}/", h3_addr.port()))
        .body(())
        .expect("req");
    let mut stream = send_req.send_request(req).await.expect("send");
    stream.finish().await.expect("finish");
    let resp = timeout(Duration::from_secs(3), stream.recv_response())
        .await
        .expect("resp timeout")
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    drive.abort();
    good_ep.wait_idle().await;

    let _ = tx.send(true);
    let _ = timeout(Duration::from_secs(3), srv_task).await;
}
