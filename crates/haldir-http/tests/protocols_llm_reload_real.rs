use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, Version};
use axum::routing::{get, post};
use bytes::{Buf, Bytes};
use futures_util::StreamExt;
use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_llm::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_MAX_RESPONSE_BYTES,
    LlmBackendConfig, OpenAiCompatLlm, TierEndpointConfig,
};
use haldir_storage::SqliteStore;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x7A; 32];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn generate_ca_and_leaf(dir: &Path, stem: &str, cn: &str) -> (String, String, Vec<u8>, Vec<u8>) {
    let ca_key = dir.join(format!("{stem}-ca.key"));
    let ca_cert = dir.join(format!("{stem}-ca.crt"));
    let ca_out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", &format!("/CN=CA-{cn}"),
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
        ])
        .arg(&ca_key)
        .arg("-out")
        .arg(&ca_cert)
        .output()
        .expect("openssl CA");
    assert!(ca_out.status.success(), "{}", String::from_utf8_lossy(&ca_out.stderr));

    let csr = dir.join(format!("{stem}.csr"));
    let ext = dir.join(format!("{stem}.ext"));
    let cert = dir.join(format!("{stem}.crt"));
    let key = dir.join(format!("{stem}.key"));
    std::fs::write(
        &ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .expect("write ext");

    let csr_out = Command::new("openssl")
        .args([
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", &format!("/CN={cn}"), "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&csr)
        .output()
        .expect("openssl CSR");
    assert!(csr_out.status.success(), "{}", String::from_utf8_lossy(&csr_out.stderr));

    let sign_out = Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr)
        .arg("-CA")
        .arg(&ca_cert)
        .arg("-CAkey")
        .arg(&ca_key)
        .args(["-CAcreateserial", "-days", "1", "-extfile"])
        .arg(&ext)
        .arg("-out")
        .arg(&cert)
        .output()
        .expect("openssl sign");
    assert!(sign_out.status.success(), "{}", String::from_utf8_lossy(&sign_out.stderr));

    let ca_pem = std::fs::read(&ca_cert).expect("read ca");
    let leaf_der = CertificateDer::from_pem_file(&cert).expect("read leaf der").to_vec();
    (cert.to_string_lossy().into_owned(), key.to_string_lossy().into_owned(), ca_pem, leaf_der)
}

fn build_rustls_client(ca_pems: &[&[u8]], alpn: &[&[u8]]) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    for pem in ca_pems {
        let cert = CertificateDer::from_pem_slice(pem).expect("parse ca");
        roots.add(cert).expect("add ca");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg
}

async fn send_h3_get(
    addr: SocketAddr,
    ca_pems: &[&[u8]],
    path: &str,
) -> Result<(StatusCode, String, Vec<u8>), String> {
    send_h3_get_with_padding(addr, ca_pems, path, 0).await
}

async fn connect_quic(
    addr: SocketAddr,
    ca_pems: &[&[u8]],
    transport: quinn::TransportConfig,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let mut tls = build_rustls_client(ca_pems, &[b"h3"]);
    tls.enable_early_data = false;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("quic tls: {e}"))?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("bind"))
        .map_err(|e| format!("endpoint: {e}"))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_cfg.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(addr, "127.0.0.1")
        .map_err(|e| format!("connect: {e}"))?
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    Ok((endpoint, conn))
}

async fn send_h3_get_with_padding(
    addr: SocketAddr,
    ca_pems: &[&[u8]],
    path: &str,
    padding: usize,
) -> Result<(StatusCode, String, Vec<u8>), String> {
    let (endpoint, conn) = connect_quic(addr, ca_pems, quinn::TransportConfig::default()).await?;
    let peer_leaf_der = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|certs| certs.first().map(|c| c.as_ref().to_vec()))
        .unwrap_or_default();

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| format!("h3 client: {e}"))?;
    let drive_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method("GET")
        .uri(format!("https://127.0.0.1:{}{path}", addr.port()))
        .header("x-padding", "a".repeat(padding))
        .body(())
        .expect("h3 req");
    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|e| format!("send_request: {e}"))?;
    stream.finish().await.map_err(|e| format!("finish: {e}"))?;
    let resp = stream
        .recv_response()
        .await
        .map_err(|e| format!("recv_response: {e}"))?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| format!("recv_data: {e}"))?
    {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let n = bytes.len();
            chunk.advance(n);
        }
    }
    drive_task.abort();
    endpoint.wait_idle().await;
    Ok((status, String::from_utf8_lossy(&body).into_owned(), peer_leaf_der))
}

#[tokio::test]
async fn test_http2_h2_tls_h2c_cleartext_http3_quic_and_live_tls_cert_reload() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_a, key_a, ca_a, leaf_a) = generate_ca_and_leaf(dir.path(), "a", "cert-a.test");
    let (cert_b, key_b, ca_b, leaf_b) = generate_ca_and_leaf(dir.path(), "b", "cert-b.test");
    assert_ne!(leaf_a, leaf_b);

    // Real loopback upstream returning simple OK.
    let upstream_app = Router::new().route("/", get(|| async { (StatusCode::OK, "upstream-ok") }));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = up_listener.local_addr().expect("up addr");
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(up_listener, upstream_app).await;
    });

    // 1. Cleartext HTTP/2 (h2c) inline proxy test.
    let mut h2c_cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    h2c_cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    h2c_cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    h2c_cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    h2c_cfg.http.enable_http2 = true;
    h2c_cfg.http.inject_web_canaries = false;
    h2c_cfg.waf.enabled = true;
    h2c_cfg.waf.mode = haldir_core::WafMode::Block;

    let h2c_server = HaldirHttpServer::bind(
        HttpServerConfig::new(h2c_cfg),
        HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: NODE_SECRET,
            metrics_renderer: None,
        },
    )
    .expect("bind h2c");
    let h2c_addr = h2c_server.local_addr();
    let (h2c_tx, h2c_rx) = watch::channel(false);
    let h2c_task = tokio::spawn(async move {
        let _ = h2c_server.serve(h2c_rx).await;
    });

    let tcp = TcpStream::connect(h2c_addr).await.expect("connect h2c");
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
        .await
        .expect("h2c handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header("host", "127.0.0.1")
        .body(axum::body::Body::empty())
        .expect("h2c req");
    let resp = h2_sender.send_request(req).await.expect("h2c resp");
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = h2c_tx.send(true);
    let _ = h2c_task.await;

    // 2. Native PQ-TLS 1.3 HTTP/2 (h2) + HTTP/3 (h3/QUIC) + live zero-downtime cert reload!
    let live_cert = dir.path().join("live.crt");
    let live_key = dir.path().join("live.key");
    std::fs::copy(&cert_a, &live_cert).expect("copy cert A");
    std::fs::copy(&key_a, &live_key).expect("copy key A");

    let mut tls_cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: Vec::new(),
        ..HaldirConfig::default()
    };
    tls_cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    tls_cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    tls_cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    tls_cfg.http.tls_cert_path = Some(live_cert.to_string_lossy().into_owned());
    tls_cfg.http.tls_key_path = Some(live_key.to_string_lossy().into_owned());
    tls_cfg.http.enable_http2 = true;
    tls_cfg.http.enable_http3 = true;
    tls_cfg.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    tls_cfg.http.inject_web_canaries = false;

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let tls_server = HaldirHttpServer::bind(
        HttpServerConfig::new(tls_cfg.clone()),
        HttpDeps {
            ban_table: Arc::clone(&ban_table),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: NODE_SECRET,
            metrics_renderer: None,
        },
    )
    .expect("bind tls+h3");
    let tls_addr = tls_server.local_addr();
    let h3_addr = tls_server.http3_addr().expect("http3 bound");
    let reload = tls_server.reload_handle();
    let (tls_tx, tls_rx) = watch::channel(false);
    let tls_task = tokio::spawn(async move {
        let _ = tls_server.serve(tls_rx).await;
    });

    // 2a. Verify HTTP/2 over PQ-TLS 1.3 + Alt-Svc header advertising HTTP/3.
    let ca_a_req = reqwest::Certificate::from_pem(&ca_a).expect("reqwest ca A");
    let h2_client = reqwest::Client::builder()
        .add_root_certificate(ca_a_req)
        .http2_prior_knowledge()
        .build();
    let _ = h2_client;
    let tls_h2_client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_a).expect("ca A"))
        .build()
        .expect("client");
    let h2_resp = tls_h2_client
        .get(format!("https://127.0.0.1:{}/", tls_addr.port()))
        .send()
        .await
        .expect("https h2 get");
    assert_eq!(h2_resp.status(), StatusCode::OK);
    assert_eq!(h2_resp.version(), Version::HTTP_2, "ALPN must negotiate HTTP/2");
    let alt_svc = h2_resp
        .headers()
        .get("alt-svc")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        alt_svc.contains(&format!("h3=\":{}\"", h3_addr.port())),
        "missing Alt-Svc h3 header: {alt_svc:?}"
    );
    assert_eq!(h2_resp.text().await.expect("body"), "upstream-ok");

    // 2b. Verify real HTTP/3 over QUIC/UDP presents Cert A and serves upstream.
    let (h3_status, h3_body, h3_leaf_a) = send_h3_get(h3_addr, &[&ca_a], "/")
        .await
        .expect("h3 GET with cert A");
    assert_eq!(h3_status, StatusCode::OK);
    assert_eq!(h3_body, "upstream-ok");
    assert_eq!(h3_leaf_a, leaf_a, "HTTP/3 must initially serve Cert A");
    // Every header value is scanned, so their total size has to be bounded, as on HTTP/1.1 and HTTP/2.
    let oversized = send_h3_get_with_padding(h3_addr, &[&ca_a], "/", 80 * 1024).await;
    assert!(
        !matches!(&oversized, Ok((StatusCode::OK, ..))),
        "80 KiB of HTTP/3 headers must be refused: {oversized:?}"
    );
    let large = send_h3_get_with_padding(h3_addr, &[&ca_a], "/", 32 * 1024).await;
    assert!(matches!(&large, Ok((StatusCode::OK, ..))), "32 KiB must still pass: {large:?}");

    // 2c. Hot-reload TLS certs in place (Cert A -> Cert B) WITHOUT restarting!
    std::fs::copy(&cert_b, &live_cert).expect("overwrite cert B");
    std::fs::copy(&key_b, &live_key).expect("overwrite key B");
    let diff = reload
        .apply(
            tls_cfg.clone(),
            CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new()),
            None,
        )
        .expect("hot-reload cert B");
    assert!(diff.restart_required.is_empty(), "TLS reload must not require restart: {:?}", diff.restart_required);

    // Verify TCP TLS now presents Cert B.
    let tcp_b = TcpStream::connect(tls_addr).await.expect("connect tls B");
    let connector_b = TlsConnector::from(Arc::new(build_rustls_client(&[&ca_b], &[b"h2", b"http/1.1"])));
    let tls_stream_b = connector_b
        .connect(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()), tcp_b)
        .await
        .expect("tls handshake cert B");
    let (_, conn_b) = tls_stream_b.get_ref();
    assert_eq!(conn_b.alpn_protocol(), Some(b"h2".as_slice()));
    let peer_b = conn_b.peer_certificates().expect("peer certs")[0].as_ref().to_vec();
    assert_eq!(peer_b, leaf_b, "TCP TLS must serve Cert B after live reload");
    drop(tls_stream_b);

    // Verify HTTP/3 QUIC ALSO presents Cert B without restart!
    let (h3_status_b, h3_body_b, h3_leaf_b) = send_h3_get(h3_addr, &[&ca_b], "/")
        .await
        .expect("h3 GET with cert B");
    assert_eq!(h3_status_b, StatusCode::OK);
    assert_eq!(h3_body_b, "upstream-ok");
    assert_eq!(h3_leaf_b, leaf_b, "HTTP/3 QUIC must serve Cert B after live reload");

    // 2d. Corrupt PEM fails closed and preserves active Cert B!
    std::fs::write(&live_cert, "NOT A PEM CERT").expect("write corrupt cert");
    assert!(
        reload
            .apply(
                tls_cfg,
                CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new()),
                None,
            )
            .is_err(),
        "corrupt TLS PEM must fail closed"
    );
    let (h3_status_still_b, _, h3_leaf_still_b) = send_h3_get(h3_addr, &[&ca_b], "/")
        .await
        .expect("h3 still serves cert B after rejected reload");
    assert_eq!(h3_status_still_b, StatusCode::OK);
    assert_eq!(h3_leaf_still_b, leaf_b);

    // 2e. BanTable Drop closes subsequent HTTP/3 QUIC connections early.
    let ban_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::LOCALHOST), ttl_secs: 60 },
        None,
        1,
        now_ms(),
        60,
    );
    ban_table.apply(&ban_cmd, now_ms());
    let dropped = tokio::time::timeout(
        Duration::from_secs(3),
        send_h3_get(h3_addr, &[&ca_b], "/"),
    )
    .await;
    assert!(
        matches!(dropped, Err(_) | Ok(Err(_))),
        "banned peer must be rejected on HTTP/3 QUIC: {dropped:?}"
    );

    let _ = tls_tx.send(true);
    let _ = tls_task.await;
    up_task.abort();
}

fn inline_policy(upstream: &str) -> HaldirConfig {
    let mut cfg = HaldirConfig { mode: DeploymentMode::Inline, shadow_mode: false, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(upstream.to_owned());
    cfg.http.inject_web_canaries = false;
    cfg
}

fn bind_haldir(cfg: HaldirConfig) -> HaldirHttpServer {
    bind_haldir_with(HttpServerConfig::new(cfg))
}

fn bind_haldir_with(cfg: HttpServerConfig) -> HaldirHttpServer {
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    HaldirHttpServer::bind(cfg, deps).expect("bind haldir")
}

/// Raw upstream: sends `answer(path)` for each connection, then echoes one read if it switched protocols.
async fn spawn_raw_upstream(bind: &str, answer: fn(&str) -> String) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(bind).await.expect("bind raw upstream");
    let addr = listener.local_addr().expect("raw upstream addr");
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = vec![0u8; 8192];
                let n = sock.read(&mut head).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                let reply = answer(head.split(' ').nth(1).unwrap_or("/"));
                let _ = sock.write_all(reply.as_bytes()).await;
                if reply.starts_with("HTTP/1.1 101") {
                    let mut buf = [0u8; 256];
                    let read = sock.read(&mut buf).await.unwrap_or(0);
                    let _ = sock.write_all(&buf[..read]).await;
                }
            });
        }
    });
    (addr, task)
}

/// A body the upstream did not finish must not look finished to the client (RFC 9114, section 4.1).
#[tokio::test]
async fn test_http3_resets_the_stream_when_the_upstream_body_is_cut_short() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca, _) = generate_ca_and_leaf(dir.path(), "cut", "cut.test");
    let (up_addr, up_task) = spawn_raw_upstream("127.0.0.1:0", |path| {
        let end = if path == "/whole" { "0\r\n\r\n" } else { "" };
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n7\r\npartial\r\n{end}")
    })
    .await;
    let mut cfg = inline_policy(&format!("http://{up_addr}"));
    cfg.http.tls_cert_path = Some(cert);
    cfg.http.tls_key_path = Some(key);
    cfg.http.enable_http3 = true;
    cfg.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let server = bind_haldir(cfg);
    let h3_addr = server.http3_addr().expect("http3 bound");
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let (status, body, _) = send_h3_get(h3_addr, &[&ca], "/whole").await.expect("complete body");
    assert_eq!((status, body.as_str()), (StatusCode::OK, "partial"));
    let cut = send_h3_get(h3_addr, &[&ca], "/cut").await;
    assert!(
        matches!(&cut, Err(err) if err.ends_with("H3_INTERNAL_ERROR")),
        "a truncated body arrived as a complete one: {cut:?}"
    );

    let _ = tx.send(true);
    let _ = srv_task.await;
    up_task.abort();
}

/// The only inline permit comes back from a client that stops reading, over HTTP/3 as over HTTP/1.1 in
/// TLS, but a response the upstream is quiet about goes on for as long as it takes.
#[tokio::test]
async fn test_http3_and_tls_unread_responses_give_their_permit_back_and_a_quiet_one_goes_on() {
    const UNREAD_TIMEOUT: Duration = Duration::from_millis(900);
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/endless", get(|| async {
            let chunks = futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(vec![b'b'; 64 * 1024]));
            axum::body::Body::from_stream(chunks)
        }))
        .route("/quiet", get(|| async {
            let events = futures_util::stream::iter(["first,", "second"]).then(|event| async move {
                if event == "second" { tokio::time::sleep(UNREAD_TIMEOUT * 3).await; }
                Ok::<_, std::io::Error>(event)
            });
            axum::body::Body::from_stream(events)
        }));
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = upstream.local_addr().expect("up addr");
    let up_task = tokio::spawn(async move { let _ = axum::serve(upstream, app).await; });

    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca, _) = generate_ca_and_leaf(dir.path(), "unread", "unread.test");
    let mut policy = inline_policy(&format!("http://{up_addr}"));
    policy.http.tls_cert_path = Some(cert);
    policy.http.tls_key_path = Some(key);
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.inline_proxy_permits = 1;
    let mut cfg = HttpServerConfig::new(policy);
    cfg.unread_response_timeout = UNREAD_TIMEOUT;
    let server = bind_haldir_with(cfg);
    let (tls_addr, h3_addr) = (server.local_addr(), server.http3_addr().expect("http3 bound"));
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move { let _ = server.serve(rx).await; });

    let (status, body, _) = send_h3_get(h3_addr, &[&ca], "/quiet").await.expect("a quiet stream was cut");
    assert_eq!((status, body.as_str()), (StatusCode::OK, "first,second"));

    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((64u32 * 1024).into());
    let (_endpoint, conn) = connect_quic(h3_addr, &[&ca], transport).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    let drive_task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let req = Request::get(format!("https://127.0.0.1:{}/endless", h3_addr.port())).body(()).expect("h3 req");
    let mut stalled = send_req.send_request(req).await.expect("send request");
    stalled.finish().await.expect("finish request");
    assert_eq!(stalled.recv_response().await.expect("response head").status(), StatusCode::OK);

    let permit_comes_back = |protocol: &'static str| {
        let visitor = || async { send_h3_get(h3_addr, &[&ca], "/").await.expect("visitor").0 };
        async move {
            // A visitor waits for a permit, and may get the one that comes back.
            let came = tokio::time::Instant::now();
            let first = visitor().await;
            assert!(first != StatusCode::OK || came.elapsed() >= UNREAD_TIMEOUT / 3, "{protocol}: no permit is held, {:?}", came.elapsed());
            if first == StatusCode::OK { return; }
            let deadline = tokio::time::Instant::now() + UNREAD_TIMEOUT * 6;
            while visitor().await != StatusCode::OK {
                assert!(tokio::time::Instant::now() < deadline, "{protocol}: the permit stayed with an unread response");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    permit_comes_back("HTTP/3").await;
    let end = loop {
        match stalled.recv_data().await {
            Ok(Some(_)) => {}
            other => break other.map(|_| ()),
        }
    };
    let err = end.expect_err("a cut response must not look complete").to_string();
    assert!(err.ends_with("H3_INTERNAL_ERROR"), "unexpected end: {err}");

    let connector = TlsConnector::from(Arc::new(build_rustls_client(&[&ca], &[b"http/1.1"])));
    let tcp = TcpStream::connect(tls_addr).await.expect("connect tls listener");
    let mut tls = connector.connect(ServerName::try_from("127.0.0.1").expect("name"), tcp).await.expect("tls");
    tls.write_all(b"GET /endless HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.expect("send request");
    let mut status_line = [0u8; 12];
    tls.read_exact(&mut status_line).await.expect("status line");
    assert_eq!(&status_line, b"HTTP/1.1 200");
    permit_comes_back("HTTP/1.1 in TLS").await;

    let _ = tx.send(true);
    let _ = srv_task.await;
    drive_task.abort();
    up_task.abort();
}

/// Starts an inline Haldir with HTTP/3 in front of `app` and returns its address, its CA and what keeps it up.
async fn spawn_h3_proxy(
    app: Router,
    permits: usize,
    unread_timeout: Duration,
) -> (SocketAddr, Vec<u8>, (TempDir, watch::Sender<bool>)) {
    spawn_h3_proxy_with(app, |cfg| {
        cfg.policy.http.inline_proxy_permits = permits;
        cfg.unread_response_timeout = unread_timeout;
    })
    .await
}

async fn spawn_h3_proxy_with(
    app: Router,
    adjust: impl FnOnce(&mut HttpServerConfig),
) -> (SocketAddr, Vec<u8>, (TempDir, watch::Sender<bool>)) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let mut policy = inline_policy(&format!("http://{}", upstream.local_addr().expect("up addr")));
    tokio::spawn(async move { let _ = axum::serve(upstream, app).await; });
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca, _) = generate_ca_and_leaf(dir.path(), "h3", "h3.test");
    policy.http.tls_cert_path = Some(cert);
    policy.http.tls_key_path = Some(key);
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let mut cfg = HttpServerConfig::new(policy);
    adjust(&mut cfg);
    let server = bind_haldir_with(cfg);
    let h3_addr = server.http3_addr().expect("http3 bound");
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(rx).await; });
    (h3_addr, ca, (dir, tx))
}

/// Packets are taken from the system however busy Haldir is with requests. Otherwise the system throws them away, and in a siege
/// most visitors did not get a connection. What answers a packet of an unknown version of QUIC is what takes the packets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_http3_packets_are_taken_while_all_requests_are_busy() {
    let (addr, _ca, _up) = spawn_h3_proxy(Router::new(), 64, Duration::from_secs(2)).await;
    let packet = [&[0xC0, 0x0A, 0x0A, 0x0A, 0x0A, 8, 1, 2, 3, 4, 5, 6, 7, 8, 8, 1, 2, 3, 4, 5, 6, 7, 8][..], &[0; 1_200]].concat();
    let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("socket");
    client.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    client.connect(addr).expect("connect");
    let (busy, all_busy) = std::sync::mpsc::channel();
    for _ in 0..2 {
        let busy = busy.clone();
        tokio::spawn(async move { let _ = busy.send(()); std::thread::sleep(Duration::from_secs(3)); });
    }
    for _ in 0..2 { all_busy.recv_timeout(Duration::from_secs(5)).expect("busy"); }
    client.send(&packet).expect("send");
    let mut answer = [0; 1_500];
    let len = client.recv(&mut answer).expect("an answer while nothing else goes on");
    assert_eq!((answer[0] & 0x80, &answer[1..5]), (0x80, &[0; 4][..]), "the versions that Haldir knows: {:?}", &answer[..len]);
}

/// Each header takes memory however short it is, and the limit for the whole head is one for its length. Over HTTP/2 the
/// limit counts 32 bytes for each.
#[tokio::test]
async fn test_http3_refuses_a_request_with_more_headers_than_a_head_may_have() {
    // Most apps take fewer than Haldir does.
    let (app, _app) = spawn_raw_upstream("127.0.0.1:0", |_| "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()).await;
    let (addr, ca, _up) = spawn_h3_proxy_with(Router::new(), |cfg| cfg.policy.http.upstream_url = Some(format!("http://{app}"))).await;
    let (_endpoint, conn) = connect_quic(addr, &[ca.as_slice()], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    // The server adds one for the host.
    for (headers, expected) in [(479, StatusCode::OK), (480, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE), (479, StatusCode::OK)] {
        let mut req = Request::get(format!("https://127.0.0.1:{}/", addr.port()));
        for n in 0..headers { req = req.header(format!("x{n:x}"), ""); }
        let mut stream = send_req.send_request(req.body(()).expect("request")).await.expect("send");
        stream.finish().await.expect("finish");
        assert_eq!(stream.recv_response().await.expect("answer").status(), expected, "{headers} headers");
    }
}

/// A client that goes away gives its permit back, even while the upstream has nothing to send.
#[tokio::test]
async fn test_http3_client_that_leaves_a_quiet_response_gives_its_permit_back() {
    let app = Router::new().route("/", get(|| async { "ok" })).route("/quiet", get(|| async {
        let first = futures_util::stream::iter([Ok::<_, std::io::Error>("first")]);
        axum::body::Body::from_stream(first.chain(futures_util::stream::pending()))
    }));
    let (h3_addr, ca, _up) = spawn_h3_proxy(app, 1, Duration::from_secs(600)).await;

    let (endpoint, conn) = connect_quic(h3_addr, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await.expect("h3 client");
    let drive_task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let req = Request::get(format!("https://127.0.0.1:{}/quiet", h3_addr.port())).body(()).expect("h3 req");
    let mut quiet = send_req.send_request(req).await.expect("send request");
    quiet.finish().await.expect("finish request");
    assert_eq!(quiet.recv_response().await.expect("response head").status(), StatusCode::OK);
    assert!(quiet.recv_data().await.expect("first event").is_some());
    let visitor = || async { send_h3_get(h3_addr, &[&ca], "/").await.expect("visitor").0 };
    assert_eq!(visitor().await, StatusCode::SERVICE_UNAVAILABLE, "the open stream holds the permit");

    conn.close(0x100u32.into(), b"");
    endpoint.wait_idle().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while visitor().await != StatusCode::OK {
        assert!(tokio::time::Instant::now() < deadline, "the permit stayed with a client that is gone");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drive_task.abort();
}

async fn spawn_slow_line(server: SocketAddr, bytes_per_sec: u32) -> SocketAddr { spawn_line(server, bytes_per_sec, Duration::ZERO).await }

/// Passes datagrams on between one client and `server`, those to the client no faster than `bytes_per_sec` and
/// after `delay`.
async fn spawn_line(server: SocketAddr, bytes_per_sec: u32, delay: Duration) -> SocketAddr {
    let near = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind near end"));
    let far = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind far end"));
    far.connect(server).await.expect("connect far end");
    let addr = near.local_addr().expect("near addr");
    let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let client = Arc::new(std::sync::OnceLock::new());
    let (near_in, far_out, seen) = (Arc::clone(&near), Arc::clone(&far), Arc::clone(&client));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = near_in.recv_from(&mut buf).await {
            let _ = seen.set(from);
            let _ = far_out.send(&buf[..n]).await;
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok(n) = far.recv(&mut buf).await {
            if queue.send((tokio::time::Instant::now() + delay, buf[..n].to_vec())).is_err() { break; }
        }
    });
    tokio::spawn(async move {
        let mut free_at = tokio::time::Instant::now();
        while let Some((due, datagram)) = queued.recv().await {
            free_at = free_at.max(tokio::time::Instant::now()).max(due);
            free_at += Duration::from_secs(1) * u32::try_from(datagram.len()).expect("length") / bytes_per_sec;
            // Not for every datagram: the timer is too coarse for that.
            if free_at > tokio::time::Instant::now() + Duration::from_millis(5) { tokio::time::sleep_until(free_at).await; }
            if let Some(to) = client.get() { let _ = near.send_to(&datagram, to).await; }
        }
    });
    addr
}

/// QUIC takes megabytes for a stream at once, and gives room that comes free to any of its streams. So on
/// a slow line a stream stands still for longer than the timeout, although the client reads all it gets.
#[tokio::test]
async fn test_http3_client_on_a_slow_line_is_not_cut_while_it_reads() {
    const UNREAD_TIMEOUT: Duration = Duration::from_millis(500);
    let app = Router::new().route("/endless", get(|| async {
        let chunks = futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(vec![b'b'; 64 * 1024]));
        axum::body::Body::from_stream(chunks)
    }));
    let (h3_addr, ca, _up) = spawn_h3_proxy(app, 16, UNREAD_TIMEOUT).await;
    let line = spawn_slow_line(h3_addr, 2 * 1024 * 1024).await;
    // As in browsers, the client makes room for more only when it has read a good part (here 1 MiB).
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((8u32 * 1024 * 1024).into());
    let (_endpoint, conn) = connect_quic(line, &[&ca], transport).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    let drive_task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });

    let end = tokio::time::Instant::now() + UNREAD_TIMEOUT * 14;
    let mut downloads = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let req = Request::get(format!("https://127.0.0.1:{}/endless", h3_addr.port())).body(()).expect("h3 req");
        let mut stream = send_req.send_request(req).await.expect("send request");
        stream.finish().await.expect("finish request");
        assert_eq!(stream.recv_response().await.expect("response head").status(), StatusCode::OK);
        downloads.spawn(async move {
            while let Ok(part) = tokio::time::timeout_at(end, stream.recv_data()).await {
                assert!(part.expect("a client that goes on reading was cut").is_some(), "the endless body ended");
            }
        });
    }
    while let Some(download) = downloads.join_next().await { download.expect("download"); }
    drive_task.abort();
}

/// All places are in use, so whoever keeps Haldir waiting makes way for the next visitor. One whose slow line carries
/// 8 pictures at once does not: each of them stands still for long, but the line does not.
#[tokio::test]
async fn test_http3_visitor_on_a_slow_line_does_not_make_way_while_it_moves() {
    const STREAMS: usize = 8;
    let app = Router::new().route("/", get(|| async { "ok" })).route("/busy", get(|| async {
        let parts = futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((Ok::<_, std::io::Error>(vec![b'b'; 4 * 1024]), ()))
        });
        axum::body::Body::from_stream(parts)
    })).route("/endless", get(|| async {
        let chunks = futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(vec![b'b'; 64 * 1024]));
        axum::body::Body::from_stream(chunks)
    }));
    let (h3_addr, ca, _up) = spawn_h3_proxy_with(app, |cfg| {
        cfg.policy.http.inline_proxy_permits = 64;
        cfg.policy.trusted_proxies = vec!["127.0.0.0/8".parse().expect("cidr")];
    }).await;
    let line = spawn_slow_line(h3_addr, 100 * 1024).await;
    let url = |path: &str| format!("https://127.0.0.1:{}{path}", h3_addr.port());
    let request = |path: &str, client: String| Request::get(url(path)).header("x-forwarded-for", client).body(()).expect("h3 req");
    let (_endpoint, near) = connect_quic(h3_addr, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut near_driver, mut near_req) = h3::client::new(h3_quinn::Connection::new(near)).await.expect("h3 client");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| near_driver.poll_close(cx)).await; });
    // The others go on too. A page for which the app needs long would make way, see `slots.rs`.
    let mut busy = tokio::task::JoinSet::new();
    for n in 0..64 - STREAMS {
        let mut stream = near_req.send_request(request("/busy", format!("203.0.113.{n}"))).await.expect("send request");
        stream.finish().await.expect("finish request");
        assert_eq!(stream.recv_response().await.expect("response head").status(), StatusCode::OK);
        busy.spawn(async move { while stream.recv_data().await.expect("somebody was cut who goes on").is_some() {} });
    }
    let (_slow_endpoint, slow) = connect_quic(line, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(slow)).await.expect("h3 client");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });

    let last_visitor = tokio::time::Instant::now() + Duration::from_secs(7);
    // Longer than the last visitor waits: a picture that ends would leave a place.
    let end = last_visitor + Duration::from_secs(2);
    let mut downloads = tokio::task::JoinSet::new();
    for n in 0..STREAMS {
        let mut stream = send_req.send_request(Request::get(url("/endless")).body(()).expect("h3 req")).await.expect("send request");
        stream.finish().await.expect("finish request");
        downloads.spawn(async move {
            let head = tokio::time::timeout_at(end, stream.recv_response()).await;
            if let Ok(head) = head { assert_eq!(head.expect("response head").status(), StatusCode::OK); }
            while let Ok(part) = tokio::time::timeout_at(end, stream.recv_data()).await {
                assert!(part.unwrap_or_else(|err| panic!("picture {n} was cut: {err}")).is_some(), "the endless body ended");
            }
        });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    while tokio::time::Instant::now() < last_visitor {
        let mut stream = near_req.send_request(request("/", "192.0.2.1".to_owned())).await.expect("send request");
        stream.finish().await.expect("finish request");
        // The end of a picture that is cut would stand in the queue of the line for seconds.
        let status = stream.recv_response().await.expect("response head").status();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "somebody was cut for the next visitor");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    while let Some(download) = downloads.join_next().await { download.expect("download"); }
    assert!(busy.try_join_next().is_none(), "none of the others has ended");
}

/// On a busy site hundreds of connections are open. A visitor on a long line gets a file as fast all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_http3_download_over_a_long_line_is_fast_while_many_connections_are_open() {
    const FILE: usize = 4 * 1024 * 1024;
    let app = Router::new().route("/", get(|| async { "ok" })).route("/file", get(|| async { vec![b'f'; FILE] }));
    let (h3_addr, ca, _up) = spawn_h3_proxy_with(app, |_| ()).await;
    let mut open = Vec::new();
    for _ in 0..260 { open.push(connect_quic(h3_addr, &[&ca], quinn::TransportConfig::default()).await.expect("quic")); }

    let line = spawn_line(h3_addr, 100 * 1024 * 1024, Duration::from_millis(50)).await;
    let (_endpoint, conn) = connect_quic(line, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let start = std::time::Instant::now();
    let mut stream = send_req.send_request(Request::get(format!("https://127.0.0.1:{}/file", h3_addr.port())).body(()).expect("h3 req")).await.expect("send request");
    stream.finish().await.expect("finish request");
    assert_eq!(stream.recv_response().await.expect("response head").status(), StatusCode::OK);
    let mut got = 0;
    while let Some(part) = stream.recv_data().await.expect("part") { got += bytes::Buf::remaining(&part); }
    let took = start.elapsed();
    assert_eq!(got, FILE);
    // 64 KiB for each round trip would take 3.2 s.
    assert!(took < Duration::from_millis(1800), "{took:?}");
}

/// The only upload on a connection gets most of the room for uploads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_http3_upload_over_a_long_line_is_fast() {
    const FILE: usize = 12 * 1024 * 1024;
    let app = Router::new().route("/up", axum::routing::post(|body: axum::body::Body| async move {
        let (mut got, mut parts) = (0, body.into_data_stream());
        while let Some(part) = parts.next().await { got += part.expect("part").len(); }
        got.to_string()
    }));
    let (h3_addr, ca, _up) = spawn_h3_proxy_with(app, |_| ()).await;
    let line = spawn_line(h3_addr, 100 * 1024 * 1024, Duration::from_millis(100)).await;
    let (_endpoint, conn) = connect_quic(line, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let start = std::time::Instant::now();
    let req = Request::post(format!("https://127.0.0.1:{}/up", h3_addr.port())).header("content-type", "image/jpeg").body(()).expect("h3 req");
    let mut stream = send_req.send_request(req).await.expect("send request");
    for _ in 0..FILE / (16 * 1024) { stream.send_data(bytes::Bytes::from(vec![b'u'; 16 * 1024])).await.expect("upload"); }
    stream.finish().await.expect("finish request");
    let head = stream.recv_response().await.expect("response head");
    let took = start.elapsed();
    assert_eq!(head.status(), StatusCode::OK);
    let mut answer = stream.recv_data().await.expect("answer").expect("answer");
    assert_eq!(bytes::Buf::copy_to_bytes(&mut answer, FILE.to_string().len()), FILE.to_string());
    // 256 KiB for each round trip would take 4.8 s.
    assert!(took < Duration::from_millis(3800), "{took:?}");
}

/// A client can keep a QUIC connection open for ever with pings. It is kept as long as it is of use.
#[tokio::test]
async fn test_http3_connection_in_use_is_kept_and_an_unused_one_is_closed() {
    const IDLE: Duration = Duration::from_millis(400);
    const FILE: usize = 3 * 1024 * 1024;
    let app = Router::new()
        .route("/quiet", get(|| async {
            let events = futures_util::stream::iter(["first,", "second"]).then(|event| async move {
                if event == "second" { tokio::time::sleep(IDLE * 4).await; }
                Ok::<_, std::io::Error>(event)
            });
            axum::body::Body::from_stream(events)
        }))
        .route("/file", get(|| async { vec![b'f'; FILE] }));
    let (h3_addr, ca, _up) = spawn_h3_proxy_with(app, |cfg| cfg.idle_timeout = IDLE).await;
    // QUIC takes the whole file at once, and the line needs six idle timeouts for it.
    let line = spawn_slow_line(h3_addr, 1_250_000).await;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_millis(100)));
    transport.stream_receive_window((8u32 * 1024 * 1024).into());
    let (_endpoint, conn) = connect_quic(line, &[&ca], transport).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await.expect("h3 client");
    let drive_task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });

    for (path, length) in [("/quiet", "first,second".len()), ("/file", FILE)] {
        let req = Request::get(format!("https://127.0.0.1:{}{path}", h3_addr.port())).body(()).expect("h3 req");
        let mut stream = send_req.send_request(req).await.expect("send request");
        stream.finish().await.expect("finish request");
        assert_eq!(stream.recv_response().await.expect("response head").status(), StatusCode::OK);
        let mut read = 0;
        while let Some(part) = stream.recv_data().await.unwrap_or_else(|err| panic!("{path} was cut after {read}: {err}")) {
            read += part.remaining();
        }
        assert_eq!(read, length, "{path}");
    }

    // Two idle timeouts, and then round trips, which take a second each on a line that was just full.
    tokio::time::timeout(IDLE * 2 + Duration::from_secs(10), conn.closed()).await.expect("an unused connection stays open");
    drive_task.abort();
}

/// The app refuses a photo before it has all of it. Chromium shows the answer only once it has sent
/// everything: told to stop, its page waits for ever. One who pauses is told so in the end.
#[tokio::test]
async fn test_http3_answer_before_the_end_of_an_upload_arrives() {
    const PARTS: usize = 300;
    let app = Router::new().route("/refuse", axum::routing::post(|| async { (StatusCode::PAYLOAD_TOO_LARGE, "too big") }));
    let (h3_addr, ca, _up) = spawn_h3_proxy(app, 4, Duration::from_secs(600)).await;
    let (_endpoint, conn) = connect_quic(h3_addr, &[&ca], quinn::TransportConfig::default()).await.expect("quic");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.expect("h3 client");
    let drive_task = tokio::spawn(async move { let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let req = Request::post(format!("https://127.0.0.1:{}/refuse", h3_addr.port())).header("content-length", (PARTS + 1) * 60_000).body(()).expect("h3 req");
    let (mut upload, mut answer) = send_req.send_request(req).await.expect("send request").split();
    let part = || Bytes::from(vec![b'p'; 60_000]);
    for n in 0..PARTS {
        let sent = tokio::time::timeout(Duration::from_secs(10), upload.send_data(part())).await;
        sent.expect("nobody reads the rest").unwrap_or_else(|err| panic!("told to stop after {n} parts: {err}"));
    }
    assert_eq!(answer.recv_response().await.expect("response head").status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.recv_data().await.expect("body").expect("part").remaining(), "too big".len());
    tokio::time::sleep(Duration::from_secs(6)).await;
    upload.send_data(part()).await.expect_err("Haldir reads on for ever");
    drive_task.abort();
}

/// A visitor who gets no answer to an order may send it again.
#[tokio::test]
async fn test_http3_request_in_flight_is_answered_while_haldir_stops() {
    const PAGE: usize = 600 * 1024;
    let app = Router::new().route("/", get(|| async { "ok" })).route("/slow", get(|| async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        vec![b'p'; PAGE]
    }));
    let (h3_addr, ca, (_dir, stop)) = spawn_h3_proxy(app, 4, Duration::from_secs(600)).await;
    let cas: [&[u8]; 1] = [&ca];
    // Half a second for the page, which QUIC has taken at once.
    let line = spawn_slow_line(h3_addr, 1_200_000).await;
    let (_endpoint, idle) = connect_quic(h3_addr, &cas, quinn::TransportConfig::default()).await.expect("quic");
    let (answer, ()) = tokio::join!(send_h3_get(line, &cas, "/slow"), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.send(true).expect("haldir is running");
        let stopped = tokio::time::Instant::now();
        let late = tokio::time::timeout(Duration::from_millis(500), send_h3_get(h3_addr, &cas, "/")).await;
        late.expect("a late visitor waits for an answer that never comes").expect_err("a late visitor is refused");
        tokio::time::timeout(Duration::from_millis(500), idle.closed()).await.expect("an idle connection stays open");
        assert!(stopped.elapsed() < Duration::from_secs(1));
    });
    let (status, body, _) = answer.expect("the request was cut although 2 s are left for it");
    assert_eq!((status, body.len()), (StatusCode::OK, PAGE));
}

/// Answers with what it can learn about the site that the visitor asked for.
async fn spawn_app_that_names_its_site() -> SocketAddr {
    let app = Router::new().fallback(|headers: axum::http::HeaderMap| async move {
        let field = |name: &str| {
            let values: Vec<_> = headers.get_all(name).iter().map(|v| v.to_str().expect("text")).collect();
            if values.is_empty() { "-".to_owned() } else { values.join("+") }
        };
        format!("host={} forwarded={} proto={};", field("host"), field("x-forwarded-host"), field("x-forwarded-proto"))
    });
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = upstream.local_addr().expect("up addr");
    tokio::spawn(async move { let _ = axum::serve(upstream, app).await; });
    addr
}

/// Sends one request with these header lines and returns the site that the app named.
async fn ask_for_site<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: S, headers: &str) -> String {
    let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
    stream.write_all(request.as_bytes()).await.expect("send");
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        while !answer.ends_with(b";") && stream.read_buf(&mut answer).await.is_ok_and(|n| n > 0) {}
    });
    read.await.expect("answer");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    answer.rfind("host=").map_or(answer.clone(), |at| answer[at..].trim_end_matches(';').to_owned())
}

/// The app must learn which of its sites the visitor asked for, and that the visit is over HTTPS.
#[tokio::test]
async fn test_inline_upstream_learns_the_visitors_host_and_scheme() {
    let up_addr = spawn_app_that_names_its_site().await;
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca, _) = generate_ca_and_leaf(dir.path(), "host", "host.test");
    let mut policy = inline_policy(&format!("http://{up_addr}"));
    policy.trusted_proxies = Vec::new();
    policy.http.tls_cert_path = Some(cert);
    policy.http.tls_key_path = Some(key);
    policy.http.enable_http3 = true;
    policy.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let server = bind_haldir(policy);
    let (addr, h3_addr) = (server.local_addr(), server.http3_addr().expect("http3 bound"));
    let (_tx, rx) = watch::channel(false);
    tokio::spawn(async move { let _ = server.serve(rx).await; });
    let tls = async |alpn: &[u8]| {
        let connector = TlsConnector::from(Arc::new(build_rustls_client(&[&ca], &[alpn])));
        let tcp = TcpStream::connect(addr).await.expect("connect");
        connector.connect(ServerName::try_from("127.0.0.1").expect("name"), tcp).await.expect("tls")
    };

    let shop_b = format!("host={up_addr} forwarded=shop-b.example proto=https");
    let plain = "Host: shop-b.example\r\nConnection: close\r\n";
    let forged = "Host: shop-b.example\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n";
    let upgrade = "Host: shop-b.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for headers in [plain, forged, upgrade] {
        assert_eq!(ask_for_site(tls(b"http/1.1").await, headers).await, shop_b, "{headers}");
    }

    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls(b"h2").await))
        .await
        .expect("h2 handshake");
    tokio::spawn(conn);
    let req = Request::get("https://shop-b.example/").body(axum::body::Body::empty()).expect("h2 req");
    let answer = axum::body::Body::new(sender.send_request(req).await.expect("h2 answer").into_body());
    assert_eq!(axum::body::to_bytes(answer, 1024).await.expect("body"), format!("{shop_b};"), "HTTP/2");

    let (_, answer, _) = send_h3_get(h3_addr, &[&ca], "/").await.expect("h3 answer");
    assert_eq!(answer, format!("host={up_addr} forwarded=127.0.0.1:{} proto=https;", h3_addr.port()), "HTTP/3");
}

/// Without TLS of its own, Haldir does not know the scheme. A trusted proxy knows both and is believed.
/// `Host` is the address of the app, unless `preserve_host` is on.
#[tokio::test]
async fn test_inline_upstream_gets_the_host_that_the_configuration_asks_for() {
    let up_addr = spawn_app_that_names_its_site().await;
    let site = "Host: shop-b.example:8443\r\nConnection: close\r\n";
    let from_proxy = "Host: shop-b.example:8443\r\nX-Forwarded-Host: shop-c.example\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n";
    let upgrade = "Host: shop-b.example:8443\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for preserve_host in [false, true] {
        let host = if preserve_host { "shop-b.example:8443".to_owned() } else { up_addr.to_string() };
        for trusted in [false, true] {
            let mut policy = inline_policy(&format!("http://{up_addr}"));
            policy.trusted_proxies = if trusted { vec!["127.0.0.0/8".parse().expect("cidr")] } else { Vec::new() };
            policy.http.preserve_host = preserve_host;
            let server = bind_haldir(policy);
            let addr = server.local_addr();
            let (_tx, rx) = watch::channel(false);
            tokio::spawn(async move { let _ = server.serve(rx).await; });
            let ask = async |headers: &str| ask_for_site(TcpStream::connect(addr).await.expect("connect"), headers).await;

            let own = if trusted { "-" } else { "shop-b.example:8443" };
            assert_eq!(ask(site).await, format!("host={host} forwarded={own} proto=-"), "trusted={trusted}");
            assert_eq!(ask(upgrade).await, format!("host={host} forwarded={own} proto=-"), "trusted={trusted}");
            let (named, proto) = if trusted { ("shop-c.example", "https") } else { (own, "-") };
            assert_eq!(ask(from_proxy).await, format!("host={host} forwarded={named} proto={proto}"), "trusted={trusted}");
            if !trusted {
                // Not a host: the app is not told one.
                let odd = ask("Host: user@shop-b.example\r\nConnection: close\r\n").await;
                assert_eq!(odd, format!("host={up_addr} forwarded=- proto=-"));
            }
        }
    }
}

/// Sends a WebSocket upgrade request and returns the connection with the response head and what came with it.
async fn send_upgrade(proxy: SocketAddr, path: &str, connection: &str) -> (TcpStream, String) {
    let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {proxy}\r\nUpgrade: websocket\r\nConnection: {connection}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.expect("write upgrade");
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut buf = [0u8; 4096];
        let n = client.read(&mut buf).await.expect("read upgrade answer");
        assert!(n > 0, "connection closed before the answer: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    (client, String::from_utf8_lossy(&got).into_owned())
}

#[tokio::test]
async fn test_inline_websocket_reaches_an_ipv6_literal_upstream() {
    let (up_addr, up_task) = spawn_raw_upstream("[::1]:0", |_| {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n".to_owned()
    })
    .await;
    let server = bind_haldir(inline_policy(&format!("http://{up_addr}")));
    let proxy = server.local_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let (mut client, head) = send_upgrade(proxy, "/ws", "Upgrade").await;
    assert!(head.starts_with("HTTP/1.1 101 "), "upgrade to an IPv6 literal failed: {head}");
    client.write_all(b"ping").await.expect("write tunnel payload");
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).await.expect("read echoed bytes");
    assert_eq!(&echoed, b"ping");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("set-cookie: a=1\r\n") && lower.contains("set-cookie: b=2\r\n"), "lost cookies: {head}");

    let _ = tx.send(true);
    up_task.abort();
}

/// An upstream may answer an upgrade like any other request; the client needs that whole answer.
#[tokio::test]
async fn test_inline_websocket_refusal_keeps_the_upstream_headers_and_body() {
    let (up_addr, up_task) = spawn_raw_upstream("127.0.0.1:0", |path| match path {
        "/login" => "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 4\r\n\r\nnope".to_owned(),
        "/moved" => "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n".to_owned(),
        _ => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n",
            format!("10000\r\n{}\r\n", "w".repeat(0x10000)).repeat(8)
        ),
    })
    .await;
    let server = bind_haldir(inline_policy(&format!("http://{up_addr}")));
    let proxy = server.local_addr();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    let ask = |path: &'static str| async move {
        let (mut client, mut got) = send_upgrade(proxy, path, "Upgrade, close").await;
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut got))
            .await
            .expect("answer in time")
            .expect("read answer");
        got
    };

    let refused = ask("/login").await;
    assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
    assert!(refused.to_ascii_lowercase().contains("www-authenticate: bearer\r\n"), "lost the challenge: {refused}");
    assert!(refused.ends_with("\r\n\r\nnope"), "lost the body: {refused}");
    let moved = ask("/moved").await;
    assert!(moved.starts_with("HTTP/1.1 302 "), "{moved}");
    assert!(moved.to_ascii_lowercase().contains("location: /elsewhere\r\n"), "lost the target: {moved}");
    let page = ask("/page").await;
    assert!(page.starts_with("HTTP/1.1 200 "));
    assert_eq!(page.matches('w').count(), 8 * 0x10000, "lost part of the body");

    let _ = tx.send(true);
    up_task.abort();
}

fn reload_policy(upstream: SocketAddr) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream}"));
    cfg.http.inject_web_canaries = false;
    cfg
}

fn bind_with_policy(cfg: HaldirConfig) -> HaldirHttpServer {
    HaldirHttpServer::bind(
        HttpServerConfig::new(cfg).with_peer_secret(Some(b"reload-peer-secret".to_vec())),
        HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(test_engine()),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: NODE_SECRET,
            metrics_renderer: None,
        },
    )
    .expect("bind")
}

fn test_engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())
}

async fn start_upstream() -> SocketAddr {
    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "upstream-ok") }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// A TLS listener started without HTTP/2 must not advertise `h2` after a reload: every client that
/// negotiates it would then talk HTTP/2 to an HTTP/1-only connection handler.
#[tokio::test]
async fn test_reload_does_not_advertise_h2_on_a_listener_started_without_it() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, ca, _) = generate_ca_and_leaf(dir.path(), "h2", "h2-reload.test");
    let mut cfg = reload_policy(start_upstream().await);
    cfg.http.tls_cert_path = Some(cert);
    cfg.http.tls_key_path = Some(key);
    cfg.http.enable_http2 = false;
    let server = bind_with_policy(cfg.clone());
    let (addr, reload) = (server.local_addr(), server.reload_handle());
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(rx));

    // One connection per request: only a new handshake sees the certificate slot after the reload.
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).expect("ca"))
        .pool_max_idle_per_host(0)
        .build()
        .expect("client");
    let get = || client.get(format!("https://127.0.0.1:{}/", addr.port())).send();
    let before = get().await.expect("before the reload");
    assert_eq!((before.status(), before.version()), (StatusCode::OK, Version::HTTP_11));

    cfg.http.enable_http2 = true;
    let diff = reload.apply(cfg, test_engine(), None).expect("reload");
    let after = get().await.expect("a client offering h2 and http/1.1 must still be served");
    assert_eq!((after.status(), after.version()), (StatusCode::OK, Version::HTTP_11));
    assert_eq!(diff.restart_required, ["http.enable_http2"]);

    let _ = tx.send(true);
    task.await.expect("join").expect("serve");
}

/// The reload answers that TLS needs a restart, so plaintext clients must be served until then.
#[tokio::test]
async fn test_reload_adding_tls_keeps_plaintext_listeners_until_restart() {
    let dir = TempDir::new().expect("tempdir");
    let (cert, key, _, _) = generate_ca_and_leaf(dir.path(), "add", "add-tls.test");
    let mut cfg = reload_policy(start_upstream().await);
    cfg.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.enforce.peer_secret_env = Some("HALDIR_TEST_PEER_SECRET".to_owned());
    let server = bind_with_policy(cfg.clone());
    let (addr, peer_addr) = (server.local_addr(), server.peer_addr().expect("peer listener"));
    let reload = server.reload_handle();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(rx));

    cfg.http.tls_cert_path = Some(cert.clone());
    cfg.http.tls_key_path = Some(key.clone());
    cfg.http.peer_tls_cert_path = Some(cert);
    cfg.http.peer_tls_key_path = Some(key);
    let urls = [format!("http://{addr}/"), format!("http://{peer_addr}/healthz")];
    let plaintext = async |when: &str| {
        for url in &urls {
            let resp = reqwest::get(url).await.unwrap_or_else(|e| panic!("{url} {when} the reload: {e}"));
            assert_eq!(resp.status(), StatusCode::OK, "{url} {when} the reload");
        }
    };
    plaintext("before").await;
    let diff = reload.apply(cfg.clone(), test_engine(), None).expect("reload");
    assert_eq!(diff.restart_required, ["http.tls_enabled", "http.peer_tls_enabled"]);
    plaintext("after").await;

    // A certificate that cannot be used at the restart is still reported by the reload.
    let broken = dir.path().join("broken.crt");
    std::fs::write(&broken, "NOT A PEM CERT").expect("write broken cert");
    cfg.http.tls_cert_path = Some(broken.to_string_lossy().into_owned());
    assert!(reload.apply(cfg, test_engine(), None).is_err(), "a corrupt certificate must fail the reload");

    let _ = tx.send(true);
    task.await.expect("join").expect("serve");
}

/// Turning HTTP/3 off waits for the restart, so until then the QUIC listener needs renewed certificates.
#[tokio::test]
async fn test_reload_renews_the_http3_certificate_while_turning_http3_off_waits_for_a_restart() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_a, key_a, ca_a, leaf_a) = generate_ca_and_leaf(dir.path(), "h3a", "h3-a.test");
    let (cert_b, key_b, ca_b, leaf_b) = generate_ca_and_leaf(dir.path(), "h3b", "h3-b.test");
    let mut cfg = reload_policy(start_upstream().await);
    cfg.http.tls_cert_path = Some(cert_a);
    cfg.http.tls_key_path = Some(key_a);
    cfg.http.enable_http3 = true;
    cfg.http.http3_listen_addr = Some("127.0.0.1:0".to_owned());
    let server = bind_with_policy(cfg.clone());
    let (h3_addr, reload) = (server.http3_addr().expect("http3 bound"), server.reload_handle());
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(rx));
    let (_, _, before) = send_h3_get(h3_addr, &[&ca_a], "/").await.expect("before the reload");
    assert_eq!(before, leaf_a);

    cfg.http.tls_cert_path = Some(cert_b);
    cfg.http.tls_key_path = Some(key_b);
    cfg.http.enable_http3 = false;
    let diff = reload.apply(cfg, test_engine(), None).expect("reload");
    assert_eq!(diff.restart_required, ["http.http3"]);
    let (status, _, after) = send_h3_get(h3_addr, &[&ca_a, &ca_b], "/").await.expect("still served");
    assert_eq!((status, after == leaf_b), (StatusCode::OK, true), "HTTP/3 must not keep the old certificate");

    let _ = tx.send(true);
    task.await.expect("join").expect("serve");
}

/// `restart_required` compares with what the listeners were started with, not with the last reload.
#[tokio::test]
async fn test_restart_required_names_startup_only_settings_until_restarted_or_reverted() {
    let started = reload_policy(start_upstream().await);
    let reload = bind_with_policy(started.clone()).reload_handle();
    let mut changed = started.clone();
    changed.http.max_connections_per_ip = 8;
    changed.http.enable_http2 = !started.http.enable_http2;
    for attempt in 1..=2 {
        let diff = reload.apply(changed.clone(), test_engine(), None).expect("reload");
        assert_eq!(
            diff.restart_required,
            ["http.max_connections_per_ip", "http.enable_http2"],
            "reload {attempt} of the same file"
        );
    }
    let reverted = reload.apply(started, test_engine(), None).expect("reload");
    assert!(!reverted.requires_restart(), "nothing is pending any more: {:?}", reverted.restart_required);
}

#[tokio::test]
async fn test_inline_websocket_passthrough_and_pre_upgrade_waf_block() {
    // Raw loopback WebSocket echo server responding 101 Switching Protocols then echoing bytes.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws upstream");
    let ws_addr = ws_listener.local_addr().expect("ws addr");
    let ws_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = vec![0u8; 4096];
                let n = sock.read(&mut hdr).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                if sock.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 256];
                if let Ok(read) = sock.read(&mut buf).await && read > 0 {
                    let _ = sock.write_all(&buf[..read]).await;
                }
            });
        }
    });

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{ws_addr}"));
    cfg.http.enable_websocket = true;
    cfg.http.inject_web_canaries = false;
    cfg.waf.enabled = true;
    cfg.waf.mode = haldir_core::WafMode::Block;

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(cfg),
        HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: NODE_SECRET,
            metrics_renderer: None,
        },
    )
    .expect("bind ws proxy");
    let proxy_addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    // 1. Clean WebSocket upgrade succeeds (101) and tunnels bidirectional bytes!
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let upgrade_req = format!(
        "GET /ws/chat HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        proxy_addr.port()
    );
    client.write_all(upgrade_req.as_bytes()).await.expect("write upgrade");
    let mut resp_buf = vec![0u8; 1024];
    let n = client.read(&mut resp_buf).await.expect("read 101");
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 101 "), "expected 101 Switching Protocols, got: {resp_str:?}");

    client.write_all(b"ping-over-ws-tunnel").await.expect("write tunnel payload");
    let mut echoed = [0u8; 19];
    client.read_exact(&mut echoed).await.expect("read echoed bytes");
    assert_eq!(&echoed, b"ping-over-ws-tunnel");
    drop(client);

    // 2. Malicious WebSocket upgrade carrying SQLi in query is blocked BEFORE reaching upstream!
    let mut evil = TcpStream::connect(proxy_addr).await.expect("connect evil ws");
    let evil_req = format!(
        "GET /ws/chat?room=1%27%20OR%20%271%27=%271 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        proxy_addr.port()
    );
    evil.write_all(evil_req.as_bytes()).await.expect("write evil upgrade");
    let mut evil_buf = vec![0u8; 1024];
    let en = evil.read(&mut evil_buf).await.expect("read blocked resp");
    let evil_str = String::from_utf8_lossy(&evil_buf[..en]);
    assert!(
        evil_str.starts_with("HTTP/1.1 403 "),
        "WAF must block malicious WebSocket upgrade before tunneling, got: {evil_str:?}"
    );

    let _ = tx.send(true);
    let _ = srv_task.await;
    ws_task.abort();
}

#[tokio::test]
async fn test_http_deception_llm_wiring_sqlite_accounting_and_zero_llm_fallback() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("llm-http.db")).expect("sqlite");
    let fail_llm = Arc::new(AtomicBool::new(false));

    let llm_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|State(fail): State<Arc<AtomicBool>>| async move {
                if fail.load(Ordering::Relaxed) {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "upstream down").into_response();
                }
                let inner = serde_json::json!({
                    "body": "<html><body><h1>Internal Billing Console</h1><p>llm-decoy-page-ok</p></body></html>"
                })
                .to_string();
                let payload = serde_json::json!({
                    "choices": [{
                        "message": {
                            "content": inner
                        }
                    }]
                });
                (StatusCode::OK, axum::Json(payload)).into_response()
            }),
        )
        .with_state(Arc::clone(&fail_llm));
    use axum::response::IntoResponse;

    let llm_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind llm");
    let llm_addr = llm_listener.local_addr().expect("llm addr");
    let llm_task = tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_app).await;
    });

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.llm.enabled = true;
    cfg.llm.tier1_endpoint = Some(format!("http://{llm_addr}/v1/chat/completions"));
    cfg.llm.tier1_model = Some("test-local-model".to_owned());

    let llm_client = Arc::new(
        OpenAiCompatLlm::new(LlmBackendConfig {
            tier1: Some(TierEndpointConfig {
                endpoint: format!("http://{llm_addr}/v1/chat/completions"),
                model: "test-local-model".to_owned(),
                api_key: None,
                timeout: Duration::from_secs(3),
            }),
            tier2: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        })
        .expect("llm client"),
    );

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let tarpit_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ttl_secs: 600,
        },
        None,
        1,
        now_ms(),
        600,
    );
    ban_table.apply(&tarpit_cmd, now_ms());

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(cfg),
        HttpDeps {
            ban_table,
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())),
            store: Some(store.clone()),
            llm: Some(llm_client),
            ingest_secret: None,
            node_secret: NODE_SECRET,
            metrics_renderer: None,
        },
    )
    .expect("bind standalone");
    let http_addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let client = reqwest::Client::new();
    // 1. Tarpitted actor gets sanitized LLM deception page + durable SQLite llm_calls count!
    let r1 = client
        .get(format!("http://{http_addr}/internal/ledger"))
        .send()
        .await
        .expect("tarpit llm get");
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers()["cache-control"], "no-store", "not in place of a page of the site");
    let b1 = r1.text().await.expect("b1");
    assert!(b1.contains("llm-decoy-page-ok"), "expected LLM HTTP deception page, got: {b1}");
    let counts = store.count_rows_async().await.expect("counts");
    assert!(counts.llm_calls >= 1, "expected recorded llm_calls >= 1, got {}", counts.llm_calls);

    // 2. When LLM backend fails with 500, Haldir seamlessly falls back to Zero-LLM maze!
    fail_llm.store(true, Ordering::Relaxed);
    let r2 = client
        .get(format!("http://{http_addr}/internal/fallback"))
        .send()
        .await
        .expect("tarpit fallback get");
    assert_eq!(r2.status(), StatusCode::OK);
    let b2 = r2.text().await.expect("b2");
    assert!(!b2.contains("llm-decoy-page-ok"));
    assert!(b2.contains("<html"), "expected Zero-LLM HTML maze fallback, got: {b2}");

    let _ = tx.send(true);
    let _ = srv_task.await;
    llm_task.abort();
    store.close_async().await.expect("close sqlite");
}

/// Refused for their many headers, but the client has no room for the answers: each request stayed in memory until then, and
/// 1,000 of them took 260 MiB.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_http3_keeps_nothing_of_a_request_that_it_refuses() {
    const HEADERS: usize = 1_700;
    const CONNECTIONS: usize = 10;
    let in_use = || {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:")).expect("line");
        line.trim().trim_end_matches(" kB").parse::<usize>().expect("number") / 1024
    };
    let (addr, ca, _up) = spawn_h3_proxy(Router::new(), 64, Duration::from_secs(2)).await;
    let varint = |n: usize| ((n as u32) | 0x8000_0000).to_be_bytes().to_vec();
    let sign = |n: usize| b"abcdefghijklmnopqrstuvwxyz0123456789"[n % 36];
    let mut fields = vec![0, 0, 0xD1, 0xD7, 0xC1, 0x50, 4, b's', b'h', b'o', b'p'];
    for n in 0..HEADERS { fields.extend([0x23, sign(n / 1296), sign(n / 36), sign(n), 0]); }
    let request = [vec![1], varint(fields.len()), fields].concat();
    let before = in_use();
    let mut held = Vec::new();
    for _ in 0..CONNECTIONS {
        let mut transport = quinn::TransportConfig::default();
        transport.receive_window(64_u32.into());
        let (endpoint, conn) = connect_quic(addr, &[ca.as_slice()], transport).await.expect("quic");
        let mut control = conn.open_uni().await.expect("control");
        control.write_all(&[0, 4, 0]).await.expect("settings");
        let mut streams = Vec::new();
        for _ in 0..100 {
            let (mut send, recv) = conn.open_bi().await.expect("stream");
            // One for which there is no room may be refused before all of it is sent, and could be sent again.
            match send.write_all(&request).await {
                Ok(()) => send.finish().expect("finish"),
                Err(err) => assert_eq!(err, quinn::WriteError::Stopped(0x10B_u32.into())),
            }
            streams.push((send, recv));
        }
        held.push((endpoint, conn, control, streams));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    // Other tests of this process may give memory back meanwhile. `http3_heads_real` measures it in a process of its own.
    let more = in_use().saturating_sub(before);
    println!("{more} MiB");
    assert!(held.iter().all(|(_, conn, ..)| conn.close_reason().is_none()), "still open");
    assert!(more < 100, "{more} MiB for {} refused requests", CONNECTIONS * 100);
}
