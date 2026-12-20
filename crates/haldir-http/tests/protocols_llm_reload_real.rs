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
use bytes::Buf;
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
    let mut tls = build_rustls_client(ca_pems, &[b"h3"]);
    tls.enable_early_data = false;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("quic tls: {e}"))?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("bind"))
        .map_err(|e| format!("endpoint: {e}"))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));

    let conn = endpoint
        .connect(addr, "127.0.0.1")
        .map_err(|e| format!("connect: {e}"))?
        .await
        .map_err(|e| format!("handshake: {e}"))?;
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
