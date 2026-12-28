use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpError, HttpServerConfig};
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x7A; 32];
const INGEST_SECRET: &[u8] = b"haldir-test-ingest-secret-key-02";

fn generate_self_signed_cert(dir: &Path, stem: &str) -> (String, String, Vec<u8>) {
    let ca_key = dir.join(format!("{stem}-ca.key"));
    let ca_cert = dir.join(format!("{stem}-ca.crt"));
    let ca_out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Haldir Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
        ])
        .arg(&ca_key)
        .arg("-out")
        .arg(&ca_cert)
        .output()
        .expect("execute openssl to generate ephemeral test CA");
    assert!(
        ca_out.status.success(),
        "openssl CA generation failed: {}",
        String::from_utf8_lossy(&ca_out.stderr)
    );

    let csr_path = dir.join(format!("{stem}.csr"));
    let ext_path = dir.join(format!("{stem}.ext"));
    let cert_path = dir.join(format!("{stem}.crt"));
    let key_path = dir.join(format!("{stem}.key"));
    std::fs::write(
        &ext_path,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .expect("write leaf extfile");

    let csr_out = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
        ])
        .arg(&key_path)
        .arg("-out")
        .arg(&csr_path)
        .output()
        .expect("execute openssl to generate leaf CSR");
    assert!(
        csr_out.status.success(),
        "openssl CSR generation failed: {}",
        String::from_utf8_lossy(&csr_out.stderr)
    );

    let sign_out = Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr_path)
        .arg("-CA")
        .arg(&ca_cert)
        .arg("-CAkey")
        .arg(&ca_key)
        .args(["-CAcreateserial", "-days", "1", "-extfile"])
        .arg(&ext_path)
        .arg("-out")
        .arg(&cert_path)
        .output()
        .expect("execute openssl to sign leaf cert");
    assert!(
        sign_out.status.success(),
        "openssl leaf signing failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let ca_pem = std::fs::read(&ca_cert).expect("read generated CA PEM");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
        ca_pem,
    )
}

fn test_deps(ingest_secret: Option<Vec<u8>>) -> HttpDeps {
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(engine),
        store: None,
        llm: None,
        ingest_secret,
        node_secret: NODE_SECRET,
        metrics_renderer: Some(Arc::new(|| "# HELP test_metric ok\ntest_metric 1\n".to_owned())),
    }
}

fn base_policy(mode: DeploymentMode) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("parse cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 16;
    cfg.http.tarpit_permits = 8;
    cfg
}

async fn spawn_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream local_addr");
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

fn build_tls_connector(cert_pem: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for entry in CertificateDer::pem_slice_iter(cert_pem) {
        let cert = entry.expect("parse test cert DER");
        roots.add(cert).expect("add test root cert");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(client_cfg))
}

fn build_proxy_v2_ipv4_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(28);
    buf.extend_from_slice(&[
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ]);
    buf.push(0x21);
    buf.push(0x11);
    buf.extend_from_slice(&12u16.to_be_bytes());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf
}

#[tokio::test]
async fn test_native_pq_tls13_https_and_x25519mlkem768_negotiation() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_path, key_path, cert_pem) = generate_self_signed_cert(dir.path(), "server");

    let upstream_app = Router::new().route(
        "/api/health",
        get(|| async { (StatusCode::OK, "real-upstream-ok") }),
    );
    let (upstream_addr, upstream_tx) = spawn_upstream(upstream_app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.tls_cert_path = Some(cert_path);
    policy.http.tls_key_path = Some(key_path);

    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), test_deps(None))
        .expect("bind TLS server");
    let https_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    // 1. Real reqwest HTTPS client trusting the ephemeral CA succeeds end-to-end.
    let ca_cert = reqwest::Certificate::from_pem(&cert_pem).expect("reqwest cert");
    let client = reqwest::Client::builder()
        .tls_certs_only([ca_cert])
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build reqwest TLS client");
    let resp = client
        .get(format!("https://{https_addr}/api/health"))
        .send()
        .await
        .expect("HTTPS GET");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.text().await.expect("body"), "real-upstream-ok");

    // 2. Verify negotiated TLS version is TLS 1.3 and key exchange is hybrid PQ X25519MLKEM768.
    let tcp = TcpStream::connect(https_addr).await.expect("tcp connect");
    let connector = build_tls_connector(&cert_pem);
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake");
    {
        let conn = tls.get_ref().1;
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
    }
    tls.write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTP over TLS");
    let mut raw_resp = String::new();
    tls.read_to_string(&mut raw_resp)
        .await
        .expect("read HTTP over TLS");
    assert!(raw_resp.contains("200 OK"), "got: {raw_resp}");
    assert!(raw_resp.contains("real-upstream-ok"), "got: {raw_resp}");

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_proxy_v2_precedes_tls13_handshake_on_wire() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_path, key_path, cert_pem) = generate_self_signed_cert(dir.path(), "pv2");

    let upstream_app = Router::new().route(
        "/echo-ip",
        get(|headers: HeaderMap| async move {
            let xff = headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            (StatusCode::OK, xff)
        }),
    );
    let (upstream_addr, upstream_tx) = spawn_upstream(upstream_app).await;

    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.http.proxy_protocol_v2 = true;
    policy.http.tls_cert_path = Some(cert_path);
    policy.http.tls_key_path = Some(key_path);

    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), test_deps(None))
        .expect("bind PROXY v2 + TLS server");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let mut tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let pv2 = build_proxy_v2_ipv4_header(
        Ipv4Addr::new(203, 0, 113, 42),
        Ipv4Addr::LOCALHOST,
        54321,
        8443,
    );
    tcp.write_all(&pv2).await.expect("write PROXY v2 preamble");

    let connector = build_tls_connector(&cert_pem);
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake after PROXY v2");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    tls.write_all(
        b"GET /echo-ip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Real-IP: 198.51.100.77\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write request");
    let mut resp = String::new();
    tls.read_to_string(&mut resp).await.expect("read response");
    assert!(resp.contains("200 OK"), "got: {resp}");
    assert!(resp.contains("203.0.113.42"), "got: {resp}");
    assert!(!resp.contains("198.51.100.77"), "X-Real-IP leaked: {resp}");

    let _ = shutdown_tx.send(true);
    let _ = upstream_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn test_tls_handshake_timeout_releases_connection_permit() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_path, key_path, cert_pem) = generate_self_signed_cert(dir.path(), "timeout");

    let mut policy = base_policy(DeploymentMode::Standalone);
    policy.http.tls_cert_path = Some(cert_path);
    policy.http.tls_key_path = Some(key_path);

    let mut cfg = HttpServerConfig::new(policy);
    cfg.tls_handshake_timeout = Duration::from_millis(150);
    cfg.max_connections = Some(1);

    let server = HaldirHttpServer::bind(cfg, test_deps(None)).expect("bind TLS server");
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    // Open the sole TCP slot and stall before sending a TLS ClientHello.
    let mut stalled = TcpStream::connect(addr).await.expect("stalled connect");
    let mut buf = [0u8; 32];
    let res = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut buf))
        .await
        .expect("TLS handshake timeout must close stalled peer promptly");
    assert!(matches!(res, Ok(0) | Err(_)), "expected EOF/reset, got {res:?}");
    drop(stalled);

    // Slot is free: a real HTTPS client completes successfully.
    let ca_cert = reqwest::Certificate::from_pem(&cert_pem).expect("reqwest cert");
    let client = reqwest::Client::builder()
        .tls_certs_only([ca_cert])
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build reqwest client");
    let resp = client
        .get(format!("https://{addr}/"))
        .send()
        .await
        .expect("HTTPS GET after timeout");
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

#[test]
fn test_invalid_tls_cert_and_key_fail_closed_at_bind() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_a, key_a, _) = generate_self_signed_cert(dir.path(), "pair_a");
    let (_cert_b, key_b, _) = generate_self_signed_cert(dir.path(), "pair_b");
    let bad_pem = dir.path().join("bad.pem");
    std::fs::write(&bad_pem, "not a valid pem").expect("write bad pem");
    let bad_pem_str = bad_pem.to_string_lossy().into_owned();
    let missing = dir.path().join("missing.pem").to_string_lossy().into_owned();

    let cases = [
        ("missing cert", missing.clone(), key_a.clone()),
        ("missing key", cert_a.clone(), missing),
        ("invalid cert pem", bad_pem_str.clone(), key_a.clone()),
        ("invalid key pem", cert_a.clone(), bad_pem_str),
        ("mismatched cert/key", cert_a, key_b),
    ];

    for (label, cert_path, key_path) in cases {
        let mut policy = base_policy(DeploymentMode::Standalone);
        policy.http.tls_cert_path = Some(cert_path);
        policy.http.tls_key_path = Some(key_path);
        let err = match HaldirHttpServer::bind(HttpServerConfig::new(policy), test_deps(None)) {
            Ok(_) => panic!("expected bind failure for {label}"),
            Err(err) => err,
        };
        assert!(
            matches!(err, HttpError::TlsConfig(_)),
            "expected HttpError::TlsConfig for {label}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn test_check_listen_addr_strictly_isolates_data_plane_and_control_plane() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy),
        test_deps(Some(INGEST_SECRET.to_vec())),
    )
    .expect("bind split-plane server");
    let main_addr = server.local_addr();
    let admin_addr = server.admin_addr();
    let check_addr = server.check_addr().expect("check_addr must be Some");
    assert_ne!(check_addr, admin_addr);
    assert_ne!(check_addr, main_addr);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();

    // Data-plane check listener serves ONLY /_haldir/check*.
    let check_ok = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.5")
        .header("X-Forwarded-Uri", "/api/v1/items")
        .send()
        .await
        .expect("check GET");
    assert_eq!(check_ok.status(), StatusCode::OK);
    assert_eq!(check_ok.headers().get("x-haldir-decision").expect("header"), "allow");

    let check_metrics = client
        .get(format!("http://{check_addr}/metrics"))
        .send()
        .await
        .expect("check /metrics");
    assert_eq!(check_metrics.status(), StatusCode::NOT_FOUND);

    let check_ingest = client
        .post(format!("http://{check_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("check /_haldir/ingest/canary-trip");
    assert_eq!(check_ingest.status(), StatusCode::NOT_FOUND);

    // Control-plane admin listener serves ONLY /metrics and /_haldir/ingest/canary-trip.
    let admin_metrics = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .expect("admin /metrics");
    assert_eq!(admin_metrics.status(), StatusCode::OK);
    assert!(admin_metrics.text().await.expect("metrics body").contains("test_metric 1"));

    let admin_ingest = client
        .post(format!("http://{admin_addr}/_haldir/ingest/canary-trip"))
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("admin /_haldir/ingest/canary-trip");
    assert_eq!(admin_ingest.status(), StatusCode::UNAUTHORIZED);

    for path in ["/_haldir/check", "/_haldir/check/", "/_haldir/check/foo"] {
        let resp = client
            .get(format!("http://{admin_addr}{path}"))
            .send()
            .await
            .expect("admin check probe");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "admin must not serve {path}");
    }

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("serve");
}

/// Each worker of nginx keeps connections for later. They cost little, and no visitor can open one, so the memory limit
/// of the service does not lower their number.
#[tokio::test]
async fn a_small_memory_limit_leaves_the_front_proxy_its_connections() {
    let mut policy = base_policy(DeploymentMode::ForwardAuth);
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    (policy.http.inline_proxy_permits, policy.http.tarpit_permits) = (1024, 1);
    let cfg = HttpServerConfig::new(policy).with_memory_limit(Some(64 << 20));
    let server = HaldirHttpServer::bind(cfg, test_deps(None)).expect("bind");
    let check_addr = server.check_addr().expect("check address");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let mut kept = Vec::new();
    for n in 0..150 {
        let ask = async {
            let mut conn = TcpStream::connect(check_addr).await?;
            conn.write_all(b"GET /_haldir/check HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Uri: /\r\n\r\n").await?;
            let mut head = [0u8; 12];
            conn.read_exact(&mut head).await?;
            assert_eq!(&head, b"HTTP/1.1 200");
            Ok::<_, std::io::Error>(conn)
        };
        kept.push(tokio::time::timeout(Duration::from_secs(1), ask).await.unwrap_or_else(|_| panic!("no answer on connection {n}")).expect("answer"));
    }
    drop(kept);
    shutdown_tx.send(true).expect("stop");
    serve_task.await.expect("join").expect("serve");
}

/// The server remembered 256 sessions, two for each connection. With more visitors than 128, whoever came back needed a
/// whole handshake again, with the signature that costs most.
#[tokio::test]
async fn every_visitor_who_comes_back_resumes_its_tls_session() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_path, key_path, cert_pem) = generate_self_signed_cert(dir.path(), "resume");
    let (upstream_addr, upstream_tx) = spawn_upstream(Router::new().route("/", get(|| async { "ok" }))).await;
    let mut policy = base_policy(DeploymentMode::Inline);
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    (policy.http.tls_cert_path, policy.http.tls_key_path) = (Some(cert_path), Some(key_path));
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), test_deps(None)).expect("bind TLS server");
    let site = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let visitors: Vec<_> = (0..200).map(|_| build_tls_connector(&cert_pem)).collect();
    for expected in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let mut others = 0;
        for visitor in &visitors {
            let tcp = TcpStream::connect(site).await.expect("connect");
            let mut tls = visitor.connect(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()), tcp).await.expect("handshake");
            others += usize::from(tls.get_ref().1.handshake_kind() != Some(expected));
            tls.write_all(b"GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n").await.expect("ask");
            let mut answer = String::new();
            tls.read_to_string(&mut answer).await.expect("answer");
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        }
        assert_eq!(others, 0, "not {expected:?}");
    }
    let _ = (shutdown_tx.send(true), upstream_tx.send(true));
    serve_task.await.expect("join").expect("serve");
}
