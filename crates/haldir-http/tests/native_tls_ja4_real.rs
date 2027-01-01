use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use haldir_core::{
    ActorKey, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, parse_tls_client_hello_ja4,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

fn generate_ca_and_leaf_localhost(dir: &std::path::Path) -> (String, String, Vec<u8>) {
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let ca_out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=Haldir-Test-CA",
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

    let csr = dir.join("server.csr");
    let ext = dir.join("server.ext");
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    std::fs::write(
        &ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .expect("write ext");

    let csr_out = Command::new("openssl")
        .args([
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost", "-keyout",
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
    (cert.to_string_lossy().into_owned(), key.to_string_lossy().into_owned(), ca_pem)
}

fn build_tls_client(ca_pem: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_pem).expect("parse pem")).expect("add ca");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn native_inline_tls_extracts_real_client_hello_ja4_into_session_actor() {
    let dir = TempDir::new().expect("tempdir");
    let (cert_path, key_path, ca_pem) = generate_ca_and_leaf_localhost(dir.path());
    let connector = build_tls_client(&ca_pem);

    // 1. Capture exact ClientHello bytes emitted by our PQ-TLS 1.3 rustls client.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind probe");
    let probe_addr = probe_listener.local_addr().expect("probe addr");
    let probe_task = tokio::spawn(async move {
        let (stream, _) = probe_listener.accept().await.expect("accept probe");
        let mut buf = [0u8; 4096];
        let n = stream.peek(&mut buf).await.expect("peek");
        parse_tls_client_hello_ja4(&buf[..n]).expect("PQ-TLS 1.3 ClientHello JA4")
    });
    let probe_tcp = TcpStream::connect(probe_addr).await.expect("connect probe");
    let _ = connector.connect(ServerName::try_from("localhost").expect("sni"), probe_tcp).await;
    let expected_ja4_bytes = probe_task.await.expect("probe ja4");
    let expected_ja4 = std::str::from_utf8(&expected_ja4_bytes).expect("ascii ja4");
    assert!(expected_ja4.starts_with("t13d") && expected_ja4.contains("h1_"), "unexpected JA4: {expected_ja4}");

    // 2. Start real loopback upstream + Haldir inline PQ-TLS 1.3 server (no X-JA4 header).
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = up_listener.local_addr().expect("up addr");
    let up_handle = tokio::spawn(async move {
        let _ = axum::serve(up_listener, Router::new().route("/", get(|| async { "ok" }))).await;
    });

    let db_path = dir.path().join("ja4.db");
    let store = SqliteStore::open(&db_path).expect("sqlite");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        allowlist_cidrs: Vec::new(),
        trusted_proxies: Vec::new(),
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    cfg.http.tls_cert_path = Some(cert_path);
    cfg.http.tls_key_path = Some(key_path);
    cfg.http.exploit_traps = true;
    cfg.http.inject_web_canaries = false;

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(cfg),
        HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x7a; 32], Vec::new()), Vec::new())),
            store: Some(store.clone()),
            llm: None,
            ingest_secret: None,
            node_secret: [0x11; 32],
            metrics_renderer: None,
        },
    )
    .expect("bind inline TLS");
    let tls_addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move { let _ = server.serve(rx).await; });

    // 3. Send a real PQ-TLS 1.3 HTTP/1.1 request tripping /.env without any X-JA4 header.
    let tcp = TcpStream::connect(tls_addr).await.expect("connect tls");
    let mut tls = connector
        .connect(ServerName::try_from("localhost").expect("sni"), tcp)
        .await
        .expect("tls handshake");
    tls.write_all(b"GET /.env HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ja4-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut resp)).await;

    // Poll SQLite briefly for async audit persistence.
    let mut session_fp = None;
    for _ in 0..40 {
        let audits = store.list_audit_events_async(20).await.expect("audits");
        session_fp = audits.iter().find_map(|ev| match ev.actor {
            ActorKey::Session { ip, fingerprint } if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) => Some(fingerprint),
            _ => None,
        });
        if session_fp.is_some() { break; }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let session_fp = session_fp.expect("expected Session actor recorded for native TLS trap hit");

    // 4. Fingerprint must match exact order-invariant + native JA4 digest (and differ from None-JA4).
    let fp_with_ja4 = haldir_core::compute_http_fingerprint(
        "GET",
        &["Accept", "User-Agent", "Host"], // reversed order proves order-invariance too!
        Some("ja4-probe/1.0"),
        Some(expected_ja4),
    );
    let fp_without_ja4 = haldir_core::compute_http_fingerprint(
        "GET",
        &["Host", "User-Agent", "Accept"],
        Some("ja4-probe/1.0"),
        None,
    );
    assert_eq!(session_fp, fp_with_ja4, "inline TLS session actor must incorporate native JA4");
    assert_ne!(session_fp, fp_without_ja4, "native JA4 must distinguish TLS client from None");

    let _ = tx.send(true);
    let _ = srv_task.await;
    up_handle.abort();
}
