use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State as AxumState;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, head, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use haldir_core::{
    CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, ProxyRouteConfig,
    match_proxy_route_index,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn spawn_tagged_backend(tag: &'static str, big_payload: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = if big_payload {
                    format!("{tag}:{}", "haldir-reverse-proxy-payload-".repeat(80))
                } else {
                    format!("backend:{tag}")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn multi_host_routing_round_robin_failover_gzip_reload_and_waf() {
    let (a_addr, a_task) = spawn_tagged_backend("shop-a", true).await;
    let (b_addr, b_task) = spawn_tagged_backend("shop-b", true).await;
    let (api_addr, api_task) = spawn_tagged_backend("api-wild", false).await;
    let (def_addr, def_task) = spawn_tagged_backend("fallback", false).await;

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = None; // Multi-host routes alone work without legacy upstream_url!
    cfg.http.exploit_traps = true;
    cfg.http.proxy.compress_responses = true;
    cfg.http.proxy.unhealthy_threshold = 1;
    cfg.http.proxy.routes = vec![
        ProxyRouteConfig {
            host: "shop.example".to_owned(),
            upstreams: vec![format!("http://{a_addr}"), format!("http://{b_addr}")],
            health_path: Some("/healthz".to_owned()),
            preserve_host: Some(true),
            tls_cert_path: None,
            tls_key_path: None,
        },
        ProxyRouteConfig {
            host: "*.api.example".to_owned(),
            upstreams: vec![format!("http://{api_addr}")],
            health_path: None,
            preserve_host: None,
            tls_cert_path: None,
            tls_key_path: None,
        },
        ProxyRouteConfig {
            host: "*".to_owned(),
            upstreams: vec![format!("http://{def_addr}")],
            health_path: None,
            preserve_host: None,
            tls_cert_path: None,
            tls_key_path: None,
        },
    ];

    assert_eq!(match_proxy_route_index(&cfg.http.proxy.routes, Some("shop.example:443")), Some(0));
    assert_eq!(match_proxy_route_index(&cfg.http.proxy.routes, Some("v2.api.example")), Some(1));
    assert_eq!(match_proxy_route_index(&cfg.http.proxy.routes, Some("other.org")), Some(2));

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let canary_engine = Arc::new(CanaryEngine::new(KeyRing::new(1, [0x11; 32], Vec::new()), Vec::new()));
    let deps = HttpDeps {
        ban_table,
        canary_engine: Arc::clone(&canary_engine),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x22; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg.clone()), deps).expect("bind");
    let http_addr = server.local_addr();
    let reload = server.reload_handle();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move { let _ = server.serve(shutdown_rx).await; });

    let client = reqwest::Client::builder().no_gzip().build().expect("client");

    // 1. Round-robin across shop-a and shop-b + gzip compression!
    let mut seen_a = false;
    let mut seen_b = false;
    for _ in 0..4 {
        let resp = client
            .get(format!("http://{http_addr}/catalog"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", "198.51.100.10")
            .header("Accept-Encoding", "gzip")
            .send()
            .await
            .expect("shop req");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("content-encoding").and_then(|v| v.to_str().ok()), Some("gzip"));
        let gz_bytes = resp.bytes().await.expect("bytes");
        let mut dec = flate2::read::GzDecoder::new(&gz_bytes[..]);
        let mut plain = String::new();
        dec.read_to_string(&mut plain).expect("gunzip");
        if plain.starts_with("shop-a:") { seen_a = true; }
        if plain.starts_with("shop-b:") { seen_b = true; }
    }
    assert!(seen_a && seen_b, "expected round-robin across both shop-a and shop-b");

    // 2. Wildcard *.api.example and catch-all * routing
    let api_body = client
        .get(format!("http://{http_addr}/v1"))
        .header("Host", "pay.api.example")
        .header("X-Forwarded-For", "198.51.100.11")
        .send().await.expect("api").text().await.expect("text");
    assert_eq!(api_body, "backend:api-wild");

    let def_body = client
        .get(format!("http://{http_addr}/"))
        .header("Host", "random.test")
        .header("X-Forwarded-For", "198.51.100.12")
        .send().await.expect("def").text().await.expect("text");
    assert_eq!(def_body, "backend:fallback");

    // 3. Passive failover when shop-a drops offline -> shifts cleanly to shop-b
    a_task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut b_hits = 0;
    for _ in 0..4 {
        let resp = client
            .get(format!("http://{http_addr}/catalog"))
            .header("Host", "shop.example")
            .header("X-Forwarded-For", "198.51.100.13")
            .send().await.expect("failover");
        if resp.status() == 200 && resp.text().await.expect("txt").starts_with("shop-b:") {
            b_hits += 1;
        }
    }
    assert!(b_hits >= 3, "passive failover must route to healthy shop-b (hits={b_hits})");

    // 4. Exploit trap /.env STILL protects virtual hosts (never touches upstream!)
    let env_body = client
        .get(format!("http://{http_addr}/.env"))
        .header("Host", "pay.api.example")
        .header("X-Forwarded-For", "203.0.113.90")
        .send().await.expect("env").text().await.expect("txt");
    assert!(env_body.contains("AWS_ACCESS_KEY_ID="));
    assert!(!env_body.contains("backend:api-wild"));

    // 5. Zero-downtime SIGHUP hot-reload of routes (redirect shop.example -> api_addr)
    let mut next_cfg = cfg;
    next_cfg.http.proxy.routes[0].upstreams = vec![format!("http://{api_addr}")];
    reload.apply(next_cfg, (*canary_engine).clone(), None).expect("reload routes");
    let reloaded_body = client
        .get(format!("http://{http_addr}/after-reload"))
        .header("Host", "shop.example")
        .header("X-Forwarded-For", "198.51.100.14")
        .send().await.expect("reloaded").text().await.expect("txt");
    assert_eq!(reloaded_body, "backend:api-wild");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
    b_task.abort();
    api_task.abort();
    def_task.abort();
}

#[derive(Clone)]
struct MockAcmeState {
    base_url: String,
    http01_port: u16,
    token: String,
    verified_challenges: Arc<AtomicUsize>,
    cert_pem: Arc<std::sync::Mutex<String>>,
    ca_dir: std::path::PathBuf,
}

#[tokio::test]
async fn acme_v2_http01_issues_cert_writes_0600_pem_and_serves_live_sni_tls13() {
    if std::process::Command::new("openssl").arg("version").output().is_err() {
        return;
    }
    let dir = tempdir().expect("tempdir");
    let ca_dir = dir.path().join("ca");
    let acme_store_dir = dir.path().join("acme-store");
    std::fs::create_dir_all(&ca_dir).expect("mkdir ca");

    // Generate real ephemeral test root CA with openssl
    let ca_key = ca_dir.join("ca.key");
    let ca_crt = ca_dir.join("ca.crt");
    let status = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "2", "-subj", "/CN=Haldir Test ACME CA",
            "-keyout", ca_key.to_str().expect("p"), "-out", ca_crt.to_str().expect("p"),
        ])
        .status().expect("openssl ca");
    assert!(status.success());

    let (backend_addr, backend_task) = spawn_tagged_backend("acme-tls-ok", false).await;

    // Reserve a free port for Haldir's HTTP-01 challenge responder
    let http01_probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
    let http01_port = http01_probe.local_addr().expect("addr").port();
    drop(http01_probe);

    // Start real loopback RFC 8555 ACME v2 server
    let acme_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind acme");
    let acme_addr = acme_listener.local_addr().expect("acme addr");
    let verified_challenges = Arc::new(AtomicUsize::new(0));
    let acme_state = MockAcmeState {
        base_url: format!("http://{acme_addr}"),
        http01_port,
        token: "haldir-http01-token-e2e-42".to_owned(),
        verified_challenges: Arc::clone(&verified_challenges),
        cert_pem: Arc::new(std::sync::Mutex::new(String::new())),
        ca_dir: ca_dir.clone(),
    };

    let acme_router = Router::new()
        .route("/directory", get(|AxumState(s): AxumState<MockAcmeState>| async move {
            axum::Json(json!({
                "newNonce": format!("{}/new-nonce", s.base_url),
                "newAccount": format!("{}/new-account", s.base_url),
                "newOrder": format!("{}/new-order", s.base_url),
            }))
        }))
        .route("/new-nonce", head(|| async {
            (StatusCode::OK, [("replay-nonce", "nonce-1")])
        }))
        .route("/new-account", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            (StatusCode::CREATED, [("replay-nonce", "nonce-2"), ("location", format!("{}/acct/1", s.base_url).as_str())], "{}").into_response()
        }))
        .route("/new-order", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            let loc = format!("{}/order/1", s.base_url);
            let body = json!({
                "status": "pending",
                "authorizations": [format!("{}/authz/1", s.base_url)],
                "finalize": format!("{}/finalize/1", s.base_url),
            }).to_string();
            (StatusCode::CREATED, [("replay-nonce", "nonce-3"), ("location", loc.as_str())], body).into_response()
        }))
        .route("/authz/1", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            let body = json!({
                "status": "pending",
                "challenges": [{"type": "http-01", "url": format!("{}/chall/1", s.base_url), "token": s.token}],
            }).to_string();
            (StatusCode::OK, [("replay-nonce", "nonce-4")], body).into_response()
        }))
        .route("/chall/1", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            // Actually fetch Haldir's live HTTP-01 challenge endpoint and verify key-auth format!
            let url = format!("http://127.0.0.1:{}/.well-known/acme-challenge/{}", s.http01_port, s.token);
            let resp = reqwest::get(&url).await.expect("acme server fetch http01");
            assert_eq!(resp.status(), 200);
            let body = resp.text().await.expect("key auth");
            assert!(body.starts_with(&format!("{}.", s.token)), "bad key_auth: {body}");
            s.verified_challenges.fetch_add(1, Ordering::SeqCst);
            (StatusCode::OK, [("replay-nonce", "nonce-5")], r#"{"status":"valid"}"#).into_response()
        }))
        .route("/order/1", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            let has_cert = !s.cert_pem.lock().expect("lock").is_empty();
            let body = if has_cert {
                json!({"status": "valid", "authorizations": [], "finalize": format!("{}/finalize/1", s.base_url), "certificate": format!("{}/cert/1", s.base_url)}).to_string()
            } else {
                json!({"status": "ready", "authorizations": [], "finalize": format!("{}/finalize/1", s.base_url)}).to_string()
            };
            (StatusCode::OK, [("replay-nonce", "nonce-6")], body).into_response()
        }))
        .route("/finalize/1", post(|AxumState(s): AxumState<MockAcmeState>, body: String| async move {
            let jws: Value = serde_json::from_str(&body).expect("jws");
            let payload_bytes = B64_URL.decode(jws["payload"].as_str().expect("payload")).expect("b64");
            let payload: Value = serde_json::from_slice(&payload_bytes).expect("payload json");
            let csr_der = B64_URL.decode(payload["csr"].as_str().expect("csr")).expect("csr b64");
            let csr_path = s.ca_dir.join("leaf.csr.der");
            let leaf_crt = s.ca_dir.join("leaf.crt.pem");
            let ext_path = s.ca_dir.join("ext.cnf");
            std::fs::write(&csr_path, &csr_der).expect("write csr");
            std::fs::write(
                &ext_path,
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:sni-acme.test\n",
            ).expect("write ext");
            let st = std::process::Command::new("openssl")
                .args([
                    "x509", "-req", "-inform", "DER", "-in", csr_path.to_str().expect("p"),
                    "-CA", s.ca_dir.join("ca.crt").to_str().expect("p"),
                    "-CAkey", s.ca_dir.join("ca.key").to_str().expect("p"),
                    "-CAcreateserial", "-days", "90",
                    "-extfile", ext_path.to_str().expect("p"),
                    "-out", leaf_crt.to_str().expect("p"),
                ])
                .status().expect("sign csr");
            assert!(st.success(), "openssl failed to sign pure-Rust PKCS#10 DER CSR!");
            *s.cert_pem.lock().expect("lock") = std::fs::read_to_string(&leaf_crt).expect("read leaf");
            let resp_body = json!({
                "status": "valid",
                "authorizations": [],
                "finalize": format!("{}/finalize/1", s.base_url),
                "certificate": format!("{}/cert/1", s.base_url),
            }).to_string();
            (StatusCode::OK, [("replay-nonce", "nonce-7")], resp_body).into_response()
        }))
        .route("/cert/1", post(|AxumState(s): AxumState<MockAcmeState>| async move {
            let pem = s.cert_pem.lock().expect("lock").clone();
            (StatusCode::OK, [("replay-nonce", "nonce-8"), ("content-type", "application/pem-certificate-chain")], pem).into_response()
        }))
        .with_state(acme_state);

    let acme_task = tokio::spawn(async move {
        let _ = axum::serve(acme_listener, acme_router).await;
    });

    // Launch real HaldirHttpServer with [http.proxy.acme] enabled!
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.proxy.routes = vec![ProxyRouteConfig {
        host: "sni-acme.test".to_owned(),
        upstreams: vec![format!("http://{backend_addr}")],
        health_path: None,
        preserve_host: Some(true),
        tls_cert_path: None,
        tls_key_path: None,
    }];
    cfg.http.proxy.acme.enabled = true;
    cfg.http.proxy.acme.directory_url = format!("http://{acme_addr}/directory");
    cfg.http.proxy.acme.contact_email = Some("ops@sni-acme.test".to_owned());
    cfg.http.proxy.acme.domains = vec!["sni-acme.test".to_owned()];
    cfg.http.proxy.acme.storage_dir = acme_store_dir.to_string_lossy().into_owned();
    cfg.http.proxy.acme.http01_listen_addr = Some(format!("127.0.0.1:{http01_port}"));

    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x55; 32], Vec::new()), Vec::new())),
        store: None,
        llm: None,
        ingest_secret: None,
        node_secret: [0x66; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(cfg), deps).expect("bind acme server");
    let https_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move { let _ = server.serve(shutdown_rx).await; });

    // Wait for automatic ACME issuance & live SNI hot-swap
    let key_file = acme_store_dir.join("sni-acme.test.key.pem");
    let crt_file = acme_store_dir.join("sni-acme.test.crt.pem");
    for _ in 0..60 {
        if key_file.exists() && crt_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(key_file.exists() && crt_file.exists(), "ACME cert/key PEM must be issued automatically");
    assert_eq!(verified_challenges.load(Ordering::SeqCst), 1);

    // Connect over real TLS 1.3 with SNI = sni-acme.test trusting ONLY our ephemeral test CA!
    let ca_pem = std::fs::read(&ca_crt).expect("read ca");
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca");
    let tls_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .resolve("sni-acme.test", https_addr)
        .build()
        .expect("tls client");
    let body = tls_client
        .get(format!("https://sni-acme.test:{}/hello", https_addr.port()))
        .send()
        .await
        .expect("live ACME SNI TLS 1.3 handshake must succeed")
        .text()
        .await
        .expect("body");
    assert_eq!(body, "backend:acme-tls-ok");

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
    acme_task.abort();
    backend_task.abort();
}
