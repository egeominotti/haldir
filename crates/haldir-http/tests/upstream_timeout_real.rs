use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[test]
fn upstream_header_timeout_secs_bounds_are_validated() {
    assert_eq!(HaldirConfig::default().http.upstream_header_timeout_secs, 15);
    assert!(HaldirConfig::from_toml("[http]\nupstream_header_timeout_secs = 0\n").is_err());
    assert!(HaldirConfig::from_toml("[http]\nupstream_header_timeout_secs = 601\n").is_err());
    let ok = HaldirConfig::from_toml("[http]\nupstream_header_timeout_secs = 120\n").expect("valid");
    assert_eq!(ok.http.upstream_header_timeout_secs, 120);
}

#[tokio::test]
async fn inline_proxy_honors_configured_upstream_header_timeout_secs() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let up_addr = up_listener.local_addr().expect("up addr");
    let up_handle = tokio::spawn(async move {
        let app = Router::new().route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(4)).await;
                "too late"
            }),
        );
        let _ = axum::serve(up_listener, app).await;
    });

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        allowlist_cidrs: Vec::new(),
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{up_addr}"));
    cfg.http.upstream_header_timeout_secs = 1;
    cfg.http.inject_web_canaries = false;

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(cfg),
        HttpDeps {
            ban_table: Arc::new(BanTable::new(Vec::new())),
            canary_engine: Arc::new(CanaryEngine::new(
                KeyRing::new(1, [0x55; 32], Vec::new()),
                Vec::new(),
            )),
            store: None,
            llm: None,
            ingest_secret: None,
            node_secret: [0x22; 32],
            metrics_renderer: None,
        },
    )
    .expect("bind inline proxy");
    let addr = server.local_addr();
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });

    let client = reqwest::Client::new();
    let started = Instant::now();
    let resp = client
        .get(format!("http://{addr}/slow"))
        .send()
        .await
        .expect("send request");
    let elapsed = started.elapsed();

    assert_eq!(resp.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);
    assert!(
        elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(3),
        "expected ~1s timeout (not default 15s), elapsed={elapsed:?}"
    );

    let _ = tx.send(true);
    let _ = srv.await;
    up_handle.abort();
}
