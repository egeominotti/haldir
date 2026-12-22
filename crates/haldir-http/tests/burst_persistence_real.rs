//! Bans decided while SQLite is busy must still be saved, or they are gone after a restart.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

const ATTACKERS: usize = 1_000;
const CLIENTS: usize = 20;

#[tokio::test(flavor = "multi_thread")]
async fn every_ban_of_a_burst_is_saved_even_if_the_database_is_busy() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    let mut policy = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
        store: Some(store.clone()),
        llm: None,
        ingest_secret: None,
        node_secret: [0x33; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let url = format!("http://{}/_haldir/check", server.check_addr().expect("check addr"));
    let (_shutdown, stop) = watch::channel(false);
    tokio::spawn(server.serve(stop));

    let lock = Connection::open(&path).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    let client = reqwest::Client::new();
    let mut clients = JoinSet::new();
    for c in 0..CLIENTS {
        let (client, url) = (client.clone(), url.clone());
        clients.spawn(async move {
            for n in (c..ATTACKERS).step_by(CLIENTS) {
                let answer = client
                    .get(&url)
                    .header("X-Forwarded-For", format!("50.0.{}.{}", n / 250, n % 250))
                    .header("X-Forwarded-Uri", "/p?id=1%27+OR+%271%27=%271")
                    .send()
                    .await
                    .expect("check");
                assert_eq!(answer.status(), StatusCode::FORBIDDEN);
            }
        });
    }
    clients.join_all().await;
    lock.execute_batch("COMMIT").expect("unlock");

    let mut saved = 0;
    for _ in 0..100 {
        saved = store.count_rows().expect("count").canary_trips;
        if saved >= ATTACKERS as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(saved, ATTACKERS as u64);
}
