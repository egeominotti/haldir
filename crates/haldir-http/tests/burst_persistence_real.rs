//! Bans decided while SQLite is busy must still be saved, or they are gone after a restart.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use haldir_core::{
    CanaryEngine, DeploymentMode, EnforcementAction, HaldirConfig, KeyRing, WafMode,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

const ATTACKERS: usize = 1_000;
const CLIENTS: usize = 20;

/// A forward-auth server that blocks SQL injections, and the URL of its check.
fn serve(store: &SqliteStore, ban_table: &Arc<BanTable>) -> (String, watch::Sender<bool>) {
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
        ban_table: Arc::clone(ban_table),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
        store: Some(store.clone()),
        llm: None,
        ingest_secret: None,
        node_secret: [0x33; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let url = format!("http://{}/_haldir/check", server.check_addr().expect("check addr"));
    let (shutdown, stop) = watch::channel(false);
    tokio::spawn(server.serve(stop));
    (url, shutdown)
}

async fn attack(client: &reqwest::Client, url: &str, from: &str) {
    let answer = client
        .get(url)
        .header("X-Forwarded-For", from)
        .header("X-Forwarded-Uri", "/p?id=1%27+OR+%271%27=%271")
        .send()
        .await
        .expect("check");
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_ban_of_a_burst_is_saved_even_if_the_database_is_busy() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    let (url, _shutdown) = serve(&store, &Arc::new(BanTable::new(Vec::new())));

    let lock = Connection::open(&path).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    let client = reqwest::Client::new();
    let mut clients = JoinSet::new();
    for c in 0..CLIENTS {
        let (client, url) = (client.clone(), url.clone());
        clients.spawn(async move {
            for n in (c..ATTACKERS).step_by(CLIENTS) {
                attack(&client, &url, &format!("50.0.{}.{}", n / 250, n % 250)).await;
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

/// A `VACUUM` or a backup tool may hold the write lock for minutes.
#[tokio::test(flavor = "multi_thread")]
async fn a_ban_is_saved_even_if_the_database_is_locked_longer_than_the_busy_timeout() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open_with_busy_timeout(&path, 100).expect("open");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let (url, _shutdown) = serve(&store, &bans);

    let lock = Connection::open(&path).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    let client = reqwest::Client::new();
    for last in 1..=3 {
        attack(&client, &url, &format!("50.0.0.{last}")).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Lifted in memory; saving that fails like everything else.
    assert_eq!(bans.unban_ip("50.0.0.2".parse().expect("ip")), 1);
    lock.execute_batch("COMMIT").expect("unlock");

    let mut saved = 0;
    for _ in 0..300 {
        saved = store.count_rows().expect("count").canary_trips;
        if saved >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(saved, 3, "the bans are in memory only and gone after a restart");
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis() as u64;
    let mut kept: Vec<String> = store
        .list_active_enforcements(now_ms, 10)
        .expect("saved bans")
        .iter()
        .map(|row| match &row.action {
            EnforcementAction::DropIp { ip, .. } => ip.to_string(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    kept.sort_unstable();
    assert_eq!(kept, ["50.0.0.1", "50.0.0.3"], "each once, and the lifted one stays lifted");
}
