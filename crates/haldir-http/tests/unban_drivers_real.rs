//! An unban by an operator or by a peer goes on to the drivers of the node, and the answer names
//! those that did not lift the ban. The driver is the CrowdSec connector with a loopback LAPI.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::routing::{delete, post};
use haldir_core::{CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, PeerUnbanTarget};
use haldir_enforce::{
    BackoffConfig, BanTable, CrowdSecLapiEnforcer, OutboxWorker, PeerMeshClient, PeerTlsClientConfig,
};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

const PEER_SECRET: &[u8] = b"unban-drivers-peer-secret-0123456789";

#[derive(Default)]
struct Lapi {
    deleted: Vec<String>,
    down: bool,
}

type Shared = Arc<Mutex<Lapi>>;

async fn delete_decisions(State(lapi): State<Shared>, uri: Uri) -> (StatusCode, String) {
    let mut lapi = lapi.lock().expect("lock");
    if lapi.down {
        return (StatusCode::INTERNAL_SERVER_ERROR, "database is locked".to_owned());
    }
    let url = reqwest::Url::parse(&format!("http://localhost{uri}")).expect("url");
    let value = url.query_pairs().find(|(name, _)| name == "value").expect("value").1.into_owned();
    lapi.deleted.push(value);
    (StatusCode::OK, "{\"nbDeleted\":\"1\"}".to_owned())
}

async fn lapi() -> (Shared, String) {
    let lapi = Shared::default();
    let app = Router::new()
        .route("/v1/watchers/login", post(|| async { "{\"token\":\"jwt\"}" }))
        .route("/v1/decisions", delete(delete_decisions))
        .with_state(Arc::clone(&lapi));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (lapi, base)
}

async fn unban(admin: &str, payload: Value) -> Value {
    let resp = reqwest::Client::new()
        .post(format!("http://{admin}/_haldir/admin/unban"))
        .header("content-type", "application/json")
        .body(payload.to_string())
        .send()
        .await
        .expect("admin unban");
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(&resp.bytes().await.expect("body")).expect("JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unban_by_an_operator_or_a_peer_reaches_the_drivers_and_names_those_that_fail() {
    let (lapi, lapi_url) = lapi().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let crowdsec = CrowdSecLapiEnforcer::new(&lapi_url, "haldir:watcher-password").expect("connector");
    let mut policy =
        HaldirConfig { mode: DeploymentMode::ForwardAuth, shadow_mode: false, ..HaldirConfig::default() };
    let backoff = BackoffConfig::from_enforce_config(&policy.enforce);
    let worker = OutboxWorker::new(store.clone(), vec![Arc::new(crowdsec)], backoff)
        .with_ban_table(Arc::clone(&bans), false);
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
    let deps = HttpDeps {
        ban_table: bans,
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
        store: Some(store),
        llm: None,
        ingest_secret: None,
        node_secret: [0x33; 32],
        metrics_renderer: None,
    };
    let config = HttpServerConfig::new(policy)
        .with_peer_secret(Some(PEER_SECRET.to_vec()))
        .with_release_desk(worker.release_desk());
    let server = HaldirHttpServer::bind(config, deps).expect("bind");
    let admin = server.admin_addr().to_string();
    let peer_url = format!("http://{}", server.peer_addr().expect("peer addr"));
    let (stop, stopped) = watch::channel(false);
    let tasks = (tokio::spawn(server.serve(stopped.clone())), tokio::spawn(worker.run_until_shutdown(stopped)));
    let peer = PeerMeshClient::new(
        std::slice::from_ref(&peer_url), PEER_SECRET.to_vec(), "peer-node".to_owned(),
        Duration::from_secs(5), &PeerTlsClientConfig::default(), None,
    )
    .expect("peer client");
    let by_peer = PeerUnbanTarget::Ip("203.0.113.9".parse().expect("ip"));

    assert_eq!(unban(&admin, json!({ "ip": "::ffff:203.0.113.7" })).await["not_lifted"], json!([]));
    assert_eq!(unban(&admin, json!({ "cidr": "2001:db8:1::5/48" })).await["not_lifted"], json!([]));
    let outcome = peer.push_unban(by_peer.clone(), 0).await;
    assert!(outcome[0].ok, "{outcome:?}");
    let expected = ["203.0.113.7", "203.0.113.7/32", "2001:db8:1::/48", "203.0.113.9", "203.0.113.9/32"];
    assert_eq!(lapi.lock().expect("lock").deleted, expected);

    lapi.lock().expect("lock").down = true;
    let answer = unban(&admin, json!({ "ip": "203.0.113.7" })).await;
    let not_lifted = &answer["not_lifted"][0];
    assert_eq!((&answer["status"], &not_lifted["driver"]), (&json!("unbanned"), &json!("crowdsec_lapi")));
    assert!(not_lifted["reason"].as_str().expect("reason").contains("database is locked"), "{answer}");
    let outcome = peer.push_unban(by_peer, 0).await;
    assert!(!outcome[0].ok, "reported as lifted on the peer: {outcome:?}");
    assert!(outcome[0].detail.contains("crowdsec_lapi: "), "{outcome:?}");

    stop.send(true).expect("stop");
    tasks.0.await.expect("server").expect("serve");
    tasks.1.await.expect("worker");
}
