use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig, PEER_AUDIT_PATH, PEER_SYNC_VERSION,
};
use haldir_enforce::worker::BackoffConfig;
use haldir_enforce::{
    BanTable, Enforcer, HEADER_IDEMPOTENCY_KEY, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65,
    LocalBanEnforcer, OutboxWorker, PeerMeshClient, PeerTlsClientConfig, PqSigningKeyPair,
    WebhookEnforcer, WebhookEnforcerConfig, verify_hmac_sha256_header, verify_ml_dsa_65,
};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

#[tokio::test]
async fn fetch_audit_skips_unknown_future_records_without_dropping_peer() {
    let valid = AuditRecord {
        timestamp_ms: 1_800_000_000_000,
        actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            ttl_secs: 600,
        }),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    let future_record = json!({
        "timestamp_ms": 1_800_000_001_000u64,
        "actor": { "ip": "198.51.100.43" },
        "actor_class": "quantum_crawler",
        "containment": "blocked",
        "offense_count": 1,
        "action": { "future_bgp_blackhole": { "asn": 64512 } },
        "decision": "blackhole",
        "shadow_mode": false,
        "reason": "future_variant"
    });
    let payload = json!({
        "version": PEER_SYNC_VERSION,
        "origin_node_id": "futurepeer000001",
        "generated_at_ms": 1_800_000_002_000u64,
        "future_top_level_field": "ignored-cleanly",
        "events": [valid, future_record, { "malformed": true }]
    });

    let body = serde_json::to_vec(&payload).expect("json");
    let app = Router::new().route(
        PEER_AUDIT_PATH,
        get(move || {
            let body = body.clone();
            async move { (StatusCode::OK, [("content-type", "application/json")], body) }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

    let url = format!("http://{addr}");
    let client = PeerMeshClient::new(
        std::slice::from_ref(&url),
        b"test-peer-secret-32-bytes-long!!".to_vec(),
        "selfnode00000001".to_owned(),
        Duration::from_secs(2),
        &PeerTlsClientConfig::default(),
        None,
    )
    .expect("peer client");

    let resp = client.fetch_audit(&url).await.expect("fetch_audit must succeed");
    assert_eq!(resp.origin_node_id, "futurepeer000001");
    assert_eq!(resp.events.len(), 1, "valid record must be preserved");
    assert_eq!(resp.skipped_events, 2, "unknown/future records must be counted as skipped");
    srv.abort();
}

#[tokio::test]
async fn webhook_send_unbans_delivers_dual_signed_unban_and_defaults_off() {
    assert!(!HaldirConfig::default().enforce.webhook_send_unbans);
    let parsed = HaldirConfig::from_toml("[enforce]\nwebhook_send_unbans = true\n").expect("toml");
    assert!(parsed.enforce.webhook_send_unbans);

    let secret = b"webhook-unban-secret-key-0123456".to_vec();
    let kp = Arc::new(PqSigningKeyPair::generate().expect("pq keypair"));
    let pk = kp.public_key_bytes();
    let received: Arc<Mutex<Vec<(HeaderMap, Bytes)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&received);

    let app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let cap = Arc::clone(&cap);
            async move {
                cap.lock().await.push((headers, body));
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
    let url = format!("http://{addr}/hook");

    // Default (`send_unbans = false`) exposes no EntryKeeper.
    let disabled = WebhookEnforcer::new(WebhookEnforcerConfig::new(
        url.clone(),
        secret.clone(),
        Duration::from_secs(2),
    ))
    .expect("disabled webhook");
    assert!(disabled.entries().is_none());

    // Opt-in (`send_unbans = true`) exposes EntryKeeper and delivers signed unban through OutboxWorker.
    let enabled = Arc::new(
        WebhookEnforcer::new(
            WebhookEnforcerConfig::new(url, secret.clone(), Duration::from_secs(2))
                .with_shared_ml_dsa_keypair(Arc::clone(&kp))
                .with_send_unbans(true),
        )
        .expect("enabled webhook"),
    );
    assert!(enabled.entries().is_some());

    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("wh_unban.db")).expect("sqlite");
    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let worker = OutboxWorker::new(
        store.clone(),
        vec![Arc::new(LocalBanEnforcer::new(Arc::clone(&ban_table))), enabled],
        BackoffConfig::from_enforce_config(&HaldirConfig::default().enforce),
    )
    .with_ban_table(Arc::clone(&ban_table), false);
    let desk = worker.release_desk();

    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let t = now_ms();
    let action = EnforcementAction::DropIp { ip, ttl_secs: 3600 };
    let trip = CanaryTripRecord {
        timestamp_ms: t,
        actor: ActorKey::Ip(ip),
        canary_id: CanaryId([2; 8]),
        kind: CanaryKind::Route,
        token_hash: [3; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let cmd = EnforcementCommand::new(action.clone(), None, t, t, 3600);
    let audit = AuditRecord {
        timestamp_ms: t,
        actor: ActorKey::Ip(ip),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(action),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("trip");

    let (tx, rx) = watch::channel(false);
    let w_task = tokio::spawn(worker.run_until_shutdown(rx));

    // Wait for initial ban delivery.
    for _ in 0..40 {
        if !received.lock().await.is_empty() { break; }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(received.lock().await.len(), 1, "expected initial ban POST");

    // Operator unbans the IP -> ReleaseDesk + OutboxWorker must deliver signed unban POST.
    let target = IpNet::from(ip);
    store.unban_at_async(target, now_ms()).await.expect("unban");
    ban_table.unban_ip(ip);
    let not_lifted = desk.not_lifted(target, Duration::from_secs(3)).await;
    assert!(not_lifted.is_empty(), "webhook unban should be lifted cleanly: {not_lifted:?}");

    let msgs = received.lock().await;
    assert_eq!(msgs.len(), 2, "expected ban + signed unban POST");
    let (ref hdrs, ref body) = msgs[1];
    let sig_256 = hdrs.get(HEADER_SIGNATURE_256).and_then(|v| v.to_str().ok()).expect("hmac header");
    assert!(verify_hmac_sha256_header(&secret, body, sig_256), "HMAC-SHA256 must verify");
    let sig_pq = hdrs.get(HEADER_SIGNATURE_ML_DSA_65).and_then(|v| v.to_str().ok()).expect("pq header");
    let pq_bytes = URL_SAFE_NO_PAD.decode(sig_pq).expect("b64url");
    assert!(verify_ml_dsa_65(&pk, body, &pq_bytes), "ML-DSA-65 must verify");
    assert!(hdrs.get(HEADER_IDEMPOTENCY_KEY).is_some(), "Idempotency-Key must be set");

    let json_body: Value = serde_json::from_slice(body).expect("json body");
    assert_eq!(json_body["event"], "unban");
    assert_eq!(json_body["target"], "198.51.100.77/32");
    assert_eq!(json_body["ip"], "198.51.100.77");
    assert_eq!(json_body["reason"], "operator_unban");

    let _ = tx.send(true);
    let _ = w_task.await;
    srv.abort();
}
