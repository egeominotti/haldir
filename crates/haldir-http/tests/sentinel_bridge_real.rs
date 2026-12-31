use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorKey, CanaryEngine, ContainmentState, DeploymentMode, EnforcementAction, EVENT_FRAME_LEN,
    HaldirConfig, HEARTBEAT_FRAME_LEN, KeyRing, SentinelClass, SentinelEventFrame,
    SentinelHeartbeatFrame, SentinelMode, SentinelVerdictFrame, TargetScope, VERDICT_FRAME_LEN,
    VerdictTrigger, sign_verdict_mac,
};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use metrics::{Counter, CounterFn, Gauge, GaugeFn, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x42; 32];
const CANARY_SECRET: [u8; 32] = [0x5A; 32];
const SENTINEL_SECRET: &[u8] = b"sentinel-test-shared-secret-key-material-32b";

#[derive(Default)]
struct MetricStore {
    counters: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
    gauges: Mutex<BTreeMap<String, Arc<AtomicI64>>>,
}

impl MetricStore {
    fn key_string(key: &Key) -> String {
        let mut out = key.name().to_owned();
        let mut labels: Vec<String> = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect();
        if !labels.is_empty() {
            labels.sort();
            out.push('{');
            out.push_str(&labels.join(","));
            out.push('}');
        }
        out
    }

    fn counter(&self, name: &str) -> u64 {
        self.counters
            .lock()
            .expect("counters lock")
            .get(name)
            .map_or(0, |v| v.load(Ordering::Relaxed))
    }

    fn gauge(&self, name: &str) -> Option<f64> {
        self.gauges
            .lock()
            .expect("gauges lock")
            .get(name)
            .map(|v| f64::from_bits(v.load(Ordering::Relaxed) as u64))
    }
}

struct AtomicCounter(Arc<AtomicU64>);
impl CounterFn for AtomicCounter {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }
    fn absolute(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

struct AtomicGauge(Arc<AtomicI64>);
impl GaugeFn for AtomicGauge {
    fn increment(&self, value: f64) {
        self.update(|cur| cur + value);
    }
    fn decrement(&self, value: f64) {
        self.update(|cur| cur - value);
    }
    fn set(&self, value: f64) {
        self.0.store(value.to_bits() as i64, Ordering::Relaxed);
    }
}
impl AtomicGauge {
    fn update(&self, f: impl Fn(f64) -> f64) {
        let mut cur = self.0.load(Ordering::Relaxed);
        while let Err(next) = self.0.compare_exchange_weak(
            cur,
            f(f64::from_bits(cur as u64)).to_bits() as i64,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }
}

struct TestRecorder(&'static MetricStore);
impl Recorder for TestRecorder {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        let k = MetricStore::key_string(key);
        let entry = self
            .0
            .counters
            .lock()
            .expect("counters lock")
            .entry(k)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();
        Counter::from_arc(Arc::new(AtomicCounter(entry)))
    }
    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        let k = MetricStore::key_string(key);
        let entry = self
            .0
            .gauges
            .lock()
            .expect("gauges lock")
            .entry(k)
            .or_insert_with(|| Arc::new(AtomicI64::new(0.0_f64.to_bits() as i64)))
            .clone();
        Gauge::from_arc(Arc::new(AtomicGauge(entry)))
    }
    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

fn metrics_store() -> &'static MetricStore {
    static REGISTERED: OnceLock<&'static MetricStore> = OnceLock::new();
    REGISTERED.get_or_init(|| {
        let s: &'static MetricStore = Box::leak(Box::new(MetricStore::default()));
        let _ = metrics::set_global_recorder(TestRecorder(s));
        s
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as u64
}

fn base_forward_auth_policy(sock_path: &std::path::Path, allowlist: Vec<IpNet>) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        allowlist_cidrs: allowlist,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 16;
    cfg.http.tarpit_permits = 16;
    cfg.sentinel.enabled = true;
    cfg.sentinel.mode = SentinelMode::Tarpit;
    cfg.sentinel.socket_path = sock_path.display().to_string();
    cfg.sentinel.shadow_threshold = 0.70;
    cfg.sentinel.tarpit_threshold = 0.90;
    cfg.sentinel.min_window_events = 6;
    cfg.sentinel.tarpit_ttl_secs = 600;
    cfg
}

fn make_deps(allowlist: Vec<IpNet>, store: Option<SqliteStore>) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(engine),
        store,
        llm: None,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    (deps, ban_table)
}

fn ip_to_mapped_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn signed_verdict(ts_ms: u64, ip: IpAddr, confidence_q16: u16) -> SentinelVerdictFrame {
    let mut frame = SentinelVerdictFrame {
        ts_ms,
        actor_ip: ip_to_mapped_octets(ip),
        session_fp: [0x11; 16],
        predicted_class: SentinelClass::StealthAiAgent,
        confidence_q16,
        anomaly_mse_q16: 0,
        window_events: 8,
        trigger_kind: VerdictTrigger::Classifier,
        target_scope: TargetScope::IpOrPrefix,
        model_id_prefix: [1, 2, 3, 4],
        mac_blake3: [0u8; 32],
    };
    frame.mac_blake3 = sign_verdict_mac(SENTINEL_SECRET, &frame);
    frame
}

fn gauge_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pred()
}

#[tokio::test]
async fn test_hot_path_stays_fail_open_when_sentinel_socket_missing() {
    let _guard = gauge_lock().lock().await;
    let metrics = metrics_store();
    let dir = TempDir::new().expect("tempdir");
    let missing_sock = dir.path().join("does-not-exist.sock");
    let policy = base_forward_auth_policy(&missing_sock, Vec::new());
    let (deps, _) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind");
    let admin_addr = server.admin_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let client = reqwest::Client::new();
    let dropped_before = metrics.counter("haldir_sentinel_events_dropped_total");
    for idx in 0..50 {
        let resp = client
            .get(format!("http://{admin_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.10")
            .header("X-Original-URI", format!("/catalog/item-{idx}"))
            .send()
            .await
            .expect("send check");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-haldir-decision")
                .and_then(|v| v.to_str().ok()),
            Some("allow")
        );
    }

    let dropped_after = metrics.counter("haldir_sentinel_events_dropped_total");
    assert!(
        dropped_after >= dropped_before + 50,
        "expected >=50 dropped sentinel events, before={dropped_before} after={dropped_after}"
    );
    assert_eq!(metrics.gauge("haldir_sentinel_connected"), Some(0.0));

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join server").expect("server exit ok");
}

#[tokio::test]
async fn test_bridge_verifies_mac_and_applies_tarpit_respecting_allowlist() {
    let _guard = gauge_lock().lock().await;
    let metrics = metrics_store();
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix peer");

    let db_path = dir.path().join("sentinel-test.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let allowlisted_ip: IpAddr = "203.0.113.5".parse().expect("allowlisted ip");
    let attacker_ip: IpAddr = "198.51.100.42".parse().expect("attacker ip");
    let allowlist = vec![IpNet::from(allowlisted_ip)];
    let policy = base_forward_auth_policy(&sock_path, allowlist.clone());
    let (deps, ban_table) = make_deps(allowlist, Some(store.clone()));

    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind");
    let admin_addr = server.admin_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept timeout")
        .expect("accept ok");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.gauge("haldir_sentinel_connected") == Some(1.0)
        })
        .await,
        "expected haldir_sentinel_connected == 1.0"
    );

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", attacker_ip.to_string())
        .header("X-Original-URI", "/products/widget")
        .header("User-Agent", "Mozilla/5.0")
        .send()
        .await
        .expect("send attacker check");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let mut ev_buf = [0u8; EVENT_FRAME_LEN];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut ev_buf))
        .await
        .expect("read event timeout")
        .expect("read event ok");
    let decoded = SentinelEventFrame::decode(&ev_buf).expect("decode 112B event frame");
    assert_eq!(decoded.actor_ip, ip_to_mapped_octets(attacker_ip));

    let invalid_mac_before =
        metrics.counter("haldir_sentinel_verdict_rejected_total{reason=invalid_mac}");
    let stale_before =
        metrics.counter("haldir_sentinel_verdict_rejected_total{reason=stale_timestamp}");
    let allowlisted_before =
        metrics.counter("haldir_sentinel_verdict_rejected_total{reason=allowlisted}");
    let tarpit_before = metrics
        .counter("haldir_sentinel_verdicts_total{class=stealth_ai_agent,mode=tarpit}");

    let now = now_ms();
    // (a) invalid MAC -> rejected
    let mut bad_mac = signed_verdict(now, attacker_ip, 62_000);
    bad_mac.mac_blake3[0] ^= 0xff;
    peer.write_all(&bad_mac.encode()).await.expect("write bad mac");

    // (b) stale timestamp (-60s) -> rejected
    let stale = signed_verdict(now.saturating_sub(60_000), attacker_ip, 62_000);
    peer.write_all(&stale.encode()).await.expect("write stale");

    // (c) valid MAC for allowlisted IP -> rejected
    let allowlisted_v = signed_verdict(now, allowlisted_ip, 62_000);
    peer.write_all(&allowlisted_v.encode())
        .await
        .expect("write allowlisted");

    // Wait briefly and assert none of (a)-(c) entered BanTable.
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.counter("haldir_sentinel_verdict_rejected_total{reason=invalid_mac}")
                > invalid_mac_before
                && metrics.counter("haldir_sentinel_verdict_rejected_total{reason=stale_timestamp}")
                    > stale_before
                && metrics.counter("haldir_sentinel_verdict_rejected_total{reason=allowlisted}")
                    > allowlisted_before
        })
        .await,
        "expected invalid_mac, stale_timestamp, and allowlisted rejections"
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()),
        BanVerdict::Allow
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(allowlisted_ip), None, now_ms()),
        BanVerdict::Allow
    );

    // (d) valid MAC in mode = "tarpit" for attacker IP -> Tarpit + SQLite WAL + outbox
    let enforce = signed_verdict(now_ms(), attacker_ip, 62_000);
    assert_eq!(enforce.encode().len(), VERDICT_FRAME_LEN);
    peer.write_all(&enforce.encode()).await.expect("write tarpit");

    assert!(
        wait_until(Duration::from_secs(2), || {
            ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()) == BanVerdict::Tarpit
        })
        .await,
        "expected attacker IP to enter BanTable as Tarpit"
    );
    assert_ne!(
        ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()),
        BanVerdict::Drop,
        "sentinel must never emit Drop"
    );
    assert!(
        metrics.counter("haldir_sentinel_verdicts_total{class=stealth_ai_agent,mode=tarpit}")
            > tarpit_before
    );

    // Confirm SQLite WAL audit event + outbox entry persisted.
    let mut found_audit = false;
    let mut found_outbox = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && (!found_audit || !found_outbox) {
        let audits = store.list_audit_events_async(20).await.expect("list audits");
        found_audit = audits.iter().any(|a| {
            a.reason.starts_with("edge_sentinel:")
                && a.containment == ContainmentState::Tarpitted
                && a.actor == ActorKey::Ip(attacker_ip)
        });
        let outbox = store
            .claim_pending_outbox_async(now_ms(), 20)
            .await
            .expect("list outbox");
        found_outbox = outbox.iter().any(|row| {
            matches!(
                row.action,
                EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), .. } if ip == attacker_ip
            )
        });
        if !found_audit || !found_outbox {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(found_audit, "expected edge_sentinel audit row in SQLite WAL");
    assert!(found_outbox, "expected pending TarpitIp outbox row for PQ mesh propagation");

    // Subsequent /_haldir/check returns tarpit (never block).
    let check_resp = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", attacker_ip.to_string())
        .send()
        .await
        .expect("send tarpit check");
    assert_eq!(check_resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        check_resp
            .headers()
            .get("x-haldir-decision")
            .and_then(|v| v.to_str().ok()),
        Some("tarpit")
    );

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join server").expect("server exit ok");
    store.close_async().await.expect("close store");
}

#[tokio::test]
async fn test_bridge_recovers_from_corrupt_frame_and_reconnects() {
    let _guard = gauge_lock().lock().await;
    let metrics = metrics_store();
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("reconnect.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix peer");

    let policy = base_forward_auth_policy(&sock_path, Vec::new());
    let (deps, _) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind");
    let admin_addr = server.admin_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    // First connection: send corrupt header bytes and verify reset + fail-open HTTP.
    let (mut peer1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept 1")
        .expect("accept 1 ok");
    peer1.write_all(&[0xde, 0xad, 0xbe, 0xef]).await.expect("write garbage");
    drop(peer1);

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.77")
        .send()
        .await
        .expect("fail-open check");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-haldir-decision")
            .and_then(|v| v.to_str().ok()),
        Some("allow")
    );

    // Second connection: bridge reconnects automatically and accepts heartbeat echo.
    let (mut peer2, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept 2")
        .expect("accept 2 ok");
    let hb = SentinelHeartbeatFrame { ts_ms: now_ms() }.encode();
    assert_eq!(hb.len(), HEARTBEAT_FRAME_LEN);
    peer2.write_all(&hb).await.expect("write heartbeat");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.gauge("haldir_sentinel_connected") == Some(1.0)
        })
        .await
    );

    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join server").expect("server exit ok");
}

#[tokio::test]
async fn test_reload_hot_reloads_thresholds_and_flags_socket_restart() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("reload.sock");
    let base_policy = base_forward_auth_policy(&sock_path, Vec::new());
    let (deps, _) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(base_policy.clone())
            .with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind");
    let reload = server.reload_handle();

    let mut hot = base_policy.clone();
    hot.sentinel.mode = SentinelMode::Shadow;
    hot.sentinel.shadow_threshold = 0.80;
    hot.sentinel.tarpit_threshold = 0.95;
    hot.sentinel.anomaly_enforce = true;
    hot.sentinel.anomaly_mse_threshold = 1.5;
    hot.sentinel.min_window_events = 8;
    hot.sentinel.tarpit_ttl_secs = 900;
    let engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let diff = reload.apply(hot.clone(), engine.clone(), None).expect("hot reload");
    assert!(
        !diff.requires_restart(),
        "threshold/mode changes must hot-reload: {:?}",
        diff.restart_required
    );

    let mut restart = hot;
    restart.sentinel.socket_path = dir.path().join("other.sock").display().to_string();
    restart.sentinel.enabled = false;
    restart.sentinel.secret_env = "OTHER_SENTINEL_SECRET".to_owned();
    restart.sentinel.queue_capacity = 512;
    let diff2 = reload.apply(restart, engine, None).expect("restart diff reload");
    for field in [
        "sentinel.enabled",
        "sentinel.socket_path",
        "sentinel.secret_env",
        "sentinel.queue_capacity",
    ] {
        assert!(
            diff2.restart_required.contains(&field),
            "expected {field} in restart_required, got {:?}",
            diff2.restart_required
        );
    }
}

#[tokio::test]
async fn test_inline_clean_allow_emits_and_shadow_verdict_audits_without_ban() {
    use axum::Router;
    use axum::routing::get;
    use tokio::net::TcpListener;

    let _guard = gauge_lock().lock().await;
    let metrics = metrics_store();
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("inline-shadow.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix peer");
    let db_path = dir.path().join("inline-shadow.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let (up_tx, mut up_rx) = watch::channel(false);
    tokio::spawn(async move {
        let app = Router::new().route("/shop", get(|| async { "ok-upstream" }));
        let _ = axum::serve(upstream_listener, app)
            .with_graceful_shutdown(async move { let _ = up_rx.changed().await; })
            .await;
    });

    let mut policy = base_forward_auth_policy(&sock_path, Vec::new());
    policy.mode = DeploymentMode::Inline;
    policy.http.upstream_url = Some(format!("http://{upstream_addr}"));
    policy.sentinel.mode = SentinelMode::Shadow;
    let (deps, ban_table) = make_deps(Vec::new(), Some(store.clone()));
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind inline");
    let local_addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept timeout")
        .expect("accept ok");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.gauge("haldir_sentinel_connected") == Some(1.0)
        })
        .await
    );

    let attacker_ip: IpAddr = "198.51.100.88".parse().expect("ip");
    let resp = reqwest::Client::new()
        .get(format!("http://{local_addr}/shop"))
        .header("X-Forwarded-For", attacker_ip.to_string())
        .send()
        .await
        .expect("inline req");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.expect("body"), "ok-upstream");

    let mut ev_buf = [0u8; EVENT_FRAME_LEN];
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut ev_buf))
        .await
        .expect("read inline event")
        .expect("read ok");
    let ev = SentinelEventFrame::decode(&ev_buf).expect("decode inline event");
    assert_eq!(ev.actor_ip, ip_to_mapped_octets(attacker_ip));
    assert_eq!(ev.flags & haldir_core::sentinel::STATUS_FLAGS_MASK, 0);

    // Inline 404 from real upstream must attach FLAG_STATUS_4XX | FLAG_STATUS_404.
    let resp404 = reqwest::Client::new()
        .get(format!("http://{local_addr}/missing-page"))
        .header("X-Forwarded-For", attacker_ip.to_string())
        .send()
        .await
        .expect("inline 404 req");
    assert_eq!(resp404.status(), reqwest::StatusCode::NOT_FOUND);
    tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut ev_buf))
        .await
        .expect("read inline 404 event")
        .expect("read 404 ok");
    let ev404 = SentinelEventFrame::decode(&ev_buf).expect("decode inline 404 event");
    assert_eq!(
        ev404.flags & haldir_core::sentinel::STATUS_FLAGS_MASK,
        haldir_core::sentinel::FLAG_STATUS_4XX | haldir_core::sentinel::FLAG_STATUS_404
    );
    assert_eq!(ev404.static_features[23], ev404.flags as i16);

    let shadow_before =
        metrics.counter("haldir_sentinel_verdicts_total{class=stealth_ai_agent,mode=shadow}");
    let v = signed_verdict(now_ms(), attacker_ip, 62_000);
    peer.write_all(&v.encode()).await.expect("write shadow verdict");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.counter("haldir_sentinel_verdicts_total{class=stealth_ai_agent,mode=shadow}")
                > shadow_before
        })
        .await
    );
    assert_eq!(
        ban_table.check(&ActorKey::Ip(attacker_ip), None, now_ms()),
        BanVerdict::Allow
    );

    let mut found_audit = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !found_audit {
        let audits = store.list_audit_events_async(20).await.expect("audits");
        found_audit = audits.iter().any(|a| {
            a.reason.starts_with("edge_sentinel:") && a.containment == ContainmentState::Monitored
        });
        if !found_audit {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(found_audit, "expected shadow edge_sentinel audit row");

    let _ = up_tx.send(true);
    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join").expect("exit ok");
    store.close_async().await.expect("close");
}

#[tokio::test]
async fn test_bridge_resets_stalled_partial_frame_under_sustained_traffic() {
    let _guard = gauge_lock().lock().await;
    let metrics = metrics_store();
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("stall.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix peer");

    let policy = base_forward_auth_policy(&sock_path, Vec::new());
    let (deps, _) = make_deps(Vec::new(), None);
    let server = HaldirHttpServer::bind(
        HttpServerConfig::new(policy).with_sentinel_secret(Some(SENTINEL_SECRET.to_vec())),
        deps,
    )
    .expect("bind");
    let admin_addr = server.admin_addr();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_task = tokio::spawn(server.serve(shutdown_rx));

    let (mut peer1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept 1")
        .expect("accept 1 ok");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.gauge("haldir_sentinel_connected") == Some(1.0)
        })
        .await
    );

    // Send 3 bytes of a 4-byte header and stall while keeping peer1 open.
    peer1.write_all(&[0x53, 0x48, 0x01]).await.expect("write partial hdr");

    // Continuously pump events on rx to prove outbound traffic cannot starve the stall timeout.
    let (stop_pump_tx, mut stop_pump_rx) = watch::channel(false);
    let pump_task = tokio::spawn(async move {
        let client = reqwest::Client::new();
        let mut idx = 0u64;
        while !*stop_pump_rx.borrow() {
            let _ = client
                .get(format!("http://{admin_addr}/_haldir/check"))
                .header("X-Forwarded-For", "198.51.100.99")
                .header("X-Original-URI", format!("/p/{idx}"))
                .send()
                .await;
            idx += 1;
            tokio::select! {
                _ = stop_pump_rx.changed() => break,
                () = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    });

    // Dedicated stall timer (`IO_TIMEOUT = 2s` + `200ms` backoff) must reconnect well under 5s,
    // never waiting for the `15s` heartbeat interval.
    let started = tokio::time::Instant::now();
    let (mut peer2, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("bridge must reset stalled partial frame well under 5s")
        .expect("accept 2 ok");
    assert!(started.elapsed() < Duration::from_secs(5));
    let hb = SentinelHeartbeatFrame { ts_ms: now_ms() }.encode();
    peer2.write_all(&hb).await.expect("write hb");
    assert!(
        wait_until(Duration::from_secs(2), || {
            metrics.gauge("haldir_sentinel_connected") == Some(1.0)
        })
        .await
    );

    let _ = stop_pump_tx.send(true);
    let _ = pump_task.await;
    drop(peer1);
    drop(peer2);
    let _ = shutdown_tx.send(true);
    serve_task.await.expect("join server").expect("server exit ok");
}

/// A stopped or hung sidecar still has a listening socket: the kernel completes `connect` and
/// buffers what the daemon writes. Only a missing heartbeat answer tells it from a healthy one.
#[tokio::test]
async fn test_bridge_does_not_report_a_sidecar_that_never_answers_as_connected() {
    let _guard = gauge_lock().lock().await;
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("frozen.sock");
    // Never accepts, reads or answers, like a process that was stopped.
    let frozen = UnixListener::bind(&sock_path).expect("bind");

    let (handle, rx) = haldir_http::SentinelHandle::channel(64);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge = haldir_http::spawn_sentinel_bridge(
        handle.clone(),
        rx,
        sock_path,
        Arc::new(|_: SentinelVerdictFrame| {}),
        shutdown_rx,
    );

    assert!(wait_until(Duration::from_secs(3), || handle.is_connected()).await);
    // The heartbeat of second 15 is still unanswered at the tick of second 30.
    let noticed = wait_until(Duration::from_secs(40), || !handle.is_connected()).await;
    assert!(noticed, "a sidecar that answered no heartbeat for 40 s is still reported as connected");
    // Connecting again proves nothing: the kernel accepts for the stopped process.
    let back = wait_until(Duration::from_secs(3), || handle.is_connected()).await;
    assert!(!back, "reported as connected again without an answer");

    // The process runs again: it finds the connection given up and the new one, and answers.
    let echo = tokio::spawn(async move {
        loop {
            let (mut peer, _) = frozen.accept().await.expect("accept");
            tokio::spawn(async move {
                let mut hb = [0u8; HEARTBEAT_FRAME_LEN];
                while peer.read_exact(&mut hb).await.is_ok() {
                    if peer.write_all(&hb).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let recovered = wait_until(Duration::from_secs(3), || handle.is_connected()).await;
    assert!(recovered, "the answer to the heartbeat did not bring the connection back");

    let _ = shutdown_tx.send(true);
    bridge.await.expect("join bridge");
    echo.abort();
}

/// With traffic, a stopped sidecar shows earlier: its socket buffer fills and a write times out.
#[tokio::test]
async fn test_bridge_wants_an_answer_after_a_write_timed_out() {
    let _guard = gauge_lock().lock().await;
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("full.sock");
    let _frozen = UnixListener::bind(&sock_path).expect("bind");

    let (handle, rx) = haldir_http::SentinelHandle::channel(4_096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge = haldir_http::spawn_sentinel_bridge(
        handle.clone(),
        rx,
        sock_path,
        Arc::new(|_: SentinelVerdictFrame| {}),
        shutdown_rx,
    );
    assert!(wait_until(Duration::from_secs(3), || handle.is_connected()).await);

    let event = SentinelEventFrame {
        ts_ms: now_ms(),
        actor_ip: ip_to_mapped_octets("198.51.100.7".parse().expect("ip")),
        session_fp: [0x22; 16],
        path_hash: 1,
        ua_hash: 2,
        static_features: [0; 24],
        flags: 0,
    };
    let gave_up = wait_until(Duration::from_secs(8), || {
        for _ in 0..512 {
            handle.try_emit(event);
        }
        !handle.is_connected()
    })
    .await;
    assert!(gave_up, "a full socket buffer must end the connection");
    let back = wait_until(Duration::from_secs(3), || handle.is_connected()).await;
    let _ = shutdown_tx.send(true);
    bridge.await.expect("join bridge");
    assert!(!back, "reported as connected again without an answer");
}
