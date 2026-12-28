//! Bans and counters across a restart. The metrics recorder belongs to the whole process, so this test
//! has a file of its own: requests of other tests would be counted too.

use std::fs;
use std::path::Path;

use axum::http::StatusCode;
use haldir_cli::{HaldirRuntime, RuntimeOptions, load_secrets_for_config, run_init};
use haldir_core::HaldirConfig;
use tempfile::TempDir;

#[tokio::test]
async fn test_restart_preserves_pending_and_delivered_bans_and_prometheus_counters() {
    use haldir_core::{
        ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
        ContainmentState, EnforcementAction, EnforcementCommand,
    };
    use std::net::IpAddr;

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    run_init(&cfg_path, &data_dir, false).expect("haldir init");

    let raw = fs::read_to_string(&cfg_path).expect("read cfg");
    let mut cfg = HaldirConfig::from_toml(&raw).expect("parse cfg");
    cfg.mode = haldir_core::DeploymentMode::ForwardAuth;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.shadow_mode = false;
    cfg.storage.sqlite_path = data_dir.join("haldir.db").display().to_string();

    let secrets = load_secrets_for_config(&cfg).expect("secrets");
    let rt1 = HaldirRuntime::start(
        cfg.clone(),
        secrets.clone(),
        RuntimeOptions { quiet: true, install_metrics: true },
    )
    .await
    .expect("start rt1");
    let check1 = rt1.check_addr().expect("check1");
    let admin1 = rt1.admin_addr().expect("admin1");
    let client = reqwest::Client::new();

    for _ in 0..3 {
        let r = client
            .get(format!("http://{check1}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.10")
            .header("X-Original-URI", "/products")
            .send()
            .await
            .expect("check allow");
        assert_eq!(r.status(), StatusCode::OK);
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_797_800_000_000);
    let ip_delivered: IpAddr = "203.0.113.41".parse().expect("ip1");
    let ip_pending: IpAddr = "203.0.113.42".parse().expect("ip2");
    for (idx, ip) in [(1u8, ip_delivered), (2u8, ip_pending)] {
        let action = EnforcementAction::DropIp { ip, ttl_secs: 3600 };
        let cmd = EnforcementCommand::new(action.clone(), None, u64::from(idx), now_ms, 3600);
        rt1.store()
            .record_trip_and_enqueue_atomic_async(
                &CanaryTripRecord {
                    timestamp_ms: now_ms,
                    actor: ActorKey::Ip(ip),
                    canary_id: CanaryId([idx; 8]),
                    kind: CanaryKind::Route,
                    token_hash: [idx; 32],
                    source: "restart_test".to_owned(),
                    action: action.clone(),
                    shadow_mode: false,
                },
                &[cmd],
                &AuditRecord {
                    timestamp_ms: now_ms,
                    actor: ActorKey::Ip(ip),
                    actor_class: ActorClass::Scanner,
                    containment: ContainmentState::Blocked,
                    offense_count: 1,
                    canary_id: Some(CanaryId([idx; 8])),
                    canary_kind: Some(CanaryKind::Route),
                    action: Some(action),
                    decision: "deny_blocked".to_owned(),
                    shadow_mode: false,
                    reason: "restart_persistence".to_owned(),
                },
            )
            .await
            .expect("record ban");
    }

    let m1 = client
        .get(format!("http://{admin1}/metrics"))
        .send()
        .await
        .expect("m1")
        .text()
        .await
        .expect("m1 text");
    let parsed1 = haldir_cli::top::parse_prometheus_metrics(&m1);
    assert!(parsed1.check_allow >= 3, "expected >=3 allows before restart, got {}", parsed1.check_allow);

    rt1.shutdown().await.expect("shutdown rt1");

    // Enqueue a strictly-PENDING ban while daemon is down to verify pending bans rehydrate too!
    let store_offline = haldir_storage::SqliteStore::open(Path::new(&cfg.storage.sqlite_path))
        .expect("open offline");
    let ip_offline_pending: IpAddr = "203.0.113.43".parse().expect("ip3");
    let pend_action = EnforcementAction::DropIp { ip: ip_offline_pending, ttl_secs: 3600 };
    let pend_cmd = EnforcementCommand::new(pend_action.clone(), None, 3, now_ms, 3600);
    store_offline
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: now_ms,
                actor: ActorKey::Ip(ip_offline_pending),
                canary_id: CanaryId([3; 8]),
                kind: CanaryKind::Route,
                token_hash: [3; 32],
                source: "offline_pending".to_owned(),
                action: pend_action.clone(),
                shadow_mode: false,
            },
            &[pend_cmd],
            &AuditRecord {
                timestamp_ms: now_ms,
                actor: ActorKey::Ip(ip_offline_pending),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(CanaryId([3; 8])),
                canary_kind: Some(CanaryKind::Route),
                action: Some(pend_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "offline_pending_ban".to_owned(),
            },
        )
        .expect("record pending ban");
    store_offline.close().expect("close offline");

    let rt2 = HaldirRuntime::start(
        cfg.clone(),
        secrets,
        RuntimeOptions { quiet: true, install_metrics: true },
    )
    .await
    .expect("start rt2");
    let check2 = rt2.check_addr().expect("check2");
    let admin2 = rt2.admin_addr().expect("admin2");

    let m2_before = client
        .get(format!("http://{admin2}/metrics"))
        .send()
        .await
        .expect("m2_before")
        .text()
        .await
        .expect("m2_before text");
    let parsed2_before = haldir_cli::top::parse_prometheus_metrics(&m2_before);
    assert_eq!(
        parsed2_before.check_allow, parsed1.check_allow,
        "allow counter MUST survive restart without reset or double-count"
    );

    let bans_json: serde_json::Value = client
        .get(format!("http://{admin2}/_haldir/admin/bans"))
        .send()
        .await
        .expect("admin bans")
        .json()
        .await
        .expect("bans json");
    let targets: Vec<&str> = bans_json["bans"]
        .as_array()
        .expect("bans array")
        .iter()
        .filter_map(|b| b["target"].as_str())
        .collect();
    assert!(targets.contains(&"203.0.113.41"), "delivered ban missing after restart: {targets:?}");
    assert!(targets.contains(&"203.0.113.42"), "second ban missing after restart: {targets:?}");
    assert!(targets.contains(&"203.0.113.43"), "pending ban missing after restart: {targets:?}");

    for _ in 0..2 {
        let r = client
            .get(format!("http://{check2}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.10")
            .header("X-Original-URI", "/products")
            .send()
            .await
            .expect("check allow rt2");
        assert_eq!(r.status(), StatusCode::OK);
    }
    let m2_after = client
        .get(format!("http://{admin2}/metrics"))
        .send()
        .await
        .expect("m2_after")
        .text()
        .await
        .expect("m2_after text");
    let parsed2_after = haldir_cli::top::parse_prometheus_metrics(&m2_after);
    assert_eq!(
        parsed2_after.check_allow,
        parsed1.check_allow + 2,
        "allow counter must increment monotonically by +2 after restart"
    );

    rt2.shutdown().await.expect("shutdown rt2");
}
