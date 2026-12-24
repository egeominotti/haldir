//! The daemon writes repeated kernel trips as one row plus a summary, also when it is stopped
//! before the summary was due. Real runtime, real JSONL file, real SQLite.

use std::sync::Arc;
use std::time::{Duration, Instant};

use haldir_cli::runtime::{HaldirRuntime, RuntimeOptions};
use haldir_cli::secrets::LoadedSecrets;
use haldir_core::{DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::PqSigningKeyPair;
use haldir_storage::SqliteStore;
use tempfile::TempDir;

#[tokio::test]
async fn shutdown_writes_the_count_of_repeats_not_reported_yet() {
    let dir = TempDir::new().expect("tempdir");
    let log = dir.path().join("tetragon.jsonl");
    let line = r#"{"node_name":"web-01","process_kprobe":{"process":{"pid":812},"function_name":"__x64_sys_ptrace","action":"KPROBE_ACTION_POST","policy_name":"haldir-anti-rce"}}"#;
    // A different event at the end shows when the whole file has been read.
    let last = line.replace("__x64_sys_ptrace", "security_bprm_check");
    std::fs::write(&log, format!("{line}\n").repeat(2_000) + &last + "\n").expect("write log");

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = false;
    cfg.ssh.enabled = false;
    let db = dir.path().join("flood.db");
    cfg.storage.sqlite_path = db.to_string_lossy().into_owned();
    cfg.tetragon.enabled = true;
    cfg.tetragon.json_log_path = Some(log.to_string_lossy().into_owned());
    let secrets = LoadedSecrets::from_parts(
        KeyRing::new(1, [0x55; 32], Vec::new()),
        [0x33; 32],
        None,
        None,
        Some(Arc::new(PqSigningKeyPair::generate().expect("keygen"))),
    );
    let options = RuntimeOptions { quiet: true, install_metrics: false };
    let rt = HaldirRuntime::start(cfg, secrets, options).await.expect("start");
    let deadline = Instant::now() + Duration::from_secs(10);
    while rt.store().count_rows().expect("counts").canary_trips < 2 {
        assert!(Instant::now() < deadline, "trips not stored");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    rt.shutdown().await.expect("shutdown");

    let store = SqliteStore::open(&db).expect("reopen");
    let audits = store.list_audit_events(100).expect("audits");
    let reasons: Vec<&str> = audits.iter().map(|a| a.reason.as_str()).collect();
    let what = "rule=haldir-anti-rce hook=__x64_sys_ptrace binary=unknown pid=812";
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert_eq!(reasons[0], format!("kernel_canary_tripped ({what})"));
    assert!(reasons[1].contains("security_bprm_check"), "{reasons:?}");
    assert!(reasons[2].starts_with("kernel_canary_tripped (repeated=1999 window_secs="), "{reasons:?}");
    assert!(reasons[2].ends_with(&format!("last: {what})")), "{reasons:?}");
}
