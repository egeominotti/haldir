use haldir_cli::sandbox::build_sandbox_plan;
use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::{DeploymentMode, HaldirConfig, KeyRing};
use tempfile::TempDir;

#[tokio::test]
async fn behavior_kv_path_enters_landlock_rw_plan_and_sample_bps_hot_reloads() {
    let dir = TempDir::new().expect("tempdir");
    let kv_dir = dir.path().join("bkv");
    let kv_path = kv_dir.join("behavior.kv.gz");
    let db_path = dir.path().join("haldir.db");

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    cfg.observability.behavior_kv_path = Some(kv_path.to_string_lossy().into_owned());
    cfg.observability.behavior_kv_allow_sample_bps = 10_000;

    // 1. Landlock sandbox plan MUST allow writing to behavior_kv_path's parent directory.
    let plan = build_sandbox_plan(&cfg, None);
    assert!(
        plan.rw_paths.iter().any(|p| p == &kv_dir),
        "expected {} in sandbox rw_paths: {:?}",
        kv_dir.display(),
        plan.rw_paths
    );

    // 2. Live SIGHUP reload changing ONLY behavior_kv_allow_sample_bps requires NO restart.
    let secrets = LoadedSecrets::from_parts(
        KeyRing::new(1, [0x11u8; 32], Vec::new()),
        [0x22u8; 32],
        None,
        None,
        None,
    );
    let runtime = HaldirRuntime::start(cfg.clone(), secrets.clone(), RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start runtime");

    let mut sampled_cfg = cfg.clone();
    sampled_cfg.observability.behavior_kv_allow_sample_bps = 2_500;
    let summary = runtime
        .reload_config(sampled_cfg.clone(), secrets.clone())
        .await
        .expect("reload sample bps");
    assert!(
        summary.restart_required.is_empty(),
        "tuning behavior_kv_allow_sample_bps must hot-reload without restart, got {:?}",
        summary.restart_required
    );

    // 3. Changing behavior_kv_path MUST flag restart required.
    let mut moved_cfg = sampled_cfg;
    moved_cfg.observability.behavior_kv_path =
        Some(dir.path().join("other/behavior.kv.gz").to_string_lossy().into_owned());
    let summary2 = runtime
        .reload_config(moved_cfg, secrets)
        .await
        .expect("reload moved path");
    assert!(
        summary2.restart_required.iter().any(|f| f.contains("observability")),
        "changing behavior_kv_path must report restart required, got {:?}",
        summary2.restart_required
    );

    runtime.shutdown().await.expect("shutdown");
    assert!(kv_path.exists(), "behavior KV file should be created on startup");
}
