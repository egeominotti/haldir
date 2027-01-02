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

#[test]
fn bans_hard_benign_exports_zero_pii_ip_hashes_matching_behavior_kv() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use haldir_core::derive_behavior_ip_hash;
    use haldir_storage::SqliteStore;

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let db_path = dir.path().join("haldir.db");
    let node_key_path = dir.path().join("haldir-node.key");

    let node_secret = [0x7au8; 32];
    let hex_key: String = node_secret.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&node_key_path, format!("{hex_key}\n")).expect("write node key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&node_key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    let toml_cfg = format!(
        "mode = \"forward_auth\"\nshadow_mode = false\n[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\n[ssh]\nenabled = false\n[storage]\nsqlite_path = \"{}\"\n",
        db_path.display()
    );
    std::fs::write(&cfg_path, toml_cfg).expect("write toml");

    let store = SqliteStore::open(&db_path).expect("open store");
    let v4 = Ipv4Addr::new(203, 0, 113, 42);
    let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, 9);
    store.unban_cidr(ipnet::IpNet::V4(ipnet::Ipv4Net::new(v4, 32).expect("v4"))).expect("unban v4");
    store.unban_cidr(ipnet::IpNet::V6(ipnet::Ipv6Net::new(v6, 64).expect("v6"))).expect("unban v6");
    drop(store);

    let bin = env!("CARGO_BIN_EXE_haldir");
    let out = std::process::Command::new(bin)
        .args(["bans", "hard-benign", "--config", cfg_path.to_str().expect("utf8")])
        .output()
        .expect("run haldir bans hard-benign");
    assert!(
        out.status.success(),
        "failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("203.0.113.42"), "raw IPv4 must never leak");
    assert!(!stdout.contains("2001:db8"), "raw IPv6 must never leak");

    let expected_v4 = format!("ip={:012x}", derive_behavior_ip_hash(&node_secret, &v4.to_ipv6_mapped().octets()));
    let expected_v6 = format!("ip={:012x}", derive_behavior_ip_hash(&node_secret, &v6.octets()));
    assert!(stdout.contains(&expected_v4), "missing {expected_v4} in:\n{stdout}");
    assert!(stdout.contains(&expected_v6), "missing {expected_v6} in:\n{stdout}");
}
