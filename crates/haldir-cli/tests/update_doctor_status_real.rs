use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use haldir_cli::{
    HaldirRuntime, LibcArg, RuntimeOptions, UpdateOptions, load_secrets_for_config,
    run_check_dry_run_with_body, run_doctor, run_init, run_reload_cmd, run_status, run_update,
};
use haldir_core::{HaldirConfig, WafMode};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn current_asset_names() -> (String, String) {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        other => panic!("unsupported test OS {other}"),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => panic!("unsupported test arch {other}"),
    };
    let suffix = if os == "linux" { "-musl" } else { "" };
    let bin = format!("haldir-{os}-{arch}{suffix}");
    let archive = format!("{bin}.tar.gz");
    (bin, archive)
}

fn write_fake_bin(path: &Path, version: &str) {
    fs::write(path, format!("#!/bin/sh\necho \"haldir {version}\"\n")).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_release_tar_gz(dir: &Path, entry_name: &str, archive_name: &str, version: &str) -> (Vec<u8>, String) {
    let stage = dir.join(format!("stage-{version}"));
    fs::create_dir_all(&stage).expect("mkdir stage");
    write_fake_bin(&stage.join(entry_name), version);
    let archive_path = dir.join(archive_name);
    let out = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage)
        .arg(entry_name)
        .output()
        .expect("tar create");
    assert!(out.status.success(), "tar failed: {}", String::from_utf8_lossy(&out.stderr));
    let bytes = fs::read(&archive_path).expect("read archive");
    let sums = format!("{}  {archive_name}\n", sha256_hex(&bytes));
    (bytes, sums)
}

#[derive(Clone)]
struct ReleaseFixtures {
    tag: String,
    archive_name: String,
    archive_bytes: Arc<Mutex<Vec<u8>>>,
    sums_text: Arc<Mutex<String>>,
}

#[tokio::test]
async fn test_haldir_update_loopback_sha256_rollback_tamper_and_offline() {
    let dir = TempDir::new().expect("tempdir");
    let (bin_name, archive_name) = current_asset_names();
    let target_bin = dir.path().join("bin").join("haldir");
    fs::create_dir_all(target_bin.parent().expect("parent")).expect("mkdir bin");
    write_fake_bin(&target_bin, "0.2.5");

    let (archive_v26, sums_v26) = build_release_tar_gz(dir.path(), &bin_name, &archive_name, "0.2.6");
    let fixtures = ReleaseFixtures {
        tag: "v0.2.6".to_owned(),
        archive_name: archive_name.clone(),
        archive_bytes: Arc::new(Mutex::new(archive_v26.clone())),
        sums_text: Arc::new(Mutex::new(sums_v26.clone())),
    };

    let app = Router::new()
        .route(
            "/releases/latest",
            get(|State(f): State<ReleaseFixtures>| async move {
                Redirect::temporary(&format!("/releases/tag/{}", f.tag))
            }),
        )
        .route("/releases/tag/{tag}", get(|| async { (StatusCode::OK, "release page") }))
        .route(
            "/releases/download/{tag}/{file}",
            get(
                |State(f): State<ReleaseFixtures>, AxumPath((_tag, file)): AxumPath<(String, String)>| async move {
                    if file == "SHA256SUMS" {
                        let s = f.sums_text.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        return (StatusCode::OK, s).into_response();
                    }
                    if file == f.archive_name {
                        let b = f.archive_bytes.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        return (StatusCode::OK, b).into_response();
                    }
                    (StatusCode::NOT_FOUND, "not found").into_response()
                },
            ),
        )
        .with_state(fixtures.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    // 1. Insecure remote http:// base URL is rejected fail-closed.
    assert!(
        run_update(UpdateOptions {
            version: "latest".to_owned(),
            check_only: true,
            rollback: false,
            offline_dir: None,
            libc: LibcArg::Auto,
            base_url: Some("http://example.com/haldir".to_owned()),
            target_bin: Some(target_bin.clone()),
            restart_systemd: false,
            dry_run: false,
            force: false,
        })
        .await
        .is_err()
    );

    // 2. --check detects available update without modifying binary.
    let chk = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: true,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(base_url.clone()),
        target_bin: Some(target_bin.clone()),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect("check update");
    assert_eq!(chk.status, "update_available");
    assert!(chk.update_available);
    assert_eq!(chk.current_version, "0.2.5");
    assert_eq!(chk.target_version, "v0.2.6");

    // 3. Real update downloads, verifies SHA-256, validates tar, swaps atomically, keeps .prev.
    let upd = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(base_url.clone()),
        target_bin: Some(target_bin.clone()),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect("apply update");
    assert_eq!(upd.status, "updated");
    assert_eq!(upd.target_version, "haldir 0.2.6");
    assert_eq!(upd.sha256.as_deref(), Some(sha256_hex(&archive_v26).as_str()));

    // 4. Re-running update reports up_to_date without --force.
    let noop = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(base_url.clone()),
        target_bin: Some(target_bin.clone()),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect("noop update");
    assert_eq!(noop.status, "up_to_date");

    // 5. Tampered SHA256SUMS fails closed and leaves 0.2.6 intact.
    *fixtures.sums_text.lock().unwrap_or_else(|e| e.into_inner()) =
        format!("{}  {archive_name}\n", "0".repeat(64));
    let tampered = run_update(UpdateOptions {
        version: "v0.2.6".to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(base_url),
        target_bin: Some(target_bin.clone()),
        restart_systemd: false,
        dry_run: false,
        force: true,
    })
    .await;
    assert!(tampered.is_err(), "tampered SHA256SUMS must fail closed");

    // 6. --rollback atomically restores haldir 0.2.5 from haldir.prev.
    let rb = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: false,
        rollback: true,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: None,
        target_bin: Some(target_bin.clone()),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect("rollback");
    assert_eq!(rb.status, "rolled_back");
    assert_eq!(rb.target_version, "haldir 0.2.5");

    // 7. Air-gapped --offline-dir update installs 0.2.7 cleanly without network.
    let offline_dir = dir.path().join("offline");
    fs::create_dir_all(&offline_dir).expect("mkdir offline");
    let (_, sums_v27) = build_release_tar_gz(&offline_dir, "haldir", &archive_name, "0.2.7");
    fs::write(offline_dir.join("SHA256SUMS"), &sums_v27).expect("write offline sums");
    let off = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: Some(offline_dir),
        libc: LibcArg::Auto,
        base_url: None,
        target_bin: Some(target_bin),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect("offline update");
    assert_eq!(off.status, "updated");
    assert_eq!(off.target_version, "haldir 0.2.7");

    srv.abort();
}

#[tokio::test]
async fn test_haldir_doctor_status_reload_validation_and_waf_check() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    run_init(&cfg_path, &data_dir, false).expect("haldir init");

    let raw = fs::read_to_string(&cfg_path).expect("read cfg");
    let mut cfg = HaldirConfig::from_toml(&raw).expect("parse cfg");
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = None;
    cfg.ssh.enabled = false;
    cfg.shadow_mode = false;
    cfg.waf.enabled = true;
    cfg.waf.mode = WafMode::Block;
    cfg.storage.sqlite_path = data_dir.join("haldir.db").display().to_string();

    // 1. Offline Zero-Rule WAF dry-run via `haldir check` catches SSTI and NoSQLi, allows benign.
    let ssti = run_check_dry_run_with_body(
        &cfg_path,
        &cfg,
        "GET",
        "/render?q={{7*7}}",
        &[],
        None,
        None,
    )
    .expect("check ssti");
    assert_eq!(ssti.decision, "block");
    assert!(ssti.matched.as_deref().unwrap_or("").contains("syntactic_ssti"));

    let nosqli = run_check_dry_run_with_body(
        &cfg_path,
        &cfg,
        "POST",
        "/api/login",
        &["Content-Type: application/json".to_owned()],
        Some(br#"{"password":{"$ne":null}}"#),
        None,
    )
    .expect("check nosqli");
    assert_eq!(nosqli.decision, "block");
    assert!(nosqli.matched.as_deref().unwrap_or("").contains("syntactic_nosqli"));

    let benign = run_check_dry_run_with_body(&cfg_path, &cfg, "GET", "/products/bag", &[], None, None)
        .expect("check benign");
    assert_eq!(benign.decision, "allow");

    // 2. Start live HaldirRuntime, write bound admin_listen_addr into cfg_path, run doctor & status.
    let secrets = load_secrets_for_config(&cfg).expect("secrets");
    let rt = HaldirRuntime::start(
        cfg.clone(),
        secrets,
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start runtime");
    let admin_addr = rt.admin_addr().expect("admin bound");
    let updated_toml = raw.replace(
        "admin_listen_addr = \"127.0.0.1:9090\"",
        &format!("admin_listen_addr = \"{admin_addr}\""),
    );
    fs::write(&cfg_path, updated_toml).expect("rewrite cfg");

    let doc = run_doctor(Some(&cfg_path)).await.expect("doctor");
    assert!(doc.healthy, "doctor checks: {:?}", doc.checks);
    assert!(doc.checks.iter().any(|c| c.name == "daemon" && c.status == "ok"));

    let missing_doc = run_doctor(Some(&dir.path().join("missing.toml"))).await.expect("missing doc");
    assert!(!missing_doc.healthy);

    let st = run_status(Some(&cfg_path)).await.expect("status");
    assert!(st.online);
    assert!(st.canaries_active >= 1);

    // 3. `haldir reload` rejects invalid TOML BEFORE trying to signal any PID.
    let bad_cfg = dir.path().join("broken.toml");
    fs::write(&bad_cfg, "mode = \"not_a_real_mode\"\n").expect("write bad toml");
    assert!(run_reload_cmd(Some(&bad_cfg), Some(999_999)).await.is_err());

    rt.shutdown().await.expect("shutdown");
}
