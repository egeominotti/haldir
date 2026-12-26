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
    let doc_text = haldir_cli::format_doctor_report(&doc);
    assert!(!doc_text.contains("(haldir "), "doctor header must not duplicate 'haldir': {doc_text}");
    assert!(doc_text.starts_with("Haldir Doctor (v"));

    // Verify Linux kernel Landlock LSM parsing (Linux 6.1 vs Linux 5.10 without Landlock).
    use haldir_cli::doctor_cmd::{format_linux_kernel_detail, kernel_lsm_supports_landlock};
    assert!(kernel_lsm_supports_landlock("lockdown,capability,landlock,yama,apparmor,bpf"));
    assert!(!kernel_lsm_supports_landlock("lockdown,capability,yama,apparmor,tomoyo"));
    assert!(format_linux_kernel_detail(true, Some(true)).contains("XDP & Landlock supported"));
    assert!(
        format_linux_kernel_detail(true, Some(false)).contains("Landlock unavailable on this kernel")
    );

    // World-writable config file (`0666`) MUST trigger a doctor `files` warning.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = fs::metadata(&cfg_path).expect("meta").permissions().mode();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o666)).expect("chmod 0666");
        let ww_doc = run_doctor(Some(&cfg_path)).await.expect("ww doctor");
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(orig_mode)).expect("restore mode");
        assert!(
            ww_doc.checks.iter().any(|c| c.name == "files" && c.status == "warn" && c.detail.contains("world-writable")),
            "expected world-writable warning: {:?}",
            ww_doc.checks
        );
    }

    let missing_doc = run_doctor(Some(&dir.path().join("missing.toml"))).await.expect("missing doc");
    assert!(!missing_doc.healthy);

    let st = run_status(Some(&cfg_path)).await.expect("status");
    assert!(st.online);
    assert!(st.canaries_active >= 1);
    let st_text = haldir_cli::format_status_output(&st);
    assert!(!st_text.contains("Haldir haldir "), "status header must not duplicate 'haldir': {st_text}");
    assert!(st_text.starts_with("Haldir v"));

    // Verify WordPress mu-plugin skips duplicate RFC 8288 Link header behind forward_auth.
    let wp_php = haldir_cli::render_wp_mu_plugin("tok_test");
    assert!(wp_php.contains("empty( $_SERVER['HTTP_LINK'] )"));

    // Verify forensic JSON report terminates with a POSIX newline.
    let rendered_json = haldir_cli::report::run_report(haldir_cli::report::ReportOptions {
        config_path: Some(cfg_path.clone()),
        sqlite_path: None,
        actor_filter: None,
        format: haldir_cli::ReportFormatArg::Json,
        since_hours: 1,
        limit: 100,
        output: None,
    })
    .expect("run report json");
    assert!(rendered_json.ends_with('\n'), "JSON report must end with trailing newline");

    // 3. `haldir reload` rejects invalid TOML BEFORE trying to signal any PID.
    let bad_cfg = dir.path().join("broken.toml");
    fs::write(&bad_cfg, "mode = \"not_a_real_mode\"\n").expect("write bad toml");
    assert!(run_reload_cmd(Some(&bad_cfg), Some(999_999)).await.is_err());

    rt.shutdown().await.expect("shutdown");
}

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

#[tokio::test]
async fn test_startup_rehydration_escalates_existing_multi_session_ip_to_ip_tarpit() {
    use haldir_core::{
        ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
        ContainmentState, EnforcementAction, EnforcementCommand,
    };
    use haldir_storage::SqliteStore;
    use std::net::IpAddr;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("rehydrate_esc.db");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;

    let attacker_ip: IpAddr = "198.51.100.77".parse().expect("ip");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    for idx in 1u8..=3 {
        let actor = ActorKey::Session { ip: attacker_ip, fingerprint: [idx; 16] };
        let action = EnforcementAction::TarpitIp { actor: actor.clone(), ttl_secs: 3600 };
        let cmd = EnforcementCommand::new(action.clone(), Some(CanaryId([idx; 8])), 1, now_ms, 3600);
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: now_ms,
                    actor: actor.clone(),
                    canary_id: CanaryId([idx; 8]),
                    kind: CanaryKind::Route,
                    token_hash: [idx; 32],
                    source: "pre_v029_session".to_owned(),
                    action: action.clone(),
                    shadow_mode: false,
                },
                &[cmd],
                &AuditRecord {
                    timestamp_ms: now_ms,
                    actor,
                    actor_class: ActorClass::Unknown,
                    containment: ContainmentState::Blocked,
                    offense_count: 1,
                    canary_id: Some(CanaryId([idx; 8])),
                    canary_kind: Some(CanaryKind::Route),
                    action: Some(action),
                    decision: "deny_blocked".to_owned(),
                    shadow_mode: false,
                    reason: "hard_canary_tripped".to_owned(),
                },
            )
            .expect("seed session");
    }
    store.close().expect("close seed store");

    let mut cfg = HaldirConfig::from_toml(
        r#"
mode = "forward_auth"
shadow_mode = false
nat_safe_inline_blocking = true
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:0"
admin_listen_addr = "127.0.0.1:0"
check_listen_addr = "127.0.0.1:0"
[ssh]
enabled = false
"#,
    )
    .expect("parse cfg");
    let key_path = dir.path().join("haldir-node.key");
    fs::write(&key_path, "11".repeat(32)).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }
    cfg.storage.sqlite_path = db_path.display().to_string();
    let secrets = load_secrets_for_config(&cfg).expect("secrets");

    let rt = HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start rt");
    let check_addr = rt.check_addr().expect("check_addr");
    let client = reqwest::Client::new();

    // Brand-new Chrome/136 User-Agent from the same IP with 3 rehydrated sessions MUST be tarpitted!
    let fresh_ua = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.77")
        .header("X-Original-URI", "/wp-login.php")
        .header("User-Agent", "Mozilla/5.0 Chrome/136.0.0.0 Safari/537.36")
        .header("Accept-Language", "it-IT,it;q=0.9")
        .send()
        .await
        .expect("fresh ua check");
    assert_eq!(
        fresh_ua.status(),
        StatusCode::FORBIDDEN,
        "fresh Chrome/136 must be immediately tarpitted when IP already has >=3 rehydrated sessions"
    );
    assert_eq!(fresh_ua.headers().get("x-haldir-decision").expect("decision"), "tarpit");
    assert_eq!(fresh_ua.headers().get("x-haldir-action").expect("action"), "tarpit");

    rt.shutdown().await.expect("shutdown rt");
}

#[tokio::test]
async fn test_startup_rehydration_escalates_ipv6_multi_session_64_to_tarpit_cidr() {
    use haldir_core::{
        ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
        ContainmentState, EnforcementAction, EnforcementCommand,
    };
    use haldir_storage::SqliteStore;
    use std::net::IpAddr;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("rehydrate_v6_cidr.db");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;

    let store = SqliteStore::open(&db_path).expect("open sqlite");
    for (idx, ip_str) in [
        (1u8, "2001:db8:beef:42::11"),
        (2u8, "2001:db8:beef:42::22"),
        (3u8, "2001:db8:beef:42::33"),
    ] {
        let ip: IpAddr = ip_str.parse().expect("v6");
        let actor = ActorKey::Session { ip, fingerprint: [idx; 16] };
        let action = EnforcementAction::TarpitIp { actor: actor.clone(), ttl_secs: 3600 };
        let cmd = EnforcementCommand::new(action.clone(), Some(CanaryId([idx; 8])), 1, now_ms, 3600);
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: now_ms,
                    actor: actor.clone(),
                    canary_id: CanaryId([idx; 8]),
                    kind: CanaryKind::Route,
                    token_hash: [idx; 32],
                    source: "ipv6_privacy_session".to_owned(),
                    action: action.clone(),
                    shadow_mode: false,
                },
                &[cmd],
                &AuditRecord {
                    timestamp_ms: now_ms,
                    actor,
                    actor_class: ActorClass::Unknown,
                    containment: ContainmentState::Tarpitted,
                    offense_count: 1,
                    canary_id: Some(CanaryId([idx; 8])),
                    canary_kind: Some(CanaryKind::Route),
                    action: Some(action),
                    decision: "serve_tarpit".to_owned(),
                    shadow_mode: false,
                    reason: "hard_canary_tripped".to_owned(),
                },
            )
            .expect("seed v6 session");
    }
    store.close().expect("close seed store");

    let mut cfg = HaldirConfig::from_toml(
        r#"
mode = "forward_auth"
shadow_mode = false
nat_safe_inline_blocking = true
trusted_proxies = ["127.0.0.1/8"]
[http]
enabled = true
listen_addr = "127.0.0.1:0"
admin_listen_addr = "127.0.0.1:0"
check_listen_addr = "127.0.0.1:0"
[ssh]
enabled = false
[enforce]
ipv6_prefix_ban_len = 64
"#,
    )
    .expect("parse cfg");
    let key_path = dir.path().join("haldir-node.key");
    fs::write(&key_path, "22".repeat(32)).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }
    cfg.storage.sqlite_path = db_path.display().to_string();
    let secrets = load_secrets_for_config(&cfg).expect("secrets");

    let rt = HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start rt");
    let check_addr = rt.check_addr().expect("check_addr");
    let client = reqwest::Client::new();

    // Brand-new 4th IPv6 address in the same /64 MUST be immediately tarpitted on boot!
    let fresh_v6 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "2001:db8:beef:42::99")
        .header("X-Original-URI", "/wp-login.php")
        .header("User-Agent", "Mozilla/5.0 Chrome/138.0.0.0 Safari/537.36")
        .header("Accept-Language", "it-IT,it;q=0.9")
        .send()
        .await
        .expect("fresh v6 check");
    assert_eq!(fresh_v6.status(), StatusCode::FORBIDDEN);
    assert_eq!(fresh_v6.headers().get("x-haldir-decision").expect("decision"), "tarpit");

    // Different /64 remains allowed.
    let other_v6 = client
        .get(format!("http://{check_addr}/_haldir/check"))
        .header("X-Forwarded-For", "2001:db8:beef:99::1")
        .header("X-Original-URI", "/shop")
        .header("User-Agent", "Mozilla/5.0 Chrome/138.0.0.0 Safari/537.36")
        .send()
        .await
        .expect("other v6 check");
    assert_eq!(other_v6.status(), StatusCode::OK);

    rt.shutdown().await.expect("shutdown rt");
}

#[test]
fn test_doctor_non_root_service_config_permission_diagnostics() {
    use haldir_cli::doctor_cmd::{
        can_identity_read_file, can_identity_traverse_dir, evaluate_service_file_access,
        parse_systemd_service_user, resolve_service_identity_from_etc,
    };
    use std::path::Path;

    let unit = r#"
[Unit]
Description=Haldir
[Service]
# User=commented
User=haldir
ExecStart=/usr/local/bin/haldir serve --config /etc/haldir/haldir.toml
"#;
    assert_eq!(parse_systemd_service_user(unit).as_deref(), Some("haldir"));

    let passwd = "root:x:0:0:root:/root:/bin/bash\nhaldir:x:998:997:Haldir Daemon:/var/lib/haldir:/usr/sbin/nologin\n";
    let group = "root:x:0:\nhaldir:x:997:\nssl-cert:x:115:haldir,caddy\n";
    let svc = resolve_service_identity_from_etc("haldir", passwd, group).expect("resolve haldir");
    assert_eq!(svc.uid, 998);
    assert_eq!(svc.primary_gid, 997);
    assert_eq!(svc.supplementary_gids, vec![115]);

    // Cycle-20 exact bug: `/etc/haldir/haldir.toml` is 0600 root:root -> NOT readable by User=haldir!
    assert!(!can_identity_read_file(0, 0, 0o600, &svc));
    let err = evaluate_service_file_access(
        "config",
        Path::new("/etc/haldir/haldir.toml"),
        0,
        0,
        0o600,
        Some((0, 997, 0o750)),
        &svc,
    )
    .expect("must flag 0600 root:root unreadable by haldir");
    assert!(err.contains("0600") && err.contains("haldir") && err.contains("0640"), "unexpected msg: {err}");

    // Fixed perms: 0640 root:haldir inside 0750 root:haldir -> readable!
    assert!(can_identity_read_file(0, 997, 0o640, &svc));
    assert!(can_identity_traverse_dir(0, 997, 0o750, &svc));
    assert!(
        evaluate_service_file_access(
            "config",
            Path::new("/etc/haldir/haldir.toml"),
            0,
            997,
            0o640,
            Some((0, 997, 0o750)),
            &svc,
        )
        .is_none()
    );

    // Supplementary group (ssl-cert gid 115) can read 0640 root:ssl-cert TLS key!
    assert!(can_identity_read_file(0, 115, 0o640, &svc));
    // Non-traversable parent dir (0700 root:root) MUST fail even if file is 0640 root:haldir!
    let dir_err = evaluate_service_file_access(
        "config",
        Path::new("/etc/haldir/haldir.toml"),
        0,
        997,
        0o640,
        Some((0, 0, 0o700)),
        &svc,
    )
    .expect("must flag non-traversable parent dir");
    assert!(dir_err.contains("directory") && dir_err.contains("0700"), "unexpected dir msg: {dir_err}");
}

#[tokio::test]
async fn test_doctor_warns_on_wildcard_peer_listen_addr_and_reports_peer_count() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    run_init(&cfg_path, &data_dir, false).expect("haldir init");
    let toml_out = format!(
        "mode = \"forward_auth\"\nshadow_mode = false\n\n[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\npeer_listen_addr = \"0.0.0.0:9092\"\n\n[ssh]\nenabled = false\n\n[storage]\nsqlite_path = \"{}\"\n\n[enforce]\npeer_urls = [\"http://100.90.9.94:9092\"]\npeer_secret_env = \"HALDIR_PEER_SECRET\"\n",
        data_dir.join("haldir.db").display()
    );
    fs::write(&cfg_path, toml_out).expect("write wildcard peer cfg");

    let doc = run_doctor(Some(&cfg_path)).await.expect("doctor");
    assert!(
        doc.checks.iter().any(|c| c.name == "config" && c.status == "ok" && c.detail.contains("peers=1")),
        "expected peers=1 in doctor config check: {:?}",
        doc.checks
    );
    assert!(
        doc.checks.iter().any(|c| c.name == "peer_bind" && c.status == "warn" && c.detail.contains("0.0.0.0:9092")),
        "expected peer_bind warning for 0.0.0.0:9092: {:?}",
        doc.checks
    );
}

fn update_options(version: &str, base_url: String, target_bin: &Path) -> UpdateOptions {
    UpdateOptions {
        version: version.to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(base_url),
        target_bin: Some(target_bin.to_path_buf()),
        restart_systemd: false,
        dry_run: false,
        force: false,
    }
}

async fn serve_releases(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

#[tokio::test]
async fn a_failing_release_server_is_not_reported_as_an_update() {
    let dir = TempDir::new().expect("tempdir");
    let target_bin = dir.path().join("haldir");
    write_fake_bin(&target_bin, "0.2.5");
    for (status, expected) in [(StatusCode::SERVICE_UNAVAILABLE, "503"), (StatusCode::OK, "latest release tag")] {
        let base = serve_releases(Router::new().route("/releases/latest", get(move || async move { status }))).await;
        let mut opts = update_options("latest", base, &target_bin);
        opts.check_only = true;
        let err = run_update(opts).await.expect_err("no release was resolved").to_string();
        assert!(err.contains(expected), "{err}");
    }
}

#[tokio::test]
async fn a_missing_or_broken_target_is_repaired_and_the_good_backup_kept() {
    let dir = TempDir::new().expect("tempdir");
    let (bin_name, archive_name) = current_asset_names();
    let own = env!("CARGO_PKG_VERSION");
    let (archive, sums) = build_release_tar_gz(dir.path(), &bin_name, &archive_name, own);
    let base = serve_releases(Router::new().route(
        "/releases/download/{tag}/{file}",
        get(move |AxumPath((_tag, file)): AxumPath<(String, String)>| async move {
            if file == "SHA256SUMS" { sums.into_bytes() } else { archive }
        }),
    ))
    .await;
    let runs = |path: &Path| Command::new(path).arg("--version").output().is_ok_and(|out| out.status.success());

    let missing = dir.path().join("missing").join("haldir");
    let out = run_update(update_options(own, base.clone(), &missing)).await.expect("install");
    assert_eq!((out.status, out.current_version.as_str()), ("updated", "none"));
    assert!(runs(&missing), "nothing was installed");

    let broken = dir.path().join("haldir");
    let backup = dir.path().join("haldir.prev");
    write_fake_bin(&backup, "0.2.5");
    write_fake_bin(&broken, own);
    fs::write(&broken, "#!/bin/sh\nexit 1\n").expect("break the binary");
    let mut check = update_options(own, base.clone(), &broken);
    check.check_only = true;
    assert_eq!(run_update(check).await.expect("check").status, "update_available");
    let out = run_update(update_options(own, base, &broken)).await.expect("repair");
    assert_eq!((out.status, out.current_version.as_str()), ("updated", "unknown"));
    assert!(runs(&broken), "the broken binary is still there");
    let kept = fs::read_to_string(&backup).expect("backup");
    assert!(kept.contains("0.2.5"), "the rollback copy was replaced by the broken binary: {kept}");
}
