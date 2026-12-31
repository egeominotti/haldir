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
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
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
    use haldir_cli::doctor_cmd::{format_linux_kernel_detail, kernel_lsm_supports_landlock, kernel_runs_xdp};
    assert!(kernel_lsm_supports_landlock("lockdown,capability,landlock,yama,apparmor,bpf"));
    assert!(!kernel_lsm_supports_landlock("lockdown,capability,yama,apparmor,tomoyo"));
    assert!(format_linux_kernel_detail(true, Some(true), true).contains("XDP & Landlock supported"));
    assert!(
        format_linux_kernel_detail(true, Some(false), true).contains("Landlock unavailable on this kernel")
    );
    // Debian 10 refuses the XDP program, Debian 11 takes it.
    assert!(!kernel_runs_xdp("4.19.0-27-cloud-amd64\n"));
    assert!(kernel_runs_xdp("5.10.0-46-cloud-amd64\n") && kernel_runs_xdp("6.12.118+deb13-amd64\n"));
    assert!(!format_linux_kernel_detail(true, Some(false), false).contains("XDP supported"));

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

/// A restart must not turn the bans of single sessions over a volume limit into one of the whole office.
#[tokio::test]
async fn a_restart_does_not_ban_the_address_of_an_office_over_the_request_limit() {
    let dir = TempDir::new().expect("tempdir");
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
[waf]
enabled = true
rate_limit_rpm = 2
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
    cfg.storage.sqlite_path = dir.path().join("office.db").display().to_string();
    let client = reqwest::Client::new();
    let ask = |addr: std::net::SocketAddr, browser: String| {
        client
            .get(format!("http://{addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.78")
            .header("X-Forwarded-Uri", "/shop/")
            .header("User-Agent", browser)
            .send()
    };
    let start = || {
        let secrets = load_secrets_for_config(&cfg).expect("secrets");
        HaldirRuntime::start(cfg.clone(), secrets, RuntimeOptions { quiet: true, install_metrics: false })
    };

    let rt = start().await.expect("start rt");
    let addr = rt.check_addr().expect("check_addr");
    for n in 0..8 {
        let status = ask(addr, format!("colleague/{n}")).await.expect("check").status();
        assert_eq!(status, if n < 2 { StatusCode::OK } else { StatusCode::FORBIDDEN }, "colleague {n}");
    }
    rt.shutdown().await.expect("shutdown rt");

    let rt = start().await.expect("start again");
    let addr = rt.check_addr().expect("check_addr");
    assert_eq!(ask(addr, "colleague/9".to_owned()).await.expect("check").status(), StatusCode::OK);
    assert_eq!(ask(addr, "colleague/7".to_owned()).await.expect("check").status(), StatusCode::FORBIDDEN, "still banned");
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
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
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
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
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

#[cfg(unix)]
fn write_script(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

/// Runs the real `haldir update` on `<dir>/haldir`, with `systemctl` replaced by a script that notes
/// its calls. No service of this machine is asked or touched.
#[cfg(unix)]
fn update_with_systemctl(dir: &Path, systemctl: &str, args: &[&str]) -> (std::process::Output, String) {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("mkdir");
    let _ = fs::remove_file(bin.join("calls"));
    let head = "#!/bin/sh\ndir=$(dirname \"$0\")\necho \"$*\" >> \"$dir/calls\"\n";
    write_script(&bin.join("systemctl"), &format!("{head}{systemctl}"));
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH"));
    let out = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .env("PATH", path)
        .arg("update")
        .args(args)
        .arg("--target-bin")
        .arg(dir.join("haldir"))
        .output()
        .expect("haldir update");
    (out, fs::read_to_string(bin.join("calls")).unwrap_or_default())
}

/// A directory that holds `installed` as `haldir` and `release` as an offline release.
#[cfg(unix)]
fn offline_release(installed: &str, release: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write_fake_bin(&dir.path().join("haldir"), installed);
    let (bin_name, archive_name) = current_asset_names();
    let (_, sums) = build_release_tar_gz(dir.path(), &bin_name, &archive_name, release);
    fs::write(dir.path().join("SHA256SUMS"), sums).expect("sums");
    dir
}

/// `systemctl restart` succeeds as soon as the process was started, whatever it does next.
#[cfg(unix)]
#[test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
fn an_update_whose_service_does_not_stay_up_is_an_error() {
    // The new daemon ends after the third look; `activating` is the pause of a crash loop.
    let ends = "case $1 in\n restart) : > $dir/up ;;\n is-active) echo x >> $dir/looks\n  [ -e $dir/up ] || exit 0\n  [ $(grep -c x $dir/looks) -lt 4 ] || { echo activating; exit 3; } ;;\nesac\n";
    let dir = offline_release("0.3.7", "0.3.8");
    let offline = dir.path().display().to_string();
    let (out, calls) = update_with_systemctl(dir.path(), ends, &["--restart-systemd", "--offline-dir", &offline]);
    assert!(calls.contains("restart haldir.service"), "{calls}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the service is down, but: {}", String::from_utf8_lossy(&out.stdout));
    assert!(err.contains("journalctl -u haldir") && err.contains("--rollback --restart-systemd"), "{err}");

    // The way back is checked in the same way.
    let _ = fs::remove_file(dir.path().join("bin/looks"));
    let (out, calls) = update_with_systemctl(dir.path(), ends, &["--rollback", "--restart-systemd"]);
    assert!(calls.contains("restart haldir.service"), "{calls}");
    assert!(!out.status.success(), "the service is down, but: {}", String::from_utf8_lossy(&out.stdout));
    assert!(fs::read_to_string(dir.path().join("haldir")).expect("binary").contains("0.3.7"));
}

#[cfg(unix)]
#[test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
fn an_update_restarts_a_service_that_was_down_but_not_one_that_was_stopped() {
    for (state, restarted) in [("active", true), ("failed", true), ("activating", true), ("inactive", false)] {
        let script = format!(
            "case $1 in\n restart) : > $dir/up ;;\n is-active) [ ! -e $dir/up ] || {{ echo active; exit 0; }}\n  echo {state}; [ {state} = active ] || exit 3 ;;\nesac\n"
        );
        let dir = offline_release("0.3.7", "0.3.8");
        let offline = dir.path().display().to_string();
        let args = ["--json", "--restart-systemd", "--offline-dir", &offline];
        let (out, calls) = update_with_systemctl(dir.path(), &script, &args);
        assert!(out.status.success(), "{state}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(calls.contains("restart haldir.service"), restarted, "{state}: {calls}");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!((&json["status"], &json["systemd_restarted"]), (&"updated".into(), &restarted.into()));
        assert_eq!(json["systemd_note"].as_str().is_some_and(|n| n.contains("not restarted")), !restarted, "{json}");
    }
}

/// The file on disk is new, but nobody knows that of the running process.
#[cfg(unix)]
#[test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
fn a_requested_restart_happens_even_if_the_file_is_already_new() {
    let dir = TempDir::new().expect("tempdir");
    write_fake_bin(&dir.path().join("haldir"), "0.3.8");
    // An explicit version needs no network.
    let current = ["--version", "0.3.8", "--base-url", "http://127.0.0.1:9", "--restart-systemd"];
    let (out, calls) = update_with_systemctl(dir.path(), "", &current);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(calls.contains("restart haldir.service"), "not restarted: {calls:?} {text}");
    assert!(text.contains("status: up_to_date") && text.contains("systemd: restarted haldir.service"), "{text}");

    for plan_only in ["--check", "--dry-run"] {
        let (out, calls) = update_with_systemctl(dir.path(), "", &[&current[..], &[plan_only]].concat());
        assert!(out.status.success(), "{plan_only}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(calls, "", "{plan_only} only looks");
    }
}

/// A nightly job must not restart a daemon that already runs the installed file.
#[cfg(target_os = "linux")]
#[test]
fn a_service_that_runs_the_installed_file_is_not_restarted_again() {
    let spawn_idle = |bin: &Path| {
        (0..100)
            .find_map(|_| {
                match Command::new(bin)
                    .args(["top", "--metrics-url", "http://127.0.0.1:9/metrics", "--interval-ms", "60000"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        None
                    }
                    started => Some(started.expect("daemon")),
                }
            })
            .expect("daemon")
    };
    let dir = TempDir::new().expect("tempdir");
    let program = dir.path().join("haldir");
    fs::copy(env!("CARGO_BIN_EXE_haldir"), &program).expect("copy");
    let mut daemon = spawn_idle(&program);
    let show = format!("[ $1 != show ] || echo {}\n", daemon.id());
    let ver = env!("CARGO_PKG_VERSION");
    let current = ["--version", ver, "--base-url", "http://127.0.0.1:9", "--restart-systemd"];
    let (out, calls) = update_with_systemctl(dir.path(), &show, &current);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && !calls.contains("restart"), "{calls} {text}");
    assert!(text.contains("already runs"), "{text}");

    // Replaced on disk, as an update does it.
    fs::copy(env!("CARGO_BIN_EXE_haldir"), dir.path().join("new")).expect("copy");
    fs::rename(dir.path().join("new"), &program).expect("rename");
    let (out, calls) = update_with_systemctl(dir.path(), &show, &current);
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(calls.contains("restart haldir.service"), "the old program goes on running: {calls}");

    // When haldir.service executes a different binary than --target-bin, never restart it.
    let other_bin = dir.path().join("other-haldir");
    fs::copy(env!("CARGO_BIN_EXE_haldir"), &other_bin).expect("copy other haldir");
    let mut other = spawn_idle(&other_bin);
    let show_other = format!("[ $1 != show ] || echo {}\n", other.id());
    let (out, calls) = update_with_systemctl(dir.path(), &show_other, &current);
    let _ = other.kill();
    let _ = other.wait();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && !calls.contains("restart"), "{calls} {text}");
    assert!(text.contains("not restarted"), "{text}");
}

/// A second name for the old `.prev` sees every write into that file, but not a replacement.
#[cfg(unix)]
#[tokio::test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
async fn an_update_never_writes_into_the_copy_that_a_rollback_needs() {
    let dir = offline_release("0.2.6", "0.2.7");
    let (target, prev, witness) =
        (dir.path().join("haldir"), dir.path().join("haldir.prev"), dir.path().join("witness"));
    write_fake_bin(&prev, "0.2.5");
    fs::hard_link(&prev, &witness).expect("second name");
    let mut opts = update_options("latest", String::new(), &target);
    opts.offline_dir = Some(dir.path().to_path_buf());
    run_update(opts).await.expect("update");
    assert!(fs::read_to_string(&prev).expect("prev").contains("0.2.6"));
    assert!(fs::read_to_string(&witness).expect("witness").contains("0.2.5"), "the good copy was overwritten in place");
}

/// An automated roll-out repeats an update that failed. The rollback copy has to survive that.
#[cfg(unix)]
#[tokio::test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
async fn a_repeated_update_keeps_the_version_to_go_back_to() {
    let dir = offline_release("0.2.6", "0.2.7");
    let target = dir.path().join("haldir");
    let mut opts = update_options("latest", String::new(), &target);
    opts.offline_dir = Some(dir.path().to_path_buf());
    for _ in 0..2 {
        assert_eq!(run_update(opts.clone()).await.expect("update").target_version, "haldir 0.2.7");
    }
    opts.rollback = true;
    assert_eq!(run_update(opts).await.expect("rollback").target_version, "haldir 0.2.6");
}

#[cfg(unix)]
#[tokio::test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
async fn a_failed_update_leaves_no_partial_files_behind() {
    let dir = offline_release("0.2.6", "0.2.7");
    let target = dir.path().join("haldir");
    // Nothing can be written there, as on a full disk.
    fs::create_dir(dir.path().join("haldir.prev")).expect("mkdir");
    let mut opts = update_options("latest", String::new(), &target);
    opts.offline_dir = Some(dir.path().to_path_buf());
    run_update(opts).await.expect_err("no rollback copy can be made");
    assert!(fs::read_to_string(&target).expect("binary").contains("0.2.6"));
    let left: Vec<_> = fs::read_dir(dir.path())
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name().into_string().expect("name"))
        .filter(|name| name.starts_with(".haldir."))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// A bare name means the file in this directory, not a program of that name somewhere in `PATH`.
#[cfg(unix)]
#[test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
fn a_target_without_a_directory_is_the_file_in_the_working_directory() {
    let dir = offline_release("0.3.7", "0.3.8");
    write_fake_bin(&dir.path().join("haldir.prev"), "0.3.5");
    let out = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .current_dir(dir.path())
        .args(["update", "--target-bin", "haldir", "--offline-dir", "."])
        .output()
        .expect("haldir update");
    let version = |name: &str| fs::read_to_string(dir.path().join(name)).unwrap_or_default();
    assert!(version("haldir").contains("0.3.8"), "{} {out:?}", version("haldir"));
    assert!(version("haldir.prev").contains("0.3.7"), "{}", version("haldir.prev"));
    assert!(out.status.success(), "{out:?}");
}

#[tokio::test]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), ignore = "there is no release for this system")]
async fn an_older_latest_release_is_not_offered_as_an_update() {
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("haldir");
    for (installed, latest, newer) in [
        ("0.2.9", "0.2.6", false),
        ("0.2.10", "0.2.9", false),
        ("0.2.9", "0.2.10", true),
        ("0.4.0-rc1", "0.3.9", false),
        ("0.4.0-rc1", "0.4.0", true),
        ("0.4.0", "0.4.0-rc1", false),
        ("0.4.0-rc.9", "0.4.0-rc.10", true),
        ("0.4.0", "0.4.0", false),
    ] {
        write_fake_bin(&target, installed);
        let release = format!("/releases/tag/v{latest}");
        let app = Router::new()
            .route("/releases/latest", get(move || async move { Redirect::temporary(&release) }))
            .route("/releases/tag/{tag}", get(|| async { (StatusCode::OK, "release page") }));
        let base = serve_releases(app).await;
        let mut check = update_options("latest", base.clone(), &target);
        check.check_only = true;
        let out = run_update(check.clone()).await.expect("check");
        let status = if newer { "update_available" } else { "up_to_date" };
        assert_eq!((out.update_available, out.status), (newer, status), "{latest} over {installed}");
        if !newer {
            let out = run_update(update_options("latest", base.clone(), &target)).await.expect("nothing to do");
            assert_eq!(out.status, "up_to_date", "{latest} over {installed}");
        }
        // Whoever names a version gets it.
        check.version = latest.to_owned();
        let out = run_update(check).await.expect("check");
        assert_eq!(out.update_available, installed != latest, "{latest} over {installed}");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[tokio::test]
async fn a_system_without_releases_is_told_so_and_nothing_is_changed() {
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("haldir");
    write_fake_bin(&target, "0.3.0");
    let before = fs::read(&target).expect("read");
    let err = run_update(update_options("0.3.1", "http://127.0.0.1:9".to_owned(), &target)).await.expect_err("no release");
    assert!(err.to_string().contains("unsupported OS"), "{err}");
    assert_eq!(fs::read(&target).expect("read"), before);
}
