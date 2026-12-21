use std::fs;
use std::time::Duration;

use haldir_cli::top::{DashboardState, RenderOptions, parse_prometheus_metrics, render_dashboard};
use haldir_cli::{build_sandbox_plan, load_secrets_for_config, run_doctor};
use haldir_core::{HEARTBEAT_FRAME_LEN, HaldirConfig, SentinelHeartbeatFrame};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

#[test]
fn sentinel_secrets_fail_closed_and_redacted_in_debug() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let node_key = dir.path().join("haldir-node.key");
    fs::write(&node_key, format!("{}\n", "aa".repeat(32))).expect("write node key");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.canary.secret_env = "HALDIR_TEST_SENTINEL_CANARY_UNSET".to_owned();
    cfg.sentinel.enabled = true;
    cfg.sentinel.secret_env = "HALDIR_TEST_SENTINEL_SECRET_UNSET".to_owned();

    // Missing secret fails closed when sentinel.enabled = true.
    let err = load_secrets_for_config(&cfg).expect_err("must fail without sentinel key");
    assert!(err.to_string().contains("sentinel"), "unexpected err: {err}");

    // Fallback <data_dir>/haldir-sentinel.key loads and redacts in Debug.
    let sentinel_key = dir.path().join("haldir-sentinel.key");
    let raw_secret = "super-secret-sentinel-key-value-32b";
    fs::write(&sentinel_key, format!("{raw_secret}\n")).expect("write sentinel key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sentinel_key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let loaded = load_secrets_for_config(&cfg).expect("load fallback sentinel key");
    let dbg = format!("{loaded:?}");
    assert!(!dbg.contains(raw_secret), "secret leaked in Debug: {dbg}");
    assert!(dbg.contains("<redacted>"), "expected redacted marker in Debug: {dbg}");
}

#[test]
fn sandbox_plan_adds_sentinel_socket_dir_when_enabled() {
    let dir = TempDir::new().expect("tempdir");
    let sock_dir = dir.path().join("run-haldir");
    fs::create_dir_all(&sock_dir).expect("mkdir");
    let sock_path = sock_dir.join("sentinel.sock");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = dir.path().join("haldir.db").display().to_string();
    cfg.sentinel.enabled = false;
    cfg.sentinel.socket_path = sock_path.display().to_string();

    let disabled_plan = build_sandbox_plan(&cfg, None);
    assert!(!disabled_plan.rw_paths.contains(&sock_dir));

    cfg.sentinel.enabled = true;
    let enabled_plan = build_sandbox_plan(&cfg, None);
    assert!(
        enabled_plan.rw_paths.contains(&sock_dir),
        "expected {} in rw_paths: {:?}",
        sock_dir.display(),
        enabled_plan.rw_paths
    );
}

#[tokio::test]
async fn doctor_checks_sentinel_socket_heartbeat_and_secret_perms() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("sentinel.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix");
    let echo = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; HEARTBEAT_FRAME_LEN];
        stream.read_exact(&mut buf).await.expect("read hb");
        let hb = SentinelHeartbeatFrame::decode(&buf).expect("decode hb");
        stream.write_all(&hb.encode()).await.expect("write hb");
    });

    let db_path = dir.path().join("haldir.db");
    let sentinel_key = dir.path().join("haldir-sentinel.key");
    fs::write(&sentinel_key, "sentinel-doctor-secret-material-32b\n").expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sentinel_key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let cfg_path = dir.path().join("haldir.toml");
    let toml_text = format!(
        "[storage]\nsqlite_path = {:?}\n\n[sentinel]\nenabled = true\nsocket_path = {:?}\nsecret_env = \"HALDIR_DOCTOR_SENTINEL_UNSET\"\n",
        db_path.display().to_string(),
        sock_path.display().to_string(),
    );
    fs::write(&cfg_path, toml_text).expect("write toml");

    let report = tokio::time::timeout(Duration::from_secs(5), run_doctor(Some(&cfg_path)))
        .await
        .expect("doctor timeout")
        .expect("doctor ok");
    echo.await.expect("echo task");

    let sentinel_check = report
        .checks
        .iter()
        .find(|c| c.name == "sentinel")
        .expect("expected sentinel doctor check");
    assert_eq!(sentinel_check.status, "ok", "unexpected detail: {}", sentinel_check.detail);
    assert!(sentinel_check.detail.contains("socket ok"), "unexpected detail: {}", sentinel_check.detail);
}

#[test]
fn top_parses_and_renders_sentinel_metrics_row() {
    let text = "\
haldir_sentinel_connected 1
haldir_sentinel_events_sent_total 42
haldir_sentinel_events_dropped_total 3
haldir_sentinel_verdicts_total{class=\"stealth_ai_agent\",mode=\"tarpit\"} 2
haldir_sentinel_verdict_rejected_total{reason=\"invalid_mac\"} 1
";
    let snap = parse_prometheus_metrics(text);
    assert_eq!(snap.sentinel_connected, Some(1.0));
    assert_eq!(snap.sentinel_events_sent, 42);
    assert_eq!(snap.sentinel_events_dropped, 3);
    assert_eq!(snap.sentinel_verdicts, 2);
    assert_eq!(snap.sentinel_verdict_rejected, 1);

    let state = DashboardState {
        title: "TEST".to_owned(),
        online: true,
        mode_label: "forward_auth".to_owned(),
        source_label: "http://127.0.0.1:9090/metrics".to_owned(),
        error_note: None,
        metrics: snap,
        store: None,
        maze: None,
        events: Vec::new(),
    };
    let rendered = render_dashboard(&state, RenderOptions { use_color: false, clear_screen: false });
    assert!(rendered.contains("SENTINEL"), "missing SENTINEL row:\n{rendered}");
    assert!(rendered.contains("sent=42"));
    assert!(rendered.contains("drop=3"));
    assert!(rendered.contains("verdicts=2"));
    assert!(rendered.contains("rej=1"));
}
