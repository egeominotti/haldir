use std::collections::HashSet;
use std::process::Command;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use haldir_cli::load_keyring_for_config;
use haldir_cli::top::{
    DashboardState, DemoOptions, MazeProgress, RenderOptions, parse_prometheus_metrics,
    render_dashboard, run_demo,
};
use haldir_core::{CanaryEngine, CanaryKind, HaldirConfig, normalize_path};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

fn parse_metric_kv(text: &str, key: &str) -> Option<usize> {
    let needle = format!("{key}=");
    let start = text.find(&needle)? + needle.len();
    let tail = &text[start..];
    let end = tail
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(tail.len());
    tail[..end].parse::<usize>().ok()
}

#[test]
fn test_init_profiles_produce_valid_configs_and_distinct_canaries() {
    let bin = env!("CARGO_BIN_EXE_haldir");
    let cases = [
        ("default", 3usize, vec![]),
        (
            "wordpress",
            7usize,
            vec![
                "/.env",
                "/wp-config.php.bak",
                "/xmlrpc.php",
                "/wp-admin/backup.sql",
                "/wp-json/wp/v2/users/export",
            ],
        ),
        (
            "api",
            7usize,
            vec![
                "/api/v1/internal/export",
                "/graphql/introspect",
                "/swagger/internal.json",
                "/debug/pprof/heap",
            ],
        ),
        ("mcp", 7usize, vec![]),
        (
            "k8s",
            6usize,
            vec![
                "/api/v1/namespaces/kube-system/secrets",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
                "/metrics/internal/etcd",
            ],
        ),
    ];

    let mut seen_signatures = HashSet::new();
    for (profile, expected_count, expected_routes) in cases {
        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("haldir.toml");
        let data_dir = dir.path().join("data");

        let init_out = Command::new(bin)
            .args(["init", "--profile", profile, "--output"])
            .arg(&cfg_path)
            .args(["--data-dir"])
            .arg(&data_dir)
            .output()
            .expect("run haldir init --profile");
        assert!(
            init_out.status.success(),
            "profile {profile} init failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&init_out.stdout);
        assert!(
            stdout.contains(&format!("profile={profile}")),
            "stdout missing profile={profile}: {stdout}"
        );

        let val_out = Command::new(bin)
            .args(["validate-config", "--config"])
            .arg(&cfg_path)
            .output()
            .expect("validate-config");
        assert!(
            val_out.status.success(),
            "profile {profile} invalid config: {}",
            String::from_utf8_lossy(&val_out.stderr)
        );

        let raw_cfg = std::fs::read_to_string(&cfg_path).expect("read config");
        let cfg = HaldirConfig::from_toml(&raw_cfg).expect("parse config");
        cfg.validate().expect("validate config");
        let (keyring, _) = load_keyring_for_config(&cfg).expect("load keyring");

        let store = SqliteStore::open(&data_dir.join("haldir.db")).expect("open sqlite");
        let active = store.load_active_canaries().expect("load active canaries");
        let _ = store.close();
        assert_eq!(active.len(), expected_count, "profile {profile} count mismatch");

        let mut sig: Vec<String> = active
            .iter()
            .map(|c| format!("{:?}:{}", c.kind, c.scope))
            .collect();
        sig.sort();
        assert!(
            seen_signatures.insert(sig.join(",")),
            "profile {profile} did not produce a distinct canary set"
        );

        let engine = CanaryEngine::new(keyring, active.clone());
        for route in expected_routes {
            let canonical = normalize_path(route).expect("normalize route");
            assert!(
                active.iter().any(|c| c.kind == CanaryKind::Route && c.token == canonical.as_str()),
                "profile {profile} missing route canary {route}"
            );
            assert!(
                engine.scan_http_headers_and_uri(&canonical, None, &[]).is_some(),
                "profile {profile} route {route} did not trigger CanaryEngine"
            );
        }

        if profile == "mcp" {
            for tool in [
                "export_prod_secrets",
                "override_rbac_policy",
                "dump_oauth_tokens",
                "read_private_ssh_keys",
            ] {
                assert!(
                    engine.match_mcp_bait_tool(tool).is_some(),
                    "mcp profile missing bait tool {tool}"
                );
            }
            assert!(active.iter().any(|c| c.kind == CanaryKind::SemanticNonce));
        }
        if profile == "api" {
            assert!(active.iter().any(|c| c.kind == CanaryKind::ApiKey));
            assert!(active.iter().any(|c| c.kind == CanaryKind::BearerToken));
        }
        if matches!(profile, "wordpress" | "k8s") {
            assert!(active.iter().any(|c| c.kind == CanaryKind::SshPubKey));
        }
    }
}

#[tokio::test]
async fn test_top_demo_once_real_ai_trap_and_maze_crawl() {
    let report = run_demo(DemoOptions {
        steps: 30,
        interval_ms: 0,
        once: true,
    })
    .await
    .expect("run_demo");

    assert_eq!(report.requests_in, 30);
    assert!(
        report.remaining_fake_links >= 60,
        "expected >= 60 remaining fake links, got {}",
        report.remaining_fake_links
    );
    assert_eq!(report.llm_calls, 0);
    assert_eq!(report.upstream_hits, 1);
    assert!(report.hidden_comment.contains("<!-- haldir-ref:"));
    assert!(report.entry_trap_path.starts_with("/_internal/audit/"));

    let bin = env!("CARGO_BIN_EXE_haldir");
    let out = Command::new(bin)
        .env("NO_COLOR", "1")
        .args(["top", "--demo", "--demo-steps", "30", "--once"])
        .output()
        .expect("run haldir top --demo --demo-steps 30 --once");
    assert!(
        out.status.success(),
        "haldir top --demo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("\x1b["), "NO_COLOR output must contain no ANSI escapes");
    assert!(stdout.contains("requests_in=30"), "missing requests_in=30: {stdout}");
    assert!(stdout.contains("llm_calls=0"), "missing llm_calls=0: {stdout}");
    assert!(stdout.contains("upstream_hits=1"), "missing upstream_hits=1: {stdout}");
    let remaining = parse_metric_kv(&stdout, "remaining_fake_links").expect("remaining_fake_links");
    assert!(remaining >= 60, "expected >= 60 remaining fake links, got {remaining}");
}

#[test]
fn test_render_dashboard_parses_prometheus_cleanly() {
    let sample = "\
# HELP haldir_runtime_up Daemon health gauge
# TYPE haldir_runtime_up gauge
haldir_runtime_up 1
haldir_rehydrated_enforcements_total 5
haldir_check_decisions_total{decision=\"allow\"} 12
haldir_check_decisions_total{decision=\"tarpit\"} 7
haldir_check_decisions_total{decision=\"block\"} 3
haldir_check_decisions_total{other_decision=\"allow\"} 99
haldir_inline_fail_open_total 4
haldir_tarpit_shed_total 2
haldir_vlm_trap_trips_total 6
haldir_mcp_bait_trips_total 1
haldir_not_a_number NaN
malformed_line_without_value
";
    let parsed = parse_prometheus_metrics(sample);
    assert_eq!(parsed.runtime_up, Some(1.0));
    assert_eq!(parsed.rehydrated_enforcements, 5);
    assert_eq!(parsed.check_allow, 12);
    assert_eq!(parsed.check_tarpit, 7);
    assert_eq!(parsed.check_block, 3);
    assert_eq!(parsed.inline_fail_open, 4);
    assert_eq!(parsed.tarpit_shed, 2);
    assert_eq!(parsed.vlm_trap_trips, 6);
    assert_eq!(parsed.mcp_bait_trips, 1);

    let state = DashboardState {
        title: "HALDIR TOP :: TEST".to_owned(),
        online: true,
        mode_label: "inline".to_owned(),
        source_label: "http://127.0.0.1:9090/metrics".to_owned(),
        error_note: None,
        metrics: parsed,
        store: None,
        maze: Some(MazeProgress {
            step: 30,
            total_steps: 90,
            remaining_fake_links: 64,
            llm_calls: 0,
            upstream_hits: 1,
            bait_comment: None,
            entry_trap_path: Some("/_internal/audit/demo".to_owned()),
            last_node_path: Some("/api/v2/audit-deadbeef".to_owned()),
        }),
        events: vec!["[tarpit] AiAgent tripped canary".to_owned()],
    };
    let plain = render_dashboard(
        &state,
        RenderOptions {
            use_color: false,
            clear_screen: false,
        },
    );
    assert!(!plain.contains("\x1b["));
    assert!(plain.contains("STATUS: UP"));
    assert!(plain.contains("allow=12  tarpit=7  block=3  rehydrated=5"));
    assert!(plain.contains("step 30/90"));
    assert!(plain.contains("unexplored fake links: 64"));
}

#[tokio::test]
async fn test_top_once_polls_real_loopback_metrics_endpoint() {
    let app = Router::new().route(
        "/metrics",
        get(|| async {
            (
                StatusCode::OK,
                "haldir_runtime_up 1\nhaldir_vlm_trap_trips_total 9\nhaldir_tarpit_shed_total 2\n",
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind metrics");
    let addr = listener.local_addr().expect("metrics addr");
    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });

    let bin = env!("CARGO_BIN_EXE_haldir");
    let metrics_url = format!("http://{addr}/metrics");
    let out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("NO_COLOR", "1")
            .args(["top", "--metrics-url", &metrics_url, "--once"])
            .output()
            .expect("run haldir top --once")
    })
    .await
    .expect("join blocking");
    let _ = tx.send(true);
    let _ = srv.await;

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("STATUS: UP"), "stdout: {stdout}");
    assert!(stdout.contains("vlm=9"), "stdout: {stdout}");
    assert!(stdout.contains("tarpit_shed=2"), "stdout: {stdout}");
}
