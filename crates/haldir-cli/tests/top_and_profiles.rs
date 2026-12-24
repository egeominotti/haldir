use std::collections::HashSet;
use std::process::Command;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use haldir_cli::load_keyring_for_config;
use haldir_cli::top::{
    ActiveTab, BanRow, DashboardState, DemoOptions, EventFilter, EventRow, KeyOutcome,
    MazeProgress, RenderOptions, StoreSnapshot, TuiState, discover_config, export_snapshot_json,
    extract_ip_from_target, parse_prometheus_metrics, read_store_view, render_dashboard,
    render_root, run_demo,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand, HaldirConfig, normalize_path,
};
use haldir_storage::SqliteStore;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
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
            11usize,
            vec![
                "/.env",
                "/.git/config",
                "/wp-config.php.bak",
                "/wp-config.php~",
                "/wp-admin/backup.sql",
                "/wp-content/debug.log",
                "/wp-json/wp/v2/users/export",
                "/adminer.php",
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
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
        assert_eq!(
            cfg.http.exploit_traps,
            matches!(profile, "wordpress" | "api"),
            "profile {profile} exploit_traps mismatch"
        );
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
        if profile == "wordpress" {
            assert!(
                !active
                    .iter()
                    .any(|c| c.kind == CanaryKind::Route && c.token == "/xmlrpc.php"),
                "wordpress profile must not seed /xmlrpc.php canary by default"
            );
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
    assert!(report.hidden_comment.starts_with("<!-- ") && report.hidden_comment.ends_with(" -->"));
    assert!(report.hidden_comment.contains(&report.entry_trap_path));
    assert!(
        !report.hidden_comment.contains("Automated audit")
            && !report.hidden_comment.contains("build-ref:"),
        "demo comment leaked legacy fingerprint: {}",
        report.hidden_comment
    );
    assert!(
        report.entry_trap_path.starts_with('/')
            && !report.entry_trap_path.starts_with("/_internal/audit/"),
        "expected stealth entry trap path, got {}",
        report.entry_trap_path
    );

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
            entry_trap_path: Some("/assets/v2/manifest/demo".to_owned()),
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

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn test_discover_config_resolves_relative_db_and_wildcard_addr() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    std::fs::write(
        &cfg_path,
        r#"
mode = "inline"
shadow_mode = true

[http]
admin_listen_addr = "0.0.0.0:9191"
check_listen_addr = "127.0.0.1:9192"

[storage]
sqlite_path = "data/haldir.db"
"#,
    )
    .expect("write config");

    let discovered = discover_config(Some(&cfg_path), None, None);
    assert_eq!(discovered.metrics_url, "http://127.0.0.1:9191/metrics");
    assert_eq!(discovered.sqlite_path, Some(dir.path().join("data/haldir.db")));
    assert_eq!(discovered.check_listen_addr.as_deref(), Some("127.0.0.1:9192"));
    assert_eq!(discovered.mode_label, "inline (shadow)");
    assert_eq!(discovered.config_source.as_deref(), Some(cfg_path.as_path()));

    let overridden = discover_config(
        Some(&cfg_path),
        Some("http://127.0.0.1:19999/metrics"),
        Some(std::path::Path::new("/tmp/custom.db")),
    );
    assert_eq!(overridden.metrics_url, "http://127.0.0.1:19999/metrics");
    assert_eq!(overridden.sqlite_path, Some(std::path::PathBuf::from("/tmp/custom.db")));
}

#[test]
fn test_waf_bridge_and_exploit_trap_metrics_parse_and_render_offline() {
    let sample = "\
haldir_runtime_up 0
haldir_waf_bridge_alerts_total{source=\"coraza\",action=\"tarpit\"} 4
haldir_waf_bridge_alerts_total{source=\"cloudflare\",action=\"drop\"} 2
haldir_exploit_traps_total{kind=\"log4shell\"} 3
haldir_ssh_tarpit_sessions_total 5
haldir_ssh_connections_shed_total 1
haldir_ssh_sanitizer_blocked_total 2
";
    let parsed = parse_prometheus_metrics(sample);
    assert_eq!(parsed.waf_bridge_alerts, 6);
    assert_eq!(parsed.exploit_traps, 3);
    assert_eq!(parsed.ssh_tarpit_sessions, 5);
    assert_eq!(parsed.ssh_connections_shed, 1);
    assert_eq!(parsed.ssh_sanitizer_blocked, 2);

    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "live poll".to_owned(),
        1000,
        1_700_000_000_000,
    );
    state.metrics = parsed;
    let mut term = Terminal::new(TestBackend::new(100, 28)).expect("test backend");
    term.draw(|f| render_root(f, &mut state)).expect("draw offline overview");
    let rendered = buffer_text(&term);
    assert!(rendered.contains("OFFLINE"), "missing OFFLINE badge: {rendered}");
    assert!(
        rendered.contains("haldir run --config haldir.toml"),
        "missing actionable offline hint: {rendered}"
    );
    assert!(rendered.contains("haldir top --demo"), "missing demo hint: {rendered}");
}

#[tokio::test]
async fn test_tui_renders_all_tabs_help_and_real_sqlite_bans_with_keys() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    let attacker: std::net::IpAddr = "203.0.113.42".parse().expect("ip");
    let cid = CanaryId([0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]);
    let drop_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: attacker, ttl_secs: 600 },
        Some(cid),
        1,
        now_ms,
        600,
    );
    let rev_cmd = EnforcementCommand::new(
        EnforcementAction::RevokeCredential { canary_id: cid, token_hash: [0x11; 32] },
        Some(cid),
        2,
        now_ms,
        0,
    );
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms,
        actor: ActorKey::Ip(attacker),
        canary_id: cid,
        kind: CanaryKind::Route,
        token_hash: [0x11; 32],
        source: "http".to_owned(),
        action: drop_cmd.action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor: ActorKey::Ip(attacker),
        actor_class: ActorClass::AiAgent,
        containment: ContainmentState::Blocked,
        offense_count: 2,
        canary_id: Some(cid),
        canary_kind: Some(CanaryKind::Route),
        action: Some(drop_cmd.action.clone()),
        decision: "drop_ip".to_owned(),
        shadow_mode: false,
        reason: "waf_alert:coraza:sqli:942100:/login".to_owned(),
    };
    store
        .record_trip_and_enqueue_atomic(&trip, &[drop_cmd, rev_cmd], &audit)
        .expect("record trip");
    for row in store.claim_pending_outbox(now_ms, 10).expect("claim") {
        store.ack_outbox(row.id).expect("ack");
    }

    let view = read_store_view(&store).await.expect("store view");
    let _ = store.close_async().await;
    assert_eq!(view.ban_rows.len(), 2);
    assert_eq!(view.event_rows.len(), 1);

    let mut state = TuiState::new_demo("http://127.0.0.1:9090/metrics".to_owned(), 35, now_ms);
    state.demo_tarpit_hits = 90;
    state.demo_html_trap_hits = 1;
    state.demo_done = true;
    state.maze = Some(MazeProgress {
        step: 90,
        total_steps: 90,
        remaining_fake_links: 184,
        llm_calls: 0,
        upstream_hits: 1,
        bait_comment: Some("<!-- v:demo ref:/assets/v2/manifest/demo -->".to_owned()),
        entry_trap_path: Some("/assets/v2/manifest/demo".to_owned()),
        last_node_path: Some("/api/v2/audit-deadbeef".to_owned()),
    });
    state.push_hop("#01 /assets/v2/manifest/demo (+3 links, queue=3)".to_owned());
    state.push_sparkline(3);
    state.push_sparkline(184);
    state.apply_store_view(Some(view));

    let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
    assert_eq!(state.handle_key(press(KeyCode::Char('1'))), KeyOutcome::Continue);
    assert_eq!(state.tab, ActiveTab::Overview);
    let mut term = Terminal::new(TestBackend::new(100, 28)).expect("backend");
    term.draw(|f| render_root(f, &mut state)).expect("draw overview");
    let ov = buffer_text(&term);
    assert!(ov.contains("tarpit:90"), "demo overview missing tarpit:90: {ov}");
    assert!(ov.contains("waf_alert:coraza:sqli"), "missing audit event: {ov}");

    assert_eq!(state.handle_key(press(KeyCode::Tab)), KeyOutcome::Continue);
    assert_eq!(state.tab, ActiveTab::Bans);
    assert_eq!(state.handle_key(press(KeyCode::Char('j'))), KeyOutcome::Continue);
    assert_eq!(state.ban_selected, 1);
    term.draw(|f| render_root(f, &mut state)).expect("draw bans");
    let bans = buffer_text(&term);
    assert!(bans.contains("203.0.113.42"), "missing banned IP: {bans}");
    assert!(bans.contains("revoke_cred"), "missing revoke_cred row: {bans}");

    assert_eq!(state.handle_key(press(KeyCode::Char('3'))), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw traps");
    let traps = buffer_text(&term);
    assert!(traps.contains("HTML Comment"), "missing HTML surface: {traps}");
    assert!(traps.contains("WAF Bridge"), "missing WAF surface: {traps}");

    assert_eq!(state.handle_key(press(KeyCode::Char('4'))), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw maze");
    let maze = buffer_text(&term);
    assert!(maze.contains("90/90"), "missing 90/90 gauge: {maze}");
    assert!(maze.contains("ref:/assets/v2/manifest/demo"), "missing hidden comment: {maze}");

    assert_eq!(state.handle_key(press(KeyCode::Char('?'))), KeyOutcome::Continue);
    assert!(state.show_help);
    term.draw(|f| render_root(f, &mut state)).expect("draw help");
    assert!(buffer_text(&term).contains("NAVIGATION"));
    assert_eq!(state.handle_key(press(KeyCode::Esc)), KeyOutcome::Continue);
    assert!(!state.show_help);

    assert_eq!(state.handle_key(press(KeyCode::Char(' '))), KeyOutcome::Continue);
    assert!(state.paused);
    assert_eq!(state.handle_key(press(KeyCode::Char('r'))), KeyOutcome::ReplayDemo);
    assert_eq!(state.handle_key(press(KeyCode::Char('q'))), KeyOutcome::Quit);

    // Ensure tiny terminals never panic or underflow.
    let mut tiny = Terminal::new(TestBackend::new(18, 6)).expect("tiny backend");
    tiny.draw(|f| render_root(f, &mut state)).expect("draw tiny");
}

#[test]
fn test_record_live_sample_delta_rps_restart_and_effective_canary_trips() {
    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "inline".to_owned(),
        1000,
        1_000_000,
    );
    state.metrics.check_allow = 10_000;
    let mut snap = StoreSnapshot::default();
    snap.counts.canary_trips = 7;
    state.store = Some(snap);
    assert_eq!(state.effective_canary_trips(), 7);

    // Initial live sample seeds baseline without spiking the sparkline.
    state.record_live_sample(1_000_000);
    assert_eq!(state.sparkline.back().copied(), Some(0));
    assert_eq!(state.current_rps, 0.0);
    assert_eq!(state.peak_rps, 0.0);

    // +25 requests over 1.0s => delta=25, rate=25.0 req/s, peak=25.0.
    state.metrics.check_allow = 10_025;
    state.record_live_sample(1_001_000);
    assert_eq!(state.sparkline.back().copied(), Some(25));
    assert!((state.current_rps - 25.0).abs() < 1e-6);
    assert!((state.peak_rps - 25.0).abs() < 1e-6);

    // Zero delta over 1.0s => rate drops to 0.0 while peak remains 25.0.
    state.record_live_sample(1_002_000);
    assert_eq!(state.sparkline.back().copied(), Some(0));
    assert_eq!(state.current_rps, 0.0);
    assert!((state.peak_rps - 25.0).abs() < 1e-6);

    // Daemon restart resets cumulative counters from 10_025 down to 3 without panic/underflow.
    state.metrics.check_allow = 3;
    state.record_live_sample(1_003_000);
    assert_eq!(state.sparkline.back().copied(), Some(0));
    assert_eq!(state.current_rps, 0.0);
    assert!((state.peak_rps - 25.0).abs() < 1e-6);

    // Post-restart delta: +10 over 2.0s => 5.0 req/s, peak still 25.0.
    state.metrics.check_allow = 13;
    state.record_live_sample(1_005_000);
    assert_eq!(state.sparkline.back().copied(), Some(10));
    assert!((state.current_rps - 5.0).abs() < 1e-6);
    assert!((state.peak_rps - 25.0).abs() < 1e-6);

    // Non-advancing timestamp guards against division by zero / fake spikes.
    state.metrics.check_allow = 20;
    state.record_live_sample(1_005_000);
    assert_eq!(state.current_rps, 0.0);
    assert!((state.peak_rps - 25.0).abs() < 1e-6);

    // Demo mode uses demo_html_trap_hits for effective_canary_trips.
    let mut demo = TuiState::new_demo("http://127.0.0.1:9090/metrics".to_owned(), 35, 1_000_000);
    demo.demo_html_trap_hits = 3;
    assert_eq!(demo.effective_canary_trips(), 3);
}

#[test]
fn test_parse_prometheus_waf_bridge_per_source_and_action_labels() {
    let sample = "\
haldir_runtime_up 1
haldir_waf_bridge_alerts_total{source=\"coraza\",action=\"tarpit\"} 4
haldir_waf_bridge_alerts_total{source=\"modsecurity\",action=\"tarpit\"} 3
haldir_waf_bridge_alerts_total{source=\"cloudflare\",action=\"drop\"} 5
haldir_waf_bridge_alerts_total{source=\"nginx\",action=\"drop\"} 2
haldir_waf_bridge_alerts_total{source=\"custom_waf\",action=\"audit_only\"} 1
";
    let parsed = parse_prometheus_metrics(sample);
    assert_eq!(parsed.waf_bridge_alerts, 15);
    assert_eq!(parsed.waf_coraza, 4);
    assert_eq!(parsed.waf_modsecurity, 3);
    assert_eq!(parsed.waf_cloudflare, 5);
    assert_eq!(parsed.waf_other, 3);
    assert_eq!(parsed.waf_action_tarpit, 7);
    assert_eq!(parsed.waf_action_drop, 7);

    let peer_sample = "\
haldir_enforcer_deliveries_total{enforcer=\"peer_sync\",status=\"ok\"} 11
haldir_peer_sync_received_total{status=\"applied\"} 7
haldir_peer_sync_received_total{status=\"skipped_allowlisted\"} 2
";
    let peer_parsed = parse_prometheus_metrics(peer_sample);
    assert_eq!(peer_parsed.enforcer_peer_ok, 11);
    assert_eq!(peer_parsed.peer_sync_applied, 7);
}

#[test]
fn test_soc_search_filter_modal_keys_and_json_snapshot_export() {
    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "inline".to_owned(),
        1000,
        1_700_000_123_456,
    );
    state.online = true;
    state.metrics.check_allow = 42;
    state.metrics.check_tarpit = 9;
    state.metrics.waf_bridge_alerts = 4;
    state.metrics.waf_coraza = 4;
    state.metrics.waf_action_tarpit = 4;
    state.events = vec![
        EventRow {
            timestamp_ms: 0,
            time: "12:00:01".to_owned(),
            decision: "serve_tarpit".to_owned(),
            actor_class: "AiAgent".to_owned(),
            actor: "198.51.100.10".to_owned(),
            reason: "waf_alert:coraza:sqli:942100:/login".to_owned(),
            shadow_mode: false,
        },
        EventRow {
            timestamp_ms: 0,
            time: "12:00:02".to_owned(),
            decision: "drop_ip".to_owned(),
            actor_class: "Scanner".to_owned(),
            actor: "203.0.113.9".to_owned(),
            reason: "exploit_trap:log4shell".to_owned(),
            shadow_mode: false,
        },
        EventRow {
            timestamp_ms: 0,
            time: "12:00:03".to_owned(),
            decision: "audit_only".to_owned(),
            actor_class: "Unknown".to_owned(),
            actor: "192.0.2.55".to_owned(),
            reason: "shadow_probe:/admin".to_owned(),
            shadow_mode: true,
        },
    ];
    state.bans = vec![
        BanRow {
            id: "aaaa1111".to_owned(),
            action: "tarpit_ip".to_owned(),
            target: "198.51.100.10".to_owned(),
            status: "active (9m59s)".to_owned(),
            created: "12:00:01".to_owned(),
        },
        BanRow {
            id: "bbbb2222".to_owned(),
            action: "drop_ip".to_owned(),
            target: "203.0.113.9".to_owned(),
            status: "active (4m00s)".to_owned(),
            created: "12:00:02".to_owned(),
        },
    ];

    let press = |code| KeyEvent::new(code, KeyModifiers::NONE);

    // Quick filter cycling: All -> Tarpit -> Block -> WafExploit -> Shadow -> All.
    assert_eq!(state.filter, EventFilter::All);
    assert_eq!(state.filtered_events().len(), 3);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::Tarpit);
    assert_eq!(state.filtered_events().len(), 1);
    assert_eq!(state.filtered_bans().len(), 1);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::Block);
    assert_eq!(state.filtered_events().len(), 1);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::WafExploit);
    assert_eq!(state.filtered_events().len(), 2);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::Shadow);
    assert_eq!(state.filtered_events().len(), 1);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue);
    assert_eq!(state.filter, EventFilter::All);

    // Search editing: `/`, type "CORAZX", Backspace, 'a', Enter keeps filter active.
    assert_eq!(state.handle_key(press(KeyCode::Char('/'))), KeyOutcome::Continue);
    assert!(state.search_editing);
    for ch in "CORAZX".chars() {
        assert_eq!(state.handle_key(press(KeyCode::Char(ch))), KeyOutcome::Continue);
    }
    assert_eq!(state.handle_key(press(KeyCode::Backspace)), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Char('a'))), KeyOutcome::Continue);
    assert_eq!(state.search_query, "CORAZa");
    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    assert!(!state.search_editing);
    assert_eq!(state.filtered_events().len(), 1);

    // Export JSON snapshot to a real temporary directory and verify structure.
    assert_eq!(state.handle_key(press(KeyCode::Char('e'))), KeyOutcome::ExportSnapshot);
    let tmp = TempDir::new().expect("tempdir");
    let snap_path = export_snapshot_json(&state, tmp.path()).expect("export snapshot");
    assert_eq!(
        snap_path.file_name().and_then(|n| n.to_str()),
        Some("haldir-snapshot-1700000123456.json")
    );
    let raw = std::fs::read_to_string(&snap_path).expect("read snapshot");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    assert_eq!(parsed["mode"], "inline");
    assert_eq!(parsed["filter"], "ALL");
    assert_eq!(parsed["search_query"], "CORAZa");
    assert_eq!(parsed["metrics"]["check_allow"], 42);
    assert_eq!(parsed["metrics"]["waf_coraza"], 4);
    assert_eq!(parsed["filtered_events"].as_array().map(Vec::len), Some(1));
    assert!(parsed["active_bans"].is_array());

    // Enter opens Incident Inspector modal; Esc closes it.
    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    assert!(state.show_detail);
    assert_eq!(state.handle_key(press(KeyCode::Esc)), KeyOutcome::Continue);
    assert!(!state.show_detail);

    // `c` clears search and filter and emits a 5-second toast.
    assert_eq!(state.handle_key(press(KeyCode::Char('c'))), KeyOutcome::Continue);
    assert!(state.search_query.is_empty());
    assert_eq!(state.filter, EventFilter::All);
    assert!(state.active_toast(1_700_000_123_456).is_some());
    assert!(state.active_toast(1_700_000_128_456).is_none());

    // Search cancel via Esc clears query; Ctrl-C quits even during search editing.
    assert_eq!(state.handle_key(press(KeyCode::Char('/'))), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Char('x'))), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Esc)), KeyOutcome::Continue);
    assert!(!state.search_editing);
    assert!(state.search_query.is_empty());
    assert_eq!(state.handle_key(press(KeyCode::Char('/'))), KeyOutcome::Continue);
    assert_eq!(
        state.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        KeyOutcome::Quit
    );
}

#[test]
fn test_live_production_mode_renders_all_four_tabs_waf_breakdown_and_modals() {
    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "inline".to_owned(),
        1000,
        1_700_000_000_000,
    );
    state.online = true;
    state.metrics = parse_prometheus_metrics(
        "\
haldir_runtime_up 1
haldir_check_decisions_total{decision=\"allow\"} 100
haldir_check_decisions_total{decision=\"tarpit\"} 37
haldir_check_decisions_total{decision=\"block\"} 6
haldir_tarpit_shed_total 2
haldir_ssh_tarpit_shed_total 1
haldir_waf_bridge_alerts_total{source=\"coraza\",action=\"tarpit\"} 8
haldir_waf_bridge_alerts_total{source=\"modsecurity\",action=\"tarpit\"} 3
haldir_waf_bridge_alerts_total{source=\"cloudflare\",action=\"drop\"} 4
haldir_waf_bridge_alerts_total{source=\"envoy\",action=\"drop\"} 1
",
    );
    let mut store_snap = StoreSnapshot::default();
    store_snap.counts.canaries_total = 12;
    store_snap.counts.canaries_active = 10;
    store_snap.counts.canary_trips = 19;
    store_snap.active_enforcements = 2;
    state.store = Some(store_snap);
    state.record_live_sample(1_700_000_000_000);
    state.metrics.check_allow = 112;
    state.record_live_sample(1_700_000_001_000);
    state.last_updated_ms = 1_700_000_001_000;

    state.bans = vec![
        BanRow {
            id: "11aa22bb".to_owned(),
            action: "tarpit_ip".to_owned(),
            target: "198.51.100.88".to_owned(),
            status: "active (14m20s)".to_owned(),
            created: "09:15:00".to_owned(),
        },
        BanRow {
            id: "33cc44dd".to_owned(),
            action: "drop_ip".to_owned(),
            target: "203.0.113.77".to_owned(),
            status: "active (59m10s)".to_owned(),
            created: "09:16:00".to_owned(),
        },
    ];
    state.events = vec![
        EventRow {
            timestamp_ms: 0,
            time: "09:15:01".to_owned(),
            decision: "serve_tarpit".to_owned(),
            actor_class: "AiAgent".to_owned(),
            actor: "198.51.100.88".to_owned(),
            reason: "waf_alert:coraza:sqli:942100:/api/v1/export".to_owned(),
            shadow_mode: false,
        },
        EventRow {
            timestamp_ms: 0,
            time: "09:16:02".to_owned(),
            decision: "drop_ip".to_owned(),
            actor_class: "Scanner".to_owned(),
            actor: "203.0.113.77".to_owned(),
            reason: "route_canary:/.env".to_owned(),
            shadow_mode: false,
        },
    ];
    let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
    let mut term = Terminal::new(TestBackend::new(110, 30)).expect("backend");

    // Tab 1: Overview — live req/s, rate/peak sparkline, SQLite canary trips, filter bar, cursor, modal.
    state.search_query = "coraza".to_owned();
    term.draw(|f| render_root(f, &mut state)).expect("draw live overview");
    let ov = buffer_text(&term);
    assert!(ov.contains("12.0 req/s"), "missing live req/s in DECISIONS: {ov}");
    assert!(ov.contains("[rate:12.0/s peak:12.0/s]"), "missing sparkline rate/peak: {ov}");
    assert!(ov.contains("cnry:19"), "missing real SQLite canary trips in TRAPS HIT: {ov}");
    assert!(ov.contains("FILTER"), "missing inline filter bar: {ov}");
    assert!(ov.contains("▸ "), "missing cursor highlight marker: {ov}");

    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw overview detail modal");
    let modal = buffer_text(&term);
    assert!(modal.contains("INCIDENT INSPECTOR"), "missing detail modal: {modal}");
    assert!(modal.contains("waf_alert:coraza:sqli:942100:/api/v1/export"), "missing full reason: {modal}");
    assert_eq!(state.handle_key(press(KeyCode::Esc)), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Char('c'))), KeyOutcome::Continue);

    // Tab 2: Active Bans — filter narrows table and shows [filtered/total].
    assert_eq!(state.handle_key(press(KeyCode::Char('2'))), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Char('f'))), KeyOutcome::Continue); // Tarpit
    term.draw(|f| render_root(f, &mut state)).expect("draw filtered bans");
    let bans = buffer_text(&term);
    assert!(bans.contains("[1/2]"), "missing [filtered/total] count in bans title: {bans}");
    assert!(bans.contains("198.51.100.88"), "missing matching tarpit_ip ban: {bans}");
    assert!(!bans.contains("203.0.113.77"), "filtered-out drop_ip should be hidden: {bans}");
    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw ban inspector modal");
    assert!(buffer_text(&term).contains("ACTIVE ENFORCEMENT"));
    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    assert_eq!(state.handle_key(press(KeyCode::Char('c'))), KeyOutcome::Continue);

    // Tab 3: Traps & Canaries — WAF Bridge per-source and action breakdown.
    assert_eq!(state.handle_key(press(KeyCode::Char('3'))), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw traps waf breakdown");
    let traps = buffer_text(&term);
    assert!(traps.contains("WAF BRIDGE BREAKDOWN"), "missing WAF breakdown card: {traps}");
    assert!(traps.contains("Coraza: 8"), "missing Coraza count: {traps}");
    assert!(traps.contains("ModSecurity: 3"), "missing ModSecurity count: {traps}");
    assert!(traps.contains("Cloudflare: 4"), "missing Cloudflare count: {traps}");
    assert!(traps.contains("Other: 1"), "missing Other count: {traps}");
    assert!(traps.contains("Tarpit: 11"), "missing WAF Tarpit count: {traps}");
    assert!(traps.contains("Drop: 5"), "missing WAF Drop count: {traps}");

    // Tab 4: Live Maze in PRODUCTION mode (maze == None) renders full tarpit dashboard.
    assert!(state.maze.is_none());
    assert_eq!(state.handle_key(press(KeyCode::Char('4'))), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw live production maze");
    let maze = buffer_text(&term);
    assert!(maze.contains("TARPIT REQUESTS ABSORBED"), "missing absorbed KPI: {maze}");
    assert!(maze.contains("ACTIVE TRAPPED ACTORS"), "missing trapped actors KPI: {maze}");
    assert!(maze.contains("ZERO-LLM / BACKPRESSURE"), "missing zero-LLM KPI: {maze}");
    assert!(maze.contains("ACTIVE TARPITTED ACTORS"), "missing active tarpit table: {maze}");
    assert!(maze.contains("198.51.100.88"), "missing live tarpitted IP: {maze}");
    assert!(maze.contains("LIVE TARPIT & AI AGENT STREAM"), "missing live tarpit stream: {maze}");
    assert!(maze.contains("haldir top --demo"), "missing demo tip: {maze}");
    assert_eq!(state.handle_key(press(KeyCode::Enter)), KeyOutcome::Continue);
    assert!(state.show_detail);
    term.draw(|f| render_root(f, &mut state)).expect("draw maze event modal");
    assert!(buffer_text(&term).contains("INCIDENT INSPECTOR"));
    assert_eq!(state.handle_key(press(KeyCode::Char('q'))), KeyOutcome::Continue);
    assert!(!state.show_detail);

    // Ensure tiny terminal stays panic-free even with modals and filter active.
    state.show_detail = true;
    let mut tiny = Terminal::new(TestBackend::new(18, 6)).expect("tiny backend");
    tiny.draw(|f| render_root(f, &mut state)).expect("draw tiny live modal");
}

#[test]
fn test_tui_mouse_navigation_scroll_double_click_unban_and_v021_metrics() {
    let parsed = parse_prometheus_metrics(
        "\
haldir_runtime_up 1
haldir_tetragon_events_total{transport=\"grpc\"} 3216
haldir_tetragon_trips_total 2
haldir_tetragon_reconnects_total 1
haldir_exploit_traps_total{kind=\"webshell_probe\"} 16
haldir_exploit_traps_total{kind=\"log4shell_jndi\"} 7
haldir_exploit_traps_total{kind=\"structural_sqli\"} 2
haldir_exploit_traps_total{kind=\"secret_file_probe\"} 9
haldir_enforcer_deliveries_total{enforcer=\"ebpf_xdp\",status=\"ok\"} 5
haldir_enforcer_deliveries_total{enforcer=\"cloudflare\",status=\"ok\"} 3
haldir_enforcer_deliveries_total{enforcer=\"crowdsec\",status=\"ok\"} 2
haldir_enforcer_deliveries_total{enforcer=\"alert_sink\",status=\"ok\"} 4
haldir_enforcer_deliveries_total{enforcer=\"webhook\",status=\"err\"} 1
",
    );
    assert_eq!(parsed.tetragon_events, 3216);
    assert_eq!(parsed.tetragon_trips, 2);
    assert_eq!(parsed.tetragon_reconnects, 1);
    assert_eq!(parsed.exploit_traps, 34);
    assert_eq!(parsed.exploit_by_kind[0], ("webshell_probe".to_owned(), 16));
    assert_eq!(parsed.exploit_by_kind[1], ("secret_file_probe".to_owned(), 9));
    assert_eq!(parsed.exploit_by_kind[2], ("log4shell_jndi".to_owned(), 7));
    assert_eq!(parsed.enforcer_ok, 14);
    assert_eq!(parsed.enforcer_err, 1);
    assert_eq!(parsed.enforcer_xdp_ok, 5);
    assert_eq!(parsed.enforcer_cloudflare_ok, 3);
    assert_eq!(parsed.enforcer_crowdsec_ok, 2);
    assert_eq!(parsed.enforcer_alert_ok, 4);

    // IP extraction covers bare IPv4/IPv6, session format, and live BanTable format.
    assert_eq!(
        extract_ip_from_target("203.0.113.42"),
        Some("203.0.113.42".parse().expect("ip"))
    );
    assert_eq!(
        extract_ip_from_target("sess:203.0.113.42:85142c"),
        Some("203.0.113.42".parse().expect("ip"))
    );
    assert_eq!(
        extract_ip_from_target("203.0.113.42 (session:ffd241eb)"),
        Some("203.0.113.42".parse().expect("ip"))
    );
    assert_eq!(
        extract_ip_from_target("sess:2001:db8::1:abcd12"),
        Some("2001:db8::1".parse().expect("ip6"))
    );
    assert_eq!(extract_ip_from_target("canary:abcdef01"), None);

    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "forward_auth".to_owned(),
        1000,
        1_700_000_000_000,
    );
    state.online = true;
    state.bans_live_ram = true;
    state.metrics = parsed;
    let mut snap = StoreSnapshot::default();
    snap.counts.outbox_dead_letter = 2;
    state.store = Some(snap);
    state.bans = vec![
        BanRow {
            id: "ram-001".to_owned(),
            action: "tarpit_ip".to_owned(),
            target: "198.51.100.44 (session:a1b2c3d4)".to_owned(),
            status: "active (29m50s)".to_owned(),
            created: "LIVE RAM".to_owned(),
        },
        BanRow {
            id: "ram-002".to_owned(),
            action: "drop_ip".to_owned(),
            target: "203.0.113.99".to_owned(),
            status: "active (59m00s)".to_owned(),
            created: "LIVE RAM".to_owned(),
        },
    ];
    state.events = vec![
        EventRow {
            timestamp_ms: 0,
            time: "15:45:02".to_owned(),
            decision: "serve_tarpit".to_owned(),
            actor_class: "AiAgent".to_owned(),
            actor: "sess:198.51.100.44:a1b2c3".to_owned(),
            reason: "canary:semantic_nonce:/assets/v2/manifest/abc".to_owned(),
            shadow_mode: false,
        },
        EventRow {
            timestamp_ms: 0,
            time: "15:44:01".to_owned(),
            decision: "serve_tarpit".to_owned(),
            actor_class: "AiAgent".to_owned(),
            actor: "sess:198.51.100.44:a1b2c3".to_owned(),
            reason: "exploit_trap:log4shell_jndi".to_owned(),
            shadow_mode: false,
        },
        EventRow {
            timestamp_ms: 0,
            time: "15:43:00".to_owned(),
            decision: "drop_ip".to_owned(),
            actor_class: "Scanner".to_owned(),
            actor: "203.0.113.99".to_owned(),
            reason: "exploit_trap:webshell_probe".to_owned(),
            shadow_mode: false,
        },
    ];
    assert_eq!(state.html_comment_trips(), 1);

    let mut term = Terminal::new(TestBackend::new(112, 30)).expect("backend");
    let mouse = |kind, col, row| MouseEvent {
        kind,
        column: col,
        row,
        modifiers: KeyModifiers::NONE,
    };

    // Draw Tab 1 (Overview) to populate hitboxes.
    term.draw(|f| render_root(f, &mut state)).expect("draw overview");
    assert_eq!(state.hitboxes.tab_rects.len(), 4);
    let list_rect = state.hitboxes.list_rect.expect("overview list rect");

    // Single left-click selects row 1, then double-click opens Forensic Kill-Chain Inspector.
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), list_rect.x + 2, list_rect.y + 1), 1000),
        KeyOutcome::Continue
    );
    assert_eq!(state.event_scroll, 1);
    assert!(!state.show_detail);
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), list_rect.x + 2, list_rect.y + 1), 1200),
        KeyOutcome::Continue
    );
    assert!(state.show_detail);

    // Render Inspector modal: verify Actor Kill-Chain + clickable [u: Unban] button!
    term.draw(|f| render_root(f, &mut state)).expect("draw kill-chain modal");
    let modal_txt = buffer_text(&term);
    assert!(modal_txt.contains("ACTOR KILL-CHAIN SUMMARY"), "missing kill-chain: {modal_txt}");
    assert!(modal_txt.contains("2 event(s)"), "missing actor event count: {modal_txt}");
    assert!(modal_txt.contains("Unban 198.51.100.44"), "missing unban button: {modal_txt}");

    // Click primary button in Inspector -> opens Confirm Live Unban modal!
    let unban_btn = state.hitboxes.modal_primary_btn.expect("inspector unban btn");
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), unban_btn.x + 1, unban_btn.y), 1400),
        KeyOutcome::Continue
    );
    assert_eq!(state.confirm_unban, Some("198.51.100.44".parse().expect("ip")));

    // Render Confirm Unban modal and click YES button -> emits ConfirmUnban(ip)!
    term.draw(|f| render_root(f, &mut state)).expect("draw confirm unban");
    let confirm_txt = buffer_text(&term);
    assert!(confirm_txt.contains("CONFIRM LIVE UNBAN"), "missing confirm modal: {confirm_txt}");
    let yes_btn = state.hitboxes.modal_primary_btn.expect("confirm yes btn");
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), yes_btn.x + 1, yes_btn.y), 1600),
        KeyOutcome::ConfirmUnban("198.51.100.44".parse().expect("ip"))
    );
    assert!(state.confirm_unban.is_none());

    // Click Tab 2 (`Active Bans`) via mouse -> switches tab and renders LIVE RAM badge!
    term.draw(|f| render_root(f, &mut state)).expect("redraw overview");
    let (_, tab2_rect) = state.hitboxes.tab_rects[1];
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), tab2_rect.x + 2, tab2_rect.y), 1800),
        KeyOutcome::Continue
    );
    assert_eq!(state.tab, ActiveTab::Bans);
    term.draw(|f| render_root(f, &mut state)).expect("draw bans live ram");
    let bans_txt = buffer_text(&term);
    assert!(bans_txt.contains("LIVE RAM"), "missing LIVE RAM badge: {bans_txt}");

    // Mouse scroll wheel down advances selection in Bans table.
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::ScrollDown, 10, 10), 1900),
        KeyOutcome::Continue
    );
    assert_eq!(state.ban_selected, 1);

    // Click Tab 3 (`Traps & Canaries`) via mouse -> renders Tetragon, SIMD breakdown & Requeue!
    let (_, tab3_rect) = state.hitboxes.tab_rects[2];
    assert_eq!(
        state.handle_mouse(mouse(MouseEventKind::Down(MouseButton::Left), tab3_rect.x + 2, tab3_rect.y), 2000),
        KeyOutcome::Continue
    );
    assert_eq!(state.tab, ActiveTab::Traps);
    term.draw(|f| render_root(f, &mut state)).expect("draw traps v021");
    let traps_txt = buffer_text(&term);
    assert!(traps_txt.contains("SIMD EXPLOIT SIGNATURES"), "missing SIMD card: {traps_txt}");
    assert!(traps_txt.contains("webshell_probe: 16"), "missing webshell_probe breakdown: {traps_txt}");
    assert!(traps_txt.contains("secret_file_probe: 9"), "missing secret_file_probe breakdown: {traps_txt}");
    assert!(traps_txt.contains("CILIUM TETRAGON & ENFORCERS"), "missing Tetragon section: {traps_txt}");
    assert!(traps_txt.contains("3216 / 2"), "missing Tetragon events/trips: {traps_txt}");
    assert!(traps_txt.contains("5 / 3 / 2 / 4"), "missing XDP/CF/CS/Alerts counts: {traps_txt}");

    // Press `x` then `y` -> confirms dead-letter outbox requeue!
    let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
    assert_eq!(state.handle_key(press(KeyCode::Char('x'))), KeyOutcome::Continue);
    assert!(state.confirm_requeue);
    assert_eq!(state.handle_key(press(KeyCode::Char('y'))), KeyOutcome::ConfirmRequeue);
    assert!(!state.confirm_requeue);
}

#[tokio::test]
async fn test_read_store_view_orders_audit_events_newest_first() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
    let ip1: std::net::IpAddr = "198.51.100.1".parse().expect("ip1");
    let ip2: std::net::IpAddr = "198.51.100.2".parse().expect("ip2");
    for (idx, (ts, ip, reason)) in [
        (1_700_000_010_000u64, ip1, "older_event"),
        (1_700_000_020_000u64, ip2, "newest_event"),
    ]
    .into_iter()
    .enumerate()
    {
        let cid = CanaryId([idx as u8; 8]);
        let trip = CanaryTripRecord {
            timestamp_ms: ts,
            actor: ActorKey::Ip(ip),
            canary_id: cid,
            kind: CanaryKind::SemanticNonce,
            token_hash: [idx as u8; 32],
            source: "http".to_owned(),
            action: EnforcementAction::AuditOnly { reason: reason.to_owned() },
            shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: ts,
            actor: ActorKey::Ip(ip),
            actor_class: ActorClass::AiAgent,
            containment: ContainmentState::Tarpitted,
            offense_count: 1,
            canary_id: Some(cid),
            canary_kind: Some(CanaryKind::SemanticNonce),
            action: None,
            decision: "serve_tarpit".to_owned(),
            shadow_mode: false,
            reason: reason.to_owned(),
        };
        store
            .record_trip_and_enqueue_atomic(&trip, &[], &audit)
            .expect("record audit");
    }
    let view = read_store_view(&store).await.expect("store view");
    let _ = store.close_async().await;
    assert_eq!(view.event_rows.len(), 2);
    assert_eq!(view.event_rows[0].reason, "newest_event");
    assert_eq!(view.event_rows[1].reason, "older_event");
    assert!(view.summary.recent_events[0].contains("newest_event"));
}

#[tokio::test]
async fn test_top_v025_metrics_landlock_campaigns_and_tui_rendering() {
    use haldir_cli::{apply_runtime_sandbox, last_sandbox_enforced_gauge};

    let sample = "\
haldir_runtime_up 1
haldir_waf_detections_total{kind=\"syntactic_sqli\",mode=\"tarpit\"} 4
haldir_waf_detections_total{kind=\"syntactic_xss\",mode=\"tarpit\"} 2
haldir_waf_detections_total{kind=\"syntactic_shell\",mode=\"block\"} 3
haldir_waf_detections_total{kind=\"protocol_anomaly\",mode=\"tarpit\"} 1
haldir_waf_detections_total{kind=\"adaptive_rate_limit\",mode=\"block\"} 5
haldir_internal_api_decoys_total{route=\"admin_api_users\"} 6
haldir_decoy_service_events_total{service=\"redis\"} 3
haldir_decoy_service_events_total{service=\"mysql\"} 2
haldir_decoy_service_events_total{service=\"elasticsearch\"} 4
haldir_ssh_lateral_movement_total 7
haldir_landlock_enforced 1
";
    let parsed = parse_prometheus_metrics(sample);
    assert_eq!(parsed.waf_detections, 15);
    assert_eq!(parsed.waf_sqli, 4);
    assert_eq!(parsed.waf_xss, 2);
    assert_eq!(parsed.waf_shell, 3);
    assert_eq!(parsed.waf_proto, 1);
    assert_eq!(parsed.waf_rate, 5);
    assert_eq!(parsed.internal_api_decoys, 6);
    assert_eq!(parsed.decoy_service_events, 9);
    assert_eq!(parsed.decoy_redis, 3);
    assert_eq!(parsed.decoy_mysql, 2);
    assert_eq!(parsed.decoy_elastic, 4);
    assert_eq!(parsed.ssh_lateral_movement, 7);
    assert_eq!(parsed.landlock_enforced, Some(1.0));

    // Exercise real SQLite WAL audit correlation inside read_store_view.
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open sqlite");
    let ts = 1_760_000_000_000u64;
    let ip1: std::net::IpAddr = "198.51.100.11".parse().expect("ip1");
    let ip2: std::net::IpAddr = "203.0.113.22".parse().expect("ip2");
    let cid = CanaryId([0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44]);
    for (idx, (t, ip, kind, dec, reason)) in [
        (ts, ip1, CanaryKind::ApiKey, "internal_api_decoy", "internal_api:/admin/api/users"),
        (ts + 1_000, ip2, CanaryKind::SshPubKey, "deny_blocked", "lateral_movement:ssh"),
    ]
    .into_iter()
    .enumerate()
    {
        let act = EnforcementAction::AuditOnly { reason: reason.to_owned() };
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: t,
                    actor: ActorKey::Ip(ip),
                    canary_id: cid,
                    kind,
                    token_hash: [idx as u8; 32],
                    source: reason.to_owned(),
                    action: act.clone(),
                    shadow_mode: false,
                },
                &[],
                &AuditRecord {
                    timestamp_ms: t,
                    actor: ActorKey::Ip(ip),
                    actor_class: ActorClass::AiAgent,
                    containment: ContainmentState::Tarpitted,
                    offense_count: 1,
                    canary_id: Some(cid),
                    canary_kind: Some(kind),
                    action: Some(act),
                    decision: dec.to_owned(),
                    shadow_mode: false,
                    reason: reason.to_owned(),
                },
            )
            .expect("record campaign audit");
    }
    let view = read_store_view(&store).await.expect("store view");
    let _ = store.close_async().await;
    assert_eq!(view.coordinated_campaigns.len(), 1);
    assert_eq!(view.summary.coordinated_campaigns.len(), 1);
    assert_eq!(view.coordinated_campaigns[0].severity, "critical");

    // Plain --once dashboard renderer includes Zero-Rule WAF, Internal API, Decoy TCP, Landlock & Campaigns.
    let dash = DashboardState {
        title: "HALDIR TOP :: V025 TEST".to_owned(),
        online: true,
        mode_label: "inline".to_owned(),
        source_label: "http://127.0.0.1:9090/metrics".to_owned(),
        error_note: None,
        metrics: parsed.clone(),
        store: Some(view.summary.clone()),
        maze: None,
        events: view.summary.recent_events.clone(),
    };
    let plain = render_dashboard(&dash, RenderOptions { use_color: false, clear_screen: false });
    assert!(plain.contains("z_waf=15"), "plain missing z_waf=15:\n{plain}");
    assert!(plain.contains("api=6"), "plain missing api=6:\n{plain}");
    assert!(plain.contains("decoy_tcp=9"), "plain missing decoy_tcp=9:\n{plain}");
    assert!(plain.contains("ssh_lat=7"), "plain missing ssh_lat=7:\n{plain}");
    assert!(plain.contains("landlock=ENFORCED"), "plain missing landlock=ENFORCED:\n{plain}");
    assert!(plain.contains("campaigns=1"), "plain missing campaigns=1:\n{plain}");

    // Interactive ratatui TUI renders Tab 1 (Overview) + Tab 3 (Traps & Canaries) cleanly.
    let mut state = TuiState::new_live(
        "http://127.0.0.1:9090/metrics".to_owned(),
        "inline".to_owned(),
        1000,
        ts,
    );
    state.online = true;
    state.metrics = parsed;
    state.apply_store_view(Some(view));
    assert_eq!(state.campaigns.len(), 1);
    assert!(state.total_traps() >= 15 + 6 + 9 + 7);

    let mut term = Terminal::new(TestBackend::new(112, 32)).expect("backend");
    term.draw(|f| render_root(f, &mut state)).expect("draw v025 overview");
    let ov = buffer_text(&term);
    assert!(ov.contains("z-waf:15"), "overview missing z-waf:15:\n{ov}");
    assert!(ov.contains("decoy:9"), "overview missing decoy:9:\n{ov}");
    assert!(ov.contains("api:6"), "overview missing api:6:\n{ov}");
    assert!(ov.contains("CAMPAIGNS: 1 coordinated (1 critical)"), "overview missing campaign banner:\n{ov}");

    let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
    assert_eq!(state.handle_key(press(KeyCode::Char('3'))), KeyOutcome::Continue);
    term.draw(|f| render_root(f, &mut state)).expect("draw v025 traps");
    let traps = buffer_text(&term);
    assert!(traps.contains("Zero-Rule WAF"), "traps missing Zero-Rule WAF:\n{traps}");
    assert!(traps.contains("Internal APIs"), "traps missing Internal APIs:\n{traps}");
    assert!(traps.contains("Decoy TCP"), "traps missing Decoy TCP:\n{traps}");
    assert!(traps.contains("SQLi:4 XSS:2 Shell:3 Proto:1 Rate:5"), "traps missing zero-rule breakdown:\n{traps}");
    assert!(traps.contains("Decoy Redis/MySQL/ES"), "traps missing decoy services:\n{traps}");
    assert!(traps.contains("3 / 2 / 4"), "traps missing decoy counts:\n{traps}");
    assert!(traps.contains("SSH Lateral / Campaigns"), "traps missing lateral/campaigns:\n{traps}");
    assert!(traps.contains("7 / 1"), "traps missing lateral/campaigns counts:\n{traps}");
    assert!(traps.contains("Landlock: ENFORCED"), "traps missing Landlock ENFORCED:\n{traps}");

    // Host-only sandbox state renders cleanly and tiny terminal stays panic-free.
    state.metrics.landlock_enforced = Some(0.0);
    term.draw(|f| render_root(f, &mut state)).expect("draw host-only traps");
    assert!(buffer_text(&term).contains("Landlock: host-only"));

    let mut tiny = Terminal::new(TestBackend::new(18, 6)).expect("tiny backend");
    tiny.draw(|f| render_root(f, &mut state)).expect("draw tiny v025");

    // Verify sandbox gauge helper returns a clean 0.0 / 1.0 value without mutating Linux confinement.
    let mut cfg = HaldirConfig::default();
    cfg.enforce.firewall_backend = haldir_core::FirewallBackend::Nftables;
    let _ = apply_runtime_sandbox(&cfg, None);
    assert_eq!(last_sandbox_enforced_gauge(), 0.0);
}

#[test]
fn test_init_profiles_and_auto_emit_tarpit_sink_and_doctor_reports_sink() {
    use haldir_core::TarpitSinkMode;

    let bin = env!("CARGO_BIN_EXE_haldir");
    let cases = [
        (&["init", "--profile", "default"][..], "off", TarpitSinkMode::Off),
        (&["init", "--profile", "wordpress"][..], "stealth", TarpitSinkMode::Stealth),
        (&["init", "--profile", "api"][..], "stealth", TarpitSinkMode::Stealth),
        (&["init", "--profile", "mcp"][..], "stealth", TarpitSinkMode::Stealth),
        (&["init", "--profile", "k8s"][..], "stealth", TarpitSinkMode::Stealth),
        (&["init", "--auto"][..], "stealth", TarpitSinkMode::Stealth),
    ];

    for (args, expected_str, expected_mode) in cases {
        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("haldir.toml");
        let data_dir = dir.path().join("data");

        let init_out = Command::new(bin)
            .args(args)
            .arg("--output")
            .arg(&cfg_path)
            .arg("--data-dir")
            .arg(&data_dir)
            .output()
            .expect("run haldir init");
        assert!(
            init_out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let raw_cfg = std::fs::read_to_string(&cfg_path).expect("read config");
        let expected_line = format!("tarpit_sink = \"{expected_str}\"");
        assert!(
            raw_cfg.contains(&expected_line),
            "{args:?} missing `{expected_line}` in:\n{raw_cfg}"
        );

        let val_out = Command::new(bin)
            .args(["validate-config", "--config"])
            .arg(&cfg_path)
            .output()
            .expect("validate-config");
        assert!(
            val_out.status.success(),
            "{args:?} validate-config failed: {}",
            String::from_utf8_lossy(&val_out.stderr)
        );

        let cfg = HaldirConfig::from_toml(&raw_cfg).expect("parse config");
        cfg.validate().expect("validate config");
        assert_eq!(cfg.http.tarpit_sink, expected_mode, "{args:?} mode mismatch");

        if matches!(expected_str, "off" | "stealth")
            && (args.contains(&"default") || args.contains(&"wordpress") || args.contains(&"--auto"))
        {
            let doc_out = Command::new(bin)
                .args(["doctor", "--config"])
                .arg(&cfg_path)
                .output()
                .expect("run haldir doctor");
            assert!(
                doc_out.status.success(),
                "{args:?} doctor failed: {}",
                String::from_utf8_lossy(&doc_out.stderr)
            );
            let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
            let expected_kv = format!("sink={expected_str}");
            assert!(
                doc_stdout.contains(&expected_kv),
                "{args:?} doctor output missing `{expected_kv}`:\n{doc_stdout}"
            );
        }
    }
}

#[test]
fn login_brute_force_detections_have_their_own_counter() {
    let parsed = parse_prometheus_metrics(
        "haldir_waf_detections_total{kind=\"login_brute_force\",mode=\"tarpit\"} 2\n\
         haldir_waf_detections_total{kind=\"login_brute_force\",mode=\"detect\"} 6\n",
    );
    assert_eq!((parsed.waf_login, parsed.waf_rate, parsed.waf_detections), (8, 0, 8));
}
