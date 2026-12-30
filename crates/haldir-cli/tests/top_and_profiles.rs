use std::collections::HashSet;
use std::process::Command;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use haldir_cli::load_keyring_for_config;
use haldir_cli::top::{
    DashboardState, DemoOptions, MazeProgress, RenderOptions, discover_config, extract_ip_from_target,
    parse_prometheus_metrics, read_store_view, render_dashboard, run_demo,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, HaldirConfig, normalize_path,
};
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
        report.remaining_fake_links >= 25,
        "expected >= 25 remaining fake links, got {}",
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
    assert!(remaining >= 25, "expected >= 25 remaining fake links, got {remaining}");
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
fn test_waf_bridge_and_exploit_trap_metrics_parse() {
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
fn test_v021_metrics_and_ban_targets_parse() {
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
    assert_eq!(view.summary.recent_events.len(), 2);
    assert!(view.summary.recent_events[0].contains("newest_event"));
    assert!(view.summary.recent_events[1].contains("older_event"));
}

#[tokio::test]
async fn test_top_v025_metrics_landlock_and_campaigns() {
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
    assert_eq!(view.summary.coordinated_campaigns.len(), 1);
    assert_eq!(view.summary.coordinated_campaigns[0].severity, "critical");

    // Plain --once dashboard renderer includes Zero-Rule WAF, Internal API, Decoy TCP, Landlock & Campaigns.
    let dash = DashboardState {
        title: "HALDIR TOP :: V025 TEST".to_owned(),
        online: true,
        mode_label: "inline".to_owned(),
        source_label: "http://127.0.0.1:9090/metrics".to_owned(),
        error_note: None,
        metrics: parsed,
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
