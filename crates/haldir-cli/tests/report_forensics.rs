use std::fs;
use std::net::IpAddr;

use haldir_cli::cli::ReportFormatArg;
use haldir_cli::report::{
    ReportOptions, build_forensic_report, render_json, render_markdown, run_report,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, RegisteredCanary,
};
use haldir_storage::{SqliteStore, TripToSave};
use tempfile::TempDir;

const BASE_TS_MS: u64 = 1_760_000_000_000;
const RAW_AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSUPERSECRETKEY";
const RAW_AWS_TOKEN: &str = "AKIAIOSFODNN7HALDIR9";

fn default_opts(sqlite_path: Option<std::path::PathBuf>) -> ReportOptions {
    ReportOptions {
        config_path: None,
        sqlite_path,
        actor_filter: None,
        format: ReportFormatArg::Markdown,
        since_hours: 0,
        limit: 5_000,
        output: None,
    }
}

fn populate_multi_actor_store(store: &SqliteStore) {
    let ai_ip: IpAddr = "198.51.100.77".parse().expect("ai ip");
    let ai_actor = ActorKey::Session { ip: ai_ip, fingerprint: [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
    let scanner_ip: IpAddr = "203.0.113.19".parse().expect("scanner ip");
    let waf_ip: IpAddr = "192.0.2.88".parse().expect("waf ip");
    let aws_attacker_ip: IpAddr = "198.51.100.201".parse().expect("aws attacker ip");

    let sem_cid = CanaryId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let route_cid = CanaryId([0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]);
    let waf_cid = CanaryId([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03]);
    let aws_cid = CanaryId([0xfe, 0xed, 0xfa, 0xce, 0xca, 0xfe, 0xba, 0xbe]);

    // Persist real active and revoked canaries (including a real AWS secret that MUST NEVER leak).
    store
        .save_canary(&RegisteredCanary {
            id: aws_cid,
            kind: CanaryKind::AwsAccessKey,
            token: RAW_AWS_TOKEN.to_owned(),
            secret: Some(RAW_AWS_SECRET.to_owned()),
            scope: "aws:iam".to_owned(),
            revoked: false,
            created_at_ms: BASE_TS_MS - 10_000,
        })
        .expect("save aws canary");
    store
        .save_canary(&RegisteredCanary {
            id: route_cid,
            kind: CanaryKind::Route,
            token: "/.env".to_owned(),
            secret: None,
            scope: "http:route".to_owned(),
            revoked: true,
            created_at_ms: BASE_TS_MS - 10_000,
        })
        .expect("save route canary");

    // 1) Old historical event (> 4 hours earlier) for --since-hours verification.
    let old_ts = BASE_TS_MS - (5 * 3_600_000);
    let old_action = EnforcementAction::DropIp { ip: scanner_ip, ttl_secs: 60 };
    let old_cmd = EnforcementCommand::new(old_action.clone(), Some(route_cid), 1, old_ts, 60);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: old_ts,
                actor: ActorKey::Ip(scanner_ip),
                canary_id: route_cid,
                kind: CanaryKind::Route,
                token_hash: [0x01; 32],
                source: "path".to_owned(),
                action: old_action.clone(),
                shadow_mode: false,
            },
            &[old_cmd],
            &AuditRecord {
                timestamp_ms: old_ts,
                actor: ActorKey::Ip(scanner_ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(route_cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(old_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "historical_route_probe:/.env".to_owned(),
            },
        )
        .expect("record historical scanner trip");

    // 2) AI Agent: trips HTML semantic canary, then follows 5 maze tarpit hops (inserted with
    //    deliberate out-of-order timestamps to verify chronological sorting).
    let tarpit_action = EnforcementAction::TarpitIp { actor: ai_actor.clone(), ttl_secs: 1800 };
    let tarpit_cmd = EnforcementCommand::new(tarpit_action.clone(), Some(sem_cid), 2, BASE_TS_MS, 1800);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: BASE_TS_MS,
                actor: ai_actor.clone(),
                canary_id: sem_cid,
                kind: CanaryKind::SemanticNonce,
                token_hash: [0x22; 32],
                source: "html_comment".to_owned(),
                action: tarpit_action.clone(),
                shadow_mode: false,
            },
            &[tarpit_cmd],
            &AuditRecord {
                timestamp_ms: BASE_TS_MS,
                actor: ai_actor.clone(),
                actor_class: ActorClass::AiAgent,
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id: Some(sem_cid),
                canary_kind: Some(CanaryKind::SemanticNonce),
                action: Some(tarpit_action),
                decision: "serve_tarpit".to_owned(),
                shadow_mode: false,
                reason: "semantic_canary_tripped".to_owned(),
            },
        )
        .expect("record ai semantic canary");

    for hop in [5u64, 2, 4, 1, 3] {
        let ts = BASE_TS_MS + hop * 2_000;
        let hop_action = EnforcementAction::AuditOnly { reason: format!("maze_hop_{hop}") };
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: ts,
                    actor: ai_actor.clone(),
                    canary_id: sem_cid,
                    kind: CanaryKind::SemanticNonce,
                    token_hash: [0x22; 32],
                    source: "tarpit_maze".to_owned(),
                    action: hop_action,
                    shadow_mode: false,
                },
                &[],
                &AuditRecord {
                    timestamp_ms: ts,
                    actor: ai_actor.clone(),
                    actor_class: ActorClass::AiAgent,
                    containment: ContainmentState::Tarpitted,
                    offense_count: 1,
                    canary_id: Some(sem_cid),
                    canary_kind: Some(CanaryKind::SemanticNonce),
                    action: None,
                    decision: "serve_tarpit".to_owned(),
                    shadow_mode: false,
                    reason: format!("tarpit_maze_hop:{hop}"),
                },
            )
            .expect("record maze hop");
    }

    // 3) Scanner: recent route canary + DropIp with offense_count = 3 (highest severity).
    let scan_ts = BASE_TS_MS + 15_000;
    let drop_action = EnforcementAction::DropIp { ip: scanner_ip, ttl_secs: 3600 };
    let drop_cmd = EnforcementCommand::new(drop_action.clone(), Some(route_cid), 3, scan_ts, 3600);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: scan_ts,
                actor: ActorKey::Ip(scanner_ip),
                canary_id: route_cid,
                kind: CanaryKind::Route,
                token_hash: [0x33; 32],
                source: "path".to_owned(),
                action: drop_action.clone(),
                shadow_mode: false,
            },
            &[drop_cmd],
            &AuditRecord {
                timestamp_ms: scan_ts,
                actor: ActorKey::Ip(scanner_ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 3,
                canary_id: Some(route_cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(drop_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "hard_canary_tripped".to_owned(),
            },
        )
        .expect("record scanner route trip");

    // 4) WAF Bridge alert routing attacker to tarpit.
    let waf_ts = BASE_TS_MS + 20_000;
    let waf_action = EnforcementAction::TarpitIp { actor: ActorKey::Ip(waf_ip), ttl_secs: 900 };
    let waf_cmd = EnforcementCommand::new(waf_action.clone(), Some(waf_cid), 4, waf_ts, 900);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: waf_ts,
                actor: ActorKey::Ip(waf_ip),
                canary_id: waf_cid,
                kind: CanaryKind::SemanticNonce,
                token_hash: [0x44; 32],
                source: "coraza".to_owned(),
                action: waf_action.clone(),
                shadow_mode: false,
            },
            &[waf_cmd],
            &AuditRecord {
                timestamp_ms: waf_ts,
                actor: ActorKey::Ip(waf_ip),
                actor_class: ActorClass::Unknown,
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id: Some(waf_cid),
                canary_kind: Some(CanaryKind::SemanticNonce),
                action: Some(waf_action),
                decision: "tarpit".to_owned(),
                shadow_mode: false,
                reason: "waf_alert:coraza:sqli:942100:/login".to_owned(),
            },
        )
        .expect("record waf bridge alert");

    // 5) Stolen AwsAccessKey triggering RevokeCredential + DropIp.
    let aws_ts = BASE_TS_MS + 25_000;
    let revoke_action = EnforcementAction::RevokeCredential {
        canary_id: aws_cid,
        token_hash: [0x55; 32],
    };
    let revoke_cmd = EnforcementCommand::new(revoke_action.clone(), Some(aws_cid), 5, aws_ts, 0);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: aws_ts,
                actor: ActorKey::Ip(aws_attacker_ip),
                canary_id: aws_cid,
                kind: CanaryKind::AwsAccessKey,
                token_hash: [0x55; 32],
                source: "aws_cloudtrail".to_owned(),
                action: revoke_action.clone(),
                shadow_mode: false,
            },
            &[revoke_cmd],
            &AuditRecord {
                timestamp_ms: aws_ts,
                actor: ActorKey::Ip(aws_attacker_ip),
                actor_class: ActorClass::HumanAttacker,
                containment: ContainmentState::Blocked,
                offense_count: 2,
                canary_id: Some(aws_cid),
                canary_kind: Some(CanaryKind::AwsAccessKey),
                action: Some(revoke_action),
                decision: "revoke_and_block".to_owned(),
                shadow_mode: false,
                reason: "external_canary_ingest:aws_cloudtrail".to_owned(),
            },
        )
        .expect("record aws credential theft");

    // Mark outbox rows delivered so active_enforcements and active_actions reflect live bans.
    let claim_ts = BASE_TS_MS + 30_000;
    for row in store.claim_pending_outbox(claim_ts, 32).expect("claim outbox") {
        store.ack_outbox(row.id).expect("ack outbox");
    }
}

#[test]
fn test_forensic_report_aggregation_roi_ordering_and_rendering() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    populate_multi_actor_store(&store);

    let now_ms = BASE_TS_MS + 60_000;
    let report = build_forensic_report(
        &store,
        &db_path.display().to_string(),
        &default_opts(Some(db_path.clone())),
        now_ms,
    )
    .expect("build report");

    // ROI & summary verification across all 4 actors (10 total events).
    assert_eq!(report.summary.total_events, 10);
    assert_eq!(report.summary.unique_actors, 4);
    assert_eq!(report.summary.ai_agents_trapped, 1);
    assert_eq!(report.summary.scanners_contained, 1);
    assert_eq!(report.summary.human_attackers_contained, 1);
    // 1 semantic canary serve_tarpit + 5 maze hops + 1 WAF tarpit = 7 tarpit requests absorbed.
    assert_eq!(report.summary.tarpit_requests_absorbed, 7);
    assert_eq!(report.summary.credentials_revoked, 1);
    assert_eq!(report.summary.waf_bridge_events, 1);
    assert_eq!(report.summary.defender_llm_calls, 0);
    assert_eq!(report.summary.canaries_active, 1);
    assert_eq!(report.summary.canaries_revoked, 1);
    // Old 60s DropIp expired; 4 recent delivered enforcements remain active.
    assert_eq!(report.summary.active_enforcements, 4);

    // Severity sort order: scanner (offense=3) -> aws attacker (offense=2) -> ai agent (offense=1, 6 events) -> waf (offense=1, 1 event).
    let actors: Vec<&str> = report.timelines.iter().map(|t| t.actor.as_str()).collect();
    assert_eq!(
        actors,
        vec![
            "203.0.113.19",
            "198.51.100.201",
            "sess:198.51.100.77:aabbcc",
            "192.0.2.88",
        ]
    );

    // Verify AI Agent timeline is strictly chronologically ascending despite out-of-order insertion.
    let ai = &report.timelines[2];
    assert_eq!(ai.actor_class, "ai_agent");
    assert_eq!(ai.highest_containment, "tarpitted");
    assert_eq!(ai.event_count, 6);
    assert_eq!(ai.tarpit_steps, 6);
    assert!(ai.first_seen_ms <= ai.last_seen_ms);
    assert_eq!(ai.duration_secs, 10);
    assert_eq!(ai.canaries_tripped, vec!["semantic_nonce:11223344"]);
    assert!(!ai.active_actions.is_empty());
    for pair in ai.steps.windows(2) {
        assert!(
            pair[0].timestamp_ms <= pair[1].timestamp_ms,
            "steps out of chronological order: {} > {}",
            pair[0].timestamp_ms,
            pair[1].timestamp_ms
        );
    }
    assert_eq!(ai.steps[0].reason, "semantic_canary_tripped");
    assert_eq!(ai.steps[1].reason, "tarpit_maze_hop:1");
    assert_eq!(ai.steps[5].reason, "tarpit_maze_hop:5");

    // Verify Markdown & JSON render cleanly and never leak raw secrets.
    let md = render_markdown(&report);
    assert!(md.contains("# Haldir Forensic & Perimeter ROI Report"));
    assert!(md.contains("## Executive Summary & ROI"));
    assert!(md.contains("0 calls (Tier-0)"));
    assert!(md.contains("sess:198.51.100.77:aabbcc"));
    assert!(md.contains("aws_access_key:feedface"));
    assert!(!md.contains(RAW_AWS_SECRET), "raw AWS secret leaked into Markdown!");
    assert!(!md.contains(RAW_AWS_TOKEN), "raw AWS token leaked into Markdown!");

    let json = render_json(&report).expect("render json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert_eq!(parsed["summary"]["ai_agents_trapped"], 1);
    assert_eq!(parsed["summary"]["tarpit_requests_absorbed"], 7);
    assert_eq!(parsed["summary"]["credentials_revoked"], 1);
    assert_eq!(parsed["summary"]["waf_bridge_events"], 1);
    assert!(!json.contains(RAW_AWS_SECRET), "raw AWS secret leaked into JSON!");
    // Nobody measures how long an attacker was kept busy, so no output may give a figure for it.
    for text in [&md, &json] {
        assert!(!text.to_lowercase().replace('_', " ").contains("time wasted"), "a guess in the report:\n{text}");
    }
    assert!(!json.contains(RAW_AWS_TOKEN), "raw AWS token leaked into JSON!");

    let _ = store.close();
}

#[test]
fn test_forensic_report_actor_filter_and_since_hours() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    populate_multi_actor_store(&store);
    let now_ms = BASE_TS_MS + 60_000;

    // 1) actor_filter isolates the single NAT-safe session actor.
    let mut filter_opts = default_opts(Some(db_path.clone()));
    filter_opts.actor_filter = Some("aabbcc".to_owned());
    let filtered = build_forensic_report(&store, "haldir.db", &filter_opts, now_ms)
        .expect("filtered report");
    assert_eq!(filtered.summary.unique_actors, 1);
    assert_eq!(filtered.summary.total_events, 6);
    assert_eq!(filtered.timelines[0].actor, "sess:198.51.100.77:aabbcc");
    assert_eq!(filtered.summary.credentials_revoked, 0);
    assert_eq!(filtered.summary.waf_bridge_events, 0);

    // 2) since_hours = 2 excludes the 5-hour-old historical scanner event while keeping all 9 recent events.
    let mut window_opts = default_opts(Some(db_path));
    window_opts.since_hours = 2;
    let windowed = build_forensic_report(&store, "haldir.db", &window_opts, now_ms)
        .expect("windowed report");
    assert_eq!(windowed.summary.total_events, 9);
    let scanner = windowed
        .timelines
        .iter()
        .find(|t| t.actor == "203.0.113.19")
        .expect("scanner present");
    assert_eq!(scanner.event_count, 1);
    assert_eq!(scanner.steps[0].reason, "hard_canary_tripped");

    let _ = store.close();
}

#[test]
fn test_run_report_writes_output_file_and_handles_missing_db() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    populate_multi_actor_store(&store);
    let _ = store.close();

    // Write Markdown report to disk via run_report(--output).
    let out_md = dir.path().join("nested/roi-report.md");
    let mut opts = default_opts(Some(db_path.clone()));
    opts.output = Some(out_md.clone());
    let returned = run_report(opts).expect("run_report markdown");
    let on_disk = fs::read_to_string(&out_md).expect("read written report");
    assert_eq!(returned, on_disk);
    assert!(on_disk.contains("# Haldir Forensic & Perimeter ROI Report"));
    assert!(!on_disk.contains(RAW_AWS_SECRET), "raw AWS secret leaked to output file!");
    assert!(!on_disk.contains(RAW_AWS_TOKEN), "raw AWS token leaked to output file!");

    // Write JSON report to disk via run_report(--format json --output).
    let out_json = dir.path().join("roi-report.json");
    let mut json_opts = default_opts(Some(db_path));
    json_opts.format = ReportFormatArg::Json;
    json_opts.output = Some(out_json.clone());
    let returned_json = run_report(json_opts).expect("run_report json");
    let on_disk_json = fs::read_to_string(&out_json).expect("read written json");
    assert_eq!(returned_json, on_disk_json);
    let parsed: serde_json::Value = serde_json::from_str(&on_disk_json).expect("valid json file");
    assert_eq!(parsed["summary"]["unique_actors"], 4);
    assert!(!on_disk_json.contains(RAW_AWS_SECRET));

    // Missing DB returns a clean CliError::Config without creating an empty database file.
    let missing_db = dir.path().join("does-not-exist.db");
    let err = run_report(default_opts(Some(missing_db.clone()))).expect_err("missing db error");
    assert!(err.to_string().contains("SQLite database not found"), "unexpected err: {err}");
    assert!(!missing_db.exists(), "run_report must not create missing DB file");
}

#[test]
fn test_empty_db_config_discovery_exploit_shadow_workload_and_cli_parse() {
    use clap::Parser;
    use haldir_cli::cli::{Cli, Commands};

    // 1) Empty DB renders friendly empty-state Markdown and valid JSON.
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("data/haldir.db");
    fs::create_dir_all(db_path.parent().expect("parent")).expect("mkdir data");
    let store = SqliteStore::open(&db_path).expect("open empty sqlite");
    let empty_report = build_forensic_report(
        &store,
        "data/haldir.db",
        &default_opts(Some(db_path.clone())),
        BASE_TS_MS,
    )
    .expect("empty report");
    assert_eq!(empty_report.summary.total_events, 0);
    assert_eq!(empty_report.summary.unique_actors, 0);
    assert!(empty_report.timelines.is_empty());
    let empty_md = render_markdown(&empty_report);
    assert!(empty_md.contains("No matching security incidents"));

    // 2) Exploit trap, shadow event, workload pod actor, and Markdown injection sanitization.
    let pod_actor = ActorKey::Workload {
        cluster: "prod-eu".to_owned(),
        namespace: "payments".to_owned(),
        pod: "checkout-0".to_owned(),
        pod_ip: None,
    };
    let cid = CanaryId([0x42; 8]);
    let iso_action = EnforcementAction::IsolateWorkload {
        cluster: "prod-eu".to_owned(),
        namespace: "payments".to_owned(),
        pod: "checkout-0".to_owned(),
        pod_ip: None,
    };
    let iso_cmd = EnforcementCommand::new(iso_action.clone(), Some(cid), 1, BASE_TS_MS, 0);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: BASE_TS_MS,
                actor: pod_actor.clone(),
                canary_id: cid,
                kind: CanaryKind::SemanticNonce,
                token_hash: [0x99; 32],
                source: "exploit_trap:log4shell".to_owned(),
                action: iso_action.clone(),
                shadow_mode: false,
            },
            &[iso_cmd],
            &AuditRecord {
                timestamp_ms: BASE_TS_MS,
                actor: pod_actor.clone(),
                actor_class: ActorClass::HumanAttacker,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::SemanticNonce),
                action: Some(iso_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "exploit_trap:log4shell\n# Injected Heading `tick`".to_owned(),
            },
        )
        .expect("record exploit trap");
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: BASE_TS_MS + 1_000,
                actor: pod_actor.clone(),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [0x98; 32],
                source: "path".to_owned(),
                action: EnforcementAction::AuditOnly { reason: "shadow".to_owned() },
                shadow_mode: true,
            },
            &[],
            &AuditRecord {
                timestamp_ms: BASE_TS_MS + 1_000,
                actor: pod_actor,
                actor_class: ActorClass::HumanAttacker,
                containment: ContainmentState::Monitored,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(EnforcementAction::AuditOnly { reason: "shadow".to_owned() }),
                decision: "forward_upstream".to_owned(),
                shadow_mode: true,
                reason: "shadow_hard_canary".to_owned(),
            },
        )
        .expect("record shadow event");
    let _ = store.close();

    // 3) Resolve DB automatically via --config haldir.toml with relative sqlite_path.
    let cfg_path = dir.path().join("haldir.toml");
    fs::write(
        &cfg_path,
        "mode = \"inline\"\n[storage]\nsqlite_path = \"data/haldir.db\"\n",
    )
    .expect("write haldir.toml");
    let md = run_report(ReportOptions {
        config_path: Some(cfg_path),
        sqlite_path: None,
        actor_filter: Some("payments/checkout-0".to_owned()),
        format: ReportFormatArg::Markdown,
        since_hours: 0,
        limit: 100,
        output: None,
    })
    .expect("run_report via config");
    assert!(md.contains("pod:payments/checkout-0"));
    assert!(md.contains("0 WAF / 1 exploit"));
    assert!(md.contains("(1 shadow)"));
    assert!(!md.contains("\n# Injected Heading"), "newline heading injection was not sanitized!");

    // 4) Verify Clap parsing & defaults for `haldir report`.
    let cli = Cli::try_parse_from(["haldir", "report"]).expect("parse default report args");
    match cli.command {
        Commands::Report {
            config,
            sqlite_path,
            actor,
            format,
            since_hours,
            limit,
            output,
            fleet,
            bundle: _,
        } => {
            assert!(config.is_none());
            assert!(sqlite_path.is_none());
            assert!(actor.is_none());
            assert_eq!(format, ReportFormatArg::Markdown);
            assert_eq!(since_hours, 0);
            assert_eq!(limit, 5_000);
            assert!(output.is_none());
            assert!(!fleet);
        }
        other => panic!("expected Commands::Report, got {other:?}"),
    }
}

#[test]
fn test_forensic_report_deny_blocked_with_tarpit_action_counts_zero_tarpit_steps() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");

    let blocked_ip: IpAddr = "198.51.100.144".parse().expect("ip");
    let cid = CanaryId([0xaa; 8]);
    let tarpit_action = EnforcementAction::TarpitIp {
        actor: ActorKey::Ip(blocked_ip),
        ttl_secs: 900,
    };
    let cmd = EnforcementCommand::new(tarpit_action.clone(), Some(cid), 1, BASE_TS_MS, 900);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: BASE_TS_MS,
                actor: ActorKey::Ip(blocked_ip),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [0x77; 32],
                source: "path".to_owned(),
                action: tarpit_action.clone(),
                shadow_mode: false,
            },
            &[cmd],
            &AuditRecord {
                timestamp_ms: BASE_TS_MS,
                actor: ActorKey::Ip(blocked_ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(tarpit_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "blocked_actor_with_tarpit_action".to_owned(),
            },
        )
        .expect("record deny_blocked with TarpitIp action");

    let report = build_forensic_report(
        &store,
        "haldir.db",
        &default_opts(Some(db_path)),
        BASE_TS_MS + 10_000,
    )
    .expect("build report");
    assert_eq!(report.timelines.len(), 1);
    assert_eq!(report.timelines[0].tarpit_steps, 0);
    assert_eq!(report.summary.tarpit_requests_absorbed, 0);

    let _ = store.close();
}

#[test]
fn test_forensic_report_counts_real_defender_llm_calls_from_sqlite() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir-llm-report.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    store.record_llm_call(BASE_TS_MS, "ssh", "tier1", 128).expect("record ssh llm");
    store.record_llm_call(BASE_TS_MS + 1_000, "http", "tier1", 256).expect("record http llm");
    store.record_llm_call(BASE_TS_MS + 2_000, "http", "tier2", 512).expect("record http t2 llm");

    let report = build_forensic_report(
        &store,
        "haldir.db",
        &default_opts(Some(db_path)),
        BASE_TS_MS + 10_000,
    )
    .expect("build report");
    assert_eq!(report.summary.defender_llm_calls, 3);
    let md = render_markdown(&report);
    assert!(md.contains("| Defender LLM Cost | 3 calls |"), "unexpected markdown:\n{md}");
    let _ = store.close();
}

/// After an incident a scan writes thousands of events. What came before it must not be reported as "nothing happened".
#[test]
fn a_report_finds_older_events_and_says_how_far_back_it_reaches() {
    let dir = TempDir::new().expect("dir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("store");
    let save = |ip: &str, at: u64| {
        let (actor, action) = (ActorKey::Ip(ip.parse().expect("ip")), EnforcementAction::AuditOnly { reason: "probe".to_owned() });
        let canary_id = CanaryId([7; 8]);
        let trip = CanaryTripRecord {
            timestamp_ms: BASE_TS_MS + at,
            actor: actor.clone(),
            canary_id,
            kind: CanaryKind::Route,
            token_hash: [1; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: BASE_TS_MS + at,
            actor,
            actor_class: ActorClass::Scanner,
            containment: ContainmentState::Tarpitted,
            offense_count: 1,
            canary_id: Some(canary_id),
            canary_kind: Some(CanaryKind::Route),
            action: Some(action),
            decision: "tarpit".to_owned(),
            shadow_mode: false,
            reason: "probe".to_owned(),
        };
        store.record_trip_and_enqueue_atomic(&trip, &[], &audit).expect("save");
    };
    save("203.0.113.9", 0);
    (1..=20).for_each(|at| save("198.51.100.1", at * 1_000));
    let report = |actor: Option<&str>, since_hours: u64, limit: usize| {
        let opts = ReportOptions { actor_filter: actor.map(str::to_owned), since_hours, limit, ..default_opts(None) };
        build_forensic_report(&store, "db", &opts, BASE_TS_MS + 30_000).expect("report")
    };

    let found = report(Some("203.0.113.9"), 0, 10);
    assert_eq!((found.summary.total_events, found.summary.complete_since_ms), (1, None));

    for since_hours in [0, 24] {
        let cut = report(None, since_hours, 10);
        assert_eq!((cut.summary.total_events, cut.summary.complete_since_ms), (10, Some(BASE_TS_MS + 11_000)));
        assert!(render_markdown(&cut).contains("- **Incomplete:** only events since `"));
    }
    let whole = report(None, 24, 5_000);
    assert_eq!((whole.summary.total_events, whole.summary.complete_since_ms), (21, None));
    assert!(!render_markdown(&whole).contains("Incomplete"));
}

/// One took keys from a decoy last week, somebody else used one of them today.
#[test]
fn the_report_says_who_took_a_key_and_who_used_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let (taken, used) = (BASE_TS_MS - 7 * 24 * 3_600_000, BASE_TS_MS - 60_000);
    let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
    for (at, who, key, reason, given) in [
        (taken, "198.51.100.11", 9, "exploit_trap:secret_file_probe", vec![3, 4]),
        (used, "203.0.113.22", 3, "hard_canary_tripped", Vec::new()),
        (used - 1, "203.0.113.22", 9, "zero_rule_waf:syntactic_xss:a:b", Vec::new()),
        // Planted by hand, and given to nobody.
        (used, "192.0.2.1", 5, "hard_canary_tripped", Vec::new()),
        (used, "192.0.2.2", 5, "hard_canary_tripped", Vec::new()),
    ] {
        let actor = ActorKey::Ip(who.parse().expect("ip"));
        let action = EnforcementAction::AuditOnly { reason: reason.to_owned() };
        let (canary_id, kind) = (CanaryId([key; 8]), CanaryKind::BearerToken);
        let trip = CanaryTripRecord {
            timestamp_ms: at, actor: actor.clone(), canary_id, kind, token_hash: [key; 32], source: "path".to_owned(), action: action.clone(), shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: at, actor, actor_class: ActorClass::Unknown, containment: ContainmentState::Blocked, offense_count: 1, canary_id: Some(canary_id),
            canary_kind: Some(kind), action: Some(action), decision: "deny_blocked".to_owned(), shadow_mode: false, reason: reason.to_owned(),
        };
        let given_keys = given.into_iter().map(|id| CanaryId([id; 8])).collect();
        runtime.block_on(store.record_trip_async(&TripToSave { trip, cmds: Vec::new(), audit, offense: None, request: None, given_keys })).expect("save");
    }
    let about = |filter: Option<&str>, since_hours| {
        let opts = ReportOptions { actor_filter: filter.map(str::to_owned), since_hours, ..default_opts(None) };
        build_forensic_report(&store, "haldir.db", &opts, BASE_TS_MS).expect("report")
    };
    let told = "- `198.51.100.11` took a fake access token at `2025-10-02T08:53:20Z`, and `203.0.113.22` used it at `2025-10-09T08:52:20Z`";
    for (filter, since_hours) in [(None, 0), (None, 24), (Some("198.51.100.11"), 0), (Some("203.0.113.22"), 24)] {
        let report = about(filter, since_hours);
        assert_eq!(report.passed_keys.len(), 1, "{filter:?} {:?}", report.passed_keys);
        let text = render_markdown(&report);
        assert!(text.contains(told), "{text}");
        assert!(render_json(&report).expect("json").contains("\"taken_by\": \"198.51.100.11\""));
    }
    let nobody = render_markdown(&about(Some("192.0.2."), 0));
    assert!(!nobody.contains("Used By Somebody Else"), "{nobody}");
    let whole = about(None, 0);
    let [campaign] = &whole.coordinated_campaigns[..] else { panic!("one campaign: {:?}", whole.coordinated_campaigns) };
    assert_eq!(campaign.actor_ips, ["198.51.100.11", "203.0.113.22"]);
}
