use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use haldir_sentinel_proto::wire::{
    EVENT_FRAME_LEN, SentinelClass, SentinelEventFrame, SentinelVerdictFrame, TargetScope,
    VERDICT_FRAME_LEN, VerdictTrigger,
};

use crate::enforcement::EnforcementAction;
use crate::policy::{BlockedAiSink, DeploymentMode, HaldirConfig, SentinelConfig, SentinelMode};

use super::verdict::{VerdictCoreDecision, evaluate_sentinel_verdict_core};

fn symbolic_sentinel_policy(
    allow_v4: Ipv4Net,
    allow_v6: Ipv6Net,
    allow_v6_host: Ipv6Net,
) -> HaldirConfig {
    let mode = if kani::any::<bool>() { SentinelMode::Shadow } else { SentinelMode::Tarpit };
    let ipv6_prefix_ban_len = if kani::any::<bool>() {
        None
    } else {
        Some(kani::any::<u8>())
    };
    HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: kani::any::<bool>(),
        allowlist_cidrs: vec![
            IpNet::V4(allow_v4),
            IpNet::V6(allow_v6),
            IpNet::V6(allow_v6_host),
        ],
        trusted_proxies: Vec::new(),
        inline_decision_timeout_ms: 10,
        nat_safe_inline_blocking: kani::any::<bool>(),
        heuristic_blocking: false,
        standalone_scanner_xdp_drop: false,
        blocked_ai_sink: BlockedAiSink::Tarpit,
        http: crate::policy::HttpConfig {
            enabled: true,
            listen_addr: String::new(),
            admin_listen_addr: String::new(),
            check_listen_addr: None, check_unix_socket: None,
            blocklist_feed_token_env: None, blocklist_feed_allowed_cidrs: Vec::new(), beacon: crate::policy::BeaconConfig::default(), proxy: crate::policy::ProxyConfig::default(),
            peer_listen_addr: None,
            peer_allowed_cidrs: Vec::new(),
            peer_tls_cert_path: None,
            peer_tls_key_path: None,
            peer_tls_client_ca_path: None,
            peer_ml_dsa_verify_keys: Vec::new(),
            peer_revoked_node_ids: Vec::new(),
            peer_tls_revoked_serials: Vec::new(),
            upstream_url: None,
            preserve_host: false,
            proxy_protocol_v2: false, client_ip_header: None,
            inline_proxy_permits: 1,
            max_connections_per_ip: 64,
            tarpit_permits: 1,
            tarpit_max_body_bytes: 1,
            tarpit_idle_timeout_secs: 1, upstream_header_timeout_secs: 15,
            inject_web_canaries: false,
            inject_json_canaries: false,
            bait_path_prefix: None,
            exploit_traps: false, wp_users_decoy: false,
            maze_template: crate::tarpit::MazeTemplate::Enterprise, tarpit_sink: crate::tarpit::TarpitSinkMode::Off,
            auto_camouflage: false,
            camouflage_probe_url: None,
            allowed_origin: String::new(),
            tls_cert_path: None,
            tls_key_path: None,
            enable_http2: true,
            enable_http3: false,
            http3_listen_addr: None,
            enable_websocket: true,
        },
        ssh: crate::policy::SshConfig {
            enabled: false,
            listen_addr: String::new(),
            banner: String::new(),
            host_key_path: String::new(),
            proxy_protocol_v2: false,
            reject_first_n_auth_attempts: 1,
            ssh_tarpit_permits: 1,
            max_session_duration_secs: 1,
            accepted_credentials: Vec::new(),
            allow_any_publickey: false,
        },
        storage: crate::policy::StorageConfig {
            sqlite_path: String::new(),
            busy_timeout_ms: 1,
            retention_days: 1,
            prune_interval_secs: 1,
            max_event_rows: 0,
        },
        llm: crate::policy::LlmConfig::default(),
        canary: crate::policy::CanaryConfig {
            active_key_version: 1,
            secret_env: String::new(),
            previous_secrets_env: None,
            ingest_secret_env: String::new(),
            route_prefix: String::new(),
        },
        classifier: crate::policy::ClassifierConfig::default(),
        router: crate::policy::RouterConfig::default(),
        enforce: crate::policy::EnforceConfig {
            webhook_url: None,
            webhook_secret_env: None,
            webhook_timeout_ms: 1, webhook_send_unbans: false,
            cloudflare_account_id: None,
            cloudflare_list_id: None,
            cloudflare_api_token_env: None,
            cloudflare_api_base_url: None,
            crowdsec_lapi_url: None,
            crowdsec_api_key_env: None,
            alert_webhook_url: None,
            alert_webhook_url_env: None,
            alert_auth_header_env: None,
            alert_format: None,
            peer_urls: Vec::new(),
            peer_secret_env: None,
            peer_timeout_ms: 1,
            peer_ca_cert_path: None,
            peer_client_cert_path: None,
            peer_client_key_path: None,
            peer_anti_entropy_secs: 300,
            peer_self_heal_dead_letters: true,
            firewall_backend: crate::policy::FirewallBackend::None,
            firewall_dry_run: true,
            ebpf_enabled: false,
            ebpf_pin_path: String::new(),
            ebpf_interface: None,
            ebpf_interfaces: Vec::new(),
            ebpf_program_path: None,
            ipv6_prefix_ban_len,
            outbox_max_attempts: 1,
            outbox_initial_backoff_ms: 1,
            outbox_max_backoff_ms: 1, threat_intel_feeds: Vec::new(),
        },
        tetragon: crate::policy::TetragonConfig {
            enabled: false,
            json_log_path: None,
            grpc_endpoint: None,
            canary_path_prefixes: Vec::new(),
            sigkill_policies: Vec::new(),
            detect_policies: Vec::new(),
        },
        observability: crate::policy::ObservabilityConfig {
            log_format: crate::policy::LogFormat::Json, log_level: String::new(), metrics_enabled: false,
            audit_jsonl_path: None, audit_max_bytes: 50 * 1024 * 1024, audit_max_backups: 5,
            behavior_kv_path: None, behavior_kv_max_bytes: 25 * 1024 * 1024, behavior_kv_max_backups: 10,
            behavior_kv_allow_sample_bps: 10_000, behavior_kv_queue_capacity: 4_096,
        },
        waf: crate::policy::WafConfig::default(),
        decoy_services: crate::policy::DecoyServicesConfig::default(),
        sentinel: SentinelConfig {
            enabled: true,
            socket_path: String::new(),
            mode,
            secret_env: String::new(),
            shadow_threshold: 0.75,
            tarpit_threshold: 0.92,
            anomaly_enforce: kani::any::<bool>(),
            anomaly_mse_threshold: if kani::any::<bool>() { 0.0 } else { 0.25 },
            min_window_events: 6,
            tarpit_ttl_secs: 1800,
            queue_capacity: 2048,
        },
    }
}

fn symbolic_verdict(ts_ms: u64, actor_ip: [u8; 16]) -> SentinelVerdictFrame {
    let predicted_class = match kani::any::<u8>() % 4 {
        0 => SentinelClass::Benign,
        1 => SentinelClass::StealthAiAgent,
        2 => SentinelClass::EvasiveScraper,
        _ => SentinelClass::SlowAttack,
    };
    let trigger_kind = match kani::any::<u8>() % 3 {
        0 => VerdictTrigger::Classifier,
        1 => VerdictTrigger::AnomalyOnly,
        _ => VerdictTrigger::Both,
    };
    let target_scope = if kani::any::<bool>() {
        TargetScope::Session
    } else {
        TargetScope::IpOrPrefix
    };
    SentinelVerdictFrame {
        ts_ms,
        actor_ip,
        session_fp: kani::any(),
        predicted_class,
        confidence_q16: kani::any(),
        anomaly_mse_q16: kani::any(),
        window_events: kani::any(),
        trigger_kind,
        target_scope,
        model_id_prefix: kani::any(),
        mac_blake3: [0u8; 32],
    }
}

/// 20th Kani CBMC proof (pure non-formatting core path, zero `flt2dec`/`String`):
/// 1. `evaluate_sentinel_verdict_core` never emits `DropIp`/`DropCidr` for any frame or mode,
///    and any emitted `TarpitCidr` never overlaps any CIDR in `policy.allowlist_cidrs`.
/// 2. Allowlisted IPv4, IPv6, and `::ffff:` IPv4-mapped IPv6 targets are always rejected.
/// 3. Narrower `/128` allowlist inside an attacker's `/64` falls back to `TarpitIp` (never `TarpitCidr`).
/// 4. `SentinelEventFrame::decode` and `SentinelVerdictFrame::decode` never panic on
///    arbitrary fixed-size byte buffers.
#[kani::proof]
#[kani::unwind(26)]
fn verify_sentinel_verdict_allowlist_and_never_drop() {
    let Ok(allow_v4) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return;
    };
    let Ok(allow_v6) = Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0, 0, 0, 0, 0), 48)
    else {
        return;
    };
    let Ok(allow_v6_host) =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, 1), 128)
    else {
        return;
    };
    let mut policy = symbolic_sentinel_policy(allow_v4, allow_v6, allow_v6_host);
    let now_ms: u64 = kani::any();

    // 1. Arbitrary verdict never yields DropIp/DropCidr, and TarpitCidr never overlaps allowlist_cidrs.
    let arbitrary = symbolic_verdict(kani::any(), kani::any());
    if let VerdictCoreDecision::EnforceTarpit { action, .. } =
        evaluate_sentinel_verdict_core(&arbitrary, &policy, now_ms)
    {
        match action {
            EnforcementAction::TarpitIp { .. } => {}
            EnforcementAction::TarpitCidr { cidr, .. } => {
                assert!(
                    !policy
                        .allowlist_cidrs
                        .iter()
                        .any(|net| net.contains(&cidr) || cidr.contains(net))
                );
            }
            _ => assert!(false),
        }
    }

    // 2. Fresh verdicts targeting allowlisted IPv4/mapped-IPv6 or native IPv6 always return Reject("allowlisted").
    let o1: u8 = kani::any();
    let o2: u8 = kani::any();
    let o3: u8 = kani::any();
    let mapped_v4 = Ipv4Addr::new(10, o1, o2, o3).to_ipv6_mapped().octets();
    let mapped_verdict = symbolic_verdict(now_ms, mapped_v4);
    assert_eq!(
        evaluate_sentinel_verdict_core(&mapped_verdict, &policy, now_ms),
        VerdictCoreDecision::Reject("allowlisted")
    );

    let v6_allow = Ipv6Addr::new(
        0x2001,
        0x0db8,
        0xcafe,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    )
    .octets();
    let v6_verdict = symbolic_verdict(now_ms, v6_allow);
    assert_eq!(
        evaluate_sentinel_verdict_core(&v6_verdict, &policy, now_ms),
        VerdictCoreDecision::Reject("allowlisted")
    );

    // 3. Under /64 widening, attacker sharing /64 with allowlisted /128 falls back to TarpitIp.
    policy.enforce.ipv6_prefix_ban_len = if kani::any::<bool>() { None } else { Some(64) };
    let neighbor_host: u16 = kani::any();
    kani::assume(neighbor_host != 1);
    let neighbor_v6 =
        Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0x5678, 0, 0, 0, neighbor_host).octets();
    let mut neighbor_verdict = symbolic_verdict(now_ms, neighbor_v6);
    neighbor_verdict.target_scope = TargetScope::IpOrPrefix;
    if let VerdictCoreDecision::EnforceTarpit { action, .. } =
        evaluate_sentinel_verdict_core(&neighbor_verdict, &policy, now_ms)
    {
        assert!(matches!(action, EnforcementAction::TarpitIp { .. }));
    }

    // 4. Fixed-size wire frame decoders never panic on arbitrary byte buffers.
    let event_buf: [u8; EVENT_FRAME_LEN] = kani::any();
    let _ = SentinelEventFrame::decode(&event_buf);

    let verdict_buf: [u8; VERDICT_FRAME_LEN] = kani::any();
    let _ = SentinelVerdictFrame::decode(&verdict_buf);
}
