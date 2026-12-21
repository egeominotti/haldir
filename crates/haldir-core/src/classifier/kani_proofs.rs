use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net};

use crate::actor::ActorKey;
use crate::policy::{BlockedAiSink, DeploymentMode, HaldirConfig};

use super::helpers::{
    activate_epoch, default_non_blocked_response, escalate_monitoring, is_actor_allowlisted,
    non_blocked_probe_response, scanner_drop_allowed,
};
use super::{ActorClass, ActorState, ContainmentState, CoreEffect, VirtualTimestamp};

fn symbolic_class() -> ActorClass {
    match kani::any::<u8>() % 5 {
        0 => ActorClass::Unknown,
        1 => ActorClass::Benign,
        2 => ActorClass::Scanner,
        3 => ActorClass::HumanAttacker,
        _ => ActorClass::AiAgent,
    }
}

fn symbolic_state(key: ActorKey) -> ActorState {
    let mut state = ActorState::new(key);
    state.class = symbolic_class();
    state.containment = match kani::any::<u8>() % 5 {
        0 => ContainmentState::PassThrough,
        1 => ContainmentState::Monitored,
        2 => ContainmentState::DecoyStateful,
        3 => ContainmentState::Tarpitted,
        _ => ContainmentState::Blocked,
    };
    state.expires_at_ms = kani::any();
    state.offense_count = kani::any();
    state.suspicion_score = kani::any();
    state
}

fn symbolic_inline_policy(allow_net: Ipv4Net) -> HaldirConfig {
    HaldirConfig {
        mode: if kani::any::<bool>() {
            DeploymentMode::Inline
        } else {
            DeploymentMode::ForwardAuth
        },
        shadow_mode: kani::any::<bool>(),
        allowlist_cidrs: vec![IpNet::V4(allow_net)],
        trusted_proxies: Vec::new(),
        inline_decision_timeout_ms: 10,
        nat_safe_inline_blocking: kani::any::<bool>(),
        heuristic_blocking: false,
        standalone_scanner_xdp_drop: false,
        blocked_ai_sink: if kani::any::<bool>() {
            BlockedAiSink::Tarpit
        } else {
            BlockedAiSink::Drop
        },
        http: crate::policy::HttpConfig {
            enabled: true,
            listen_addr: String::new(),
            admin_listen_addr: String::new(),
            check_listen_addr: None,
            upstream_url: None,
            proxy_protocol_v2: false,
            inline_proxy_permits: 1,
            max_connections_per_ip: 64,
            tarpit_permits: 1,
            tarpit_max_body_bytes: 1,
            tarpit_idle_timeout_secs: 1,
            inject_web_canaries: false,
            inject_json_canaries: false,
            bait_path_prefix: None,
            exploit_traps: false,
            maze_template: crate::tarpit::MazeTemplate::Enterprise,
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
            webhook_timeout_ms: 1,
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
            firewall_backend: crate::policy::FirewallBackend::None,
            firewall_dry_run: true,
            ebpf_enabled: false,
            ebpf_pin_path: String::new(),
            ebpf_interface: None,
            ebpf_interfaces: Vec::new(),
            ebpf_program_path: None,
            ipv6_prefix_ban_len: None,
            outbox_max_attempts: 1,
            outbox_initial_backoff_ms: 1,
            outbox_max_backoff_ms: 1,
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
            log_format: crate::policy::LogFormat::Json,
            log_level: String::new(),
            metrics_enabled: false,
            audit_jsonl_path: None,
            audit_max_bytes: 50 * 1024 * 1024,
            audit_max_backups: 5,
        },
        waf: crate::policy::WafConfig::default(),
        decoy_services: crate::policy::DecoyServicesConfig::default(),
    }
}

/// Proves `InvAllowlistProtected`, `InvZeroFalsePositiveBenign`, `InvFailOpenInline`,
/// and monotonic epoch escalation over the pure classifier decision helpers (including
/// dual-stack IPv4-mapped IPv6 allowlist canonicalization).
#[kani::proof]
#[kani::unwind(6)]
fn verify_allowlist_and_zero_fp_invariants() {
    let Ok(allow_net) = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8) else {
        return;
    };
    let policy = symbolic_inline_policy(allow_net);

    // Allowlisted IPv4 and IPv4-mapped IPv6 actors are always recognized as allowlisted.
    let o1: u8 = kani::any();
    let o2: u8 = kani::any();
    let o3: u8 = kani::any();
    let v4 = Ipv4Addr::new(10, o1, o2, o3);
    let mapped_v6 = IpAddr::V6(Ipv6Addr::new(
        0,
        0,
        0,
        0,
        0,
        0xffff,
        u16::from_be_bytes([10, o1]),
        u16::from_be_bytes([o2, o3]),
    ));
    assert!(is_actor_allowlisted(&ActorKey::Ip(IpAddr::V4(v4)), &policy));
    assert!(is_actor_allowlisted(&ActorKey::Ip(mapped_v6), &policy));

    let class = symbolic_class();
    let mode = if kani::any::<bool>() {
        DeploymentMode::Standalone
    } else {
        policy.mode
    };
    assert!(!scanner_drop_allowed(true, class, mode, kani::any(), kani::any()));
    assert!(!scanner_drop_allowed(kani::any(), class, policy.mode, kani::any(), false));

    // Inline/ForwardAuth non-blocked and probe responses always fail open (`ForwardUpstream`).
    let mut state = symbolic_state(ActorKey::Ip(IpAddr::V4(v4)));
    assert_eq!(default_non_blocked_response(&policy), CoreEffect::ForwardUpstream);
    assert_eq!(non_blocked_probe_response(&state, &policy), CoreEffect::ForwardUpstream);

    // `escalate_monitoring` never promotes a non-contained actor into Tarpitted or Blocked.
    let prev_rank = state.containment.rank();
    let was_non_contained = prev_rank < ContainmentState::Tarpitted.rank();
    escalate_monitoring(&mut state);
    assert!(state.containment.rank() >= prev_rank);
    if was_non_contained {
        assert!(state.containment.rank() < ContainmentState::Tarpitted.rank());
    }

    // `activate_epoch` is strictly monotonic on rank/expiry and caps TTL at `max_ttl_secs`.
    let prev_rank2 = state.containment.rank();
    let prev_expiry = state.expires_at_ms;
    let was_active = kani::any::<bool>();
    let target = if kani::any::<bool>() {
        ContainmentState::Tarpitted
    } else {
        ContainmentState::Blocked
    };
    let base_ttl: u64 = kani::any();
    let now = VirtualTimestamp(kani::any());
    let (ttl_secs, _) = activate_epoch(&mut state, target, base_ttl, now, &policy, was_active);
    assert!(state.containment.rank() >= prev_rank2);
    assert!(ttl_secs <= policy.classifier.max_ttl_secs);
    if was_active {
        assert!(state.expires_at_ms >= prev_expiry);
    }
}
