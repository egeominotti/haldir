use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, FirewallBackend,
};
use haldir_ebpf_common::{ACTION_DROP, ACTION_PASS_TO_TARPIT, Ipv6Key, XdpVerdict, evaluate_xdp_lookup};
use haldir_enforce::ban_table::{ActiveBanInfo, BanTable, BanVerdict, LocalBanEnforcer};
use haldir_enforce::firewall::FirewallCommandEnforcer;
use haldir_enforce::pq_sign::{PqSigningKeyPair, verify_ml_dsa_65};
use haldir_enforce::webhook::{
    HEADER_IDEMPOTENCY_KEY, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65, WebhookEnforcer,
    WebhookEnforcerConfig, verify_hmac_sha256_header,
};
use haldir_enforce::worker::{BackoffConfig, OutboxWorker};
use haldir_enforce::xdp::{
    XdpMapKey, plan_xdp_update, xdp_v4_key_is_allowlisted, xdp_v6_key_is_allowlisted,
};
use haldir_enforce::{AuditOnlyEnforcer, Enforcer};
use haldir_storage::SqliteStore;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::IpNet;
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn expected_hmac_header(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("valid HMAC key");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", to_hex(&digest))
}

#[derive(Debug, Clone)]
struct CapturedWebhook {
    body: Vec<u8>,
    sig_256: Option<String>,
    sig_ml_dsa_65: Option<String>,
    idempotency_key: Option<String>,
}

#[derive(Clone, Default)]
struct CaptureState {
    requests: Arc<Mutex<Vec<CapturedWebhook>>>,
}

async fn webhook_handler(
    State(state): State<CaptureState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let header_str = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    state.requests.lock().expect("lock").push(CapturedWebhook {
        body: body.to_vec(),
        sig_256: header_str(HEADER_SIGNATURE_256),
        sig_ml_dsa_65: header_str(HEADER_SIGNATURE_ML_DSA_65),
        idempotency_key: header_str(HEADER_IDEMPOTENCY_KEY),
    });
    StatusCode::OK
}

struct TestServer {
    addr: SocketAddr,
    shutdown_tx: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    state: CaptureState,
}

async fn spawn_receiver(bind_addr: SocketAddr) -> TestServer {
    let listener = TcpListener::bind(bind_addr).await.expect("bind receiver");
    let addr = listener.local_addr().expect("local addr");
    let state = CaptureState::default();
    let app = Router::new()
        .route("/enforce", post(webhook_handler))
        .with_state(state.clone());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve webhook receiver");
    });
    TestServer {
        addr,
        shutdown_tx,
        task,
        state,
    }
}

impl TestServer {
    async fn stop(self) -> Vec<CapturedWebhook> {
        let _ = self.shutdown_tx.send(());
        self.task.await.expect("receiver join");
        self.state.requests.lock().expect("lock").clone()
    }
}

fn sample_trip_and_audit(actor: &ActorKey, action: &EnforcementAction, now_ms: u64) -> (CanaryTripRecord, AuditRecord) {
    let canary_id = CanaryId([1, 2, 3, 4, 5, 6, 7, 8]);
    let trip = CanaryTripRecord {
        timestamp_ms: now_ms,
        actor: actor.clone(),
        canary_id,
        kind: CanaryKind::BearerToken,
        token_hash: [0xAB; 32],
        source: "authorization".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: now_ms,
        actor: actor.clone(),
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(canary_id),
        canary_kind: Some(CanaryKind::BearerToken),
        action: Some(action.clone()),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "test_canary".to_owned(),
    };
    (trip, audit)
}

#[tokio::test]
async fn test_ban_table_allowlist_precedence_and_ttl_expiry() {
    let allowlist: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().expect("v4 cidr"),
        "2001:db8::/32".parse().expect("v6 cidr"),
    ];
    let table = Arc::new(BanTable::new(allowlist));
    let allowlisted_v4 = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
    let allowlisted_mapped = IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let other_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let other_v6 = IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().expect("v6"));
    let token_hash = [0x42u8; 32];

    // DropIp targeting allowlisted IP (plain and IPv4-mapped IPv6) still returns Allow.
    let drop_allowlisted = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: allowlisted_v4,
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    let drop_allowlisted_mapped = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: allowlisted_mapped,
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    table.apply(&drop_allowlisted, 1_000);
    table.apply(&drop_allowlisted_mapped, 1_000);
    assert_eq!(
        table.check(&ActorKey::Ip(allowlisted_v4), None, 1_500),
        BanVerdict::Allow
    );
    assert_eq!(
        table.check(&ActorKey::Ip(allowlisted_mapped), None, 1_500),
        BanVerdict::Allow
    );

    // RevokeCredential blocks matching hash from ANY non-allowlisted IP, but allowlist stays Allow.
    let revoke = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([9; 8]),
            token_hash,
        },
        Some(CanaryId([9; 8])),
        1,
        1_000,
        0,
    );
    table.apply(&revoke, 1_000);
    assert_eq!(
        table.check(&ActorKey::Ip(allowlisted_v4), Some(token_hash), 1_500),
        BanVerdict::Allow
    );
    assert_eq!(
        table.check(&ActorKey::Ip(attacker_v4), Some(token_hash), 1_500),
        BanVerdict::Drop
    );
    assert_eq!(
        table.check(&ActorKey::Ip(other_v4), Some(token_hash), 1_500),
        BanVerdict::Drop
    );
    assert_eq!(
        table.check(&ActorKey::Ip(other_v6), Some(token_hash), 1_500),
        BanVerdict::Drop
    );
    assert_eq!(
        table.check(&ActorKey::Ip(other_v4), Some([0x99; 32]), 1_500),
        BanVerdict::Allow
    );

    // Non-allowlisted TarpitIp returns Tarpit until expires_at_ms, then Allow.
    let tarpit_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(attacker_v4),
            ttl_secs: 60,
        },
        None,
        1,
        1_000,
        60,
    );
    table.apply(&tarpit_cmd, 1_000);
    assert_eq!(
        table.check(&ActorKey::Ip(attacker_v4), None, 1_000),
        BanVerdict::Tarpit
    );
    assert_eq!(
        table.check(&ActorKey::Ip(attacker_v4), None, 60_999),
        BanVerdict::Tarpit
    );
    assert_eq!(
        table.check(&ActorKey::Ip(attacker_v4), None, 61_000),
        BanVerdict::Allow
    );

    // Mid-epoch AI reclassification: TarpitIp overrides an earlier DropIp on the same IP.
    let reclass_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let drop_ip = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: reclass_ip,
            ttl_secs: 600,
        },
        None,
        2,
        2_000,
        600,
    );
    table.apply(&drop_ip, 2_000);
    assert_eq!(
        table.check(&ActorKey::Ip(reclass_ip), None, 2_500),
        BanVerdict::Drop
    );
    let tarpit_override = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(reclass_ip),
            ttl_secs: 600,
        },
        None,
        2,
        3_000,
        600,
    );
    table.apply(&tarpit_override, 3_000);
    assert_eq!(
        table.check(&ActorKey::Ip(reclass_ip), None, 3_500),
        BanVerdict::Tarpit
    );

    // Session-level TarpitIp overrides IP-level DropIp for that session only.
    let shared_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
    let ai_session = ActorKey::Session {
        ip: shared_ip,
        fingerprint: [7u8; 16],
    };
    let other_session = ActorKey::Session {
        ip: shared_ip,
        fingerprint: [8u8; 16],
    };
    let drop_shared = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: shared_ip,
            ttl_secs: 600,
        },
        None,
        3,
        4_000,
        600,
    );
    let tarpit_session = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ai_session.clone(),
            ttl_secs: 600,
        },
        None,
        3,
        4_500,
        600,
    );
    let local = LocalBanEnforcer::new(Arc::clone(&table));
    local.execute(&drop_shared).await.expect("drop shared");
    local.execute(&tarpit_session).await.expect("tarpit session");
    assert_eq!(table.check(&ai_session, None, 5_000), BanVerdict::Tarpit);
    assert_eq!(table.check(&other_session, None, 5_000), BanVerdict::Drop);

    // IsolateWorkload blocks only the matching workload (respecting allowlist on pod_ip).
    let pod_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let target_workload = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "payments".to_owned(),
        pod: "api-1".to_owned(),
        pod_ip: Some(pod_ip),
    };
    let sibling_workload = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "payments".to_owned(),
        pod: "api-2".to_owned(),
        pod_ip: Some(pod_ip),
    };
    let isolate = EnforcementCommand::new(
        EnforcementAction::IsolateWorkload {
            cluster: "prod".to_owned(),
            namespace: "payments".to_owned(),
            pod: "api-1".to_owned(),
            pod_ip: Some(pod_ip),
        },
        None,
        4,
        10_000,
        120,
    );
    table.apply(&isolate, 10_000);
    assert_eq!(table.check(&target_workload, None, 10_500), BanVerdict::Drop);
    assert_eq!(table.check(&sibling_workload, None, 10_500), BanVerdict::Allow);
    assert_eq!(table.check(&target_workload, None, 130_000), BanVerdict::Allow);
}

#[tokio::test]
async fn test_firewall_driver_argv_never_uses_shell_and_skips_tarpit() {
    let allowlist: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("cidr")];
    let nft = FirewallCommandEnforcer::new(FirewallBackend::Nftables, allowlist.clone(), true);
    let pf = FirewallCommandEnforcer::new(FirewallBackend::Pf, allowlist, true);

    let drop_v4 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    // `nft` gets a fixed argv and one transaction on its standard input. The address is removed and
    // added again in it, which sets the timeout whether or not `add` alone would.
    assert_eq!(nft.build_args(&drop_v4), Some(vec!["-f".to_owned(), "-".to_owned()]));
    assert_eq!(
        nft.nft_input(&drop_v4).as_deref(),
        Some(
            "add element inet haldir blocked_v4 { 203.0.113.5 timeout 600s }\n\
             delete element inet haldir blocked_v4 { 203.0.113.5 }\n\
             add element inet haldir blocked_v4 { 203.0.113.5 timeout 600s }\n"
        )
    );
    assert_eq!(
        pf.build_args(&drop_v4),
        Some(vec![
            "-t".to_owned(),
            "haldir_blocked".to_owned(),
            "-T".to_owned(),
            "add".to_owned(),
            "203.0.113.5".to_owned(),
        ])
    );

    // IPv4-mapped IPv6 canonicalizes to blocked_v4.
    let drop_mapped = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped()),
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    assert_eq!(nft.nft_input(&drop_mapped), nft.nft_input(&drop_v4));

    // Native IPv6 targets blocked_v6.
    let drop_v6 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V6("2001:db9::1".parse().expect("v6")),
            ttl_secs: 300,
        },
        None,
        1,
        1_000,
        300,
    );
    assert_eq!(
        nft.nft_input(&drop_v6).as_deref(),
        Some(
            "add element inet haldir blocked_v6 { 2001:db9::1 timeout 300s }\n\
             delete element inet haldir blocked_v6 { 2001:db9::1 }\n\
             add element inet haldir blocked_v6 { 2001:db9::1 timeout 300s }\n"
        )
    );
    assert_eq!(pf.nft_input(&drop_v6), None);

    // Allowlisted IPs (including mapped IPv6) and non-DropIp actions MUST produce None.
    let drop_allowlisted = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V6(Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped()),
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    let tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            ttl_secs: 600,
        },
        None,
        1,
        1_000,
        600,
    );
    let revoke = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([1; 8]),
            token_hash: [2; 32],
        },
        None,
        1,
        1_000,
        600,
    );
    let isolate = EnforcementCommand::new(
        EnforcementAction::IsolateWorkload {
            cluster: "c".to_owned(),
            namespace: "n".to_owned(),
            pod: "p".to_owned(),
            pod_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        },
        None,
        1,
        1_000,
        600,
    );
    let audit_only = EnforcementCommand::new(
        EnforcementAction::AuditOnly {
            reason: "shadow".to_owned(),
        },
        None,
        1,
        1_000,
        600,
    );

    for cmd in [&drop_allowlisted, &tarpit, &revoke, &isolate, &audit_only] {
        assert_eq!(nft.build_args(cmd), None);
        assert_eq!(nft.nft_input(cmd), None);
        assert_eq!(pf.build_args(cmd), None);
        nft.execute(cmd).await.expect("nft skip ok");
        pf.execute(cmd).await.expect("pf skip ok");
    }

    // Dry-run returns Ok(()) without spawning nft/pfctl.
    nft.execute(&drop_v4).await.expect("nft dry run");
    pf.execute(&drop_v4).await.expect("pf dry run");
}

#[test]
fn test_xdp_planner_allowlist_tarpit_and_mapped_v6_mirroring() {
    let allowlist: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().expect("v4"),
        "2001:db8::/32".parse().expect("v6"),
    ];
    let now_ns = 1_000u64;

    // Allowlisted entries produce None.
    let drop_allow_v4 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4)),
            ttl_secs: 600,
        },
        None,
        1,
        1,
        600,
    );
    let drop_allow_mapped = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V6(Ipv4Addr::new(10, 2, 3, 4).to_ipv6_mapped()),
            ttl_secs: 600,
        },
        None,
        1,
        1,
        600,
    );
    let drop_allow_v6 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V6("2001:db8::42".parse().expect("v6")),
            ttl_secs: 600,
        },
        None,
        1,
        1,
        600,
    );
    assert_eq!(plan_xdp_update(&drop_allow_v4, &allowlist, now_ns), None);
    assert_eq!(plan_xdp_update(&drop_allow_mapped, &allowlist, now_ns), None);
    assert_eq!(plan_xdp_update(&drop_allow_v6, &allowlist, now_ns), None);

    // DropIp IPv4 uses network-byte-order u32 key AND mirrors into ::ffff:a.b.c.d.
    let attacker = Ipv4Addr::new(203, 0, 113, 5);
    let drop_v4 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(attacker),
            ttl_secs: 600,
        },
        None,
        1,
        1,
        600,
    );
    let update = plan_xdp_update(&drop_v4, &allowlist, now_ns).expect("expected drop update");
    assert_eq!(
        update.primary.key,
        XdpMapKey::V4(u32::from_ne_bytes(attacker.octets()))
    );
    assert_eq!(update.primary.entry.action, ACTION_DROP);
    assert_eq!(update.primary.entry._pad, 0);
    assert_eq!(update.primary.entry.expires_ns, 600_000_001_000);
    let mapped = update.mapped_v6.expect("IPv4 must mirror into mapped IPv6");
    assert_eq!(
        mapped.key,
        XdpMapKey::V6(Ipv6Key {
            octets: attacker.to_ipv6_mapped().octets()
        })
    );
    assert_eq!(mapped.entry, update.primary.entry);
    assert_eq!(
        evaluate_xdp_lookup(false, Some(mapped.entry), now_ns),
        XdpVerdict::Drop
    );
    assert_eq!(
        evaluate_xdp_lookup(false, Some(mapped.entry), mapped.entry.expires_ns),
        XdpVerdict::Pass
    );

    // TarpitIp produces ACTION_PASS_TO_TARPIT and mirrors IPv4 -> mapped IPv6.
    let tarpit_v4_addr = Ipv4Addr::new(203, 0, 113, 9);
    let tarpit_v4 = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V4(tarpit_v4_addr)),
            ttl_secs: 120,
        },
        None,
        2,
        1,
        120,
    );
    let tarpit_update = plan_xdp_update(&tarpit_v4, &allowlist, 5_000).expect("tarpit update");
    assert_eq!(tarpit_update.primary.entry.action, ACTION_PASS_TO_TARPIT);
    assert_eq!(tarpit_update.primary.entry.expires_ns, 120_000_005_000);
    assert!(tarpit_update.mapped_v6.is_some());
    assert_eq!(
        evaluate_xdp_lookup(false, Some(tarpit_update.primary.entry), 5_000),
        XdpVerdict::PassToTarpit
    );

    // Pure IPv6 does not produce mapped_v6.
    let tarpit_v6 = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V6("2001:db9::7".parse().expect("v6"))),
            ttl_secs: 120,
        },
        None,
        2,
        1,
        120,
    );
    let tarpit_v6_update = plan_xdp_update(&tarpit_v6, &allowlist, 5_000).expect("v6 update");
    assert!(matches!(tarpit_v6_update.primary.key, XdpMapKey::V6(_)));
    assert_eq!(tarpit_v6_update.mapped_v6, None);

    // Non-IP directives produce None.
    let revoke = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([1; 8]),
            token_hash: [2; 32],
        },
        None,
        1,
        1,
        600,
    );
    let isolate = EnforcementCommand::new(
        EnforcementAction::IsolateWorkload {
            cluster: "c".to_owned(),
            namespace: "n".to_owned(),
            pod: "p".to_owned(),
            pod_ip: Some(IpAddr::V4(attacker)),
        },
        None,
        1,
        1,
        600,
    );
    assert_eq!(plan_xdp_update(&revoke, &allowlist, now_ns), None);
    assert_eq!(plan_xdp_update(&isolate, &allowlist, now_ns), None);
}

#[tokio::test]
async fn test_webhook_real_hmac_ml_dsa_65_and_outage_recovery() {
    let secret = b"super-secret-webhook-signing-key-2026".to_vec();
    let pq_keypair = PqSigningKeyPair::generate().expect("generate ML-DSA-65 keypair");
    let pk_bytes = pq_keypair.public_key_bytes();

    // Verify Debug redacts secrets.
    let kp_debug = format!("{pq_keypair:?}");
    assert!(kp_debug.contains("redacted"), "expected redacted PQ secret in Debug: {kp_debug}");

    let server = spawn_receiver(SocketAddr::from(([127, 0, 0, 1], 0))).await;
    let bound_addr = server.addr;
    let url = format!("http://{bound_addr}/enforce");

    let cfg = WebhookEnforcerConfig::new(url.clone(), secret.clone(), Duration::from_secs(2))
        .with_ml_dsa_keypair(pq_keypair);
    let webhook = Arc::new(WebhookEnforcer::new(cfg).expect("build webhook enforcer"));

    let webhook_debug = format!("{webhook:?}");
    assert!(
        !webhook_debug.contains("super-secret-webhook-signing-key-2026"),
        "webhook secret leaked in Debug: {webhook_debug}"
    );

    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)),
            ttl_secs: 600,
        },
        Some(CanaryId([1, 2, 3, 4, 5, 6, 7, 8])),
        7,
        10_000,
        600,
    );
    let expected_idem = to_hex(&cmd.idempotency_key);

    // 1. Direct delivery verifies BOTH HMAC-SHA256 and ML-DSA-65 signatures.
    webhook.execute(&cmd).await.expect("direct webhook delivery");
    let initial = server.stop().await;
    assert_eq!(initial.len(), 1);
    let req0 = &initial[0];
    assert_eq!(req0.idempotency_key.as_deref(), Some(expected_idem.as_str()));
    let expected_sig = expected_hmac_header(&secret, &req0.body);
    assert_eq!(req0.sig_256.as_deref(), Some(expected_sig.as_str()));
    assert!(verify_hmac_sha256_header(
        &secret,
        &req0.body,
        req0.sig_256.as_deref().expect("sig256")
    ));
    let pq_sig_bytes = URL_SAFE_NO_PAD
        .decode(req0.sig_ml_dsa_65.as_deref().expect("ml-dsa header"))
        .expect("decode ml-dsa sig");
    assert!(verify_ml_dsa_65(&pk_bytes, &req0.body, &pq_sig_bytes));
    let mut tampered = req0.body.clone();
    tampered[0] ^= 0x01;
    assert!(!verify_ml_dsa_65(&pk_bytes, &tampered, &pq_sig_bytes));

    // 2. Receiver is now DOWN: enqueue command in real SQLite outbox and run worker.
    let tmp = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&tmp.path().join("haldir.db")).expect("open sqlite");
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)));
    let (trip, audit) = sample_trip_and_audit(&actor, &cmd.action, 10_000);
    store
        .record_trip_and_enqueue_atomic_async(&trip, std::slice::from_ref(&cmd), &audit)
        .await
        .expect("enqueue atomic");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let enforcers: Vec<Arc<dyn Enforcer>> = vec![
        Arc::new(LocalBanEnforcer::new(Arc::clone(&ban_table))),
        Arc::new(AuditOnlyEnforcer),
        webhook,
    ];
    let backoff = BackoffConfig {
        max_attempts: 5,
        initial_backoff_ms: 500,
        max_backoff_ms: 4_000,
        jitter_ms: 100,
        batch_limit: 16,
        poll_interval: Duration::from_millis(25),
    };
    let worker = OutboxWorker::new(store.clone(), enforcers, backoff);

    let stats_down = worker.run_once(10_000).await.expect("run_once while down");
    assert_eq!(stats_down.claimed, 1);
    assert_eq!(stats_down.delivered, 0);
    assert_eq!(stats_down.failed, 1);
    // Local ban still applied even while webhook failed.
    assert_eq!(ban_table.check(&actor, None, 10_500), BanVerdict::Drop);

    let counts_after_fail = store.count_rows_async().await.expect("counts");
    assert_eq!(counts_after_fail.outbox_pending, 1);
    assert_eq!(counts_after_fail.outbox_delivered, 0);

    // Before backoff elapses, worker claims nothing.
    let stats_early = worker.run_once(10_200).await.expect("run_once before backoff");
    assert_eq!(stats_early.claimed, 0);

    // 3. Restart receiver on the EXACT SAME port, advance past backoff, and re-run worker.
    let restarted = spawn_receiver(bound_addr).await;
    assert_eq!(restarted.addr, bound_addr);
    let stats_recovered = worker.run_once(11_000).await.expect("run_once after restart");
    assert_eq!(stats_recovered.claimed, 1);
    assert_eq!(stats_recovered.delivered, 1);
    assert_eq!(stats_recovered.failed, 0);

    let recovered = restarted.stop().await;
    assert_eq!(recovered.len(), 1);
    let req1 = &recovered[0];
    assert_eq!(req1.idempotency_key.as_deref(), Some(expected_idem.as_str()));
    assert_eq!(
        req1.sig_256.as_deref(),
        Some(expected_hmac_header(&secret, &req1.body).as_str())
    );
    let pq_sig_recovered = URL_SAFE_NO_PAD
        .decode(req1.sig_ml_dsa_65.as_deref().expect("ml-dsa header"))
        .expect("decode ml-dsa sig");
    assert!(verify_ml_dsa_65(&pk_bytes, &req1.body, &pq_sig_recovered));

    let counts_final = store.count_rows_async().await.expect("final counts");
    assert_eq!(counts_final.outbox_pending, 0);
    assert_eq!(counts_final.outbox_delivered, 1);
    assert_eq!(counts_final.outbox_dead_letter, 0);

    store.close_async().await.expect("close store");
}

#[tokio::test]
async fn test_outbox_worker_dead_letters_after_max_attempts() {
    // Grab an ephemeral port and close it immediately to guarantee connection refused.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = listener.local_addr().expect("addr");
    drop(listener);

    let cfg = WebhookEnforcerConfig::new(
        format!("http://{closed_addr}/enforce"),
        b"dead-letter-secret".to_vec(),
        Duration::from_secs(1),
    );
    let webhook: Arc<dyn Enforcer> = Arc::new(WebhookEnforcer::new(cfg).expect("webhook"));

    let tmp = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&tmp.path().join("dlq.db")).expect("open sqlite");
    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
            ttl_secs: 300,
        },
        None,
        1,
        1_000,
        300,
    );
    let (trip, audit) = sample_trip_and_audit(&actor, &cmd.action, 1_000);
    store
        .record_trip_and_enqueue_atomic_async(&trip, std::slice::from_ref(&cmd), &audit)
        .await
        .expect("enqueue");

    let backoff = BackoffConfig {
        max_attempts: 2,
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
        jitter_ms: 0,
        batch_limit: 8,
        poll_interval: Duration::from_millis(20),
    };
    let worker = OutboxWorker::new(store.clone(), vec![webhook], backoff);

    let s1 = worker.run_once(1_000).await.expect("attempt 1");
    assert_eq!(s1.failed, 1);
    assert_eq!(store.count_rows_async().await.expect("counts").outbox_pending, 1);

    // The backoff of 100 ms runs from the end of the first attempt, which takes real time.
    assert_eq!(worker.run_once(1_099).await.expect("too early").claimed, 0);
    let s2 = worker.run_once(2_000).await.expect("attempt 2");
    assert_eq!(s2.failed, 1);
    let counts = store.count_rows_async().await.expect("counts");
    assert_eq!(counts.outbox_pending, 0);
    assert_eq!(counts.outbox_dead_letter, 1);

    store.close_async().await.expect("close");
}

#[tokio::test]
async fn test_pq_from_bytes_webhook_redaction_and_worker_shutdown() {
    use fips204::ml_dsa_65;
    use fips204::traits::SerDes;

    // 1. PqSigningKeyPair::from_bytes roundtrip and invalid length rejection.
    let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
    let pk_bytes = pk.into_bytes();
    let sk_bytes = sk.into_bytes();
    let roundtrip = PqSigningKeyPair::from_bytes(&pk_bytes, &sk_bytes).expect("from_bytes");
    assert_eq!(roundtrip.public_key_bytes(), pk_bytes);
    let msg = b"haldir-roundtrip-check";
    let sig = roundtrip.sign(msg).expect("sign");
    assert!(verify_ml_dsa_65(&pk_bytes, msg, &sig));
    assert!(PqSigningKeyPair::from_bytes(&[0u8; 10], &sk_bytes).is_err());
    assert!(PqSigningKeyPair::from_bytes(&pk_bytes, &[0u8; 10]).is_err());
    let (other_pk, _) = ml_dsa_65::try_keygen().expect("second keygen");
    let mismatched = PqSigningKeyPair::from_bytes(&other_pk.into_bytes(), &sk_bytes);
    assert!(mismatched.is_err(), "mismatched pk/sk must be rejected");
    assert!(!verify_ml_dsa_65(&[0u8; 10], msg, &sig));
    assert!(!verify_ml_dsa_65(&pk_bytes, msg, &[0u8; 10]));

    // 2. HTTP 500 error preview redacts webhook secret straddling char 256; redirects are disabled.
    let secret = b"whsec_super_boundary_token_9876543210";
    let secret_str = std::str::from_utf8(secret).expect("utf8");
    let leaked_body = format!("{}{}", "x".repeat(245), secret_str);

    let app = Router::new()
        .route(
            "/fail",
            post(move || {
                let body = leaked_body.clone();
                async move { (StatusCode::INTERNAL_SERVER_ERROR, body) }
            }),
        )
        .route(
            "/redirect",
            post(|| async move {
                (
                    StatusCode::FOUND,
                    [("location", "http://127.0.0.1:1/never-follow")],
                    "redirected",
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .expect("serve");
    });

    let cmd = EnforcementCommand::new(
        EnforcementAction::AuditOnly {
            reason: "check".to_owned(),
        },
        None,
        1,
        1_000,
        60,
    );
    let fail_enforcer = WebhookEnforcer::new(WebhookEnforcerConfig::new(
        format!("http://{addr}/fail"),
        secret.to_vec(),
        Duration::from_secs(2),
    ))
    .expect("fail enforcer");
    let err = fail_enforcer.execute(&cmd).await.expect_err("expected 500");
    let err_str = err.to_string();
    assert!(!err_str.contains(secret_str), "secret leaked: {err_str}");
    assert!(
        !err_str.contains("whsec_super"),
        "secret prefix leaked across truncation boundary: {err_str}"
    );
    assert!(err_str.contains("<redacted>") || err_str.contains("<reda"));

    let redirect_enforcer = WebhookEnforcer::new(WebhookEnforcerConfig::new(
        format!("http://{addr}/redirect"),
        secret.to_vec(),
        Duration::from_secs(2),
    ))
    .expect("redirect enforcer");
    let redirect_err = redirect_enforcer
        .execute(&cmd)
        .await
        .expect_err("302 must not be followed");
    assert!(redirect_err.to_string().contains("HTTP 302"));

    let _ = tx.send(());
    srv.await.expect("join");

    // 3. OutboxWorker::run_until_shutdown exits promptly on watch signal.
    let tmp = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&tmp.path().join("shutdown.db")).expect("open sqlite");
    let backoff = BackoffConfig::from_enforce_config(&haldir_core::EnforceConfig::default());
    let worker = OutboxWorker::new(store.clone(), vec![Arc::new(AuditOnlyEnforcer)], backoff);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(worker.run_until_shutdown(shutdown_rx));
    shutdown_tx.send(true).expect("send shutdown");
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("worker shutdown timeout")
        .expect("worker join");
    store.close_async().await.expect("close");
}

#[tokio::test]
async fn test_outbox_stale_drop_retry_does_not_overwrite_newer_tarpit() {
    // Grab a closed port first so initial outbox delivery fails and schedules a retry.
    let placeholder = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = placeholder.local_addr().expect("addr");
    drop(placeholder);

    let webhook = Arc::new(
        WebhookEnforcer::new(WebhookEnforcerConfig::new(
            format!("http://{addr}/enforce"),
            b"stale-retry-secret".to_vec(),
            Duration::from_secs(1),
        ))
        .expect("webhook"),
    );

    let tmp = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&tmp.path().join("stale.db")).expect("open sqlite");
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    let actor = ActorKey::Ip(ip);

    let old_drop = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 600 },
        None,
        1,
        10_000,
        600,
    );
    let (trip, audit) = sample_trip_and_audit(&actor, &old_drop.action, 10_000);
    store
        .record_trip_and_enqueue_atomic_async(&trip, std::slice::from_ref(&old_drop), &audit)
        .await
        .expect("enqueue old drop");

    let ban_table = Arc::new(BanTable::new(Vec::new()));
    let enforcers: Vec<Arc<dyn Enforcer>> = vec![
        Arc::new(LocalBanEnforcer::new(Arc::clone(&ban_table))),
        webhook,
    ];
    let backoff = BackoffConfig {
        max_attempts: 5,
        initial_backoff_ms: 500,
        max_backoff_ms: 2_000,
        jitter_ms: 0,
        batch_limit: 16,
        poll_interval: Duration::from_millis(20),
    };
    let worker = OutboxWorker::new(store.clone(), enforcers, backoff);

    // Attempt 1 applies old_drop locally and fails webhook delivery, scheduling retry at 10_500.
    let s1 = worker.run_once(10_000).await.expect("run_once 1");
    assert_eq!(s1.failed, 1);
    assert_eq!(ban_table.check(&actor, None, 10_100), BanVerdict::Drop);

    // Mid-epoch AI reclassification applies a newer TarpitIp with a later expiry (610_200).
    let newer_tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: actor.clone(),
            ttl_secs: 600,
        },
        None,
        1,
        10_200,
        600,
    );
    ban_table.apply(&newer_tarpit, 10_200);
    assert_eq!(ban_table.check(&actor, None, 10_300), BanVerdict::Tarpit);

    // Restart receiver on the exact same port so the retried old_drop succeeds and delivers.
    let server = spawn_receiver(addr).await;
    let s2 = worker.run_once(11_000).await.expect("run_once 2");
    assert_eq!(s2.delivered, 1);
    let captured = server.stop().await;
    assert_eq!(captured.len(), 1);

    // Stale DropIp retry MUST NOT overwrite newer TarpitIp or shorten its expiry.
    assert_eq!(ban_table.check(&actor, None, 11_000), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&actor, None, 610_199), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&actor, None, 610_200), BanVerdict::Allow);

    // Equal-timestamp tie: Tarpit precedence + longest TTL wins regardless of arrival order.
    let tie_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 89));
    let tie_actor = ActorKey::Ip(tie_ip);
    let tie_tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: tie_actor.clone(),
            ttl_secs: 100,
        },
        None,
        2,
        20_000,
        100,
    );
    let tie_drop_longer = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: tie_ip,
            ttl_secs: 600,
        },
        None,
        2,
        20_000,
        600,
    );
    ban_table.apply(&tie_tarpit, 20_000);
    ban_table.apply(&tie_drop_longer, 20_000);
    assert_eq!(ban_table.check(&tie_actor, None, 20_500), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&tie_actor, None, 619_999), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&tie_actor, None, 620_000), BanVerdict::Allow);

    // Newer shorter rule still preserves the longer active TTL from the earlier rule.
    let ttl_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 90));
    let ttl_actor = ActorKey::Ip(ttl_ip);
    let long_drop = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: ttl_ip,
            ttl_secs: 600,
        },
        None,
        3,
        30_000,
        600,
    );
    let short_newer_tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ttl_actor.clone(),
            ttl_secs: 100,
        },
        None,
        3,
        31_000,
        100,
    );
    ban_table.apply(&long_drop, 30_000);
    ban_table.apply(&short_newer_tarpit, 31_000);
    assert_eq!(ban_table.check(&ttl_actor, None, 31_500), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&ttl_actor, None, 629_999), BanVerdict::Tarpit);
    assert_eq!(ban_table.check(&ttl_actor, None, 630_000), BanVerdict::Allow);

    store.close_async().await.expect("close");
}

#[tokio::test]
async fn test_ban_table_entry_cap_evicts_expired_then_soonest_and_preserves_revoked_creds() {
    let table = Arc::new(BanTable::with_max_entries(Vec::new(), 3));

    // Active revoked credentials up to the dedicated credential cap are NEVER evicted by IP floods.
    let mut cred_hashes = Vec::new();
    for idx in 1u8..=3 {
        let hash = [idx; 32];
        cred_hashes.push(hash);
        let cmd = EnforcementCommand::new(
            EnforcementAction::RevokeCredential {
                canary_id: CanaryId([idx; 8]),
                token_hash: hash,
            },
            Some(CanaryId([idx; 8])),
            1,
            1_000,
            0,
        );
        table.apply(&cmd, 1_000);
    }

    // Fill ip_rules to cap=3: ip1 expires soonest (t=11_000), ip2 at t=101_000, ip3 at t=201_000.
    let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
    let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
    let ip5 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));

    for (ip, ttl) in [(ip1, 10), (ip2, 100), (ip3, 200)] {
        let cmd = EnforcementCommand::new(
            EnforcementAction::DropIp { ip, ttl_secs: ttl },
            None,
            1,
            1_000,
            ttl,
        );
        table.apply(&cmd, 1_000);
    }

    // At t=15_000, ip1 is expired; inserting ip4 evicts expired ip1 while keeping active ip2 & ip3.
    let cmd4 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: ip4,
            ttl_secs: 300,
        },
        None,
        1,
        15_000,
        300,
    );
    table.apply(&cmd4, 15_000);
    assert_eq!(table.check(&ActorKey::Ip(ip1), None, 15_000), BanVerdict::Allow);
    assert_eq!(table.check(&ActorKey::Ip(ip2), None, 15_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(ip3), None, 15_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(ip4), None, 15_000), BanVerdict::Drop);

    // At t=15_000, all 3 entries (ip2=101s, ip3=201s, ip4=315s) are active; inserting ip5 (415s)
    // evicts soonest-expiring ip2 while preserving ip3, ip4, ip5.
    let cmd5 = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: ip5,
            ttl_secs: 400,
        },
        None,
        1,
        15_000,
        400,
    );
    table.apply(&cmd5, 15_000);
    assert_eq!(table.check(&ActorKey::Ip(ip2), None, 15_000), BanVerdict::Allow);
    assert_eq!(table.check(&ActorKey::Ip(ip3), None, 15_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(ip4), None, 15_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(ip5), None, 15_000), BanVerdict::Drop);

    // All 3 active revoked credentials remain enforced despite ip_rules eviction pressure.
    let probe = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)));
    for hash in cred_hashes {
        assert_eq!(table.check(&probe, Some(hash), 15_000), BanVerdict::Drop);
    }

    // Concurrent single-writer applies + lock-free reads never panic or corrupt state.
    let mut joins = Vec::new();
    for worker in 0u8..8 {
        let t = Arc::clone(&table);
        joins.push(tokio::spawn(async move {
            for seq in 0u8..40 {
                let ip = IpAddr::V4(Ipv4Addr::new(203, 0, worker, seq));
                let cmd = EnforcementCommand::new(
                    EnforcementAction::DropIp { ip, ttl_secs: 60 },
                    None,
                    1,
                    20_000 + u64::from(seq),
                    60,
                );
                t.apply(&cmd, 20_000 + u64::from(seq));
                let _ = t.check(&ActorKey::Ip(ip), None, 20_000 + u64::from(seq));
            }
        }));
    }
    for j in joins {
        j.await.expect("concurrent join");
    }
}

struct HangingEnforcer;

impl Enforcer for HangingEnforcer {
    fn name(&self) -> &'static str {
        "hanging_enforcer"
    }

    fn execute<'a>(
        &'a self,
        _cmd: &'a EnforcementCommand,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), haldir_enforce::EnforceError>> + Send + 'a>,
    > {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        })
    }
}

#[tokio::test]
async fn test_outbox_worker_enforcer_timeout_schedules_retry() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("timeout.sqlite")).expect("open sqlite");

    let actor = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    let action = EnforcementAction::DropIp {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
        ttl_secs: 120,
    };
    let cmd = EnforcementCommand::new(action.clone(), None, 1, 1_000, 120);
    let (trip, audit) = sample_trip_and_audit(&actor, &action, 1_000);
    store
        .record_trip_and_enqueue_atomic_async(&trip, &[cmd], &audit)
        .await
        .expect("enqueue");

    let backoff = BackoffConfig {
        max_attempts: 3,
        initial_backoff_ms: 500,
        max_backoff_ms: 5_000,
        jitter_ms: 0,
        batch_limit: 16,
        poll_interval: Duration::from_millis(25),
    };
    let worker = OutboxWorker::new(store.clone(), vec![Arc::new(HangingEnforcer)], backoff)
        .with_enforcer_timeout(Duration::from_millis(80));

    let started = std::time::Instant::now();
    let stats = worker.run_once(1_000).await.expect("run_once");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "run_once should bound hanging enforcer via timeout, took {:?}",
        started.elapsed()
    );
    assert_eq!(stats.claimed, 1);
    assert_eq!(stats.delivered, 0);
    assert_eq!(stats.failed, 1);

    let retry = store
        .claim_pending_outbox_async(2_000, 10)
        .await
        .expect("claim retry");
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].attempts, 1);
    assert!(
        retry[0]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("timed out"),
        "expected timeout error recorded, got {:?}",
        retry[0].last_error
    );
    store.close_async().await.expect("close");
}

#[test]
fn test_xdp_allowlist_key_matching_for_startup_purge() {
    let allowlist: Vec<IpNet> = vec![
        "192.0.2.0/24".parse().expect("v4 cidr"),
        "2001:db8::/32".parse().expect("v6 cidr"),
    ];

    let stale_v4 = u32::from_ne_bytes(Ipv4Addr::new(192, 0, 2, 55).octets());
    let outside_v4 = u32::from_ne_bytes(Ipv4Addr::new(198, 51, 100, 55).octets());
    assert!(xdp_v4_key_is_allowlisted(stale_v4, &allowlist));
    assert!(!xdp_v4_key_is_allowlisted(outside_v4, &allowlist));

    let mapped_v6 = Ipv6Key {
        octets: Ipv4Addr::new(192, 0, 2, 55).to_ipv6_mapped().octets(),
    };
    let stale_v6 = Ipv6Key {
        octets: "2001:db8::abcd".parse::<Ipv6Addr>().expect("v6").octets(),
    };
    let outside_v6 = Ipv6Key {
        octets: "2001:db9::1".parse::<Ipv6Addr>().expect("v6").octets(),
    };
    assert!(xdp_v6_key_is_allowlisted(mapped_v6, &allowlist));
    assert!(xdp_v6_key_is_allowlisted(stale_v6, &allowlist));
    assert!(!xdp_v6_key_is_allowlisted(outside_v6, &allowlist));
}

#[test]
fn test_ban_table_replace_allowlist_hot_reload_toggles_verdict_and_preserves_rules() {
    let table = BanTable::new(Vec::new());
    let dropped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    let mapped_dropped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 88).to_ipv6_mapped());
    let tarpit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 89));
    let other_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40));
    let token_hash = [0x5Au8; 32];

    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: dropped_ip,
                ttl_secs: 600,
            },
            None,
            1,
            10_000,
            600,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: ActorKey::Ip(tarpit_ip),
                ttl_secs: 600,
            },
            None,
            1,
            10_000,
            600,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::RevokeCredential {
                canary_id: CanaryId([0xAB; 8]),
                token_hash,
            },
            Some(CanaryId([0xAB; 8])),
            1,
            10_000,
            600,
        ),
        10_000,
    );

    assert_eq!(table.check(&ActorKey::Ip(dropped_ip), None, 20_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(tarpit_ip), None, 20_000), BanVerdict::Tarpit);
    assert_eq!(
        table.check(&ActorKey::Ip(other_ip), Some(token_hash), 20_000),
        BanVerdict::Drop
    );

    // Hot-reload allowlist with both plain IPv4 and IPv4-mapped IPv6 CIDRs.
    table.replace_allowlist(vec![
        "198.51.100.88/32".parse().expect("v4 cidr"),
        "::ffff:198.51.100.89/128".parse().expect("mapped v6 cidr"),
    ]);
    assert_eq!(table.check(&ActorKey::Ip(dropped_ip), Some(token_hash), 20_500), BanVerdict::Allow);
    assert_eq!(
        table.check(&ActorKey::Ip(mapped_dropped), Some(token_hash), 20_500),
        BanVerdict::Allow
    );
    assert_eq!(table.check(&ActorKey::Ip(tarpit_ip), None, 20_500), BanVerdict::Allow);
    // Unrelated credential revocation remains active untouched.
    assert_eq!(
        table.check(&ActorKey::Ip(other_ip), Some(token_hash), 20_500),
        BanVerdict::Drop
    );

    // Removing the IPs from the allowlist while still inside their TTL immediately restores verdicts.
    table.replace_allowlist(Vec::new());
    assert_eq!(table.check(&ActorKey::Ip(dropped_ip), None, 21_000), BanVerdict::Drop);
    assert_eq!(table.check(&ActorKey::Ip(tarpit_ip), None, 21_000), BanVerdict::Tarpit);
    assert_eq!(table.check(&ActorKey::Ip(dropped_ip), None, 610_000), BanVerdict::Allow);
}

#[test]
fn test_ban_table_list_active_and_unban_ip() {
    let table = BanTable::new(Vec::new());
    let target_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    let target_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 50).to_ipv6_mapped());
    let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51));
    let expired_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 52));
    let token_hash = [0xEEu8; 32];

    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: target_ip,
                ttl_secs: 600,
            },
            None,
            1,
            10_000,
            600,
        ),
        10_000,
    );
    let sess_a = ActorKey::Session {
        ip: target_ip,
        fingerprint: [0x11; 16],
    };
    let sess_b = ActorKey::Session {
        ip: target_ip,
        fingerprint: [0x22; 16],
    };
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: sess_a.clone(),
                ttl_secs: 600,
            },
            None,
            2,
            10_000,
            600,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: sess_b.clone(),
                ttl_secs: 600,
            },
            None,
            3,
            10_000,
            600,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: other_ip,
                ttl_secs: 600,
            },
            None,
            4,
            10_000,
            600,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: expired_ip,
                ttl_secs: 5,
            },
            None,
            5,
            10_000,
            5,
        ),
        10_000,
    );
    table.apply(
        &EnforcementCommand::new(
            EnforcementAction::RevokeCredential {
                canary_id: CanaryId([0xCC; 8]),
                token_hash,
            },
            Some(CanaryId([0xCC; 8])),
            6,
            10_000,
            600,
        ),
        10_000,
    );

    let active_before: Vec<ActiveBanInfo> = table.list_active(20_000);
    assert_eq!(active_before.len(), 5);
    assert!(
        active_before
            .iter()
            .all(|entry| !entry.target.contains("198.51.100.52")),
        "expired IP must not appear in list_active"
    );

    // Unbanning via IPv4-mapped IPv6 removes the IP rule + both session rules for target_ip.
    let removed = table.unban_ip(target_mapped);
    assert_eq!(removed, 3);
    assert_eq!(table.unban_ip(target_ip), 0);

    assert_eq!(
        table.check(&ActorKey::Ip(target_ip), None, 20_000),
        BanVerdict::Allow
    );
    assert_eq!(table.check(&sess_a, None, 20_000), BanVerdict::Allow);
    assert_eq!(table.check(&sess_b, None, 20_000), BanVerdict::Allow);
    assert_eq!(
        table.check(&ActorKey::Ip(other_ip), None, 20_000),
        BanVerdict::Drop
    );
    assert_eq!(
        table.check(&ActorKey::Ip(target_ip), Some(token_hash), 20_000),
        BanVerdict::Drop
    );

    let active_after = table.list_active(20_000);
    assert_eq!(active_after.len(), 2);
    assert!(active_after.iter().any(|e| e.kind == "ip" && e.target == "198.51.100.51"));
    assert!(active_after.iter().any(|e| e.kind == "credential" && e.verdict == "drop"));
}

#[test]
fn test_ban_table_lazy_credential_fn_batch_apply_and_workload_lookup() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let allowlist: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("v4 cidr")];
    let table = BanTable::new(allowlist);
    let allowlisted = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
    let attacker = ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12)));
    let token_hash = [0x77u8; 32];
    let calls = AtomicUsize::new(0);

    // No revoked credentials yet => cred_fn MUST NOT run.
    let v = table.check_with_credential_fn(
        &attacker,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(token_hash)
        },
        1_000,
    );
    assert_eq!(v, BanVerdict::Allow);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Apply a mixed batch atomically: RevokeCredential + DropIp + IsolateWorkload + TarpitIp.
    let pod_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 60));
    let other_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61));
    let batch = vec![
        EnforcementCommand::new(
            EnforcementAction::RevokeCredential {
                canary_id: CanaryId([0x11; 8]),
                token_hash,
            },
            Some(CanaryId([0x11; 8])),
            1,
            1_000,
            300,
        ),
        EnforcementCommand::new(
            EnforcementAction::IsolateWorkload {
                cluster: "prod".to_owned(),
                namespace: "billing".to_owned(),
                pod: "worker-1".to_owned(),
                pod_ip: Some(pod_ip),
            },
            None,
            1,
            1_000,
            300,
        ),
        EnforcementCommand::new(
            EnforcementAction::TarpitIp {
                actor: ActorKey::Ip(other_ip),
                ttl_secs: 300,
            },
            None,
            1,
            1_000,
            300,
        ),
    ];
    table.apply_batch(&batch, 1_000);

    // Allowlisted actor STILL skips cred_fn even when revoked_credentials is non-empty!
    let v_allow = table.check_with_credential_fn(
        &allowlisted,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(token_hash)
        },
        2_000,
    );
    assert_eq!(v_allow, BanVerdict::Allow);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Non-allowlisted actor invokes cred_fn once and drops on matching revoked credential.
    let v_drop = table.check_with_credential_fn(
        &attacker,
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            Some(token_hash)
        },
        2_000,
    );
    assert_eq!(v_drop, BanVerdict::Drop);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Non-matching credential falls through cleanly to IP/workload rules.
    let v_tarpit = table.check_with_credential_fn(
        &ActorKey::Ip(other_ip),
        || {
            calls.fetch_add(1, Ordering::SeqCst);
            Some([0x99u8; 32])
        },
        2_000,
    );
    assert_eq!(v_tarpit, BanVerdict::Tarpit);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Borrowed WorkloadLookup matches isolated workload and misses sibling without cloning.
    let isolated_w = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "billing".to_owned(),
        pod: "worker-1".to_owned(),
        pod_ip: Some(pod_ip),
    };
    let sibling_w = ActorKey::Workload {
        cluster: "prod".to_owned(),
        namespace: "billing".to_owned(),
        pod: "worker-2".to_owned(),
        pod_ip: Some(other_ip),
    };
    assert_eq!(table.check(&isolated_w, None, 2_000), BanVerdict::Drop);
    assert_eq!(table.check(&sibling_w, None, 2_000), BanVerdict::Tarpit);
}
