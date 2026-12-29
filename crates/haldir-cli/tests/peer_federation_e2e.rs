use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haldir_cli::{
    HaldirRuntime, LoadedSecrets, RuntimeOptions, build_peer_mesh_client_for_config,
    AntiEntropyMemory, run_anti_entropy_once,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, PeerUnbanTarget,
    derive_peer_node_id,
};
use haldir_enforce::{
    BanTable, BanVerdict, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65, HEADER_TIMESTAMP,
    PEER_SYNC_PATH, PEER_SYNC_VERSION, PeerMeshClient, PeerSyncEnvelope, PqSigningKeyPair,
    compute_v2_hmac_header, verify_hmac_sha256_header, verify_ml_dsa_65,
};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use reqwest::StatusCode;
use tempfile::TempDir;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn hex_32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn make_node_cfg(
    db_path: &Path,
    peer_urls: Vec<String>,
    allowlist: Vec<&str>,
    shadow_mode: bool,
) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode,
        nat_safe_inline_blocking: true,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        allowlist_cidrs: allowlist.into_iter().map(|s| s.parse().expect("cidr")).collect(),
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.peer_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.exploit_traps = true;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.enforce.peer_urls = peer_urls;
    cfg.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
    cfg.enforce.peer_timeout_ms = 2_000;
    cfg.enforce.ipv6_prefix_ban_len = Some(64);
    cfg.enforce.outbox_initial_backoff_ms = 25;
    cfg
}

fn make_secrets(node_byte: u8, peer_secret: &[u8]) -> LoadedSecrets {
    let node_secret = [node_byte; 32];
    LoadedSecrets::from_parts(KeyRing::new(1, node_secret, Vec::new()), node_secret, None, None, None)
        .with_peer_secret(Some(peer_secret.to_vec()))
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn enqueue_action(rt: &HaldirRuntime, actor: ActorKey, action: EnforcementAction, seed: u8) {
    let ts = now_ms();
    let cid = CanaryId([seed; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(cid), u64::from(seed), ts, 3600);
    rt.store()
        .record_trip_and_enqueue_atomic_async(
            &CanaryTripRecord {
                timestamp_ms: ts,
                actor: actor.clone(),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [seed; 32],
                source: "peer_e2e".to_owned(),
                action: action.clone(),
                shadow_mode: false,
            },
            &[cmd],
            &AuditRecord {
                timestamp_ms: ts,
                actor,
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "peer_e2e_seed".to_owned(),
            },
        )
        .await
        .expect("enqueue action");
}

#[tokio::test]
async fn test_peer_federation_two_node_propagation_zero_loop_restart_unban_and_isolation() {
    let dir = TempDir::new().expect("tempdir");
    let db_a = dir.path().join("node_a.db");
    let db_b = dir.path().join("node_b.db");
    let shared_secret = b"e2e-tailscale-shared-peer-secret-32b!".to_vec();

    let cfg_b = make_node_cfg(&db_b, Vec::new(), vec!["10.99.0.0/24"], false);
    let secrets_b = make_secrets(0xBB, &shared_secret);
    let rt_b = HaldirRuntime::start(
        cfg_b.clone(),
        secrets_b.clone(),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start node B");
    let peer_b_addr = rt_b.peer_addr().expect("node B peer addr");
    let check_b_addr = rt_b.check_addr().expect("node B check addr");

    let cfg_a = make_node_cfg(&db_a, vec![format!("http://{peer_b_addr}")], Vec::new(), false);
    let rt_a = HaldirRuntime::start(
        cfg_a,
        make_secrets(0xAA, &shared_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start node A");
    let check_a_addr = rt_a.check_addr().expect("node A check addr");
    let client = reqwest::Client::new();

    // 1. Strict listener isolation on `peer_listen_addr`: `/healthz` OK, admin/metrics/check 404.
    assert_eq!(
        client.get(format!("http://{peer_b_addr}/healthz")).send().await.expect("healthz").status(),
        StatusCode::OK
    );
    for forbidden in ["/metrics", "/_haldir/admin/bans", "/_haldir/check"] {
        let status = client
            .get(format!("http://{peer_b_addr}{forbidden}"))
            .send()
            .await
            .expect("isolated route")
            .status();
        assert_eq!(status, StatusCode::NOT_FOUND, "peer port must NOT expose {forbidden}");
    }

    // 2. Real exploit-trap (webshell probe) trip on Node A propagates session-scoped tarpit to Node B.
    let attacker_ua = "Mozilla/5.0 (X11; Linux x86_64) BotProbe/1.0";
    let trip_a = client
        .get(format!("http://{check_a_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.200")
        .header("X-Original-URI", "/wp-content/uploads/alfa.php")
        .header("User-Agent", attacker_ua)
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
        .await
        .expect("trip webshell trap on node A");
    assert_eq!(trip_a.status(), StatusCode::FORBIDDEN);

    // Also enqueue DropIp, IPv6 /64 TarpitCidr, and an IP allowlisted on Node B.
    let drop_ip: IpAddr = "203.0.113.55".parse().expect("ip");
    let cidr_v6: IpNet = "2001:db8:cafe:77::/64".parse().expect("cidr");
    let allowlisted_on_b: IpAddr = "10.99.0.42".parse().expect("ip");
    enqueue_action(&rt_a, ActorKey::Ip(drop_ip), EnforcementAction::DropIp { ip: drop_ip, ttl_secs: 3600 }, 11).await;
    enqueue_action(&rt_a, ActorKey::Ip("2001:db8:cafe:77::1".parse().expect("v6")), EnforcementAction::TarpitCidr { cidr: cidr_v6, ttl_secs: 3600 }, 12).await;
    enqueue_action(&rt_a, ActorKey::Ip(allowlisted_on_b), EnforcementAction::DropIp { ip: allowlisted_on_b, ttl_secs: 3600 }, 13).await;

    // Wait for Node A outbox to deliver all bans to Node B.
    let propagated = wait_until(Duration::from_secs(5), || {
        let client = client.clone();
        async move {
            let r_drop = client
                .get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "203.0.113.55")
                .header("X-Original-URI", "/shop")
                .send()
                .await;
            let r_v6 = client
                .get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "2001:db8:cafe:77::9999")
                .header("X-Original-URI", "/shop")
                .send()
                .await;
            let r_sess = client
                .get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "198.51.100.200")
                .header("X-Original-URI", "/products")
                .header("User-Agent", attacker_ua)
                .header("Accept-Language", "en-US,en;q=0.9")
                .send()
                .await;
            matches!((r_drop, r_v6, r_sess), (Ok(a), Ok(b), Ok(c))
                if a.status() == StatusCode::FORBIDDEN
                && b.status() == StatusCode::FORBIDDEN
                && c.status() == StatusCode::FORBIDDEN)
        }
    })
    .await;
    assert!(propagated, "Node A bans failed to propagate to Node B within 5s");

    // Verify exact verdicts on Node B + zero CGNAT collateral damage + InvAllowlistProtected.
    let drop_resp = client
        .get(format!("http://{check_b_addr}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.55")
        .header("X-Original-URI", "/shop")
        .send()
        .await
        .expect("drop check");
    assert_eq!(drop_resp.headers().get("x-haldir-decision").expect("dec"), "block");

    let v6_resp = client
        .get(format!("http://{check_b_addr}/_haldir/check"))
        .header("X-Forwarded-For", "2001:db8:cafe:77::abcd")
        .header("X-Original-URI", "/shop")
        .send()
        .await
        .expect("v6 check");
    assert_eq!(v6_resp.headers().get("x-haldir-decision").expect("dec"), "tarpit");

    // Different browser behind same NAT IP 198.51.100.200 remains ALLOWED on Node B!
    let innocent_nat = client
        .get(format!("http://{check_b_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.200")
        .header("X-Original-URI", "/products")
        .header("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15")
        .header("Accept-Language", "it-IT,it;q=0.9")
        .send()
        .await
        .expect("innocent nat");
    assert_eq!(innocent_nat.status(), StatusCode::OK, "session peer sync must NOT harm innocent NAT peer");

    // Receiver allowlist (10.99.0.0/24) MUST override Node A's DropIp(10.99.0.42).
    let outbox_a_empty = wait_until(Duration::from_secs(3), || {
        let store = rt_a.store().clone();
        async move { store.claim_pending_outbox_async(now_ms() + 60_000, 10).await.is_ok_and(|r| r.is_empty()) }
    })
    .await;
    assert!(outbox_a_empty, "Node A outbox should drain completely");
    let allow_resp = client
        .get(format!("http://{check_b_addr}/_haldir/check"))
        .header("X-Forwarded-For", "10.99.0.42")
        .header("X-Original-URI", "/shop")
        .send()
        .await
        .expect("allowlisted check");
    assert_eq!(allow_resp.status(), StatusCode::OK, "Node B allowlist_cidrs must protect 10.99.0.42");

    // 3. Anti-loop guarantee: Node B's outbox MUST have 0 pending rows (all peer-synced bans are 'delivered').
    let pending_b = rt_b
        .store()
        .claim_pending_outbox_async(now_ms() + 60_000, 100)
        .await
        .expect("claim B outbox");
    assert!(
        pending_b.is_empty(),
        "peer-synced bans on Node B must NEVER enter pending outbox (anti-loop), found {}",
        pending_b.len()
    );

    // 4. Restart durability on Node B: shut down & restart Node B -> all peer-synced bans survive!
    rt_b.shutdown().await.expect("shutdown node B");
    let rt_b2 = HaldirRuntime::start(
        cfg_b,
        secrets_b,
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("restart node B");
    let check_b2 = rt_b2.check_addr().expect("check B2");
    let admin_b2 = rt_b2.admin_addr().expect("admin B2");

    assert_eq!(
        client.get(format!("http://{check_b2}/_haldir/check"))
            .header("X-Forwarded-For", "203.0.113.55").header("X-Original-URI", "/shop")
            .send().await.expect("post-restart drop").status(),
        StatusCode::FORBIDDEN,
        "peer-synced DropIp must survive Node B restart"
    );
    assert_eq!(
        client.get(format!("http://{check_b2}/_haldir/check"))
            .header("X-Forwarded-For", "2001:db8:cafe:77::1234").header("X-Original-URI", "/shop")
            .send().await.expect("post-restart v6").status(),
        StatusCode::FORBIDDEN,
        "peer-synced TarpitCidr must survive Node B restart"
    );
    assert_eq!(
        client.get(format!("http://{check_b2}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.200").header("X-Original-URI", "/products")
            .header("User-Agent", attacker_ua).header("Accept-Language", "en-US,en;q=0.9")
            .send().await.expect("post-restart session").status(),
        StatusCode::FORBIDDEN,
        "peer-synced Session tarpit must survive Node B restart"
    );

    // 5. `haldir unban` (admin API) cleanly removes the peer-synced ban from RAM & SQLite.
    let unban_resp = client
        .post(format!("http://{admin_b2}/_haldir/admin/unban"))
        .header("Content-Type", "application/json")
        .body(r#"{"ip":"203.0.113.55"}"#)
        .send()
        .await
        .expect("admin unban");
    assert_eq!(unban_resp.status(), StatusCode::OK);
    let after_unban = client
        .get(format!("http://{check_b2}/_haldir/check"))
        .header("X-Forwarded-For", "203.0.113.55")
        .header("X-Original-URI", "/shop")
        .send()
        .await
        .expect("after unban");
    assert_eq!(after_unban.status(), StatusCode::OK, "unban must clear peer-synced ban");

    rt_a.shutdown().await.expect("shutdown node A");
    rt_b2.shutdown().await.expect("shutdown node B2");
}

#[tokio::test]
async fn test_peer_federation_auth_replay_self_loop_action_guard_and_shadow_mode() {
    let dir = TempDir::new().expect("tempdir");
    let shared_secret = b"strict-v2-hmac-peer-secret-value!".to_vec();
    let cfg_active = make_node_cfg(&dir.path().join("active.db"), Vec::new(), Vec::new(), false);
    let rt_active = HaldirRuntime::start(
        cfg_active,
        make_secrets(0xCC, &shared_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start active");
    let peer_url = format!("http://{}{PEER_SYNC_PATH}", rt_active.peer_addr().expect("peer"));
    let check_addr = rt_active.check_addr().expect("check");
    let self_id = derive_peer_node_id(&[0xCC; 32]);
    let client = reqwest::Client::new();

    let send_signed = |url: &str, ts_secs: u64, secret: &[u8], env: &PeerSyncEnvelope| {
        let body = serde_json::to_vec(env).expect("json");
        let sig = compute_v2_hmac_header(secret, ts_secs, "POST", PEER_SYNC_PATH, &body).expect("hmac");
        client
            .post(url)
            .header("Content-Type", "application/json")
            .header(HEADER_TIMESTAMP, ts_secs.to_string())
            .header(HEADER_SIGNATURE_256, sig)
            .body(body)
    };

    let sample_env = PeerSyncEnvelope {
        version: PEER_SYNC_VERSION,
        origin_node_id: "remote-peer-01".to_owned(),
        idempotency_key_hex: hex_32(&[0x44; 32]),
        action: EnforcementAction::DropIp { ip: "198.51.100.77".parse().expect("ip"), ttl_secs: 600 },
        created_at_ms: now_ms(),
        ttl_secs: 600,
    };

    // 1. Wrong Content-Type -> 415.
    let bad_ct = client.post(&peer_url).header("Content-Type", "text/plain").body("{}").send().await.expect("ct");
    assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 2. Missing X-Haldir-Timestamp -> 401 (NO legacy body-only fallback!).
    let body = serde_json::to_vec(&sample_env).expect("json");
    let no_ts = client
        .post(&peer_url)
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, "sha256=deadbeef")
        .body(body)
        .send()
        .await
        .expect("no ts");
    assert_eq!(no_ts.status(), StatusCode::UNAUTHORIZED);

    // 3. Stale timestamp (> 300s old) -> 401 replay protection.
    let stale = send_signed(&peer_url, now_secs().saturating_sub(600), &shared_secret, &sample_env)
        .send().await.expect("stale");
    assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

    // 4. Wrong HMAC secret -> 401.
    let bad_sig = send_signed(&peer_url, now_secs(), b"wrong-secret", &sample_env)
        .send().await.expect("bad sig");
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // 5. Self-originated `origin_node_id` -> 200 ignored_self (and IP NOT banned!).
    let self_env = PeerSyncEnvelope { origin_node_id: self_id, ..sample_env.clone() };
    let self_resp = send_signed(&peer_url, now_secs(), &shared_secret, &self_env)
        .send().await.expect("self");
    assert_eq!(self_resp.status(), StatusCode::OK);
    let self_json: serde_json::Value = self_resp.json().await.expect("json");
    assert_eq!(self_json["status"], "ignored_self");

    // 6. Disallowed node-local action (`RevokeCredential`) -> 400.
    let revoke_env = PeerSyncEnvelope {
        action: EnforcementAction::RevokeCredential { canary_id: CanaryId([1; 8]), token_hash: [2; 32] },
        ..sample_env.clone()
    };
    let rev_resp = send_signed(&peer_url, now_secs(), &shared_secret, &revoke_env)
        .send().await.expect("revoke");
    assert_eq!(rev_resp.status(), StatusCode::BAD_REQUEST);

    // 7. Already-expired ban -> 200 ignored_expired (IP NOT banned!).
    let expired_env = PeerSyncEnvelope {
        created_at_ms: now_ms().saturating_sub(120_000),
        ttl_secs: 60,
        ..sample_env.clone()
    };
    let exp_resp = send_signed(&peer_url, now_secs(), &shared_secret, &expired_env)
        .send().await.expect("expired");
    assert_eq!(exp_resp.status(), StatusCode::OK);
    assert_eq!(exp_resp.json::<serde_json::Value>().await.expect("json")["status"], "ignored_expired");

    // Confirm 198.51.100.77 was NEVER banned by any of the rejected/ignored requests above.
    assert_eq!(
        client.get(format!("http://{check_addr}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.77").header("X-Original-URI", "/")
            .send().await.expect("still allowed").status(),
        StatusCode::OK
    );

    // 8. `shadow_mode = true` receiver observes (`202 shadow`) without mutating BanTable!
    let cfg_shadow = make_node_cfg(&dir.path().join("shadow.db"), Vec::new(), Vec::new(), true);
    let rt_shadow = HaldirRuntime::start(
        cfg_shadow,
        make_secrets(0xDD, &shared_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start shadow");
    let shadow_peer_url = format!("http://{}{PEER_SYNC_PATH}", rt_shadow.peer_addr().expect("peer"));
    let shadow_check = rt_shadow.check_addr().expect("check");
    let sh_resp = send_signed(&shadow_peer_url, now_secs(), &shared_secret, &sample_env)
        .send().await.expect("shadow post");
    assert_eq!(sh_resp.status(), StatusCode::ACCEPTED);
    assert_eq!(sh_resp.json::<serde_json::Value>().await.expect("json")["status"], "shadow");
    assert_eq!(
        client.get(format!("http://{shadow_check}/_haldir/check"))
            .header("X-Forwarded-For", "198.51.100.77").header("X-Original-URI", "/")
            .send().await.expect("shadow allow").status(),
        StatusCode::OK
    );

    rt_active.shutdown().await.expect("shutdown active");
    rt_shadow.shutdown().await.expect("shutdown shadow");
}

#[tokio::test]
async fn test_peer_federation_pq_mtls_init_tls_issue_cert_sighup_and_public_http_rejection() {
    use haldir_cli::{
        PeerInitTlsOptions, PeerIssueCertOptions, build_sandbox_plan, parse_node_spec,
        run_doctor, run_peer_init_tls, run_peer_issue_cert,
    };
    use haldir_enforce::PeerSyncEnforcer;

    let dir = TempDir::new().expect("tempdir");
    let pki_dir = dir.path().join("pki");
    let rogue_dir = dir.path().join("rogue_pki");

    // 1. Bootstrap Ed25519 Mesh CA + Node A & Node B certs + shared 0600 HMAC key via `haldir peer init-tls`.
    let init_out = run_peer_init_tls(&PeerInitTlsOptions {
        out_dir: pki_dir.clone(),
        nodes: vec![
            parse_node_spec("node-a=127.0.0.1,::1,localhost").expect("node-a"),
            parse_node_spec("node-b=127.0.0.1,::1,localhost").expect("node-b"),
        ],
        days: 365,
        generate_secret: true,
        force: false,
    })
    .expect("run_peer_init_tls");
    assert_eq!(init_out.nodes.len(), 2);
    let secret_path = init_out.peer_secret_path.as_deref().expect("peer secret generated");
    let shared_secret = std::fs::read_to_string(secret_path).expect("read secret").trim().as_bytes().to_vec();
    assert_eq!(shared_secret.len(), 64);

    // Issue a rotated cert for Node B using `haldir peer issue-cert` against the existing CA.
    let rotated_b = run_peer_issue_cert(&PeerIssueCertOptions {
        ca_cert_path: pki_dir.join("peer-ca.crt"),
        ca_key_path: pki_dir.join("peer-ca.key"),
        name: "node-b-v2".to_owned(),
        sans: vec!["127.0.0.1".to_owned()],
        out_dir: pki_dir.clone(),
        days: 365,
        force: false,
    })
    .expect("run_peer_issue_cert");

    // Also generate an unrelated rogue CA + cert to verify strict mTLS rejection.
    let rogue_out = run_peer_init_tls(&PeerInitTlsOptions {
        out_dir: rogue_dir.clone(),
        nodes: vec![parse_node_spec("rogue=127.0.0.1").expect("rogue")],
        days: 30,
        generate_secret: false,
        force: false,
    })
    .expect("rogue pki");

    // 2. Fail-closed guard: plain `http://` to public IP or public DNS is rejected; `https://` & private IP allowed.
    assert!(PeerSyncEnforcer::new(
        &["http://203.0.113.10:9092".to_owned()],
        shared_secret.clone(), "node-a".to_owned(), Duration::from_secs(2)
    ).is_err(), "plain http:// to public IP MUST fail closed");
    assert!(PeerSyncEnforcer::new(
        &["http://peer.example.com:9092".to_owned()],
        shared_secret.clone(), "node-a".to_owned(), Duration::from_secs(2)
    ).is_err(), "plain http:// to public DNS MUST fail closed");
    assert!(PeerSyncEnforcer::new(
        &["https://203.0.113.10:9092".to_owned()],
        shared_secret.clone(), "node-a".to_owned(), Duration::from_secs(2)
    ).is_ok());
    assert!(PeerSyncEnforcer::new(
        &["http://100.90.9.94:9092".to_owned()],
        shared_secret.clone(), "node-a".to_owned(), Duration::from_secs(2)
    ).is_ok());

    // 3. Start Node B with PQ-TLS 1.3 + STRICT MANDATORY mTLS + MANDATORY NIST FIPS 204 ML-DSA-65!
    let kp_a = std::sync::Arc::new(haldir_enforce::PqSigningKeyPair::generate().expect("ml-dsa-65 A"));
    let kp_rogue = std::sync::Arc::new(haldir_enforce::PqSigningKeyPair::generate().expect("ml-dsa-65 rogue"));
    let pk_a_path = pki_dir.join("node-a-mldsa65.pk");
    std::fs::write(&pk_a_path, kp_a.public_key_bytes()).expect("write node-a ml-dsa pk");

    let mut cfg_b = make_node_cfg(&dir.path().join("mtls_b.db"), Vec::new(), Vec::new(), false);
    cfg_b.http.peer_tls_cert_path = Some(init_out.nodes[1].cert_path.clone());
    cfg_b.http.peer_tls_key_path = Some(init_out.nodes[1].key_path.clone());
    cfg_b.http.peer_tls_client_ca_path = Some(init_out.ca_cert_path.clone());
    cfg_b.http.peer_ml_dsa_verify_keys = vec![pk_a_path.display().to_string()];
    let secrets_b = make_secrets(0xE1, &shared_secret);
    let rt_b = HaldirRuntime::start(
        cfg_b.clone(),
        secrets_b.clone(),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start mTLS node B");
    let peer_b_addr = rt_b.peer_addr().expect("node B peer addr");
    let check_b_addr = rt_b.check_addr().expect("node B check addr");

    // 4. Verify unauthorized TLS handshakes fail BEFORE HTTP:
    //    (a) plain HTTP to PQ-mTLS listener fails;
    let plain_client = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().expect("plain");
    assert!(plain_client.get(format!("http://{peer_b_addr}/healthz")).send().await.is_err());

    //    (b) HTTPS trusting Mesh CA but presenting NO client certificate fails mTLS handshake;
    let ca_pem = std::fs::read(&init_out.ca_cert_path).expect("ca pem");
    let no_cert_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .tls_certs_only([reqwest::Certificate::from_pem(&ca_pem).expect("ca cert")])
        .build()
        .expect("no_cert_client");
    assert!(
        no_cert_client.get(format!("https://{peer_b_addr}/healthz")).send().await.is_err(),
        "HTTPS client without mTLS cert MUST be rejected during TLS 1.3 handshake"
    );

    //    (c) PeerSyncEnforcer with cert signed by a ROGUE CA fails mTLS handshake;
    let rogue_sink = PeerSyncEnforcer::new_with_tls(
        &[format!("https://{peer_b_addr}")],
        shared_secret.clone(),
        "rogue-node".to_owned(),
        Duration::from_secs(2),
        &haldir_enforce::PeerTlsClientConfig {
            ca_cert_path: Some(init_out.ca_cert_path.clone()),
            client_cert_path: Some(rogue_out.nodes[0].cert_path.clone()),
            client_key_path: Some(rogue_out.nodes[0].key_path.clone()),
        },
    )
    .expect("build rogue sink");
    let probe_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: "198.51.100.99".parse().expect("ip"), ttl_secs: 120 },
        None, 1, now_ms(), 120,
    );
    use haldir_enforce::Enforcer as _;
    assert!(
        rogue_sink.execute(&probe_cmd).await.is_err(),
        "rogue-CA client cert MUST be rejected by mandatory mTLS verifier"
    );

    //    (d) Valid mTLS cert + valid v2 HMAC WITHOUT ML-DSA-65 or with WRONG ML-DSA-65 key -> 401!
    let valid_mtls_no_pq = PeerSyncEnforcer::new_with_tls(
        &[format!("https://{peer_b_addr}")],
        shared_secret.clone(),
        "node-no-pq".to_owned(),
        Duration::from_secs(2),
        &haldir_enforce::PeerTlsClientConfig {
            ca_cert_path: Some(init_out.ca_cert_path.clone()),
            client_cert_path: Some(init_out.nodes[0].cert_path.clone()),
            client_key_path: Some(init_out.nodes[0].key_path.clone()),
        },
    )
    .expect("build no-pq sink");
    assert!(
        valid_mtls_no_pq.execute(&probe_cmd).await.is_err(),
        "missing X-Haldir-Signature-ML-DSA-65 MUST return 401 when peer_ml_dsa_verify_keys is set"
    );
    let valid_mtls_wrong_pq = valid_mtls_no_pq.with_shared_ml_dsa_keypair(kp_rogue);
    assert!(
        valid_mtls_wrong_pq.execute(&probe_cmd).await.is_err(),
        "forged/untrusted ML-DSA-65 signature MUST return 401"
    );

    // 5. Start Node A configured with `https://<peer_b_addr>` + pinned Mesh CA + mTLS + ML-DSA-65!
    let mut cfg_a = make_node_cfg(
        &dir.path().join("mtls_a.db"),
        vec![format!("https://{peer_b_addr}")],
        Vec::new(),
        false,
    );
    cfg_a.enforce.peer_ca_cert_path = Some(init_out.ca_cert_path.clone());
    cfg_a.enforce.peer_client_cert_path = Some(init_out.nodes[0].cert_path.clone());
    cfg_a.enforce.peer_client_key_path = Some(init_out.nodes[0].key_path.clone());
    let node_a_secret = [0xE2; 32];
    let secrets_a = LoadedSecrets::from_parts(
        KeyRing::new(1, node_a_secret, Vec::new()),
        node_a_secret,
        None,
        None,
        Some(kp_a),
    )
    .with_peer_secret(Some(shared_secret.clone()));
    let rt_a = HaldirRuntime::start(
        cfg_a.clone(),
        secrets_a,
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start mTLS + ML-DSA-65 node A");

    // Verify Landlock plan includes RO paths for peer TLS certs & Mesh CA!
    let sb_a = build_sandbox_plan(&cfg_a, None);
    let sb_b = build_sandbox_plan(&cfg_b, None);
    assert!(sb_a.ro_paths.iter().any(|p| p == &pki_dir), "Landlock plan must allow peer CA/client dir: {:?}", sb_a.ro_paths);
    assert!(sb_b.ro_paths.iter().any(|p| p == &pki_dir), "Landlock plan must allow peer TLS cert dir: {:?}", sb_b.ro_paths);

    // Enqueue DropIp & IPv6 /64 TarpitCidr on Node A -> verify live delivery over PQ-mTLS 1.3 to Node B!
    let drop_ip: IpAddr = "203.0.113.88".parse().expect("ip");
    let cidr_v6: IpNet = "2001:db8:cafe:88::/64".parse().expect("cidr");
    enqueue_action(&rt_a, ActorKey::Ip(drop_ip), EnforcementAction::DropIp { ip: drop_ip, ttl_secs: 600 }, 21).await;
    enqueue_action(&rt_a, ActorKey::Ip("2001:db8:cafe:88::1".parse().expect("v6")), EnforcementAction::TarpitCidr { cidr: cidr_v6, ttl_secs: 600 }, 22).await;

    let synced = wait_until(Duration::from_secs(5), || {
        let client = plain_client.clone();
        async move {
            let a = client.get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "203.0.113.88").header("X-Original-URI", "/shop").send().await;
            let b = client.get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "2001:db8:cafe:88::9999").header("X-Original-URI", "/shop").send().await;
            matches!((a, b), (Ok(ra), Ok(rb)) if ra.status() == StatusCode::FORBIDDEN && rb.status() == StatusCode::FORBIDDEN)
        }
    }).await;
    assert!(synced, "PQ-mTLS 1.3 ban propagation Node A -> Node B failed within 5s");

    // 6. Zero-downtime SIGHUP peer certificate rotation AND pre-TLS `peer_allowed_cidrs` TCP gate!
    //    First restrict `peer_allowed_cidrs` to a non-matching CIDR (`198.51.100.1/32`) and prove
    //    Node B drops loopback connections BEFORE TLS handshake; then SIGHUP-allow `127.0.0.1/32`
    //    alongside the rotated cert (`node-b-v2`) and prove delivery succeeds seamlessly!
    let mut cfg_b_locked = cfg_b.clone();
    cfg_b_locked.http.peer_tls_cert_path = Some(rotated_b.cert_path.clone());
    cfg_b_locked.http.peer_tls_key_path = Some(rotated_b.key_path.clone());
    cfg_b_locked.http.peer_allowed_cidrs = vec!["198.51.100.1/32".parse().expect("cidr")];
    let locked_summary = rt_b.reload_config(cfg_b_locked, secrets_b.clone()).await.expect("SIGHUP lock peer_allowed_cidrs");
    assert!(locked_summary.restart_required.is_empty(), "peer_allowed_cidrs + cert rotation must NOT require restart: {:?}", locked_summary.restart_required);

    let probe_sink = PeerSyncEnforcer::new_with_tls(
        &[format!("https://{peer_b_addr}")],
        shared_secret.clone(),
        "node-a-probe".to_owned(),
        Duration::from_secs(2),
        &haldir_enforce::PeerTlsClientConfig {
            ca_cert_path: Some(init_out.ca_cert_path.clone()),
            client_cert_path: Some(init_out.nodes[0].cert_path.clone()),
            client_key_path: Some(init_out.nodes[0].key_path.clone()),
        },
    )
    .expect("build probe sink");
    assert!(
        probe_sink.execute(&probe_cmd).await.is_err(),
        "peer outside http.peer_allowed_cidrs MUST be dropped pre-TLS even with valid mTLS cert + HMAC!"
    );

    let mut cfg_b_rot = cfg_b.clone();
    cfg_b_rot.http.peer_tls_cert_path = Some(rotated_b.cert_path);
    cfg_b_rot.http.peer_tls_key_path = Some(rotated_b.key_path);
    cfg_b_rot.http.peer_allowed_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
    let reload_summary = rt_b.reload_config(cfg_b_rot, secrets_b).await.expect("SIGHUP allow + rotate peer cert");
    assert!(reload_summary.restart_required.is_empty(), "peer cert rotation must NOT require restart: {:?}", reload_summary.restart_required);

    // Enqueue a fresh ban on Node A after rotation and confirm it syncs over the rotated PQ-mTLS cert!
    let post_rot_ip: IpAddr = "203.0.113.89".parse().expect("ip");
    enqueue_action(&rt_a, ActorKey::Ip(post_rot_ip), EnforcementAction::DropIp { ip: post_rot_ip, ttl_secs: 600 }, 23).await;
    let synced_after_rot = wait_until(Duration::from_secs(5), || {
        let client = plain_client.clone();
        async move {
            client.get(format!("http://{check_b_addr}/_haldir/check"))
                .header("X-Forwarded-For", "203.0.113.89").header("X-Original-URI", "/shop")
                .send().await.is_ok_and(|r| r.status() == StatusCode::FORBIDDEN)
        }
    }).await;
    assert!(synced_after_rot, "PQ-mTLS sync MUST keep working seamlessly after zero-downtime SIGHUP cert rotation");

    // 7. `haldir doctor` on wildcard `0.0.0.0:9092` WITH PQ-mTLS + ML-DSA-65 emits `[OK] peer_tls` and ZERO `peer_bind` warning!
    let doc_cfg_path = dir.path().join("doctor_mtls.toml");
    let doc_toml = format!(
        "mode = \"forward_auth\"\nshadow_mode = false\n[http]\nlisten_addr = \"127.0.0.1:0\"\nadmin_listen_addr = \"127.0.0.1:0\"\npeer_listen_addr = \"0.0.0.0:9092\"\npeer_tls_cert_path = \"{}\"\npeer_tls_key_path = \"{}\"\npeer_tls_client_ca_path = \"{}\"\npeer_ml_dsa_verify_keys = [\"{}\"]\n[ssh]\nenabled = false\n[storage]\nsqlite_path = \"{}\"\n[enforce]\npeer_urls = [\"https://203.0.113.20:9092\"]\npeer_secret_env = \"HALDIR_PEER_SECRET\"\npeer_ca_cert_path = \"{}\"\npeer_client_cert_path = \"{}\"\npeer_client_key_path = \"{}\"\n",
        init_out.nodes[0].cert_path,
        init_out.nodes[0].key_path,
        init_out.ca_cert_path,
        pk_a_path.display(),
        dir.path().join("doc_mtls.db").display(),
        init_out.ca_cert_path,
        init_out.nodes[0].cert_path,
        init_out.nodes[0].key_path,
    );
    std::fs::write(&doc_cfg_path, doc_toml).expect("write doc toml");
    let doc = run_doctor(Some(&doc_cfg_path)).await.expect("run_doctor");
    assert!(doc.healthy, "PQ-mTLS doctor should be healthy: {:?}", doc.checks);
    assert!(
        doc.checks.iter().any(|c| c.name == "peer_tls" && c.status == "ok" && c.detail.contains("PQ-mTLS 1.3 + ML-DSA-65")),
        "expected peer_tls PQ-mTLS 1.3 + ML-DSA-65 OK: {:?}", doc.checks
    );
    assert!(
        !doc.checks.iter().any(|c| c.name == "peer_bind"),
        "0.0.0.0:9092 protected by PQ-mTLS must NOT emit plaintext peer_bind warning: {:?}", doc.checks
    );

    rt_a.shutdown().await.expect("shutdown mTLS node A");
    rt_b.shutdown().await.expect("shutdown mTLS node B");
}

fn drop_ip(ip: &str) -> EnforcementAction {
    EnforcementAction::DropIp { ip: ip.parse().expect("ip"), ttl_secs: 3600 }
}

async fn start_node(cfg: HaldirConfig, secrets: LoadedSecrets) -> HaldirRuntime {
    HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start node")
}

/// A node may have been switched to shadow mode while it had bans. It goes on enforcing those, so an
/// unban for the whole cluster has to lift them there as well, and may not be reported as done otherwise.
#[tokio::test]
async fn test_unban_from_a_peer_lifts_the_ban_of_a_node_in_shadow_mode() {
    let dir = TempDir::new().expect("tempdir");
    let secret = b"unban-in-shadow-shared-secret-0123456789".to_vec();
    let db = dir.path().join("b.db");
    let rt = start_node(make_node_cfg(&db, Vec::new(), Vec::new(), false), make_secrets(0xBB, &secret)).await;
    let banned: IpAddr = "203.0.113.71".parse().expect("ip");
    enqueue_action(&rt, ActorKey::Ip(banned), drop_ip("203.0.113.71"), 1).await;
    rt.shutdown().await.expect("stop");

    let rt = start_node(make_node_cfg(&db, Vec::new(), Vec::new(), true), make_secrets(0xBB, &secret)).await;
    let verdict = |rt: &HaldirRuntime| rt.ban_table().check(&ActorKey::Ip(banned), None, now_ms());
    assert_eq!(verdict(&rt), BanVerdict::Drop, "shadow mode does not end a ban");

    let peers = vec![format!("http://{}", rt.peer_addr().expect("peer addr"))];
    let cfg = make_node_cfg(&dir.path().join("a.db"), peers, Vec::new(), false);
    let client = build_peer_mesh_client_for_config(&cfg, &make_secrets(0xAA, &secret)).expect("client").expect("peers");
    let outcome = client.push_unban(PeerUnbanTarget::Ip(banned), now_ms()).await;
    assert!(outcome.iter().all(|peer| peer.ok), "{outcome:?}");
    assert_eq!(verdict(&rt), BanVerdict::Allow, "reported as lifted: {outcome:?}");
    assert_eq!(rt.store().list_active_enforcements(now_ms(), 10).expect("rows"), [], "it comes back with a restart");
    rt.shutdown().await.expect("stop");
}

/// The peer has a ban of the whole network, and the node where the operator works has not. The address was
/// reported as lifted there.
#[tokio::test]
async fn test_unban_from_a_peer_names_the_wider_ban_that_still_applies_there() {
    let dir = TempDir::new().expect("tempdir");
    let secret = b"unban-below-a-network-ban-0123456789abcd".to_vec();
    let rt = start_node(make_node_cfg(&dir.path().join("b.db"), Vec::new(), Vec::new(), false), make_secrets(0xBB, &secret)).await;
    let banned: IpAddr = "203.0.113.71".parse().expect("ip");
    let net: ipnet::IpNet = "203.0.113.0/24".parse().expect("net");
    enqueue_action(&rt, ActorKey::Ip(banned), drop_ip("203.0.113.71"), 1).await;
    enqueue_action(&rt, ActorKey::Ip(net.network()), EnforcementAction::DropCidr { cidr: net, ttl_secs: 3_600 }, 2).await;
    assert!(wait_until(Duration::from_secs(5), || async { rt.ban_table().list_active(now_ms()).len() == 2 }).await);
    let blocked = |rt: &HaldirRuntime| rt.ban_table().check(&ActorKey::Ip(banned), None, now_ms()) != BanVerdict::Allow;

    let peers = vec![format!("http://{}", rt.peer_addr().expect("peer addr"))];
    let cfg = make_node_cfg(&dir.path().join("a.db"), peers, Vec::new(), false);
    let client = build_peer_mesh_client_for_config(&cfg, &make_secrets(0xAA, &secret)).expect("client").expect("peers");
    let outcome = client.push_unban(PeerUnbanTarget::Ip(banned), now_ms()).await;
    assert!(blocked(&rt), "a wider ban is lifted only when it is named");
    assert!(outcome.iter().all(|peer| !peer.ok && peer.detail.contains("203.0.113.0/24")), "{outcome:?}");

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let outcome = client.push_unban(PeerUnbanTarget::Cidr(net), now_ms()).await;
    assert!(!blocked(&rt) && outcome.iter().all(|peer| peer.ok), "{outcome:?}");
    rt.shutdown().await.expect("stop");
}

/// The puller side of anti-entropy, driven pass by pass against real peers.
struct Puller {
    cfg: HaldirConfig,
    client: PeerMeshClient,
    table: BanTable,
    store: SqliteStore,
    memory: tokio::sync::Mutex<AntiEntropyMemory>,
}

impl Puller {
    fn new(db: &Path, peers: &[&HaldirRuntime], secret: &[u8]) -> Self {
        let urls = peers.iter().map(|rt| format!("http://{}", rt.peer_addr().expect("peer addr"))).collect();
        let mut cfg = make_node_cfg(db, urls, Vec::new(), false);
        cfg.enforce.peer_anti_entropy_secs = 1;
        let client = build_peer_mesh_client_for_config(&cfg, &make_secrets(0xAA, secret))
            .expect("client")
            .expect("peers configured");
        let store = SqliteStore::open(db).expect("store");
        Self { cfg, client, table: BanTable::new(Vec::new()), store, memory: tokio::sync::Mutex::default() }
    }

    /// Runs one pass and returns how many bans it says it synced.
    async fn pass(&self) -> usize {
        let stats = run_anti_entropy_once(
            &self.client, &derive_peer_node_id(&[0xAA; 32]), &self.cfg, &self.table, &self.store,
            &mut *self.memory.lock().await, now_ms(),
        )
        .await;
        assert_eq!(stats.peers_failed, 0, "{stats:?}");
        stats.bans_synced
    }

    /// Saved bans, oldest first, and the number of audit records.
    fn saved(&self) -> (Vec<EnforcementAction>, usize) {
        let rows = self.store.list_active_enforcements(now_ms(), 100).expect("rows");
        let audits = self.store.list_audit_events(100).expect("audits").len();
        (rows.into_iter().map(|c| c.action).collect(), audits)
    }
}

/// Every pass fetched the ban again, memory refused it, and the database saved it: the next restart
/// brought it back, after an audit record per pass that said it had been synced.
#[tokio::test]
async fn test_anti_entropy_does_not_save_a_ban_that_was_lifted_here() {
    let dir = TempDir::new().expect("tempdir");
    let secret = b"anti-entropy-shared-secret-0123456789".to_vec();
    let rt_b = start_node(make_node_cfg(&dir.path().join("b.db"), Vec::new(), Vec::new(), false), make_secrets(0xBB, &secret)).await;
    let rt_c = start_node(make_node_cfg(&dir.path().join("c.db"), Vec::new(), Vec::new(), false), make_secrets(0xCC, &secret)).await;
    let (lifted, kept): (IpAddr, IpAddr) = ("203.0.113.61".parse().expect("ip"), "203.0.113.62".parse().expect("ip"));
    enqueue_action(&rt_b, ActorKey::Ip(lifted), drop_ip("203.0.113.61"), 1).await;
    enqueue_action(&rt_b, ActorKey::Ip(kept), drop_ip("203.0.113.62"), 2).await;

    let a = Puller::new(&dir.path().join("a.db"), &[&rt_b, &rt_c], &secret);
    assert_eq!(a.pass().await, 2);
    a.table.unban_ip(lifted);
    a.store.unban_ip(lifted).expect("unban");
    let after_unban = a.saved();
    assert_eq!(after_unban.0, [drop_ip("203.0.113.62")]);
    for _ in 0..3 {
        assert_eq!(a.pass().await, 0, "a refused ban was not synced");
    }
    assert_eq!(a.saved(), after_unban);
    assert_eq!(a.table.check(&ActorKey::Ip(lifted), None, now_ms()), BanVerdict::Allow);

    // Another peer bans the address again, later. The older copy that is refused must not hide it.
    tokio::time::sleep(Duration::from_millis(5)).await;
    enqueue_action(&rt_c, ActorKey::Ip(lifted), drop_ip("203.0.113.61"), 3).await;
    assert_eq!(a.pass().await, 1);
    assert_eq!(a.table.check(&ActorKey::Ip(lifted), None, now_ms()), BanVerdict::Drop);
    assert_eq!(a.saved().0, [drop_ip("203.0.113.62"), drop_ip("203.0.113.61")]);

    rt_b.shutdown().await.expect("stop B");
    rt_c.shutdown().await.expect("stop C");
}

/// The database was locked while a ban of a peer came in. Memory had it from then on, so no later
/// pass saved it, and the next restart lost it.
#[tokio::test]
async fn test_anti_entropy_saves_a_ban_that_could_not_be_saved_at_first() {
    let dir = TempDir::new().expect("tempdir");
    let secret = b"anti-entropy-shared-secret-0123456789".to_vec();
    let rt_b = start_node(make_node_cfg(&dir.path().join("b.db"), Vec::new(), Vec::new(), false), make_secrets(0xBB, &secret)).await;
    let ips = ["203.0.113.64", "203.0.113.65"];
    for (n, ip) in (1..).zip(ips) {
        enqueue_action(&rt_b, ActorKey::Ip(ip.parse().expect("ip")), drop_ip(ip), n).await;
    }
    let db = dir.path().join("a.db");
    let mut a = Puller::new(&db, &[&rt_b], &secret);
    a.store = SqliteStore::open_with_busy_timeout(&db, 50).expect("store");
    let lock = rusqlite::Connection::open(&db).expect("second connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
    assert_eq!(a.pass().await, 0, "nothing can be saved");
    assert_eq!(a.table.check(&ActorKey::Ip(ips[0].parse().expect("ip")), None, now_ms()), BanVerdict::Drop);
    a.pass().await;
    a.table.unban_ip(ips[1].parse().expect("ip"));
    lock.execute_batch("COMMIT").expect("unlock");
    a.pass().await;
    assert_eq!(a.saved(), (vec![drop_ip(ips[0])], 1), "once, and not the one that was lifted");
    rt_b.shutdown().await.expect("stop B");
}

/// The local tarpit is newer than the peer's drop, so it wins, and nothing was synced.
#[tokio::test]
async fn test_anti_entropy_does_not_record_a_ban_that_a_newer_local_one_overrides() {
    let dir = TempDir::new().expect("tempdir");
    let secret = b"anti-entropy-shared-secret-0123456789".to_vec();
    let rt_b = start_node(make_node_cfg(&dir.path().join("b.db"), Vec::new(), Vec::new(), false), make_secrets(0xBB, &secret)).await;
    let ip: IpAddr = "203.0.113.63".parse().expect("ip");
    enqueue_action(&rt_b, ActorKey::Ip(ip), drop_ip("203.0.113.63"), 1).await;

    let a = Puller::new(&dir.path().join("a.db"), &[&rt_b], &secret);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let tarpit = EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip), ttl_secs: 7200 };
    a.table.apply(&EnforcementCommand::new(tarpit, None, 1, now_ms(), 7200), now_ms());
    for _ in 0..3 {
        assert_eq!(a.pass().await, 0);
    }
    assert_eq!(a.saved(), (Vec::new(), 0));
    assert_eq!(a.table.check(&ActorKey::Ip(ip), None, now_ms()), BanVerdict::Tarpit);
    rt_b.shutdown().await.expect("stop B");
}

type Delivered = std::sync::Arc<std::sync::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;

/// A webhook receiver that keeps what it was sent.
async fn webhook_receiver() -> (String, Delivered) {
    let delivered = Delivered::default();
    let sink = std::sync::Arc::clone(&delivered);
    let app = axum::Router::new().fallback(axum::routing::post(
        move |headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
            sink.lock().expect("lock").push((headers, body.to_vec()));
            axum::http::StatusCode::OK
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    (url, delivered)
}

/// After the shared secret was replaced on every node and each was reloaded, incoming requests
/// were checked with the new secret and outgoing ones still signed with the old: no peer reached.
#[tokio::test]
async fn test_reload_rotates_the_secrets_of_outgoing_requests_too() {
    let dir = TempDir::new().expect("tempdir");
    let (url, delivered) = webhook_receiver().await;
    let keypair = || {
        use fips204::traits::SerDes as _;
        let (pk, sk) = fips204::ml_dsa_65::try_keygen().expect("keygen");
        std::sync::Arc::new(PqSigningKeyPair::from_bytes(&pk.into_bytes(), &sk.into_bytes()).expect("keypair"))
    };
    let (old_pair, new_pair) = (keypair(), keypair());
    let secrets = |node: u8, word: &str, pair: &std::sync::Arc<PqSigningKeyPair>| {
        let node = [node; 32];
        LoadedSecrets::from_parts(
            KeyRing::new(1, node, Vec::new()), node, None,
            Some(format!("{word}-webhook-secret-0123456789abcdef").into_bytes()), Some(std::sync::Arc::clone(pair)),
        )
        .with_peer_secret(Some(format!("{word}-peer-secret-0123456789abcdef").into_bytes()))
    };
    let mut cfg_b = make_node_cfg(&dir.path().join("b.db"), Vec::new(), Vec::new(), false);
    let pk_path = dir.path().join("a-mldsa65.pk");
    std::fs::write(&pk_path, old_pair.public_key_bytes()).expect("write pk");
    cfg_b.http.peer_ml_dsa_verify_keys = vec![pk_path.display().to_string()];
    let rt_b = start_node(cfg_b.clone(), secrets(0xBB, "old", &old_pair)).await;
    let peer_b = format!("http://{}", rt_b.peer_addr().expect("peer B"));
    let mut cfg_a = make_node_cfg(&dir.path().join("a.db"), vec![peer_b], Vec::new(), false);
    cfg_a.enforce.peer_anti_entropy_secs = 1;
    cfg_a.enforce.webhook_url = Some(url);
    cfg_a.enforce.webhook_secret_env = Some("HALDIR_WEBHOOK_SECRET".to_owned());
    let rt_a = start_node(cfg_a.clone(), secrets(0xAA, "old", &old_pair)).await;

    std::fs::write(&pk_path, new_pair.public_key_bytes()).expect("write pk");
    for (rt, cfg, node) in [(&rt_a, cfg_a, 0xAA), (&rt_b, cfg_b, 0xBB)] {
        let summary = rt.reload_config(cfg, secrets(node, "new", &new_pair)).await.expect("reload");
        assert!(summary.restart_required.is_empty(), "{summary:?}");
    }

    // Pushed: A's ban reaches B. Pulled: B's own ban reaches A, whose client is a separate one.
    let banned = |rt: &HaldirRuntime, ip: &str| {
        let actor = ActorKey::Ip(ip.parse().expect("ip"));
        rt.ban_table().check(&actor, None, now_ms()) == BanVerdict::Drop
    };
    enqueue_action(&rt_a, ActorKey::Ip("203.0.113.71".parse().expect("ip")), drop_ip("203.0.113.71"), 1).await;
    assert!(wait_until(Duration::from_secs(5), || async { banned(&rt_b, "203.0.113.71") }).await, "push failed");
    enqueue_action(&rt_b, ActorKey::Ip("203.0.113.72".parse().expect("ip")), drop_ip("203.0.113.72"), 2).await;
    assert!(wait_until(Duration::from_secs(5), || async { banned(&rt_a, "203.0.113.72") }).await, "pull failed");

    assert!(wait_until(Duration::from_secs(5), || async { !delivered.lock().expect("lock").is_empty() }).await);
    let requests = delivered.lock().expect("lock").clone();
    for (headers, body) in requests {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        assert!(verify_hmac_sha256_header(b"new-webhook-secret-0123456789abcdef", &body, &header(HEADER_SIGNATURE_256)));
        let sig = URL_SAFE_NO_PAD.decode(header(HEADER_SIGNATURE_ML_DSA_65)).expect("base64");
        assert!(verify_ml_dsa_65(&new_pair.public_key_bytes(), &body, &sig), "webhook signed with the old key pair");
    }
    rt_a.shutdown().await.expect("stop A");
    rt_b.shutdown().await.expect("stop B");
}
