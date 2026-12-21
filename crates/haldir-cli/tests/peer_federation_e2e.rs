use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing,
    derive_peer_node_id,
};
use haldir_enforce::{
    HEADER_SIGNATURE_256, HEADER_TIMESTAMP, PEER_SYNC_PATH, PEER_SYNC_VERSION, PeerSyncEnvelope,
    compute_v2_hmac_header,
};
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
