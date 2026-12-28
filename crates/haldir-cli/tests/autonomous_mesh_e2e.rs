use std::fs;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_cli::report::{ReportOptions, fleet::run_fleet_report};
use haldir_cli::{
    HaldirRuntime, LoadedSecrets, PeerInitTlsOptions, PeerNodeSpec, PeerRevokeOptions,
    ReportFormatArg, RuntimeOptions, run_doctor, run_peer_init_tls, run_peer_revoke,
    run_peer_status, unban_target_cluster_cmd,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing,
    derive_peer_node_id,
};
use haldir_enforce::{
    BanTable, BanVerdict, Enforcer, PeerMeshClient, PeerSyncEnforcer, PeerTlsClientConfig,
    PqSigningKeyPair,
};
use ipnet::IpNet;
use tempfile::TempDir;

fn check_ip(table: &BanTable, ip: IpAddr, now: u64) -> BanVerdict {
    table.check(&ActorKey::Ip(ip), None, now)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

/// Below the ports that systems give to connections that go out: one of those took the port before the daemon had it.
/// Processes that run at the same time begin at different places.
fn free_loopback_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    (0..10_000)
        .map(|_| std::process::id().wrapping_mul(97).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000)
        .filter_map(|n| u16::try_from(20_000 + n).ok())
        .find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .expect("a free port")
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
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

struct MeshNodePki {
    ca_cert: String,
    cert: String,
    key: String,
    mldsa_kp: Arc<PqSigningKeyPair>,
    mldsa_sk_bytes: Vec<u8>,
    mldsa_pk_path: String,
    node_secret: [u8; 32],
    node_id: String,
}

fn setup_mesh_pki(dir: &Path, names: &[&str], days: u32) -> (Vec<u8>, Vec<MeshNodePki>) {
    let pki_dir = dir.join("pki");
    let specs: Vec<PeerNodeSpec> = names
        .iter()
        .map(|n| PeerNodeSpec {
            name: (*n).to_owned(),
            sans: vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        })
        .collect();
    let out = run_peer_init_tls(&PeerInitTlsOptions {
        out_dir: pki_dir.clone(),
        nodes: specs,
        days,
        generate_secret: true,
        force: true,
    })
    .expect("init mesh pki");
    let peer_secret = fs::read_to_string(out.peer_secret_path.as_deref().expect("secret"))
        .expect("read secret")
        .trim()
        .as_bytes()
        .to_vec();

    let mut nodes = Vec::new();
    for (idx, issued) in out.nodes.into_iter().enumerate() {
        use fips204::traits::SerDes as _;
        let node_secret = [(idx as u8 + 1) * 0x11; 32];
        let (pk, sk) = fips204::ml_dsa_65::try_keygen().expect("ml-dsa-65 keygen");
        let pk_bytes = pk.into_bytes();
        let sk_bytes = sk.into_bytes();
        let kp = Arc::new(PqSigningKeyPair::from_bytes(&pk_bytes, &sk_bytes).expect("ml-dsa-65"));
        let pk_path = pki_dir.join(format!("{}-mldsa65.pk", issued.name));
        fs::write(&pk_path, pk_bytes).expect("write pk");
        nodes.push(MeshNodePki {
            ca_cert: out.ca_cert_path.clone(),
            cert: issued.cert_path,
            key: issued.key_path,
            mldsa_kp: kp,
            mldsa_sk_bytes: sk_bytes.to_vec(),
            mldsa_pk_path: pk_path.display().to_string(),
            node_secret,
            node_id: derive_peer_node_id(&node_secret),
        });
    }
    (peer_secret, nodes)
}

fn make_mtls_cfg(
    db_path: &Path,
    peer_listen: &str,
    peer_urls: Vec<String>,
    me: &MeshNodePki,
    verify_pk_paths: Vec<String>,
    allowlist: Vec<&str>,
) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        nat_safe_inline_blocking: true,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        allowlist_cidrs: allowlist.into_iter().map(|s| s.parse().expect("cidr")).collect(),
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.http.peer_listen_addr = Some(peer_listen.to_owned());
    cfg.http.peer_allowed_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
    cfg.http.peer_tls_cert_path = Some(me.cert.clone());
    cfg.http.peer_tls_key_path = Some(me.key.clone());
    cfg.http.peer_tls_client_ca_path = Some(me.ca_cert.clone());
    cfg.http.peer_ml_dsa_verify_keys = verify_pk_paths;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.enforce.peer_urls = peer_urls;
    cfg.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
    cfg.enforce.peer_timeout_ms = 2_000;
    cfg.enforce.peer_ca_cert_path = Some(me.ca_cert.clone());
    cfg.enforce.peer_client_cert_path = Some(me.cert.clone());
    cfg.enforce.peer_client_key_path = Some(me.key.clone());
    cfg.enforce.peer_anti_entropy_secs = 1;
    cfg.enforce.peer_self_heal_dead_letters = true;
    cfg.enforce.outbox_initial_backoff_ms = 25;
    cfg
}

fn make_secrets(me: &MeshNodePki, peer_secret: &[u8]) -> LoadedSecrets {
    LoadedSecrets::from_parts(
        KeyRing::new(1, me.node_secret, Vec::new()),
        me.node_secret,
        None,
        None,
        Some(Arc::clone(&me.mldsa_kp)),
    )
    .with_peer_secret(Some(peer_secret.to_vec()))
}

fn write_node_keyfiles(data_dir: &Path, me: &MeshNodePki, peer_secret: &[u8]) {
    fs::create_dir_all(data_dir).expect("mkdir data_dir");
    let hex_key: String = me.node_secret.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(data_dir.join("haldir-node.key"), format!("{hex_key}\n")).expect("node key");
    fs::write(
        data_dir.join("haldir-peer.key"),
        format!("{}\n", std::str::from_utf8(peer_secret).expect("utf8")),
    )
    .expect("peer key");
    fs::write(data_dir.join("haldir-mldsa65.pk"), me.mldsa_kp.public_key_bytes()).expect("mldsa pk");
    fs::write(data_dir.join("haldir-mldsa65.sk"), &me.mldsa_sk_bytes).expect("mldsa sk");
}

async fn seed_ban_with_reason(
    rt: &HaldirRuntime,
    actor: ActorKey,
    action: EnforcementAction,
    seed: u8,
    reason: &str,
) {
    let ts = now_ms();
    let cid = CanaryId([seed; 8]);
    let cmd = EnforcementCommand::new(action.clone(), Some(cid), u64::from(seed), ts, 3600);
    rt.ban_table().apply(&cmd, ts);
    rt.store()
        .record_trip_and_enqueue_atomic_async(
            &CanaryTripRecord {
                timestamp_ms: ts,
                actor: actor.clone(),
                canary_id: cid,
                kind: CanaryKind::AwsAccessKey,
                token_hash: [seed; 32],
                source: "mesh_e2e".to_owned(),
                action: action.clone(),
                shadow_mode: false,
            },
            &[cmd],
            &AuditRecord {
                timestamp_ms: ts,
                actor,
                actor_class: ActorClass::AiAgent,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::AwsAccessKey),
                action: Some(action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: reason.to_owned(),
            },
        )
        .await
        .expect("seed ban");
}

async fn seed_ban(rt: &HaldirRuntime, actor: ActorKey, action: EnforcementAction, seed: u8) {
    seed_ban_with_reason(rt, actor, action, seed, &format!("mesh_e2e_seed_{seed}")).await;
}

#[tokio::test]
async fn test_boot_anti_entropy_catchup_and_allowlist_precedence() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["node_a", "node_c"], 365);
    let (a, c) = (&nodes[0], &nodes[1]);

    let cfg_a = make_mtls_cfg(
        &dir.path().join("a.db"),
        "127.0.0.1:0",
        Vec::new(),
        a,
        vec![c.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_a = HaldirRuntime::start(
        cfg_a,
        make_secrets(a, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start A");
    let peer_a_addr = rt_a.peer_addr().expect("peer A addr");

    let ip1: IpAddr = "198.51.100.11".parse().expect("ip1");
    let ip2: IpAddr = "198.51.100.12".parse().expect("ip2");
    let cidr1: IpNet = "2001:db8:cafe::/64".parse().expect("cidr1");
    let allow_c_ip: IpAddr = "10.77.0.5".parse().expect("allow_c_ip");

    seed_ban(&rt_a, ActorKey::Ip(ip1), EnforcementAction::DropIp { ip: ip1, ttl_secs: 3600 }, 1).await;
    seed_ban(&rt_a, ActorKey::Ip(ip2), EnforcementAction::TarpitIp { actor: ActorKey::Ip(ip2), ttl_secs: 3600 }, 2).await;
    seed_ban(&rt_a, ActorKey::Ip(cidr1.network()), EnforcementAction::TarpitCidr { cidr: cidr1, ttl_secs: 3600 }, 3).await;
    seed_ban(&rt_a, ActorKey::Ip(allow_c_ip), EnforcementAction::DropIp { ip: allow_c_ip, ttl_secs: 3600 }, 4).await;

    // Brand-new Node C joins AFTER bans occurred with a completely empty DB!
    let cfg_c = make_mtls_cfg(
        &dir.path().join("c.db"),
        "127.0.0.1:0",
        vec![format!("https://{peer_a_addr}")],
        c,
        vec![a.mldsa_pk_path.clone()],
        vec!["10.77.0.0/16"],
    );
    let rt_c = HaldirRuntime::start(
        cfg_c,
        make_secrets(c, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start C");

    let caught_up = wait_until(Duration::from_secs(6), || async {
        let now = now_ms();
        check_ip(rt_c.ban_table(), ip1, now) == BanVerdict::Drop
            && check_ip(rt_c.ban_table(), ip2, now) == BanVerdict::Tarpit
            && check_ip(rt_c.ban_table(), "2001:db8:cafe::99".parse().expect("v6"), now) == BanVerdict::Tarpit
    })
    .await;
    assert!(caught_up, "new Node C must autonomously pull active bans from Node A on boot");

    // Node C's local allowlist MUST remain protected (`InvAllowlistProtected`) and zero gossip pending.
    assert_eq!(check_ip(rt_c.ban_table(), allow_c_ip, now_ms()), BanVerdict::Allow);
    let counts_c = rt_c.store().count_rows_async().await.expect("counts C");
    assert_eq!(counts_c.outbox_pending, 0, "anti-entropy bans must never trigger gossip loops");
    assert_eq!(counts_c.outbox_delivered, 3, "only the 3 non-allowlisted bans should be persisted");

    rt_c.shutdown().await.expect("stop C");
    rt_a.shutdown().await.expect("stop A");
}

#[tokio::test]
async fn test_dead_letter_restart_durability_and_autonomous_self_heal_requeue() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["node_a", "node_b"], 365);
    let (a, b) = (&nodes[0], &nodes[1]);

    // Reserve a port for Node B, but keep Node B OFFLINE so Node A dead-letters.
    let port_b = free_loopback_port();
    let db_a = dir.path().join("a.db");
    let mut cfg_a = make_mtls_cfg(
        &db_a,
        "127.0.0.1:0",
        vec![format!("https://127.0.0.1:{port_b}")],
        a,
        vec![b.mldsa_pk_path.clone()],
        Vec::new(),
    );
    cfg_a.enforce.outbox_max_attempts = 1;
    cfg_a.enforce.peer_timeout_ms = 500;

    let rt_a1 = HaldirRuntime::start(
        cfg_a.clone(),
        make_secrets(a, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start A1");

    let attacker: IpAddr = "203.0.113.88".parse().expect("ip");
    seed_ban(&rt_a1, ActorKey::Ip(attacker), EnforcementAction::DropIp { ip: attacker, ttl_secs: 3600 }, 88).await;

    let dead_lettered = wait_until(Duration::from_secs(5), || async {
        rt_a1.store().count_rows_async().await.is_ok_and(|c| c.outbox_dead_letter == 1)
    })
    .await;
    assert!(dead_lettered, "offline Node B must push Node A outbox row to dead_letter");
    rt_a1.shutdown().await.expect("stop A1");

    // Restart Node A while Node B is STILL offline -> Pillar 1 proves local ban survives restart!
    let rt_a2 = HaldirRuntime::start(
        cfg_a,
        make_secrets(a, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("restart A2");
    assert_eq!(
        check_ip(rt_a2.ban_table(), attacker, now_ms()),
        BanVerdict::Drop,
        "unexpired dead_letter ban MUST survive daemon restart in RAM BanTable"
    );

    // Now bring Node B online! Node A's autonomous self-healing loop must detect recovery,
    // requeue the unexpired dead-letter automatically, and deliver the ban to Node B.
    let cfg_b = make_mtls_cfg(
        &dir.path().join("b.db"),
        &format!("127.0.0.1:{port_b}"),
        Vec::new(),
        b,
        vec![a.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_b = HaldirRuntime::start(
        cfg_b,
        make_secrets(b, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start B");

    let self_healed = wait_until(Duration::from_secs(8), || async {
        let a_dlq_zero = rt_a2
            .store()
            .count_rows_async()
            .await
            .is_ok_and(|c| c.outbox_dead_letter == 0 && c.outbox_delivered >= 1);
        let b_enforces = check_ip(rt_b.ban_table(), attacker, now_ms()) == BanVerdict::Drop;
        a_dlq_zero && b_enforces
    })
    .await;
    assert!(self_healed, "Node A must autonomously self-heal dead_letter and sync ban to recovered Node B");

    rt_b.shutdown().await.expect("stop B");
    rt_a2.shutdown().await.expect("stop A2");
}

#[tokio::test]
async fn test_federated_cluster_unban_and_peer_status_and_doctor_cert_expiry() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["node_a", "node_b"], 365);
    let (a, b) = (&nodes[0], &nodes[1]);
    let data_a = dir.path().join("data_a");
    write_node_keyfiles(&data_a, a, &peer_secret);

    let cfg_b = make_mtls_cfg(
        &dir.path().join("b.db"),
        "127.0.0.1:0",
        Vec::new(),
        b,
        vec![a.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_b = HaldirRuntime::start(
        cfg_b,
        make_secrets(b, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start B");
    let peer_b_addr = rt_b.peer_addr().expect("peer B addr");

    let db_a = data_a.join("haldir.db");
    let mut cfg_a = make_mtls_cfg(
        &db_a,
        "127.0.0.1:0",
        vec![format!("https://{peer_b_addr}")],
        a,
        vec![b.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_a = HaldirRuntime::start(
        cfg_a.clone(),
        make_secrets(a, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start A");
    cfg_a.http.admin_listen_addr = rt_a.admin_addr().expect("admin A").to_string();
    cfg_a.http.peer_listen_addr = Some(rt_a.peer_addr().expect("peer A").to_string());
    let cfg_a_path = dir.path().join("haldir-a.toml");
    fs::write(&cfg_a_path, toml::to_string_pretty(&cfg_a).expect("toml")).expect("write toml");

    let target_ip: IpAddr = "198.51.100.55".parse().expect("ip");
    let target_cidr: IpNet = "2001:db8:dead::/64".parse().expect("cidr");
    seed_ban(&rt_a, ActorKey::Ip(target_ip), EnforcementAction::DropIp { ip: target_ip, ttl_secs: 3600 }, 55).await;
    seed_ban(&rt_a, ActorKey::Ip(target_cidr.network()), EnforcementAction::TarpitCidr { cidr: target_cidr, ttl_secs: 3600 }, 56).await;

    let synced = wait_until(Duration::from_secs(5), || async {
        let now = now_ms();
        check_ip(rt_b.ban_table(), target_ip, now) == BanVerdict::Drop
            && check_ip(rt_b.ban_table(), "2001:db8:dead::42".parse().expect("v6"), now) == BanVerdict::Tarpit
    })
    .await;
    assert!(synced, "bans must sync from A to B");

    // 1. `haldir peer status` probes live fleet health + cert expiry over PQ-mTLS + ML-DSA-65!
    let status = run_peer_status(Some(&cfg_a_path)).await.expect("peer status");
    assert!(status.healthy, "fleet status must be healthy: {status:?}");
    assert_eq!(status.peers.len(), 1);
    assert!(status.peers[0].reachable);
    assert_eq!(status.peers[0].node_id.as_deref(), Some(b.node_id.as_str()));
    assert!(status.peers[0].peer_cert_days_remaining.unwrap_or(0) > 300);
    assert!(status.local_cert_serial.is_some());

    // 2. `haldir unban --cluster` removes BOTH IP and CIDR from BOTH Node A and Node B in 1 call!
    let res_ip = unban_target_cluster_cmd(&cfg_a_path, &cfg_a, "198.51.100.55")
        .await
        .expect("cluster unban ip");
    assert_eq!(res_ip.peers_notified, 1);
    assert_eq!(res_ip.peers_failed, 0);
    let res_cidr = unban_target_cluster_cmd(&cfg_a_path, &cfg_a, "2001:db8:dead::/64")
        .await
        .expect("cluster unban cidr");
    assert_eq!(res_cidr.peers_notified, 1);
    assert_eq!(res_cidr.peers_failed, 0);

    let now = now_ms();
    assert_eq!(check_ip(rt_a.ban_table(), target_ip, now), BanVerdict::Allow);
    assert_eq!(check_ip(rt_b.ban_table(), target_ip, now), BanVerdict::Allow);
    assert_eq!(check_ip(rt_a.ban_table(), "2001:db8:dead::42".parse().expect("v6"), now), BanVerdict::Allow);
    assert_eq!(check_ip(rt_b.ban_table(), "2001:db8:dead::42".parse().expect("v6"), now), BanVerdict::Allow);

    // 3. `haldir doctor` reports `[WARN]` when a peer cert expires within < 30 days.
    let short_dir = TempDir::new().expect("short tempdir");
    let (_, short_nodes) = setup_mesh_pki(short_dir.path(), &["short"], 5);
    let short_cfg = make_mtls_cfg(&short_dir.path().join("s.db"), "127.0.0.1:0", Vec::new(), &short_nodes[0], Vec::new(), Vec::new());
    let short_cfg_path = short_dir.path().join("short.toml");
    fs::write(&short_cfg_path, toml::to_string_pretty(&short_cfg).expect("short toml")).expect("write");
    let doc = run_doctor(Some(&short_cfg_path)).await.expect("doctor");
    assert!(
        doc.checks.iter().any(|c| c.name == "peer_cert" && c.status == "warn" && c.detail.contains("expires soon")),
        "expected peer_cert warn for 5-day cert, got: {:?}",
        doc.checks
    );

    rt_a.shutdown().await.expect("stop A");
    rt_b.shutdown().await.expect("stop B");
}

#[tokio::test]
async fn test_instant_compromised_node_revocation_mtls_and_node_id_via_sighup() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["node_a", "node_b", "node_c"], 365);
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    let data_a = dir.path().join("data_a");
    write_node_keyfiles(&data_a, a, &peer_secret);

    let db_a = data_a.join("a.db");
    let peer_a_port = free_loopback_port();
    let admin_a_port = free_loopback_port();
    let listen_a_port = free_loopback_port();
    let check_a_port = free_loopback_port();
    let mut cfg_a = make_mtls_cfg(
        &db_a,
        &format!("127.0.0.1:{peer_a_port}"),
        Vec::new(),
        a,
        vec![b.mldsa_pk_path.clone(), c.mldsa_pk_path.clone()],
        Vec::new(),
    );
    cfg_a.http.listen_addr = format!("127.0.0.1:{listen_a_port}");
    cfg_a.http.admin_listen_addr = format!("127.0.0.1:{admin_a_port}");
    cfg_a.http.check_listen_addr = Some(format!("127.0.0.1:{check_a_port}"));
    let rt_a = HaldirRuntime::start(
        cfg_a.clone(),
        make_secrets(a, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start A");
    let peer_a_addr = rt_a.peer_addr().expect("peer A addr");
    let peer_a_url = format!("https://{peer_a_addr}");
    let cfg_a_path = dir.path().join("haldir-a.toml");
    fs::write(&cfg_a_path, toml::to_string_pretty(&cfg_a).expect("toml")).expect("write");

    let mk_client = |n: &MeshNodePki| {
        PeerMeshClient::new(
            std::slice::from_ref(&peer_a_url),
            peer_secret.clone(),
            n.node_id.clone(),
            Duration::from_secs(2),
            &PeerTlsClientConfig {
                ca_cert_path: Some(n.ca_cert.clone()),
                client_cert_path: Some(n.cert.clone()),
                client_key_path: Some(n.key.clone()),
            },
            Some(Arc::clone(&n.mldsa_kp)),
        )
        .expect("mesh client")
    };

    // Before revocation: BOTH Node B and Node C succeed.
    assert!(mk_client(b).fetch_health(&peer_a_url).await.is_ok());
    assert!(mk_client(c).fetch_health(&peer_a_url).await.is_ok());

    // Regression guard (C14): verify symlink rejection & exact 0640 mode/owner preservation.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        fs::set_permissions(&cfg_a_path, fs::Permissions::from_mode(0o640)).expect("chmod 0640");
        let sym_cfg = dir.path().join("haldir-a-symlink.toml");
        symlink(&cfg_a_path, &sym_cfg).expect("symlink");
        let sym_err = run_peer_revoke(&PeerRevokeOptions {
            config_path: sym_cfg,
            cert_path: Some(PathBuf::from(&c.cert)),
            serial: None,
            node_id: None,
            remove_cidrs: Vec::new(),
            remove_urls: Vec::new(),
        })
        .expect_err("must reject writing through symlink");
        assert!(sym_err.to_string().contains("symlink"), "unexpected error: {sym_err}");
        let orig_meta = fs::metadata(&cfg_a_path).expect("meta before");
        let rev = run_peer_revoke(&PeerRevokeOptions {
            config_path: cfg_a_path.clone(),
            cert_path: Some(PathBuf::from(&c.cert)),
            serial: None,
            node_id: Some(c.node_id.clone()),
            remove_cidrs: Vec::new(),
            remove_urls: Vec::new(),
        })
        .expect("revoke C");
        assert_eq!(rev.added_serials.len(), 1);
        assert_eq!(rev.added_node_ids, vec![c.node_id.clone()]);
        let after_meta = fs::metadata(&cfg_a_path).expect("meta after");
        assert_eq!(after_meta.permissions().mode() & 0o777, 0o640, "must preserve 0640 mode");
        assert_eq!(after_meta.uid(), orig_meta.uid(), "must preserve uid");
        assert_eq!(after_meta.gid(), orig_meta.gid(), "must preserve gid");
    }
    #[cfg(not(unix))]
    {
        let rev = run_peer_revoke(&PeerRevokeOptions {
            config_path: cfg_a_path.clone(),
            cert_path: Some(PathBuf::from(&c.cert)),
            serial: None,
            node_id: Some(c.node_id.clone()),
            remove_cidrs: Vec::new(),
            remove_urls: Vec::new(),
        })
        .expect("revoke C");
        assert_eq!(rev.added_serials.len(), 1);
        assert_eq!(rev.added_node_ids, vec![c.node_id.clone()]);
    }

    let reload_summary = rt_a.reload_from_path(&cfg_a_path).await.expect("hot-reload A");
    assert!(reload_summary.restart_required.is_empty(), "revocation must hot-reload with ZERO restart");

    // 1. Node C's client cert is IMMEDIATELY rejected inside PQ-TLS 1.3 mTLS handshake!
    assert!(
        mk_client(c).fetch_health(&peer_a_url).await.is_err(),
        "revoked Node C certificate MUST be rejected at TLS 1.3 handshake"
    );

    // 2. Even if someone uses Node B's valid TLS cert + ML-DSA key, spoofing Node C's revoked
    //    `origin_node_id` in `/peer-sync` is rejected with HTTP 403 Forbidden!
    let spoof_enforcer = PeerSyncEnforcer::new_with_tls(
        std::slice::from_ref(&peer_a_url),
        peer_secret.clone(),
        c.node_id.clone(),
        Duration::from_secs(2),
        &PeerTlsClientConfig {
            ca_cert_path: Some(b.ca_cert.clone()),
            client_cert_path: Some(b.cert.clone()),
            client_key_path: Some(b.key.clone()),
        },
    )
    .expect("spoof enforcer")
    .with_shared_ml_dsa_keypair(Arc::clone(&b.mldsa_kp));
    let spoof_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), ttl_secs: 600 },
        None,
        1,
        now_ms(),
        600,
    );
    let spoof_err = spoof_enforcer
        .execute(&spoof_cmd)
        .await
        .expect_err("revoked origin_node_id must be rejected");
    assert!(
        spoof_err.to_string().contains("HTTP 403"),
        "expected HTTP 403 for revoked origin_node_id, got: {spoof_err}"
    );

    // 3. Node B remains 100% healthy without any interruption!
    assert!(mk_client(b).fetch_health(&peer_a_url).await.is_ok());

    rt_a.shutdown().await.expect("stop A");
}

/// The certificate is checked during the TLS handshake, so a peer that was already connected kept
/// its access until it chose to disconnect. Every client here holds one connection throughout.
#[tokio::test]
async fn test_revocation_and_removal_also_end_connections_that_are_already_open() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["node_a", "node_b", "node_c"], 365);
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    let verify_keys = vec![b.mldsa_pk_path.clone(), c.mldsa_pk_path.clone()];
    let mut cfg = make_mtls_cfg(&dir.path().join("a.db"), "127.0.0.1:0", Vec::new(), a, verify_keys, Vec::new());
    let rt = HaldirRuntime::start(
        cfg.clone(), make_secrets(a, &peer_secret), RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start A");
    let url = format!("https://{}", rt.peer_addr().expect("peer addr"));
    let connect = |n: &MeshNodePki| {
        let tls = PeerTlsClientConfig {
            ca_cert_path: Some(n.ca_cert.clone()),
            client_cert_path: Some(n.cert.clone()),
            client_key_path: Some(n.key.clone()),
        };
        PeerMeshClient::new(
            std::slice::from_ref(&url), peer_secret.clone(), n.node_id.clone(), Duration::from_secs(2),
            &tls, Some(Arc::clone(&n.mldsa_kp)),
        )
        .expect("mesh client")
    };
    let (from_b, from_c) = (connect(b), connect(c));
    from_b.fetch_health(&url).await.expect("B before");
    from_c.fetch_health(&url).await.expect("C before");

    let (serial, _) = haldir_http::inspect_pem_cert_serial_and_days(&c.cert, 0).expect("serial of C");
    cfg.http.peer_tls_revoked_serials = vec![serial];
    rt.reload_config(cfg.clone(), make_secrets(a, &peer_secret)).await.expect("revoke C");
    for _ in 0..2 {
        from_c.fetch_health(&url).await.expect_err("C is revoked, connected or not");
        from_b.fetch_health(&url).await.expect("B is not");
    }

    cfg.http.peer_allowed_cidrs = vec!["203.0.113.0/24".parse().expect("cidr")];
    rt.reload_config(cfg, make_secrets(a, &peer_secret)).await.expect("remove the network of B");
    from_b.fetch_health(&url).await.expect_err("the address of B is no longer allowed");
    rt.shutdown().await.expect("stop A");
}

#[tokio::test]
async fn test_fleet_report_correlates_cross_server_stolen_canary_campaign() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["dm", "mod"], 365);
    let (dm, m) = (&nodes[0], &nodes[1]);
    let data_dm = dir.path().join("data_dm");
    write_node_keyfiles(&data_dm, dm, &peer_secret);

    let cfg_m = make_mtls_cfg(
        &dir.path().join("mod.db"),
        "127.0.0.1:0",
        Vec::new(),
        m,
        vec![dm.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_m = HaldirRuntime::start(
        cfg_m,
        make_secrets(m, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start MOD");
    let peer_m_addr = rt_m.peer_addr().expect("peer MOD addr");

    let db_dm = data_dm.join("dm.db");
    let cfg_dm = make_mtls_cfg(
        &db_dm,
        "127.0.0.1:0",
        vec![format!("https://{peer_m_addr}")],
        dm,
        vec![m.mldsa_pk_path.clone()],
        Vec::new(),
    );
    let rt_dm = HaldirRuntime::start(
        cfg_dm.clone(),
        make_secrets(dm, &peer_secret),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start DM");
    let cfg_dm_path = dir.path().join("dm.toml");
    fs::write(&cfg_dm_path, toml::to_string_pretty(&cfg_dm).expect("toml")).expect("write");

    // Same stolen AWS canary ID (`0xCA...`) harvested on DM (HTTP canary) and replayed on MOD
    // (decoy_service:redis) from a second attacker IP -> cross-server CRITICAL CoordinatedCampaign!
    let shared_canary_seed = 0xCA;
    let ip_dm: IpAddr = "198.51.100.10".parse().expect("ip1");
    let ip_mod: IpAddr = "203.0.113.20".parse().expect("ip2");
    seed_ban_with_reason(
        &rt_dm, ActorKey::Ip(ip_dm), EnforcementAction::DropIp { ip: ip_dm, ttl_secs: 3600 },
        shared_canary_seed, "http_canary_harvest",
    ).await;
    seed_ban_with_reason(
        &rt_m, ActorKey::Ip(ip_mod), EnforcementAction::DropIp { ip: ip_mod, ttl_secs: 3600 },
        shared_canary_seed, "decoy_service:redis_auth_replay",
    ).await;

    let report_json = run_fleet_report(ReportOptions {
        config_path: Some(cfg_dm_path),
        sqlite_path: None,
        actor_filter: None,
        format: ReportFormatArg::Json,
        since_hours: 24,
        limit: 1_000,
        output: None,
    })
    .await
    .expect("run fleet report");

    let parsed: serde_json::Value = serde_json::from_str(&report_json).expect("valid JSON");
    let campaigns = parsed["coordinated_campaigns"].as_array().expect("campaigns array");
    assert!(
        campaigns.iter().any(|c| c["severity"] == "critical"),
        "expected CRITICAL cross-server stolen canary campaign in fleet report, got: {report_json}"
    );
    assert!(
        report_json.contains("198.51.100.10") && report_json.contains("203.0.113.20"),
        "fleet report must link actors across BOTH servers"
    );

    rt_dm.shutdown().await.expect("stop DM");
    rt_m.shutdown().await.expect("stop MOD");
}

#[tokio::test]
async fn test_fleet_report_does_not_turn_a_federated_ban_into_a_campaign() {
    let dir = TempDir::new().expect("tempdir");
    let (peer_secret, nodes) = setup_mesh_pki(dir.path(), &["dm", "mod"], 365);
    let (dm, m) = (&nodes[0], &nodes[1]);
    let data_dm = dir.path().join("data_dm");
    write_node_keyfiles(&data_dm, dm, &peer_secret);
    let options = || RuntimeOptions { quiet: true, install_metrics: false };

    let mut cfg_m = make_mtls_cfg(
        &dir.path().join("mod.db"), "127.0.0.1:0", Vec::new(), m, vec![dm.mldsa_pk_path.clone()], Vec::new(),
    );
    cfg_m.enforce.peer_anti_entropy_secs = 0;
    let rt_m = HaldirRuntime::start(cfg_m, make_secrets(m, &peer_secret), options()).await.expect("start MOD");
    let peer_m_addr = rt_m.peer_addr().expect("peer MOD addr");
    let cfg_dm = make_mtls_cfg(
        &data_dm.join("dm.db"), "127.0.0.1:0", vec![format!("https://{peer_m_addr}")], dm,
        vec![m.mldsa_pk_path.clone()], Vec::new(),
    );
    let rt_dm = HaldirRuntime::start(cfg_dm.clone(), make_secrets(dm, &peer_secret), options()).await.expect("start DM");
    let cfg_dm_path = dir.path().join("dm.toml");
    fs::write(&cfg_dm_path, toml::to_string_pretty(&cfg_dm).expect("toml")).expect("write");

    // One SQL injection on DM. MOD never sees the attacker, it only receives the ban.
    let attacker: IpAddr = "203.0.113.77".parse().expect("ip");
    seed_ban_with_reason(
        &rt_dm, ActorKey::Ip(attacker), EnforcementAction::DropIp { ip: attacker, ttl_secs: 3600 },
        0x4D, "zero_rule_waf:syntactic_sqli:sqli:boolean_tautology:query",
    ).await;
    let copied = wait_until(Duration::from_secs(10), || async {
        rt_m.store().list_audit_events_async(50).await
            .is_ok_and(|events| events.iter().any(|ev| ev.decision == "peer_synced"))
    })
    .await;
    assert!(copied, "MOD must audit the ban it received from DM");

    let report = run_fleet_report(ReportOptions {
        config_path: Some(cfg_dm_path),
        sqlite_path: None,
        actor_filter: None,
        format: ReportFormatArg::Json,
        since_hours: 24,
        limit: 1_000,
        output: None,
    })
    .await
    .expect("run fleet report");
    let parsed: serde_json::Value = serde_json::from_str(&report).expect("valid JSON");
    assert!(report.contains("peer_sync:"), "the copy must stay visible in the timeline: {report}");
    assert_eq!(parsed["coordinated_campaigns"], serde_json::json!([]), "one WAF hit is not a campaign");

    rt_dm.shutdown().await.expect("stop DM");
    rt_m.shutdown().await.expect("stop MOD");
}
