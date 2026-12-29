use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_cli::init::run_init_auto;
use haldir_cli::peer_apply::{PeerApplyOptions, run_peer_apply};
use haldir_cli::peer_bundle::{PeerPackOptions, run_peer_pack};
use haldir_cli::peer_pki::{PeerInitTlsOptions, parse_node_spec, run_peer_init_tls};
use haldir_cli::profiles::InitProfile;
use haldir_cli::stack_detect::{DetectedProxy, discover_host_stack_from};
use haldir_cli::{HaldirRuntime, RuntimeOptions, load_secrets_for_config};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, WafMode,
};
use reqwest::StatusCode;
use tempfile::TempDir;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn make_exec(dir: &Path, name: &str) {
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\nexit 0\n").expect("write stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
}

#[test]
fn stack_discovery_detects_all_major_proxies_and_application_stacks() {
    let dir = TempDir::new().expect("tempdir");

    // 1. WordPress + Caddy
    let wp_root = dir.path().join("wp_root");
    let wp_bin = dir.path().join("wp_bin");
    std::fs::create_dir_all(wp_root.join("var/www/shop/wp-content/uploads")).expect("mkdir");
    std::fs::write(wp_root.join("var/www/shop/wp-config.php"), "<?php").expect("wp");
    std::fs::create_dir_all(&wp_bin).expect("bin");
    make_exec(&wp_bin, "caddy");
    let wp = discover_host_stack_from(&wp_root, std::slice::from_ref(&wp_bin));
    assert_eq!(wp.proxy, DetectedProxy::Caddy);
    assert_eq!(wp.profile, InitProfile::Wordpress);
    assert!(wp.forward_auth);
    assert!(wp.detected_stacks.iter().any(|s| s == "wordpress"));
    assert!(wp.suggested_app_dirs.iter().any(|d| d.ends_with("wp-content/uploads")));

    // 2. Apache2 + Laravel PHP
    let ap_root = dir.path().join("ap_root");
    let ap_bin = dir.path().join("ap_bin");
    std::fs::create_dir_all(ap_root.join("var/www/laravel")).expect("mkdir");
    std::fs::write(ap_root.join("var/www/laravel/artisan"), "#!/usr/bin/env php").expect("artisan");
    std::fs::create_dir_all(&ap_bin).expect("bin");
    make_exec(&ap_bin, "apache2");
    let ap = discover_host_stack_from(&ap_root, std::slice::from_ref(&ap_bin));
    assert_eq!(ap.proxy, DetectedProxy::Apache);
    assert_eq!(ap.profile, InitProfile::Api);
    assert!(ap.detected_stacks.iter().any(|s| s == "laravel"));

    // WordPress, and Laravel's `public`, answer under addresses without script names.
    std::fs::write(wp_root.join("var/www/shop/wp-login.php"), "<?php").expect("wp");
    std::fs::create_dir_all(wp_root.join("var/www/shop/wp-admin")).expect("mkdir");
    std::fs::write(wp_root.join("var/www/shop/wp-admin/edit.php"), "<?php").expect("wp");
    std::fs::create_dir_all(ap_root.join("var/www/laravel/public")).expect("mkdir");
    std::fs::write(ap_root.join("var/www/laravel/public/index.php"), "<?php").expect("laravel");
    for (root, bin) in [(&wp_root, &wp_bin), (&ap_root, &ap_bin)] {
        assert!(!discover_host_stack_from(root, std::slice::from_ref(bin)).script_pages, "{root:?}");
    }
    // A shop with a script for each page beside them does not.
    std::fs::create_dir_all(wp_root.join("var/www/old-shop")).expect("mkdir");
    std::fs::write(wp_root.join("var/www/old-shop/product_info.php"), "<?php").expect("shop");
    let both = discover_host_stack_from(&wp_root, std::slice::from_ref(&wp_bin));
    assert_eq!((both.profile, both.script_pages), (InitProfile::Wordpress, true));

    // 3. Nginx + Node/Next.js + Python FastAPI/Gunicorn + Java Spring + Ruby Rails
    let poly_root = dir.path().join("poly_root");
    let poly_bin = dir.path().join("poly_bin");
    std::fs::create_dir_all(poly_root.join("srv/web")).expect("mkdir");
    std::fs::write(poly_root.join("srv/web/package.json"), "{}").expect("pkg");
    std::fs::create_dir_all(poly_root.join("opt/api")).expect("mkdir");
    std::fs::write(poly_root.join("opt/api/pyproject.toml"), "[project]").expect("py");
    std::fs::create_dir_all(&poly_bin).expect("bin");
    make_exec(&poly_bin, "nginx");
    make_exec(&poly_bin, "java");
    make_exec(&poly_bin, "ruby");
    let poly = discover_host_stack_from(&poly_root, std::slice::from_ref(&poly_bin));
    assert_eq!(poly.proxy, DetectedProxy::Nginx);
    assert_eq!(poly.profile, InitProfile::Api);
    for expected in ["nodejs", "python", "java", "ruby"] {
        assert!(
            poly.detected_stacks.iter().any(|s| s == expected),
            "expected stack `{expected}` in {:?}",
            poly.detected_stacks
        );
    }

    // 4. Kubernetes
    let k8s_root = dir.path().join("k8s_root");
    let k8s_bin = dir.path().join("k8s_bin");
    std::fs::create_dir_all(k8s_root.join("etc/kubernetes")).expect("k8s");
    std::fs::create_dir_all(&k8s_bin).expect("bin");
    make_exec(&k8s_bin, "kubectl");
    let k8s = discover_host_stack_from(&k8s_root, std::slice::from_ref(&k8s_bin));
    assert_eq!(k8s.proxy, DetectedProxy::K8s);
    assert_eq!(k8s.profile, InitProfile::K8s);
}

#[test]
fn init_auto_generates_production_hardened_config_and_cli_flag_works() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");

    let summary = run_init_auto(&cfg_path, &data_dir, false, Some(InitProfile::Wordpress), true)
        .expect("run_init_auto");
    assert_eq!(summary.profile, InitProfile::Wordpress);
    let toml_text = std::fs::read_to_string(&cfg_path).expect("read cfg");
    let cfg = HaldirConfig::from_toml(&toml_text).expect("valid auto config");
    assert!(cfg.nat_safe_inline_blocking, "--auto must enable nat_safe_inline_blocking");
    assert!(cfg.http.exploit_traps, "--auto must enable exploit_traps");
    assert!(cfg.waf.enabled, "--auto must enable Zero-Rule WAF");
    assert_eq!(cfg.waf.mode, WafMode::Tarpit, "--auto must default WAF mode to tarpit");
    assert_eq!(cfg.waf.script_probe_threshold, 6);
    assert_eq!(cfg.waf.login_attempt_limit, 150);
    assert!(cfg.waf.response_dlp_enabled, "--auto must enable Response DLP");
    assert_eq!(cfg.enforce.ipv6_prefix_ban_len, Some(64), "--auto must enable IPv6 /64 escalation");
    // What is installed on this machine decides.
    let mode = match summary.discovered.expect("--auto looks for the proxy").proxy {
        DetectedProxy::None => DeploymentMode::Standalone,
        DetectedProxy::Apache => DeploymentMode::Inline,
        _ => DeploymentMode::ForwardAuth,
    };
    assert_eq!(cfg.mode, mode);

    // Also verify CLI `haldir init --auto` end-to-end!
    let bin = env!("CARGO_BIN_EXE_haldir");
    let cli_cfg = dir.path().join("cli-auto.toml");
    let cli_data = dir.path().join("cli-data");
    let out = std::process::Command::new(bin)
        .args([
            "init",
            "--auto",
            "--output",
            cli_cfg.to_str().expect("cfg"),
            "--data-dir",
            cli_data.to_str().expect("data"),
        ])
        .output()
        .expect("run haldir init --auto");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let parsed = HaldirConfig::from_toml(&std::fs::read_to_string(&cli_cfg).expect("read"))
        .expect("valid cli auto toml");
    assert!(parsed.waf.enabled && parsed.nat_safe_inline_blocking);
}

#[tokio::test]
async fn peer_pack_and_peer_apply_zero_touch_pq_mtls_mesh_never_leaks_ca_key() {
    let dir = TempDir::new().expect("tempdir");
    let pki_dir = dir.path().join("offline-ca");
    let node_a_dir = dir.path().join("node-a");
    let node_b_dir = dir.path().join("node-b");
    std::fs::create_dir_all(&node_a_dir).expect("mkdir a");
    std::fs::create_dir_all(&node_b_dir).expect("mkdir b");

    // 1. Initialize both nodes with `haldir init --auto` (generates ML-DSA-65 keypairs!).
    let cfg_a_path = node_a_dir.join("haldir.toml");
    let data_a = node_a_dir.join("data");
    let init_a = run_init_auto(&cfg_a_path, &data_a, false, Some(InitProfile::Api), true).expect("init a");
    let cfg_b_path = node_b_dir.join("haldir.toml");
    let data_b = node_b_dir.join("data");
    let init_b = run_init_auto(&cfg_b_path, &data_b, false, Some(InitProfile::Api), true).expect("init b");

    // 2. Offline CA generates mesh PKI (NEVER copied to nodes!).
    let _pki = run_peer_init_tls(&PeerInitTlsOptions {
        out_dir: pki_dir.clone(),
        nodes: vec![
            parse_node_spec("node-a=127.0.0.1,::1,localhost").expect("a"),
            parse_node_spec("node-b=127.0.0.1,::1,localhost").expect("b"),
        ],
        days: 365,
        generate_secret: true,
        force: false,
    })
    .expect("init-tls");
    let ca_key_pem = std::fs::read_to_string(pki_dir.join("peer-ca.key")).expect("read ca key");

    // Pick two free ephemeral loopback ports for the peer listeners.
    let sock_b = std::net::TcpListener::bind("127.0.0.1:0").expect("bind b");
    let peer_port_b = sock_b.local_addr().expect("addr b").port();
    drop(sock_b);
    let sock_a = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a");
    let peer_port_a = sock_a.local_addr().expect("addr a").port();
    drop(sock_a);

    // 3. `haldir peer pack` creates per-node enrollment bundles (node-b as file, node-a as compact token!).
    let bundle_b_path = dir.path().join("node-b.bundle.json");
    let pack_b = run_peer_pack(&PeerPackOptions {
        pki_dir: pki_dir.clone(),
        node_name: "node-b".to_owned(),
        listen_addr: format!("127.0.0.1:{peer_port_b}"),
        peer_urls: vec![format!("https://127.0.0.1:{peer_port_a}/_haldir/ingest/peer-sync")],
        peer_allowed_cidrs: vec!["127.0.0.1/32".to_owned()],
        peer_ml_dsa_pks: vec![format!("node-a={}", init_a.ml_dsa_pk_path.display())],
        output: Some(bundle_b_path.clone()),
        as_token: false,
        force: false,
    })
    .expect("pack node-b");
    assert_eq!(pack_b.node_name, "node-b");

    // CRITICAL SECURITY INVARIANT: Offline CA private key MUST NEVER appear in any packed bundle!
    let raw_bundle_b = std::fs::read_to_string(&bundle_b_path).expect("read bundle b");
    assert!(
        !raw_bundle_b.contains(&ca_key_pem) && !raw_bundle_b.contains("ca_key"),
        "CRITICAL: offline peer-ca.key leaked into enrollment bundle!"
    );

    let pack_a = run_peer_pack(&PeerPackOptions {
        pki_dir: pki_dir.clone(),
        node_name: "node-a".to_owned(),
        listen_addr: format!("127.0.0.1:{peer_port_a}"),
        peer_urls: vec![format!("https://127.0.0.1:{peer_port_b}/_haldir/ingest/peer-sync")],
        peer_allowed_cidrs: vec!["127.0.0.1/32".to_owned()],
        peer_ml_dsa_pks: vec![format!("node-b={}", init_b.ml_dsa_pk_path.display())],
        output: None,
        as_token: true,
        force: false,
    })
    .expect("pack node-a token");
    let token_a = pack_a.token.expect("expected haldir-mesh-v1 token");
    assert!(token_a.starts_with("haldir-mesh-v1:"));

    // 4. `haldir peer apply` configures BOTH nodes with zero manual TOML editing + emits stealth nftables & drop-in!
    let nft_b = node_b_dir.join("haldir-peer-stealth.nft");
    let dropin_b = node_b_dir.join("30-peer.conf");
    let apply_b = run_peer_apply(&PeerApplyOptions {
        bundle_path: Some(bundle_b_path),
        token: None,
        config_path: cfg_b_path.clone(),
        pki_dir: Some(node_b_dir.join("pki")),
        nft_out: Some(nft_b.clone()),
        systemd_dropin_out: Some(dropin_b.clone()),
    })
    .expect("apply node-b");
    assert_eq!(apply_b.node_name, "node-b");
    assert!(nft_b.is_file() && dropin_b.is_file());
    let nft_text = std::fs::read_to_string(&nft_b).expect("read nft");
    assert!(nft_text.contains("table inet haldir_peer_stealth"));
    // `nft -f` would otherwise add the rules for a new peer behind the `drop` of the file before.
    let rules: Vec<&str> = nft_text.lines().filter(|line| !line.starts_with('#')).take(3).collect();
    assert_eq!(rules, ["add table inet haldir_peer_stealth", "delete table inet haldir_peer_stealth", "table inet haldir_peer_stealth {"]);
    assert!(nft_text.contains(&format!("tcp dport {peer_port_b}")));
    assert!(!nft_text.contains("flush ruleset"), "nft stealth rules must NEVER flush host firewall");
    let dropin_text = std::fs::read_to_string(&dropin_b).expect("read dropin");
    assert!(dropin_text.contains("HALDIR_PEER_SECRET_FILE="));

    let apply_a = run_peer_apply(&PeerApplyOptions {
        bundle_path: None,
        token: Some(token_a),
        config_path: cfg_a_path.clone(),
        pki_dir: Some(node_a_dir.join("pki")),
        nft_out: None,
        systemd_dropin_out: None,
    })
    .expect("apply node-a from token");
    assert_eq!(apply_a.node_name, "node-a");

    // 5. Boot BOTH real HaldirRuntime daemons directly from the `peer apply`-updated configs
    //    (assigning ephemeral HTTP ports so parallel tests never collide) and prove LIVE PQ-mTLS + ML-DSA-65 ban sync!
    let mut cfg_b = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_b_path).expect("b toml")).expect("parse b");
    cfg_b.mode = DeploymentMode::ForwardAuth;
    cfg_b.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg_b.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg_b.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg_b.ssh.enabled = false;
    cfg_b.enforce.outbox_initial_backoff_ms = 25;

    let mut cfg_a = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_a_path).expect("a toml")).expect("parse a");
    cfg_a.mode = DeploymentMode::ForwardAuth;
    cfg_a.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg_a.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg_a.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg_a.ssh.enabled = false;
    cfg_a.enforce.outbox_initial_backoff_ms = 25;

    // Verify `load_secrets_for_config` automatically discovers `<data_dir>/haldir-peer.key` (zero env-var plumbing!)
    let secrets_b = load_secrets_for_config(&cfg_b).expect("secrets b auto-loaded peer key");
    let secrets_a = load_secrets_for_config(&cfg_a).expect("secrets a auto-loaded peer key");

    let rt_b = HaldirRuntime::start(cfg_b, secrets_b, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start node B from applied bundle");
    let check_b = rt_b.check_addr().expect("check B");
    let rt_a = HaldirRuntime::start(cfg_a, secrets_a, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start node A from applied token");

    let ban_ip: IpAddr = "203.0.113.177".parse().expect("ip");
    let ts = now_ms();
    let cid = CanaryId([0x77; 8]);
    let cmd = EnforcementCommand::new(EnforcementAction::DropIp { ip: ban_ip, ttl_secs: 600 }, Some(cid), 1, ts, 600);
    rt_a.store()
        .record_trip_and_enqueue_atomic_async(
            &CanaryTripRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(ban_ip),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [0x77; 32],
                source: "peer_pack_apply_e2e".to_owned(),
                action: EnforcementAction::DropIp { ip: ban_ip, ttl_secs: 600 },
                shadow_mode: false,
            },
            &[cmd],
            &AuditRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(ban_ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(EnforcementAction::DropIp { ip: ban_ip, ttl_secs: 600 }),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "peer_pack_apply_e2e".to_owned(),
            },
        )
        .await
        .expect("enqueue ban");

    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut synced = false;
    while tokio::time::Instant::now() < deadline {
        if client
            .get(format!("http://{check_b}/_haldir/check"))
            .header("X-Forwarded-For", "203.0.113.177")
            .header("X-Original-URI", "/api/v1/orders")
            .send()
            .await
            .is_ok_and(|r| r.status() == StatusCode::FORBIDDEN)
        {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(synced, "Zero-touch peer pack + peer apply PQ-mTLS + ML-DSA-65 ban failed to sync Node A -> Node B!");

    rt_a.shutdown().await.expect("shutdown a");
    rt_b.shutdown().await.expect("shutdown b");
}
