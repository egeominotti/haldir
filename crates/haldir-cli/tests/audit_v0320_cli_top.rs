#![deny(unsafe_code)]
//! Zero-Mock TDD regression suite for the v0.3.20 `haldir-cli` & `haldir top` audit fixes.

mod top_support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use crossterm::event::KeyCode;
use haldir_cli::cli::ReportFormatArg;
use haldir_cli::planted_keys;
use haldir_cli::report::{ReportOptions, build_forensic_report_with_extra_audits};
use haldir_cli::top::actions::poll_live_bans;
use haldir_cli::top::wording::{Proof, describe};
use haldir_cli::top::{KeyOutcome, TuiState};
use haldir_cli::{
    AntiEntropyMemory, HaldirRuntime, LibcArg, LoadedSecrets, PeerInitTlsOptions,
    PeerIssueCertOptions, PeerNodeSpec, RuntimeOptions, UnbanTarget, UpdateOptions,
    ban_cidr_cmd, build_peer_mesh_client_for_config, build_sandbox_plan,
    run_anti_entropy_once, run_check_dry_run, run_doctor, run_init, run_peer_init_tls,
    run_peer_issue_cert, run_update, unban_cidr_cmd, unban_target_cluster_cmd,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, DEFAULT_HTTP_ROUTE_SCOPE, DeploymentMode, EnforcementAction,
    EnforcementCommand, HaldirConfig, KeyRing, RegisteredCanary, derive_peer_node_id,
    derive_stealth_bait_prefix, is_outdated_bait,
};
use haldir_enforce::{
    BanTable, HEADER_SIGNATURE_256, HEADER_TIMESTAMP, compute_v2_hmac_header,
};
use haldir_storage::{SqliteStore, TripToSave};
use ipnet::IpNet;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use top_support::*;

const MINUTE: u64 = 60_000;

fn shown(state: &mut TuiState) -> String {
    text(&draw(state, 100, 40))
}

fn verify_strict_v2(
    secret: &[u8],
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> bool {
    let Some(ts) = headers
        .get(HEADER_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    else {
        return false;
    };
    let Some(sig) = headers
        .get(HEADER_SIGNATURE_256)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Ok(expected) = compute_v2_hmac_header(secret, ts, method, path, body) else {
        return false;
    };
    sig == expected
}

// --- CLI-1: anti-entropy dead-letter self-heal runs only on boot or peer recovery ----------

#[tokio::test]
async fn cli1_anti_entropy_does_not_requeue_dead_letters_while_peer_stays_up() {
    let dir = TempDir::new().expect("tempdir");
    let peer_secret = b"cli1-anti-entropy-test-secret-0123456789".to_vec();
    let node_a_secret = [0x11; 32];
    let node_b_secret = [0x22; 32];

    let peer_port = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();

    let make_peer_cfg = |db: &Path| {
        let mut cfg = HaldirConfig {
            mode: DeploymentMode::ForwardAuth,
            shadow_mode: false,
            ..HaldirConfig::default()
        };
        cfg.http.enabled = true;
        cfg.http.listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.check_listen_addr = None;
        cfg.http.peer_listen_addr = Some(format!("127.0.0.1:{peer_port}"));
        cfg.http.peer_allowed_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
        cfg.ssh.enabled = false;
        cfg.storage.sqlite_path = db.display().to_string();
        cfg.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
        cfg
    };

    let rt_b = HaldirRuntime::start(
        make_peer_cfg(&dir.path().join("b1.db")),
        LoadedSecrets::from_parts(KeyRing::new(1, node_b_secret, vec![]), node_b_secret, None, None, None)
            .with_peer_secret(Some(peer_secret.clone())),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start B");

    let peer_url = format!("http://127.0.0.1:{peer_port}");
    let mut cfg_a = HaldirConfig::default();
    cfg_a.enforce.peer_urls = vec![peer_url];
    cfg_a.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
    cfg_a.enforce.peer_anti_entropy_secs = 1;
    cfg_a.enforce.peer_self_heal_dead_letters = true;
    cfg_a.enforce.peer_timeout_ms = 500;
    let secrets_a = LoadedSecrets::from_parts(
        KeyRing::new(1, node_a_secret, vec![]),
        node_a_secret,
        None,
        None,
        None,
    )
    .with_peer_secret(Some(peer_secret.clone()));
    let client_a = build_peer_mesh_client_for_config(&cfg_a, &secrets_a)
        .expect("client")
        .expect("mesh client");
    let store_a = SqliteStore::open(&dir.path().join("a.db")).expect("open A");
    let ban_table_a = BanTable::new(Vec::new());
    let self_id = derive_peer_node_id(&node_a_secret);
    let mut memory = AntiEntropyMemory::default();

    let seed_dead_letter = |store: &SqliteStore, now: u64, ip_str: &str, seed: u8| {
        let action = EnforcementAction::DropIp { ip: ip(ip_str), ttl_secs: 3_600 };
        let cmd = EnforcementCommand::new(action.clone(), None, u64::from(seed), now, 3_600);
        record_trip(store, now, ip_str, CanaryKind::Route, "path", "hard_canary_tripped", &[cmd]);
        let claimed = store.claim_pending_outbox(now, 10).expect("claim");
        for row in claimed {
            store.nack_outbox(row.id, now + 10, 1, "transient peer timeout").expect("dlq");
        }
    };

    let t0 = now_ms();
    seed_dead_letter(&store_a, t0, "198.51.100.10", 1);

    // Pass 1 (boot): requeues pre-existing dead-letter once.
    let s1 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0).await;
    assert_eq!(s1.peers_reached, 1);
    assert_eq!(s1.dead_letters_requeued, 1, "boot pass should self-heal pre-existing dead-letter");

    // Re-dead-letter while peer B stays continuously UP.
    for row in store_a.claim_pending_outbox(t0 + 1_000, 10).expect("claim") {
        store_a.nack_outbox(row.id, t0 + 1_000, 1, "transient error").expect("dlq again");
    }

    // Pass 2 (+60s, well past cooldown, peer B NEVER went down): MUST NOT requeue!
    let s2 = run_anti_entropy_once(
        &client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 60_000,
    )
    .await;
    assert_eq!(s2.peers_reached, 1);
    assert_eq!(
        s2.dead_letters_requeued, 0,
        "must NOT requeue dead-letters unconditionally every cooldown while reachable peers stayed UP"
    );

    // Now peer B goes DOWN -> Pass 3 observes failure.
    rt_b.shutdown().await.expect("stop B");
    let s3 = run_anti_entropy_once(
        &client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 65_000,
    )
    .await;
    assert_eq!((s3.peers_reached, s3.peers_failed), (0, 1));

    // Peer B recovers on the same port -> Pass 4 detects recovery and self-heals!
    let rt_b2 = HaldirRuntime::start(
        make_peer_cfg(&dir.path().join("b2.db")),
        LoadedSecrets::from_parts(KeyRing::new(1, node_b_secret, vec![]), node_b_secret, None, None, None)
            .with_peer_secret(Some(peer_secret)),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("restart B");
    let s4 = run_anti_entropy_once(
        &client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 95_000,
    )
    .await;
    assert_eq!(s4.peers_reached, 1);
    assert_eq!(s4.dead_letters_requeued, 1, "must self-heal once peer recovers from down");

    rt_b2.shutdown().await.expect("stop B2");
    store_a.close().expect("close A");
}

#[tokio::test]
async fn cli1_anti_entropy_retries_boot_and_recovery_requeue_after_sqlite_failure() {
    let dir = TempDir::new().expect("tempdir");
    let peer_secret = b"cli1-anti-entropy-sqlite-retry-secret-0123".to_vec();
    let node_a_secret = [0x33; 32];
    let node_b_secret = [0x44; 32];

    let peer_port = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();

    let make_peer_cfg = |db: &Path| {
        let mut cfg = HaldirConfig {
            mode: DeploymentMode::ForwardAuth,
            shadow_mode: false,
            ..HaldirConfig::default()
        };
        cfg.http.enabled = true;
        cfg.http.listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.check_listen_addr = None;
        cfg.http.peer_listen_addr = Some(format!("127.0.0.1:{peer_port}"));
        cfg.http.peer_allowed_cidrs = vec!["127.0.0.1/32".parse().expect("cidr")];
        cfg.ssh.enabled = false;
        cfg.storage.sqlite_path = db.display().to_string();
        cfg.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
        cfg
    };

    let rt_b = HaldirRuntime::start(
        make_peer_cfg(&dir.path().join("b1.db")),
        LoadedSecrets::from_parts(KeyRing::new(1, node_b_secret, vec![]), node_b_secret, None, None, None)
            .with_peer_secret(Some(peer_secret.clone())),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("start B");

    let mut cfg_a = HaldirConfig::default();
    cfg_a.enforce.peer_urls = vec![format!("http://127.0.0.1:{peer_port}")];
    cfg_a.enforce.peer_secret_env = Some("HALDIR_PEER_SECRET".to_owned());
    cfg_a.enforce.peer_anti_entropy_secs = 1;
    cfg_a.enforce.peer_self_heal_dead_letters = true;
    cfg_a.enforce.peer_timeout_ms = 500;
    let secrets_a = LoadedSecrets::from_parts(
        KeyRing::new(1, node_a_secret, vec![]),
        node_a_secret,
        None,
        None,
        None,
    )
    .with_peer_secret(Some(peer_secret.clone()));
    let client_a = build_peer_mesh_client_for_config(&cfg_a, &secrets_a)
        .expect("client")
        .expect("mesh client");

    let db_a = dir.path().join("a.db");
    let store_closed = SqliteStore::open(&db_a).expect("open A");
    let t0 = now_ms();
    let action = EnforcementAction::DropIp { ip: ip("198.51.100.20"), ttl_secs: 3_600 };
    let cmd = EnforcementCommand::new(action, None, 1, t0, 3_600);
    record_trip(&store_closed, t0, "198.51.100.20", CanaryKind::Route, "path", "hard_canary_tripped", &[cmd]);
    for row in store_closed.claim_pending_outbox(t0, 10).expect("claim") {
        store_closed.nack_outbox(row.id, t0 + 10, 1, "transient peer timeout").expect("dlq");
    }
    store_closed.close().expect("close broken handle");
    let store_a = SqliteStore::open(&db_a).expect("reopen A");
    let ban_table_a = BanTable::new(Vec::new());
    let self_id = derive_peer_node_id(&node_a_secret);
    let mut memory = AntiEntropyMemory::default();

    // Pass 1 (boot) hits SQLite failure: must NOT mark boot_requeue_checked=true.
    let s1 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_closed, &mut memory, t0).await;
    assert_eq!((s1.peers_reached, s1.dead_letters_requeued), (1, 0));

    // Pass 2 (peer stayed UP) succeeds once SQLite is healthy again.
    let s2 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 1_000).await;
    assert_eq!((s2.peers_reached, s2.dead_letters_requeued), (1, 1));

    // Re-dead-letter, bring peer down and back up, fail SQLite on recovery pass.
    for row in store_a.claim_pending_outbox(t0 + 2_000, 10).expect("claim") {
        store_a.nack_outbox(row.id, t0 + 2_000, 1, "transient error").expect("dlq again");
    }
    rt_b.shutdown().await.expect("stop B");
    let s3 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 5_000).await;
    assert_eq!((s3.peers_reached, s3.peers_failed), (0, 1));

    let rt_b2 = HaldirRuntime::start(
        make_peer_cfg(&dir.path().join("b2.db")),
        LoadedSecrets::from_parts(KeyRing::new(1, node_b_secret, vec![]), node_b_secret, None, None, None)
            .with_peer_secret(Some(peer_secret)),
        RuntimeOptions { quiet: true, install_metrics: false },
    )
    .await
    .expect("restart B");

    // Pass 4 sees peer recovery but hits SQLite failure: must NOT clear recovery_pending.
    let s4 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_closed, &mut memory, t0 + 60_000).await;
    assert_eq!((s4.peers_reached, s4.dead_letters_requeued), (1, 0));

    // Pass 5 (peer still UP, no new down->up edge) still retries and requeues!
    let s5 = run_anti_entropy_once(&client_a, &self_id, &cfg_a, &ban_table_a, &store_a, &mut memory, t0 + 61_000).await;
    assert_eq!((s5.peers_reached, s5.dead_letters_requeued), (1, 1));

    rt_b2.shutdown().await.expect("stop B2");
    store_a.close().expect("close A");
}

// --- CLI-2 + AUDIT-05: streaming cap for update downloads & macOS fail-fast ----------------

#[tokio::test]
async fn cli2_update_enforces_streaming_1mib_cap_on_chunked_sha256sums() {
    let dir = TempDir::new().expect("tempdir");
    let target_bin = dir.path().join("haldir");
    fs::write(&target_bin, "#!/bin/sh\necho \"haldir 0.2.5\"\n").expect("write fake bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut req = [0u8; 2048];
                let n = sock.read(&mut req).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                let path = head.split_whitespace().nth(1).unwrap_or("");
                if path.ends_with("/SHA256SUMS") {
                    // Chunked response with NO Content-Length exceeding 1 MiB (1.5 MiB).
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                        .await;
                    let chunk = vec![b'a'; 65_536];
                    let chunk_hdr = format!("{:x}\r\n", chunk.len());
                    for _ in 0..24 {
                        if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                            || sock.write_all(&chunk).await.is_err()
                            || sock.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                } else {
                    let body = b"small-archive-bytes";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            });
        }
    });

    let err = run_update(UpdateOptions {
        version: "v0.3.20".to_owned(),
        check_only: false,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: Some(format!("http://{addr}")),
        target_bin: Some(target_bin),
        restart_systemd: false,
        dry_run: false,
        force: true,
    })
    .await
    .expect_err("1.5 MiB chunked SHA256SUMS must exceed 1 MiB cap");
    srv.abort();
    assert!(
        err.to_string().contains("1048576") && err.to_string().contains("safety cap"),
        "expected 1 MiB safety cap error, got: {err}"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn audit05_macos_default_release_base_fails_fast_with_actionable_message() {
    let dir = TempDir::new().expect("tempdir");
    let target_bin = dir.path().join("haldir");
    fs::write(&target_bin, "#!/bin/sh\necho \"haldir 0.3.19\"\n").expect("write");
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    let err = run_update(UpdateOptions {
        version: "latest".to_owned(),
        check_only: true,
        rollback: false,
        offline_dir: None,
        libc: LibcArg::Auto,
        base_url: None,
        target_bin: Some(target_bin),
        restart_systemd: false,
        dry_run: false,
        force: false,
    })
    .await
    .expect_err("macOS default GitHub Releases base must fail fast");
    let msg = err.to_string();
    assert!(
        msg.contains("Linux") && msg.contains("scripts/install.sh --from-source") && msg.contains("--offline-dir"),
        "unexpected macOS guidance: {msg}"
    );
}

// --- CLI-3: audit writer rejects FIFOs without blocking ------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn cli3_audit_writer_rejects_fifo_without_blocking() {
    let dir = TempDir::new().expect("tempdir");
    let fifo = dir.path().join("audit.jsonl");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success(), "mkfifo failed");

    let opened = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || haldir_cli::RotatingAuditWriter::open(&fifo, 1024, 1)),
    )
    .await
    .expect("open on FIFO must not block")
    .expect("join");
    assert!(opened.is_err(), "FIFO must be rejected as non-regular audit target");
}

// --- CLI-4: canonical IPv4-mapped IPv6 CIDR handling ---------------------------------------

#[tokio::test]
async fn cli4_ipv4_mapped_cidr_cannot_bypass_allowlist_and_canonicalizes_unban() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let cfg_path = dir.path().join("haldir.toml");
    let store = SqliteStore::open(&db_path).expect("open");
    store.close().expect("close");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.allowlist_cidrs = vec!["10.0.0.0/8".parse().expect("allow")];

    // 1. `::ffff:10.0.0.0/104` MUST NOT bypass `allowlist_cidrs = ["10.0.0.0/8"]`.
    let mapped_allow: IpNet = "::ffff:10.0.0.0/104".parse().expect("mapped cidr");
    let err = ban_cidr_cmd(&cfg_path, &cfg, mapped_allow, 3_600)
        .expect_err("::ffff:10.0.0.0/104 must be rejected by 10.0.0.0/8 allowlist");
    assert!(err.to_string().contains("allowlist_cidrs"), "{err}");

    // 2. `UnbanTarget::from_str` canonicalizes `::ffff:198.51.100.0/120` to `198.51.100.0/24`.
    let parsed: UnbanTarget = "::ffff:198.51.100.0/120".parse().expect("parse");
    assert_eq!(parsed, UnbanTarget::Cidr("198.51.100.0/24".parse().expect("v4")));

    // 3. `ban_cidr_cmd` + `unban_cidr_cmd` + `unban_target_cluster_cmd` canonicalize mapped CIDRs.
    let unused_port = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("addr");
    cfg.http.admin_listen_addr = unused_port.to_string();
    cfg.canary.ingest_secret_env = "HALDIR_TEST_UNSET_CLI4".to_owned();

    let entry = ban_cidr_cmd(&cfg_path, &cfg, "::ffff:198.51.100.7/120".parse().expect("net"), 3_600)
        .expect("ban mapped non-allowlisted");
    assert_eq!(entry.target, "198.51.100.0/24");

    let unbanned = unban_cidr_cmd(&cfg_path, &cfg, "::ffff:198.51.100.0/120".parse().expect("net"))
        .await
        .expect("unban mapped cidr");
    assert_eq!(unbanned.ip, "198.51.100.0/24");
    assert_eq!(unbanned.storage_removed, 1);

    let _ = ban_cidr_cmd(&cfg_path, &cfg, "198.51.100.0/24".parse().expect("net"), 3_600).expect("re-ban");
    let cluster_unban = unban_target_cluster_cmd(&cfg_path, &cfg, "::ffff:198.51.100.0/120")
        .await
        .expect("cluster unban mapped");
    assert_eq!(cluster_unban.local.ip, "198.51.100.0/24");
    assert_eq!(cluster_unban.local.storage_removed, 1);
}

// --- CLI-5 + TOP-1: v2 HMAC auth on admin bans, doctor shadow check, unban, top poller -----

#[tokio::test]
async fn cli5_and_top1_admin_clients_send_v2_hmac_and_doctor_handles_401() {
    let secret = b"v0320-strict-v2-admin-secret-key-0123456789";
    let secret_str = std::str::from_utf8(secret).expect("utf8").to_owned();
    let seen_get_v2 = Arc::new(Mutex::new(0usize));
    let seen_post_v2 = Arc::new(Mutex::new(0usize));
    let get_cnt = Arc::clone(&seen_get_v2);
    let post_cnt = Arc::clone(&seen_post_v2);

    let app = Router::new()
        .route("/metrics", get(|| async { "haldir_runtime_up 1\nhaldir_shadow_mode 1\n" }))
        .route(
            "/_haldir/admin/bans",
            get(move |headers: HeaderMap| {
                let get_cnt = Arc::clone(&get_cnt);
                async move {
                    if !verify_strict_v2(secret, &headers, "GET", "/_haldir/admin/bans", b"") {
                        return (StatusCode::UNAUTHORIZED, "missing or bad v2 signature").into_response();
                    }
                    *get_cnt.lock().expect("lock") += 1;
                    axum::Json(json!({
                        "count": 1,
                        "bans": [{
                            "kind": "ip",
                            "target": "203.0.113.88",
                            "verdict": "drop",
                            "expires_at_ms": now_ms() + 3_600_000
                        }]
                    }))
                    .into_response()
                }
            }),
        )
        .route(
            "/_haldir/admin/unban",
            post(move |headers: HeaderMap, body: Bytes| {
                let post_cnt = Arc::clone(&post_cnt);
                async move {
                    if !verify_strict_v2(secret, &headers, "POST", "/_haldir/admin/unban", &body) {
                        return (StatusCode::UNAUTHORIZED, "strict v2 required").into_response();
                    }
                    *post_cnt.lock().expect("lock") += 1;
                    axum::Json(json!({
                        "status": "unbanned",
                        "memory_removed": 1,
                        "storage_removed": 0
                    }))
                    .into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    run_init(&cfg_path, &data_dir, false).expect("init");
    let raw = fs::read_to_string(&cfg_path)
        .expect("read")
        .replace("admin_listen_addr = \"127.0.0.1:9090\"", &format!("admin_listen_addr = \"{addr}\""))
        .replace("shadow_mode = false", "shadow_mode = true");
    fs::write(&cfg_path, raw).expect("write");

    let bin = env!("CARGO_BIN_EXE_haldir");
    let cfg_for_list = cfg_path.clone();
    let sec_for_list = secret_str.clone();
    let list_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("HALDIR_INGEST_SECRET", &sec_for_list)
            .args(["bans", "list", "--config"])
            .arg(&cfg_for_list)
            .arg("--json")
            .output()
            .expect("bans list")
    })
    .await
    .expect("join");
    assert!(list_out.status.success(), "stderr: {}", String::from_utf8_lossy(&list_out.stderr));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("json");
    assert_eq!(list_json["source"], "live_daemon", "bans list must authenticate via v2 HMAC: {list_json}");
    assert_eq!(list_json["count"], 1);

    let cfg_for_unban = cfg_path.clone();
    let sec_for_unban = secret_str.clone();
    let unban_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("HALDIR_INGEST_SECRET", &sec_for_unban)
            .args(["unban", "203.0.113.88", "--config"])
            .arg(&cfg_for_unban)
            .arg("--json")
            .output()
            .expect("unban")
    })
    .await
    .expect("join");
    assert!(unban_out.status.success(), "stderr: {}", String::from_utf8_lossy(&unban_out.stderr));
    let unban_json: Value = serde_json::from_slice(&unban_out.stdout).expect("json");
    assert_eq!(unban_json["live_daemon_notified"], true);

    // Doctor with secret: gets authenticated 200 and reports "1 bans".
    let cfg_for_doc_ok = cfg_path.clone();
    let sec_for_doc_ok = secret_str.clone();
    let doc_ok = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("HALDIR_INGEST_SECRET", &sec_for_doc_ok)
            .args(["doctor", "--config"])
            .arg(&cfg_for_doc_ok)
            .arg("--json")
            .output()
            .expect("doctor ok")
    })
    .await
    .expect("join");
    let doc_ok_json: Value = serde_json::from_slice(&doc_ok.stdout).expect("doc ok json");
    let checks_ok = doc_ok_json["checks"].as_array().expect("checks");
    assert!(
        checks_ok.iter().any(|c| c["name"] == "shadow" && c["status"] == "warn" && c["detail"].as_str().unwrap_or("").contains("1 bans")),
        "expected authenticated shadow ban warning: {checks_ok:?}"
    );

    // Doctor WITHOUT secret: server returns 401 -> MUST NOT silently swallow 401 as 0 bans!
    let cfg_for_doc_401 = cfg_path.clone();
    let doc_401 = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env_remove("HALDIR_INGEST_SECRET")
            .env_remove("HALDIR_INGEST_SECRET_FILE")
            .args(["doctor", "--config"])
            .arg(&cfg_for_doc_401)
            .arg("--json")
            .output()
            .expect("doctor 401")
    })
    .await
    .expect("join");
    let doc_401_json: Value = serde_json::from_slice(&doc_401.stdout).expect("doc 401 json");
    let checks_401 = doc_401_json["checks"].as_array().expect("checks");
    assert!(
        checks_401.iter().any(|c| c["name"] == "shadow" && c["status"] == "warn" && c["detail"].as_str().unwrap_or("").contains("401")),
        "doctor must warn on HTTP 401 instead of treating 401 as 0 bans: {checks_401:?}"
    );

    assert!(*seen_get_v2.lock().expect("lock") >= 2);
    assert_eq!(*seen_post_v2.lock().expect("lock"), 1);
    srv.abort();
}

#[tokio::test]
async fn top1_poll_live_bans_with_secret_authenticates_via_v2_hmac() {
    const CHILD_URL_ENV: &str = "HALDIR_TEST_TOP1_CHILD_URL";
    const SECRET_ENV: &str = "HALDIR_TEST_TOP1_INGEST_SECRET";
    if let Ok(url) = std::env::var(CHILD_URL_ENV) {
        let bans = haldir_cli::top::actions::poll_live_bans_with_secret(&url, Some(SECRET_ENV), now_ms())
            .await
            .expect("authenticated poll_live_bans_with_secret must succeed");
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].target, "198.51.100.77");
        return;
    }

    let secret = b"top1-strict-v2-live-bans-secret-0123456789";
    let app = Router::new().route(
        "/_haldir/admin/bans",
        get(move |headers: HeaderMap| async move {
            if !verify_strict_v2(secret, &headers, "GET", "/_haldir/admin/bans", b"") {
                return (StatusCode::UNAUTHORIZED, "missing v2 hmac").into_response();
            }
            axum::Json(json!({
                "count": 1,
                "bans": [{
                    "kind": "ip",
                    "target": "198.51.100.77",
                    "verdict": "drop",
                    "expires_at_ms": now_ms() + 3_600_000
                }]
            }))
            .into_response()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    // Without secret: strict server returns 401 -> Err.
    assert!(
        poll_live_bans(&base_url, now_ms()).await.is_err(),
        "unsigned poll_live_bans must fail against strict v2 server"
    );

    // With secret env in child process (zero unsafe set_var): succeeds with 1 ban!
    let exe = std::env::current_exe().expect("test exe");
    let secret_str = std::str::from_utf8(secret).expect("utf8").to_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(exe)
            .args(["top1_poll_live_bans_with_secret_authenticates_via_v2_hmac", "--exact", "--nocapture"])
            .env(CHILD_URL_ENV, base_url)
            .env(SECRET_ENV, secret_str)
            .output()
            .expect("spawn child test")
    })
    .await
    .expect("join");
    srv.abort();
    assert!(
        out.status.success(),
        "child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- CLI-6: doctor checks custom SSH host_key_path + ECDSA/RSA siblings --------------------

#[cfg(unix)]
#[tokio::test]
async fn cli6_doctor_checks_configured_ssh_host_key_and_siblings() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    run_init(&cfg_path, &data_dir, false).expect("init");

    let custom_ssh_dir = dir.path().join("custom_ssh");
    fs::create_dir_all(&custom_ssh_dir).expect("mkdir");
    let ed_key = custom_ssh_dir.join("my_host_ed25519_key");
    let ecdsa_key = custom_ssh_dir.join("my_host_ecdsa_key");
    let rsa_key = custom_ssh_dir.join("my_host_rsa_key");
    for k in [&ed_key, &ecdsa_key, &rsa_key] {
        fs::write(k, "fake-key-material").expect("write");
        fs::set_permissions(k, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    }

    let raw = fs::read_to_string(&cfg_path).expect("read");
    let mut cfg = HaldirConfig::from_toml(&raw).expect("parse");
    cfg.ssh.enabled = true;
    cfg.ssh.host_key_path = ed_key.display().to_string();
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).expect("toml")).expect("write");

    let doc = run_doctor(Some(&cfg_path)).await.expect("doctor");
    let files_check = doc.checks.iter().find(|c| c.name == "files").expect("files check");
    assert_eq!(files_check.status, "warn", "{files_check:?}");
    for expected in ["my_host_ed25519_key", "my_host_ecdsa_key", "my_host_rsa_key"] {
        assert!(
            files_check.detail.contains(expected),
            "doctor files check missed custom SSH host key `{expected}`: {}",
            files_check.detail
        );
    }
}

// --- CLI-8: sandbox warns when sentinel or tetragon unix socket parent dir is missing ------

#[test]
fn cli8_sandbox_plan_warns_on_missing_sidecar_socket_parent_dirs() {
    let dir = TempDir::new().expect("tempdir");
    let missing_sentinel_dir = dir.path().join("no_sentinel_yet");
    let missing_tet_dir = dir.path().join("no_tetragon_yet");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = dir.path().join("haldir.db").display().to_string();
    cfg.sentinel.enabled = true;
    cfg.sentinel.socket_path = missing_sentinel_dir.join("sentinel.sock").display().to_string();
    cfg.tetragon.enabled = true;
    cfg.tetragon.grpc_endpoint = Some(format!("unix://{}", missing_tet_dir.join("tetragon.sock").display()));

    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    #[derive(Clone)]
    struct BufWriter(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for BufWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let sink = BufWriter(Arc::clone(&buf));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let _plan = build_sandbox_plan(&cfg, None);
    });

    let logs = String::from_utf8_lossy(&buf.lock().expect("lock")).into_owned();
    assert!(
        logs.contains("no_sentinel_yet") && logs.contains("no_tetragon_yet") && logs.contains("Landlock"),
        "expected warnings for missing sentinel & tetragon socket parent dirs, got:\n{logs}"
    );
}

// --- CLI-9: fleet report passed_keys from extra_audits & prefixed unnamed proxy strip ------

#[tokio::test]
async fn cli9_fleet_report_includes_cross_server_passed_keys_and_filters_prefixed_proxy_clients() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open");
    let t = now_ms();
    let key_id = CanaryId([0x42; 8]);

    // Local node gave key_id to 198.51.100.11.
    let taker_actor = ActorKey::Ip(ip("198.51.100.11"));
    let take_action = EnforcementAction::AuditOnly { reason: "exploit_trap:secret_file_probe".to_owned() };
    store
        .record_trip_async(&TripToSave {
            trip: CanaryTripRecord {
                timestamp_ms: t - 10 * MINUTE,
                actor: taker_actor.clone(),
                canary_id: CanaryId([0x10; 8]),
                kind: CanaryKind::Route,
                token_hash: [0x10; 32],
                source: "path".to_owned(),
                action: take_action.clone(),
                shadow_mode: false,
            },
            cmds: Vec::new(),
            audit: AuditRecord {
                timestamp_ms: t - 10 * MINUTE,
                actor: taker_actor,
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Tarpitted,
                offense_count: 1,
                canary_id: Some(CanaryId([0x10; 8])),
                canary_kind: Some(CanaryKind::Route),
                action: Some(take_action),
                decision: "tarpit".to_owned(),
                shadow_mode: false,
                reason: "exploit_trap:secret_file_probe".to_owned(),
            },
            offense: None,
            request: None,
            given_keys: vec![key_id],
        })
        .await
        .expect("record taker");

    // Remote peer saw 203.0.113.22 use key_id (delivered via extra_audits in fleet report).
    let remote_use = AuditRecord {
        timestamp_ms: t - MINUTE,
        actor: ActorKey::Ip(ip("203.0.113.22")),
        actor_class: ActorClass::HumanAttacker,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(key_id),
        canary_kind: Some(CanaryKind::ApiKey),
        action: Some(EnforcementAction::DropIp { ip: ip("203.0.113.22"), ttl_secs: 3_600 }),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "[peer:node-b] hard_canary_tripped".to_owned(),
    };
    // Prefixed unnamed proxy events MUST NOT count as key uses!
    let prefixed_unnamed: Vec<AuditRecord> = [
        "[peer:node-b] unnamed_client_of_proxy_hard_canary_tripped",
        "shadow_unnamed_client_of_proxy_hard_canary_tripped",
        "allowlisted_unnamed_client_of_proxy_hard_canary_tripped",
        "[peer:node-b] shadow_unnamed_client_of_proxy_hard_canary_tripped",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, reason)| AuditRecord {
        timestamp_ms: t - 2 * MINUTE + i as u64,
        actor: ActorKey::Ip(ip(&format!("10.0.0.{}", i + 1))),
        actor_class: ActorClass::Unknown,
        containment: ContainmentState::Monitored,
        offense_count: 1,
        canary_id: Some(key_id),
        canary_kind: Some(CanaryKind::ApiKey),
        action: None,
        decision: "audit_only".to_owned(),
        shadow_mode: false,
        reason: reason.to_owned(),
    })
    .collect();

    assert!(
        planted_keys::uses(prefixed_unnamed.iter()).is_empty(),
        "prefixed unnamed_client_of_proxy_* reasons must be excluded from planted_keys::uses"
    );

    let mut extra = vec![remote_use];
    extra.extend(prefixed_unnamed);
    let report = build_forensic_report_with_extra_audits(
        &store,
        "fleet",
        &ReportOptions {
            config_path: None,
            sqlite_path: Some(db_path),
            actor_filter: None,
            format: ReportFormatArg::Json,
            since_hours: 24,
            limit: 1_000,
            output: None,
        },
        t,
        extra,
    )
    .expect("fleet report");
    assert_eq!(report.passed_keys.len(), 1, "cross-server key handover must appear in passed_keys: {:?}", report.passed_keys);
    assert_eq!(report.passed_keys[0].taken_by, ip("198.51.100.11"));
    assert_eq!(report.passed_keys[0].used_by, ip("203.0.113.22"));
    store.close().expect("close");
}

// --- CLI-11: run_peer_issue_cert verifies CA cert SPKI matches CA private key --------------

#[test]
fn cli11_peer_issue_cert_rejects_mismatched_ca_cert_and_key() {
    let dir = TempDir::new().expect("tempdir");
    let pki_a = dir.path().join("pki-a");
    let pki_b = dir.path().join("pki-b");
    for pki in [&pki_a, &pki_b] {
        run_peer_init_tls(&PeerInitTlsOptions {
            out_dir: pki.clone(),
            nodes: vec![PeerNodeSpec { name: "node-1".to_owned(), sans: vec!["127.0.0.1".to_owned()] }],
            days: 30,
            generate_secret: false,
            force: false,
        })
        .expect("init tls");
    }

    let out_dir = dir.path().join("issued");
    let err = run_peer_issue_cert(&PeerIssueCertOptions {
        ca_cert_path: pki_a.join("peer-ca.crt"),
        ca_key_path: pki_b.join("peer-ca.key"),
        name: "node-2".to_owned(),
        sans: vec!["127.0.0.1".to_owned()],
        out_dir: out_dir.clone(),
        days: 30,
        force: false,
    })
    .expect_err("mismatched CA cert and key must be rejected");
    assert!(
        err.to_string().to_ascii_lowercase().contains("match"),
        "expected mismatch error, got: {err}"
    );
    assert!(!out_dir.join("node-2.crt").exists());

    // Matching pair continues to succeed.
    run_peer_issue_cert(&PeerIssueCertOptions {
        ca_cert_path: pki_a.join("peer-ca.crt"),
        ca_key_path: pki_a.join("peer-ca.key"),
        name: "node-2".to_owned(),
        sans: vec!["127.0.0.1".to_owned()],
        out_dir,
        days: 30,
        force: false,
    })
    .expect("matching CA cert and key must succeed");
}

// --- CLI-12: check_cmd re-scans headers & query when outdated bait URI is filtered ---------

#[test]
fn cli12_check_cmd_rescan_headers_and_query_on_outdated_bait_uri() {
    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("haldir.toml");
    run_init(&cfg_path, &data_dir, false).expect("init");
    let raw = fs::read_to_string(&cfg_path).expect("read");
    let cfg = HaldirConfig::from_toml(&raw).expect("parse");

    // Load real node secret and plant an API key canary in SQLite.
    let (keyring, node_secret) = haldir_cli::load_keyring_for_config(&cfg).expect("keyring");
    let planted_api_key = "sk-haldir-live-audit-v0320-canary-999999";
    let store = SqliteStore::open(&data_dir.join("haldir.db")).expect("open");
    store
        .save_canary(&RegisteredCanary {
            id: CanaryId([0xab; 8]),
            kind: CanaryKind::ApiKey,
            token: planted_api_key.to_owned(),
            secret: None,
            scope: "api".to_owned(),
            revoked: false,
            created_at_ms: now_ms(),
        })
        .expect("save api key canary");
    store.close().expect("close");

    // Construct a real outdated bait URI using the v0.3.18 legacy prefix derivation.
    let old_prefixes = [
        "/assets/v2/manifest",
        "/api/v1/schema",
        "/static/chunks/ref",
        "/cdn/meta",
        "/res/v2/spec",
        "/media/meta",
    ];
    let choice = usize::from(blake3::keyed_hash(&node_secret, b"haldir-stealth-prefix-v1").as_bytes()[0]);
    let old_prefix = old_prefixes[choice % old_prefixes.len()];
    let engine = CanaryEngine::new(keyring, Vec::new());
    let sem_token = engine.mint_stateless(CanaryKind::SemanticNonce, CanaryId([0x55; 8]), DEFAULT_HTTP_ROUTE_SCOPE);
    let outdated_path = format!("{old_prefix}/{sem_token}");
    let current_prefix = derive_stealth_bait_prefix(&node_secret, cfg.http.bait_path_prefix.as_deref());
    assert!(is_outdated_bait(&node_secret, &current_prefix, &outdated_path));

    // Without credential: outdated bait URI is ignored -> allow.
    let plain = run_check_dry_run(&cfg_path, &cfg, &outdated_path, &[], None).expect("check plain");
    assert_eq!(plain.decision, "allow", "outdated bait URI alone must be ignored");

    // With live SemanticNonce in Cookie header: MUST be caught even on outdated bait URI!
    let live_sem_token = engine.mint_stateless(
        CanaryKind::SemanticNonce,
        CanaryId([0x66; 8]),
        haldir_core::DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    let with_cookie = run_check_dry_run(
        &cfg_path,
        &cfg,
        &outdated_path,
        &[format!("Cookie: session={live_sem_token}")],
        None,
    )
    .expect("check cookie");
    assert_ne!(
        with_cookie.decision, "allow",
        "live SemanticNonce in Cookie header must be caught on outdated bait URI: {with_cookie:?}"
    );
    assert!(
        with_cookie.matched.as_deref().unwrap_or("").contains("semantic_nonce"),
        "expected semantic_nonce match from cookie: {with_cookie:?}"
    );

    // With live SemanticNonce in query parameter: MUST also be caught on outdated bait URI!
    let with_sem_query = run_check_dry_run(
        &cfg_path,
        &cfg,
        &format!("{outdated_path}?ref={live_sem_token}"),
        &[],
        None,
    )
    .expect("check sem query");
    assert_ne!(
        with_sem_query.decision, "allow",
        "live SemanticNonce in query must be caught on outdated bait URI: {with_sem_query:?}"
    );

    // With planted API key in header: MUST still detect the planted API key!
    let with_hdr = run_check_dry_run(
        &cfg_path,
        &cfg,
        &outdated_path,
        &[format!("X-API-Key: {planted_api_key}")],
        None,
    )
    .expect("check header");
    assert_ne!(with_hdr.decision, "allow", "planted API key in header must be caught: {with_hdr:?}");
    assert!(
        with_hdr.matched.as_deref().unwrap_or("").contains("api_key"),
        "expected api_key match: {with_hdr:?}"
    );

    // With planted API key in query string: MUST still detect the planted API key!
    let with_query = run_check_dry_run(
        &cfg_path,
        &cfg,
        &format!("{outdated_path}?key={planted_api_key}"),
        &[],
        None,
    )
    .expect("check query");
    assert_ne!(with_query.decision, "allow", "planted API key in query must be caught: {with_query:?}");
    assert!(
        with_query.matched.as_deref().unwrap_or("").contains("api_key"),
        "expected api_key match: {with_query:?}"
    );
}

// --- TOP-3: allowlisted attacker in banned CIDR is not held and cannot lift the CIDR -------

#[tokio::test]
async fn top3_allowlisted_attacker_in_banned_network_is_not_held_in_story_or_unban() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    trip(now_ms() - MINUTE, "198.51.100.4", "allowlisted_decoy_probe")
        .on("/shop")
        .save(&store)
        .await;

    let mut state = live_state();
    load(&mut state, &store).await;
    state.apply_bans(vec![ban("drop_cidr", "198.51.100.0/24")], true);

    // Pressing `u` on Home row MUST NOT offer to lift the entire 198.51.100.0/24 CIDR ban!
    assert_eq!(press(&mut state, KeyCode::Char('u')), KeyOutcome::Continue);
    assert_eq!(state.question, None, "must not offer lifting covering CIDR ban for allowlisted address");

    // Opening Story MUST show `not banned` + `LAST` + allowlist note (NOT covering CIDR ban).
    open_story(&mut state, &store, KeyCode::Enter).await;
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("198.51.100.4 · not banned"), "{frame}");
    assert!(!frame.contains("its network 198.51.100.0/24 is banned"), "{frame}");
    assert!(frame.contains("LAST ") && frame.contains("on your allowlist"), "{frame}");
    assert!(!frame.contains("u lift the ban"), "{frame}");

    // Pressing `u` inside Story also refuses to lift the covering CIDR ban.
    assert_eq!(press(&mut state, KeyCode::Char('u')), KeyOutcome::Continue);
    assert_eq!(state.question, None);
    let _ = store.close_async().await;
}

// --- TOP-4: kernel_canary_tripped hook/rule/detect-only wording ----------------------------

#[test]
fn top4_kernel_canary_wording_distinguishes_hooks_and_detect_only_rules() {
    let mk = |reason: &str, action: EnforcementAction| {
        trip(1, "203.0.113.7", reason).doing(action).audit()
    };
    let iso = EnforcementAction::IsolateWorkload {
        cluster: "prod".to_owned(),
        namespace: "web".to_owned(),
        pod: "app-0".to_owned(),
        pod_ip: None,
    };
    let detect = |rule: &str| EnforcementAction::AuditOnly {
        reason: format!("kernel_policy_detected:{rule} prod/web/app-0"),
    };

    // File-open planted canary keeps "watched file" + Proof::Trap.
    let file_open = describe(
        &mk(
            "kernel_canary_tripped (rule=haldir-canary-sigkill hook=security_file_open binary=/usr/bin/cat pid=7 target=/etc/haldir-canary/aws_creds)",
            iso.clone(),
        ),
        None,
    );
    assert_eq!((file_open.short.as_str(), &file_open.proof), ("watched file", &Proof::Trap));

    // security_bprm_check, tcp_connect, sys_ptrace, sys_setuid, sys_memfd_create -> Proof::Pattern.
    let cases = [
        (
            "kernel_canary_tripped (rule=haldir-anti-rce-enforce hook=security_bprm_check binary=/usr/sbin/php-fpm pid=9 target=/bin/sh)",
            iso.clone(),
            "program",
        ),
        (
            "kernel_canary_tripped (rule=haldir-anti-rce hook=tcp_connect binary=/usr/bin/python3 pid=9 target=198.51.100.99)",
            detect("haldir-anti-rce"),
            "connection",
        ),
        (
            "kernel_canary_tripped (rule=haldir-anti-privesc hook=__x64_sys_ptrace binary=/tmp/x pid=10)",
            detect("haldir-anti-privesc"),
            "ptrace",
        ),
        (
            "kernel_canary_tripped (rule=haldir-anti-privesc hook=__x64_sys_setuid binary=/tmp/x pid=10)",
            detect("haldir-anti-privesc"),
            "privilege",
        ),
        (
            "kernel_canary_tripped (rule=haldir-anti-rce hook=sys_memfd_create binary=/usr/sbin/php-fpm pid=11)",
            detect("haldir-anti-rce"),
            "memfd",
        ),
        (
            "kernel_canary_tripped (repeated=9 window_secs=60 last: rule=haldir-anti-rce hook=security_bprm_check binary=/usr/sbin/php-fpm pid=9)",
            detect("haldir-anti-rce"),
            "program",
        ),
    ];
    for (reason, action, needle) in cases {
        let said = describe(&mk(reason, action), None);
        assert_eq!(said.proof, Proof::Pattern, "{reason}: {said:?}");
        assert_ne!(said.short, "watched file", "{reason}: {said:?}");
        assert!(!said.short.contains('_') && !said.sentence.contains('_'), "{reason}: {said:?}");
        assert!(
            said.sentence.to_ascii_lowercase().contains(needle),
            "{reason} missing `{needle}`: {said:?}"
        );
    }

    // Detect-only rule even without hook= -> Proof::Pattern and mentions nothing blocked.
    let detect_no_hook = describe(
        &mk("kernel_canary_tripped (rule=haldir-anti-rce binary=/bin/sh pid=42)", detect("haldir-anti-rce")),
        None,
    );
    assert_eq!(detect_no_hook.proof, Proof::Pattern);
    assert_ne!(detect_no_hook.short, "watched file");
}

// --- TOP-5: ALL BANS hides expired bans and excludes them from counts ----------------------

#[test]
fn top5_all_bans_filters_expired_rows_and_counts() {
    let mut state = live_state();
    let now = state.now_ms;
    let active = ban("drop_ip", "203.0.113.10");
    let mut expired = ban("drop_ip", "203.0.113.11");
    expired.expires_at_ms = now - 5_000;
    let mut expired_allow = ban("drop_ip", "203.0.113.12");
    expired_allow.expires_at_ms = now - 1_000;
    expired_allow.allowlisted = true;

    state.apply_bans(vec![active, expired, expired_allow], true);
    assert_eq!(state.shown_bans().len(), 1);
    press(&mut state, KeyCode::Char('b'));
    let frame = shown(&mut state);
    assert!(frame.contains("1 in force"), "{frame}");
    assert!(!frame.contains("203.0.113.11") && !frame.contains("203.0.113.12"), "{frame}");
    assert!(!frame.contains("0 s left") && !frame.contains("overruled by your allowlist"), "{frame}");

    // When all bans are expired, ALL BANS says "Nobody is banned." (not search empty state).
    let mut all_expired = ban("drop_ip", "203.0.113.99");
    all_expired.expires_at_ms = now - 10;
    state.apply_bans(vec![all_expired], true);
    let empty_frame = shown(&mut state);
    assert!(empty_frame.contains("Nobody is banned."), "{empty_frame}");
}

// --- TOP-6: IP unban prompt warns when active covering CIDR keeps address blocked ----------

#[test]
fn top6_unban_ip_prompt_does_not_claim_at_once_when_covering_cidr_ban_active() {
    let mut state = live_state();
    state.apply_bans(
        vec![ban("drop_ip", "198.51.100.7"), ban("drop_cidr", "198.51.100.0/24")],
        true,
    );
    press(&mut state, KeyCode::Char('b'));
    press(&mut state, KeyCode::Char('u'));
    let frame = flowing(&shown(&mut state));
    assert!(frame.contains("Lift the ban on 198.51.100.7?"), "{frame}");
    assert!(!frame.contains("at once"), "must not claim access resumes at once: {frame}");
    assert!(
        frame.contains("198.51.100.0/24") && frame.contains("blocked") && frame.contains("press b"),
        "must warn CIDR keeps address blocked and mention press b: {frame}"
    );
}

// --- TOP-8: HTTP client rejects truncated Content-Length and truncated chunked bodies ------

async fn serve_raw_once(raw: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(raw).await;
            let _ = sock.shutdown().await;
        }
    });
    addr
}

#[tokio::test]
async fn top8_http_client_rejects_truncated_content_length_and_chunked_bodies() {
    let trunc_cl = serve_raw_once(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"bans\":[]}").await;
    assert!(
        poll_live_bans(&format!("http://{trunc_cl}"), now_ms()).await.is_err(),
        "truncated Content-Length response must return Err"
    );

    let trunc_chunk = serve_raw_once(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n{\"bans\":[]}\r\n",
    )
    .await;
    assert!(
        poll_live_bans(&format!("http://{trunc_chunk}"), now_ms()).await.is_err(),
        "chunked response missing terminating 0 chunk must return Err"
    );

    let valid_chunk = serve_raw_once(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n{\"bans\":[]}\r\n0\r\n\r\n",
    )
    .await;
    let bans = poll_live_bans(&format!("http://{valid_chunk}"), now_ms())
        .await
        .expect("complete chunked response must succeed");
    assert!(bans.is_empty());
}

// --- TOP-9: haldir top --once reconciles mode_label with live haldir_shadow_mode -----------

#[tokio::test]
async fn top9_plain_once_reconciles_mode_label_with_live_shadow_mode_metric() {
    for (cfg_shadow, metric_val, expected_mode) in [
        (false, 1, "MODE: inline (shadow)  |"),
        (true, 0, "MODE: inline  |"),
        (true, 1, "MODE: inline (shadow)  |"),
    ] {
        let body = format!("haldir_runtime_up 1\nhaldir_shadow_mode {metric_val}\n");
        let app = Router::new().route("/metrics", get(move || async move { body }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("haldir.toml");
        fs::write(
            &cfg_path,
            format!(
                "mode = \"inline\"\nshadow_mode = {cfg_shadow}\n[http]\nadmin_listen_addr = \"{addr}\"\n[storage]\nsqlite_path = \"{}\"\n",
                dir.path().join("haldir.db").display()
            ),
        )
        .expect("write cfg");

        let bin = env!("CARGO_BIN_EXE_haldir");
        let cfg_arg = cfg_path.clone();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .env("NO_COLOR", "1")
                .args(["top", "--config"])
                .arg(&cfg_arg)
                .arg("--once")
                .output()
                .expect("haldir top --once")
        })
        .await
        .expect("join");
        srv.abort();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_mode),
            "cfg_shadow={cfg_shadow}, metric={metric_val}: expected `{expected_mode}` in:\n{stdout}"
        );
    }
}

#[test]
fn check_dry_run_preserves_hash_fragments_like_forward_auth() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let mut cfg = HaldirConfig { shadow_mode: false, ..HaldirConfig::default() };
    cfg.http.exploit_traps = true;
    cfg.waf.enabled = true;
    cfg.waf.mode = haldir_core::WafMode::Block;
    cfg.storage.sqlite_path = dir.path().join("haldir.db").display().to_string();

    let out_frag_waf = haldir_cli::run_check_dry_run(
        &cfg_path,
        &cfg,
        "/search#?q=' UNION SELECT password FROM users--",
        &[],
        None,
    )
    .expect("check frag waf");
    assert_eq!(out_frag_waf.decision, "block", "fragment query SQLi must be caught: {out_frag_waf:?}");

    let out_abs_frag = haldir_cli::run_check_dry_run(
        &cfg_path,
        &cfg,
        "http://shop.test/page#/../../.env",
        &[],
        None,
    )
    .expect("check abs frag");
    assert_ne!(out_abs_frag.decision, "allow", "absolute-URI fragment traversal must be caught: {out_abs_frag:?}");
}
