use std::net::IpAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use haldir_cli::load_keyring_for_config;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand, HaldirConfig, normalize_path,
};
use haldir_enforce::{HEADER_SIGNATURE_256, verify_hmac_sha256_header};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn init_profile_workspace(profile: &str) -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("data");
    let bin = env!("CARGO_BIN_EXE_haldir");
    let out = Command::new(bin)
        .args(["init", "--profile", profile, "--output"])
        .arg(&cfg_path)
        .args(["--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("run haldir init");
    assert!(
        out.status.success(),
        "haldir init --profile {profile} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (dir, cfg_path, data_dir)
}

#[test]
fn test_canary_list_shows_active_and_revoked_without_leaking_secrets() {
    let (_dir, cfg_path, data_dir) = init_profile_workspace("wordpress");
    let bin = env!("CARGO_BIN_EXE_haldir");

    let store = SqliteStore::open(&data_dir.join("haldir.db")).expect("open sqlite");
    let raw_canaries = store.list_all_canaries().expect("list canaries");
    let aws_secret = raw_canaries
        .iter()
        .find_map(|c| c.secret.clone())
        .expect("wordpress profile seeds AWS secret");
    let _ = store.close();

    let first_list = Command::new(bin)
        .args(["canary", "list", "--config"])
        .arg(&cfg_path)
        .arg("--json")
        .output()
        .expect("canary list --json");
    assert!(
        first_list.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first_list.stderr)
    );
    let rows: Vec<Value> = serde_json::from_slice(&first_list.stdout).expect("valid canary json");
    assert_eq!(rows.len(), 12, "wordpress profile should seed 12 canaries");
    let revoke_id = rows[0]["id_hex"].as_str().expect("id_hex");

    let rev = Command::new(bin)
        .args(["canary", "revoke", "--id", revoke_id, "--config"])
        .arg(&cfg_path)
        .output()
        .expect("canary revoke");
    assert!(rev.status.success());

    let second_list = Command::new(bin)
        .args(["canary", "list", "--config"])
        .arg(&cfg_path)
        .arg("--json")
        .output()
        .expect("canary list after revoke");
    assert!(second_list.status.success());
    let stdout_json = String::from_utf8_lossy(&second_list.stdout);
    assert!(!stdout_json.contains(&aws_secret), "raw AWS secret leaked into JSON!");
    let rows_after: Vec<Value> = serde_json::from_str(&stdout_json).expect("valid json");
    assert_eq!(rows_after.iter().filter(|r| r["status"] == "active").count(), 11);
    assert_eq!(rows_after.iter().filter(|r| r["status"] == "revoked").count(), 1);

    let table_out = Command::new(bin)
        .args(["canary", "list", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("canary list table");
    assert!(table_out.status.success());
    let table = String::from_utf8_lossy(&table_out.stdout);
    assert!(table.contains("ID") && table.contains("revoked") && table.contains("active"));
    assert!(!table.contains(&aws_secret), "raw AWS secret leaked into table!");
}

#[test]
fn test_check_dry_run_evaluates_allowlist_canonical_canary_exploit_and_benign() {
    let (_dir, cfg_path, _data_dir) = init_profile_workspace("wordpress");
    let raw_cfg = std::fs::read_to_string(&cfg_path).expect("read config");
    let updated_cfg = raw_cfg.replace(
        "allowlist_cidrs = []",
        "allowlist_cidrs = [\"10.20.0.0/16\"]",
    );
    std::fs::write(&cfg_path, updated_cfg).expect("write allowlist config");

    let bin = env!("CARGO_BIN_EXE_haldir");
    let run_check = |args: &[&str]| -> Value {
        let out = Command::new(bin)
            .arg("check")
            .arg("--config")
            .arg(&cfg_path)
            .args(args)
            .arg("--json")
            .output()
            .expect("run haldir check");
        assert!(
            out.status.success(),
            "haldir check {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid check json")
    };

    let benign = run_check(&["--uri", "/blog/hello-world"]);
    assert_eq!(benign["decision"], "allow");

    let allowlisted = run_check(&["--uri", "/.env", "--ip", "10.20.1.5"]);
    assert_eq!(allowlisted["decision"], "allowlisted");
    assert_eq!(allowlisted["allowlisted"], true);

    let null_byte = run_check(&["--uri", "/%00/"]);
    assert_eq!(null_byte["decision"], "bad_request");

    let wp_decoy = run_check(&["--uri", "/wp-config.php~"]);
    assert_eq!(wp_decoy["decision"], "block");

    let encoded_trav = run_check(&["--uri", "/%252e%252e/.git/config"]);
    assert_eq!(encoded_trav["decision"], "block");
    assert_eq!(encoded_trav["normalized_path"], "/.git/config");

    let ssrf = run_check(&[
        "--uri",
        "/search?url=http://169.254.169.254/latest/meta-data/",
    ]);
    assert_eq!(ssrf["decision"], "tarpit");
    assert_eq!(ssrf["matched"], "exploit_trap:ssrf_cloud_metadata");

    let jndi_hdr = run_check(&[
        "--uri",
        "/ok",
        "--header",
        "User-Agent: ${jndi:ldap://192.0.2.1/a}",
    ]);
    assert_eq!(jndi_hdr["decision"], "tarpit");
    assert_eq!(jndi_hdr["matched"], "exploit_trap:log4shell_jndi");
}

#[test]
fn test_emit_wp_plugin_mints_verifiable_stateless_semantic_token() {
    let (dir, cfg_path, _data_dir) = init_profile_workspace("wordpress");
    let bin = env!("CARGO_BIN_EXE_haldir");
    let out_php = dir.path().join("mu-plugins/haldir-canary-comment.php");

    let file_res = Command::new(bin)
        .args(["emit-wp-plugin", "--config"])
        .arg(&cfg_path)
        .args(["--output"])
        .arg(&out_php)
        .output()
        .expect("emit-wp-plugin --output");
    assert!(
        file_res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&file_res.stderr)
    );
    let written = std::fs::read_to_string(&out_php).expect("read generated php");

    let stdout_res = Command::new(bin)
        .args(["emit-wp-plugin", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("emit-wp-plugin stdout");
    assert!(stdout_res.status.success());
    let streamed = String::from_utf8_lossy(&stdout_res.stdout);
    assert_eq!(written, streamed, "file output and stdout must match deterministically");

    for expected in [
        "if ( ! defined( 'ABSPATH' ) )",
        "is_admin()",
        "wp_doing_ajax()",
        "is_feed()",
        "is_robots()",
        "'wp_footer'",
        "'send_headers'",
        "X-Api-Schema-Ref: /_internal/audit/",
        "<!-- build-ref:",
    ] {
        assert!(written.contains(expected), "PHP plugin missing `{expected}`");
    }

    let marker = "<!-- build-ref:";
    let start = written.find(marker).expect("build-ref marker") + marker.len();
    let tail = &written[start..];
    let end = tail.find(' ').expect("token end");
    let token = &tail[..end];
    assert_eq!(token.len(), 34, "stateless semantic token must be 34 base64url chars");

    // Verify token verifies in CanaryEngine AND triggers `tarpit` in `haldir check`.
    let cfg = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_path).expect("cfg"))
        .expect("parse cfg");
    let (keyring, _) = load_keyring_for_config(&cfg).expect("load keyring");
    let engine = CanaryEngine::new(keyring, Vec::new());
    let audit_uri = format!("/_internal/audit/{token}");
    let canon = normalize_path(&audit_uri).expect("normalize audit path");
    let matched = engine
        .scan_http_headers_and_uri(&canon, None, &[])
        .expect("token must verify in CanaryEngine");
    assert_eq!(matched.kind, CanaryKind::SemanticNonce);

    let check_out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .args(["--uri", &audit_uri, "--json"])
        .output()
        .expect("check emitted audit uri");
    assert!(check_out.status.success());
    let parsed: Value = serde_json::from_slice(&check_out.stdout).expect("check json");
    assert_eq!(parsed["decision"], "tarpit");
}

#[tokio::test]
async fn test_bans_list_unban_dead_letters_and_live_admin_http() {
    let (_dir, cfg_path, data_dir) = init_profile_workspace("default");
    let db_path = data_dir.join("haldir.db");
    let attacker: IpAddr = "203.0.113.77".parse().expect("ip");
    let dead_ip: IpAddr = "198.51.100.99".parse().expect("dead ip");
    let ts = now_ms();

    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let cid = CanaryId([0x12; 8]);
    let drop_action = EnforcementAction::DropIp {
        ip: attacker,
        ttl_secs: 3600,
    };
    let drop_cmd = EnforcementCommand::new(drop_action.clone(), Some(cid), 1, ts, 3600);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(attacker),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [0x11; 32],
                source: "path".to_owned(),
                action: drop_action.clone(),
                shadow_mode: false,
            },
            &[drop_cmd],
            &AuditRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(attacker),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(drop_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "route_canary".to_owned(),
            },
        )
        .expect("record active ban");
    for row in store.claim_pending_outbox(ts, 10).expect("claim") {
        store.ack_outbox(row.id).expect("ack");
    }

    let dead_action = EnforcementAction::DropIp {
        ip: dead_ip,
        ttl_secs: 600,
    };
    let dead_cmd = EnforcementCommand::new(dead_action.clone(), Some(cid), 2, ts, 600);
    store
        .record_trip_and_enqueue_atomic(
            &CanaryTripRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(dead_ip),
                canary_id: cid,
                kind: CanaryKind::Route,
                token_hash: [0x22; 32],
                source: "path".to_owned(),
                action: dead_action.clone(),
                shadow_mode: false,
            },
            &[dead_cmd],
            &AuditRecord {
                timestamp_ms: ts,
                actor: ActorKey::Ip(dead_ip),
                actor_class: ActorClass::Scanner,
                containment: ContainmentState::Blocked,
                offense_count: 1,
                canary_id: Some(cid),
                canary_kind: Some(CanaryKind::Route),
                action: Some(dead_action),
                decision: "deny_blocked".to_owned(),
                shadow_mode: false,
                reason: "dead_letter_seed".to_owned(),
            },
        )
        .expect("record dead-letter candidate");
    for row in store.claim_pending_outbox(ts, 10).expect("claim dead") {
        store
            .nack_outbox(row.id, ts + 1_000, 1, "simulated downstream 503")
            .expect("promote to dead_letter");
    }
    let _ = store.close();

    // Point admin_listen_addr at an unused loopback port to test offline SQLite fallback first.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);
    let raw_cfg = std::fs::read_to_string(&cfg_path).expect("read cfg");
    let offline_cfg = raw_cfg.replace(
        "admin_listen_addr = \"127.0.0.1:9090\"",
        &format!("admin_listen_addr = \"{closed_addr}\""),
    );
    std::fs::write(&cfg_path, &offline_cfg).expect("write offline cfg");

    let bin = env!("CARGO_BIN_EXE_haldir");
    let cfg_for_list = cfg_path.clone();
    let list_sqlite = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["bans", "list", "--config"])
            .arg(&cfg_for_list)
            .arg("--json")
            .output()
            .expect("bans list offline")
    })
    .await
    .expect("join");
    assert!(list_sqlite.status.success());
    let parsed_list: Value = serde_json::from_slice(&list_sqlite.stdout).expect("bans list json");
    assert_eq!(parsed_list["source"], "sqlite");
    assert_eq!(parsed_list["count"], 1);
    assert_eq!(parsed_list["bans"][0]["target"], "203.0.113.77");

    // Dead-letters list & requeue.
    let cfg_dl = cfg_path.clone();
    let dl_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["bans", "dead-letters", "--config"])
            .arg(&cfg_dl)
            .arg("--json")
            .output()
            .expect("dead-letters")
    })
    .await
    .expect("join");
    assert!(dl_out.status.success());
    let dl_rows: Vec<Value> = serde_json::from_slice(&dl_out.stdout).expect("dl json");
    assert_eq!(dl_rows.len(), 1);
    assert_eq!(dl_rows[0]["last_error"], "simulated downstream 503");

    let cfg_req = cfg_path.clone();
    let req_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["bans", "requeue-dead-letters", "--config"])
            .arg(&cfg_req)
            .output()
            .expect("requeue-dead-letters")
    })
    .await
    .expect("join");
    assert!(req_out.status.success());
    assert!(String::from_utf8_lossy(&req_out.stdout).contains("requeued 1"));

    // Now start a real loopback admin listener verifying HMAC-signed POST /_haldir/admin/unban.
    let secret = b"haldir-day2-test-ingest-secret";
    let unbanned_ips: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let unbanned_srv = Arc::clone(&unbanned_ips);
    let app = Router::new()
        .route(
            "/_haldir/admin/bans",
            get(|| async {
                axum::Json(json!({
                    "count": 1,
                    "bans": [{
                        "kind": "ip",
                        "target": "203.0.113.77",
                        "verdict": "drop",
                        "expires_at_ms": 9_999_999_999_999u64
                    }]
                }))
            }),
        )
        .route(
            "/_haldir/admin/unban",
            post(move |headers: HeaderMap, body: Bytes| {
                let unbanned = Arc::clone(&unbanned_srv);
                async move {
                    let sig = headers
                        .get(HEADER_SIGNATURE_256)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if !verify_hmac_sha256_header(secret, &body, sig) {
                        return (StatusCode::UNAUTHORIZED, "bad signature").into_response();
                    }
                    let req: Value = serde_json::from_slice(&body).expect("unban body");
                    let ip = req["ip"].as_str().expect("ip").to_owned();
                    unbanned.lock().unwrap_or_else(|e| e.into_inner()).push(ip.clone());
                    axum::Json(json!({
                        "status": "unbanned",
                        "ip": ip,
                        "memory_removed": 1,
                        "storage_removed": 0
                    }))
                    .into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind admin");
    let admin_addr = listener.local_addr().expect("admin addr");
    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });

    let live_cfg = raw_cfg.replace(
        "admin_listen_addr = \"127.0.0.1:9090\"",
        &format!("admin_listen_addr = \"{admin_addr}\""),
    );
    std::fs::write(&cfg_path, live_cfg).expect("write live cfg");

    let cfg_live_list = cfg_path.clone();
    let live_list_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(["bans", "list", "--config"])
            .arg(&cfg_live_list)
            .arg("--json")
            .output()
            .expect("live bans list")
    })
    .await
    .expect("join");
    assert!(live_list_out.status.success());
    let live_json: Value = serde_json::from_slice(&live_list_out.stdout).expect("live json");
    assert_eq!(live_json["source"], "live_daemon");
    assert_eq!(live_json["count"], 1);

    let cfg_unban = cfg_path.clone();
    let unban_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("HALDIR_INGEST_SECRET", "haldir-day2-test-ingest-secret")
            .args(["unban", "203.0.113.77", "--config"])
            .arg(&cfg_unban)
            .arg("--json")
            .output()
            .expect("haldir unban")
    })
    .await
    .expect("join");
    assert!(
        unban_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&unban_out.stderr)
    );
    let unban_json: Value = serde_json::from_slice(&unban_out.stdout).expect("unban json");
    assert_eq!(unban_json["status"], "unbanned");
    assert_eq!(unban_json["memory_removed"], 1);
    assert_eq!(unban_json["storage_removed"], 1);
    assert_eq!(unban_json["live_daemon_notified"], true);
    assert_eq!(
        *unbanned_ips.lock().unwrap_or_else(|e| e.into_inner()),
        vec!["203.0.113.77".to_owned()]
    );

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn test_alert_command_resolves_env_url_and_auth_header_against_loopback_sink() {
    let (_dir, cfg_path, _data_dir) = init_profile_workspace("default");
    let received_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let auth_srv = Arc::clone(&received_auth);

    let app = Router::new().route(
        "/alert",
        post(move |headers: HeaderMap, _body: Bytes| {
            let slot = Arc::clone(&auth_srv);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = auth;
                StatusCode::ACCEPTED
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind alert sink");
    let addr = listener.local_addr().expect("alert addr");
    let (tx, mut rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });

    let raw_cfg = std::fs::read_to_string(&cfg_path).expect("read cfg");
    let alert_cfg = raw_cfg.replace(
        "ebpf_enabled = false",
        "ebpf_enabled = false\nalert_webhook_url_env = \"HALDIR_TEST_ALERT_URL\"\nalert_auth_header_env = \"HALDIR_TEST_ALERT_AUTH\"\nalert_format = \"ocsf\"",
    );
    std::fs::write(&cfg_path, alert_cfg).expect("write alert cfg");

    let bin = env!("CARGO_BIN_EXE_haldir");
    let url = format!("http://{addr}/alert");
    let cfg_clone = cfg_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("HALDIR_TEST_ALERT_URL", &url)
            .env("HALDIR_TEST_ALERT_AUTH", "Splunk test-token-42")
            .args(["test-alert", "--config"])
            .arg(&cfg_clone)
            .output()
            .expect("run haldir test-alert")
    })
    .await
    .expect("join");
    let _ = tx.send(true);
    let _ = srv.await;

    assert!(
        out.status.success(),
        "test-alert failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("HTTP 202"), "unexpected stdout: {stdout}");
    assert_eq!(
        received_auth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref(),
        Some("Splunk test-token-42")
    );
}

#[test]
fn test_emit_bait_supports_all_thirteen_backend_stacks_with_verifiable_token() {
    let (_dir, cfg_path, _data_dir) = init_profile_workspace("api");
    let cfg = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_path).expect("cfg"))
        .expect("parse cfg");
    let token = haldir_cli::derive_wp_semantic_token(&cfg_path, &cfg).expect("derive token");
    let expected_audit = format!("/_internal/audit/{token}");

    let bin = env!("CARGO_BIN_EXE_haldir");
    for fmt in [
        "html",
        "nginx",
        "caddy",
        "wordpress",
        "laravel",
        "express",
        "nextjs",
        "fastapi",
        "django",
        "go",
        "spring",
        "aspnet",
        "rails",
    ] {
        let out = Command::new(bin)
            .args(["emit-bait", "--format", fmt, "--config"])
            .arg(&cfg_path)
            .output()
            .expect("run emit-bait");
        assert!(
            out.status.success(),
            "emit-bait --format {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&expected_audit),
            "emit-bait --format {fmt} missing verifiable audit path {expected_audit}: {text}"
        );
    }
}
