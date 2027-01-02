use std::net::IpAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use haldir_cli::{
    BaitFormat, load_keyring_for_config, render_bait_snippet, render_wp_mu_plugin,
};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryEngine, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand, HaldirConfig,
    derive_stealth_bait_prefix, format_stealth_bait_path, format_stealth_html_comment,
    format_stealth_link_header, normalize_path, stealth_anchor_label,
};
use haldir_enforce::{HEADER_SIGNATURE_256, HEADER_TIMESTAMP, compute_v2_hmac_header};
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
    assert_eq!(rows.len(), 11, "wordpress profile should seed 11 canaries");
    assert!(
        !raw_canaries
            .iter()
            .any(|c| c.kind == CanaryKind::Route && c.token == "/xmlrpc.php"),
        "wordpress profile must not seed /xmlrpc.php canary by default"
    );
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
    assert_eq!(rows_after.iter().filter(|r| r["status"] == "active").count(), 10);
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

    let deep_dotenv = run_check(&["--uri", "/api/.env"]);
    assert_eq!(deep_dotenv["decision"], "tarpit");
    assert_eq!(deep_dotenv["matched"], "exploit_trap:secret_file_probe");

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

    let cfg = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_path).expect("cfg"))
        .expect("parse cfg");
    let (keyring, node_secret) = load_keyring_for_config(&cfg).expect("load keyring");
    let token = haldir_cli::derive_wp_semantic_token(&cfg_path, &cfg).expect("derive token");
    assert_eq!(token.len(), 34, "stateless semantic token must be 34 base64url chars");
    let prefix = derive_stealth_bait_prefix(&node_secret, cfg.http.bait_path_prefix.as_deref());
    let stealth_uri = format_stealth_bait_path(&prefix, &token);
    let expected_link = format!("header( 'Link: {}', false );", format_stealth_link_header(haldir_core::stealth_link_rel(&node_secret), &stealth_uri));
    let expected_comment = format_stealth_html_comment(&node_secret, &token, &stealth_uri);

    for expected in [
        "if ( ! defined( 'ABSPATH' ) )",
        "is_admin()",
        "wp_doing_ajax()",
        "is_feed()",
        "is_robots()",
        "'wp_footer'",
        "'send_headers'",
        expected_link.as_str(),
        expected_comment.as_str(),
    ] {
        assert!(written.contains(expected), "PHP plugin missing `{expected}`:\n{written}");
    }
    for forbidden in [
        "X-Api-Schema-Ref",
        "/_internal/audit/",
        "Automated audit",
        "build-ref:",
    ] {
        assert!(
            !written.contains(forbidden),
            "PHP plugin leaked forbidden fingerprint `{forbidden}`:\n{written}"
        );
    }

    // Backward-compatible default renderer uses neutral /assets/v2/manifest prefix + RFC 8288 Link.
    let default_wp = render_wp_mu_plugin("tok_default");
    assert!(default_wp.contains("header( 'Link: </assets/v2/manifest/tok_default>; rel=\"describedby\"', false );"));
    assert!(default_wp.contains("<!-- v:tok_default ref:/assets/v2/manifest/tok_default -->"));
    assert!(!default_wp.contains("X-Api-Schema-Ref") && !default_wp.contains("/_internal/audit/"));

    // Verify token verifies in CanaryEngine AND triggers `tarpit` in `haldir check`.
    let engine = CanaryEngine::new(keyring, Vec::new());
    let canon = normalize_path(&stealth_uri).expect("normalize stealth path");
    let matched = engine
        .scan_http_headers_and_uri(&canon, None, &[])
        .expect("token must verify in CanaryEngine");
    assert_eq!(matched.kind, CanaryKind::SemanticNonce);

    let check_out = Command::new(bin)
        .args(["check", "--config"])
        .arg(&cfg_path)
        .args(["--uri", &stealth_uri, "--json"])
        .output()
        .expect("check emitted stealth uri");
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
    assert_eq!(parsed_list["count"], 2);
    let listed_targets: Vec<&str> = parsed_list["bans"]
        .as_array()
        .expect("bans array")
        .iter()
        .filter_map(|b| b["target"].as_str())
        .collect();
    assert!(listed_targets.contains(&"203.0.113.77"));
    assert!(listed_targets.contains(&dead_ip.to_string().as_str()));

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
                    let ts = headers
                        .get(HEADER_TIMESTAMP)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let sig = headers
                        .get(HEADER_SIGNATURE_256)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let valid = match ts {
                        Some(ts) => compute_v2_hmac_header(secret, ts, "POST", "/_haldir/admin/unban", &body)
                            .is_ok_and(|expected| sig == expected),
                        None => false,
                    };
                    if !valid {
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
    let (_, node_secret) = load_keyring_for_config(&cfg).expect("load keyring");
    let token = haldir_cli::derive_wp_semantic_token(&cfg_path, &cfg).expect("derive token");
    let prefix = derive_stealth_bait_prefix(&node_secret, cfg.http.bait_path_prefix.as_deref());
    let expected_path = format_stealth_bait_path(&prefix, &token);
    let expected_comment = format_stealth_html_comment(&node_secret, &token, &expected_path);
    let expected_anchor = stealth_anchor_label(&node_secret);
    let rel = haldir_core::stealth_link_rel(&node_secret);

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
            text.contains(&expected_path),
            "emit-bait --format {fmt} missing verifiable stealth path {expected_path}: {text}"
        );
        assert!(
            text.contains(&expected_comment),
            "emit-bait --format {fmt} missing neutral comment {expected_comment}: {text}"
        );
        assert!(
            text.contains(rel),
            "emit-bait --format {fmt} missing the relation of the node, {rel}: {text}"
        );
        if fmt == "html" {
            assert!(
                text.contains(&format!("<link rel=\"{rel}\"")) && text.contains(expected_anchor)
                    && text.contains(haldir_core::stealth_hidden_style(&node_secret)),
                "emit-bait --format html missing the link, the anchor label or the style of the node: {text}"
            );
        } else {
            assert!(
                text.contains("Link"),
                "emit-bait --format {fmt} missing RFC 8288 Link header: {text}"
            );
        }
        for forbidden in [
            "X-Api-Schema-Ref",
            "/_internal/audit/",
            "Automated audit",
            "build-ref:",
            "internal diagnostics",
        ] {
            assert!(
                !text.contains(forbidden),
                "emit-bait --format {fmt} leaked forbidden fingerprint `{forbidden}`:\n{text}"
            );
        }
    }

    // Python blocks are defined by their indentation, and the body must not outgrow its length header.
    let django = render_bait_snippet(BaitFormat::Django, "tok");
    for line in [
        "\nclass HaldirBaitMiddleware:\n    def __init__(self, get_response):\n        self.get_response",
        "\n    def __call__(self, request):\n        response = self.get_response(request)\n",
        "not response.streaming:\n            response.content = response.content.replace(b'</body>', b'\\n<!-- v:tok ",
        "\n            if response.has_header('Content-Length'):\n                response.headers['Content-Length'] = str(len(response.content))\n        return response\n",
    ] {
        assert!(django.contains(line), "django middleware lacks {line:?}:\n{django}");
    }
    let fastapi = render_bait_snippet(BaitFormat::Fastapi, "tok");
    assert!(
        fastapi.contains("(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n        response = await")
            && fastapi.contains("\n        return response\n# Optional"),
        "fastapi middleware is not valid Python:\n{fastapi}"
    );
    // Express sets the type inside `res.send`, after the middleware looked at it; plain Connect has
    // no `res.send` at all.
    let express = render_bait_snippet(BaitFormat::Express, "tok");
    assert!(
        express.contains("res.getHeader('content-type') || (typeof body === 'string' ? 'text/html' : '')")
            && express.contains("if (typeof res.send !== 'function') return next();"),
        "{express}"
    );

    // Verify `emit-bait --format robots` outputs only the Disallow prefix (never the secret token).
    let robots_out = Command::new(bin)
        .args(["emit-bait", "--format", "robots", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run emit-bait robots");
    assert!(robots_out.status.success(), "{}", String::from_utf8_lossy(&robots_out.stderr));
    let robots_text = String::from_utf8_lossy(&robots_out.stdout);
    assert!(
        robots_text.contains(&format!("Disallow: {prefix}/")),
        "emit-bait --format robots missing Disallow prefix `{prefix}/`:\n{robots_text}"
    );
    assert!(
        !robots_text.contains(&token),
        "emit-bait --format robots must never leak the exact canary token:\n{robots_text}"
    );

    // Backward-compatible render_bait_snippet uses neutral default prefix + RFC 8288 Link.
    for fmt in BaitFormat::ALL {
        let default_snip = render_bait_snippet(fmt, "tok_compat");
        if fmt == BaitFormat::Robots {
            assert!(default_snip.contains("Disallow: /assets/v2/manifest/"));
            assert!(!default_snip.contains("tok_compat"));
        } else if fmt == BaitFormat::Beacon {
            assert!(default_snip.contains("/_haldir/b/b.js"));
            assert!(default_snip.contains("data-haldir-hp=\"1\""));
            assert!(!default_snip.contains("tok_compat"));
        } else {
            assert!(default_snip.contains("/assets/v2/manifest/tok_compat"));
            assert!(default_snip.contains("describedby"));
        }
        assert!(!default_snip.contains("X-Api-Schema-Ref"));
        assert!(!default_snip.contains("/_internal/audit/"));
        assert!(!default_snip.contains("Automated audit"));
        assert!(!default_snip.contains("build-ref:"));
    }
}

/// nginx inherits `proxy_set_header` and `add_header` only into blocks that have none of their own,
/// and the snippet has both.
#[test]
fn nginx_bait_snippet_says_where_it_belongs_and_what_it_switches_off() {
    let text = haldir_cli::render_bait_snippet(haldir_cli::BaitFormat::Nginx, "AQAAAAAAAAAAAAAAAAAAAAAA");
    let intro: String = text.lines().take_while(|line| line.starts_with('#')).collect::<Vec<_>>().join(" ");
    for part in ["`location`", "`proxy_pass`", "`proxy_set_header`", "`add_header`", "repeat"] {
        assert!(intro.contains(part), "missing {part}: {intro}");
    }
    assert!(!intro.contains("server/location"), "in a `server` block it silently does nothing: {intro}");
    assert!(!text.contains("sub_filter_types text/html"), "nginx warns about its own default: {text}");
}

#[test]
fn test_canary_plant_writes_secure_decoys_persists_sqlite_and_emits_tetragon_policy() {
    use haldir_cli::{CliError, plant_canaries};
    use russh::keys::{HashAlg, PublicKey};

    let (dir, cfg_path, data_dir) = init_profile_workspace("default");
    let cfg = HaldirConfig::from_toml(&std::fs::read_to_string(&cfg_path).expect("read cfg"))
        .expect("parse cfg");
    let plant_dir = dir.path().join("host-decoys");
    let tetragon_out = dir.path().join("tetragon/planted-policy.yaml");

    let out = plant_canaries(&cfg_path, &cfg, &plant_dir, Some(&tetragon_out), false)
        .expect("plant_canaries");
    assert_eq!(out.canaries_registered, 4);
    assert_eq!(out.files_written.len(), 3);
    assert_eq!(out.tetragon_policy_path.as_deref(), Some(tetragon_out.to_string_lossy().as_ref()));

    let env_file = plant_dir.join(".env.production.bak");
    let db_yml = plant_dir.join("database.yml");
    let ssh_pub = plant_dir.join("id_ed25519_prod.pub");
    for f in [&env_file, &db_yml, &ssh_pub] {
        assert!(f.is_file(), "missing planted decoy {}", f.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", f.display());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dmode = std::fs::metadata(&plant_dir).expect("dir meta").permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700, "expected 0700 on planted dir");
    }

    let env_txt = std::fs::read_to_string(&env_file).expect("read .env.production.bak");
    assert!(env_txt.contains("AWS_ACCESS_KEY_ID=AKIA"));
    assert!(env_txt.contains("AWS_SECRET_ACCESS_KEY="));
    let (_, node_secret) = load_keyring_for_config(&cfg).expect("load keyring");
    let company = haldir_core::Company::of(&node_secret);
    assert!(env_txt.contains("_API_KEY="));

    let db_txt = std::fs::read_to_string(&db_yml).expect("read database.yml");
    assert!(db_txt.contains(&company.fqdn(&company.db)));
    assert!(db_txt.contains(&format!("{}:6379", company.fqdn(&company.cache))));

    let pub_txt = std::fs::read_to_string(&ssh_pub).expect("read id_ed25519_prod.pub");
    assert!(pub_txt.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    assert!(pub_txt.trim_end().ends_with(&format!("{}@{}", company.people[0].login, company.app.name)));

    // Verify OpenSSH key parses cleanly in russh AND its SHA-256 fingerprint trips CanaryEngine.
    let parsed_pk = PublicKey::from_openssh(pub_txt.trim()).expect("valid openssh ed25519 key");
    let expected_fp = parsed_pk.fingerprint(HashAlg::Sha256).to_string();

    let store = SqliteStore::open(&data_dir.join("haldir.db")).expect("open sqlite");
    let all = store.load_active_canaries().expect("load active canaries");
    let _ = store.close();
    let (keyring, _) = load_keyring_for_config(&cfg).expect("load keyring");
    let engine = CanaryEngine::new(keyring, all.clone());

    assert!(all.iter().any(|c| c.kind == CanaryKind::AwsAccessKey && env_txt.contains(&c.token)));
    assert!(all.iter().any(|c| c.kind == CanaryKind::ApiKey && env_txt.contains(&c.token) && db_txt.contains(&c.token)));
    assert!(all.iter().any(|c| c.kind == CanaryKind::BearerToken && env_txt.contains(&c.token) && db_txt.contains(&c.token)));
    assert!(all.iter().any(|c| c.kind == CanaryKind::SshPubKey && c.token == expected_fp));
    let ssh_hit = engine.match_ssh_pubkey(&expected_fp).expect("SSH pubkey canary must trip");
    assert_eq!(ssh_hit.kind, CanaryKind::SshPubKey);

    // Verify Tetragon TracingPolicy YAML watches canonical dir prefix + all 3 planted filenames.
    let yaml_on_disk = std::fs::read_to_string(&tetragon_out).expect("read tetragon yaml");
    assert_eq!(yaml_on_disk, out.tetragon_policy_yaml);
    assert!(yaml_on_disk.contains("kind: TracingPolicy"));
    assert!(yaml_on_disk.contains("security_file_open"));
    assert!(yaml_on_disk.contains(&format!("{}/", out.dir)));
    assert!(yaml_on_disk.contains(".env.production.bak"));
    assert!(yaml_on_disk.contains("database.yml"));
    assert!(yaml_on_disk.contains("id_ed25519_prod.pub"));

    // Refuses overwrite without --force, succeeds with --force, and rejects symlinks always.
    let err = plant_canaries(&cfg_path, &cfg, &plant_dir, Some(&tetragon_out), false)
        .expect_err("must refuse overwrite without force");
    assert!(matches!(err, CliError::AlreadyExists(_)), "unexpected err: {err}");

    let forced = plant_canaries(&cfg_path, &cfg, &plant_dir, Some(&tetragon_out), true)
        .expect("plant_canaries with force");
    assert_eq!(forced.canaries_registered, 4);

    #[cfg(unix)]
    {
        let sym_dir = dir.path().join("sym-target");
        std::os::unix::fs::symlink(&plant_dir, &sym_dir).expect("create symlink");
        let sym_err = plant_canaries(&cfg_path, &cfg, &sym_dir, None, true)
            .expect_err("must refuse symlink dir even with force");
        assert!(sym_err.to_string().contains("symlink"), "unexpected err: {sym_err}");
    }

    // Verify CLI subcommand `haldir canary plant -c ... --dir ...`.
    let cli_dir = dir.path().join("cli-decoys");
    let bin = env!("CARGO_BIN_EXE_haldir");
    let cli_out = Command::new(bin)
        .args(["canary", "plant", "-c"])
        .arg(&cfg_path)
        .args(["--dir"])
        .arg(&cli_dir)
        .output()
        .expect("run haldir canary plant");
    assert!(cli_out.status.success(), "stderr: {}", String::from_utf8_lossy(&cli_out.stderr));
    let parsed: Value = serde_json::from_slice(&cli_out.stdout).expect("valid plant json");
    assert_eq!(parsed["canaries_registered"], 4);
    assert_eq!(parsed["files_written"].as_array().map(Vec::len), Some(3));
}

#[test]
fn test_forensic_report_correlates_multi_layer_and_cross_ip_kill_chain_campaigns() {
    use haldir_cli::cli::ReportFormatArg;
    use haldir_cli::report::{ReportOptions, build_forensic_report, render_json, render_markdown};

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let ts = now_ms();
    let ip_web: IpAddr = "198.51.100.50".parse().expect("ip1");
    let ip_ssh: IpAddr = "203.0.113.88".parse().expect("ip2");
    let shared_cid = CanaryId([0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04]);

    let events = [
        (ts, ip_web, ActorClass::AiAgent, ContainmentState::Monitored, Some(CanaryKind::ApiKey), "internal_api_decoy", "internal_api:/internal/config"),
        (ts + 5_000, ip_web, ActorClass::AiAgent, ContainmentState::Tarpitted, Some(CanaryKind::SemanticNonce), "tarpit", "waf_detection:syntactic_sqli:union_select"),
        (ts + 10_000, ip_ssh, ActorClass::HumanAttacker, ContainmentState::Blocked, Some(CanaryKind::SshPubKey), "deny_blocked", "ssh_pubkey_replay"),
        (ts + 15_000, ip_ssh, ActorClass::HumanAttacker, ContainmentState::Blocked, Some(CanaryKind::SshPubKey), "deny_blocked", "tetragon:kprobe:security_file_open"),
    ];
    for (idx, (t, ip, cls, state, kind, dec, reason)) in events.into_iter().enumerate() {
        let act = EnforcementAction::AuditOnly { reason: reason.to_owned() };
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: t,
                    actor: ActorKey::Ip(ip),
                    canary_id: shared_cid,
                    kind: kind.unwrap_or(CanaryKind::Route),
                    token_hash: [idx as u8; 32],
                    source: reason.to_owned(),
                    action: act.clone(),
                    shadow_mode: false,
                },
                &[],
                &AuditRecord {
                    timestamp_ms: t,
                    actor: ActorKey::Ip(ip),
                    actor_class: cls,
                    containment: state,
                    offense_count: (idx as u32) + 1,
                    canary_id: Some(shared_cid),
                    canary_kind: kind,
                    action: Some(act),
                    decision: dec.to_owned(),
                    shadow_mode: false,
                    reason: reason.to_owned(),
                },
            )
            .expect("record kill-chain audit");
    }

    let opts = ReportOptions {
        config_path: None,
        sqlite_path: Some(db_path.clone()),
        actor_filter: None,
        format: ReportFormatArg::Markdown,
        since_hours: 0,
        limit: 1_000,
        output: None,
    };
    let report = build_forensic_report(&store, "haldir.db", &opts, ts + 20_000).expect("report");
    let _ = store.close();

    assert_eq!(report.summary.coordinated_campaigns, 1);
    assert_eq!(report.coordinated_campaigns.len(), 1);
    let camp = &report.coordinated_campaigns[0];
    assert_eq!(camp.severity, "critical");
    assert_eq!(camp.actor_ips, vec!["198.51.100.50", "203.0.113.88"]);
    assert!(camp.layers.len() >= 3);
    assert_eq!(camp.linked_canary_ids, vec!["cafebabe01020304"]);

    let md = render_markdown(&report);
    assert!(md.contains("## Coordinated Kill-Chain Campaigns"), "missing campaigns section:\n{md}");
    assert!(md.contains(&camp.campaign_id), "missing campaign_id:\n{md}");
    assert!(md.contains("198.51.100.50") && md.contains("203.0.113.88"));
    assert!(md.contains("cafebabe01020304"));
    assert!(md.contains("kernel_tetragon"));

    let json = render_json(&report).expect("render json");
    let parsed: Value = serde_json::from_str(&json).expect("valid report json");
    assert_eq!(parsed["summary"]["coordinated_campaigns"], 1);
    assert_eq!(parsed["coordinated_campaigns"][0]["severity"], "critical");
    assert_eq!(parsed["coordinated_campaigns"][0]["campaign_id"], camp.campaign_id);
}

#[tokio::test]
async fn test_cidr_ban_list_unban_and_prometheus_metrics_parser() {
    use haldir_cli::top::parse_prometheus_metrics;
    use haldir_cli::{ban_cidr_cmd, list_bans_cmd, unban_target_cmd};
    use ipnet::IpNet;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("cidr-ops.db");
    let cfg_path = dir.path().join("haldir.toml");
    let mut cfg = haldir_core::HaldirConfig::default();
    cfg.storage.sqlite_path = db_path.display().to_string();
    cfg.http.admin_listen_addr = "127.0.0.1:1".to_owned();
    cfg.allowlist_cidrs = vec!["10.0.0.0/8".parse().expect("allow")];
    std::fs::write(&cfg_path, "").expect("touch cfg");

    // Initialize DB.
    let store = SqliteStore::open(&db_path).expect("open db");
    store.close().expect("close");

    // Reject banning an allowlisted subnet.
    let allow_cidr: IpNet = "10.1.2.0/24".parse().expect("allow cidr");
    assert!(ban_cidr_cmd(&cfg_path, &cfg, allow_cidr, 3600).is_err());

    // Enqueue a /64 IPv6 CIDR ban, list it via SQLite fallback, then unban via unban_target_cmd.
    let cidr: IpNet = "2001:db8:abcd:1234::99/64".parse().expect("v6 cidr");
    let created = ban_cidr_cmd(&cfg_path, &cfg, cidr, 3600).expect("ban cidr");
    assert_eq!(created.kind, "cidr");
    assert_eq!(created.target, "2001:db8:abcd:1234::/64");
    assert_eq!(created.verdict, "drop");

    let listed = list_bans_cmd(&cfg_path, &cfg).await.expect("list bans");
    assert_eq!(listed.source, "sqlite");
    assert!(listed.bans.iter().any(|b| b.kind == "cidr" && b.target == "2001:db8:abcd:1234::/64"));

    let unbanned = unban_target_cmd(&cfg_path, &cfg, "2001:db8:abcd:1234::/64")
        .await
        .expect("unban cidr");
    assert_eq!(unbanned.ip, "2001:db8:abcd:1234::/64");
    assert_eq!(unbanned.storage_removed, 1);

    let after = list_bans_cmd(&cfg_path, &cfg).await.expect("list after unban");
    assert!(!after.bans.iter().any(|b| b.target == "2001:db8:abcd:1234::/64"));

    // Verify Prometheus metrics parser covers all newly added telemetry families.
    let metrics_text = "\
haldir_xdp_packets_total{action=\"drop\",ip_version=\"v4\"} 142
haldir_xdp_packets_total{action=\"pass\",ip_version=\"v4\"} 9900
haldir_xdp_packets_total{action=\"tarpit_pass\",ip_version=\"v6\"} 17
haldir_xdp_packets_total{action=\"drop\",ip_version=\"v6\"} 64
haldir_http3_requests_total 33
haldir_websocket_upgrades_total 9
haldir_llm_calls_total{surface=\"http\",tier=\"tier1\"} 5
haldir_llm_calls_total{surface=\"ssh\",tier=\"tier1\"} 2
haldir_decoy_service_events_total{service=\"postgres\"} 8
haldir_waf_detections_total{kind=\"syntactic_xxe\"} 3
haldir_waf_detections_total{kind=\"syntactic_ssti\"} 4
haldir_waf_detections_total{kind=\"syntactic_nosqli\"} 5
";
    let parsed = parse_prometheus_metrics(metrics_text);
    assert_eq!(parsed.xdp_drop_v4, 142);
    assert_eq!(parsed.xdp_pass_v4, 9900);
    assert_eq!(parsed.xdp_tarpit_pass_v6, 17);
    assert_eq!(parsed.xdp_drop_v6, 64);
    assert_eq!(parsed.http3_requests, 33);
    assert_eq!(parsed.websocket_upgrades, 9);
    assert_eq!(parsed.llm_calls_http, 5);
    assert_eq!(parsed.llm_calls_ssh, 2);
    assert_eq!(parsed.decoy_postgres, 8);
    assert_eq!(parsed.waf_xxe, 3);
    assert_eq!(parsed.waf_ssti, 4);
    assert_eq!(parsed.waf_nosqli, 5);
}

#[cfg(unix)]
#[test]
fn test_multiprocess_cli_reader_never_unlinks_active_daemon_sqlite_wal() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("live-wal.db");
    let wal_path = dir.path().join("live-wal.db-wal");
    let shm_path = dir.path().join("live-wal.db-shm");

    let store = SqliteStore::open(&db_path).expect("daemon open sqlite");
    let now = 1_797_809_500_000u64;
    let write_event = |idx: u8, ts: u64| {
        let ip: IpAddr = format!("198.51.100.{idx}").parse().expect("ip");
        let action = EnforcementAction::DropIp { ip, ttl_secs: 3600 };
        let cmd = EnforcementCommand::new(action.clone(), None, u64::from(idx), ts, 3600);
        store
            .record_trip_and_enqueue_atomic(
                &CanaryTripRecord {
                    timestamp_ms: ts,
                    actor: ActorKey::Ip(ip),
                    canary_id: CanaryId([idx; 8]),
                    kind: CanaryKind::Route,
                    token_hash: [idx; 32],
                    source: "wal_lock_test".to_owned(),
                    action: action.clone(),
                    shadow_mode: false,
                },
                &[cmd],
                &AuditRecord {
                    timestamp_ms: ts,
                    actor: ActorKey::Ip(ip),
                    actor_class: ActorClass::Scanner,
                    containment: ContainmentState::Blocked,
                    offense_count: 1,
                    canary_id: Some(CanaryId([idx; 8])),
                    canary_kind: Some(CanaryKind::Route),
                    action: Some(action),
                    decision: "deny_blocked".to_owned(),
                    shadow_mode: false,
                    reason: "hard_canary_tripped".to_owned(),
                },
            )
            .expect("record event");
    };

    write_event(11, now);
    let wal_ino_before = std::fs::metadata(&wal_path).expect("wal exists").ino();
    let shm_ino_before = std::fs::metadata(&shm_path).expect("shm exists").ino();

    // Spawn a separate OS process (`haldir report`) that opens and closes the same WAL DB.
    let bin = env!("CARGO_BIN_EXE_haldir");
    let r1 = Command::new(bin)
        .args(["report", "--sqlite-path"])
        .arg(&db_path)
        .args(["--format", "json"])
        .output()
        .expect("run haldir report #1");
    assert!(r1.status.success(), "report #1 failed: {}", String::from_utf8_lossy(&r1.stderr));
    let j1: Value = serde_json::from_slice(&r1.stdout).expect("json #1");
    assert_eq!(j1["summary"]["total_events"], 1);

    // CRITICAL: `-wal` and `-shm` MUST still exist with the exact same inodes (never unlinked!).
    assert_eq!(
        std::fs::metadata(&wal_path).expect("wal still present").ino(),
        wal_ino_before,
        "external CLI process unlinked live daemon -wal inode!"
    );
    assert_eq!(
        std::fs::metadata(&shm_path).expect("shm still present").ino(),
        shm_ino_before,
        "external CLI process unlinked live daemon -shm inode!"
    );

    // Subsequent daemon write MUST be immediately visible to a second external CLI process!
    write_event(22, now + 1_000);
    let r2 = Command::new(bin)
        .args(["report", "--sqlite-path"])
        .arg(&db_path)
        .args(["--format", "json"])
        .output()
        .expect("run haldir report #2");
    assert!(r2.status.success(), "report #2 failed: {}", String::from_utf8_lossy(&r2.stderr));
    let j2: Value = serde_json::from_slice(&r2.stdout).expect("json #2");
    assert_eq!(
        j2["summary"]["total_events"], 2,
        "post-CLI daemon write was lost to an unlinked WAL!"
    );

    store.close().expect("close store");
}
