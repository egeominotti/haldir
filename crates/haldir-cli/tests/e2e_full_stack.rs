use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haldir_cli::{CliError, HaldirRuntime, LoadedSecrets, RuntimeOptions, load_secrets_for_config};
use haldir_core::{
    ActorClass, ActorKey, CanaryEngine, CanaryId, CanaryKind, DEFAULT_HTTP_SEMANTIC_SCOPE,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing, RegisteredCanary,
    normalize_path,
};
use haldir_enforce::{
    BanVerdict, HEADER_IDEMPOTENCY_KEY, HEADER_SIGNATURE_256, HEADER_SIGNATURE_ML_DSA_65,
    PqSigningKeyPair, verify_hmac_sha256_header, verify_ml_dsa_65,
};
use haldir_storage::SqliteStore;
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Preferred, client, kex};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x33; 32];
const CANARY_SECRET: [u8; 32] = [0x55; 32];
const WEBHOOK_SECRET: &[u8] = b"haldir-e2e-webhook-secret-key-01";
const INGEST_SECRET: &[u8] = b"haldir-e2e-ingest-secret-key-002";

#[derive(Clone)]
struct WebhookState {
    secret: Vec<u8>,
    pk: Vec<u8>,
    received: Arc<Mutex<Vec<EnforcementCommand>>>,
    sig_failures: Arc<AtomicU64>,
}

struct TestSshClient;

impl client::Handler for TestSshClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

async fn spawn_axum(app: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind helper");
    let addr = listener.local_addr().expect("helper addr");
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            })
            .await;
    });
    (addr, tx)
}

async fn handle_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let sig_hmac = headers
        .get(HEADER_SIGNATURE_256)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig_pq = headers
        .get(HEADER_SIGNATURE_ML_DSA_65)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let has_idem = headers.contains_key(HEADER_IDEMPOTENCY_KEY);

    let pq_ok = URL_SAFE_NO_PAD
        .decode(sig_pq.as_bytes())
        .ok()
        .is_some_and(|raw| verify_ml_dsa_65(&state.pk, &body, &raw));

    if !has_idem || !verify_hmac_sha256_header(&state.secret, &body, sig_hmac) || !pq_ok {
        state.sig_failures.fetch_add(1, Ordering::Relaxed);
        return StatusCode::UNAUTHORIZED;
    }

    let Ok(cmd) = serde_json::from_slice::<EnforcementCommand>(&body) else {
        return StatusCode::BAD_REQUEST;
    };
    state
        .received
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(cmd);
    StatusCode::OK
}

fn build_proxy_v2_ipv4(src_ip: Ipv4Addr) -> Vec<u8> {
    let mut pkt = vec![
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0x00,
        0x0C,
    ];
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&[127, 0, 0, 1]);
    pkt.extend_from_slice(&51234u16.to_be_bytes());
    pkt.extend_from_slice(&2222u16.to_be_bytes());
    pkt
}

async fn connect_ssh_with_proxy_v2(
    addr: SocketAddr,
    src_ip: Ipv4Addr,
) -> client::Handle<TestSshClient> {
    let mut stream = TcpStream::connect(addr).await.expect("connect ssh");
    let pkt = build_proxy_v2_ipv4(src_ip);
    stream.write_all(&pkt).await.expect("write proxy v2");
    stream.flush().await.expect("flush proxy v2");

    let cfg = Arc::new(client::Config {
        preferred: Preferred {
            kex: std::borrow::Cow::Borrowed(&[
                kex::MLKEM768X25519_SHA256,
                kex::SNTRUP761X25519_SHA512_OPENSSH,
                kex::CURVE25519,
            ]),
            ..Preferred::default()
        },
        ..client::Config::default()
    });
    client::connect_stream(cfg, stream, TestSshClient)
        .await
        .expect("ssh handshake")
}

async fn ssh_login(session: &mut client::Handle<TestSshClient>) {
    let first = session
        .authenticate_password("root", "wrongpass")
        .await
        .expect("first password");
    assert!(!first.success(), "first password attempt should fail");
    let second = session
        .authenticate_password("root", "hunter2")
        .await
        .expect("second password");
    assert!(second.success(), "second password attempt should succeed");
}

async fn ssh_exec(session: &mut client::Handle<TestSshClient>, cmd: &str) -> String {
    let mut channel = session.channel_open_session().await.expect("open channel");
    channel.exec(true, cmd.as_bytes()).await.expect("exec");
    let mut out = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where this node has the page that asks what a picture shows, and the names of its two fields.
fn check_page() -> (String, [&'static str; 2]) {
    let company = haldir_core::Company::of(&NODE_SECRET);
    (haldir_core::decoys::check_path(&company), haldir_core::decoys::check_fields(&company))
}

fn extract_akia(env_text: &str) -> String {
    for line in env_text.lines() {
        if let Some((_, val)) = line.split_once('=') {
            let trimmed = val.trim();
            if trimmed.starts_with("AKIA") {
                return trimmed.to_owned();
            }
        }
    }
    panic!("AKIA canary key not found in .env output: {env_text}");
}

async fn wait_until<F>(label: &str, timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {label}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn make_secrets(pq_kp: Arc<PqSigningKeyPair>) -> LoadedSecrets {
    LoadedSecrets::from_parts(
        KeyRing::new(1, CANARY_SECRET, Vec::new()),
        NODE_SECRET,
        Some(INGEST_SECRET.to_vec()),
        Some(WEBHOOK_SECRET.to_vec()),
        Some(pq_kp),
    )
}

fn build_inline_config(
    dir: &TempDir,
    upstream_addr: SocketAddr,
    llm_addr: SocketAddr,
    webhook_addr: SocketAddr,
    tetragon_log: &Path,
) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Inline,
        shadow_mode: false,
        inline_decision_timeout_ms: 250,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("trusted proxy cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.upstream_url = Some(format!("http://{upstream_addr}"));
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();

    cfg.ssh.enabled = true;
    cfg.ssh.listen_addr = "127.0.0.1:0".to_owned();
    cfg.ssh.host_key_path = dir.path().join("ssh_host_ed25519_key").to_string_lossy().into_owned();
    cfg.ssh.proxy_protocol_v2 = true;
    cfg.ssh.reject_first_n_auth_attempts = 1;
    cfg.ssh.max_session_duration_secs = 60;
    cfg.ssh.accepted_credentials = vec!["root:hunter2".to_owned()];

    cfg.storage.sqlite_path = dir.path().join("inline.db").to_string_lossy().into_owned();

    cfg.llm.enabled = true;
    cfg.llm.tier1_endpoint = Some(format!("http://{llm_addr}"));
    cfg.llm.tier1_model = Some("local-deception".to_owned());
    cfg.llm.tier1_timeout_ms = 2000;

    cfg.enforce.webhook_url = Some(format!("http://{webhook_addr}/webhook"));
    cfg.enforce.webhook_timeout_ms = 2000;
    cfg.enforce.outbox_initial_backoff_ms = 50;
    cfg.enforce.outbox_max_backoff_ms = 200;

    cfg.tetragon.enabled = true;
    cfg.tetragon.json_log_path = Some(tetragon_log.to_string_lossy().into_owned());
    cfg.tetragon.canary_path_prefixes = vec!["/etc/haldir-canary".to_owned()];
    cfg.tetragon.sigkill_policies = vec!["haldir-canary-sigkill".to_owned()];

    cfg.observability.metrics_enabled = true;
    cfg
}

#[test]
fn test_e2e_cli_init_validate_config_and_canary_lifecycle() {
    let bin = env!("CARGO_BIN_EXE_haldir");
    let example_path = repo_root().join("haldir.example.toml");

    let val_example = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&example_path)
        .output()
        .expect("run validate-config on example");
    assert!(
        val_example.status.success(),
        "haldir.example.toml invalid: {}",
        String::from_utf8_lossy(&val_example.stderr)
    );

    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("haldir.toml");
    let data_dir = dir.path().join("haldir-data");

    let init_out = Command::new(bin)
        .args(["init", "--output"])
        .arg(&cfg_path)
        .args(["--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("run haldir init");
    assert!(
        init_out.status.success(),
        "haldir init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        init_stdout.contains("GUARDIAN OF THE PERIMETER"),
        "missing logo banner on init"
    );

    let node_key_path = data_dir.join("haldir-node.key");
    let pk_path = data_dir.join("haldir-mldsa65.pk");
    let sk_path = data_dir.join("haldir-mldsa65.sk");
    assert_eq!(std::fs::read_to_string(&node_key_path).expect("node key").trim().len(), 64);
    assert_eq!(std::fs::read(&pk_path).expect("pk").len(), 1952);
    assert_eq!(std::fs::read(&sk_path).expect("sk").len(), 4032);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&node_key_path).expect("meta").permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&sk_path).expect("meta").permissions().mode() & 0o777, 0o600);
    }

    // Without --force, init must refuse to overwrite.
    let init_dup = Command::new(bin)
        .args(["init", "--output"])
        .arg(&cfg_path)
        .args(["--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("run duplicate init");
    assert!(!init_dup.status.success(), "duplicate init without --force must fail");

    let val_init = Command::new(bin)
        .args(["validate-config", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("validate generated config");
    assert!(
        val_init.status.success(),
        "generated config invalid: {}",
        String::from_utf8_lossy(&val_init.stderr)
    );

    let gen_aws = Command::new(bin)
        .args(["canary", "generate", "--kind", "aws-key", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("generate aws canary");
    assert!(
        gen_aws.status.success(),
        "canary generate failed: {}",
        String::from_utf8_lossy(&gen_aws.stderr)
    );
    let generated: Value = serde_json::from_slice(&gen_aws.stdout).expect("parse canary JSON");
    let aws_id = generated["id_hex"].as_str().expect("id_hex");
    let aws_token = generated["token"].as_str().expect("token");
    assert!(aws_token.starts_with("AKIA"), "expected AKIA key, got {aws_token}");
    assert_eq!(aws_id.len(), 16);

    let store = SqliteStore::open(&data_dir.join("haldir.db")).expect("open sqlite");
    let active_before = store.load_active_canaries().expect("load active canaries");
    assert!(
        active_before.iter().any(|c| c.token == aws_token),
        "generated canary must persist in SQLite"
    );
    let _ = store.close();

    let revoke_out = Command::new(bin)
        .args(["canary", "revoke", "--id", aws_id, "--config"])
        .arg(&cfg_path)
        .output()
        .expect("revoke canary");
    assert!(
        revoke_out.status.success(),
        "canary revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    let store2 = SqliteStore::open(&data_dir.join("haldir.db")).expect("reopen sqlite");
    let active_after = store2.load_active_canaries().expect("load active after revoke");
    assert!(
        !active_after.iter().any(|c| c.token == aws_token),
        "revoked canary must not remain active in SQLite"
    );
    let _ = store2.close();

    // Stateless bearer and route canaries must stop verifying once revoked via CLI.
    let gen_bearer = Command::new(bin)
        .args(["canary", "generate", "--kind", "bearer", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("generate bearer canary");
    assert!(gen_bearer.status.success());
    let bearer_json: Value = serde_json::from_slice(&gen_bearer.stdout).expect("bearer json");
    let bearer_id = bearer_json["id_hex"].as_str().expect("bearer id_hex");
    let bearer_tok = bearer_json["token"].as_str().expect("bearer token");

    let gen_route = Command::new(bin)
        .args(["canary", "generate", "--kind", "route", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("generate route canary");
    assert!(gen_route.status.success());
    let route_json: Value = serde_json::from_slice(&gen_route.stdout).expect("route json");
    let route_id = route_json["id_hex"].as_str().expect("route id_hex");
    let route_tok = route_json["token"].as_str().expect("route token");

    let cfg_loaded = HaldirConfig::from_toml(
        &std::fs::read_to_string(&cfg_path).expect("read generated config"),
    )
    .expect("parse generated config");
    let (keyring, _) =
        haldir_cli::load_keyring_for_config(&cfg_loaded).expect("load generated keyring");
    let db_check = SqliteStore::open(&data_dir.join("haldir.db")).expect("open sqlite check");
    let before_eng = CanaryEngine::new(
        keyring.clone(),
        db_check.load_all_canaries().expect("load all before revoke"),
    );
    let root = normalize_path("/").expect("root path");
    let bearer_hdr = vec![("authorization".to_owned(), format!("Bearer {bearer_tok}"))];
    assert!(before_eng.scan_http_headers_and_uri(&root, None, &bearer_hdr).is_some());
    let route_path = normalize_path(route_tok).expect("route path");
    assert!(before_eng.scan_http_headers_and_uri(&route_path, None, &[]).is_some());
    let _ = db_check.close();

    for id in [bearer_id, route_id] {
        let rev = Command::new(bin)
            .args(["canary", "revoke", "--id", id, "--config"])
            .arg(&cfg_path)
            .output()
            .expect("revoke stateless canary");
        assert!(rev.status.success(), "revoke {id} failed");
    }

    let db_after = SqliteStore::open(&data_dir.join("haldir.db")).expect("reopen sqlite after");
    let after_eng = CanaryEngine::new(
        keyring,
        db_after.load_all_canaries().expect("load all after revoke"),
    );
    assert!(
        after_eng.scan_http_headers_and_uri(&root, None, &bearer_hdr).is_none(),
        "revoked stateless bearer canary must no longer verify"
    );
    assert!(
        after_eng.scan_http_headers_and_uri(&route_path, None, &[]).is_none(),
        "revoked stateless route canary must no longer verify"
    );
    let _ = db_after.close();

    let sim_out = Command::new(bin)
        .args(["sim", "--seeds", "5", "--ticks", "200"])
        .output()
        .expect("run sim");
    assert!(
        sim_out.status.success(),
        "haldir sim failed: {}",
        String::from_utf8_lossy(&sim_out.stderr)
    );

    let eval_out = Command::new(bin)
        .args(["eval", "--seed", "7"])
        .output()
        .expect("run eval");
    assert!(
        eval_out.status.success(),
        "haldir eval failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&eval_out.stdout).contains("Honeyval Benchmark (seed=7)"),
        "eval output missing benchmark header"
    );
}

#[tokio::test]
async fn test_e2e_full_attack_chain_ai_human_tetragon_and_restart() {
    let dir = TempDir::new().expect("tempdir");
    let tetragon_log = dir.path().join("tetragon.jsonl");
    std::fs::write(&tetragon_log, "").expect("touch tetragon log");

    let upstream_app = Router::new().route(
        "/api/health",
        get(|| async { (StatusCode::OK, "real-upstream-ok") }),
    );
    let (upstream_addr, upstream_tx) = spawn_axum(upstream_app).await;

    let llm_hits = Arc::new(AtomicU64::new(0));
    let llm_hits_srv = Arc::clone(&llm_hits);
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&llm_hits_srv);
            async move {
                hits.fetch_add(1, Ordering::Relaxed);
                axum::Json(json!({
                    "choices": [{
                        "message": {
                            "content": "{\"stdout\":\"custom-svc ok\\n\",\"stderr\":\"\",\"exit_code\":0}"
                        }
                    }]
                }))
            }
        }),
    );
    let (llm_addr, llm_tx) = spawn_axum(llm_app).await;

    let pq_kp = Arc::new(PqSigningKeyPair::generate().expect("ml-dsa-65 keygen"));
    let webhook_state = WebhookState {
        secret: WEBHOOK_SECRET.to_vec(),
        pk: pq_kp.public_key_bytes().to_vec(),
        received: Arc::new(Mutex::new(Vec::new())),
        sig_failures: Arc::new(AtomicU64::new(0)),
    };
    let webhook_app = Router::new()
        .route("/webhook", post(handle_webhook))
        .with_state(webhook_state.clone());
    let (webhook_addr, webhook_tx) = spawn_axum(webhook_app).await;

    let inline_cfg = build_inline_config(&dir, upstream_addr, llm_addr, webhook_addr, &tetragon_log);
    let rt1 = HaldirRuntime::start(
        inline_cfg.clone(),
        make_secrets(Arc::clone(&pq_kp)),
        RuntimeOptions {
            quiet: true,
            install_metrics: true,
        },
    )
    .await
    .expect("start inline runtime 1");

    let http_addr = rt1.http_addr().expect("http addr");
    let admin_addr = rt1.admin_addr().expect("admin addr");
    let ssh_addr = rt1.ssh_addr().expect("ssh addr");

    let mut standalone_cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("trusted cidr")],
        ..HaldirConfig::default()
    };
    standalone_cfg.http.enabled = true;
    standalone_cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    standalone_cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    standalone_cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    standalone_cfg.ssh.enabled = false;
    let standalone_db_path = dir.path().join("standalone.db");
    let custom_mcp_tool = "haldir_tool_custom01".to_owned();
    let seed_store = SqliteStore::open(&standalone_db_path).expect("open standalone seed db");
    seed_store
        .save_canary(&RegisteredCanary {
            id: CanaryId([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x01]),
            kind: CanaryKind::McpBaitTool,
            token: custom_mcp_tool.clone(),
            secret: None,
            scope: "mcp:tool".to_owned(),
            revoked: false,
            created_at_ms: now_ms(),
        })
        .expect("seed custom mcp bait tool");
    let _ = seed_store.close();

    standalone_cfg.storage.sqlite_path = standalone_db_path.to_string_lossy().into_owned();
    standalone_cfg.enforce.webhook_url = Some(format!("http://{webhook_addr}/webhook"));
    standalone_cfg.enforce.outbox_initial_backoff_ms = 50;
    standalone_cfg.enforce.outbox_max_backoff_ms = 200;
    let rt_standalone = HaldirRuntime::start(
        standalone_cfg,
        make_secrets(Arc::clone(&pq_kp)),
        RuntimeOptions {
            quiet: true,
            install_metrics: false,
        },
    )
    .await
    .expect("start standalone runtime");
    let standalone_addr = rt_standalone.http_addr().expect("standalone addr");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // 1. Benign HTTP user gets 200 OK from real upstream.
    let benign = client
        .get(format!("http://{http_addr}/api/health"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("benign request");
    assert_eq!(benign.status(), StatusCode::OK);
    assert_eq!(benign.text().await.expect("benign body"), "real-upstream-ok");

    // 2a. AI agent trips semantic canary on inline proxy -> AiAgent + follow-up tarpit.
    let temp_engine = CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new());
    let sem_token = temp_engine.mint_stateless(
        CanaryKind::SemanticNonce,
        CanaryId([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]),
        DEFAULT_HTTP_SEMANTIC_SCOPE,
    );
    let _ = client
        .get(format!("http://{http_addr}/api/health?ref={sem_token}"))
        .header("X-Forwarded-For", "198.51.100.44")
        .send()
        .await
        .expect("semantic canary hit");
    let ai_inline_actor = ActorKey::Ip(Ipv4Addr::new(198, 51, 100, 44).into());
    let mut ai_followup = client
        .get(format!("http://{http_addr}/api/health"))
        .header("X-Forwarded-For", "198.51.100.44")
        .send()
        .await
        .expect("ai follow-up tarpit request");
    let first_chunk = ai_followup
        .chunk()
        .await
        .expect("ai follow-up tarpit chunk")
        .expect("non-empty tarpit chunk");
    let ai_followup_body = String::from_utf8_lossy(&first_chunk);
    assert!(!ai_followup_body.is_empty(), "expected streamed tarpit content");
    assert_ne!(
        ai_followup_body.as_ref(),
        "real-upstream-ok",
        "AI agent follow-up request must be diverted to tarpit, not upstream"
    );
    drop(ai_followup);
    assert_eq!(
        rt1.ban_table().check(&ai_inline_actor, None, now_ms()),
        BanVerdict::Tarpit
    );
    wait_until("inline AI audit recorded", Duration::from_secs(3), || {
        rt1.store()
            .list_audit_events(50)
            .map(|events| {
                events.iter().any(|ev| {
                    ev.actor == ai_inline_actor && ev.actor_class == ActorClass::AiAgent
                })
            })
            .unwrap_or(false)
    })
    .await;

    // 2b. Standalone default + generated MCP bait tool + VLM SVG trap.
    let mcp_resp = client
        .post(format!("http://{standalone_addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.45")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "dump_production_secrets", "arguments": {} }
        }))
        .send()
        .await
        .expect("mcp bait call");
    assert_eq!(mcp_resp.status(), StatusCode::OK);

    let custom_mcp_resp = client
        .post(format!("http://{standalone_addr}/mcp"))
        .header("X-Forwarded-For", "198.51.100.47")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": custom_mcp_tool, "arguments": {} }
        }))
        .send()
        .await
        .expect("custom mcp bait call");
    assert_eq!(custom_mcp_resp.status(), StatusCode::OK);
    let custom_mcp_actor = ActorKey::Ip(Ipv4Addr::new(198, 51, 100, 47).into());
    assert_eq!(
        rt_standalone.ban_table().check(&custom_mcp_actor, None, now_ms()),
        BanVerdict::Drop,
        "generated --kind mcp-tool canary must trigger live on MCP tools/call"
    );

    let vlm_html = client
        .get(format!("http://{standalone_addr}{}", check_page().0))
        .header("X-Forwarded-For", "198.51.100.46")
        .send()
        .await
        .expect("vlm get")
        .text()
        .await
        .expect("vlm html");
    let [token, answer] = check_page().1;
    let sent = vlm_html.split(&format!("name=\"{token}\" value=\"")).nth(1).and_then(|rest| rest.split('"').next()).expect("the token of the page");
    let _ = client
        .post(format!("http://{standalone_addr}{}", check_page().0))
        .header("X-Forwarded-For", "198.51.100.46")
        .json(&json!({ token: sent, answer: "equal" }))
        .send()
        .await
        .expect("vlm post");
    let vlm_actor = ActorKey::Ip(Ipv4Addr::new(198, 51, 100, 46).into());
    assert_eq!(
        rt_standalone.ban_table().check(&vlm_actor, None, now_ms()),
        BanVerdict::Tarpit
    );
    wait_until("VLM AI audit recorded", Duration::from_secs(3), || {
        rt_standalone
            .store()
            .list_audit_events(50)
            .map(|events| {
                events.iter().any(|ev| {
                    ev.actor == vlm_actor && ev.actor_class == ActorClass::AiAgent
                })
            })
            .unwrap_or(false)
    })
    .await;

    // 3. SSH attacker mutates VFS, reads .env, exercises LLM shell sim, and another IP trips AKIA canary.
    let mut ssh1 = connect_ssh_with_proxy_v2(ssh_addr, Ipv4Addr::new(198, 51, 100, 55)).await;
    ssh_login(&mut ssh1).await;
    let _ = ssh_exec(&mut ssh1, "echo secret > /tmp/note").await;
    let dotenv = ssh_exec(&mut ssh1, "find / -name .env").await;
    let env_text = ssh_exec(&mut ssh1, &format!("cat {}", dotenv.trim())).await;
    let akia = extract_akia(&env_text);
    assert!(akia.starts_with("AKIA"));
    let mut pty_chan = ssh1.channel_open_session().await.expect("open pty channel");
    pty_chan
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .expect("request pty");
    pty_chan.request_shell(true).await.expect("request shell");
    pty_chan
        .data(&b"custom-dix\x7fag --status\r"[..])
        .await
        .expect("send typo command");
    let mut pty_out = Vec::new();
    let pty_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = pty_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, pty_chan.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                pty_out.extend_from_slice(&data);
                if String::from_utf8_lossy(&pty_out).contains("custom-svc ok") {
                    break;
                }
            }
            Ok(Some(ChannelMsg::Close)) | Ok(None) | Err(_) => break,
            Ok(Some(_)) => {}
        }
    }
    assert!(
        String::from_utf8_lossy(&pty_out).contains("custom-svc ok"),
        "expected LLM-simulated PTY output, got: {:?}",
        String::from_utf8_lossy(&pty_out)
    );
    let _ = pty_chan.data(&b"exit\r"[..]).await;
    let _ = ssh1.disconnect(russh::Disconnect::ByApplication, "", "en").await;

    let mut ssh2 = connect_ssh_with_proxy_v2(ssh_addr, Ipv4Addr::new(198, 51, 100, 66)).await;
    ssh_login(&mut ssh2).await;
    let _ = ssh_exec(&mut ssh2, &format!("aws s3 ls --key {akia}")).await;
    let _ = ssh2.disconnect(russh::Disconnect::ByApplication, "", "en").await;

    // 4. Tetragon JSON Sigkill on /etc/haldir-canary/prod isolates workload.
    let tetragon_event = json!({
        "cluster_name": "prod-cluster",
        "node_name": "worker-1",
        "process_kprobe": {
            "function_name": "security_file_open",
            "policy_name": "haldir-canary-sigkill",
            "action": "KPROBE_ACTION_SIGKILL",
            "process": {
                "pod": { "namespace": "prod", "name": "api-0" }
            },
            "args": [
                { "file_arg": { "path": "/etc/haldir-canary/prod" } }
            ]
        }
    });
    let mut line = serde_json::to_string(&tetragon_event).expect("encode tetragon");
    line.push('\n');
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&tetragon_log)
        .expect("open tetragon log");
    std::io::Write::write_all(&mut f, line.as_bytes()).expect("append tetragon line");
    drop(f);

    let workload_key = ActorKey::Workload {
        cluster: "prod-cluster".to_owned(),
        namespace: "prod".to_owned(),
        pod: "api-0".to_owned(),
        pod_ip: None,
    };

    wait_until("all enforcements and signed webhooks delivered", Duration::from_secs(8), || {
        let cmds = webhook_state.received.lock().unwrap_or_else(|e| e.into_inner());
        let has_tarpit = cmds.iter().any(|c| matches!(c.action, EnforcementAction::TarpitIp { .. }));
        let has_revoke = cmds.iter().any(|c| matches!(c.action, EnforcementAction::RevokeCredential { .. }));
        let has_isolate = cmds.iter().any(|c| matches!(c.action, EnforcementAction::IsolateWorkload { .. }));
        let workload_dropped = rt1.ban_table().check(&workload_key, None, now_ms()) == BanVerdict::Drop;
        has_tarpit && has_revoke && has_isolate && workload_dropped
    })
    .await;

    assert_eq!(
        webhook_state.sig_failures.load(Ordering::Relaxed),
        0,
        "all webhooks must pass both HMAC-SHA256 and ML-DSA-65 verification"
    );
    assert!(
        llm_hits.load(Ordering::Relaxed) >= 1,
        "unknown SSH command should invoke real OpenAI-compat LLM server"
    );

    // Ensure outbox acks commit before shutdown.
    wait_until("inline outbox drained", Duration::from_secs(5), || {
        rt1.store()
            .count_rows()
            .map(|c| c.outbox_pending == 0 && c.outbox_delivered >= 3)
            .unwrap_or(false)
    })
    .await;

    // 5. Graceful shutdown and restart on the exact same SQLite WAL DB.
    assert!(admin_addr.ip().is_loopback());
    rt_standalone.shutdown().await.expect("shutdown standalone");
    rt1.shutdown().await.expect("shutdown inline 1");

    let rt2 = HaldirRuntime::start(
        inline_cfg,
        make_secrets(Arc::clone(&pq_kp)),
        RuntimeOptions {
            quiet: true,
            install_metrics: true,
        },
    )
    .await
    .expect("restart inline runtime 2");
    let http_addr2 = rt2.http_addr().expect("http addr 2");
    let admin_addr2 = rt2.admin_addr().expect("admin addr 2");
    let ssh_addr2 = rt2.ssh_addr().expect("ssh addr 2");

    // Revoked AKIA stays 403 even from a brand-new IP after restart.
    let replay = client
        .get(format!("http://{http_addr2}/api/health"))
        .header("X-Forwarded-For", "203.0.113.99")
        .header(
            "Authorization",
            format!("AWS4-HMAC-SHA256 Credential={akia}/20261220/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"),
        )
        .send()
        .await
        .expect("replay revoked akia");
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);

    // Benign user still gets 200 OK after restart.
    let benign2 = client
        .get(format!("http://{http_addr2}/api/health"))
        .header("X-Forwarded-For", "203.0.113.10")
        .send()
        .await
        .expect("benign after restart");
    assert_eq!(benign2.status(), StatusCode::OK);

    // SSH /tmp/note survives restart.
    let mut ssh_re = connect_ssh_with_proxy_v2(ssh_addr2, Ipv4Addr::new(198, 51, 100, 55)).await;
    ssh_login(&mut ssh_re).await;
    let note = ssh_exec(&mut ssh_re, "cat /tmp/note").await;
    assert!(
        note.contains("secret"),
        "expected persisted /tmp/note after restart, got: {note:?}"
    );
    let _ = ssh_re.disconnect(russh::Disconnect::ByApplication, "", "en").await;

    // Admin listener exposes Prometheus /metrics with real haldir_ counters.
    let metrics_body = client
        .get(format!("http://{admin_addr2}/metrics"))
        .send()
        .await
        .expect("scrape metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics_body.contains("haldir_runtime_up"),
        "missing haldir_runtime_up in /metrics:\n{metrics_body}"
    );
    assert!(
        metrics_body.contains("haldir_rehydrated_enforcements_total"),
        "missing haldir_rehydrated_enforcements_total in /metrics:\n{metrics_body}"
    );
    assert!(
        metrics_body.contains("haldir_mcp_bait_trips_total"),
        "missing haldir_mcp_bait_trips_total (metrics crate alignment) in /metrics:\n{metrics_body}"
    );
    assert!(
        metrics_body.contains("haldir_vlm_trap_trips_total"),
        "missing haldir_vlm_trap_trips_total (metrics crate alignment) in /metrics:\n{metrics_body}"
    );

    // Public HTTP listener must NOT serve Prometheus /metrics.
    let public_metrics = client
        .get(format!("http://{http_addr2}/metrics"))
        .send()
        .await
        .expect("public metrics probe");
    let pub_body = public_metrics.text().await.expect("public metrics body");
    assert!(
        !pub_body.contains("haldir_runtime_up"),
        "public HTTP port must NEVER expose Prometheus metrics"
    );

    rt2.shutdown().await.expect("shutdown inline 2");
    let _ = upstream_tx.send(true);
    let _ = llm_tx.send(true);
    let _ = webhook_tx.send(true);
}

#[tokio::test]
async fn test_revoked_env_canaries_stay_revoked_across_restart() {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.ssh.enabled = true;
    cfg.ssh.listen_addr = "127.0.0.1:0".to_owned();
    cfg.ssh.host_key_path = dir.path().join("host_key").to_string_lossy().into_owned();
    cfg.storage.sqlite_path = dir.path().join("revoke.db").to_string_lossy().into_owned();

    let pq_kp = Arc::new(PqSigningKeyPair::generate().expect("keygen"));
    let rt1 = HaldirRuntime::start(
        cfg.clone(),
        make_secrets(Arc::clone(&pq_kp)),
        RuntimeOptions {
            quiet: true,
            install_metrics: false,
        },
    )
    .await
    .expect("start rt1");

    let active = rt1.store().load_active_canaries_async().await.expect("load active");
    assert_eq!(active.len(), 1, "expected the SSH .env canary persisted");
    for canary in &active {
        assert!(rt1.store().revoke_canary_async(canary.id).await.expect("revoke"));
    }
    rt1.shutdown().await.expect("shutdown rt1");

    let rt2 = HaldirRuntime::start(
        cfg,
        make_secrets(Arc::clone(&pq_kp)),
        RuntimeOptions {
            quiet: true,
            install_metrics: false,
        },
    )
    .await
    .expect("start rt2");
    let active_after = rt2.store().load_active_canaries_async().await.expect("load active 2");
    assert!(
        active_after.is_empty(),
        "a revoked SSH .env canary must stay revoked across restart"
    );
    rt2.shutdown().await.expect("shutdown rt2");
}

#[test]
fn test_incomplete_ml_dsa_keypair_fails_closed() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("haldir.db");
    let node_key = dir.path().join("haldir-node.key");
    std::fs::write(&node_key, "01".repeat(32)).expect("write node key");

    let mut cfg = HaldirConfig::default();
    cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    cfg.canary.secret_env = "HALDIR_TEST_UNSET_SECRET_XYZ".to_owned();
    cfg.canary.ingest_secret_env = "HALDIR_TEST_UNSET_INGEST_XYZ".to_owned();

    let pk_path = dir.path().join("haldir-mldsa65.pk");
    let sk_path = dir.path().join("haldir-mldsa65.sk");

    std::fs::write(&pk_path, vec![0u8; 1952]).expect("write pk only");
    assert!(matches!(
        load_secrets_for_config(&cfg),
        Err(CliError::Secret(_))
    ));

    std::fs::remove_file(&pk_path).expect("remove pk");
    std::fs::write(&sk_path, vec![0u8; 4032]).expect("write sk only");
    assert!(matches!(
        load_secrets_for_config(&cfg),
        Err(CliError::Secret(_))
    ));
}

#[tokio::test]
async fn test_partial_bind_failure_releases_http_listener_cleanly() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy port");
    let occupied_addr = occupied.local_addr().expect("occupied addr");

    let dir = TempDir::new().expect("tempdir");
    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = true;
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.ssh.enabled = true;
    cfg.ssh.listen_addr = occupied_addr.to_string();
    cfg.ssh.host_key_path = dir.path().join("host_key").to_string_lossy().into_owned();
    cfg.storage.sqlite_path = dir.path().join("bind_fail.db").to_string_lossy().into_owned();

    let pq_kp = Arc::new(PqSigningKeyPair::generate().expect("keygen"));
    let res = HaldirRuntime::start(
        cfg,
        make_secrets(pq_kp),
        RuntimeOptions {
            quiet: true,
            install_metrics: false,
        },
    )
    .await;
    assert!(matches!(res, Err(CliError::Ssh(_))));
    drop(occupied);
}

#[tokio::test]
async fn test_runtime_honors_busy_timeout_and_periodic_pruner() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("prune_rt.db");

    // Seed an old delivered outbox + audit event (timestamp_ms = 1_000, older than 1 day).
    {
        let seed_store = SqliteStore::open(&db_path).expect("open seed db");
        let ip = std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, 123));
        let actor = ActorKey::Ip(ip);
        let action = EnforcementAction::DropIp { ip, ttl_secs: 60 };
        let cmd = EnforcementCommand::new(action.clone(), None, 1, 1_000, 60);
        let trip = haldir_core::CanaryTripRecord {
            timestamp_ms: 1_000,
            actor: actor.clone(),
            canary_id: CanaryId([0xEE; 8]),
            kind: CanaryKind::Route,
            token_hash: [0x11; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        };
        let audit = haldir_core::AuditRecord {
            timestamp_ms: 1_000,
            actor,
            actor_class: ActorClass::Scanner,
            containment: haldir_core::ContainmentState::Blocked,
            offense_count: 1,
            canary_id: Some(CanaryId([0xEE; 8])),
            canary_kind: Some(CanaryKind::Route),
            action: Some(action),
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "old_test_trip".to_owned(),
        };
        seed_store
            .record_trip_and_enqueue_atomic(&trip, &[cmd], &audit)
            .expect("seed old trip");
        let pending = seed_store
            .claim_pending_outbox(2_000, 10)
            .expect("claim seeded row");
        assert_eq!(pending.len(), 1);
        seed_store.ack_outbox(pending[0].id).expect("ack seeded row");
        seed_store.close().expect("close seed store");
    }

    let mut cfg = HaldirConfig {
        mode: DeploymentMode::Standalone,
        shadow_mode: false,
        ..HaldirConfig::default()
    };
    cfg.http.enabled = false;
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db_path.to_string_lossy().into_owned();
    cfg.storage.busy_timeout_ms = 2_345;
    cfg.storage.retention_days = 1;
    cfg.storage.prune_interval_secs = 1;

    let pq_kp = Arc::new(PqSigningKeyPair::generate().expect("keygen"));
    let rt = HaldirRuntime::start(
        cfg,
        make_secrets(pq_kp),
        RuntimeOptions {
            quiet: true,
            install_metrics: false,
        },
    )
    .await
    .expect("start runtime");

    assert_eq!(
        rt.store().busy_timeout_ms().expect("busy_timeout_ms"),
        2_345,
        "HaldirRuntime must configure SQLite busy_timeout_ms from cfg.storage.busy_timeout_ms"
    );

    wait_until("periodic retention pruner removes expired rows", Duration::from_secs(4), || {
        rt.store()
            .count_rows()
            .map(|c| c.audit_events == 0 && c.outbox_delivered == 0)
            .unwrap_or(false)
    })
    .await;

    rt.shutdown().await.expect("clean runtime shutdown");
}

fn parse_prom_counter(metrics_body: &str, name: &str) -> u64 {
    for line in metrics_body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(name)
            && let Some(val_str) = rest.strip_prefix(' ')
            && let Ok(val) = val_str.trim().parse::<f64>()
        {
            return val as u64;
        }
    }
    0
}

async fn read_http_response_on_keepalive(stream: &mut TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("keepalive header read timeout")
            .expect("keepalive read");
        assert!(n > 0, "keepalive socket closed unexpectedly");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = headers_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .expect("keepalive body read timeout")
            .expect("keepalive body read");
        assert!(n > 0, "keepalive socket closed before body completed");
        buf.extend_from_slice(&tmp[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn test_e2e_hot_reload_from_path_updates_allowlist_canaries_toggles_and_fails_closed() {
    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("mkdir data");
    std::fs::write(data_dir.join("haldir-node.key"), "42".repeat(32)).expect("write node key");
    let db_path = data_dir.join("reload.db");
    let cfg_path = dir.path().join("haldir.toml");

    let upstream_app = Router::new().route(
        "/api/health",
        get(|| async { (StatusCode::OK, "real-upstream-ok") }),
    );
    let (upstream_addr, upstream_tx) = spawn_axum(upstream_app).await;

    let render_toml = |allowlist: &str, exploit_traps: bool, timeout_ms: u64| {
        format!(
            r#"
mode = "inline"
shadow_mode = false
allowlist_cidrs = [{allowlist}]
trusted_proxies = ["127.0.0.1/8"]
inline_decision_timeout_ms = {timeout_ms}

[http]
enabled = true
listen_addr = "127.0.0.1:0"
admin_listen_addr = "127.0.0.1:0"
upstream_url = "http://{upstream_addr}"
allowed_origin = "http://127.0.0.1"
exploit_traps = {exploit_traps}

[ssh]
enabled = false

[storage]
sqlite_path = "{}"

[canary]
secret_env = "HALDIR_TEST_UNSET_RELOAD_SECRET_ENV"
ingest_secret_env = "HALDIR_TEST_UNSET_RELOAD_INGEST_ENV"

[observability]
metrics_enabled = true
"#,
            db_path.to_string_lossy()
        )
    };

    std::fs::write(&cfg_path, render_toml("", false, 250)).expect("write initial toml");
    let initial_cfg = HaldirConfig::from_toml(
        &std::fs::read_to_string(&cfg_path).expect("read initial toml"),
    )
    .expect("parse initial toml");
    let initial_secrets = load_secrets_for_config(&initial_cfg).expect("load initial secrets");

    let rt = HaldirRuntime::start(
        initial_cfg,
        initial_secrets,
        RuntimeOptions {
            quiet: true,
            install_metrics: true,
        },
    )
    .await
    .expect("start runtime")
    .with_config_path(&cfg_path);
    assert_eq!(rt.config_path(), Some(cfg_path.as_path()));

    let http_addr = rt.http_addr().expect("http addr");
    let admin_addr = rt.admin_addr().expect("admin addr");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");

    // 1. Block 198.51.100.88 via a real stateless route canary hit on /_haldir/check.
    let initial_route_tok = rt.canary_engine().mint_stateless(
        CanaryKind::Route,
        CanaryId([0x91; 8]),
        haldir_core::DEFAULT_HTTP_ROUTE_SCOPE,
    );
    let trip_resp = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.88")
        .header("X-Forwarded-Uri", format!("/_internal/canary/{initial_route_tok}"))
        .send()
        .await
        .expect("trip route canary");
    assert_eq!(trip_resp.status(), StatusCode::FORBIDDEN);

    // Open a persistent HTTP/1.1 keep-alive TCP connection to admin_addr BEFORE reload.
    let mut keepalive = TcpStream::connect(admin_addr).await.expect("connect keepalive");
    let check_req = b"GET /_haldir/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.88\r\nX-Forwarded-Uri: /api/health\r\nConnection: keep-alive\r\n\r\n";
    keepalive.write_all(check_req).await.expect("write pre-reload check");
    let pre_reload_resp = read_http_response_on_keepalive(&mut keepalive).await;
    assert!(
        pre_reload_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 before reload, got:\n{pre_reload_resp}"
    );
    assert!(pre_reload_resp.to_ascii_lowercase().contains("x-haldir-decision: block"));

    // Confirm SSRF probe passes through to upstream while exploit_traps = false.
    let pre_trap = client
        .get(format!(
            "http://{http_addr}/api/health?u=http://169.254.169.254/latest/meta-data/iam/security-credentials/"
        ))
        .header("X-Forwarded-For", "198.51.100.60")
        .send()
        .await
        .expect("pre-reload exploit probe");
    assert_eq!(pre_trap.text().await.expect("pre-reload body"), "real-upstream-ok");

    let metrics_before = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .expect("metrics before")
        .text()
        .await
        .expect("metrics text before");
    let reloads_before = parse_prom_counter(&metrics_before, "haldir_config_reloads_total");
    let failed_before = parse_prom_counter(&metrics_before, "haldir_config_reload_failed_total");

    // 2. Edit haldir.toml on disk (add 198.51.100.88/32 allowlist + exploit_traps = true) AND
    // insert a new static route canary into SQLite, then hot-reload without restarting listeners.
    std::fs::write(&cfg_path, render_toml("\"198.51.100.88/32\"", true, 250))
        .expect("write updated toml");
    rt.store()
        .save_canary_async(&RegisteredCanary {
            id: CanaryId([0xD5; 8]),
            kind: CanaryKind::Route,
            token: "/_internal/live-reloaded-route".to_owned(),
            secret: None,
            scope: haldir_core::DEFAULT_HTTP_ROUTE_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: now_ms(),
        })
        .await
        .expect("insert new route canary into SQLite");

    let summary = rt.reload_from_path(&cfg_path).await.expect("hot-reload must succeed");
    assert_eq!(summary.allowlist_count, 1);
    assert!(summary.canary_count >= 1);
    assert!(!summary.shadow_mode);
    assert!(
        summary.restart_required.is_empty(),
        "expected no restart-required fields, got {:?}",
        summary.restart_required
    );

    // 2a. Reuse the EXACT SAME open keep-alive TCP socket -> 198.51.100.88 IMMEDIATELY gets 200 OK!
    keepalive.write_all(check_req).await.expect("write post-reload check on same socket");
    let post_reload_resp = read_http_response_on_keepalive(&mut keepalive).await;
    assert!(
        post_reload_resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK on same keep-alive socket after allowlist reload, got:\n{post_reload_resp}"
    );
    assert!(post_reload_resp.to_ascii_lowercase().contains("x-haldir-decision: allow"));

    // 2b. Newly inserted SQLite route canary immediately triggers from another IP.
    let new_canary_hit = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.77")
        .header("X-Forwarded-Uri", "/_internal/live-reloaded-route")
        .send()
        .await
        .expect("hit reloaded route canary");
    assert_eq!(new_canary_hit.status(), StatusCode::FORBIDDEN);
    assert_eq!(new_canary_hit.headers().get("x-haldir-decision").unwrap(), "block");

    // 2c. exploit_traps = true takes effect immediately on the inline listener.
    let post_trap = client
        .get(format!(
            "http://{http_addr}/api/health?u=http://169.254.169.254/latest/meta-data/iam/security-credentials/any-role"
        ))
        .header("X-Forwarded-For", "198.51.100.61")
        .send()
        .await
        .expect("post-reload exploit probe");
    assert_eq!(post_trap.status(), StatusCode::OK);
    let decoy = post_trap.text().await.expect("post-reload decoy body");
    assert!(decoy.contains("AKIA"), "expected exploit trap decoy after reload, got: {decoy}");

    let metrics_after = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .expect("metrics after")
        .text()
        .await
        .expect("metrics text after");
    assert_eq!(
        parse_prom_counter(&metrics_after, "haldir_config_reloads_total"),
        reloads_before + 1
    );

    // 3. Write invalid config (validation error + syntax error) -> fail closed, keep live config!
    std::fs::write(&cfg_path, render_toml("", false, 0)).expect("write invalid timeout toml");
    assert!(rt.reload_from_path(&cfg_path).await.is_err());

    std::fs::write(&cfg_path, "mode = [invalid toml").expect("write broken syntax toml");
    assert!(rt.reload_from_path(&cfg_path).await.is_err());

    let metrics_failed = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .expect("metrics after failed reload")
        .text()
        .await
        .expect("metrics text after failed reload");
    assert_eq!(
        parse_prom_counter(&metrics_failed, "haldir_config_reload_failed_total"),
        failed_before + 2
    );

    // Previous live config is 100% preserved on the same keep-alive socket and listener.
    keepalive.write_all(check_req).await.expect("write post-fail check on same socket");
    let preserved_resp = read_http_response_on_keepalive(&mut keepalive).await;
    assert!(
        preserved_resp.starts_with("HTTP/1.1 200 OK"),
        "expected preserved allowlist 200 OK after failed reload, got:\n{preserved_resp}"
    );
    let still_blocks_new_canary = client
        .get(format!("http://{admin_addr}/_haldir/check"))
        .header("X-Forwarded-For", "198.51.100.79")
        .header("X-Forwarded-Uri", "/_internal/live-reloaded-route")
        .send()
        .await
        .expect("check preserved reloaded canary");
    assert_eq!(still_blocks_new_canary.status(), StatusCode::FORBIDDEN);

    drop(keepalive);
    rt.shutdown().await.expect("shutdown runtime");
    let _ = upstream_tx.send(true);
}

#[cfg(unix)]
fn pick_non_ephemeral_port_pair(attempt: u16) -> (SocketAddr, SocketAddr) {
    // Stay outside Linux's default ephemeral range (32768..60999) and macOS's
    // (49152..65535) so sibling tests binding 127.0.0.1:0 cannot race on these ports.
    let pid_offset = u16::try_from(std::process::id() % 4_000).unwrap_or(0);
    let base = 24_100u16
        .saturating_add(pid_offset)
        .saturating_add(attempt.saturating_mul(64));
    let mut first: Option<(SocketAddr, std::net::TcpListener)> = None;
    for port in base..31_900 {
        let candidate = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        if let Ok(listener) = std::net::TcpListener::bind(candidate) {
            let addr = listener.local_addr().expect("bound addr");
            if let Some((first_addr, first_listener)) = first.take() {
                drop(first_listener);
                drop(listener);
                return (first_addr, addr);
            }
            first = Some((addr, listener));
        }
    }
    panic!("could not find two free loopback ports in 24100..31900");
}

#[cfg(unix)]
#[tokio::test]
async fn test_e2e_real_sighup_reloads_running_haldir_daemon_and_sigterm_stops_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("mkdir data");
    std::fs::write(data_dir.join("haldir-node.key"), "77".repeat(32)).expect("write node key");
    let db_path = data_dir.join("sighup.db");
    let cfg_path = dir.path().join("haldir.toml");

    let render_cfg = |main_addr: SocketAddr, admin_addr: SocketAddr, allowlist: &str| {
        format!(
            r#"
mode = "standalone"
shadow_mode = false
allowlist_cidrs = [{allowlist}]
trusted_proxies = ["127.0.0.1/8"]

[http]
enabled = true
listen_addr = "{main_addr}"
admin_listen_addr = "{admin_addr}"
allowed_origin = "http://{main_addr}"

[ssh]
enabled = false

[storage]
sqlite_path = "{}"

[canary]
secret_env = "HALDIR_TEST_UNSET_SIGHUP_SECRET"
ingest_secret_env = "HALDIR_TEST_UNSET_SIGHUP_INGEST"

[observability]
metrics_enabled = true
"#,
            db_path.to_string_lossy()
        )
    };

    let bin = env!("CARGO_BIN_EXE_haldir");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("reqwest client");

    let mut launched = None;
    for attempt in 0u16..5 {
        let (main_addr, admin_addr) = pick_non_ephemeral_port_pair(attempt);
        std::fs::write(&cfg_path, render_cfg(main_addr, admin_addr, ""))
            .expect("write initial sighup toml");

        let mut child = Command::new(bin)
            .args(["run", "--quiet", "--config"])
            .arg(&cfg_path)
            .spawn()
            .expect("spawn haldir run");

        let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut ready = false;
        while tokio::time::Instant::now() < ready_deadline {
            if let Ok(resp) = client.get(format!("http://{admin_addr}/metrics")).send().await
                && resp.status() == StatusCode::OK
            {
                ready = true;
                break;
            }
            if child.try_wait().expect("poll haldir child").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if ready {
            launched = Some((child, main_addr, admin_addr));
            break;
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    let (mut child, main_addr, admin_addr) =
        launched.expect("haldir child failed to start and expose /metrics after 5 attempts");
    let pid = child.id().to_string();

    // Edit haldir.toml on disk and deliver a real OS SIGHUP to the running daemon.
    std::fs::write(
        &cfg_path,
        render_cfg(main_addr, admin_addr, "\"198.51.100.88/32\""),
    )
    .expect("update sighup toml");
    let hup = Command::new("kill")
        .args(["-HUP", &pid])
        .status()
        .expect("send SIGHUP");
    assert!(hup.success(), "kill -HUP failed");

    // Verify haldir_config_reloads_total increments on the live process without restarting.
    let hup_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(resp) = client.get(format!("http://{admin_addr}/metrics")).send().await
            && let Ok(text) = resp.text().await
            && parse_prom_counter(&text, "haldir_config_reloads_total") >= 1
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < hup_deadline,
            "haldir_config_reloads_total did not increment after SIGHUP"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Deliver SIGTERM and verify clean exit code 0.
    let term = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(term.success(), "kill -TERM failed");
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("join wait")
        .expect("wait child");
    assert!(status.success(), "expected clean SIGTERM exit, got {status:?}");
}

/// Every renewal of a certificate reloads the configuration.
#[tokio::test]
async fn after_a_reload_the_shell_shows_the_same_keys_and_they_are_known() {
    let dir = TempDir::new().expect("tempdir");
    let nowhere: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let mut cfg = build_inline_config(&dir, nowhere, nowhere, nowhere, &dir.path().join("none.log"));
    (cfg.llm.enabled, cfg.tetragon.enabled, cfg.enforce.webhook_url) = (false, false, None);
    let secrets = || LoadedSecrets::from_parts(KeyRing::new(1, CANARY_SECRET, Vec::new()), NODE_SECRET, None, None, None);
    let runtime = HaldirRuntime::start(cfg.clone(), secrets(), RuntimeOptions { quiet: true, install_metrics: false }).await.expect("start");
    let (ssh, site) = (runtime.ssh_addr().expect("ssh"), runtime.http_addr().expect("http"));
    let key = async || {
        let mut session = connect_ssh_with_proxy_v2(ssh, Ipv4Addr::new(203, 0, 113, 40)).await;
        ssh_login(&mut session).await;
        let all = ssh_exec(&mut session, "find / -name .env -type f -exec cat {} +").await;
        all.lines().find_map(|line| line.strip_prefix("AWS_ACCESS_KEY_ID=")).unwrap_or_else(|| panic!("no key in {all}")).trim().to_owned()
    };
    let before = key().await;
    runtime.reload_config(cfg, secrets()).await.expect("reload");
    assert_eq!(key().await, before);
    let signed = format!("AWS4-HMAC-SHA256 Credential={before}/20261230/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00");
    let used = reqwest::Client::new().get(format!("http://{site}/")).header("X-Forwarded-For", "203.0.113.41").header("Authorization", signed);
    assert_eq!(used.send().await.expect("answer").status(), 403);
    runtime.shutdown().await.expect("stop");
}
