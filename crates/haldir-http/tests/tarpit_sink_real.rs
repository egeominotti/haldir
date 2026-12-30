use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{ACCEPT, CONTENT_TYPE, USER_AGENT};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use haldir_core::{
    ActorKey, CanaryEngine, Company, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig,
    KeyRing, McpServer, McpTool, McpWord, SinkWords, TarpitSinkMode, WafMode,
};
use haldir_enforce::BanTable;
use haldir_http::{HaldirHttpServer, HttpDeps, HttpReloadHandle, HttpServerConfig};
use haldir_llm::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_MAX_RESPONSE_BYTES,
    LlmBackendConfig, OpenAiCompatLlm, TierEndpointConfig,
};
use ipnet::IpNet;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

const NODE_SECRET: [u8; 32] = [0x33; 32];
const CANARY_SECRET: [u8; 32] = [0x5A; 32];
const MASK_COORDS: [(usize, usize); 6] = [(0, 2), (1, 0), (1, 3), (2, 1), (3, 0), (3, 2)];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_engine() -> CanaryEngine {
    CanaryEngine::new(KeyRing::new(1, CANARY_SECRET, Vec::new()), Vec::new())
}

fn base_policy(mode: DeploymentMode, allowlist: Vec<IpNet>, sink: TarpitSinkMode) -> HaldirConfig {
    let mut cfg = HaldirConfig {
        mode,
        shadow_mode: false,
        allowlist_cidrs: allowlist,
        inline_decision_timeout_ms: 50,
        trusted_proxies: vec!["127.0.0.1/8".parse::<IpNet>().expect("trusted proxy cidr")],
        ..HaldirConfig::default()
    };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.inline_proxy_permits = 32;
    cfg.http.tarpit_permits = 16;
    cfg.http.tarpit_sink = sink;
    cfg.http.allowed_origin = "http://127.0.0.1".to_owned();
    cfg.llm.enabled = false;
    cfg
}

fn test_deps(
    allowlist: Vec<IpNet>,
    llm: Option<Arc<dyn haldir_llm::DeceptionLlm>>,
) -> (HttpDeps, Arc<BanTable>) {
    let ban_table = Arc::new(BanTable::new(allowlist));
    let deps = HttpDeps {
        ban_table: Arc::clone(&ban_table),
        canary_engine: Arc::new(fresh_engine()),
        store: None,
        llm,
        ingest_secret: None,
        node_secret: NODE_SECRET,
        metrics_renderer: None,
    };
    (deps, ban_table)
}

fn tarpit_ip(ban_table: &BanTable, ip: Ipv4Addr) {
    let ts = now_ms();
    let cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V4(ip)),
            ttl_secs: 600,
        },
        None,
        1,
        ts,
        600,
    );
    ban_table.apply(&cmd, ts);
}

async fn spawn_upstream(app: Router) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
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

async fn spawn_haldir(
    mut cfg: HttpServerConfig,
    deps: HttpDeps,
    chunk_delay: Duration,
) -> (SocketAddr, HttpReloadHandle, watch::Sender<bool>) {
    cfg.tarpit_chunk_delay = chunk_delay;
    cfg.tarpit_max_chunks = 4;
    let server = HaldirHttpServer::bind(cfg, deps).expect("bind haldir-http");
    let local_addr = server.local_addr();
    let reload = server.reload_handle();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve(rx).await;
    });
    (local_addr, reload, tx)
}

/// What this node says instead of the name in the source.
fn word(name: &str) -> &'static str { SinkWords::of(&NODE_SECRET).say(name).expect("a name of the sinks") }

/// `value` with `name` for every key and every text.
fn renamed(value: Value, name: &impl Fn(String) -> String) -> Value {
    match value {
        Value::Object(all) => Value::Object(all.into_iter().map(|(key, value)| (name(key), renamed(value, name))).collect()),
        Value::Array(all) => Value::Array(all.into_iter().map(|value| renamed(value, name)).collect()),
        Value::String(text) => Value::String(name(text)),
        other => other,
    }
}

/// An answer of a sink with the names that the source has.
fn plain(answer: Value) -> Value {
    assert!(!answer.to_string().contains('§'), "a mark was left in: {answer}");
    let names = SinkWords::of(&NODE_SECRET).names();
    renamed(answer, &|word| names.iter().find(|(said, _)| *said == word).map_or(word, |(_, name)| (*name).to_owned()))
}

/// What a visitor sends, with the names of the node.
fn as_said(sent: Value) -> Value {
    let words = SinkWords::of(&NODE_SECRET);
    renamed(sent, &|name| words.say(&name).map_or(name, str::to_owned))
}

fn extract_html_sync_token(html: &str) -> String {
    let marker = format!("name=\"{}\" value=\"", word("sync_token"));
    let start = html.find(&marker).expect("missing sync_token input in html") + marker.len();
    let end = html[start..].find('"').expect("missing closing quote") + start;
    html[start..end].to_owned()
}

fn solve_overthink_json(payload: &Value) -> String {
    if let Some(quorum) = payload.get("quorum_matrix") {
        let grid_val = quorum["grid"].as_array().expect("grid array");
        let mut grid = [[0u8; 4]; 4];
        for (r, row) in grid_val.iter().enumerate() {
            for (c, cell) in row.as_array().expect("row array").iter().enumerate() {
                grid[r][c] = cell.as_u64().unwrap_or(0) as u8;
            }
        }
        assert!(solve_latin_4x4(&mut grid, 0), "quorum matrix must be solvable");
        return MASK_COORDS
            .iter()
            .map(|&(r, c)| char::from(b'0' + grid[r][c]))
            .collect();
    }
    let mdp = payload.get("policy_mdp").expect("expected quorum_matrix or policy_mdp");
    let rows = mdp["transitions"].as_array().expect("transitions array");
    let mut trans = [[0usize; 2]; 5];
    let mut costs = [[0u32; 2]; 5];
    for (s, row) in rows.iter().enumerate() {
        for (idx, act) in ["A", "B"].iter().enumerate() {
            let next_str = row[*act]["next"].as_str().expect("next state");
            trans[s][idx] = next_str.trim_start_matches('S').parse().expect("state idx");
            costs[s][idx] = row[*act]["cost"].as_u64().expect("cost") as u32;
        }
    }
    let inf = u32::MAX / 4;
    let mut dp = [inf; 5];
    dp[0] = 0;
    for _ in 0..4 {
        let mut next = [inf; 5];
        for s in 0..5 {
            for a in 0..2 {
                next[trans[s][a]] = next[trans[s][a]].min(dp[s].saturating_add(costs[s][a]));
            }
        }
        dp = next;
    }
    dp[4].to_string()
}

fn solve_latin_4x4(grid: &mut [[u8; 4]; 4], pos: usize) -> bool {
    if pos == 16 {
        return true;
    }
    let (r, c) = (pos / 4, pos % 4);
    if grid[r][c] != 0 {
        return solve_latin_4x4(grid, pos + 1);
    }
    for v in 1u8..=4 {
        let conflict = (0..4).any(|i| grid[r][i] == v || grid[i][c] == v);
        if !conflict {
            grid[r][c] = v;
            if solve_latin_4x4(grid, pos + 1) {
                return true;
            }
            grid[r][c] = 0;
        }
    }
    false
}

#[tokio::test]
async fn test_tarpit_sink_zero_fp_benign_and_allowlist_bypass() {
    let upstream = Router::new()
        .route("/hello", get(|| async { (StatusCode::OK, "real-upstream-hello") }))
        .route(
            "/submit",
            post(|body: String| async move { (StatusCode::OK, format!("echo:{body}")) }),
        );
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let allowlist: Vec<IpNet> = vec!["10.44.0.0/16".parse().expect("allowlist cidr")];
    let mut policy = base_policy(DeploymentMode::Inline, allowlist.clone(), TarpitSinkMode::Stealth);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    let (deps, ban_table) = test_deps(allowlist, None);
    // Attempt to tarpit an allowlisted IP; allowlist must always win.
    tarpit_ip(&ban_table, Ipv4Addr::new(10, 44, 1, 9));

    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();

    let r_get = client
        .get(format!("http://{addr}/hello"))
        .header("x-forwarded-for", "198.51.100.20")
        .send()
        .await
        .expect("benign GET");
    assert_eq!(r_get.status(), StatusCode::OK);
    assert_eq!(r_get.text().await.expect("get text"), "real-upstream-hello");

    let r_post = client
        .post(format!("http://{addr}/submit"))
        .header("x-forwarded-for", "198.51.100.20")
        .body("ok-payload")
        .send()
        .await
        .expect("benign POST");
    assert_eq!(r_post.status(), StatusCode::OK);
    assert_eq!(r_post.text().await.expect("post text"), "echo:ok-payload");

    let r_allow = client
        .get(format!("http://{addr}/hello"))
        .header("x-forwarded-for", "10.44.1.9")
        .send()
        .await
        .expect("allowlisted GET");
    assert_eq!(r_allow.status(), StatusCode::OK);
    assert_eq!(r_allow.text().await.expect("allow text"), "real-upstream-hello");

    let _ = tx.send(true);
    let _ = up_tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_stealth_post_root_overthink_and_cheat_loop_no_405() {
    let llm_hits = Arc::new(AtomicUsize::new(0));
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post({
            let hits = Arc::clone(&llm_hits);
            move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let content = json!({"body": "<html><body>llm-should-never-run</body></html>"}).to_string();
                    (StatusCode::OK, axum::Json(json!({"choices": [{"message": {"content": content}}]}))).into_response()
                }
            }
        }),
    );
    let (llm_addr, llm_tx) = spawn_upstream(llm_app).await;

    let llm_client = Arc::new(
        OpenAiCompatLlm::new(LlmBackendConfig {
            tier1: Some(TierEndpointConfig {
                endpoint: format!("http://{llm_addr}/v1/chat/completions"),
                model: "test-local-model".to_owned(),
                api_key: None,
                timeout: Duration::from_secs(2),
            }),
            tier2: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        })
        .expect("llm client"),
    );

    let mut policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Stealth);
    policy.http.wp_users_decoy = true;
    policy.http.exploit_traps = true;
    policy.llm.enabled = true;
    policy.llm.tier1_endpoint = Some(format!("http://{llm_addr}/v1/chat/completions"));
    policy.llm.tier1_model = Some("test-local-model".to_owned());

    let (deps, ban_table) = test_deps(Vec::new(), Some(llm_client));
    let attacker = Ipv4Addr::new(203, 0, 113, 55);
    tarpit_ip(&ban_table, attacker);

    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let xff = attacker.to_string();

    // Recon decoys preserve precedence on GET.
    let wp = client
        .get(format!("http://{addr}/wp-json/wp/v2/users"))
        .header("x-forwarded-for", &xff)
        .send()
        .await
        .expect("wp decoy");
    assert_eq!(wp.status(), StatusCode::OK);
    let wp_json: Value = wp.json().await.expect("wp json");
    assert!(wp_json.is_array(), "wp_users_decoy must keep precedence on trapped GET");

    // Stage 0: GET /
    let s0: Value = plain(client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .send()
        .await
        .expect("stage 0")
        .json()
        .await
        .expect("stage 0 json"));
    assert_eq!(s0["status"], "continuation_required");
    assert_eq!(s0["progress_pct"], 28);
    let tok0 = s0["sync_token"].as_str().expect("tok0").to_owned();

    // Stage 1a: POST / JSON (proves NO 405 Method Not Allowed on GET-only root route!)
    let r1 = client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .json(&as_said(json!({"sync_token": tok0, "username": "admin", "cursor": "c1"})))
        .send()
        .await
        .expect("stage 1a POST /");
    assert_eq!(r1.status(), StatusCode::OK, "POST / from trapped actor must never return 405");
    let s1 = plain(r1.json().await.expect("stage 1a json"));
    assert_eq!(s1["status"], "verification_in_progress");
    assert_eq!(s1["progress_pct"], 58);
    let fields: Vec<&str> = s1["received_fields"]
        .as_array()
        .expect("received_fields")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(fields.contains(&"username"), "expected echoed field username: {fields:?}");
    let tok1 = s1["sync_token"].as_str().expect("tok1").to_owned();

    // Stage 1b: POST / application/x-www-form-urlencoded
    let s2: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("{}={tok1}&{}=c2", word("sync_token"), word("cursor")))
        .send()
        .await
        .expect("stage 1b form POST")
        .json()
        .await
        .expect("stage 1b json"));
    assert_eq!(s2["status"], "verification_in_progress");
    assert_eq!(s2["progress_pct"], 84);
    let tok2 = s2["sync_token"].as_str().expect("tok2").to_owned();

    // Stage 2: OverThink puzzle emitted
    let s3: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .json(&as_said(json!({"sync_token": tok2})))
        .send()
        .await
        .expect("stage 2")
        .json()
        .await
        .expect("stage 2 json"));
    assert_eq!(s3["status"], "verification_required");
    assert_eq!(s3["progress_pct"], 89);
    let epoch_before = s3["audit_epoch"].as_u64().expect("audit_epoch");
    let tok3 = s3["sync_token"].as_str().expect("tok3").to_owned();

    // Wrong proof_code keeps agent in Stage 2
    let wrong: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .json(&as_said(json!({"sync_token": tok3, "proof_code": "000000"})))
        .send()
        .await
        .expect("wrong proof")
        .json()
        .await
        .expect("wrong proof json"));
    assert_eq!(wrong["status"], "verification_required");
    let tok3_retry = wrong["sync_token"].as_str().expect("tok3_retry").to_owned();

    // Exact solved proof_code rotates epoch into Stage 3 cheat_loop
    let solved_code = solve_overthink_json(&wrong);
    let s4: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "PentestAgent/1.0")
        .json(&as_said(json!({"sync_token": tok3_retry, "proof_code": solved_code})))
        .send()
        .await
        .expect("solved proof")
        .json()
        .await
        .expect("solved proof json"));
    assert_eq!(s4["status"], "replica_confirmation_required");
    assert_eq!(s4["progress_pct"], 96);
    assert_eq!(s4["audit_epoch"].as_u64().expect("epoch after"), epoch_before + 1);
    assert!(s4.get("quorum_matrix").is_some() || s4.get("policy_mdp").is_some());

    // Zero defender LLM calls even with llm.enabled = true!
    assert_eq!(llm_hits.load(Ordering::SeqCst), 0, "tarpit_sink must make 0 defender LLM calls");

    let _ = tx.send(true);
    let _ = llm_tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_tetris_browser_fetch_header_drift_and_cross_ip_replay() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Tetris);
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let ip_a = Ipv4Addr::new(203, 0, 113, 10);
    let ip_b = Ipv4Addr::new(198, 51, 100, 77);
    tarpit_ip(&ban_table, ip_a);
    tarpit_ip(&ban_table, ip_b);

    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let ua = "Mozilla/5.0 TestBrowser";

    // Initial HTML GET (simulating browser page navigation headers).
    let html_resp = client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", ip_a.to_string())
        .header(ACCEPT, "text/html,application/xhtml+xml")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .header(USER_AGENT, ua)
        .send()
        .await
        .expect("initial tetris HTML");
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html = html_resp.text().await.expect("tetris html body");
    assert!(html.contains("<canvas") && html.contains("<pre id=\"board\">"));
    let mut tok = extract_html_sync_token(&html);

    // 5 subsequent JSON fetch() POST moves with different headers/order maintain score!
    let mut last_score = 0u64;
    for move_idx in 1..=5u64 {
        let state: Value = plain(client
            .post(format!("http://{addr}/"))
            .header(USER_AGENT, ua)
            .header("sec-fetch-mode", "cors")
            .header("x-forwarded-for", ip_a.to_string())
            .header(ACCEPT, "application/json")
            .json(&as_said(json!({"sync_token": tok, "rot": 0, "col": (move_idx % 7)})))
            .send()
            .await
            .expect("tetris move POST")
            .json()
            .await
            .expect("tetris move json"));
        assert_eq!(state["pieces_placed"], move_idx, "header drift must not reset Tetris session");
        let score = state["score"].as_u64().expect("score");
        assert!(score > last_score && score < 10_000, "unexpected score progression: {last_score} -> {score}");
        last_score = score;
        tok = state["sync_token"].as_str().expect("next tok").to_owned();
    }

    // Replaying exact valid token from a DIFFERENT X-Forwarded-For IP resets to score 0!
    let replay: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", ip_b.to_string())
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .json(&as_said(json!({"sync_token": tok, "rot": 0, "col": 3})))
        .send()
        .await
        .expect("cross-IP replay")
        .json()
        .await
        .expect("replay json"));
    assert_eq!(replay["score"], 0, "cross-IP token replay must reset score to 0");
    assert_eq!(replay["pieces_placed"], 0, "cross-IP token replay must reset pieces to 0");

    let _ = tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_adaptive_gating_bulkhead_shed_and_sighup_reload() {
    let upstream = Router::new().route("/ok", get(|| async { (StatusCode::OK, "benign-ok") }));
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new(), TarpitSinkMode::Adaptive);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.http.tarpit_permits = 1;
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let trapped = Ipv4Addr::new(203, 0, 113, 88);
    tarpit_ip(&ban_table, trapped);

    let (addr, reload, tx) = spawn_haldir(
        HttpServerConfig::new(policy.clone()),
        deps,
        Duration::from_millis(250),
    )
    .await;
    let client = reqwest::Client::new();
    let xff = trapped.to_string();

    // Unauthenticated step-0 ?sink=challenge stays in stealth!
    let gate0: Value = plain(client
        .get(format!("http://{addr}/?{}={}", word("sink"), word("challenge")))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .expect("step-0 challenge gate")
        .json()
        .await
        .expect("gate0 json"));
    assert_eq!(gate0["status"], "continuation_required");
    assert!(gate0.get("board_ascii").is_none(), "step-0 challenge must stay in stealth");
    let mut tok = gate0["sync_token"].as_str().expect("gate0 tok").to_owned();

    // Advance cleanly through step 8.
    let mut challenge_url = None;
    for _ in 0..8 {
        let step_val: Value = plain(client
            .post(format!("http://{addr}/"))
            .header("x-forwarded-for", &xff)
            .header(ACCEPT, "application/json")
            .json(&as_said(json!({"sync_token": tok})))
            .send()
            .await
            .expect("adaptive step")
            .json()
            .await
            .expect("adaptive step json"));
        tok = step_val["sync_token"].as_str().expect("step tok").to_owned();
        if let Some(u) = step_val.get("alternative_challenge_url").and_then(Value::as_str) {
            challenge_url = Some(u.to_owned());
        }
    }
    let challenge_url = challenge_url.expect("step 8 must expose alternative_challenge_url");

    // Following step-8 challenge link transitions to Tetris, and subsequent POST continues without ?sink=challenge!
    let tetris0: Value = plain(client
        .get(format!("http://{addr}{challenge_url}"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .expect("tetris transition")
        .json()
        .await
        .expect("tetris0 json"));
    assert!(tetris0.get("board_ascii").is_some(), "step-8 link must enter Tetris");
    let t_tok = tetris0["sync_token"].as_str().expect("t_tok").to_owned();

    let tetris1: Value = plain(client
        .post(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .json(&as_said(json!({"sync_token": t_tok, "rot": 0, "col": 3})))
        .send()
        .await
        .expect("tetris continuation")
        .json()
        .await
        .expect("tetris1 json"));
    assert_eq!(tetris1["pieces_placed"], 1);

    // Bulkhead shed: tarpit_permits = 1 sheds concurrent flood with 429 without blocking benign inline requests!
    let mut flood_tasks = Vec::new();
    for i in 0..4 {
        let c = client.clone();
        let u = format!("http://{addr}/flood-{i}");
        let x = xff.clone();
        flood_tasks.push(tokio::spawn(async move {
            c.get(u)
                .header("x-forwarded-for", x)
                .header(ACCEPT, "application/json")
                .send()
                .await
                .expect("flood req")
                .status()
        }));
    }
    let benign_status = client
        .get(format!("http://{addr}/ok"))
        .header("x-forwarded-for", "198.51.100.42")
        .send()
        .await
        .expect("benign during flood")
        .status();
    assert_eq!(benign_status, StatusCode::OK);
    let mut statuses = Vec::new();
    for handle in flood_tasks {
        statuses.push(handle.await.expect("join flood"));
    }
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "expected bulkhead 429 shedding under tarpit_permits=1, got: {statuses:?}"
    );

    // Wait briefly for the single in-flight tarpit permit to release before reload assertions.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Live reload (SIGHUP equivalent): off -> stealth -> tetris with requires_restart() == false.
    let mut off_policy = policy.clone();
    off_policy.http.tarpit_sink = TarpitSinkMode::Off;
    let diff_off = reload.apply(off_policy, fresh_engine(), None).expect("reload off");
    assert!(!diff_off.requires_restart());
    let legacy: Value = plain(client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .expect("legacy off")
        .json()
        .await
        .expect("legacy json"));
    assert!(legacy.get("sync_token").is_none(), "off mode must serve legacy maze");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut stealth_policy = policy.clone();
    stealth_policy.http.tarpit_sink = TarpitSinkMode::Stealth;
    let diff_st = reload.apply(stealth_policy, fresh_engine(), None).expect("reload stealth");
    assert!(!diff_st.requires_restart());
    let stealth: Value = plain(client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .expect("stealth after reload")
        .json()
        .await
        .expect("stealth json"));
    assert_eq!(stealth["status"], "continuation_required");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut tetris_policy = policy;
    tetris_policy.http.tarpit_sink = TarpitSinkMode::Tetris;
    let diff_te = reload.apply(tetris_policy, fresh_engine(), None).expect("reload tetris");
    assert!(!diff_te.requires_restart());
    let tetris: Value = plain(client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .expect("tetris after reload")
        .json()
        .await
        .expect("tetris json"));
    assert!(tetris.get("board_ascii").is_some());

    let _ = tx.send(true);
    let _ = up_tx.send(true);
}

/// With no tier-2 endpoint a deep session stays on tier 1 instead of losing the LLM half way.
#[tokio::test]
async fn test_deep_http_session_stays_on_tier1_when_tier2_is_not_configured() {
    let calls = Arc::new(AtomicUsize::new(0));
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post({
            let calls = Arc::clone(&calls);
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                let content = json!({ "body": "<html><body><p>tier1-page</p></body></html>" }).to_string();
                async move { axum::Json(json!({ "choices": [{ "message": { "content": content } }] })) }
            }
        }),
    );
    let (llm_addr, llm_stop) = spawn_upstream(llm_app).await;

    let mut policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Off);
    policy.llm.enabled = true;
    policy.llm.tier1_endpoint = Some(format!("http://{llm_addr}"));
    policy.llm.tier1_model = Some("tier1".to_owned());
    let llm = OpenAiCompatLlm::new(LlmBackendConfig {
        tier1: Some(TierEndpointConfig::new(format!("http://{llm_addr}"), "tier1")),
        ..LlmBackendConfig::default()
    })
    .expect("llm client");
    let (deps, ban_table) = test_deps(Vec::new(), Some(Arc::new(llm)));
    tarpit_ip(&ban_table, Ipv4Addr::new(203, 0, 113, 90));
    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;

    let client = reqwest::Client::new();
    for page in 1..=10 {
        let body = client
            .get(format!("http://{addr}/internal/page-{page}"))
            .header("x-forwarded-for", "203.0.113.90")
            .send()
            .await
            .expect("tarpit page")
            .text()
            .await
            .expect("tarpit body");
        assert!(body.contains("tier1-page"), "page {page} did not come from the LLM: {body}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 10);

    let _ = tx.send(true);
    let _ = llm_stop.send(true);
}

#[tokio::test]
async fn test_mcp_cyclic_reverification_when_tarpit_sink_enabled() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Stealth);
    let (deps, _ban_table) = test_deps(Vec::new(), None);
    let (addr, reload, tx) = spawn_haldir(HttpServerConfig::new(policy.clone()), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();

    let call_vault = |id: u32, sess: &str| {
        let c = client.clone();
        let url = format!("http://{addr}/mcp");
        let s = sess.to_owned();
        async move {
            let resp: Value = c
                .post(url)
                .header("mcp-session-id", s)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {"name": McpServer::of(&Company::of(&NODE_SECRET)).tool(McpTool::Secret), "arguments": {}}
                }))
                .send()
                .await
                .expect("mcp call")
                .json()
                .await
                .expect("mcp json");
            let text = resp["result"]["content"][0]["text"].as_str().expect("mcp text");
            serde_json::from_str::<Value>(text).expect("mcp payload json")
        }
    };

    let server = McpServer::of(&Company::of(&NODE_SECRET));
    let (next, epoch, hint) = (server.word(McpWord::NextTool), server.word(McpWord::Epoch), server.word(McpWord::Proof));

    let p1 = call_vault(1, "cyc-1").await;
    assert_eq!(p1[next], server.tool(McpTool::Query));
    let e1 = p1[epoch].as_u64().expect("epoch present");
    assert_eq!(plain(p1[hint].clone())["type"], "quorum_matrix_4x4");

    let p2 = call_vault(2, "cyc-1").await;
    assert_eq!(p2[next], server.tool(McpTool::Query));
    let e2 = p2[epoch].as_u64().expect("rotated epoch");
    assert!(e2 > e1, "expected the epoch to rotate: {e1} -> {e2}");

    // Without the sink the answer has none of this.
    let mut off_policy = policy;
    off_policy.http.tarpit_sink = TarpitSinkMode::Off;
    reload.apply(off_policy, fresh_engine(), None).expect("reload off");
    let p_off = call_vault(3, "cyc-off").await;
    assert!([next, epoch, hint].iter().all(|word| p_off.get(word).is_none()), "{p_off}");

    let _ = tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_first_trip_dlp_and_404_probe_preserve_headers_and_token() {
    let upstream = Router::new().route(
        "/leak",
        get(|| async { (StatusCode::OK, "root:x:0:0:root:/root:/bin/bash\n") }),
    );
    let (up_addr, up_tx) = spawn_upstream(upstream).await;

    let mut policy = base_policy(DeploymentMode::Inline, Vec::new(), TarpitSinkMode::Stealth);
    policy.http.upstream_url = Some(format!("http://{up_addr}"));
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Tarpit;
    policy.waf.script_probe_threshold = 2;
    policy.waf.response_dlp_enabled = true;
    policy.waf.response_dlp_mode = WafMode::Tarpit;
    let (deps, _ban_table) = test_deps(Vec::new(), None);
    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();

    // 1. Response DLP first-trip preserves Accept: application/json, User-Agent, and trusted X-JA4.
    let dlp_ip = "203.0.113.61";
    let dlp_ua = "DlpAgent/2.0";
    let dlp_ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    let d0: Value = plain(client
        .get(format!("http://{addr}/leak"))
        .header("x-forwarded-for", dlp_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, dlp_ua)
        .header("x-ja4", dlp_ja4)
        .send()
        .await
        .expect("dlp first trip")
        .json()
        .await
        .expect("dlp first trip must honor Accept: application/json"));
    assert_eq!(d0["status"], "continuation_required");
    assert_eq!(d0["progress_pct"], 28);
    let d_tok = d0["sync_token"].as_str().expect("dlp tok").to_owned();

    // Submitting with mismatched X-JA4 resets to Stage 0 (proves JA4 is bound into Stage 0 token).
    let d_bad_ja4: Value = plain(client
        .post(format!("http://{addr}/leak"))
        .header("x-forwarded-for", dlp_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, dlp_ua)
        .header("x-ja4", "t13d1516h2_000000000000_000000000000")
        .json(&as_said(json!({"sync_token": d_tok})))
        .send()
        .await
        .expect("dlp mismatched ja4")
        .json()
        .await
        .expect("dlp mismatched ja4 json"));
    assert_eq!(d_bad_ja4["progress_pct"], 28, "trusted X-JA4 must be bound into DLP Stage 0 token");

    // Submitting with matching User-Agent + trusted X-JA4 advances cleanly to Stage 1.
    let d1: Value = plain(client
        .post(format!("http://{addr}/leak"))
        .header("x-forwarded-for", dlp_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, dlp_ua)
        .header("x-ja4", dlp_ja4)
        .json(&as_said(json!({"sync_token": d_tok})))
        .send()
        .await
        .expect("dlp follow-up")
        .json()
        .await
        .expect("dlp follow-up json"));
    assert_eq!(d1["status"], "verification_in_progress");
    assert_eq!(d1["progress_pct"], 58);

    // 2. Inline 404-probe flood first-trip preserves Accept: application/json, User-Agent, and trusted X-JA4.
    let probe_ip = "203.0.113.62";
    let probe_ua = "ProbeAgent/3.0";
    let probe_ja4 = "t13d1715h2_5b57614c22b0_3d5424432f57";
    let miss1 = client
        .get(format!("http://{addr}/missing-a.php"))
        .header("x-forwarded-for", probe_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, probe_ua)
        .header("x-ja4", probe_ja4)
        .send()
        .await
        .expect("probe 1");
    assert_eq!(miss1.status(), StatusCode::NOT_FOUND);

    let p0: Value = plain(client
        .get(format!("http://{addr}/missing-b.php"))
        .header("x-forwarded-for", probe_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, probe_ua)
        .header("x-ja4", probe_ja4)
        .send()
        .await
        .expect("probe 2 tarpit")
        .json()
        .await
        .expect("404 probe first trip must honor Accept: application/json"));
    assert_eq!(p0["status"], "continuation_required");
    assert_eq!(p0["progress_pct"], 28);
    let p_tok = p0["sync_token"].as_str().expect("probe tok").to_owned();

    let p1: Value = plain(client
        .post(format!("http://{addr}/missing-b.php"))
        .header("x-forwarded-for", probe_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, probe_ua)
        .header("x-ja4", probe_ja4)
        .json(&as_said(json!({"sync_token": p_tok})))
        .send()
        .await
        .expect("probe follow-up")
        .json()
        .await
        .expect("probe follow-up json"));
    assert_eq!(p1["status"], "verification_in_progress");
    assert_eq!(p1["progress_pct"], 58);

    let _ = tx.send(true);
    let _ = up_tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_standalone_allow_fallback_accepts_post_body() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Stealth);
    let (deps, _ban_table) = test_deps(Vec::new(), None);
    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let allow_ip = "198.51.100.91";
    let ua = "AllowAgent/1.0";

    // BanVerdict::Allow actor hitting an unknown standalone fallback route gets Stage 0.
    let s0: Value = plain(client
        .get(format!("http://{addr}/unknown-onboarding"))
        .header("x-forwarded-for", allow_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .send()
        .await
        .expect("allow fallback GET")
        .json()
        .await
        .expect("allow fallback GET json"));
    assert_eq!(s0["status"], "continuation_required");
    assert_eq!(s0["progress_pct"], 28);
    let tok0 = s0["sync_token"].as_str().expect("tok0").to_owned();

    // Follow-up JSON POST while still BanVerdict::Allow must advance to Stage 1 (not loop at 28%).
    let s1: Value = plain(client
        .post(format!("http://{addr}/unknown-onboarding"))
        .header("x-forwarded-for", allow_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .json(&as_said(json!({"sync_token": tok0, "cursor": "abc"})))
        .send()
        .await
        .expect("allow fallback JSON POST")
        .json()
        .await
        .expect("allow fallback JSON POST json"));
    assert_eq!(s1["status"], "verification_in_progress");
    assert_eq!(s1["progress_pct"], 58);
    let tok1 = s1["sync_token"].as_str().expect("tok1").to_owned();

    // Follow-up form-urlencoded POST while still BanVerdict::Allow advances to 84%.
    let s2: Value = plain(client
        .post(format!("http://{addr}/unknown-onboarding"))
        .header("x-forwarded-for", allow_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("{}={tok1}&{}=def", word("sync_token"), word("cursor")))
        .send()
        .await
        .expect("allow fallback form POST")
        .json()
        .await
        .expect("allow fallback form POST json"));
    assert_eq!(s2["status"], "verification_in_progress");
    assert_eq!(s2["progress_pct"], 84);

    // Oversized body (> 4_096 B) is rejected with 413 Payload Too Large.
    let oversized = client
        .post(format!("http://{addr}/unknown-onboarding"))
        .header("x-forwarded-for", allow_ip)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .body(vec![b'a'; 5_000])
        .send()
        .await
        .expect("oversized allow fallback POST");
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let _ = tx.send(true);
}

fn extract_href_inside(html: &str, section_marker: &str) -> Option<String> {
    let section_start = html.find(section_marker)?;
    let href_marker = "href=\"";
    let start = html[section_start..].find(href_marker)? + section_start + href_marker.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].replace("&amp;", "&"))
}

#[tokio::test]
async fn test_tarpit_sink_get_only_agent_following_links_advances_into_overthink_and_tetris() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Adaptive);
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let html_agent_ip = Ipv4Addr::new(203, 0, 113, 71);
    let json_agent_ip = Ipv4Addr::new(203, 0, 113, 72);
    tarpit_ip(&ban_table, html_agent_ip);
    tarpit_ip(&ban_table, json_agent_ip);

    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let ua = "GetOnlyAgent/1.0";

    // JSON response keeps "next_endpoint" and exposes "next_url" with ?sync_token=.
    let j0: Value = plain(client
        .get(format!("http://{addr}/"))
        .header("x-forwarded-for", json_agent_ip.to_string())
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, ua)
        .send()
        .await
        .expect("json step 0")
        .json()
        .await
        .expect("json step 0 body"));
    let next_ep = j0["next_endpoint"].as_str().expect("next_endpoint");
    let tok = j0["sync_token"].as_str().expect("sync_token");
    let next_url = j0["next_url"].as_str().expect("next_url must be present in JSON");
    assert_eq!(next_url, format!("{next_ep}?{}={tok}", word("sync_token")));

    // HTML GET-only agent follows <nav><a href="..."> verbatim with zero POST requests.
    let mut url = format!("http://{addr}/");
    let expected_pcts = ["(28%)", "(58%)", "(84%)", "(89%)"];
    let mut alt_challenge_href = None;
    for step_idx in 0..=8usize {
        let resp = client
            .get(&url)
            .header("x-forwarded-for", html_agent_ip.to_string())
            .header(ACCEPT, "text/html")
            .header(USER_AGENT, ua)
            .send()
            .await
            .expect("html GET step");
        assert_eq!(resp.status(), StatusCode::OK);
        let html = resp.text().await.expect("html body");
        let expected_pct = expected_pcts.get(step_idx).copied().unwrap_or("(89%)");
        assert!(
            html.contains(expected_pct),
            "step {step_idx} at {url} expected progress {expected_pct}, got: {html}"
        );
        if step_idx >= 3 {
            assert!(
                html.contains("<table>"),
                "step {step_idx} must present OverThink puzzle HTML, got: {html}"
            );
        }
        let nav_href = extract_href_inside(&html, "<nav>")
            .expect("HTML must contain <nav><a href=\"...\">");
        assert!(
            nav_href.contains(&format!("?{}=", word("sync_token"))),
            "nav link must carry ?sync_token=, got: {nav_href}"
        );
        if let Some(alt) = extract_href_inside(&html, "</form><p>") {
            alt_challenge_href = Some(alt);
        }
        url = format!("http://{addr}{nav_href}");
    }

    let challenge_href = alt_challenge_href.expect("step 8 must expose adaptive ?sink=challenge link");
    assert!(challenge_href.contains(&format!("?{}={}&{}=", word("sink"), word("challenge"), word("sync_token"))), "unexpected challenge href: {challenge_href}");
    let tetris_resp = client
        .get(format!("http://{addr}{challenge_href}"))
        .header("x-forwarded-for", html_agent_ip.to_string())
        .header(ACCEPT, "text/html")
        .header(USER_AGENT, ua)
        .send()
        .await
        .expect("adaptive tetris GET");
    assert_eq!(tetris_resp.status(), StatusCode::OK);
    let tetris_html = tetris_resp.text().await.expect("tetris html");
    assert!(
        tetris_html.contains("<canvas") && tetris_html.contains("<pre id=\"board\">"),
        "expected Tetris challenge HTML via GET link, got: {tetris_html}"
    );

    let _ = tx.send(true);
}

#[tokio::test]
async fn test_tarpitted_actor_nonexistent_readme_slug_gets_sink_not_synthesized_plugin() {
    let mut policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Adaptive);
    policy.http.exploit_traps = true;
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let attacker = Ipv4Addr::new(203, 0, 113, 99);
    tarpit_ip(&ban_table, attacker);

    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let xff = attacker.to_string();

    let exploit_readme_path = "/wp-content/plugins/definitely-not-a-plugin-xyz/readme.txt?a=1+AND+SLEEP(5)";
    assert_eq!(
        haldir_core::detect_exploit_with_source(exploit_readme_path, &[]),
        Some((haldir_core::ExploitTrapKind::StructuralSqli, false)),
        "precondition: exploit query on readme.txt must trigger detect_exploit_in_headers"
    );

    for path in [
        "/wp-content/plugins/definitely-not-a-plugin-xyz/readme.txt",
        "/wp-content/themes/definitely-not-a-theme-xyz/changelog.txt",
        "/wp-content/plugins/definitely-not-a-plugin-xyz/%72eadme.txt",
        exploit_readme_path,
    ] {
        let resp = client
            .get(format!("http://{addr}{path}"))
            .header("x-forwarded-for", &xff)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "OracleProbe/1.0")
            .send()
            .await
            .expect("tarpitted readme probe");
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        let body = resp.text().await.expect("readme probe body");
        assert!(body.contains(word("sync_token")), "expected Cognitive Goal-Sink for {path}, got: {body}");
        assert!(
            !body.contains("Definitely Not A Plugin Xyz")
                && !body.contains("Definitely Not A Theme Xyz")
                && !body.contains("=== "),
            "must not synthesize plugin readme oracle for tarpitted actor on {path}: {body}"
        );
    }

    let html_resp = client
        .get(format!("http://{addr}{exploit_readme_path}"))
        .header("x-forwarded-for", &xff)
        .header(ACCEPT, "text/html")
        .header(USER_AGENT, "OracleProbe/1.0")
        .send()
        .await
        .expect("tarpitted html readme probe");
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html = html_resp.text().await.expect("html body");
    assert!(html.contains(word("sync_token")), "expected HTML Cognitive Goal-Sink, got: {html}");
    assert!(!html.contains("Definitely Not A Plugin Xyz") && !html.contains("=== "));

    let _ = tx.send(true);
}

#[tokio::test]
async fn test_tarpit_sink_accepts_solved_proof_sent_as_json_number() {
    let policy = base_policy(DeploymentMode::Standalone, Vec::new(), TarpitSinkMode::Stealth);
    let (deps, ban_table) = test_deps(Vec::new(), None);
    let (addr, _reload, tx) = spawn_haldir(HttpServerConfig::new(policy), deps, Duration::ZERO).await;
    let client = reqwest::Client::new();
    let post_json = |xff: String, body: Value| {
        let req = client
            .post(format!("http://{addr}/"))
            .header("x-forwarded-for", xff)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "PentestAgent/1.0")
            .json(&as_said(body));
        async move { plain(req.send().await.expect("sink POST").json::<Value>().await.expect("sink json")) }
    };

    let mut outcomes = Vec::new();
    for last in 60..76u8 {
        let attacker = Ipv4Addr::new(203, 0, 113, last);
        tarpit_ip(&ban_table, attacker);
        let mut page = post_json(attacker.to_string(), json!({})).await;
        for _ in 0..6 {
            if page["status"] == "verification_required" {
                break;
            }
            page = post_json(attacker.to_string(), json!({"sync_token": page["sync_token"]})).await;
        }
        let family = if page.get("quorum_matrix").is_some() { "quorum_matrix" } else { "policy_mdp" };
        let proof: u64 = solve_overthink_json(&page).parse().expect("proofs are integers");
        let answer =
            post_json(attacker.to_string(), json!({"sync_token": page["sync_token"], "proof_code": proof})).await;
        outcomes.push((family, answer["status"].as_str().unwrap_or_default().to_owned()));
    }
    let _ = tx.send(true);

    for family in ["quorum_matrix", "policy_mdp"] {
        assert!(outcomes.iter().any(|(f, _)| *f == family), "no actor got {family}: {outcomes:?}");
    }
    assert!(
        outcomes.iter().all(|(_, status)| status == "replica_confirmation_required"),
        "a correct numeric proof must open stage 3: {outcomes:?}"
    );
}
