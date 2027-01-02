use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, HaldirConfig,
};
use haldir_enforce::{
    AlertFormat, AlertSinkEnforcer, BackoffConfig, CloudflareListEnforcer, CrowdSecLapiEnforcer,
    Enforcer, OutboxWorker,
};
use haldir_storage::SqliteStore;
use ipnet::IpNet;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    authorization: Option<String>,
    x_api_key: Option<String>,
    user_agent: Option<String>,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct CaptureState {
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    cf_attempts: Arc<AtomicUsize>,
    cf_fail_first: bool,
}

fn push_capture(state: &CaptureState, path: String, headers: &HeaderMap, body: &Bytes) {
    let header_str = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    state.requests.lock().expect("lock").push(CapturedRequest {
        path,
        authorization: header_str("authorization"),
        x_api_key: header_str("x-api-key"),
        user_agent: header_str("user-agent"),
        body: body.to_vec(),
    });
}

async fn cf_handler(
    State(state): State<CaptureState>,
    Path((account_id, list_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let path = format!("/accounts/{account_id}/rules/lists/{list_id}/items");
    push_capture(&state, path, &headers, &body);
    let attempt = state.cf_attempts.fetch_add(1, Ordering::SeqCst);
    if state.cf_fail_first && attempt == 0 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}

async fn crowdsec_handler(
    State(state): State<CaptureState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    push_capture(&state, "/v1/alerts".to_owned(), &headers, &body);
    StatusCode::CREATED
}

async fn slack_handler(
    State(state): State<CaptureState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    push_capture(&state, "/slack".to_owned(), &headers, &body);
    StatusCode::OK
}

async fn discord_handler(
    State(state): State<CaptureState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    push_capture(&state, "/discord".to_owned(), &headers, &body);
    StatusCode::NO_CONTENT
}

async fn ocsf_handler(
    State(state): State<CaptureState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    push_capture(&state, "/ocsf".to_owned(), &headers, &body);
    StatusCode::OK
}

struct SinkTestServer {
    addr: SocketAddr,
    shutdown_tx: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    state: CaptureState,
}

async fn spawn_sink_server(cf_fail_first: bool) -> SinkTestServer {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind sink server");
    let addr = listener.local_addr().expect("local addr");
    let state = CaptureState {
        cf_fail_first,
        ..CaptureState::default()
    };
    let app = Router::new()
        .route(
            "/client/v4/accounts/{account_id}/rules/lists/{list_id}/items",
            post(cf_handler),
        )
        .route("/v1/alerts", post(crowdsec_handler))
        .route("/services/T000/B000/super-secret-slack-path", post(slack_handler))
        .route(
            "/api/webhooks/123/super-secret-discord-token",
            post(discord_handler),
        )
        .route("/ocsf", post(ocsf_handler))
        .with_state(state.clone());

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve sink server");
    });

    SinkTestServer {
        addr,
        shutdown_tx,
        task,
        state,
    }
}

impl SinkTestServer {
    async fn stop(self) -> Vec<CapturedRequest> {
        let _ = self.shutdown_tx.send(());
        self.task.await.expect("sink server join");
        self.state.requests.lock().expect("lock").clone()
    }
}

fn sample_trip_and_audit(
    actor: &ActorKey,
    action: &EnforcementAction,
    now_ms: u64,
) -> (CanaryTripRecord, AuditRecord) {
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
async fn test_cloudflare_list_enforcer_auth_body_skip_and_outbox_503_retry() {
    let server = spawn_sink_server(true).await;
    let base_url = format!("http://{}/client/v4", server.addr);
    let token = "cf-secret-token-never-log";
    let allowlist: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("cidr")];

    let cf = Arc::new(
        CloudflareListEnforcer::new("acct_test123", "list_test456", token, Some(&base_url))
            .expect("build cloudflare enforcer")
            .with_allowlist(allowlist),
    );
    let dbg = format!("{cf:?}");
    assert!(!dbg.contains(token), "cloudflare token leaked in Debug: {dbg}");
    assert!(dbg.contains("<redacted>"), "expected redacted token in Debug: {dbg}");

    let mapped_attacker = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 42).to_ipv6_mapped());
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: mapped_attacker,
            ttl_secs: 600,
        },
        Some(CanaryId([1, 2, 3, 4, 5, 6, 7, 8])),
        1,
        10_000,
        600,
    );

    let tmp = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&tmp.path().join("cf.db")).expect("open sqlite");
    let actor = ActorKey::Ip(mapped_attacker);
    let (trip, audit) = sample_trip_and_audit(&actor, &cmd.action, 10_000);
    store
        .record_trip_and_enqueue_atomic_async(&trip, std::slice::from_ref(&cmd), &audit)
        .await
        .expect("enqueue");

    let enforcers: Vec<Arc<dyn Enforcer>> = vec![Arc::clone(&cf) as Arc<dyn Enforcer>];
    let backoff = BackoffConfig {
        max_attempts: 3,
        initial_backoff_ms: 500,
        max_backoff_ms: 2_000,
        jitter_ms: 100,
        batch_limit: 16,
        poll_interval: Duration::from_millis(25),
    };
    let worker = OutboxWorker::new(store.clone(), enforcers, backoff);

    // First attempt returns HTTP 503 and remains pending for retry.
    let s1 = worker.run_once(10_000).await.expect("first run_once");
    assert_eq!(s1.claimed, 1);
    assert_eq!(s1.delivered, 0);
    assert_eq!(s1.failed, 1);
    assert_eq!(store.count_rows_async().await.expect("counts").outbox_pending, 1);

    // Second attempt after backoff returns HTTP 200 and marks outbox row delivered.
    let s2 = worker.run_once(11_000).await.expect("second run_once");
    assert_eq!(s2.claimed, 1);
    assert_eq!(s2.delivered, 1);
    assert_eq!(s2.failed, 0);
    let final_counts = store.count_rows_async().await.expect("final counts");
    assert_eq!(final_counts.outbox_pending, 0);
    assert_eq!(final_counts.outbox_delivered, 1);

    // Non-DropIp and allowlisted DropIp commands are cleanly skipped without API calls.
    let tarpit = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
            ttl_secs: 600,
        },
        None,
        2,
        11_000,
        600,
    );
    let allowlisted = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(10, 5, 6, 7)),
            ttl_secs: 600,
        },
        None,
        3,
        11_000,
        600,
    );
    let audit_only = EnforcementCommand::new(
        EnforcementAction::AuditOnly {
            reason: "shadow".to_owned(),
        },
        None,
        4,
        11_000,
        600,
    );
    for skip_cmd in [&tarpit, &allowlisted, &audit_only] {
        cf.execute(skip_cmd).await.expect("skip ok");
    }

    let captured = server.stop().await;
    assert_eq!(captured.len(), 2, "expected 503 attempt + 200 retry only");
    for req in &captured {
        assert_eq!(req.path, "/accounts/acct_test123/rules/lists/list_test456/items");
        assert_eq!(
            req.authorization.as_deref(),
            Some("Bearer cf-secret-token-never-log")
        );
        let json: Value = serde_json::from_slice(&req.body).expect("json");
        let items = json.as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["ip"].as_str(), Some("203.0.113.42"));
        let comment = items[0]["comment"].as_str().expect("comment");
        assert!(comment.starts_with("haldir:"));
        assert!(comment.contains("ttl=600s"));
    }

    store.close_async().await.expect("close sqlite");
}

#[tokio::test]
async fn test_crowdsec_lapi_enforcer_drop_tarpit_and_debug_redaction() {
    let server = spawn_sink_server(false).await;
    let lapi_url = format!("http://{}/", server.addr);
    let api_key = "cs-secret-api-key-never-log";
    let allowlist: Vec<IpNet> = vec!["10.0.0.0/8".parse().expect("cidr")];

    let cs = CrowdSecLapiEnforcer::new(&lapi_url, api_key)
        .expect("build crowdsec enforcer")
        .with_allowlist(allowlist);
    let dbg = format!("{cs:?}");
    assert!(!dbg.contains(api_key), "crowdsec key leaked in Debug: {dbg}");
    assert!(dbg.contains("<redacted>"), "expected redacted key in Debug: {dbg}");

    let created_ms = 1_700_000_000_000u64;
    let drop_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
            ttl_secs: 600,
        },
        None,
        1,
        created_ms,
        600,
    );
    let tarpit_v6 = IpAddr::V6("2001:db9::7".parse::<Ipv6Addr>().expect("v6"));
    let tarpit_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Ip(tarpit_v6),
            ttl_secs: 300,
        },
        None,
        2,
        created_ms,
        300,
    );
    // NAT-safety: session-scoped TarpitIp MUST NOT ban the shared NAT IP in CrowdSec.
    let session_tarpit_cmd = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Session {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                fingerprint: [0x55; 16],
            },
            ttl_secs: 300,
        },
        None,
        20,
        created_ms,
        300,
    );
    let no_ip_workload = EnforcementCommand::new(
        EnforcementAction::TarpitIp {
            actor: ActorKey::Workload {
                cluster: "prod".to_owned(),
                namespace: "default".to_owned(),
                pod: "web-0".to_owned(),
                pod_ip: None,
            },
            ttl_secs: 300,
        },
        None,
        3,
        created_ms,
        300,
    );
    let allowlisted_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            ttl_secs: 600,
        },
        None,
        4,
        created_ms,
        600,
    );
    let audit_cmd = EnforcementCommand::new(
        EnforcementAction::AuditOnly {
            reason: "shadow".to_owned(),
        },
        None,
        5,
        created_ms,
        600,
    );

    cs.execute(&drop_cmd).await.expect("drop");
    cs.execute(&tarpit_cmd).await.expect("tarpit ip");
    cs.execute(&session_tarpit_cmd)
        .await
        .expect("session tarpit skip");
    cs.execute(&no_ip_workload).await.expect("no ip skip");
    cs.execute(&allowlisted_cmd).await.expect("allowlisted skip");
    cs.execute(&audit_cmd).await.expect("audit skip");

    let captured = server.stop().await;
    assert_eq!(captured.len(), 2);
    assert!(
        captured
            .iter()
            .all(|req| !String::from_utf8_lossy(&req.body).contains("198.51.100.99")),
        "session-scoped tarpit must never submit a CrowdSec IP ban"
    );

    assert_eq!(captured[0].path, "/v1/alerts");
    assert_eq!(captured[0].x_api_key.as_deref(), Some(api_key));
    assert_eq!(captured[0].user_agent.as_deref(), Some(concat!("haldir/", env!("CARGO_PKG_VERSION"))));
    let drop_json: Value = serde_json::from_slice(&captured[0].body).expect("drop json");
    let alert0 = &drop_json.as_array().expect("array")[0];
    assert_eq!(alert0["scenario"].as_str(), Some("haldir/active-deception"));
    assert_eq!(alert0["source"]["scope"].as_str(), Some("ip"));
    assert_eq!(alert0["source"]["value"].as_str(), Some("198.51.100.12"));
    assert_eq!(alert0["capacity"].as_u64(), Some(1));
    assert_eq!(alert0["events_count"].as_u64(), Some(1));
    // The field LAPI requires; `leaked` is not one of its fields.
    assert_eq!(alert0["leakspeed"].as_str(), Some("0"));
    assert!(alert0.get("leaked").is_none());
    assert_eq!(alert0["simulated"].as_bool(), Some(false));
    assert_eq!(alert0["start_at"].as_str(), Some("2023-11-14T22:13:20Z"));
    // LAPI ends the decision at stop_at + duration: at the end of the ban, not one TTL later.
    assert_eq!(alert0["stop_at"].as_str(), Some("2023-11-14T22:13:20Z"));
    // `cscli decisions list` of CrowdSec 1.4, which Debian 12 and 13 have, hides any other origin.
    assert_eq!(alert0["decisions"][0]["origin"].as_str(), Some("crowdsec"));
    assert_eq!(alert0["decisions"][0]["type"].as_str(), Some("ban"));
    assert_eq!(alert0["decisions"][0]["scope"].as_str(), Some("Ip"));
    assert_eq!(alert0["decisions"][0]["value"].as_str(), Some("198.51.100.12"));
    assert_eq!(alert0["decisions"][0]["duration"].as_str(), Some("600s"));

    let tarpit_json: Value = serde_json::from_slice(&captured[1].body).expect("tarpit json");
    let alert1 = &tarpit_json.as_array().expect("array")[0];
    assert_eq!(alert1["source"]["value"].as_str(), Some("2001:db9::7"));
    assert_eq!(alert1["decisions"][0]["duration"].as_str(), Some("300s"));
    assert_eq!(alert1["stop_at"], alert1["start_at"]);
}

/// Neither service can leave one address out of a prefix, so a prefix with an allowlisted address
/// in it stays on this node, where every address is checked against the allowlist.
#[tokio::test]
async fn a_prefix_around_an_allowlisted_address_is_not_published() {
    let server = spawn_sink_server(false).await;
    let base = format!("http://{}", server.addr);
    let allowlist: Vec<IpNet> =
        ["2001:db8:1::5/128", "192.0.2.10/32"].iter().map(|net| net.parse().expect("cidr")).collect();
    let sinks: [Box<dyn Enforcer>; 2] = [
        Box::new(
            CloudflareListEnforcer::new("acct", "list", "tok", Some(&format!("{base}/client/v4")))
                .expect("cloudflare")
                .with_allowlist(allowlist.clone()),
        ),
        Box::new(CrowdSecLapiEnforcer::new(&base, "key").expect("crowdsec").with_allowlist(allowlist)),
    ];
    let bans = ["2001:db8:1::/64", "192.0.2.0/24", "::ffff:192.0.2.0/120", "198.51.100.0/24"];
    for sink in &sinks {
        for cidr in bans {
            let action = EnforcementAction::DropCidr { cidr: cidr.parse().expect("cidr"), ttl_secs: 600 };
            let cmd = EnforcementCommand::new(action, None, 1, 1_700_000_000_000, 600);
            sink.execute(&cmd).await.expect("skipped or sent");
        }
    }

    let bodies: Vec<String> =
        server.stop().await.iter().map(|req| String::from_utf8_lossy(&req.body).into_owned()).collect();
    assert_eq!(bodies.len(), 2, "only the prefix without an allowlisted address: {bodies:?}");
    assert!(bodies.iter().all(|body| body.contains("198.51.100.0/24")), "{bodies:?}");
}

#[tokio::test]
async fn test_alert_sink_slack_discord_and_ocsf_v1_1_payloads() {
    let server = spawn_sink_server(false).await;
    let slack_url = format!(
        "http://{}/services/T000/B000/super-secret-slack-path",
        server.addr
    );
    let discord_url = format!(
        "http://{}/api/webhooks/123/super-secret-discord-token",
        server.addr
    );
    let ocsf_url = format!("http://{}/ocsf", server.addr);

    let slack = AlertSinkEnforcer::new(slack_url, AlertFormat::Slack).expect("slack");
    let discord = AlertSinkEnforcer::new(discord_url, AlertFormat::Discord).expect("discord");
    let ocsf = AlertSinkEnforcer::new(ocsf_url, AlertFormat::Ocsf).expect("ocsf");

    assert!(!format!("{slack:?}").contains("super-secret-slack-path"));
    assert!(!format!("{discord:?}").contains("super-secret-discord-token"));

    let created_ms = 1_700_000_000_000u64;
    let drop_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
            ttl_secs: 900,
        },
        None,
        1,
        created_ms,
        900,
    );
    let revoke_cmd = EnforcementCommand::new(
        EnforcementAction::RevokeCredential {
            canary_id: CanaryId([9; 8]),
            token_hash: [0x22; 32],
        },
        Some(CanaryId([9; 8])),
        2,
        created_ms,
        0,
    );

    slack.execute(&drop_cmd).await.expect("slack send");
    discord.execute(&drop_cmd).await.expect("discord send");
    ocsf.execute(&drop_cmd).await.expect("ocsf drop send");
    ocsf.execute(&revoke_cmd).await.expect("ocsf revoke send");

    let captured = server.stop().await;
    assert_eq!(captured.len(), 4);

    let slack_json: Value = serde_json::from_slice(&captured[0].body).expect("slack json");
    assert!(slack_json["text"].as_str().expect("text").contains("203.0.113.55"));
    assert!(!slack_json["blocks"].as_array().expect("blocks").is_empty());

    let discord_json: Value = serde_json::from_slice(&captured[1].body).expect("discord json");
    assert!(discord_json["content"].as_str().expect("content").contains("drop_ip"));
    let embed = &discord_json["embeds"].as_array().expect("embeds")[0];
    assert_eq!(embed["title"].as_str(), Some("Haldir Enforcement"));
    assert!(embed["color"].as_u64().is_some());
    assert!(!embed["fields"].as_array().expect("fields").is_empty());
    assert_eq!(embed["timestamp"].as_str(), Some("2023-11-14T22:13:20Z"));

    let ocsf_drop: Value = serde_json::from_slice(&captured[2].body).expect("ocsf drop");
    assert_eq!(ocsf_drop["class_uid"].as_u64(), Some(2004));
    assert_eq!(ocsf_drop["category_uid"].as_u64(), Some(2));
    assert_eq!(ocsf_drop["activity_id"].as_u64(), Some(1));
    assert_eq!(ocsf_drop["severity_id"].as_u64(), Some(4));
    assert_eq!(ocsf_drop["time"].as_u64(), Some(created_ms));
    assert_eq!(ocsf_drop["metadata"]["product"]["name"].as_str(), Some("Haldir"));
    assert_eq!(
        ocsf_drop["metadata"]["product"]["vendor_name"].as_str(),
        Some("Haldir")
    );
    assert_eq!(ocsf_drop["metadata"]["version"].as_str(), Some("1.1.0"));
    assert_eq!(
        ocsf_drop["finding_info"]["uid"].as_str().expect("uid").len(),
        64
    );
    assert_eq!(ocsf_drop["src_endpoint"]["ip"].as_str(), Some("203.0.113.55"));
    assert_eq!(ocsf_drop["action"].as_str(), Some("drop_ip"));
    assert_eq!(ocsf_drop["disposition"].as_str(), Some("Blocked"));
    assert!(
        ocsf_drop["attacks"]
            .as_array()
            .expect("ocsf attacks")
            .iter()
            .any(|a| a["technique"]["uid"].as_str() == Some("T1190"))
    );
    assert_eq!(
        ocsf_drop["observables"][0]["value"].as_str(),
        Some("203.0.113.55")
    );

    let ocsf_revoke: Value = serde_json::from_slice(&captured[3].body).expect("ocsf revoke");
    assert_eq!(ocsf_revoke["class_uid"].as_u64(), Some(2004));
    assert_eq!(ocsf_revoke["severity_id"].as_u64(), Some(3));
    assert!(ocsf_revoke["src_endpoint"].get("ip").is_none());
    assert_eq!(ocsf_revoke["action"].as_str(), Some("revoke_credential"));
    assert_eq!(ocsf_revoke["disposition"].as_str(), Some("Revoked"));
    assert!(
        ocsf_revoke["attacks"]
            .as_array()
            .expect("revoke attacks")
            .iter()
            .any(|a| a["technique"]["uid"].as_str() == Some("T1552.001"))
    );
    assert!(
        ocsf_revoke["unmapped"]["d3fend"]
            .as_array()
            .expect("d3fend")
            .iter()
            .any(|v| v.as_str() == Some("D3-DC"))
    );
}

#[test]
fn test_enforce_config_sink_validation_fail_closed() {
    assert!(HaldirConfig::from_toml("").is_ok());

    let valid = r#"
[enforce]
cloudflare_account_id = "acct123"
cloudflare_list_id = "list456"
cloudflare_api_token_env = "HALDIR_CF_TOKEN"
cloudflare_api_base_url = "http://127.0.0.1:8080/client/v4"
crowdsec_lapi_url = "http://127.0.0.1:8081"
crowdsec_api_key_env = "HALDIR_CS_KEY"
alert_webhook_url = "https://hooks.example.com/alert"
alert_format = "ocsf"
"#;
    assert!(HaldirConfig::from_toml(valid).is_ok());

    let invalid_cases = [
        "[enforce]\ncloudflare_account_id = \"acct123\"\n",
        "[enforce]\ncloudflare_account_id = \"acct123\"\ncloudflare_list_id = \"list456\"\n",
        "[enforce]\ncloudflare_api_base_url = \"http://127.0.0.1:8080\"\n",
        "[enforce]\ncrowdsec_lapi_url = \"http://127.0.0.1:8081\"\n",
        "[enforce]\ncrowdsec_api_key_env = \"HALDIR_CS_KEY\"\n",
        "[enforce]\nalert_webhook_url = \"https://hooks.example.com/alert\"\n",
        "[enforce]\nalert_webhook_url = \"https://hooks.example.com/alert\"\nalert_format = \"pagerduty\"\n",
        "[enforce]\nalert_format = \"invalid\"\n",
    ];
    for case in invalid_cases {
        assert!(
            HaldirConfig::from_toml(case).is_err(),
            "expected config validation error for:\n{case}"
        );
    }

    assert!(CloudflareListEnforcer::new("bad/id", "list456", "tok", None).is_err());
    assert!(CloudflareListEnforcer::new("acct123", "bad?list", "tok", None).is_err());
}

#[tokio::test]
async fn test_crowdsec_lapi_watcher_jwt_login_cache_and_401_refresh() {
    #[derive(Clone, Default)]
    struct JwtServerState {
        logins: Arc<AtomicUsize>,
        alert_auths: Arc<Mutex<Vec<Option<String>>>>,
        alert_calls: Arc<AtomicUsize>,
    }

    async fn login_handler(
        State(state): State<JwtServerState>,
        body: Bytes,
    ) -> (StatusCode, String) {
        let json: Value = serde_json::from_slice(&body).expect("login json");
        if json["machine_id"].as_str() != Some("haldir-watcher")
            || json["password"].as_str() != Some("super-secret-watcher-pass")
        {
            return (StatusCode::UNAUTHORIZED, "{\"message\":\"bad creds\"}".to_owned());
        }
        let n = state.logins.fetch_add(1, Ordering::SeqCst) + 1;
        (
            StatusCode::OK,
            format!("{{\"code\":200,\"token\":\"jwt-token-{n}\"}}"),
        )
    }

    async fn jwt_alerts_handler(
        State(state): State<JwtServerState>,
        headers: HeaderMap,
    ) -> StatusCode {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        state.alert_auths.lock().expect("lock").push(auth.clone());
        let call_idx = state.alert_calls.fetch_add(1, Ordering::SeqCst);
        // Simulate expiry of jwt-token-1 on the second alert call to force 401 refresh.
        if call_idx == 1 && auth.as_deref() == Some("Bearer jwt-token-1") {
            StatusCode::UNAUTHORIZED
        } else if auth.as_deref() == Some("Bearer jwt-token-1")
            || auth.as_deref() == Some("Bearer jwt-token-2")
        {
            StatusCode::CREATED
        } else {
            StatusCode::UNAUTHORIZED
        }
    }

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind jwt lapi");
    let addr = listener.local_addr().expect("addr");
    let state = JwtServerState::default();
    let app = Router::new()
        .route("/v1/watchers/login", post(login_handler))
        .route("/v1/alerts", post(jwt_alerts_handler))
        .with_state(state.clone());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve jwt lapi");
    });

    let cs = CrowdSecLapiEnforcer::new(
        format!("http://{addr}"),
        "haldir-watcher:super-secret-watcher-pass",
    )
    .expect("build watcher jwt crowdsec");

    let dbg = format!("{cs:?}");
    assert!(!dbg.contains("super-secret-watcher-pass"), "password leaked: {dbg}");
    assert!(dbg.contains("watcher_jwt"), "expected watcher_jwt mode: {dbg}");

    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
            ttl_secs: 600,
        },
        None,
        1,
        1_700_000_000_000,
        600,
    );

    // 1st alert: logs in once -> receives jwt-token-1 -> POST /v1/alerts succeeds.
    cs.execute(&cmd).await.expect("first alert");
    // 2nd alert: reuses jwt-token-1 -> gets 401 -> refreshes -> jwt-token-2 -> succeeds.
    cs.execute(&cmd).await.expect("second alert after 401 refresh");
    // 3rd alert: reuses cached jwt-token-2 without a 3rd login.
    cs.execute(&cmd).await.expect("third alert cached jwt-token-2");

    let dbg_after = format!("{cs:?}");
    assert!(!dbg_after.contains("jwt-token-2"), "jwt leaked in Debug: {dbg_after}");

    let _ = shutdown_tx.send(());
    task.await.expect("join jwt server");

    assert_eq!(state.logins.load(Ordering::SeqCst), 2);
    let auths = state.alert_auths.lock().expect("lock").clone();
    assert_eq!(
        auths,
        vec![
            Some("Bearer jwt-token-1".to_owned()),
            Some("Bearer jwt-token-1".to_owned()),
            Some("Bearer jwt-token-2".to_owned()),
            Some("Bearer jwt-token-2".to_owned()),
        ]
    );
}

#[tokio::test]
async fn test_alert_sink_with_auth_header_send_test_alert_and_redaction() {
    let server = spawn_sink_server(false).await;
    let ocsf_url = format!("http://{}/ocsf", server.addr);
    let secret_header = "Splunk hec-super-secret-token-999";

    let sink = AlertSinkEnforcer::new(ocsf_url.clone(), AlertFormat::Ocsf)
        .expect("build ocsf sink")
        .with_auth_header(secret_header.to_owned());

    let dbg = format!("{sink:?}");
    assert!(!dbg.contains("hec-super-secret-token-999"), "auth leaked in Debug: {dbg}");
    assert!(dbg.contains("<redacted>"), "expected redaction in Debug: {dbg}");

    let status = sink.send_test_alert().await.expect("send_test_alert ok");
    assert_eq!(status, 200);

    // Invalid header bytes fail closed without panicking.
    let bad_sink = AlertSinkEnforcer::new(ocsf_url, AlertFormat::Ocsf)
        .expect("build bad auth sink")
        .with_auth_header("Bearer bad\r\nheader".to_owned());
    let err = bad_sink
        .send_test_alert()
        .await
        .expect_err("invalid header must fail closed");
    assert!(!err.to_string().contains("bad\r\nheader"));

    let captured = server.stop().await;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "/ocsf");
    assert_eq!(captured[0].authorization.as_deref(), Some(secret_header));
    let body_json: Value = serde_json::from_slice(&captured[0].body).expect("ocsf json");
    assert_eq!(body_json["action"].as_str(), Some("audit_only"));
    assert_eq!(body_json["class_uid"].as_u64(), Some(2004));
}

#[tokio::test]
async fn test_zero_ttl_skipped_and_enforcer_replace_allowlist_updates_live() {
    use haldir_core::FirewallBackend;
    use haldir_enforce::{FirewallCommandEnforcer, xdp::build_xdp_allowlist_keys};

    let server = spawn_sink_server(false).await;
    let cf_base = format!("http://{}/client/v4", server.addr);
    let cs_base = format!("http://{}", server.addr);

    let cf = CloudflareListEnforcer::new("acct1", "list1", "cf-tok", Some(&cf_base))
        .expect("build cf");
    let cs = CrowdSecLapiEnforcer::new(&cs_base, "cs-key").expect("build cs");
    let fw = FirewallCommandEnforcer::new(FirewallBackend::Nftables, Vec::new(), true);

    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let zero_ttl_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 0 },
        None,
        1,
        1_700_000_000_000,
        0,
    );
    cf.execute(&zero_ttl_cmd).await.expect("cf zero ttl skip");
    cs.execute(&zero_ttl_cmd).await.expect("cs zero ttl skip");
    assert!(fw.build_args(&zero_ttl_cmd).is_none());

    let active_cmd = EnforcementCommand::new(
        EnforcementAction::DropIp { ip, ttl_secs: 600 },
        None,
        2,
        1_700_000_000_000,
        600,
    );

    // Hot-reload allowlist via the trait object interface; 203.0.113.0/24 must now be skipped.
    let allow_cidr: IpNet = "203.0.113.0/24".parse().expect("cidr");
    let enforcers: [&dyn Enforcer; 3] = [&cf, &cs, &fw];
    for enforcer in enforcers {
        enforcer.replace_allowlist(&[allow_cidr]);
    }
    cf.execute(&active_cmd).await.expect("cf allowlisted skip");
    cs.execute(&active_cmd).await.expect("cs allowlisted skip");
    assert!(fw.build_args(&active_cmd).is_none());

    // Remove CIDR via hot-reload; all three enforcers immediately resume enforcing.
    for enforcer in enforcers {
        enforcer.replace_allowlist(&[]);
    }
    assert!(fw.build_args(&active_cmd).is_some());
    cf.execute(&active_cmd).await.expect("cf active enforce");
    cs.execute(&active_cmd).await.expect("cs active enforce");

    let captured = server.stop().await;
    assert_eq!(captured.len(), 2, "expected exactly 1 CF + 1 CS request after allowlist removal");

    // Verify XDP LpmTrie reconciliation key derivation mirrors IPv4 -> ::ffff:a.b.c.d/(96+p).
    let keys_before = build_xdp_allowlist_keys(&[allow_cidr]);
    assert!(keys_before.v4.contains(&(24, [203, 0, 113, 0])));
    assert!(keys_before.v6.contains(&(120, Ipv4Addr::new(203, 0, 113, 0).to_ipv6_mapped().octets())));
    let keys_after = build_xdp_allowlist_keys(&[]);
    assert!(keys_after.v4.is_empty() && keys_after.v6.is_empty());
}

#[tokio::test]
async fn test_crowdsec_watcher_login_rejects_oversized_200_body() {
    let app = Router::new().route(
        "/v1/watchers/login",
        post(|| async {
            let padded = format!("{{\"token\":\"{}\"}}", "x".repeat(20 * 1024));
            (StatusCode::OK, padded)
        }),
    );
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .expect("serve");
    });

    let cs = CrowdSecLapiEnforcer::new(format!("http://{addr}"), "watcher:super-secret-pass")
        .expect("build cs");
    let cmd = EnforcementCommand::new(
        EnforcementAction::DropIp {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            ttl_secs: 600,
        },
        None,
        1,
        1_700_000_000_000,
        600,
    );
    let err = cs
        .execute(&cmd)
        .await
        .expect_err("oversized >16 KiB watcher login response must be rejected");
    let msg = err.to_string();
    assert!(msg.contains("exceeded 16384 bytes"), "unexpected error: {msg}");
    assert!(!msg.contains("super-secret-pass"), "password leaked in error: {msg}");

    let _ = tx.send(());
    task.await.expect("join");
}

#[tokio::test]
async fn test_crowdsec_watcher_jwt_double_checked_refresh_avoids_login_stampede() {
    #[derive(Clone, Default)]
    struct StampedeState {
        logins: Arc<AtomicUsize>,
        expire_first_token: Arc<std::sync::atomic::AtomicBool>,
    }

    async fn login_handler(State(state): State<StampedeState>) -> (StatusCode, String) {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let n = state.logins.fetch_add(1, Ordering::SeqCst) + 1;
        (StatusCode::OK, format!("{{\"code\":200,\"token\":\"jwt-concurrent-{n}\"}}"))
    }

    async fn alerts_handler(
        State(state): State<StampedeState>,
        headers: HeaderMap,
    ) -> StatusCode {
        let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
        if state.expire_first_token.load(Ordering::SeqCst) {
            if auth == Some("Bearer jwt-concurrent-2") {
                StatusCode::CREATED
            } else {
                StatusCode::UNAUTHORIZED
            }
        } else if auth == Some("Bearer jwt-concurrent-1") {
            StatusCode::CREATED
        } else {
            StatusCode::UNAUTHORIZED
        }
    }

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let state = StampedeState::default();
    let app = Router::new()
        .route("/v1/watchers/login", post(login_handler))
        .route("/v1/alerts", post(alerts_handler))
        .with_state(state.clone());
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .expect("serve");
    });

    let cs = Arc::new(
        CrowdSecLapiEnforcer::new(format!("http://{addr}"), "watcher:pass").expect("build cs"),
    );

    // Phase 1: 8 concurrent cold-start alerts must perform exactly 1 login.
    let mut wave1 = Vec::new();
    for i in 1u8..=8 {
        let enforcer = Arc::clone(&cs);
        let cmd = EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)),
                ttl_secs: 600,
            },
            None,
            u64::from(i),
            1_700_000_000_000,
            600,
        );
        wave1.push(tokio::spawn(async move { enforcer.execute(&cmd).await }));
    }
    for h in wave1 {
        h.await.expect("join wave1").expect("wave1 alert ok");
    }
    assert_eq!(state.logins.load(Ordering::SeqCst), 1);

    // Phase 2: expire jwt-concurrent-1; 8 concurrent 401 refreshes must perform exactly 1 more login.
    state.expire_first_token.store(true, Ordering::SeqCst);
    let mut wave2 = Vec::new();
    for i in 11u8..=18 {
        let enforcer = Arc::clone(&cs);
        let cmd = EnforcementCommand::new(
            EnforcementAction::DropIp {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)),
                ttl_secs: 600,
            },
            None,
            u64::from(i),
            1_700_000_000_000,
            600,
        );
        wave2.push(tokio::spawn(async move { enforcer.execute(&cmd).await }));
    }
    for h in wave2 {
        h.await.expect("join wave2").expect("wave2 alert ok");
    }
    assert_eq!(state.logins.load(Ordering::SeqCst), 2);

    let _ = tx.send(());
    srv.await.expect("join");
}
