//! The request behind a ban is saved with it: an operator who asks "why?" gets the method and the path, and no secret.

use std::sync::Arc;
use std::time::Duration;

use haldir_core::{AuditRecord, CanaryEngine, DeploymentMode, HaldirConfig, KeyRing, WafMode};
use haldir_enforce::{BanTable, HEADER_SIGNATURE_256, compute_hmac_sha256_header};
use haldir_http::{HaldirHttpServer, HttpDeps, HttpServerConfig};
use haldir_storage::SqliteStore;
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::watch;

const SECRET: &[u8] = b"ingest-secret-of-the-test-0123456789";

struct Site {
    dir: TempDir,
    url: String,
    admin: String,
    client: reqwest::Client,
    _shutdown: watch::Sender<bool>,
}

/// A forward-auth server with the bait and the WAF.
fn site(change: impl FnOnce(&mut HaldirConfig)) -> Site {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
    let mut policy = HaldirConfig {
        mode: DeploymentMode::ForwardAuth,
        shadow_mode: false,
        trusted_proxies: vec!["127.0.0.1/8".parse().expect("cidr")],
        ..HaldirConfig::default()
    };
    policy.http.listen_addr = "127.0.0.1:0".to_owned();
    policy.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    policy.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    policy.http.inject_web_canaries = true;
    policy.waf.enabled = true;
    policy.waf.mode = WafMode::Block;
    change(&mut policy);
    let deps = HttpDeps {
        ban_table: Arc::new(BanTable::new(Vec::new())),
        canary_engine: Arc::new(CanaryEngine::new(KeyRing::new(1, [0x5B; 32], Vec::new()), Vec::new())),
        store: Some(store),
        llm: None,
        ingest_secret: Some(SECRET.to_vec()),
        node_secret: [0x33; 32],
        metrics_renderer: None,
    };
    let server = HaldirHttpServer::bind(HttpServerConfig::new(policy), deps).expect("bind");
    let url = format!("http://{}/_haldir/check", server.check_addr().expect("check addr"));
    let admin = format!("http://{}", server.admin_addr());
    let (shutdown, stop) = watch::channel(false);
    tokio::spawn(server.serve(stop));
    Site { dir, url, admin, client: reqwest::Client::new(), _shutdown: shutdown }
}

impl Site {
    async fn ask(&self, from: &str, method: &str, uri: &str) -> reqwest::Response {
        self.client
            .get(&self.url)
            .header("X-Forwarded-For", from)
            .header("X-Forwarded-Method", method)
            .header("X-Forwarded-Uri", uri)
            .send()
            .await
            .expect("check")
    }

    /// The JSON of the first `wanted` events, as they are on disk.
    async fn saved(&self, wanted: usize) -> Vec<String> {
        let db = Connection::open(self.dir.path().join("haldir.db")).expect("second connection");
        for _ in 0..100 {
            let mut stmt = db.prepare("SELECT record_json FROM audit_events ORDER BY id").expect("prepare");
            let rows: Vec<String> =
                stmt.query_map([], |row| row.get(0)).expect("query").collect::<Result<_, _>>().expect("rows");
            if rows.len() >= wanted {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no event was saved");
    }
}

fn request_of(event: &str) -> Value {
    serde_json::from_str::<Value>(event).expect("json")["request"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attack_is_saved_with_its_method_and_path() {
    let site = site(|_| {});
    site.ask("50.0.0.1", "POST", "/shop/search?q=1%27+OR+%271%27=%271&session=s3cr3t-of-a-visitor").await;
    let events = site.saved(1).await;
    assert_eq!(request_of(&events[0]), serde_json::json!({"method": "POST", "path": "/shop/search"}), "{}", events[0]);
    assert!(!events[0].contains("s3cr3t"), "the query may hold secrets: {}", events[0]);
    // What a version without the field reads, after a rollback.
    let old: AuditRecord = serde_json::from_str(&events[0]).expect("an older version reads it");
    assert!(old.reason.starts_with("zero_rule_waf:"), "{old:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_link_is_saved_without_its_token() {
    let site = site(|_| {});
    let page = site.ask("50.0.0.2", "GET", "/").await;
    let link = page.headers()["link"].to_str().expect("text").to_owned();
    let trap = link.split(['<', '>']).nth(1).expect("path").to_owned();
    site.ask("50.0.0.2", "GET", &trap).await;
    let events = site.saved(1).await;
    let (folder, token) = (trap.split('/').nth(1).expect("folder"), trap.rsplit('/').next().expect("token"));
    // The hash of the folder may look like a token as well.
    let saved = request_of(&events[0])["path"].as_str().expect("path").to_owned();
    assert!(saved.starts_with(&format!("/{folder}/")) && saved.ends_with("/[redacted]"), "{}", events[0]);
    assert!(!events[0].contains(token), "{}", events[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn in_shadow_mode_the_request_is_saved_too() {
    let site = site(|policy| policy.shadow_mode = true);
    let page = site.ask("50.0.0.3", "GET", "/").await;
    let link = page.headers()["link"].to_str().expect("text").to_owned();
    site.ask("50.0.0.3", "HEAD", link.split(['<', '>']).nth(1).expect("path")).await;
    let events = site.saved(1).await;
    assert_eq!(request_of(&events[0])["method"], "HEAD", "{}", events[0]);
}

/// Another system reports that somebody used a planted key. The event keeps saying "revoked", which is
/// what a SIEM reads, and the ban of the address leads to it.
#[tokio::test(flavor = "multi_thread")]
async fn the_ban_after_a_reported_key_leads_to_the_report() {
    let site = site(|_| {});
    let body = br#"{"kind":"api_key","token":"planted-elsewhere","source":"vault","actor_ip":"50.0.0.4"}"#;
    let answer = site
        .client
        .post(format!("{}/_haldir/ingest/canary-trip", site.admin))
        .header("Content-Type", "application/json")
        .header(HEADER_SIGNATURE_256, compute_hmac_sha256_header(SECRET, body).expect("hmac"))
        .body(body.to_vec())
        .send()
        .await
        .expect("ingest");
    assert_eq!(answer.status(), 202);
    let event: AuditRecord = serde_json::from_str(&site.saved(1).await[0]).expect("event");
    assert_eq!(event.action.map(|action| action.action_kind()), Some("revoke_credential"));
    let store = SqliteStore::open(&site.dir.path().join("haldir.db")).expect("second store");
    let [ban] = &store.load_bans_of_async(vec!["50.0.0.4".to_owned()], 9).await.expect("bans")[..] else {
        panic!("one ban")
    };
    assert_eq!(ban.event.as_ref().map(|event| event.record.reason.as_str()), Some("external_canary_ingest:vault"));
    let sql = Connection::open(site.dir.path().join("haldir.db")).expect("open");
    let apart = "SELECT COUNT(*) FROM canary_trips JOIN audit_events USING (actor_key, timestamp_ms)";
    assert_eq!(sql.query_row(apart, [], |row| row.get::<_, i64>(0)).expect("count"), 1, "one time for both");
}
