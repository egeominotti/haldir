//! How addresses leave a Cloudflare list and a CrowdSec LAPI again, with loopback servers that keep
//! what they are told.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand,
};
use haldir_enforce::{
    BackoffConfig, BanTable, CloudflareListEnforcer, CrowdSecLapiEnforcer, Enforcer, OutboxWorker, Release,
};
use haldir_storage::{ENTRY_DRIVERS, SqliteStore};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn drop_ip(raw: &str, created_at_ms: u64, ttl_secs: u64) -> EnforcementCommand {
    let action = EnforcementAction::DropIp { ip: raw.parse().expect("ip"), ttl_secs };
    EnforcementCommand::new(action, None, 1, created_at_ms, ttl_secs)
}

fn unban(net: &str) -> Release {
    Release { target: net.parse().expect("net"), unban: true }
}

fn ended(net: &str) -> Release {
    Release { unban: false, ..unban(net) }
}

fn query(uri: &Uri) -> HashMap<String, String> {
    let url = reqwest::Url::parse(&format!("http://localhost{uri}")).expect("url");
    url.query_pairs().into_owned().collect()
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

/// Returns the entries that stay, with the end of their ban in seconds.
async fn release(driver: &dyn Enforcer, releases: &[Release]) -> Result<Vec<(String, u64)>, String> {
    assert!(ENTRY_DRIVERS.contains(&driver.name()), "an unban does not reach {}", driver.name());
    let kept = driver.entries().expect("keeps entries").release(releases).await.map_err(|err| err.to_string())?;
    Ok(kept.into_iter().map(|(target, ends_ms)| (target.to_string(), ends_ms / 1_000)).collect())
}

/// A list whose changes are applied by an operation, some time after they were accepted.
#[derive(Default)]
struct List {
    items: Vec<Value>,
    /// Changes that are accepted but not applied: the operation, how often it has still to be asked
    /// for, and what it does.
    changes: Vec<(String, usize, Change)>,
    next_id: usize,
    deleted: usize,
    page: usize,
    fail_deletes: bool,
    is_full: bool,
}

enum Change {
    Add(Vec<Value>),
    Delete(Vec<Value>),
}

impl List {
    fn accept(&mut self, change: Change) -> String {
        self.next_id += 1;
        let operation = format!("op{}", self.next_id);
        self.changes.push((operation.clone(), 2, change));
        operation
    }

    fn apply(&mut self, change: Change) {
        match change {
            Change::Add(new) => {
                for mut item in new {
                    self.next_id += 1;
                    item["id"] = json!(format!("item{}", self.next_id));
                    // An address is on the list once.
                    self.items.retain(|old| old["ip"] != item["ip"]);
                    self.items.push(item);
                }
            }
            Change::Delete(ids) => {
                self.deleted += ids.len();
                self.items.retain(|item| !ids.iter().any(|gone| gone["id"] == item["id"]));
            }
        }
    }

    fn addresses(&self) -> Vec<&str> {
        self.items.iter().filter_map(|item| item["ip"].as_str()).collect()
    }
}

type Shared = Arc<Mutex<List>>;

fn authorized(headers: &HeaderMap) -> bool {
    headers.get("authorization").is_some_and(|value| value == "Bearer cf-token")
}

async fn add_items(State(list): State<Shared>, headers: HeaderMap, body: Bytes) -> (StatusCode, String) {
    if !authorized(&headers) {
        return (StatusCode::FORBIDDEN, String::new());
    }
    let new = serde_json::from_slice(&body).expect("items");
    let id = list.lock().expect("lock").accept(Change::Add(new));
    (StatusCode::OK, json!({ "success": true, "result": { "operation_id": id } }).to_string())
}

async fn list_items(
    State(list): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, String) {
    let query = query(&uri);
    if !authorized(&headers) {
        return (StatusCode::FORBIDDEN, String::new());
    }
    let list = list.lock().expect("lock");
    let from: usize = query.get("cursor").map_or(0, |cursor| cursor.parse().expect("cursor"));
    let asked: usize = query["per_page"].parse().expect("per_page");
    let to = (from + asked.min(list.page.max(1))).min(list.items.len());
    let after = if to < list.items.len() { json!({ "after": to.to_string() }) } else { json!({}) };
    let reply = json!({ "success": true, "result": list.items[from..to], "result_info": { "cursors": after } });
    (StatusCode::OK, reply.to_string())
}

async fn delete_items(State(list): State<Shared>, headers: HeaderMap, body: Bytes) -> (StatusCode, String) {
    if !authorized(&headers) {
        return (StatusCode::FORBIDDEN, String::new());
    }
    let body: Value = serde_json::from_slice(&body).expect("body");
    let ids = body["items"].as_array().expect("items").clone();
    let id = list.lock().expect("lock").accept(Change::Delete(ids));
    (StatusCode::OK, json!({ "success": true, "result": { "operation_id": id } }).to_string())
}

async fn operation(State(list): State<Shared>, Path(id): Path<String>) -> (StatusCode, String) {
    let mut list = list.lock().expect("lock");
    let Some(at) = list.changes.iter().position(|(operation, _, _)| *operation == id) else {
        return (StatusCode::NOT_FOUND, String::new());
    };
    if list.changes[at].1 > 0 {
        list.changes[at].1 -= 1;
        return (StatusCode::OK, json!({ "result": { "id": id, "status": "running" } }).to_string());
    }
    // One after the other, in the order in which they were accepted.
    let earlier: Vec<_> = list.changes.drain(..at).collect();
    earlier.into_iter().for_each(|(_, _, change)| list.apply(change));
    let (_, _, change) = list.changes.remove(0);
    if list.fail_deletes && matches!(change, Change::Delete(_)) {
        let result = json!({ "id": id, "status": "failed", "error": "list is locked" });
        return (StatusCode::OK, json!({ "result": result }).to_string());
    }
    if list.is_full && matches!(change, Change::Add(_)) {
        let result = json!({ "id": id, "status": "failed", "error": "too many items" });
        return (StatusCode::OK, json!({ "result": result }).to_string());
    }
    list.apply(change);
    (StatusCode::OK, json!({ "result": { "id": id, "status": "completed" } }).to_string())
}

async fn cloudflare() -> (Shared, Arc<CloudflareListEnforcer>) {
    let list = Shared::default();
    list.lock().expect("lock").page = 2;
    let app = Router::new()
        .route("/accounts/acct/rules/lists/list/items", get(list_items).post(add_items).delete(delete_items))
        .route("/accounts/acct/rules/lists/bulk_operations/{id}", get(operation))
        .with_state(Arc::clone(&list));
    let base = format!("http://{}", serve(app).await);
    let sink = CloudflareListEnforcer::new("acct", "list", "cf-token", Some(&base)).expect("sink");
    (list, Arc::new(sink))
}

fn look(list: &Shared) -> MutexGuard<'_, List> {
    list.lock().expect("lock")
}

/// Only what Haldir added goes, and only for the target of the release, wherever it is on the list.
#[tokio::test]
async fn an_unban_takes_the_items_of_haldir_off_the_cloudflare_list_and_no_others() {
    let (list, sink) = cloudflare().await;
    look(&list).apply(Change::Add(vec![
        json!({ "ip": "192.0.2.1", "comment": "office" }),
        json!({ "ip": "192.0.2.2" }),
        json!({ "ip": "192.0.2.3", "comment": "haldir:0011223344556677 ttl=3600s" }),
        json!({ "ip": "192.0.2.0/24", "comment": "haldir:0011223344556677 ttl=3600s" }),
        json!({ "ip": "2001:db8::/64", "comment": "haldir:0011223344556677 ttl=3600s" }),
    ]));
    // Accepted, but not on the list yet when the unban comes.
    sink.execute(&drop_ip("203.0.113.7", now_ms(), 3_600)).await.expect("ban");
    assert_eq!(look(&list).addresses().len(), 5);

    let targets = ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "2001:db8::/64", "203.0.113.7/32", "198.51.100.1/32"];
    release(sink.as_ref(), &targets.map(unban)).await.expect("release");
    assert_eq!(look(&list).addresses(), ["192.0.2.1", "192.0.2.2", "192.0.2.0/24"]);
    assert_eq!(look(&list).deleted, 3);
}

/// Two nodes share a list, and an address is on it once. When the ban of one ends, the address stays
/// for the other. An unban is for both.
#[tokio::test]
async fn an_ended_ban_leaves_the_item_of_a_node_that_banned_later() {
    let (list, sink) = cloudflare().await;
    let banned = now_ms() - 1_800_000;
    sink.execute(&drop_ip("203.0.113.7", banned, 3_600)).await.expect("the other node");
    let kept = release(sink.as_ref(), &[ended("203.0.113.7/32")]).await.expect("release");
    assert_eq!(look(&list).addresses(), ["203.0.113.7"], "the other node bans it for another half hour");
    assert_eq!(kept, [("203.0.113.7/32".to_owned(), banned / 1_000 + 3_600)], "to be looked at again then");
    assert!(release(sink.as_ref(), &[unban("203.0.113.7/32")]).await.expect("release").is_empty());
    assert!(look(&list).addresses().is_empty());

    sink.execute(&drop_ip("203.0.113.7", now_ms() - 3_600_000, 3_600)).await.expect("ban");
    release(sink.as_ref(), &[ended("203.0.113.7/32")]).await.expect("release");
    assert!(look(&list).addresses().is_empty(), "nobody bans it any more");
}

#[tokio::test]
async fn a_change_that_cloudflare_accepts_and_then_fails_is_an_error() {
    let (list, sink) = cloudflare().await;
    sink.execute(&drop_ip("203.0.113.7", now_ms(), 3_600)).await.expect("ban");
    look(&list).fail_deletes = true;
    let err = release(sink.as_ref(), &[unban("203.0.113.7/32")]).await.expect_err("still on the list");
    assert!(err.contains("list is locked"), "{err}");
    look(&list).fail_deletes = false;
    release(sink.as_ref(), &[unban("203.0.113.7/32")]).await.expect("release");
    assert!(look(&list).addresses().is_empty());

    let refused = CloudflareListEnforcer::new("acct", "list", "read-nothing", Some("http://127.0.0.1:9")).expect("sink");
    let err = release(&refused, &[unban("203.0.113.7/32")]).await.expect_err("no answer");
    assert!(!err.contains("read-nothing"), "{err}");
}

/// Cloudflare accepts a ban before it knows whether there is room for it. Nobody heard of it if there was none.
#[tokio::test]
async fn a_ban_that_cloudflare_accepts_and_then_drops_is_reported() {
    let (list, sink) = cloudflare().await;
    look(&list).is_full = true;
    sink.execute(&drop_ip("203.0.113.7", now_ms(), 3_600)).await.expect("accepted");
    let log = Log::default();
    let to = log.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || to.clone()).finish();
    let guard = tracing::subscriber::set_default(subscriber);
    release(sink.as_ref(), &[unban("198.51.100.1/32")]).await.expect("release");
    drop(guard);
    let text = String::from_utf8(log.0.lock().expect("lock").clone()).expect("text");
    assert!(text.contains("WARN") && text.contains("too many items"), "{text}");
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// Bans that end one after the other would have the whole list read every second. After too many
/// requests Cloudflare refuses new bans, too.
#[tokio::test]
async fn the_longer_the_cloudflare_list_the_longer_the_pause_between_releases() {
    let (list, sink) = cloudflare().await;
    let keeper = sink.entries().expect("keeps entries");
    assert_eq!(keeper.pause(), Duration::from_secs(1));
    let items = |n: u8| (0..n).map(|n| json!({ "ip": format!("192.0.2.{n}"), "comment": "office" })).collect();
    for (len, pages) in [(40, 20), (200, 100)] {
        look(&list).apply(Change::Add(items(len)));
        release(sink.as_ref(), &[ended("203.0.113.7/32")]).await.expect("release");
        assert_eq!(keeper.pause(), Duration::from_millis(500 * pages).min(Duration::from_secs(60)), "{len} items");
        assert_eq!(keeper.pause(), Duration::from_secs(1), "nothing sent since");
    }
}

/// From the ban to the end of its time, through the outbox. Two bans of one address: the item stays
/// until the longer one is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ban_leaves_the_cloudflare_list_when_its_time_is_over() {
    let (list, sink) = cloudflare().await;
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let start = now_ms();
    for (n, (ip, created, ttl_secs)) in
        [("203.0.113.1", start - 3_598_000, 3_600), ("203.0.113.2", start - 3_598_000, 3_600), ("203.0.113.2", start, 3_600)]
            .into_iter()
            .enumerate()
    {
        let mut cmd = drop_ip(ip, created, ttl_secs);
        cmd.idempotency_key = [u8::try_from(n).expect("small"); 32];
        bans.apply(&cmd, start);
        let trip = CanaryTripRecord {
            timestamp_ms: created,
            actor: ActorKey::Ip(ip.parse().expect("ip")),
            canary_id: CanaryId([1; 8]),
            kind: CanaryKind::Route,
            token_hash: [1; 32],
            source: "path".to_owned(),
            action: cmd.action.clone(),
            shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: created,
            actor: trip.actor.clone(),
            actor_class: ActorClass::Scanner,
            containment: ContainmentState::Blocked,
            offense_count: 1,
            canary_id: None,
            canary_kind: None,
            action: None,
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "hard_canary_tripped".to_owned(),
        };
        store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("enqueue");
    }
    let backoff = BackoffConfig {
        max_attempts: 5,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        jitter_ms: 0,
        batch_limit: 16,
        poll_interval: Duration::from_millis(5),
    };
    let worker = OutboxWorker::new(store, vec![sink], backoff).with_ban_table(bans, false);
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(worker.run_until_shutdown(stopped));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while look(&list).deleted == 0 {
        assert!(tokio::time::Instant::now() < deadline, "the address stays blocked at the edge for ever");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(now_ms() >= start + 2_000, "removed before the ban was over");
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(look(&list).addresses(), ["203.0.113.2"], "its second ban goes on");
    assert_eq!(look(&list).deleted, 1);
    stop.send(true).expect("stop");
    task.await.expect("worker");
}

#[derive(Default)]
struct Lapi {
    logins: usize,
    deletes: Vec<(HashMap<String, String>, String)>,
    refuse: bool,
}

async fn login(State(lapi): State<Arc<Mutex<Lapi>>>) -> String {
    let mut lapi = lapi.lock().expect("lock");
    lapi.logins += 1;
    json!({ "token": format!("jwt{}", lapi.logins) }).to_string()
}

async fn delete_decisions(
    State(lapi): State<Arc<Mutex<Lapi>>>,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, String) {
    let query = query(&uri);
    let mut lapi = lapi.lock().expect("lock");
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    if auth == "Bearer jwt1" {
        return (StatusCode::UNAUTHORIZED, String::new());
    }
    if lapi.refuse {
        return (StatusCode::FORBIDDEN, "access forbidden".to_owned());
    }
    lapi.deletes.push((query, auth));
    (StatusCode::OK, json!({ "nbDeleted": "0" }).to_string())
}

/// Decisions of other scenarios for the same address, made by hand for example, are not Haldir's.
#[tokio::test]
async fn an_unban_deletes_the_decisions_of_haldir_from_crowdsec_and_reports_a_refusal() {
    let lapi = Arc::new(Mutex::new(Lapi::default()));
    let app = Router::new()
        .route("/v1/watchers/login", post(login))
        .route("/v1/decisions", axum::routing::delete(delete_decisions))
        .with_state(Arc::clone(&lapi));
    let base = format!("http://{}", serve(app).await);
    let sink = CrowdSecLapiEnforcer::new(&base, "haldir:watcher-password").expect("sink");
    let keeper = sink.entries().expect("entries");
    assert!(!keeper.is_lasting(), "a decision has a duration");
    let (timeout_ms, requests) = (60_000, 2 * keeper.batch());
    assert!(timeout_ms / requests >= 500, "all of a batch have to be answered within one timeout");

    release(&sink, &[unban("203.0.113.7/32"), unban("2001:db8::/64")]).await.expect("release");
    let deletes = std::mem::take(&mut lapi.lock().expect("lock").deletes);
    let values: Vec<_> = deletes.iter().map(|(query, _)| query["value"].as_str()).collect();
    assert_eq!(values, ["203.0.113.7", "203.0.113.7/32", "2001:db8::/64"]);
    for (query, auth) in &deletes {
        assert_eq!((query["scenario"].as_str(), query.len()), ("haldir/active-deception", 2));
        assert_eq!(auth, "Bearer jwt2", "a new token after the first was refused");
    }

    lapi.lock().expect("lock").refuse = true;
    let err = release(&sink, &[unban("203.0.113.7/32")]).await.expect_err("still banned");
    assert!(err.contains("403") && err.contains("access forbidden"), "{err}");
}
