//! How addresses leave a Cloudflare list and a CrowdSec LAPI again, with loopback servers that keep
//! what they are told.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
use haldir_storage::{ENTRY_DRIVERS, SqliteStore, StoreCounts};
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

/// A list as Cloudflare keeps it: a change is applied some time after it was accepted, and until then
/// every other one is refused.
struct List {
    items: Vec<Value>,
    /// How long a change takes.
    takes: Duration,
    under_way: Option<(String, Instant, Change)>,
    /// The operations that have ended, and why if they failed.
    ended: HashMap<String, Option<&'static str>>,
    next_id: usize,
    changes: usize,
    refused: usize,
    deleted: usize,
    page: usize,
    fail_deletes: bool,
    is_full: bool,
    /// Cloudflare does not take this address or network at all.
    invalid: Option<&'static str>,
}

impl Default for List {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            takes: Duration::from_millis(300),
            under_way: None,
            ended: HashMap::new(),
            next_id: 0,
            changes: 0,
            refused: 0,
            deleted: 0,
            page: 2,
            fail_deletes: false,
            is_full: false,
            invalid: None,
        }
    }
}

enum Change {
    Add(Vec<Value>),
    Delete(Vec<Value>),
}

impl List {
    fn accept(&mut self, change: Change) -> (StatusCode, String) {
        if self.under_way.is_some() {
            self.refused += 1;
            let error = json!({ "code": 10040, "message": "pending bulk operation" });
            return (StatusCode::TOO_MANY_REQUESTS, json!({ "success": false, "errors": [error] }).to_string());
        }
        if let Change::Add(new) = &change
            && new.iter().any(|item| self.invalid.is_some_and(|invalid| item["ip"] == invalid))
        {
            return (StatusCode::BAD_REQUEST, json!({ "success": false, "errors": [{ "message": "invalid ip" }] }).to_string());
        }
        self.next_id += 1;
        self.changes += 1;
        let operation = format!("op{}", self.next_id);
        self.under_way = Some((operation.clone(), Instant::now() + self.takes, change));
        (StatusCode::OK, json!({ "success": true, "result": { "operation_id": operation } }).to_string())
    }

    /// Ends the change that is under way when its time is over.
    fn go_on(&mut self) {
        if let Some((operation, _, change)) = self.under_way.take_if(|(_, ends, _)| *ends <= Instant::now()) {
            let failed = match change {
                Change::Add(_) if self.is_full => Some("too many items"),
                Change::Delete(_) if self.fail_deletes => Some("list is locked"),
                change => {
                    self.apply(change);
                    None
                }
            };
            self.ended.insert(operation, failed);
        }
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
    look(&list).accept(Change::Add(serde_json::from_slice(&body).expect("items")))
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
    let list = look(&list);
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
    look(&list).accept(Change::Delete(body["items"].as_array().expect("items").clone()))
}

async fn operation(State(list): State<Shared>, Path(id): Path<String>) -> (StatusCode, String) {
    let list = look(&list);
    let result = match list.ended.get(&id) {
        Some(None) => json!({ "id": id, "status": "completed" }),
        Some(Some(error)) => json!({ "id": id, "status": "failed", "error": error }),
        None if list.under_way.as_ref().is_some_and(|(operation, _, _)| *operation == id) => {
            json!({ "id": id, "status": "running" })
        }
        None => return (StatusCode::NOT_FOUND, String::new()),
    };
    (StatusCode::OK, json!({ "result": result }).to_string())
}

async fn cloudflare() -> (Shared, Arc<CloudflareListEnforcer>) {
    let list = Shared::default();
    let app = Router::new()
        .route("/accounts/acct/rules/lists/list/items", get(list_items).post(add_items).delete(delete_items))
        .route("/accounts/acct/rules/lists/bulk_operations/{id}", get(operation))
        .with_state(Arc::clone(&list));
    let base = format!("http://{}", serve(app).await);
    let sink = CloudflareListEnforcer::new("acct", "list", "cf-token", Some(&base)).expect("sink");
    (list, Arc::new(sink))
}

fn look(list: &Shared) -> MutexGuard<'_, List> {
    let mut list = list.lock().expect("lock");
    list.go_on();
    list
}

/// Sends a ban and does not wait until it is on the list, as when the time of the worker is over.
async fn send_only(sink: &CloudflareListEnforcer, cmd: &EnforcementCommand) {
    let _ = tokio::time::timeout(Duration::from_millis(150), sink.execute(cmd)).await;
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
    send_only(&sink, &drop_ip("203.0.113.7", now_ms(), 3_600)).await;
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
    let err = sink.execute(&drop_ip("203.0.113.7", now_ms(), 3_600)).await.expect_err("not on the list");
    assert!(err.to_string().contains("too many items"), "{err}");

    // Also if nobody waited for it. A second passes between two changes.
    tokio::time::sleep(Duration::from_secs(1)).await;
    send_only(&sink, &drop_ip("203.0.113.7", now_ms(), 3_600)).await;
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

fn save(store: &SqliteStore, cmd: EnforcementCommand) {
    let EnforcementAction::DropIp { ip, .. } = cmd.action else { panic!("{cmd:?}") };
    let trip = CanaryTripRecord {
        timestamp_ms: cmd.created_at_ms,
        actor: ActorKey::Ip(ip),
        canary_id: CanaryId([1; 8]),
        kind: CanaryKind::Route,
        token_hash: [1; 32],
        source: "path".to_owned(),
        action: cmd.action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: cmd.created_at_ms,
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

fn backoff(max_attempts: u32) -> BackoffConfig {
    BackoffConfig {
        max_attempts,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        jitter_ms: 0,
        batch_limit: 64,
        poll_interval: Duration::from_millis(5),
    }
}

/// A node with a Cloudflare list, and an outbox worker that runs.
struct Node {
    _dir: TempDir,
    list: Shared,
    store: SqliteStore,
    bans: Arc<BanTable>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Node {
    async fn start(max_attempts: u32) -> Self {
        let (list, sink) = cloudflare().await;
        look(&list).page = 500;
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open");
        let bans = Arc::new(BanTable::new(Vec::new()));
        let worker = OutboxWorker::new(store.clone(), vec![sink], backoff(max_attempts))
            .with_ban_table(Arc::clone(&bans), false);
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(worker.run_until_shutdown(stopped));
        Self { _dir: dir, list, store, bans, stop, task }
    }

    fn ban(&self, raw: &str, ttl_secs: u64) {
        let cmd = drop_ip(raw, now_ms(), ttl_secs);
        self.bans.apply(&cmd, now_ms());
        save(&self.store, cmd);
    }

    /// Waits until `done`, and returns how long that took.
    async fn until(&self, what: &str, done: impl Fn(&List, &StoreCounts) -> bool) -> Duration {
        let started = Instant::now();
        loop {
            let counts = self.store.count_rows().expect("counts");
            {
                let list = look(&self.list);
                if done(&list, &counts) {
                    return started.elapsed();
                }
                let (on_list, changes, refused) = (list.items.len(), list.changes, list.refused);
                assert!(
                    started.elapsed() < Duration::from_secs(40),
                    "{what}: {on_list} on the list after {changes} changes, {refused} refused, {counts:?}"
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(self) {
        self.stop.send(true).expect("stop");
        self.task.await.expect("worker");
    }
}

/// Cloudflare carries out one change at a time and refuses the others. Sent one by one, most bans of a
/// burst were refused until they were given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_bans_is_on_the_cloudflare_list_within_a_few_changes() {
    let node = Node::start(10).await;
    look(&node.list).takes = Duration::from_millis(700);
    for n in 0..300 {
        node.ban(&format!("198.51.{}.{}", n / 250, n % 250), 3_600);
    }
    node.until("all are delivered", |_, counts| counts.outbox_delivered == 300 || counts.outbox_dead_letter > 0).await;
    {
        let list = look(&node.list);
        assert_eq!(list.addresses().len(), 300, "a ban counts as delivered when it is on the list");
        assert!(list.changes <= 8, "{} changes", list.changes);
        assert_eq!(list.refused, 0, "a change was sent while another one was under way");
    }
    assert_eq!(node.store.count_rows().expect("counts").outbox_dead_letter, 0);
    node.stop().await;
}

/// Another node or tool of the same account changes a list. That says nothing about the ban.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_somebody_else_has_asked_for_uses_up_no_attempts() {
    let node = Node::start(2).await;
    look(&node.list).takes = Duration::from_secs(9);
    look(&node.list).accept(Change::Add(vec![json!({ "ip": "192.0.2.1", "comment": "office" })]));
    look(&node.list).takes = Duration::from_millis(100);
    node.ban("203.0.113.7", 3_600);
    node.until("delivered", |_, counts| counts.outbox_delivered + counts.outbox_dead_letter == 1).await;
    assert_eq!(look(&node.list).addresses(), ["192.0.2.1", "203.0.113.7"]);
    assert!(look(&node.list).refused > 2, "it was refused more often than a ban may fail");
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ban_that_cloudflare_does_not_take_keeps_no_other_from_the_list() {
    let node = Node::start(3).await;
    look(&node.list).invalid = Some("203.0.113.9");
    for n in 1..=40 {
        node.ban(&format!("203.0.113.{n}"), 3_600);
    }
    node.until("the others are delivered", |_, counts| counts.outbox_delivered == 39).await;
    node.until("it is given up", |_, counts| counts.outbox_dead_letter == 1).await;
    assert_eq!(look(&node.list).items.len(), 39);
    let given_up = node.store.list_dead_letter_outbox(10).expect("dead letters");
    assert!(given_up[0].last_error.as_deref().is_some_and(|err| err.contains("invalid ip")), "{given_up:?}");
    node.stop().await;
}

/// A list that is full: the change is accepted and fails later. Each of its bans has failed, not only
/// the last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bans_for_which_there_is_no_room_are_not_called_delivered() {
    let node = Node::start(2).await;
    look(&node.list).is_full = true;
    for n in 1..=5 {
        node.ban(&format!("203.0.113.{n}"), 3_600);
    }
    node.until("all are given up", |_, counts| counts.outbox_dead_letter == 5).await;
    let given_up = node.store.list_dead_letter_outbox(10).expect("dead letters");
    assert!(given_up.iter().all(|row| row.last_error.as_deref().is_some_and(|err| err.contains("too many items"))));
    node.stop().await;
}

/// The item says that the ban ends in 30 days, because the clock was ahead when it was made. It looked
/// like the longer ban of another node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ban_made_while_the_clock_was_ahead_leaves_the_cloudflare_list_at_its_own_end() {
    let (list, sink) = cloudflare().await;
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("outbox.sqlite")).expect("open");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let ahead = now_ms() + 30 * 86_400_000;
    let cmd = drop_ip("203.0.113.7", ahead, 2);
    bans.apply(&cmd, ahead);
    save(&store, cmd);
    let worker = OutboxWorker::new(store, vec![sink], backoff(5)).with_ban_table(bans, false);
    assert_eq!(worker.run_once(ahead).await.expect("run").delivered, 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(look(&list).addresses(), ["203.0.113.7"]);

    assert_eq!(worker.correct_future_dates(now_ms()).await.expect("correct"), 1);
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(worker.run_until_shutdown(stopped));
    let corrected = Instant::now();
    while look(&list).deleted == 0 {
        assert!(corrected.elapsed() < Duration::from_secs(15), "it stays blocked at Cloudflare for 30 days");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(corrected.elapsed() > Duration::from_millis(1_500), "removed before its own time was over");
    stop.send(true).expect("stop");
    task.await.expect("worker");
}

/// The unban did not reach Cloudflare, and the new, shorter ban did not either. When that one ends the
/// old item is still there, with the end of the ban that was lifted.
#[tokio::test]
async fn an_unban_that_did_not_reach_cloudflare_is_not_forgotten_with_the_next_ban() {
    let node = Node::start(1).await;
    node.ban("203.0.113.7", 86_400);
    node.until("delivered", |list, _| list.items.len() == 1).await;
    look(&node.list).fail_deletes = true;
    let target = "203.0.113.7/32".parse().expect("net");
    tokio::time::sleep(Duration::from_millis(5)).await;
    let at = now_ms();
    node.bans.unban_cidr_at(target, at);
    node.store.unban_at_async(target, at).await.expect("unban");
    let failed = async || node.store.releases_of_async(target).await.expect("releases").iter().any(|r| r.attempts > 0);
    while !failed().await {
        assert!(now_ms() < at + 20_000, "the release never failed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    look(&node.list).is_full = true;
    tokio::time::sleep(Duration::from_millis(5)).await;
    node.ban("203.0.113.7", 6);
    node.until("the ban has failed", |list, counts| counts.outbox_pending == 0 && list.under_way.is_none()).await;
    look(&node.list).fail_deletes = false;
    node.until("the old item is gone", |list, _| list.items.is_empty()).await;
    node.stop().await;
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
        save(&store, cmd);
    }
    let worker = OutboxWorker::new(store, vec![sink], backoff(5)).with_ban_table(bans, false);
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
