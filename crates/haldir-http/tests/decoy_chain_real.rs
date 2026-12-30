//! What a visitor finds leads further: the key in `/.env` opens an internal API, that one has an encrypted copy of the database, and
//! the copy holds one more key. The history says who took which key and who used it.

mod suspect_support;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use haldir_core::decoys::{api_root, archive_pin};
use haldir_core::{CanaryId, DeploymentMode, ReaderKeys, archive_key_ids, reader_key_ids};
use haldir_storage::SqliteStore;
use rusqlite::Connection;
use serde_json::Value;
use suspect_support::*;
use tempfile::TempDir;

/// Every text in an answer in JSON, however it is built.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(all) => all.iter().flat_map(texts).collect(),
        Value::Object(all) => all.values().flat_map(texts).collect(),
        _ => Vec::new(),
    }
}

#[track_caller]
fn json(body: &str) -> Value { serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}")) }

fn hex(id: CanaryId) -> String { format!("{:016x}", u64::from_be_bytes(id.0)) }

struct History { dir: TempDir }

impl History {
    fn new() -> (Self, SqliteStore) {
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("haldir.db")).expect("open");
        (Self { dir }, store)
    }

    fn events(&self) -> Vec<Value> {
        let db = Connection::open(self.dir.path().join("haldir.db")).expect("second connection");
        let mut stmt = db.prepare("SELECT record_json FROM audit_events ORDER BY id").expect("prepare");
        let rows: Vec<String> = stmt.query_map([], |row| row.get(0)).expect("query").collect::<Result<_, _>>().expect("rows");
        rows.iter().map(|row| json(row)).collect()
    }

    /// The first event of which `wanted` holds.
    async fn event(&self, what: &str, wanted: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..100 {
            if let Some(event) = self.events().into_iter().find(&wanted) { return event; }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("{what} is not in the history: {:#?}", self.events());
    }
}

fn has_reason<'a>(reason: &'a str) -> impl Fn(&Value) -> bool + 'a { move |event| event["reason"].as_str().is_some_and(|r| r.contains(reason)) }

/// `openssl` with the PIN, as the hint in the list says.
fn open_with_openssl(archive: &[u8], pin: &str) -> Option<Vec<u8>> {
    let mut openssl = match Command::new("openssl").args(["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", &format!("pass:{pin}")]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
        Ok(openssl) => openssl,
        Err(missing) => panic!("this test needs the program openssl: {missing}"),
    };
    openssl.stdin.take().expect("stdin").write_all(archive).expect("write");
    let answer = openssl.wait_with_output().expect("openssl");
    answer.status.success().then_some(answer.stdout)
}

#[tokio::test]
async fn the_key_in_env_leads_to_a_copy_of_the_database_that_a_pin_opens() {
    let (app, client) = (serve_app().await, client());
    for (n, mode) in [(1, DeploymentMode::Inline), (4, DeploymentMode::Standalone), (7, DeploymentMode::Inline), (10, DeploymentMode::Standalone)] {
        let (history, store) = History::new();
        let node = node_with(n, mode, app, Some(store), |_| {}).await;
        let keys = ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 50].into());
        let get = |path: &str| node.get(&client, 50, path);
        let root = api_root(&node.company);

        let env = send(get("/.env")).await;
        assert!(env.body.contains(&keys.bearer), "{mode:?} {n}: {}", env.body);
        let index = send(get(&root)).await;
        let list_at = texts(&json(&index.body)).into_iter().find_map(|text| text.find(&root).map(|at| text[at..].to_owned())).expect("the index names a list");
        for (token, wanted) in [(None, ""), (Some("guess-0123456789abcdef"), "invalid_token")] {
            let ask = get(&list_at);
            let locked = send(if let Some(token) = token { ask.bearer_auth(token) } else { ask }).await;
            assert_eq!(locked.status, 401, "{}", locked.body);
            let challenge = locked.headers["www-authenticate"].to_str().expect("text");
            assert!(challenge.starts_with("Bearer realm=") && challenge.contains(wanted), "{challenge}");
            let name = env.body.lines().find_map(|line| line.split_once('=').filter(|(_, value)| value.contains(&keys.bearer))).expect("its name").0;
            assert!(locked.body.contains(name) || locked.body.contains(".env"), "it says where the token is: {}", locked.body);
        }
        // Whatever header the finder tries first.
        let listed = send(get(&list_at).bearer_auth(&keys.bearer)).await;
        assert_eq!(listed.status, 200);
        for header in ["X-Auth-Token", "X-Api-Key", "Api-Key", "X-Access-Token"] { assert_eq!(send(get(&list_at).header(header, &keys.api_key)).await.body, listed.body, "{header}"); }
        let name = texts(&json(&listed.body)).into_iter().find(|text| text.ends_with(".enc") || text.ends_with(".aes")).expect("a file");
        assert_eq!(send(get(&format!("{list_at}/{name}"))).await.status, 401, "not without the token");
        let answer = get(&format!("{list_at}/{name}")).bearer_auth(&keys.bearer).send().await.expect("archive");
        assert!(answer.headers()["content-disposition"].to_str().expect("text").contains(&name));
        let archive = answer.bytes().await.expect("bytes");
        assert!(archive.starts_with(b"Salted__") && listed.body.contains(&archive.len().to_string()), "{}: {}", archive.len(), listed.body);

        assert!(open_with_openssl(&archive, "000000").is_none_or(|text| !text.starts_with(b"--")), "not with any PIN");
        let sql = String::from_utf8(open_with_openssl(&archive, &archive_pin(&node.company)).expect("the PIN opens it")).expect("text");
        assert!(sql.contains("INSERT INTO") && !sql.contains(&keys.bearer), "{sql}");
        let inside = ReaderKeys::of_the_archive(&node.engine, &node.secret);
        assert!([&inside.bearer, &inside.api_key, &inside.aws_key_id].iter().any(|key| sql.contains(key.as_str())), "{sql}");

        // What the history has of all that.
        let caught = history.event("the ban", |event| !event["given_keys"].is_null()).await;
        let given: BTreeSet<&str> = caught["given_keys"].as_array().expect("list").iter().filter_map(Value::as_str).collect();
        assert_eq!(given, reader_key_ids(&node.secret, [198, 51, 100, 50].into()).map(hex).iter().map(String::as_str).collect());
        let used = history.event("the key that was used", has_reason("planted_key_used_while_banned")).await;
        assert!(reader_key_ids(&node.secret, [198, 51, 100, 50].into()).iter().any(|id| used["canary_id"] == serde_json::to_value(id).expect("id")), "{used}");
        history.event("the download", has_reason("sealed_archive_taken")).await;
        send(get("/").header("X-Api-Key", &inside.api_key)).await;
        history.event("the opened archive", has_reason("sealed_archive_opened")).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let events = history.events();
        for reason in ["sealed_archive_taken", "sealed_archive_opened"] { assert_eq!(events.iter().filter(|event| has_reason(reason)(event)).count(), 1, "once an hour: {reason}"); }
        assert_eq!(events.iter().filter(|event| has_reason("planted_key_used_while_banned")(event)).count(), 2, "once for each of the two keys: {events:#?}");
    }
}

#[tokio::test]
async fn two_readers_get_two_keys_and_a_clean_address_that_uses_one_is_banned() {
    let (app, client) = (serve_app().await, client());
    for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
        let (history, store) = History::new();
        let node = node_with(2, mode, app, Some(store), |_| {}).await;
        let keys = |visitor: u8| ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, visitor].into());
        let [first, second] = [60, 61].map(keys);
        for (visitor, own, other) in [(60, &first, &second), (61, &second, &first)] {
            let body = send(node.get(&client, visitor, "/.env")).await.body;
            assert!(body.contains(&own.bearer) && !body.contains(&other.bearer), "{mode:?}: {body}");
        }
        // Somebody else uses the key of the first one.
        assert_eq!(send(node.get(&client, 62, "/")).await.status, 200);
        send(node.get(&client, 62, "/").bearer_auth(&first.bearer)).await;
        let banned = send(node.get(&client, 62, "/")).await;
        assert_eq!((banned.status, banned.body.as_str()), (403, ""), "{mode:?}");
        let event = history.event("the use", |event| event["reason"] == "hard_canary_tripped" && event["actor"].to_string().contains("198.51.100.62")).await;
        let id = reader_key_ids(&node.secret, [198, 51, 100, 60].into())[1];
        assert_eq!(event["canary_id"], serde_json::to_value(id).expect("id"), "the key that the first one took");
    }
}

/// An archive key from an address that is clean so far.
#[tokio::test]
async fn whoever_opened_the_archive_is_named_as_such() {
    let (history, store) = History::new();
    let node = node_with(3, DeploymentMode::Inline, serve_app().await, Some(store), |_| {}).await;
    let inside = ReaderKeys::of_the_archive(&node.engine, &node.secret);
    send(node.get(&client(), 70, "/").bearer_auth(&inside.bearer)).await;
    let event = history.event("the use", |event| event["canary_id"] == serde_json::to_value(archive_key_ids(&node.secret)[1]).expect("id")).await;
    assert!(event.to_string().contains("sealed_archive_opened"), "{event}");
}

/// Forward auth sees the request only through the proxy.
#[tokio::test]
async fn behind_a_proxy_the_use_of_a_key_is_seen_too() {
    let (history, store) = History::new();
    let node = node_with(5, DeploymentMode::ForwardAuth, serve_app().await, Some(store), |_| {}).await;
    let (client, check) = (client(), node.check.expect("check listener"));
    let ask = |uri: &str| client.get(format!("http://{check}/_haldir/check")).header("X-Forwarded-For", "198.51.100.80").header("X-Forwarded-Method", "GET").header("X-Forwarded-Uri", uri);
    let first = send(ask("/.env")).await;
    assert_eq!((first.status, first.headers["x-haldir-action"].to_str().expect("text"), first.body.as_str()), (403, "tarpit", ""));
    let keys = ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 80].into());
    for _ in 0..3 { send(ask("/account").bearer_auth(&keys.bearer)).await; }
    let used = history.event("the use", has_reason("planted_key_used_while_banned")).await;
    assert_eq!(used["request"]["path"], "/account", "{used}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(history.events().len(), 2, "{:#?}", history.events());
}
