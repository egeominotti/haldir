//! What a visitor finds leads further: the key in `/.env` opens an internal API, that one has an encrypted copy of the database, and
//! the copy holds one more key. The history says who took which key and who used it.

mod suspect_support;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::http::Method;
use haldir_core::decoys::{api_root, archive_pin, check_path};
use haldir_core::{CanaryId, DeploymentMode, HaldirConfig, ReaderKeys, archive_key_ids, reader_key_ids};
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

/// The proxy hands the request that caused the ban on to the pages for banned visitors. It is still one use of the key.
#[tokio::test]
async fn a_request_that_goes_through_the_check_and_on_is_told_once() {
    let (history, store) = History::new();
    let node = node_with(5, DeploymentMode::ForwardAuth, serve_app().await, Some(store), |cfg| cfg.blocked_ai_sink = haldir_core::BlockedAiSink::Tarpit).await;
    let (client, check) = (client(), node.check.expect("check listener"));
    let keys = ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 80].into());
    let robot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)";
    let ask = |url: String| client.get(url).header("X-Forwarded-For", "198.51.100.81").header("X-Forwarded-Method", "GET").header("X-Forwarded-Uri", "/account").header("User-Agent", robot).bearer_auth(&keys.bearer);
    for _ in 0..2 {
        send(ask(format!("http://{check}/_haldir/check"))).await;
        send(ask(format!("http://{}/account", node.site))).await;
    }
    history.event("the use", has_reason("hard_canary_tripped")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(history.events().len(), 1, "{:#?}", history.events());
}

/// The visual check has a page of its own, and somebody who brings a planted key there is no less a thief.
#[tokio::test]
async fn a_planted_key_counts_at_the_visual_check_as_well() {
    let (app, client) = (serve_app().await, client());
    for mode in [DeploymentMode::Inline, DeploymentMode::Standalone] {
        let (history, store) = History::new();
        let node = node_with(6, mode, app, Some(store), |_| {}).await;
        // A key that was used is banned as well, whoever brings it next.
        let [keys, others] = [60, 61].map(|reader| ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, reader].into()));
        let path = check_path(&node.company);
        for (visitor, request) in [
            (62, node.get(&client, 62, &path).bearer_auth(&keys.bearer)),
            (63, node.get(&client, 63, &format!("{path}?api_key={}", keys.api_key))),
            (64, client.post(format!("http://{}{path}", node.site)).header("X-Forwarded-For", "198.51.100.64").header("X-Api-Key", &others.api_key).body("a=b")),
        ] {
            let answer = send(request).await;
            assert_eq!((answer.status, answer.body.as_str()), (403, ""), "{mode:?} {visitor}");
            let event = history.event("the use", |event| event["reason"] == "hard_canary_tripped" && event["actor"].to_string().contains(&format!("198.51.100.{visitor}"))).await;
            // The end of the path looks like a key, and is masked like one.
            let folder = &path[..=path.rfind('/').expect("folder")];
            assert!(event["request"]["path"].as_str().is_some_and(|saved| saved.starts_with(folder)), "{event}");
        }
    }
}

/// The same at the invented MCP server, whose event stream would otherwise be open to them.
#[tokio::test]
async fn a_planted_key_counts_at_the_mcp_server_as_well() {
    let client = client();
    let (history, store) = History::new();
    let node = node_with(6, DeploymentMode::Standalone, serve_app().await, Some(store), |_| {}).await;
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let asked = [(Method::POST, "/mcp"), (Method::GET, "/mcp"), (Method::DELETE, "/mcp"), (Method::GET, "/sse"), (Method::POST, "/messages?sessionId=a1")];
    for (at, (method, path)) in (0..).zip(asked) {
        let keys = ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 60 + at].into());
        let ask = |last: u8| client.request(method.clone(), format!("http://{}{path}", node.site)).header("X-Forwarded-For", format!("198.51.100.{last}")).body(ping);
        let answer = tokio::time::timeout(Duration::from_secs(5), send(ask(70 + at).bearer_auth(&keys.bearer))).await.expect("no stream");
        assert_eq!((answer.status, answer.body.as_str()), (403, ""), "{method} {path}");
        let visitor = format!("198.51.100.{}", 70 + at);
        history.event("the use", |event| event["reason"] == "hard_canary_tripped" && event["actor"].to_string().contains(&visitor)).await;
        // Who is banned already uses one more.
        node.drop(80 + at);
        assert_eq!(send(ask(80 + at).header("X-Api-Key", &keys.api_key)).await.status, 403);
        let visitor = format!("198.51.100.{}", 80 + at);
        history.event("the use while banned", |event| event["reason"] == "planted_key_used_while_banned" && event["actor"].to_string().contains(&visitor)).await;
    }
}

/// The sentence with which a library refuses a query names the library.
#[tokio::test]
async fn an_odd_query_does_not_get_the_words_of_a_library() {
    let alone = node(6, DeploymentMode::Standalone, serve_app().await, |_| {}).await;
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    for query in ["", "?", "?sessionId", "?sessionId=", "?sessionId=%zz", "?session=a", "?a", "?a&b=%ff"] {
        let answer = send(client().post(format!("http://{}/messages{query}", alone.site)).header("X-Forwarded-For", "198.51.100.1").body(ping)).await;
        assert_eq!((answer.status, answer.body.as_str()), (400, ""), "{query}");
    }
    let node = node(6, DeploymentMode::Inline, serve_app().await, |_| {}).await;
    let path = check_path(&node.company);
    for query in ["kind=a&kind=b", "nonce=%zz", "kind=%ff", "&&=", "kind"] {
        let answer = send(node.get(&client(), 1, &format!("{path}?{query}"))).await;
        assert!(answer.status == 200 && answer.body.contains("<svg"), "{query}: {} {}", answer.status, answer.body);
    }
}

/// Every address of an IPv6 network belongs to one reader, who has 2^64 of them.
#[tokio::test]
async fn a_whole_network_leaves_one_line_for_each_decoy() {
    let (app, client) = (serve_app().await, client());
    let (history, store) = History::new();
    let node = node_with(6, DeploymentMode::Standalone, app, Some(store), |_| {}).await;
    for path in ["/openapi.json", "/admin/api/users", "/wp-json/wp/v2/users"] {
        for n in 1..=20 {
            let answer = send(client.get(format!("http://{}{path}", node.site)).header("X-Forwarded-For", format!("2001:db8:7::{n:x}"))).await;
            assert_eq!(answer.status, 200);
        }
    }
    history.event("the last one", has_reason("internal_api:/wp-json")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let reasons: Vec<String> = history.events().iter().map(|event| event["reason"].as_str().expect("reason").to_owned()).collect();
    assert_eq!(reasons, ["decoy_read:openapi", "internal_api:/admin/api/users", "internal_api:/wp-json/wp/v2/users"]);
}

/// The ban may come from another node or from an older version, and says nothing about the keys that this visitor reads now.
#[tokio::test]
async fn who_reads_keys_in_the_tarpit_is_known_when_they_are_used() {
    let (app, client) = (serve_app().await, client());
    let (history, store) = History::new();
    let node = node_with(6, DeploymentMode::Inline, app, Some(store), |_| {}).await;
    node.tarpit(90);
    let keys = ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 90].into());
    for path in ["/.env", "/.env", "/config.yml"] { assert_eq!(send(node.get(&client, 90, path)).await.status, 200); }
    assert!(send(node.get(&client, 90, "/.env")).await.body.contains(&keys.bearer));
    let read = history.event("the reading", |event| !event["given_keys"].is_null()).await;
    let ids = reader_key_ids(&node.secret, [198, 51, 100, 90].into()).map(|id| id.0.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    assert_eq!(read["given_keys"], serde_json::json!(ids), "{read}");
    assert!(read["actor"].to_string().contains("198.51.100.90") && read["reason"].as_str().is_some_and(|reason| reason.starts_with("decoy_read")), "{read}");
    // Who is caught by the same request has the keys in the event of the ban.
    send(node.get(&client, 91, "/.env")).await;
    for _ in 0..2 { send(node.get(&client, 91, "/.env")).await; }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let with_keys = |visitor: &str| history.events().iter().filter(|event| !event["given_keys"].is_null() && event["actor"].to_string().contains(visitor)).count();
    assert_eq!((with_keys("198.51.100.90"), with_keys("198.51.100.91")), (1, 1), "{:#?}", history.events());
}

/// The copy of the database and the authors of the blog are the same for everybody.
#[tokio::test]
async fn what_everybody_finds_joins_no_strangers() {
    let (app, client) = (serve_app().await, client());
    let (history, store) = History::new();
    let node = node_with(3, DeploymentMode::Inline, app, Some(store.clone()), |_| {}).await;
    // One of them downloads the copy, and somebody who has had it for a month uses a key from it.
    let (root, keys) = (api_root(&node.company), ReaderKeys::of(&node.engine, &node.secret, [198, 51, 100, 50].into()));
    send(node.get(&client, 50, "/.env")).await;
    let index = send(node.get(&client, 50, &root)).await;
    let list_at = texts(&json(&index.body)).into_iter().find_map(|text| text.find(&root).map(|at| text[at..].to_owned())).expect("list");
    let listed = send(node.get(&client, 50, &list_at).bearer_auth(&keys.bearer)).await;
    let name = texts(&json(&listed.body)).into_iter().find(|text| text.ends_with(".enc") || text.ends_with(".aes")).expect("a file");
    assert_eq!(node.get(&client, 50, &format!("{list_at}/{name}")).bearer_auth(&keys.bearer).send().await.expect("archive").status(), 200);
    let inside = ReaderKeys::of_the_archive(&node.engine, &node.secret);
    send(node.get(&client, 70, "/").bearer_auth(&inside.bearer)).await;
    // Two read the authors, and somebody else follows a link that a search engine knows.
    send(node.get(&client, 52, "/wp-json/wp/v2/users")).await;
    let authors = send(node.get(&client, 51, "/wp-json/wp/v2/users")).await;
    let slug = json(&authors.body)[0]["slug"].as_str().expect("slug").to_owned();
    send(node.get(&client, 71, &format!("/author/{slug}/"))).await;
    for visitor in [51, 52, 70, 71] { history.event("the use", |event| event["actor"].to_string().contains(&format!("198.51.100.{visitor}"))).await; }
    history.event("the download", has_reason("sealed_archive_taken")).await;
    let events = store.load_audit_events_async(100).await.expect("events").0;
    for campaign in haldir_core::correlate_audit_records(&events) { assert_eq!(campaign.actor_ips.len(), 1, "{campaign:#?}"); }
}

/// Nobody who left `http.allowed_origin` as it was has a site at that address.
#[tokio::test]
async fn the_maze_speaks_of_the_site_that_was_asked() {
    for sink in [haldir_core::TarpitSinkMode::Off, haldir_core::TarpitSinkMode::Stealth] {
        let node = node(3, DeploymentMode::Inline, serve_app().await, |cfg| {
            cfg.http.allowed_origin = HaldirConfig::default().http.allowed_origin;
            (cfg.http.maze_template, cfg.http.tarpit_sink) = (haldir_core::MazeTemplate::Wordpress, sink);
        }).await;
        node.tarpit(20);
        for path in ["/", "/wp-json/wp/v2/posts", "/2026/11/some-post/", "/wp-admin/"] {
            let page = send(node.get(&client(), 20, path).header("Host", "shop.example")).await;
            let all = format!("{:?}\n{}", page.headers, page.body);
            assert!(page.status == 200 && !all.contains("127.0.0.1") && !all.contains("localhost"), "{sink:?} {path}: {all}");
            if sink == haldir_core::TarpitSinkMode::Off && path == "/" { assert!(all.contains("http://shop.example/"), "{all}"); }
        }
    }
}
