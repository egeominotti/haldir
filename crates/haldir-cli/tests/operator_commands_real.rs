#![deny(unsafe_code)]
//! Operator commands on real files, SQLite, loopback sockets and the real binary: what they print
//! must match what happened.

mod top_support;

use std::io::{BufRead as _, BufReader, Read as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use haldir_cli::{
    ban_cidr_cmd, format_status_output, list_bans_cmd, plant_canaries, run_check_dry_run_with_body,
    run_init, run_status,
};
use haldir_core::{ActorKey, CanaryKind, EnforcementAction, EnforcementCommand, HaldirConfig};
use haldir_enforce::{BanTable, BanVerdict};
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use top_support::{ip, now_ms, record_trip};

struct Node {
    dir: TempDir,
    cfg: HaldirConfig,
    cfg_path: PathBuf,
}

impl Node {
    /// A configuration with its database and keys, expecting the daemon at `admin`.
    fn new(admin: SocketAddr) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let cfg_path = dir.path().join("haldir.toml");
        run_init(&cfg_path, &dir.path().join("data"), false).expect("init");
        let text = std::fs::read_to_string(&cfg_path).expect("read config");
        let mut cfg = HaldirConfig::from_toml(&text).expect("parse config");
        cfg.http.admin_listen_addr = admin.to_string();
        let node = Self { dir, cfg, cfg_path };
        node.save();
        node
    }

    fn save(&self) {
        std::fs::write(&self.cfg_path, toml::to_string_pretty(&self.cfg).expect("toml")).expect("write config");
    }

    fn store(&self) -> SqliteStore {
        SqliteStore::open(Path::new(&self.cfg.storage.sqlite_path)).expect("open database")
    }

    fn save_bans(&self, count: u32) {
        let now = now_ms();
        let cmds: Vec<EnforcementCommand> = (0..count)
            .map(|n| {
                let action = EnforcementAction::DropIp { ip: (0xC612_0000 + n).to_be_bytes().into(), ttl_secs: 3_600 };
                EnforcementCommand::new(action, None, u64::from(n), now, 3_600)
            })
            .collect();
        let store = self.store();
        record_trip(&store, now, "198.18.0.1", CanaryKind::Route, "path", "seed", &cmds);
        store.close().expect("close");
    }

    /// Runs the real binary from another directory.
    async fn haldir(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_haldir"));
        cmd.current_dir(std::env::temp_dir()).args(args).arg("--config").arg(&self.cfg_path);
        tokio::task::spawn_blocking(move || cmd.output().expect("run haldir")).await.expect("join")
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

async fn unused_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").await.expect("bind").local_addr().expect("addr")
}

async fn serve(app: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

#[tokio::test]
async fn a_long_live_ban_list_is_not_replaced_by_the_saved_one() {
    let bans: Vec<Value> = (0..30_000u32)
        .map(|n| json!({ "kind": "ip", "target": std::net::Ipv4Addr::from(0xC612_0000 + n).to_string(), "verdict": "drop", "expires_at_ms": 9_999_999_999_999u64 }))
        .collect();
    let body = json!({ "count": bans.len(), "bans": bans }).to_string();
    assert!(body.len() > 2 * 1024 * 1024, "the list must exceed the ordinary answer limit");
    let node = Node::new(serve(Router::new().route("/_haldir/admin/bans", get(move || async move { body }))).await);
    node.save_bans(3);
    let listed = list_bans_cmd(&node.cfg_path, &node.cfg).await.expect("list");
    assert_eq!((listed.source, listed.count), ("live_daemon", 30_000));
    let status = run_status(Some(&node.cfg_path)).await.expect("status");
    assert_eq!(status.active_bans, 30_000);
}

#[tokio::test]
async fn every_saved_ban_is_counted_and_listed() {
    let node = Node::new(unused_addr().await);
    node.save_bans(213);
    let listed = list_bans_cmd(&node.cfg_path, &node.cfg).await.expect("list");
    assert_eq!((listed.source, listed.count, listed.bans.len()), ("sqlite", 213, 213));
    let status = serde_json::to_value(run_status(Some(&node.cfg_path)).await.expect("status")).expect("json");
    assert_eq!((&status["active_bans"], &status["active_bans_source"]), (&json!(213), &json!("sqlite")));
}

#[tokio::test]
async fn a_daemon_that_answers_with_an_error_is_mentioned() {
    let refuse = || async { (StatusCode::UNAUTHORIZED, "no") };
    let node = Node::new(serve(Router::new().route("/_haldir/admin/bans", get(refuse))).await);
    node.save_bans(2);
    let out = node.haldir(&["bans", "list", "--json"]).await;
    let listed: Value = serde_json::from_slice(&out.stdout).expect("stdout stays JSON");
    assert_eq!((&listed["source"], &listed["count"]), (&json!("sqlite"), &json!(2)));
    assert!(stderr(&out).contains("HTTP 401"), "nothing says the daemon answered: {}", stderr(&out));
    let stopped = Node::new(unused_addr().await);
    let out = stopped.haldir(&["bans", "list", "--json"]).await;
    assert_eq!(stderr(&out), "", "a stopped daemon needs no notice");
}

#[tokio::test]
async fn an_unknown_ban_count_is_not_shown_as_zero() {
    let mut node = Node::new(unused_addr().await);
    node.cfg.storage.sqlite_path = node.dir.path().join("absent.db").display().to_string();
    node.save();
    let status = run_status(Some(&node.cfg_path)).await.expect("status");
    let line = format_status_output(&status).lines().find(|l| l.contains("active_bans")).map(str::to_owned);
    assert!(line.as_deref().is_some_and(|l| l.contains("active_bans: unknown")), "{line:?}");
    assert_eq!(serde_json::to_value(&status).expect("json")["active_bans_source"], "unknown");
}

#[tokio::test]
async fn a_repeated_network_ban_takes_the_longer_ttl_at_once() {
    let node = Node::new(unused_addr().await);
    let net = "203.0.113.0/24".parse().expect("net");
    for ttl in [5, 7_200] {
        ban_cidr_cmd(&node.cfg_path, &node.cfg, net, ttl).expect("ban");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let now = now_ms();
    let saved = node.store().list_active_enforcements(now, 10).expect("saved bans");
    assert!(saved.iter().any(|cmd| cmd.ttl_secs == 7_200), "the correction was dropped: {saved:?}");
    let table = BanTable::new(Vec::new());
    table.apply_batch(&saved, now);
    let client = ActorKey::Ip(ip("203.0.113.9"));
    assert_eq!(table.check(&client, None, now + 10_000), BanVerdict::Drop, "the ban ended with the first TTL");
}

#[tokio::test]
async fn check_reports_the_wordpress_users_decoy() {
    let mut node = Node::new(unused_addr().await);
    node.cfg.shadow_mode = false;
    node.cfg.http.wp_users_decoy = true;
    let users = "/wp-json/wp/v2/users";
    let check = |cfg: &HaldirConfig, method: &str, uri: &str, headers: &[String]| {
        run_check_dry_run_with_body(&node.cfg_path, cfg, method, uri, headers, None, None).expect("check")
    };
    for uri in [users, "/wp-json/./wp/v2/users/?per_page=5", "/?rest_route=/wp/v2/users"] {
        let out = check(&node.cfg, "GET", uri, &[]);
        assert_eq!((out.decision, out.matched.as_deref()), ("tarpit", Some("wp_users_decoy")), "{uri}");
    }
    assert_eq!(check(&node.cfg, "POST", users, &[]).decision, "allow");
    for header in ["Cookie: wordpress_logged_in_1=editor", "authorization: Basic ZWRpdG9yOnB3"] {
        assert_eq!(check(&node.cfg, "GET", users, &[header.to_owned()]).decision, "allow", "{header}");
    }
    let shadow = HaldirConfig { shadow_mode: true, ..node.cfg.clone() };
    assert_eq!(check(&shadow, "GET", users, &[]).decision, "allow");
    let mut off = node.cfg.clone();
    off.http.wp_users_decoy = false;
    assert_eq!(check(&off, "GET", users, &[]).decision, "allow");
}

#[cfg(unix)]
#[tokio::test]
async fn planting_leaves_an_existing_directory_as_it_was() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = |path: &Path| std::fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    let node = Node::new(unused_addr().await);
    let www = node.dir.path().join("www");
    std::fs::create_dir(&www).expect("mkdir");
    std::fs::set_permissions(&www, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = plant_canaries(&node.cfg_path, &node.cfg, &www, None, false).expect("plant");
    assert_eq!(mode(&www), 0o755, "the web server can no longer read its directory");
    assert_eq!(out.files_written.len(), 3);
    for file in &out.files_written {
        assert_eq!(mode(Path::new(file)), 0o600, "{file}");
    }
}

/// The planted policy reports what it matches, so in a web root it must not match every page.
#[tokio::test]
async fn the_policy_for_a_shared_directory_watches_the_decoys_only() {
    let node = Node::new(unused_addr().await);
    let www = node.dir.path().join("www");
    std::fs::create_dir(&www).expect("mkdir");
    std::fs::write(www.join("index.html"), "<h1>Shop</h1>").expect("page");
    for (dir, whole_dir) in [(www, false), (node.dir.path().join("decoys"), true)] {
        for force in [false, true] {
            let out = plant_canaries(&node.cfg_path, &node.cfg, &dir, None, force).expect("plant");
            let yaml = &out.tetragon_policy_yaml;
            assert_eq!(yaml.contains("Prefix"), whole_dir, "{yaml}");
            assert_eq!(yaml.contains(&format!("- \"{}/\"\n", out.dir)), whole_dir, "{yaml}");
            assert_eq!(yaml.matches("- matchArgs:").count(), if whole_dir { 2 } else { 1 }, "{yaml}");
            for file in &out.files_written {
                assert!(yaml.contains(&format!("- \"{file}\"\n")), "{file} is not watched: {yaml}");
            }
        }
    }
}

#[tokio::test]
async fn planting_says_what_the_configuration_lacks_to_watch_the_decoys() {
    let mut node = Node::new(unused_addr().await);
    let plant = |node: &Node| {
        let out = plant_canaries(&node.cfg_path, &node.cfg, &node.dir.path().join("backup"), None, true).expect("plant");
        (out.files_written.clone(), serde_json::to_value(&out).expect("json")["config_hint"].clone())
    };
    let (files, hint) = plant(&node);
    let hint = hint.as_str().expect("no hint although nothing reads kernel events");
    assert!(hint.contains("tetragon.enabled = true") && hint.contains("not reported at all"), "{hint}");

    node.cfg.tetragon.enabled = true;
    let (_, hint) = plant(&node);
    let hint = hint.as_str().expect("no hint for decoys outside the watched directories");
    assert!(hint.contains("canary_path_prefixes") && !hint.contains("tetragon.enabled"), "{hint}");
    for file in &files {
        assert!(hint.contains(&format!("\"{file}\"")), "{file}: {hint}");
    }
    assert!(hint.contains("only recorded"), "the default policies record the read: {hint}");
    node.cfg.tetragon.detect_policies = vec!["haldir-anti-rce".to_owned()];
    assert!(plant(&node).1.as_str().is_some_and(|h| h.contains("not reported at all")));

    // What the hint asks for is enough, and so is the whole directory.
    let whole_dir = vec![Path::new(&files[0]).parent().expect("parent").display().to_string()];
    for prefixes in [files, whole_dir] {
        node.cfg.tetragon.canary_path_prefixes = prefixes;
        assert_eq!(plant(&node).1, Value::Null, "watched decoys need no hint");
    }
}

/// The default `sqlite_path` is relative; it belongs to the configuration, not to the caller.
#[tokio::test]
async fn mesh_commands_find_the_node_keys_from_any_directory() {
    let peer = unused_addr().await;
    let mut node = Node::new(unused_addr().await);
    node.cfg.storage.sqlite_path = "data/haldir.db".to_owned();
    node.cfg.enforce.peer_urls = vec![format!("http://{peer}")];
    node.cfg.enforce.peer_secret_env = Some("HALDIR_TEST_UNSET_PEER_SECRET".to_owned());
    node.save();
    std::fs::write(node.dir.path().join("data/haldir-peer.key"), "0123456789abcdef0123456789abcdef").expect("peer key");
    let net = "198.51.100.0/24".parse().expect("net");
    ban_cidr_cmd(&node.cfg_path, &node.cfg, net, 3_600).expect("ban");

    let status = node.haldir(&["peer", "status", "--json"]).await;
    let fleet: Value = serde_json::from_slice(&status.stdout).unwrap_or_else(|_| panic!("peer status: {}", stderr(&status)));
    assert_eq!(fleet["peers"].as_array().map(Vec::len), Some(1));
    let report = node.haldir(&["report", "--fleet", "--format", "json"]).await;
    assert!(report.status.success(), "report --fleet: {}", stderr(&report));
    let unban = node.haldir(&["unban", "198.51.100.0/24", "--cluster", "--json"]).await;
    let unbanned: Value = serde_json::from_slice(&unban.stdout).unwrap_or_else(|_| panic!("unban --cluster: {}", stderr(&unban)));
    assert_eq!((&unbanned["local"]["storage_removed"], &unbanned["peers_failed"]), (&json!(1), &json!(1)));
}

#[test]
fn a_reader_that_closes_the_pipe_early_is_not_an_error() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let node = Node::new(rt.block_on(unused_addr()));
    node.save_bans(3_000);
    let store = node.store();
    for n in 0..300 {
        record_trip(&store, now_ms() + n, "198.51.100.7", CanaryKind::Route, "path", &"long reason ".repeat(25), &[]);
    }
    store.close().expect("close");
    for args in [&["bans", "list"][..], &["bans", "list", "--json"], &["report", "--format", "json"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_haldir"))
            .args(args)
            .arg("--config")
            .arg(&node.cfg_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut line = String::new();
        // Dropped at the end of this statement, like `| head -1`.
        BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("first line");
        let mut err = String::new();
        child.stderr.take().expect("stderr").read_to_string(&mut err).expect("stderr");
        let status = child.wait().expect("wait");
        assert!(!line.is_empty(), "{args:?}");
        assert!(status.success() && err.is_empty(), "{args:?}: {status}, {err}");
    }
}
