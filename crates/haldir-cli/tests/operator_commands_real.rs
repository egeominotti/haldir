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
use haldir_cli::peer_pki::{PeerInitTlsOptions, parse_node_spec, run_peer_init_tls};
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
    // A theme that shows its authors has the browser ask for them. No visitor may get invented ones for that.
    assert_eq!(check(&node.cfg, "GET", users, &["Sec-Fetch-Site: same-origin".to_owned()]).decision, "allow");
    for other in ["cross-site", "none", "same-site"] { assert_eq!(check(&node.cfg, "GET", users, &[format!("Sec-Fetch-Site: {other}")]).decision, "tarpit", "{other}"); }
    let shadow = HaldirConfig { shadow_mode: true, ..node.cfg.clone() };
    assert_eq!(check(&shadow, "GET", users, &[]).decision, "allow");
    let mut off = node.cfg.clone();
    off.http.wp_users_decoy = false;
    assert_eq!(check(&off, "GET", users, &[]).decision, "allow");
}

/// What the daemon knows, `haldir check` knows as well.
#[tokio::test]
async fn check_knows_the_keys_that_a_decoy_gives_away() {
    let mut node = Node::new(unused_addr().await);
    (node.cfg.shadow_mode, node.cfg.http.exploit_traps, node.cfg.http.inject_web_canaries) = (false, true, true);
    let secret = std::fs::read_to_string(node.dir.path().join("data/haldir-node.key")).expect("node key");
    let secret: [u8; 32] = std::array::from_fn(|at| u8::from_str_radix(&secret.trim()[2 * at..2 * at + 2], 16).expect("hex"));
    let mut engine = haldir_core::CanaryEngine::new(haldir_core::KeyRing::new(1, secret, Vec::new()), Vec::new());
    engine.set_aws_account(haldir_core::Company::of(&secret).account);
    let keys = haldir_core::ReaderKeys::of(&engine, &secret, ip("203.0.113.9"));
    for header in [format!("Authorization: AWS4-HMAC-SHA256 Credential={}/20261230/us-east-1/s3/aws4_request", keys.aws_key_id), format!("X-Api-Key: {}", keys.api_key)] {
        let out = run_check_dry_run_with_body(&node.cfg_path, &node.cfg, "GET", "/", std::slice::from_ref(&header), None, None).expect("check");
        assert_eq!(out.decision, "block", "{header}: {}", out.detail);
    }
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

/// The real daemon, ended with the test.
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Node {
    /// Starts the real daemon on this configuration and waits until its SIGHUP handler is installed.
    async fn run_daemon(&mut self) -> Running {
        self.cfg.http.listen_addr = "127.0.0.1:0".to_owned();
        self.cfg.http.check_listen_addr = None;
        self.cfg.ssh.enabled = false;
        self.save();
        let daemon = Command::new(env!("CARGO_BIN_EXE_haldir"))
            .args(["run", "--quiet", "--config"])
            .arg(&self.cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start daemon");
        let daemon = Running(daemon);
        let healthz = format!("http://{}/healthz", self.cfg.http.admin_listen_addr);
        let started = std::time::Instant::now();
        while reqwest::get(&healthz).await.is_err() {
            assert!(started.elapsed().as_secs() < 20, "daemon did not start");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // The handler is installed shortly after the listeners.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        daemon
    }

    async fn reload_counters(&self) -> Vec<String> {
        let url = format!("http://{}/metrics", self.cfg.http.admin_listen_addr);
        let text = reqwest::get(url).await.expect("metrics").text().await.expect("text");
        text.lines().filter(|l| l.starts_with("haldir_config_reload")).map(str::to_owned).collect()
    }
}

#[tokio::test]
async fn a_reload_that_the_daemon_refuses_is_not_reported_as_done() {
    let mut node = Node::new(unused_addr().await);
    let daemon = node.run_daemon().await;
    let pid = daemon.0.id().to_string();
    // The TOML stays valid, but the daemon can no longer load its key: it keeps the old configuration.
    std::fs::write(node.dir.path().join("data/haldir-node.key"), "").expect("empty the key");
    let out = node.haldir(&["reload", "--pid", &pid]).await;
    let counters = node.reload_counters().await;
    assert_eq!(counters, ["haldir_config_reload_failed_total 1"], "the daemon refused the reload");
    assert!(!out.status.success(), "reported as done: {}", String::from_utf8_lossy(&out.stdout));
    assert!(stderr(&out).contains("journalctl -u haldir"), "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
}

#[tokio::test]
async fn a_reload_is_reported_as_done_once_the_daemon_has_applied_it() {
    let mut node = Node::new(unused_addr().await);
    let daemon = node.run_daemon().await;
    let pid = daemon.0.id().to_string();
    for reloads in 1..=2u64 {
        let out = node.haldir(&["reload", "--json", "--pid", &pid]).await;
        assert!(out.status.success(), "{}", stderr(&out));
        let done: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!((&done["status"], &done["daemon_healthy"]), (&json!("reloaded"), &json!(true)));
        assert_eq!(done["restart_required"], json!(0));
        assert_eq!(node.reload_counters().await, [format!("haldir_config_reloads_total {reloads}")]);
    }

    // Applied, but the changed router budget is used from the next start on.
    node.cfg.router.max_concurrent_llm_tier1 += 1;
    node.save();
    let out = node.haldir(&["reload", "--pid", &pid]).await;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(text.starts_with("reloaded ") && text.contains("systemctl restart haldir"), "{text}");
    // Taken back: nothing is waiting for a restart any more.
    node.cfg.router.max_concurrent_llm_tier1 -= 1;
    node.save();
    let out = node.haldir(&["reload", "--json", "--pid", &pid]).await;
    let done: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(done["restart_required"], json!(0));
}

#[cfg(unix)]
#[tokio::test]
async fn a_reload_that_nobody_answers_is_not_reported_as_done() {
    let node = Node::new(unused_addr().await);
    // Dies of the signal, as a daemon does that is still starting.
    let other = Running(Command::new("sleep").arg("60").spawn().expect("sleep"));
    let out = node.haldir(&["reload", "--pid", &other.0.id().to_string()]).await;
    assert!(!out.status.success(), "reported as done: {}", String::from_utf8_lossy(&out.stdout));
    assert!(stderr(&out).contains("unknown"), "{}", stderr(&out));
}

/// `systemctl show -p MainPID` answers `0` for a service that is down, and a signal to process 0
/// reaches the script that runs the command, with everything it has started.
#[cfg(unix)]
#[tokio::test]
async fn a_reload_of_process_zero_does_not_hit_the_script_that_asks_for_it() {
    use std::os::unix::process::CommandExt as _;
    let node = Node::new(unused_addr().await);
    let script = "\"$0\" reload --config \"$1\" --pid 0; echo \"exit code $?\"";
    let mut shell = Command::new("sh");
    shell.args(["-c", script, env!("CARGO_BIN_EXE_haldir")]).arg(&node.cfg_path).process_group(0);
    let out = shell.output().expect("sh");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("exit code") && !text.contains("exit code 0"), "{:?} {text}", out.status);
}

#[test]
fn top_ends_when_nobody_reads_it_any_more() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let node = Node::new(rt.block_on(unused_addr()));
    let child = Command::new(env!("CARGO_BIN_EXE_haldir"))
        .args(["top", "--interval-ms", "100", "--config"])
        .arg(&node.cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut child = Running(child);
    let mut line = String::new();
    // Dropped at the end of this statement, like `| head -1`.
    BufReader::new(child.0.stdout.take().expect("stdout")).read_line(&mut line).expect("first line");
    let mut ended = None;
    for _ in 0..80 {
        ended = child.0.try_wait().expect("wait");
        if ended.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let status = ended.expect("still running 8 s after its reader was gone");
    assert!(status.success(), "a reader that has enough is not an error: {status}");
}

#[tokio::test]
async fn a_fleet_report_names_the_peers_that_did_not_answer() {
    let peer = unused_addr().await;
    let mut node = Node::new(unused_addr().await);
    node.cfg.enforce.peer_urls = vec![format!("http://{peer}")];
    node.cfg.enforce.peer_secret_env = Some("HALDIR_TEST_UNSET_PEER_SECRET".to_owned());
    node.save();
    std::fs::write(node.dir.path().join("data/haldir-peer.key"), "0123456789abcdef0123456789abcdef").expect("peer key");
    node.save_bans(1);
    let out = node.haldir(&["report", "--fleet", "--format", "json"]).await;
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains(&peer.to_string()), "nothing says that {peer} is missing: {:?}", stderr(&out));
    // A saved report has to say it as well.
    let report: Value = serde_json::from_slice(&out.stdout).expect("stdout stays JSON");
    let source = report["sqlite_path"].as_str().expect("source");
    assert!(source.contains("(+0 mesh peer(s), 1 of 1 did not answer: ") && source.contains(&peer.to_string()), "{source}");
}

/// A daemon that has been replaced on disk goes on running the old program until it is restarted.
#[tokio::test]
async fn status_shows_the_version_of_the_daemon_and_not_its_own() {
    let own = env!("CARGO_PKG_VERSION");
    let daemon = |metrics: &'static str| {
        Router::new()
            .route("/healthz", get(|| async { "{\"status\":\"ok\"}" }))
            .route("/metrics", get(move || async move { metrics }))
    };
    for (metrics, version, first_line) in [
        ("haldir_runtime_up 1\nhaldir_build_info{version=\"0.3.7\"} 1\n", "haldir 0.3.7", "Haldir v0.3.7 — UP"),
        ("haldir_runtime_up 1\n", "unknown", "Haldir version unknown — UP"),
    ] {
        let node = Node::new(serve(daemon(metrics)).await);
        let status = run_status(Some(&node.cfg_path)).await.expect("status");
        let text = format_status_output(&status);
        assert_eq!(text.lines().next(), Some(first_line), "{text}");
        assert!(text.contains(&format!("this command is v{own}")), "{text}");
        assert_eq!(text.contains("systemctl restart haldir"), version != "unknown", "{text}");
        let json = serde_json::to_value(&status).expect("json");
        assert_eq!((&json["version"], &json["command_version"]), (&json!(version), &json!(format!("haldir {own}"))));
    }

    let mut node = Node::new(unused_addr().await);
    let stopped = run_status(Some(&node.cfg_path)).await.expect("status");
    assert_eq!((stopped.online, stopped.version.as_str()), (false, "unknown"));
    let _daemon = node.run_daemon().await;
    let text = String::from_utf8(node.haldir(&["status"]).await.stdout).expect("text");
    assert_eq!(text.lines().next(), Some(format!("Haldir v{own} — UP").as_str()), "{text}");
    assert!(!text.contains("this command is"), "{text}");
}

/// `systemctl reload` in the script that renews certificates: it has to fail if the daemon keeps the old one, which
/// would otherwise expire unnoticed.
#[tokio::test]
async fn systemd_hears_that_a_renewed_certificate_was_refused() {
    let mut node = Node::new(unused_addr().await);
    let pki = |name: &str| {
        run_peer_init_tls(&PeerInitTlsOptions {
            out_dir: node.dir.path().join(name),
            nodes: vec![parse_node_spec("site=127.0.0.1").expect("node")],
            days: 90,
            generate_secret: false,
            force: true,
        }).expect("certificates").nodes.remove(0)
    };
    let (first, second) = (pki("first"), pki("second"));
    node.cfg.http.tls_cert_path = Some(first.cert_path.clone());
    node.cfg.http.tls_key_path = Some(first.key_path.clone());
    let daemon = node.run_daemon().await;
    let pid = daemon.0.id().to_string();
    let reload = async || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_haldir"));
        cmd.args(["reload", "--pid", &pid, "--config"]).arg(&node.cfg_path).env("MAINPID", &pid);
        tokio::task::spawn_blocking(move || cmd.output().expect("run haldir")).await.expect("join")
    };
    let ends = async || {
        let text = reqwest::get(format!("http://{}/metrics", node.cfg.http.admin_listen_addr)).await.expect("metrics").text().await.expect("text");
        text.lines().find_map(|l| l.strip_prefix("haldir_tls_certificate_expiry_timestamp_seconds ")).map(|v| v.parse::<f64>().expect("number"))
    };
    let days = (ends().await.expect("known from the start") - now_ms() as f64 / 1_000.0) / 86_400.0;
    assert!((89.0..=90.1).contains(&days), "{days}");

    // The certificate is new, the key still the old one.
    std::fs::copy(&second.cert_path, &first.cert_path).expect("copy");
    let out = reload().await;
    assert!(!out.status.success(), "reported as done: {}", String::from_utf8_lossy(&out.stdout));
    let doctor = node.haldir(&["doctor"]).await;
    let said = String::from_utf8_lossy(&doctor.stdout).into_owned();
    assert!(said.lines().any(|l| l.contains("[FAIL] tls ")), "{said}");

    std::fs::copy(&second.key_path, &first.key_path).expect("copy");
    let out = reload().await;
    assert!(out.status.success(), "{}", stderr(&out));
}

#[tokio::test]
async fn systemd_can_reload_a_daemon_without_metrics() {
    let mut node = Node::new(unused_addr().await);
    node.cfg.observability.metrics_enabled = false;
    let daemon = node.run_daemon().await;
    let pid = daemon.0.id().to_string();
    let by_hand = node.haldir(&["reload", "--pid", &pid]).await;
    assert!(!by_hand.status.success(), "whoever asks hears that nobody knows");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_haldir"));
    cmd.args(["reload", "--pid", &pid, "--config"]).arg(&node.cfg_path).env("MAINPID", &pid);
    let out = tokio::task::spawn_blocking(move || cmd.output().expect("run haldir")).await.expect("join");
    assert!(out.status.success(), "{}", stderr(&out));
}

/// The daemon has metrics, but they are not where the file says: that is no reason to call the reload a success.
#[tokio::test]
async fn systemd_hears_when_nobody_knows_what_a_daemon_with_metrics_did() {
    let mut node = Node::new(unused_addr().await);
    let daemon = node.run_daemon().await;
    let pid = daemon.0.id().to_string();
    let text = std::fs::read_to_string(&node.cfg_path).expect("read");
    let elsewhere = unused_addr().await.to_string();
    let changed = text.replace(&node.cfg.http.admin_listen_addr, &elsewhere);
    assert_ne!(changed, text);
    std::fs::write(&node.cfg_path, changed).expect("write");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_haldir"));
    cmd.args(["reload", "--pid", &pid, "--config"]).arg(&node.cfg_path).env("MAINPID", &pid);
    let out = tokio::task::spawn_blocking(move || cmd.output().expect("run haldir")).await.expect("join");
    assert!(!out.status.success(), "reported as done: {}", String::from_utf8_lossy(&out.stdout));
    assert!(stderr(&out).contains("it is unknown whether the daemon applied"), "{}", stderr(&out));
}
