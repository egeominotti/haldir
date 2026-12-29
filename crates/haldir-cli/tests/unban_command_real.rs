#![deny(unsafe_code)]
//! `haldir unban` against real loopback daemons and SQLite: the saved ban goes only when the
//! daemon has lifted its own, or when no daemon is running.

mod top_support;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Output};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use haldir_cli::{
    HaldirRuntime, LoadedSecrets, RuntimeOptions, ban_cidr_cmd, unban_target_cluster_cmd,
    unban_target_cmd,
};
use haldir_core::{
    ActorKey, CanaryKind, DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing,
};
use haldir_enforce::BanVerdict;
use haldir_storage::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use top_support::*;

const ATTACKER: &str = "198.51.100.7";
const NETWORK: &str = "2001:db8:cafe:1::/64";

struct Node {
    _dir: TempDir,
    cfg: HaldirConfig,
    cfg_path: PathBuf,
    db: PathBuf,
}

impl Node {
    /// One saved address ban and one saved network ban, with the daemon expected at `admin`.
    fn new(admin: SocketAddr) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let db = dir.path().join("haldir.db");
        let mut cfg = HaldirConfig::default();
        cfg.http.admin_listen_addr = admin.to_string();
        cfg.storage.sqlite_path = db.display().to_string();
        cfg.canary.ingest_secret_env = "HALDIR_TEST_UNSET_INGEST_SECRET".to_owned();
        let cfg_path = dir.path().join("haldir.toml");
        let store = SqliteStore::open(&db).expect("open");
        let t = now_ms();
        record_trip(&store, t, ATTACKER, CanaryKind::Route, "path", "canary:route:path", &[drop_ip(ATTACKER, t)]);
        store.close().expect("close");
        ban_cidr_cmd(&cfg_path, &cfg, NETWORK.parse().expect("cidr"), 3_600).expect("ban cidr");
        Self { _dir: dir, cfg, cfg_path, db }
    }

    fn saved_bans(&self) -> usize {
        let store = SqliteStore::open(&self.db).expect("open");
        store.list_active_enforcements(now_ms(), 100).expect("list").len()
    }
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

#[tokio::test]
async fn a_refused_unban_keeps_the_saved_bans() {
    let (socket, addr) = listener().await;
    let app = Router::new().route(
        "/_haldir/admin/unban",
        post(|| async { (StatusCode::UNAUTHORIZED, "invalid webhook signature") }),
    );
    tokio::spawn(async move { axum::serve(socket, app).await });
    let node = Node::new(addr);
    for target in [ATTACKER, NETWORK] {
        let err = unban_target_cmd(&node.cfg_path, &node.cfg, target).await.expect_err("refused");
        assert!(err.to_string().contains("401"), "{err}");
    }
    assert_eq!(node.saved_bans(), 2, "a refused unban deleted saved bans");
}

#[tokio::test]
async fn an_unanswered_unban_is_an_error_and_keeps_the_saved_bans() {
    // Accepted by the kernel, never answered: a stopped or deadlocked daemon still enforces.
    let (_socket, addr) = listener().await;
    let node = Node::new(addr);
    let (ip, net) = tokio::join!(
        unban_target_cmd(&node.cfg_path, &node.cfg, ATTACKER),
        unban_target_cmd(&node.cfg_path, &node.cfg, NETWORK),
    );
    for out in [ip, net] {
        // The request may still be read when the daemon recovers, so no outcome is promised.
        let err = out.expect_err("reported as done").to_string();
        assert!(err.contains("may still apply it"), "{err}");
    }
    assert_eq!(node.saved_bans(), 2);
}

#[tokio::test]
async fn without_a_daemon_the_saved_bans_are_removed() {
    let (socket, addr) = listener().await;
    drop(socket);
    let node = Node::new(addr);
    for target in [ATTACKER, NETWORK] {
        let out = unban_target_cmd(&node.cfg_path, &node.cfg, target).await.expect("unban");
        assert_eq!((out.storage_removed, out.live_daemon_notified), (1, false));
    }
    assert_eq!(node.saved_bans(), 0);
}

/// A running daemon enforcing some bans, which are saved as well.
struct Live {
    _dir: TempDir,
    rt: HaldirRuntime,
    cfg: HaldirConfig,
    cfg_path: PathBuf,
}

impl Live {
    async fn start(bans: &[EnforcementAction]) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = HaldirConfig { mode: DeploymentMode::ForwardAuth, shadow_mode: false, ..HaldirConfig::default() };
        cfg.http.listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
        cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
        cfg.ssh.enabled = false;
        cfg.storage.sqlite_path = dir.path().join("haldir.db").display().to_string();
        cfg.canary.ingest_secret_env = "HALDIR_TEST_UNSET_INGEST_SECRET".to_owned();
        let secrets = LoadedSecrets::from_parts(KeyRing::new(1, [0x42; 32], Vec::new()), [0x42; 32], None, None, None);
        let rt = HaldirRuntime::start(cfg.clone(), secrets, RuntimeOptions { quiet: true, install_metrics: false })
            .await
            .expect("start");
        cfg.http.admin_listen_addr = rt.admin_addr().expect("admin").to_string();
        let cfg_path = dir.path().join("haldir.toml");
        std::fs::write(&cfg_path, toml::to_string_pretty(&cfg).expect("toml")).expect("write config");
        let now = now_ms();
        let cmds: Vec<EnforcementCommand> =
            bans.iter().map(|action| EnforcementCommand::new(action.clone(), None, 1, now, 3_600)).collect();
        rt.ban_table().apply_batch(&cmds, now);
        record_trip(rt.store(), now, ATTACKER, CanaryKind::Route, "path", "canary:route:path", &cmds);
        // Commands carry the time they were made; the unban must come later than that.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        Self { _dir: dir, rt, cfg, cfg_path }
    }

    fn blocked(&self, addr: &str) -> bool {
        self.rt.ban_table().check(&ActorKey::Ip(ip(addr)), None, now_ms()) != BanVerdict::Allow
    }

    fn saved(&self) -> usize {
        self.rt.store().list_active_enforcements(now_ms(), 100).expect("list").len()
    }

    async fn unban(&self, target: &str) -> Value {
        let out = unban_target_cmd(&self.cfg_path, &self.cfg, target).await.expect("unban");
        serde_json::to_value(out).expect("json")
    }
}

/// Runs the real `haldir unban`.
async fn haldir_unban(cfg_path: &std::path::Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_haldir"));
    cmd.arg("unban").args(args).arg("--config").arg(cfg_path);
    tokio::task::spawn_blocking(move || cmd.output().expect("run haldir")).await.expect("join")
}

fn drop_ip_action(addr: &str) -> EnforcementAction {
    EnforcementAction::DropIp { ip: ip(addr), ttl_secs: 3_600 }
}

fn drop_net_action(net: &str) -> EnforcementAction {
    EnforcementAction::DropCidr { cidr: net.parse().expect("net"), ttl_secs: 3_600 }
}

#[tokio::test]
async fn an_address_inside_a_banned_network_is_not_reported_as_unbanned() {
    let net = "2001:db8:1:2::/64";
    let live = Live::start(&[drop_net_action(net)]).await;
    let out = live.unban("2001:db8:1:2::5").await;
    assert!(live.blocked("2001:db8:1:2::5"), "a wider ban is lifted only when it is named");
    assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("not_banned"), &json!([net])));

    let cli = haldir_unban(&live.cfg_path, &["2001:db8:1:2::5"]).await;
    let (stdout, stderr) = (String::from_utf8_lossy(&cli.stdout), String::from_utf8_lossy(&cli.stderr));
    assert!(!cli.status.success(), "exit 0 for an address that is still blocked: {stdout}");
    assert!(!stdout.contains("unbanned"), "{stdout}");
    assert!(stderr.contains(&format!("still blocked by {net}")) && stderr.contains(&format!("haldir unban {net}")), "{stderr}");
    let cli = haldir_unban(&live.cfg_path, &["2001:db8:1:2::5", "--cluster", "--json"]).await;
    assert!(!cli.status.success(), "--cluster hides it");
    serde_json::from_slice::<Value>(&cli.stdout).expect("stdout stays JSON");

    let cli = haldir_unban(&live.cfg_path, &[net]).await;
    assert!(cli.status.success(), "{}", String::from_utf8_lossy(&cli.stderr));
    assert!(!live.blocked("2001:db8:1:2::5"));
}

/// `haldir bans ban-cidr` only saves the ban. Until the outbox worker has told the ban table, the
/// network is not blocked yet, but it will be.
#[tokio::test]
async fn a_network_ban_that_is_on_its_way_is_named() {
    let live = Live::start(&[]).await;
    let net = "203.0.113.0/24";
    for round in 0..5 {
        ban_cidr_cmd(&live.cfg_path, &live.cfg, net.parse().expect("net"), 3_600).expect("ban");
        let out = live.unban("203.0.113.7").await;
        assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("not_banned"), &json!([net])), "round {round}");
        let out = live.unban(net).await;
        assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("unbanned"), &json!([])), "round {round}");
        // Longer than the worker waits between two looks: the ban does not arrive after its unban.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert!(!live.blocked("203.0.113.7"), "round {round}");
    }
}

#[tokio::test]
async fn lifting_the_address_ban_does_not_hide_the_network_ban_above_it() {
    let live = Live::start(&[drop_ip_action(ATTACKER), drop_net_action("198.51.100.0/24")]).await;
    let out = live.unban(ATTACKER).await;
    assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("unbanned"), &json!(["198.51.100.0/24"])));
    assert!(live.blocked(ATTACKER));
}

#[tokio::test]
async fn an_address_and_its_host_prefix_are_the_same_target() {
    let session = EnforcementAction::TarpitIp {
        actor: ActorKey::Session { ip: ip(ATTACKER), fingerprint: [3; 16] },
        ttl_secs: 3_600,
    };
    let host = format!("{ATTACKER}/32");
    let cases = [
        (vec![drop_ip_action(ATTACKER), session], host.as_str()),
        (vec![drop_net_action(&host)], ATTACKER),
        (vec![drop_net_action(&host)], "::ffff:198.51.100.7/128"),
        (vec![drop_net_action(&host), drop_ip_action(ATTACKER)], host.as_str()),
    ];
    for (bans, target) in cases {
        let live = Live::start(&bans).await;
        assert!(live.blocked(ATTACKER) || bans.len() == 2);
        let out = live.unban(target).await;
        assert_eq!((&out["status"], &out["memory_removed"]), (&json!("unbanned"), &json!(bans.len())), "{target}: {out}");
        assert!(!live.blocked(ATTACKER), "{target} left {bans:?}");
        assert_eq!(live.rt.ban_table().list_active(now_ms()), Vec::new());
        assert_eq!(live.saved(), 0, "{target} left a saved ban, which returns at the next start");
    }
}

#[tokio::test]
async fn nothing_to_lift_is_not_called_an_unban() {
    let live = Live::start(&[]).await;
    let out = live.unban("192.0.2.9").await;
    assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("not_banned"), &json!([])));
    let cli = haldir_unban(&live.cfg_path, &["192.0.2.9"]).await;
    assert!(cli.status.success(), "the address is free, which is what was asked for");
    assert!(String::from_utf8_lossy(&cli.stdout).starts_with("not_banned 192.0.2.9"));
}

#[tokio::test]
async fn bans_inside_an_unbanned_network_are_mentioned() {
    let net = "198.51.100.0/24";
    let live = Live::start(&[drop_ip_action(ATTACKER)]).await;
    let out = live.unban(net).await;
    assert_eq!((&out["status"], &out["bans_inside"]), (&json!("not_banned"), &json!(1)));
    let cli = haldir_unban(&live.cfg_path, &[net]).await;
    assert!(!cli.status.success(), "nothing was lifted and an address inside is still blocked");

    // Lifting the network ban itself is a success; the narrower ones are kept on purpose.
    for args in [vec![net], vec![net, "--cluster"]] {
        let live = Live::start(&[drop_ip_action(ATTACKER), drop_net_action(net)]).await;
        let cli = haldir_unban(&live.cfg_path, &args).await;
        let stdout = String::from_utf8_lossy(&cli.stdout);
        assert!(cli.status.success() && stdout.contains("unbanned") && stdout.contains("1 ban"), "{args:?}: {stdout}");
    }
}

#[tokio::test]
async fn without_a_daemon_the_saved_bans_tell_what_still_applies() {
    let (socket, addr) = listener().await;
    drop(socket);
    let node = Node::new(addr);
    let store = SqliteStore::open(&node.db).expect("open");
    let t = now_ms();
    let later: Vec<EnforcementCommand> = (0..250).map(|n| drop_ip(&format!("192.0.2.{n}"), t)).collect();
    record_trip(&store, t, "192.0.2.1", CanaryKind::Route, "path", "canary:route:path", &later);
    store.close().expect("close");
    let out = unban_target_cmd(&node.cfg_path, &node.cfg, "2001:db8:cafe:1::5").await.expect("unban");
    let out = serde_json::to_value(out).expect("json");
    assert_eq!((&out["status"], &out["still_covered_by"]), (&json!("not_banned"), &json!([NETWORK])));
}

#[tokio::test]
async fn a_cluster_unban_that_cannot_reach_the_mesh_changes_nothing() {
    let (socket, addr) = listener().await;
    drop(socket);
    let mut node = Node::new(addr);
    node.cfg.enforce.peer_urls = vec!["http://127.0.0.1:1".to_owned()];
    node.cfg.enforce.peer_secret_env = Some("HALDIR_TEST_UNSET_PEER_SECRET".to_owned());
    let err = unban_target_cluster_cmd(&node.cfg_path, &node.cfg, NETWORK).await.expect_err("no secrets");
    assert!(err.to_string().contains("secret"), "{err}");
    assert_eq!(node.saved_bans(), 2, "the local ban went although no peer was told");
}
