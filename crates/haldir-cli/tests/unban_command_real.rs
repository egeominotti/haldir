#![deny(unsafe_code)]
//! `haldir unban` against real loopback daemons and SQLite: the saved ban goes only when the
//! daemon has lifted its own, or when no daemon is running.

mod top_support;

use std::net::SocketAddr;
use std::path::PathBuf;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use haldir_cli::{ban_cidr_cmd, unban_target_cmd};
use haldir_core::{CanaryKind, HaldirConfig};
use haldir_storage::SqliteStore;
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
