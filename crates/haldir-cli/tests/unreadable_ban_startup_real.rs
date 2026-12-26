//! A saved ban this version cannot read (a damaged row, or one from a newer version before a
//! rollback) must not stop the daemon from starting, nor any other ban from being restored and lifted.

mod top_support;

use std::path::Path;

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::{ActorKey, CanaryKind, DeploymentMode, HaldirConfig, KeyRing};
use haldir_enforce::BanVerdict;
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use top_support::*;

const ATTACKER: &str = "198.51.100.7";
const UNREADABLE: &str = "203.0.113.9";

/// Saves a ban of each address, then turns the action of the second into one nobody knows.
fn save_bans(db: &Path) {
    let store = SqliteStore::open(db).expect("open");
    let t = now_ms();
    for addr in [ATTACKER, UNREADABLE] {
        record_trip(&store, t, addr, CanaryKind::Route, "path", "canary:route:path", &[drop_ip(addr, t)]);
    }
    store.close().expect("close");
    let known = format!(r#"{{"type":"drop_ip","ip":"{UNREADABLE}""#);
    let unknown = known.replace("drop_ip", "drop_xx");
    let mut raw = std::fs::read(db).expect("read db");
    let at = raw.windows(known.len()).position(|w| w == known.as_bytes()).expect("saved ban in the file");
    raw[at..at + known.len()].copy_from_slice(unknown.as_bytes());
    std::fs::write(db, raw).expect("write db");
}

async fn start(cfg: &HaldirConfig) -> HaldirRuntime {
    let secrets =
        LoadedSecrets::from_parts(KeyRing::new(1, [0x5B; 32], Vec::new()), [0x33; 32], None, None, None);
    HaldirRuntime::start(cfg.clone(), secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("an unreadable row stopped the daemon")
}

#[tokio::test]
async fn an_unreadable_saved_ban_does_not_stop_the_daemon() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("haldir.db");
    save_bans(&db);
    let mut cfg = HaldirConfig { mode: DeploymentMode::ForwardAuth, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db.display().to_string();
    let verdict =
        |rt: &HaldirRuntime, addr| rt.ban_table().check(&ActorKey::Ip(ip(addr)), None, now_ms());

    let rt = start(&cfg).await;
    assert_ne!(verdict(&rt, ATTACKER), BanVerdict::Allow, "the readable ban was not restored");
    assert_eq!(verdict(&rt, UNREADABLE), BanVerdict::Allow);
    let (_, unreadable) = rt.store().load_active_enforcements_async(now_ms(), 100).await.expect("list");
    assert_eq!(unreadable, 1, "the number logged at startup");
    assert_eq!(rt.store().unban_ip_async(ip(ATTACKER)).await.expect("unban"), 1);
    rt.shutdown().await.expect("stop");

    let rt = start(&cfg).await;
    assert_eq!(verdict(&rt, ATTACKER), BanVerdict::Allow, "the lifted ban came back");
    rt.shutdown().await.expect("stop");
}
