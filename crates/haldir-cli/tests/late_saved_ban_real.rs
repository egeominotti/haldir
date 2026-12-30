//! A ban that had to wait for a locked database is saved after later ones. The daemon has to enforce
//! the same after a restart as before. Real SQLite file, locked by a second connection.

mod top_support;

use std::sync::Arc;
use std::time::Duration;

use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, EnforcementCommand, HaldirConfig, KeyRing,
};
use haldir_enforce::{BanTable, BanVerdict, save_trip};
use haldir_storage::{SqliteStore, TripToSave};
use rusqlite::Connection;
use tempfile::TempDir;
use top_support::*;

const ATTACKER: &str = "198.51.100.7";

/// Bans the address in memory and saves the trip, as every surface does.
async fn ban(bans: &Arc<BanTable>, store: &SqliteStore, ttl_secs: u64) {
    let at_ms = now_ms();
    let actor = ActorKey::Ip(ip(ATTACKER));
    let action = EnforcementAction::DropIp { ip: ip(ATTACKER), ttl_secs };
    let cmd = EnforcementCommand::new(action.clone(), None, at_ms, at_ms, ttl_secs);
    bans.apply_batch(std::slice::from_ref(&cmd), at_ms);
    let trip = CanaryTripRecord {
        timestamp_ms: at_ms, actor: actor.clone(), canary_id: CanaryId([1; 8]), kind: CanaryKind::Route,
        token_hash: [1; 32], source: "path".to_owned(), action: action.clone(), shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: at_ms, actor, actor_class: ActorClass::Scanner, containment: ContainmentState::Blocked,
        offense_count: 1, canary_id: None, canary_kind: None, action: Some(action),
        decision: "deny_blocked".to_owned(), shadow_mode: false, reason: "hard_canary_tripped".to_owned(),
    };
    let trip = TripToSave { trip, cmds: vec![cmd], audit, offense: None, request: None, given_keys: Vec::new() };
    save_trip(bans, store, trip, None).await.expect("the first attempt was made");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_ban_saved_after_a_later_short_one_keeps_its_end_after_a_restart() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("haldir.db");
    let store = SqliteStore::open_with_busy_timeout(&db, 50).expect("open");
    let bans = Arc::new(BanTable::new(Vec::new()));
    let other = Connection::open(&db).expect("second connection");
    let saved = || store.count_rows().expect("counts").canary_trips;

    other.execute_batch("BEGIN IMMEDIATE").expect("lock");
    ban(&bans, &store, 86_400).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    other.execute_batch("COMMIT").expect("unlock");
    ban(&bans, &store, 600).await;
    assert_eq!(saved(), 1, "the short one is saved first");
    for _ in 0..400 {
        if saved() == 2 { break; }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(saved(), 2, "the long one is saved as well");
    store.close_async().await.expect("close");

    let in_an_hour = now_ms() + 3_600_000;
    let verdict = |bans: &BanTable| bans.check(&ActorKey::Ip(ip(ATTACKER)), None, in_an_hour);
    assert_ne!(verdict(&bans), BanVerdict::Allow, "before the restart the long one counts");

    let mut cfg = HaldirConfig { mode: DeploymentMode::ForwardAuth, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db.display().to_string();
    let secrets =
        LoadedSecrets::from_parts(KeyRing::new(1, [0x5B; 32], Vec::new()), [0x33; 32], None, None, None);
    let rt = HaldirRuntime::start(cfg, secrets, RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("start");
    assert_ne!(verdict(rt.ban_table()), BanVerdict::Allow, "the restart shortened the ban to ten minutes");
    rt.shutdown().await.expect("stop");
}
