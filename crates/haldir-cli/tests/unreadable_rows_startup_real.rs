//! A canary, offence history or audit event this version cannot read must not stop the daemon, nor
//! hide the other rows from it, from `haldir top` or from `haldir report`.

mod top_support;

use std::path::Path;

use haldir_cli::cli::ReportFormatArg;
use haldir_cli::report::{ReportOptions, build_forensic_report, render_markdown};
use haldir_cli::{HaldirRuntime, LoadedSecrets, RuntimeOptions};
use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    DeploymentMode, EnforcementAction, HaldirConfig, KeyRing, OffenseRecord, RegisteredCanary,
};
use haldir_storage::SqliteStore;
use tempfile::TempDir;
use top_support::*;

/// Replaces `from`, which must occur in the closed database file, with text of the same length.
fn damage(db: &Path, from: &str, to: &str) {
    assert_eq!(from.len(), to.len());
    let mut raw = std::fs::read(db).expect("read db");
    let found: Vec<_> = raw.windows(from.len()).enumerate().filter(|(_, w)| *w == from.as_bytes()).map(|(at, _)| at).collect();
    assert!(!found.is_empty(), "{from} is not in the file");
    for at in found {
        raw[at..at + to.len()].copy_from_slice(to.as_bytes());
    }
    std::fs::write(db, raw).expect("write db");
}

fn canary(n: u8, revoked: bool) -> RegisteredCanary {
    RegisteredCanary {
        id: CanaryId([n; 8]), kind: CanaryKind::ApiKey, token: format!("saved-token-{n}"), secret: None,
        scope: "test".to_owned(), revoked, created_at_ms: u64::from(n),
    }
}

async fn save_offense(store: &SqliteStore, addr: &str) {
    let until = now_ms();
    let action = EnforcementAction::AuditOnly { reason: "offence".to_owned() };
    let actor = ActorKey::Ip(ip(addr));
    let trip = CanaryTripRecord {
        timestamp_ms: until, actor: actor.clone(), canary_id: CanaryId([1; 8]), kind: CanaryKind::Route,
        token_hash: [2; 32], source: "path".to_owned(), action: action.clone(), shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: until, actor, actor_class: ActorClass::Unknown, containment: ContainmentState::Tarpitted,
        offense_count: 3, canary_id: None, canary_kind: None, action: Some(action),
        decision: "tarpit".to_owned(), shadow_mode: false, reason: format!("offence of {addr}"),
    };
    let network = format!("{addr}/32").parse().expect("network");
    let offense = OffenseRecord { network, offense_count: 3, epoch_until_ms: until, last_ban_until_ms: until };
    store.record_offense_trip_async(&trip, &[], &audit, Some(offense)).await.expect("save offence");
}

#[tokio::test]
async fn an_unreadable_canary_or_offence_does_not_stop_or_blind_the_daemon() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db).expect("open");
    for (n, revoked) in [(1, false), (2, false), (3, true)] {
        store.save_canary(&canary(n, revoked)).expect("save canary");
    }
    for addr in ["198.51.100.7", "203.0.113.9"] {
        save_offense(&store, addr).await;
    }
    store.close().expect("close");
    for n in [2, 3] {
        damage(&db, &format!("api_keysaved-token-{n}"), &format!("api_xxxsaved-token-{n}"));
    }
    damage(&db, "203.0.113.9/32", "203.0.113.x/32");

    let mut cfg = HaldirConfig { mode: DeploymentMode::ForwardAuth, ..HaldirConfig::default() };
    cfg.http.listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.admin_listen_addr = "127.0.0.1:0".to_owned();
    cfg.http.check_listen_addr = Some("127.0.0.1:0".to_owned());
    cfg.ssh.enabled = false;
    cfg.storage.sqlite_path = db.display().to_string();
    let secrets =
        || LoadedSecrets::from_parts(KeyRing::new(1, [0x5B; 32], Vec::new()), [0x33; 32], None, None, None);
    let rt = HaldirRuntime::start(cfg.clone(), secrets(), RuntimeOptions { quiet: true, install_metrics: false })
        .await
        .expect("an unreadable canary stopped the daemon");

    let engine = rt.canary_engine();
    assert!(engine.has_canary(CanaryId([1; 8])), "the readable canary was not loaded");
    assert!(!engine.has_canary(CanaryId([2; 8])));
    assert!(engine.has_canary(CanaryId([3; 8])), "the revocation was lost with the rest of the row");
    let offenses = |addr| rt.ban_table().offense_count(ip(addr), now_ms(), &cfg);
    assert_eq!(offenses("198.51.100.7"), 3, "the readable history was not restored");
    assert_eq!(offenses("203.0.113.9"), 0);
    rt.reload_config(cfg.clone(), secrets()).await.expect("an unreadable canary stopped the reload");
    rt.shutdown().await.expect("stop");
}

#[tokio::test]
async fn an_unreadable_audit_event_does_not_break_top_and_report() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("haldir.db");
    let store = SqliteStore::open(&db).expect("open");
    let t = now_ms();
    for (addr, reason) in [("198.51.100.7", "canary:route:one"), ("203.0.113.9", "canary:route:two")] {
        record_trip(&store, t, addr, CanaryKind::Route, "path", reason, &[]);
    }
    store.close().expect("close");
    damage(&db, r#""audit_only","reason":"canary:route:two""#, r#""audit_xxxx","reason":"canary:route:two""#);

    let store = SqliteStore::open(&db).expect("open");
    let view = view(&store).await;
    assert!(matches!(&view.summary.recent_events[..], [one] if one.ends_with("canary:route:one")), "{:?}", view.summary);
    let window = haldir_cli::top::window::EventWindow::default().read(&store, now_ms()).await.expect("window");
    assert_eq!((window.attackers.len(), window.unreadable), (1, 1));
    let opts = ReportOptions {
        config_path: None, sqlite_path: None, actor_filter: None, format: ReportFormatArg::Markdown,
        since_hours: 0, limit: 100, output: None,
    };
    assert_eq!(view.summary.unreadable_events, 1);
    let report = build_forensic_report(&store, "test", &opts, now_ms()).expect("report");
    assert_eq!((report.summary.total_events, report.summary.unreadable_events), (1, 1));
    let text = render_markdown(&report);
    assert!(text.contains("198.51.100.7") && text.contains("| Audit Events Left Out | 1 "), "{text}");
}
