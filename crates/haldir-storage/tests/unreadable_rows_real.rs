//! One row this version cannot read (damaged, or saved by a newer version before a rollback) must
//! not hide the other rows of its table.

use std::path::PathBuf;

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, OffenseRecord, RegisteredCanary,
};
use haldir_storage::SqliteStore;
use tempfile::TempDir;

struct Db {
    store: SqliteStore,
    path: PathBuf,
    _dir: TempDir,
}

impl Db {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("haldir.db");
        Self { store: SqliteStore::open(&path).expect("open"), path, _dir: dir }
    }

    /// Changes exactly one row the way no version of the store would.
    fn damage(&self, sql: &str) {
        let raw = rusqlite::Connection::open(&self.path).expect("raw");
        assert_eq!(raw.execute(sql, []).expect(sql), 1, "{sql}");
    }

    async fn trip(&self, n: u8, offense: Option<OffenseRecord>) {
        let actor = ActorKey::Ip([198, 51, 100, n].into());
        let action = EnforcementAction::AuditOnly { reason: "test".to_owned() };
        let trip = CanaryTripRecord {
            timestamp_ms: 1, actor: actor.clone(), canary_id: CanaryId([1; 8]), kind: CanaryKind::Route,
            token_hash: [2; 32], source: "path".to_owned(), action: action.clone(), shadow_mode: false,
        };
        let audit = AuditRecord {
            timestamp_ms: 1, actor, actor_class: ActorClass::Unknown, containment: ContainmentState::Tarpitted,
            offense_count: 1, canary_id: None, canary_kind: None, action: Some(action),
            decision: "tarpit".to_owned(), shadow_mode: false, reason: format!("event {n}"),
        };
        self.store.record_offense_trip_async(&trip, &[], &audit, offense).await.expect("save");
    }

    async fn offense(&self, n: u8, until: u64) {
        let network = format!("198.51.100.{n}/32").parse().expect("network");
        let record =
            OffenseRecord { network, offense_count: 2, epoch_until_ms: until, last_ban_until_ms: until };
        self.trip(n, Some(record)).await;
    }
}

fn canary(n: u8, revoked: bool) -> RegisteredCanary {
    RegisteredCanary {
        id: CanaryId([n; 8]),
        kind: CanaryKind::ApiKey,
        token: format!("token-{n}"),
        secret: None,
        scope: "test".to_owned(),
        revoked,
        created_at_ms: u64::from(n),
    }
}

#[tokio::test]
async fn an_unreadable_canary_does_not_hide_the_others() {
    for damage in ["kind = 'quantum_key'", "token = x'ff00'", "scope = x'ff'", "created_at_ms = -1", "created_at_ms = 'x'"] {
        let db = Db::new();
        for (n, revoked) in [(1, false), (2, false), (3, true), (4, false), (5, true)] {
            db.store.save_canary(&canary(n, revoked)).expect("save");
        }
        db.damage(&format!("UPDATE canaries SET {damage} WHERE id = x'0202020202020202'"));
        db.damage(&format!("UPDATE canaries SET {damage} WHERE id = x'0303030303030303'"));

        assert_eq!(db.store.load_active_canaries().expect(damage), [canary(1, false), canary(4, false)], "{damage}");
        let readable = [canary(1, false), canary(4, false), canary(5, true)];
        assert_eq!(db.store.list_all_canaries().expect(damage), readable, "{damage}");

        assert_eq!(db.store.list_canaries().expect(damage).1, 2, "{damage}");
        assert_eq!(db.store.load_canaries().expect(damage).1, 2, "{damage}");

        // A revoked canary must not become valid again because the rest of its row is damaged.
        let all = db.store.load_all_canaries_async().await.expect(damage);
        let (known, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|c| readable.contains(c));
        assert_eq!(known, readable, "{damage}");
        assert_eq!(rest.iter().map(|c| (c.id, c.revoked)).collect::<Vec<_>>(), [(CanaryId([3; 8]), true)], "{damage}");
    }
}

#[tokio::test]
async fn an_unreadable_offence_history_does_not_hide_the_others() {
    for damage in ["network = 'garbage'", "network = x'ff00'", "offense_count = -1", "epoch_until_ms = 'x'", "last_ban_until_ms = 'x'"] {
        let db = Db::new();
        for (n, until) in [(7, 5_000), (8, 9_000), (9, 7_000)] {
            db.offense(n, until).await;
        }
        db.damage(&format!("UPDATE offense_history SET {damage} WHERE network = '198.51.100.8/32'"));
        let networks = async |limit| {
            let rows = db.store.load_offenses_async(limit).await.expect(damage);
            rows.iter().map(|r| r.network.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(networks(10).await, ["198.51.100.9/32", "198.51.100.7/32"], "{damage}");
        assert_eq!(networks(1).await, ["198.51.100.9/32"], "a damaged row takes no place: {damage}");

        assert_eq!(db.store.load_offense_history_async(10).await.expect(damage).1, 1, "{damage}");

        // Nor must it stop an operator from lifting a ban.
        db.store.unban_ip("198.51.100.9".parse().expect("ip")).expect(damage);
        assert_eq!(networks(10).await, ["198.51.100.7/32"], "{damage}");
    }
}

#[tokio::test]
async fn an_unreadable_audit_event_does_not_hide_the_others() {
    for damage in [
        r#"record_json = replace(record_json, '"audit_only"', '"quarantine_host"')"#,
        "record_json = x'ff00'",
        "record_json = '{'",
    ] {
        let db = Db::new();
        for n in 1..=4 {
            db.trip(n, None).await;
        }
        db.damage(&format!("UPDATE audit_events SET {damage} WHERE id = 3"));
        let reasons = |limit| {
            let rows = db.store.list_audit_events(limit).expect(damage);
            rows.into_iter().map(|r| r.reason).collect::<Vec<_>>()
        };
        assert_eq!(reasons(10), ["event 1", "event 2", "event 4"], "{damage}");
        assert_eq!(reasons(2), ["event 2", "event 4"], "a damaged row takes no place: {damage}");
        assert_eq!(reasons(0), Vec::<String>::new());
        let counted = |limit| db.store.load_audit_events(limit).expect(damage).1;
        assert_eq!((counted(10), counted(1)), (1, 0), "{damage}");
    }
}

/// `haldir top` reads the events every second, and a peer can ask for them at any time: a long log
/// of a newer version must not be read to its end each time.
#[tokio::test]
async fn a_long_run_of_unreadable_audit_events_is_not_read_to_its_end() {
    let db = Db::new();
    db.trip(1, None).await;
    let columns = "timestamp_ms, actor_key, actor_class, containment, offense_count, decision, shadow_mode, reason";
    let sql = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
         INSERT INTO audit_events ({columns}, record_json) SELECT {columns}, '{{' FROM audit_events, n"
    );
    let raw = rusqlite::Connection::open(&db.path).expect("raw");
    assert_eq!(raw.execute(&sql, []).expect("newer log"), 12_000);
    db.trip(2, None).await;

    let load = |limit| {
        let (rows, unreadable) = db.store.load_audit_events(limit).expect("load");
        (rows.into_iter().map(|r| r.reason).collect::<Vec<_>>(), unreadable)
    };
    assert_eq!(load(60), (vec!["event 2".to_owned()], 10_000));
    // A report asks for more and reads on accordingly.
    assert_eq!(load(20_000), (vec!["event 1".to_owned(), "event 2".to_owned()], 12_000));
}
