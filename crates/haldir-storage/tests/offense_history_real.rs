use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, OffenseRecord,
};
use haldir_storage::SqliteStore;
use tempfile::TempDir;

fn offense(network: &str, offense_count: u32, until: u64) -> OffenseRecord {
    OffenseRecord {
        network: network.parse().expect("network"),
        offense_count,
        epoch_until_ms: until,
        last_ban_until_ms: until,
    }
}

async fn save(store: &SqliteStore, record: OffenseRecord) {
    let actor = ActorKey::Ip(record.network.addr());
    let action = EnforcementAction::AuditOnly { reason: "test".to_owned() };
    let trip = CanaryTripRecord {
        timestamp_ms: 1,
        actor: actor.clone(),
        canary_id: CanaryId([1; 8]),
        kind: CanaryKind::Route,
        token_hash: [2; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: 1,
        actor,
        actor_class: ActorClass::Unknown,
        containment: ContainmentState::Tarpitted,
        offense_count: record.offense_count,
        canary_id: None,
        canary_kind: None,
        action: Some(action),
        decision: "tarpit".to_owned(),
        shadow_mode: false,
        reason: "test".to_owned(),
    };
    store.record_offense_trip_async(&trip, &[], &audit, Some(record)).await.expect("save");
}

async fn networks(store: &SqliteStore) -> Vec<String> {
    let mut out: Vec<String> =
        store.load_offenses_async(100).await.expect("load").iter().map(|r| r.network.to_string()).collect();
    out.sort();
    out
}

#[tokio::test]
async fn offence_history_survives_reopening_and_ignores_late_writes() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    let latest = offense("198.51.100.7/32", 2, 5_000);
    save(&store, latest).await;
    save(&store, offense("198.51.100.7/32", 1, 2_000)).await;
    store.close().expect("close");

    let store = SqliteStore::open(&path).expect("reopen");
    assert_eq!(store.load_offenses_async(100).await.expect("load"), vec![latest]);
}

#[tokio::test]
async fn a_record_saved_while_the_clock_was_ahead_does_not_freeze_the_history() {
    const NOW: u64 = 1_766_340_000_000;
    const YEAR_MS: u64 = 365 * 86_400_000;
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    save(&store, offense("198.51.100.7/32", 1, NOW + 4 * YEAR_MS)).await;
    save(&store, offense("198.51.100.7/32", 2, NOW + 1_000)).await;
    let latest = offense("198.51.100.7/32", 3, NOW + 9_000);
    save(&store, latest).await;
    // Once repaired, the row is again protected from writes that arrive late.
    save(&store, offense("198.51.100.7/32", 2, NOW + 1_000)).await;
    store.close().expect("close");

    let store = SqliteStore::open(&path).expect("reopen");
    assert_eq!(store.load_offenses_async(100).await.expect("load"), vec![latest]);
}

#[tokio::test]
async fn unban_and_pruning_delete_exactly_the_matching_history() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("haldir.db");
    let store = SqliteStore::open(&path).expect("open");
    for (network, until) in [
        ("198.51.100.7/32", 9_000), ("198.51.100.8/32", 9_000), ("203.0.113.9/32", 1_000),
        ("2001:db8:0:1::/64", 9_000), ("2001:db8:0:2::/64", 9_000),
    ] {
        save(&store, offense(network, 3, until)).await;
    }
    // A decay longer than `storage.retention_days` needs the row after the retention cutoff.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64;
    save(&store, offense("192.0.2.1/32", 3, now - 2 * 86_400_000)).await;
    store.prune_expired(now - 86_400_000).expect("prune with a day of retention");
    assert_eq!(networks(&store).await, ["192.0.2.1/32"]);
    store.unban_ip("192.0.2.1".parse().expect("ip")).expect("unban");
    for (network, until) in [
        ("198.51.100.7/32", 9_000), ("198.51.100.8/32", 9_000), ("203.0.113.9/32", 1_000),
        ("2001:db8:0:1::/64", 9_000), ("2001:db8:0:2::/64", 9_000),
    ] {
        save(&store, offense(network, 3, until)).await;
    }
    store.prune_expired(1_000).expect("prune");
    assert!(!networks(&store).await.contains(&"203.0.113.9/32".to_owned()));

    // One host of an IPv6 prefix clears the history kept for that prefix.
    store.unban_ip("2001:db8:0:1::77".parse().expect("ip")).expect("unban v6");
    store.unban_ip("::ffff:198.51.100.7".parse().expect("ip")).expect("unban mapped v4");
    assert_eq!(networks(&store).await, ["198.51.100.8/32", "2001:db8:0:2::/64"]);

    // A row nobody can read must not stop an operator from lifting a ban.
    let raw = rusqlite::Connection::open(&path).expect("raw");
    raw.execute("INSERT INTO offense_history VALUES ('garbage', 1, 1, 1)", []).expect("corrupt");
    store.unban_cidr("198.51.100.0/24".parse().expect("net")).expect("unban cidr");
    assert_eq!(networks(&store).await, ["2001:db8:0:2::/64"]);
}
