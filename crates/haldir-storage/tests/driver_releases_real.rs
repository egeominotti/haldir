//! What the database remembers of an unban, so that neither a driver nor a restart undoes it. Real
//! SQLite file.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord, ContainmentState,
    EnforcementAction, EnforcementCommand, OffenseRecord,
};
use haldir_storage::{DriverRelease, ENTRY_DRIVERS, ReleaseResult, SqliteStore};
use ipnet::IpNet;
use tempfile::TempDir;

const T0: u64 = 1_700_000_000_000;
const HOUR: u64 = 3_600_000;

fn open(dir: &TempDir) -> SqliteStore {
    SqliteStore::open(&dir.path().join("releases.sqlite")).expect("open")
}

/// For `prune_expired`, which compares the end of a ban with the clock.
fn wall_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    u64::try_from(now.as_millis()).expect("ms")
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

fn net(raw: &str) -> IpNet {
    raw.parse().expect("net")
}

fn drop_ip(last: u8) -> EnforcementAction {
    EnforcementAction::DropIp { ip: ip(last), ttl_secs: 3_600 }
}

fn drop_net(cidr: &str) -> EnforcementAction {
    EnforcementAction::DropCidr { cidr: net(cidr), ttl_secs: 3_600 }
}

fn audit(action: &EnforcementAction, at_ms: u64) -> AuditRecord {
    AuditRecord {
        timestamp_ms: at_ms,
        actor: ActorKey::Ip(ip(1)),
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: None,
        canary_kind: None,
        action: Some(action.clone()),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    }
}

/// Saves a trip that caused `actions` at `at_ms`, each for an hour.
fn trip(store: &SqliteStore, actions: &[EnforcementAction], at_ms: u64) {
    let trip = CanaryTripRecord {
        timestamp_ms: at_ms,
        actor: ActorKey::Ip(ip(1)),
        canary_id: CanaryId([1; 8]),
        kind: CanaryKind::Route,
        token_hash: [1; 32],
        source: "path".to_owned(),
        action: actions[0].clone(),
        shadow_mode: false,
    };
    let cmds: Vec<_> =
        actions.iter().map(|a| EnforcementCommand::new(a.clone(), None, at_ms, at_ms, 3_600)).collect();
    store.record_trip_and_enqueue_atomic(&trip, &cmds, &audit(&actions[0], at_ms)).expect("trip");
}

fn active(store: &SqliteStore, now_ms: u64) -> Vec<EnforcementAction> {
    store.list_active_enforcements(now_ms, 100).expect("active").into_iter().map(|c| c.action).collect()
}

async fn due(store: &SqliteStore, driver: &'static str, now_ms: u64) -> Vec<DriverRelease> {
    store.due_releases_async(driver, now_ms, 100).await.expect("due")
}

#[tokio::test]
async fn an_unban_asks_every_driver_also_when_no_ban_is_saved() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    trip(&store, &[drop_ip(1)], T0);
    // Each target written in two ways.
    for (target, saved, removed) in [
        ("::ffff:192.0.2.1/128", "192.0.2.1/32", 1),
        ("192.0.2.99/24", "192.0.2.0/24", 0),
        ("2001:db8::7/64", "2001:db8::/64", 0),
    ] {
        assert_eq!(store.unban_at_async(net(target), T0 + 5).await.expect("unban"), removed, "{target}");
        let releases = store.releases_of_async(net(target)).await.expect("releases");
        let mut drivers: Vec<_> = releases.iter().map(|r| r.driver.as_str()).collect();
        let mut expected = ENTRY_DRIVERS.to_vec();
        drivers.sort_unstable();
        expected.sort_unstable();
        assert_eq!(drivers, expected);
        assert!(releases.iter().all(|r| r.unban && r.due_ms == T0 + 5 && r.target == net(saved)), "{releases:?}");
    }
    store.close().expect("close");
    assert_eq!(due(&open(&dir), "firewall_pf", T0 + 5).await.len(), 3, "not lost by a restart");
}

#[tokio::test]
async fn a_ban_overtaken_by_an_unban_is_not_saved_but_its_trip_is() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    store.unban_at_async(IpNet::from(ip(1)), T0 + 10).await.expect("unban");
    store.unban_at_async(net("198.51.100.0/24"), T0 + 10).await.expect("unban");

    let session = EnforcementAction::TarpitIp {
        actor: ActorKey::Session { ip: ip(1), fingerprint: [1; 16] },
        ttl_secs: 3_600,
    };
    trip(&store, &[drop_ip(1), session, drop_net("198.51.100.0/24"), drop_ip(2)], T0 + 10);
    for action in [drop_ip(1), drop_net("198.51.100.0/24")] {
        let cmd = EnforcementCommand::new(action.clone(), None, 9, T0 + 9, 3_600);
        store.record_peer_sync_durable(&cmd, &audit(&action, T0 + 9)).expect("peer ban");
    }
    assert_eq!(active(&store, T0 + 20), [drop_ip(2)], "the others would be back after a restart");
    let counts = store.count_rows().expect("counts");
    assert_eq!((counts.canary_trips, counts.audit_events), (1, 3));

    trip(&store, &[drop_ip(1), drop_net("198.51.100.0/24")], T0 + 11);
    assert_eq!(active(&store, T0 + 20), [drop_ip(2), drop_ip(1), drop_net("198.51.100.0/24")], "new bans are");
}

/// An unban saved while the clock was ahead would otherwise keep every new ban of the target out of
/// the database, and so of the drivers, until that time has come.
#[tokio::test]
async fn an_unban_saved_while_the_clock_was_ahead_does_not_stop_new_bans() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let host = IpNet::from(ip(1));
    store.unban_at_async(host, wall_ms() + HOUR).await.expect("unban");
    let start = wall_ms() - 10;
    trip(&store, &[drop_ip(1)], start);
    assert_eq!(active(&store, start), [drop_ip(1)]);
    assert!(store.load_unbans_async(10).await.expect("unbans").is_empty(), "the ban would not survive a restart");

    store.unban_at_async(host, start).await.expect("unban");
    assert_eq!(store.load_unbans_async(10).await.expect("unbans"), [(host, start)], "corrected by the next one");
}

/// The history that the trip carries counts the offences from before the unban.
#[tokio::test]
async fn a_trip_overtaken_by_an_unban_does_not_bring_the_offences_back() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    store.unban_at_async(IpNet::from(ip(1)), T0 + 10).await.expect("unban");
    for (at, kept) in [(T0 + 10, 0), (T0 + 11, 1)] {
        let action = drop_ip(1);
        let trip = CanaryTripRecord {
            timestamp_ms: at,
            actor: ActorKey::Ip(ip(1)),
            canary_id: CanaryId([1; 8]),
            kind: CanaryKind::Route,
            token_hash: [1; 32],
            source: "path".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        };
        let cmd = EnforcementCommand::new(action.clone(), None, at, at, 3_600);
        let offense = OffenseRecord {
            network: IpNet::from(ip(1)), offense_count: 5, epoch_until_ms: at + HOUR, last_ban_until_ms: at + HOUR,
        };
        store.record_offense_trip_async(&trip, &[cmd], &audit(&action, at), Some(offense)).await.expect("trip");
        assert_eq!(store.load_offenses_async(10).await.expect("offences").len(), kept);
    }
}

/// An operator waits for slow drivers, and `haldir unban` then cleans the database once more. An
/// attacker who came back in the meantime must stay banned, also after a restart.
#[tokio::test]
async fn an_unban_leaves_the_bans_issued_after_it() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let network = net("192.0.2.0/24");
    let unbanned = wall_ms() - 5_000;
    trip(&store, &[drop_ip(1), drop_net("192.0.2.0/24")], unbanned);
    trip(&store, &[drop_ip(1), drop_net("192.0.2.0/24")], unbanned + 1);
    // Saved while the clock was ahead: no ban can have been issued later than now.
    trip(&store, &[drop_ip(1)], wall_ms() + HOUR);
    assert_eq!(store.unban_at_async(IpNet::from(ip(1)), unbanned).await.expect("unban"), 2);
    assert_eq!(store.unban_at_async(network, unbanned).await.expect("unban"), 1);
    assert_eq!(active(&store, wall_ms()), [drop_ip(1), drop_net("192.0.2.0/24")], "the new bans are gone");

    assert_eq!(store.unban_ip(ip(1)).expect("unban"), 1);
    assert_eq!(active(&store, wall_ms()), [drop_net("192.0.2.0/24")]);
}

#[tokio::test]
async fn a_claimed_command_is_confirmed_until_it_is_unbanned_and_its_entry_gets_an_end() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    trip(&store, &[drop_ip(1), drop_ip(2)], T0);
    let rows = store.claim_pending_outbox(T0, 10).expect("claim");
    let host = IpNet::from(ip(1));
    let confirm = async |row, due_ms| {
        store.confirm_command_async(row, Some(("firewall_pf", host, due_ms))).await.expect("confirm")
    };
    assert!(confirm(&rows[0], T0 + HOUR).await);
    assert!(confirm(&rows[0], T0 + 5).await, "a shorter ban does not end the longer one");
    let releases = store.releases_of_async(host).await.expect("releases");
    assert_eq!(releases.iter().map(|r| (r.due_ms, r.unban)).collect::<Vec<_>>(), [(T0 + HOUR, false)]);

    store.unban_at_async(host, T0 + 10).await.expect("unban");
    assert!(!confirm(&rows[0], T0 + HOUR).await, "its row is gone");
    assert_eq!(due(&store, "firewall_pf", T0 + 10).await.len(), 1, "the release is still due");
    assert!(store.confirm_command_async(&rows[1], None).await.expect("confirm"));
}

/// What an entry says about its own end is wrong after a correction of the clock, and after an unban that
/// did not reach the driver. A new ban or a delay does not make it right.
#[tokio::test]
async fn an_entry_with_a_wrong_end_is_known_as_such_until_it_is_released() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let target = IpNet::from(ip(1));
    let ahead = T0 + 30 * 24 * HOUR;
    trip(&store, &[drop_ip(1)], ahead);
    let rows = store.claim_pending_outbox(ahead, 10).expect("claim");
    let driver = ENTRY_DRIVERS[0];
    assert!(store.confirm_command_async(&rows[0], Some((driver, target, ahead + HOUR))).await.expect("confirm"));
    assert!(!store.releases_of_async(target).await.expect("releases")[0].wrong_end);

    store.correct_future_dates_async(T0, T0, T0 + HOUR).await.expect("correct");
    let kinds = async || {
        let releases = store.releases_of_async(target).await.expect("releases");
        releases.into_iter().filter(|r| r.driver == driver).map(|r| (r.due_ms, r.unban, r.wrong_end)).collect::<Vec<_>>()
    };
    assert_eq!(kinds().await, [(T0 + HOUR, false, true)]);
    let release = due(&store, driver, T0 + HOUR).await.remove(0);
    store.settle_releases_async(vec![(release.id, ReleaseResult::BannedUntil(T0 + 2 * HOUR))]).await.expect("settle");
    assert_eq!(kinds().await, [(T0 + 2 * HOUR, false, true)]);

    // Lifted by an operator, and banned again before the driver knew of it.
    store.unban_at_async(target, T0 + 10).await.expect("unban");
    assert_eq!(kinds().await, [(T0 + 10, true, false)]);
    trip(&store, &[drop_ip(1)], T0 + 20);
    let rows = store.claim_pending_outbox(T0 + 20, 10).expect("claim");
    let ends = T0 + 20 + HOUR;
    assert!(store.confirm_command_async(&rows[0], Some((driver, target, ends))).await.expect("confirm"));
    assert_eq!(kinds().await, [(ends, false, true)]);
}

#[tokio::test]
async fn the_result_of_a_release_does_not_count_for_a_later_one() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    for (last, at) in [(1, 10), (2, 20), (3, 30), (4, 40)] {
        store.unban_at_async(IpNet::from(ip(last)), T0 + at).await.expect("unban");
    }
    let begun = due(&store, "crowdsec_lapi", T0 + 40).await;
    assert_eq!(begun.iter().map(|r| r.target.addr()).collect::<Vec<_>>(), [ip(4), ip(3), ip(2), ip(1)], "newest first");

    store.unban_at_async(IpNet::from(ip(1)), T0 + 50).await.expect("unban again");
    let failed = ReleaseResult::Failed { retry_at_ms: T0 + 90, reason: "HTTP 503".to_owned() };
    let results = [ReleaseResult::BannedUntil(T0 + 80), failed, ReleaseResult::Done, ReleaseResult::Done];
    store.settle_releases_async(begun.iter().map(|r| r.id).zip(results).collect()).await.expect("settle");

    let left = due(&store, "crowdsec_lapi", T0 + 60).await;
    assert_eq!(left.iter().map(|r| r.target.addr()).collect::<Vec<_>>(), [ip(1)], "asked for again meanwhile");
    let left = due(&store, "crowdsec_lapi", T0 + 90).await;
    let left: Vec<_> = left.iter().map(|r| (r.target.addr(), r.unban, r.attempts, r.last_error.as_deref())).collect();
    assert_eq!(left, [(ip(3), true, 1, Some("HTTP 503")), (ip(4), false, 0, None), (ip(1), true, 0, None)]);
}

#[tokio::test]
async fn the_bans_of_this_node_are_told_from_those_of_peers() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let start = wall_ms() - 1_000;
    trip(&store, &[drop_ip(1), drop_ip(2)], start);
    let peer = drop_ip(3);
    let cmd = EnforcementCommand::new(peer.clone(), None, 9, start, 3_600);
    store.record_peer_sync_durable(&cmd, &audit(&peer, start)).expect("peer ban");
    let row = store.claim_pending_outbox(start, 1).expect("claim").remove(0);
    store.ack_claimed(&row).expect("ack");
    // The trip of a long ban is pruned long before the ban ends.
    store.prune_expired(start + 1).expect("prune");

    let own = async |now_ms| {
        let bans = store.list_own_bans_async(now_ms).await.expect("bans");
        bans.into_iter().map(|ban| ban.action).collect::<Vec<_>>()
    };
    assert_eq!(own(start + 10).await, [drop_ip(1), drop_ip(2)]);
    assert!(own(start + HOUR).await.is_empty(), "over");
}

#[tokio::test]
async fn an_unban_time_is_kept_as_long_as_an_older_ban_is_in_force() {
    let dir = TempDir::new().expect("tempdir");
    let store = open(&dir);
    let now = wall_ms();
    let network = net("192.0.2.0/24");
    trip(&store, &[drop_ip(1)], now - HOUR / 2);
    store.unban_at_async(network, now - 1_000).await.expect("unban");
    store.unban_at_async(network, now - 2_000).await.expect("an older one");
    let unbans = async || store.load_unbans_async(10).await.expect("unbans");
    assert_eq!(unbans().await, [(network, now - 1_000)]);

    store.prune_expired(now).expect("prune");
    assert_eq!(unbans().await, [(network, now - 1_000)], "the ban of 192.0.2.1 would count towards the network again");
    assert!(due(&store, "firewall_pf", now).await.is_empty(), "nobody asked for it within the retention");

    store.unban_ip(ip(1)).expect("unban");
    store.prune_expired(now - 1_000).expect("prune");
    assert_eq!(unbans().await.iter().map(|(net, _)| *net).collect::<Vec<_>>(), [IpNet::from(ip(1))]);
}
