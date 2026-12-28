//! Retention must never remove a ban that is still in force: after a restart it could be neither
//! restored nor lifted. Real SQLite file, wall-clock times.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{
    ActorClass, ActorKey, ActorState, AuditRecord, CanaryId, CanaryKind, CanaryTripRecord,
    ContainmentState, EnforcementAction, EnforcementCommand,
};
use haldir_storage::SqliteStore;
use tempfile::TempDir;

const DAY_MS: u64 = 86_400_000;
const DAY_SECS: u64 = 86_400;

fn now_ms() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970");
    u64::try_from(elapsed.as_millis()).expect("fits")
}

/// Stores `action` as queued `age_days` ago. It stays `pending` until acknowledged.
fn enqueue(store: &SqliteStore, action: &EnforcementAction, age_days: u64, ttl_secs: u64, tag: u8) {
    let at = now_ms() - age_days * DAY_MS;
    let actor = ActorKey::Ip(ip(tag));
    let id = CanaryId([tag; 8]);
    let trip = CanaryTripRecord {
        timestamp_ms: at,
        actor: actor.clone(),
        canary_id: id,
        kind: CanaryKind::Route,
        token_hash: [tag; 32],
        source: "path".to_owned(),
        action: action.clone(),
        shadow_mode: false,
    };
    let audit = AuditRecord {
        timestamp_ms: at,
        actor,
        actor_class: ActorClass::Scanner,
        containment: ContainmentState::Blocked,
        offense_count: 1,
        canary_id: Some(id),
        canary_kind: Some(CanaryKind::Route),
        action: Some(action.clone()),
        decision: "deny_blocked".to_owned(),
        shadow_mode: false,
        reason: "hard_canary_tripped".to_owned(),
    };
    let cmd = EnforcementCommand::new(action.clone(), Some(id), 1, at, ttl_secs);
    store.record_trip_and_enqueue_atomic(&trip, &[cmd], &audit).expect("record trip");
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

fn drop_ip(last: u8, ttl_secs: u64) -> EnforcementAction {
    EnforcementAction::DropIp { ip: ip(last), ttl_secs }
}

fn isolate(pod: &str) -> EnforcementAction {
    EnforcementAction::IsolateWorkload {
        cluster: "c".to_owned(),
        namespace: "n".to_owned(),
        pod: pod.to_owned(),
        pod_ip: None,
    }
}

fn active(store: &SqliteStore) -> Vec<EnforcementAction> {
    let cmds = store.list_active_enforcements(now_ms(), 100).expect("list active");
    cmds.into_iter().map(|cmd| cmd.action).collect()
}

#[test]
fn bans_in_force_outlive_retention_and_can_still_be_restored_and_lifted() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("bans.sqlite");
    let store = SqliteStore::open(&db).expect("open");

    let long_ban = drop_ip(1, 90 * DAY_SECS);
    let long_cidr = EnforcementAction::DropCidr {
        cidr: "2001:db8:1::/48".parse().expect("cidr"),
        ttl_secs: 90 * DAY_SECS,
    };
    let undelivered = drop_ip(2, 90 * DAY_SECS);
    let revoked = EnforcementAction::RevokeCredential {
        canary_id: CanaryId([4; 8]),
        token_hash: [4; 32],
    };
    let in_force = [long_ban, long_cidr, undelivered, isolate("permanent"), revoked];
    for (idx, action) in in_force.iter().enumerate() {
        let ttl = if idx < 3 { 90 * DAY_SECS } else { 0 };
        enqueue(&store, action, 40, ttl, u8::try_from(idx).expect("small") + 1);
    }
    // Over long ago, or never a ban: retention still applies to these.
    enqueue(&store, &drop_ip(20, 3_600), 40, 3_600, 20);
    enqueue(&store, &isolate("expired"), 40, 3_600, 21);
    enqueue(&store, &EnforcementAction::AuditOnly { reason: "shadow".to_owned() }, 40, 0, 22);

    for row in store.claim_pending_outbox(now_ms(), 100).expect("claim") {
        if row.action == in_force[2] {
            store.nack_outbox(row.id, now_ms(), 1, "sink down").expect("dead letter");
        } else {
            store.ack_outbox(row.id).expect("ack");
        }
    }
    assert_eq!(active(&store), in_force, "before the prune");

    let stats = store.prune_expired(now_ms() - 30 * DAY_MS).expect("prune");
    assert_eq!(active(&store), in_force, "a ban in force was removed");
    assert_eq!(stats.outbox_deleted, 3, "only what is no longer in force goes");
    store.close().expect("close");

    let store = SqliteStore::open(&db).expect("reopen");
    assert_eq!(active(&store), in_force, "restored at boot");
    assert_eq!(store.unban_ip(ip(1)).expect("unban ip"), 1);
    let cidr = "2001:db8:1::/48".parse().expect("cidr");
    assert_eq!(store.unban_cidr(cidr).expect("unban cidr"), 1);
    assert_eq!(active(&store), in_force[2..], "lifted bans are gone, the rest stay");
    store.close().expect("close");
}

#[test]
fn unreadable_rows_neither_hide_nor_hold_the_readable_bans() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("mixed.sqlite");
    let store = SqliteStore::open(&db).expect("open");
    let cidr = "2001:db8:1::/48".parse().expect("cidr");
    let bans = [drop_ip(1, 3_600), EnforcementAction::DropCidr { cidr, ttl_secs: 3_600 }, drop_ip(2, 3_600)];
    for (tag, ban) in (1..).zip(&bans) {
        enqueue(&store, ban, 0, 3_600, tag);
    }
    for row in store.claim_pending_outbox(now_ms(), 100).expect("claim") {
        store.ack_outbox(row.id).expect("ack");
    }
    let mut blocked = ActorState::new(ActorKey::Ip(ip(1)));
    blocked.containment = ContainmentState::Blocked;
    store.upsert_actor(&blocked).expect("blocked actor");
    blocked.key = ActorKey::Ip(ip(9));
    store.upsert_actor(&blocked).expect("actor to damage");

    // Damaged rows, and one from a newer version, saved before and after the readable ones.
    let conn = rusqlite::Connection::open(&db).expect("raw sqlite");
    let damaged = ["{not json", r#"{"type":"future_action","ip":"192.0.2.1"}"#];
    let mut tag = 100u8;
    for status in ["delivered", "dead_letter"] {
        for json in damaged {
            for ttl in [3_600i64, 0] {
                let at = i64::try_from(now_ms()).expect("fits");
                let id = if tag < 104 { i64::from(tag) - 104 } else { i64::from(tag) };
                conn.execute(
                    "INSERT INTO enforcement_outbox (id, trip_id, idempotency_key, action_json, status,
                         attempts, next_attempt_ms, last_error, created_at_ms, ttl_secs)
                     VALUES (?1, NULL, ?2, ?3, ?4, 1, 0, NULL, ?5, ?6)",
                    rusqlite::params![id, &[tag; 32][..], json, status, at, ttl],
                )
                .expect("insert unreadable");
                tag += 1;
            }
        }
    }
    let changed = conn
        .execute("UPDATE actors SET state_json = '{not json' WHERE actor_key LIKE '%192.0.2.9%'", [])
        .expect("damage actor");
    assert_eq!(changed, 1);
    let rows = || -> i64 {
        conn.query_row("SELECT COUNT(*) FROM enforcement_outbox", [], |row| row.get(0)).expect("count")
    };
    assert_eq!(rows(), 11);

    assert_eq!(active(&store), bans, "every readable ban is listed");
    let delivered = store.list_active_delivered_enforcements(now_ms()).expect("list delivered");
    assert_eq!(delivered.into_iter().map(|cmd| cmd.action).collect::<Vec<_>>(), bans);

    assert_eq!(store.unban_ip(ip(1)).expect("unban ip"), 1);
    let lifted = store.get_actor(&ActorKey::Ip(ip(1))).expect("get actor").expect("actor row");
    assert_eq!(lifted.containment, ContainmentState::PassThrough);
    assert_eq!(store.unban_cidr(cidr).expect("unban cidr"), 1);
    assert_eq!(active(&store), bans[2..], "only the lifted bans are gone");
    assert_eq!(rows(), 9, "an unban deletes nothing it cannot read");
    store.close().expect("close");
}

#[test]
fn unreadable_rows_do_not_stop_the_prune_and_are_removed_by_age() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("corrupt.sqlite");
    SqliteStore::open(&db).expect("open").close().expect("close");
    {
        let conn = rusqlite::Connection::open(&db).expect("raw sqlite");
        let sql = "INSERT INTO enforcement_outbox (trip_id, idempotency_key, action_json, status,
                       attempts, next_attempt_ms, last_error, created_at_ms, ttl_secs)
                   VALUES (NULL, ?1, '{not json', 'dead_letter', 1, 0, 'corrupt', ?2, ?3)";
        for (tag, ttl) in [(1u8, 0i64), (2, i64::MAX)] {
            let at = i64::try_from(now_ms() - 40 * DAY_MS).expect("fits");
            conn.execute(sql, rusqlite::params![&[tag; 32][..], at, ttl]).expect("insert");
        }
    }
    let store = SqliteStore::open(&db).expect("reopen");
    let stats = store.prune_expired(now_ms() - 30 * DAY_MS).expect("prune");
    assert_eq!(stats.outbox_deleted, 2);
    store.close().expect("close");
}

#[test]
fn retention_also_removes_old_llm_calls() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(&dir.path().join("llm.sqlite")).expect("open");
    store.record_llm_call(now_ms() - 40 * DAY_MS, "http", "tier1", 256).expect("old call");
    store.record_llm_call(now_ms() - DAY_MS, "ssh", "tier1", 256).expect("recent call");
    store.prune_expired(now_ms() - 30 * DAY_MS).expect("prune");
    assert_eq!(store.count_rows().expect("counts").llm_calls, 1, "only the recent call stays");
    store.close().expect("close");
}
