use haldir_core::{ActorState, CanaryId, CanaryKind};

use super::*;

fn stored() -> StoredTrip {
    let actor = ActorKey::Ip(IpAddr::from([192, 0, 2, 1]));
    let action = EnforcementAction::AuditOnly { reason: "t".to_owned() };
    let state = ActorState::new(actor.clone());
    StoredTrip {
        trip: CanaryTripRecord {
            timestamp_ms: 0,
            actor: actor.clone(),
            canary_id: CanaryId([0; 8]),
            kind: CanaryKind::Route,
            token_hash: [0; 32],
            source: "tetragon".to_owned(),
            action: action.clone(),
            shadow_mode: false,
        },
        audit: AuditRecord {
            timestamp_ms: 0,
            actor,
            actor_class: state.class,
            containment: state.containment,
            offense_count: 0,
            canary_id: None,
            canary_kind: None,
            action: Some(action),
            decision: "deny_blocked".to_owned(),
            shadow_mode: false,
            reason: "kernel_canary_tripped (rule=r)".to_owned(),
        },
    }
}

/// Feeds one event; returns whether it was stored in full, plus the repeats evicted for it.
fn feed(c: &mut TripCoalescer, policy: &Arc<HaldirConfig>, id: u32, pid: u32, now: u64) -> (bool, u64) {
    let mut key = [0u8; 32];
    key[..4].copy_from_slice(&id.to_le_bytes());
    let f = ProcessForensics { pid: Some(pid), ..ProcessForensics::default() };
    match c.admit(key, "r", &f, policy, now, |_| true) {
        Admission::Process { evicted } => {
            c.settle(&key, Some(stored()));
            (true, evicted.map_or(0, |s| s.repeated))
        }
        Admission::Repeated => (false, 0),
    }
}

#[test]
fn memory_is_bounded_and_eviction_reports_what_it_drops() {
    let (mut c, policy) = (TripCoalescer::default(), Arc::new(HaldirConfig::default()));
    let (mut rows, mut reported, total) = (0u64, 0u64, 3 * 5_000u64);
    for id in 0..5_000 {
        for _ in 0..3 {
            let (full, evicted) = feed(&mut c, &policy, id, 1, u64::from(id));
            rows += u64::from(full);
            reported += evicted;
        }
        assert!(c.groups.len() <= MAX_GROUPS);
    }
    reported += c.take_due(5_000, true).iter().map(|s| s.repeated).sum::<u64>();
    assert_eq!(rows + reported, total, "every event is either stored or counted");
}

/// Processes that keep being replaced (killed and respawned workers) are not an escape hatch.
#[test]
fn pid_churn_is_bounded_and_adds_up() {
    let (mut c, policy) = (TripCoalescer::default(), Arc::new(HaldirConfig::default()));
    let (mut rows, mut summaries, mut repeats) = (0u64, 0u64, 0u64);
    // One hour, ten new processes per second.
    for i in 0..36_000u32 {
        let now = u64::from(i) * 100;
        rows += u64::from(feed(&mut c, &policy, 1, i, now).0);
        if i % 50 == 0 {
            for s in c.take_due(now, false) {
                summaries += 1;
                repeats += s.repeated;
            }
        }
    }
    for s in c.take_due(3_600_000, true) {
        summaries += 1;
        repeats += s.repeated;
    }
    assert_eq!(rows + repeats, 36_000);
    assert!(rows + summaries <= 150, "{rows} full rows and {summaries} summaries");
}

#[test]
fn a_finished_flood_is_reported_once_and_forgotten() {
    let (mut c, policy) = (TripCoalescer::default(), Arc::new(HaldirConfig::default()));
    for _ in 0..10 {
        feed(&mut c, &policy, 1, 1, 1_000);
    }
    assert!(c.take_due(30_000, false).is_empty(), "too early");
    let due = c.take_due(61_000, false);
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0].rows.audit.reason,
        "kernel_canary_tripped (repeated=9 window_secs=60 last: rule=r binary=unknown pid=1)"
    );
    // The write failed: nothing is lost, the count comes back with the next summary.
    assert!(c.restore(&due[0]));
    assert_eq!(c.take_due(301_000, false).iter().map(|s| s.repeated).sum::<u64>(), 9);
    assert!(c.take_due(306_000, false).is_empty());
    assert!(c.groups.is_empty());
    assert!(feed(&mut c, &policy, 1, 1, 310_000).0, "a later trip is stored in full again");
}
