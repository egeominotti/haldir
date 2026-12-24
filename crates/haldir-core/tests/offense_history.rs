//! Offence history per address (`formal/tla/HaldirOffense.tla`).

use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    ActorKey, ActorState, CanaryId, CanaryKind, CanaryMatch, ContainmentState, CoreEffect,
    DeploymentMode, HaldirConfig, Observation, OffenseLedger, VirtualTimestamp, evaluate,
};
use ipnet::IpNet;
use proptest::prelude::*;

const T0: u64 = 1_800_000_000_000;
const DECAY_MS: u64 = 86_400_000;
const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

fn policy() -> HaldirConfig {
    HaldirConfig { mode: DeploymentMode::ForwardAuth, shadow_mode: false, ..HaldirConfig::default() }
}

fn session(n: u8) -> ActorKey {
    ActorKey::Session { ip: IP, fingerprint: [n; 16] }
}

fn trip(kind: CanaryKind) -> Observation {
    Observation::CanaryTripped(CanaryMatch {
        canary_id: CanaryId([1; 8]),
        kind,
        token_hash: [2; 32],
        source: "test".to_owned(),
    })
}

fn ban_secs(effects: &[CoreEffect]) -> u64 {
    effects
        .iter()
        .filter_map(|e| match e {
            CoreEffect::EnqueueEnforcement(cmd) => Some(cmd.ttl_secs),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

#[test]
fn a_new_session_inherits_the_history_of_its_address() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(16));
    let mut now = T0;
    for (n, expected) in [(1, 1_800), (2, 3_600), (3, 7_200)] {
        let (state, effects, record) = ledger.evaluate(
            ActorState::new(session(n)), trip(CanaryKind::SemanticNonce), VirtualTimestamp(now), &cfg,
        );
        assert_eq!((state.offense_count, ban_secs(&effects)), (u32::from(n), expected));
        assert_eq!(record.expect("record").offense_count, u32::from(n));
        now += expected * 1_000;
    }
}

#[test]
fn sessions_banned_during_an_offence_neither_count_nor_postpone_the_next_one() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(16));
    assert_eq!(ledger.escalate(IP, false, 1_800, T0, &cfg).offense_count, 1);
    // A second User-Agent shows up a minute before the first ban ends.
    let late = ledger.escalate(IP, false, 1_800, T0 + 1_740_000, &cfg);
    assert_eq!((late.offense_count, late.ttl_secs), (1, 1_800));
    let next = ledger.escalate(IP, false, 1_800, T0 + 1_800_000, &cfg);
    assert_eq!((next.offense_count, next.ttl_secs), (2, 3_600));
}

#[test]
fn a_record_from_a_clock_that_was_ahead_does_not_freeze_escalation() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(16));
    let year_ms = 31_536_000_000;
    assert_eq!(ledger.escalate(IP, false, 1_800, T0 + year_ms, &cfg).offense_count, 1);
    // The clock is corrected: the count stays, the ban "still running next year" does not.
    let next = ledger.escalate(IP, false, 1_800, T0, &cfg);
    assert_eq!((next.offense_count, next.ttl_secs), (2, 3_600));
    let record = next.record.expect("record");
    assert!(record.last_ban_until_ms <= T0 + cfg.classifier.max_ttl_secs * 1_000);
    assert_eq!(ledger.escalate(IP, false, 1_800, T0 + 3_600_000, &cfg).offense_count, 3);
}

#[test]
fn a_hit_during_a_renewed_ban_is_not_another_offence() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(16));
    let mut state = ActorState::new(ActorKey::Ip(IP));
    // The hit after 29 minutes renews the ban for 30 more, so the one after 40 is still inside it.
    for (minutes, expected) in [(0, 1), (29, 1), (40, 1), (70, 2)] {
        let now = VirtualTimestamp(T0 + minutes * 60_000);
        (state, ..) = ledger.evaluate(state, trip(CanaryKind::SemanticNonce), now, &cfg);
        assert_eq!(state.offense_count, expected, "after {minutes} minutes");
    }
}

#[test]
fn allowlisted_shadowed_and_heuristic_only_actors_get_no_history() {
    let mut ledger = OffenseLedger::new(16);
    let mut cfg = policy();
    cfg.shadow_mode = true;
    let shadow = ledger.evaluate(
        ActorState::new(session(1)), trip(CanaryKind::Route), VirtualTimestamp(T0), &cfg,
    );
    let mut cfg = policy();
    let probe = ledger.evaluate(
        ActorState::new(session(1)), Observation::DecoyProbe, VirtualTimestamp(T0), &cfg,
    );
    cfg.allowlist_cidrs = vec!["198.51.100.0/24".parse().expect("net")];
    let allowed = ledger.evaluate(
        ActorState::new(session(1)), trip(CanaryKind::Route), VirtualTimestamp(T0), &cfg,
    );
    assert_eq!((shadow.2, probe.2, allowed.2), (None, None, None));
    assert_eq!(ledger.escalate(IP, false, 1_800, T0, &cfg).record, None);
    assert!(ledger.is_empty());
}

#[test]
fn forgetting_an_address_also_drops_the_state_kept_for_its_sessions() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(16));
    ledger.escalate(IP, false, 1_800, T0, &cfg);
    let at = T0 + 1_800_000;
    let (blocked, ..) = ledger.evaluate(
        ActorState::new(session(1)), trip(CanaryKind::Route), VirtualTimestamp(at), &cfg,
    );
    assert_eq!((blocked.offense_count, blocked.containment), (2, ContainmentState::Blocked));
    ledger.forget("198.51.100.0/24".parse::<IpNet>().expect("net"));
    let (state, effects, _) =
        ledger.evaluate(blocked, trip(CanaryKind::SemanticNonce), VirtualTimestamp(at + 1), &cfg);
    assert_eq!((state.offense_count, state.containment), (1, ContainmentState::Tarpitted));
    assert_eq!(ban_secs(&effects), 1_800);
}

#[test]
fn a_flood_of_new_addresses_cannot_flush_a_repeat_offender() {
    let (cfg, mut ledger) = (policy(), OffenseLedger::new(64));
    ledger.escalate(IP, false, 1_800, T0, &cfg);
    ledger.escalate(IP, false, 1_800, T0 + 1_800_000, &cfg);
    for n in 0..10_000u32 {
        let other = IpAddr::V4(Ipv4Addr::from(0xCB00_7100 + n));
        ledger.escalate(other, false, 1_800, T0 + 1_800_001, &cfg);
        assert!(ledger.len() <= 64);
    }
    assert_eq!(ledger.offense_count(IP, T0 + 1_800_001, &cfg), 2);
}

#[test]
fn decay_is_validated_and_defaults_for_existing_configs() {
    let old: HaldirConfig = toml::from_str("[classifier]\ntarpit_ttl_secs = 60\n").expect("old config");
    assert_eq!(old.classifier.offense_decay_secs, 86_400);
    for bad in [0, 30 * 86_400 + 1] {
        let mut cfg = policy();
        cfg.classifier.offense_decay_secs = bad;
        assert!(cfg.validate().is_err(), "{bad}");
    }
}

proptest! {
    /// Whatever the timing: one offence per served ban, a bounded TTL that never shrinks while the
    /// address keeps offending, and a full reset only after the quiet period.
    #[test]
    fn prop_escalation_follows_the_model(
        steps in proptest::collection::vec((0u64..200_000_000, any::<bool>()), 1..40),
    ) {
        let (cfg, mut ledger) = (policy(), OffenseLedger::new(8));
        let (mut now, mut count, mut epoch, mut last) = (T0, 0u32, 0u64, 0u64);
        for (gap, hard) in steps {
            now += gap;
            if count > 0 && now >= last + DECAY_MS { (count, epoch, last) = (0, 0, 0); }
            let base = if hard { 3_600 } else { 1_800 };
            let got = ledger.escalate(IP, false, base, now, &cfg);
            let opened = now >= epoch;
            if opened { count += 1; }
            prop_assert_eq!(got.offense_count, count);
            let expected = base.saturating_mul(1u64 << (count - 1).min(40)).min(86_400);
            prop_assert_eq!(got.ttl_secs, expected);
            if opened { epoch = now + expected * 1_000; }
            last = last.max(now + expected * 1_000);
            prop_assert_eq!(got.record.expect("record").epoch_until_ms, epoch);
            prop_assert_eq!(got.record.expect("record").last_ban_until_ms, last);
        }
    }

    /// For an actor keyed by address the classifier already escalated: the ledger must not change
    /// anything it does until the quiet period has passed. Hits come during the classifier's epoch
    /// or once the enforced ban is over; for the time between the two, see
    /// `a_hit_during_a_renewed_ban_is_not_another_offence`.
    #[test]
    fn prop_address_actors_behave_as_the_classifier_alone(
        steps in proptest::collection::vec((0u64..80_000_000, any::<bool>(), any::<bool>()), 1..20),
    ) {
        let (cfg, mut ledger) = (policy(), OffenseLedger::new(8));
        let (mut now, mut banned_until) = (T0, 0);
        let mut alone = ActorState::new(ActorKey::Ip(IP));
        let mut tracked = alone.clone();
        for (gap, hard, during_ban) in steps {
            let kind = if hard { CanaryKind::Route } else { CanaryKind::SemanticNonce };
            let (next, expected) = evaluate(alone, trip(kind), VirtualTimestamp(now), &cfg);
            let (state, effects, _) = ledger.evaluate(tracked, trip(kind), VirtualTimestamp(now), &cfg);
            prop_assert_eq!(&state, &next);
            prop_assert_eq!(&effects, &expected);
            banned_until = banned_until.max(now + ban_secs(&effects) * 1_000);
            now = if during_ban && now < next.expires_at_ms {
                now + gap % (next.expires_at_ms - now)
            } else {
                next.expires_at_ms.max(banned_until) + gap
            };
            (alone, tracked) = (next, state);
        }
    }
}
