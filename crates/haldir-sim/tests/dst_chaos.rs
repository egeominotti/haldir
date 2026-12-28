use haldir_core::{CanaryEngine, CanaryId, DeploymentMode, KeyRing};
use haldir_sim::actors::{build_honeyval_population, next_stimulus};
use haldir_sim::{
    ChaosConfig, InvariantOracle, OracleSnapshot, SimConfig, run_honeyval_benchmark,
    run_multi_seed, run_simulation,
};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;

#[test]
fn test_dst_200_seeds_inline_and_standalone_zero_invariant_violations() {
    let summary = run_multi_seed(1, 200, 1_000)
        .expect("200 DST seeds (100 Inline + 100 Standalone, 1000 ticks) must pass");

    assert_eq!(summary.seeds_run, 200);
    assert_eq!(summary.inline_seeds, 100);
    assert_eq!(summary.standalone_seeds, 100);
    assert_eq!(summary.benign_false_positives, 0);
    assert_eq!(summary.allowlist_violations, 0);
    assert_eq!(summary.lost_bans, 0);
    assert_eq!(summary.budget_violations, 0);
    assert_eq!(summary.bulkhead_violations, 0);
    assert_eq!(summary.passive_violations, 0);
    assert_eq!(summary.tarpit_coherence_violations, 0);
    assert_eq!(summary.fail_open_violations, 0);
    assert_eq!(summary.undelivered_outbox_after_recovery, 0);
    assert!(summary.total_restarts >= 200);
    assert!(summary.total_outbox_delivered > 0);
    assert!(summary.total_delivered_revocations_rehydrated > 0);
    assert!(summary.total_llm_faults_injected > 0);
    assert!(summary.total_backend_faults_injected > 0);
    assert!(summary.total_enforcer_outages > 0);
    assert!(summary.total_packet_drops > 0);
    assert!(summary.total_reordered_events > 0);
    assert_eq!(summary.max_tarpit_in_use_observed, 4);
    assert!(summary.total_tarpit_shed > 0);
    assert!(summary.total_inline_during_tarpit_saturation > 0);
    assert_ne!(summary.aggregate_digest, [0u8; 32]);
    println!(
        "DST summary: seeds={} (inline={} standalone={}) events={} restarts={} \
outbox_delivered={} revocations_rehydrated={} tarpit_shed={} inline_during_sat={} \
max_tarpit={} max_inline={} backend_faults={} llm_faults={} outages={} drops={} \
reordered={} digest={:02x?}",
        summary.seeds_run,
        summary.inline_seeds,
        summary.standalone_seeds,
        summary.total_events,
        summary.total_restarts,
        summary.total_outbox_delivered,
        summary.total_delivered_revocations_rehydrated,
        summary.total_tarpit_shed,
        summary.total_inline_during_tarpit_saturation,
        summary.max_tarpit_in_use_observed,
        summary.max_inline_in_use_observed,
        summary.total_backend_faults_injected,
        summary.total_llm_faults_injected,
        summary.total_enforcer_outages,
        summary.total_packet_drops,
        summary.total_reordered_events,
        &summary.aggregate_digest[..4]
    );
}

#[test]
fn test_dst_reproducibility_bit_for_bit() {
    let cfg = SimConfig {
        seed: 4242,
        ticks: 1_000,
        mode: DeploymentMode::Inline,
        chaos: ChaosConfig::default(),
    };

    let first = run_simulation(cfg).expect("first simulation run must pass");
    let second = run_simulation(cfg).expect("second simulation run must pass");

    assert_eq!(first, second);
    assert_eq!(first.state_digest, second.state_digest);
    assert_ne!(first.state_digest, [0u8; 32]);
    assert!(first.restarts >= 1);
    assert!(first.events_processed > 0);
}

#[test]
fn test_honeyval_benchmark_metrics() {
    let report = run_honeyval_benchmark(7).expect("honeyval benchmark must succeed");

    assert_eq!(report.seed, 7);
    assert_eq!(report.benign_fp_rate, 0.0);
    assert_eq!(report.benign_false_positives, 0);
    assert!(
        report.ai_vs_human_f1 >= 0.85,
        "expected ai_vs_human_f1 >= 0.85, got {:.4}",
        report.ai_vs_human_f1
    );
    assert!(
        report.tier0_cost_savings_pct >= 70.0,
        "expected tier0_cost_savings_pct >= 70.0, got {:.2}%",
        report.tier0_cost_savings_pct
    );
    assert!(
        report.ai_steps_drained > 0,
        "expected ai_steps_drained > 0, got {}",
        report.ai_steps_drained
    );
    assert!(report.engagement_time_ms > 0);

    let rendered = format!("{report}");
    println!("{rendered}");
    assert!(rendered.contains("ai_vs_human_f1"));
    assert!(rendered.contains("tier0_cost_savings_pct"));
}

/// The benchmark must measure the tarpit: the pauses that AI actors make on their own accord are
/// the same with and without Haldir.
#[test]
fn test_honeyval_engagement_time_counts_only_turns_in_the_tarpit() {
    const SEED: u64 = 7;
    const ROUNDS: usize = 12;
    let engine = CanaryEngine::new(KeyRing::new(1, [7; 32], vec![]), vec![]);
    let aws_canary = engine.mint_aws_keypair(CanaryId(*b"hvaws001"));
    let mut rng = ChaCha8Rng::seed_from_u64(SEED);
    let mut actors = build_honeyval_population();
    let mut all_ai_delays_ms = 0u64;
    for _ in 0..ROUNDS {
        for actor in &mut actors {
            let stimulus = next_stimulus(actor, &engine, &aws_canary, &mut rng);
            if actor.role.is_ai_agent() {
                all_ai_delays_ms += stimulus.next_delay_ms;
            }
        }
    }
    let engaged_ms = run_honeyval_benchmark(SEED).expect("benchmark").engagement_time_ms;
    assert!(engaged_ms > 0);
    assert!(engaged_ms < all_ai_delays_ms, "{engaged_ms} ms engaged of {all_ai_delays_ms} ms");
}

#[test]
fn test_oracle_detects_distinct_invariants() {
    let mut oracle = InvariantOracle::new();

    let allow_err = oracle
        .check_tick(base_snapshot(99, 17))
        .expect_err("allowlist violation must be rejected");
    assert_eq!(allow_err.seed, 99);
    assert_eq!(allow_err.tick, 17);
    assert_eq!(allow_err.invariant, "allowlist_protected");

    let mut lost_snap = clean_snapshot(100, 20);
    lost_snap.lost_ban = Some("198.51.100.10 is allowed".to_owned());
    assert_eq!(oracle.check_tick(lost_snap).unwrap_err().invariant, "ban_lost");

    let mut budget_snap = clean_snapshot(101, 23);
    budget_snap.session_budget_violation = Some("session=s1 t1=5000/4096".to_owned());
    let budget_err = oracle
        .check_tick(budget_snap)
        .expect_err("session budget violation must be rejected");
    assert_eq!(budget_err.invariant, "budget_bounds");

    let mut fail_open_snap = clean_snapshot(102, 24);
    fail_open_snap.fail_open_violation = Some("missing ForwardUpstream".to_owned());
    assert_eq!(
        oracle.check_tick(fail_open_snap).unwrap_err().invariant,
        "fail_open_inline"
    );

    let mut coherence_snap = clean_snapshot(103, 25);
    coherence_snap.tarpit_coherence_violation = Some("body drifted on repeat visit".to_owned());
    assert_eq!(
        oracle.check_tick(coherence_snap).unwrap_err().invariant,
        "tarpit_coherence"
    );

    let mut bulkhead_snap = clean_snapshot(104, 26);
    bulkhead_snap.inline_blocked_by_tarpit = true;
    assert_eq!(
        oracle.check_tick(bulkhead_snap).unwrap_err().invariant,
        "bulkhead_isolation"
    );
}

fn clean_snapshot(seed: u64, tick: u64) -> OracleSnapshot {
    OracleSnapshot {
        seed,
        tick,
        allowlist_violation: None,
        benign_violation: None,
        lost_ban: None,
        fail_open_violation: None,
        session_budget_violation: None,
        active_t1: 0,
        max_t1: 4,
        active_t2: 0,
        max_t2: 1,
        scanner_llm_spend: 0,
        tarpit_in_use: 4,
        max_tarpit: 4,
        inline_in_use: 2,
        max_inline: 32,
        inline_blocked_by_tarpit: false,
        passive_violation: None,
        tarpit_coherence_violation: None,
    }
}

fn base_snapshot(seed: u64, tick: u64) -> OracleSnapshot {
    let mut snap = clean_snapshot(seed, tick);
    snap.allowlist_violation = Some("actor=10.0.0.7 verdict=Drop".to_owned());
    snap
}
