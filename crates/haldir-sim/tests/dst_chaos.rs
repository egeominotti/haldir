use haldir_core::DeploymentMode;
use haldir_sim::{
    ChaosConfig, InvariantOracle, OracleSnapshot, SimConfig, run_honeyval_benchmark,
    run_multi_seed, run_simulation,
};

#[test]
fn test_dst_200_seeds_inline_and_standalone_zero_invariant_violations() {
    let summary = run_multi_seed(1, 200, 1_000)
        .expect("200 DST seeds (100 Inline + 100 Standalone, 1000 ticks) must pass");

    assert_eq!(summary.seeds_run, 200);
    assert_eq!(summary.inline_seeds, 100);
    assert_eq!(summary.standalone_seeds, 100);
    assert_eq!(summary.benign_false_positives, 0);
    assert_eq!(summary.allowlist_violations, 0);
    assert_eq!(summary.budget_violations, 0);
    assert_eq!(summary.bulkhead_violations, 0);
    assert_eq!(summary.passive_violations, 0);
    assert_eq!(summary.undelivered_outbox_after_recovery, 0);
    assert!(summary.total_restarts >= 200);
    assert!(summary.total_outbox_delivered > 0);
    assert!(summary.total_llm_faults_injected > 0);
    assert!(summary.total_backend_faults_injected > 0);
    assert!(summary.total_enforcer_outages > 0);
    assert!(summary.total_packet_drops > 0);
    assert!(summary.total_reordered_events > 0);
    assert_ne!(summary.aggregate_digest, [0u8; 32]);
    println!(
        "DST summary: seeds={} (inline={} standalone={}) events={} restarts={} outbox_delivered={} \
backend_faults={} llm_faults={} outages={} drops={} reordered={} digest={:02x?}",
        summary.seeds_run,
        summary.inline_seeds,
        summary.standalone_seeds,
        summary.total_events,
        summary.total_restarts,
        summary.total_outbox_delivered,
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

#[test]
fn test_oracle_detects_allowlist_and_budget_violations() {
    let mut oracle = InvariantOracle::new();

    let err = oracle
        .check_tick(OracleSnapshot {
            seed: 99,
            tick: 17,
            allowlisted_blocked: true,
            benign_blocked: false,
            active_t1: 0,
            max_t1: 4,
            active_t2: 0,
            max_t2: 1,
            scanner_llm_spend: 0,
            tarpit_in_use: 0,
            max_tarpit: 16,
            inline_available: 16,
            max_inline: 16,
            passive_violation: false,
        })
        .expect_err("allowlist violation must be rejected");
    assert_eq!(err.seed, 99);
    assert_eq!(err.tick, 17);
    assert_eq!(err.invariant, "allowlist_protected");

    let budget_err = oracle
        .check_tick(OracleSnapshot {
            seed: 101,
            tick: 23,
            allowlisted_blocked: false,
            benign_blocked: false,
            active_t1: 5,
            max_t1: 4,
            active_t2: 0,
            max_t2: 1,
            scanner_llm_spend: 0,
            tarpit_in_use: 16,
            max_tarpit: 16,
            inline_available: 16,
            max_inline: 16,
            passive_violation: false,
        })
        .expect_err("budget violation must be rejected");
    assert_eq!(budget_err.seed, 101);
    assert_eq!(budget_err.tick, 23);
    assert_eq!(budget_err.invariant, "budget_bounds");
}
