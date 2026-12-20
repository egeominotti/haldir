use super::*;

fn test_breaker(threshold: u32, cooldown_ms: u64) -> CircuitBreaker {
    CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: threshold,
        cooldown: Duration::from_millis(cooldown_ms),
    })
}

#[test]
fn opens_after_threshold_and_closes_on_half_open_success() {
    let cb = test_breaker(3, 100);
    let t0 = Instant::now();

    for _ in 0..2 {
        let g = cb.acquire_at(t0).expect("closed allows call");
        g.record_failure();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    // A success resets consecutive failures while closed.
    let g = cb.acquire_at(t0).expect("still closed");
    g.record_success();
    for _ in 0..2 {
        let g = cb.acquire_at(t0).expect("still closed");
        g.record_failure();
    }
    assert_eq!(cb.state(), CircuitState::Closed);

    // Third consecutive failure opens the breaker.
    let g = cb.acquire_at(t0).expect("third failure allowed");
    g.record_failure_at_for_test(t0);
    assert_eq!(cb.state(), CircuitState::Open);

    // Before cooldown expires, calls are rejected.
    assert!(cb.acquire_at(t0 + Duration::from_millis(50)).is_none());

    // At cooldown boundary, exactly one HalfOpen probe is admitted.
    let probe = cb
        .acquire_at(t0 + Duration::from_millis(100))
        .expect("cooldown elapsed, probe allowed");
    assert_eq!(cb.state(), CircuitState::HalfOpen);
    assert!(cb.acquire_at(t0 + Duration::from_millis(101)).is_none());

    probe.record_success();
    assert_eq!(cb.state(), CircuitState::Closed);
    assert!(cb.acquire_at(t0 + Duration::from_millis(102)).is_some());
}

#[test]
fn half_open_drop_reopens_circuit_without_wedging() {
    let cb = test_breaker(1, 50);
    let t0 = Instant::now();

    let g = cb.acquire_at(t0).expect("closed");
    g.record_failure_at_for_test(t0);
    assert_eq!(cb.state(), CircuitState::Open);

    // Acquire and immediately drop (simulating cancelled future).
    let probe = cb
        .acquire_at(t0 + Duration::from_millis(60))
        .expect("probe admitted");
    assert_eq!(cb.state(), CircuitState::HalfOpen);
    drop(probe);

    assert_eq!(cb.state(), CircuitState::Open);
}

#[test]
fn stale_failure_from_old_generation_does_not_trip_recovered_circuit() {
    let cb = test_breaker(1, 50);
    let t0 = Instant::now();

    let stale = cb.acquire_at(t0).expect("closed gen 0");
    let g = cb.acquire_at(t0).expect("closed gen 0");
    g.record_failure_at_for_test(t0);
    assert_eq!(cb.state(), CircuitState::Open);

    let probe = cb
        .acquire_at(t0 + Duration::from_millis(60))
        .expect("half-open probe");
    probe.record_success();
    assert_eq!(cb.state(), CircuitState::Closed);

    // Stale request from gen 0 finishes late with failure.
    stale.record_failure_at_for_test(t0 + Duration::from_millis(61));
    assert_eq!(cb.state(), CircuitState::Closed);
}

impl ProbeGuard<'_> {
    fn record_failure_at_for_test(mut self, now: Instant) {
        self.settled = true;
        self.breaker.record_failure_at(self.generation, now);
    }
}
