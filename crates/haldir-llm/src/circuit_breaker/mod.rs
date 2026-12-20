use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

/// Configuration controlling a per-tier [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub cooldown: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

/// Externally observable circuit-breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy)]
enum InnerState {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen,
}

#[derive(Debug)]
struct BreakerInner {
    state: InnerState,
    generation: u64,
}

/// Thread-safe `Closed / Open / HalfOpen` circuit breaker with generation-fenced RAII probes.
///
/// Generation fencing prevents stale in-flight failures from an earlier epoch from re-opening
/// a recovered circuit, and [`ProbeGuard`]'s `Drop` implementation ensures a cancelled `HalfOpen`
/// probe always transitions back to `Open` rather than wedging the breaker.
#[derive(Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    inner: Mutex<BreakerInner>,
}

impl CircuitBreaker {
    /// Creates a new closed [`CircuitBreaker`].
    ///
    /// Callers must validate `failure_threshold >= 1` and `cooldown > Duration::ZERO` (or use
    /// [`OpenAiCompatLlm::new`](crate::OpenAiCompatLlm::new)); this constructor defensively clamps
    /// zero values to avoid panics or permanently stuck circuits.
    pub fn new(mut config: CircuitBreakerConfig) -> Self {
        if config.failure_threshold == 0 {
            config.failure_threshold = 1;
        }
        Self {
            config,
            inner: Mutex::new(BreakerInner {
                state: InnerState::Closed {
                    consecutive_failures: 0,
                },
                generation: 0,
            }),
        }
    }

    /// Returns the current externally observable [`CircuitState`].
    pub fn state(&self) -> CircuitState {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.state {
            InnerState::Closed { .. } => CircuitState::Closed,
            InnerState::Open { .. } => CircuitState::Open,
            InnerState::HalfOpen => CircuitState::HalfOpen,
        }
    }

    /// Attempts to acquire permission for one outbound call.
    ///
    /// Returns `None` immediately when the circuit is `Open` (before cooldown elapses) or when
    /// another `HalfOpen` probe is already in flight.
    pub fn acquire(&self) -> Option<ProbeGuard<'_>> {
        self.acquire_at(Instant::now())
    }

    pub(crate) fn acquire_at(&self, now: Instant) -> Option<ProbeGuard<'_>> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.state {
            InnerState::Closed { .. } => Some(ProbeGuard {
                breaker: self,
                generation: guard.generation,
                is_half_open_probe: false,
                settled: false,
            }),
            InnerState::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.config.cooldown {
                    guard.state = InnerState::HalfOpen;
                    guard.generation = guard.generation.wrapping_add(1);
                    Some(ProbeGuard {
                        breaker: self,
                        generation: guard.generation,
                        is_half_open_probe: true,
                        settled: false,
                    })
                } else {
                    None
                }
            }
            InnerState::HalfOpen => None,
        }
    }

    fn record_success_at(&self, generation: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        match guard.state {
            InnerState::Closed { .. } => {
                guard.state = InnerState::Closed {
                    consecutive_failures: 0,
                };
            }
            InnerState::HalfOpen => {
                guard.state = InnerState::Closed {
                    consecutive_failures: 0,
                };
                guard.generation = guard.generation.wrapping_add(1);
            }
            InnerState::Open { .. } => {}
        }
    }

    pub(super) fn record_failure_at(&self, generation: u64, now: Instant) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        match guard.state {
            InnerState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.config.failure_threshold {
                    guard.state = InnerState::Open { opened_at: now };
                    guard.generation = guard.generation.wrapping_add(1);
                } else {
                    guard.state = InnerState::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            InnerState::HalfOpen => {
                guard.state = InnerState::Open { opened_at: now };
                guard.generation = guard.generation.wrapping_add(1);
            }
            InnerState::Open { .. } => {}
        }
    }

    fn reopen_if_half_open(&self, generation: u64, now: Instant) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.generation == generation && matches!(guard.state, InnerState::HalfOpen) {
            guard.state = InnerState::Open { opened_at: now };
            guard.generation = guard.generation.wrapping_add(1);
        }
    }
}

/// RAII settlement handle returned by [`CircuitBreaker::acquire`].
pub struct ProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    generation: u64,
    is_half_open_probe: bool,
    settled: bool,
}

impl ProbeGuard<'_> {
    /// Marks the outbound call healthy, resetting failures or closing a `HalfOpen` probe.
    pub fn record_success(mut self) {
        self.settled = true;
        self.breaker.record_success_at(self.generation);
    }

    /// Marks a transport/timeout/5xx failure, tripping or re-opening the circuit as needed.
    pub fn record_failure(mut self) {
        self.settled = true;
        self.breaker
            .record_failure_at(self.generation, Instant::now());
    }

    /// Marks a non-outage error (e.g. HTTP 4xx) without advancing `Closed` failure counts.
    ///
    /// If this guard owns a `HalfOpen` probe slot, the breaker transitions back to `Open` so
    /// subsequent callers do not spin indefinitely against a misconfigured endpoint.
    pub fn record_neutral(mut self) {
        self.settled = true;
        if self.is_half_open_probe {
            self.breaker
                .reopen_if_half_open(self.generation, Instant::now());
        }
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.settled && self.is_half_open_probe {
            self.breaker
                .reopen_if_half_open(self.generation, Instant::now());
        }
    }
}
