use std::cmp::Reverse;
use std::collections::BinaryHeap;

use haldir_core::VirtualTimestamp;
use serde::{Deserialize, Serialize};

/// Monotonic virtual clock used by the single-threaded DST event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SimClock {
    now_ms: u64,
}

impl SimClock {
    /// Creates a clock starting at `start_ms`.
    pub const fn new(start_ms: u64) -> Self {
        Self { now_ms: start_ms }
    }

    /// Returns the current [`VirtualTimestamp`].
    pub const fn now(&self) -> VirtualTimestamp {
        VirtualTimestamp(self.now_ms)
    }

    /// Returns the current virtual time in milliseconds.
    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Advances the clock monotonically to `target_ms`.
    pub fn advance_to(&mut self, target_ms: u64) {
        if target_ms > self.now_ms {
            self.now_ms = target_ms;
        }
    }
}

/// Discrete event scheduled on the deterministic simulation priority queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SimEvent {
    ActorTurn {
        actor_idx: usize,
    },
    LlmComplete {
        reservation_key: u64,
        actor_idx: usize,
        actual_tokens: u32,
        failed: bool,
    },
    InlinePermitRelease {
        epoch: u64,
    },
    TarpitPermitRelease {
        epoch: u64,
    },
    EnforcerRecover,
    OutboxDrain,
    Restart,
}

/// Deterministic min-heap ordered by `(timestamp_ms, sequence_number, event)`.
#[derive(Debug, Default)]
pub struct EventQueue {
    heap: BinaryHeap<Reverse<(u64, u64, SimEvent)>>,
    next_seq: u64,
}

impl EventQueue {
    /// Creates an empty event queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedules `event` at virtual timestamp `at_ms` with a strict FIFO tie-breaker.
    pub fn push(&mut self, at_ms: u64, event: SimEvent) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.heap.push(Reverse((at_ms, seq, event)));
    }

    /// Pops the earliest scheduled event in `(timestamp_ms, seq)` order.
    pub fn pop(&mut self) -> Option<(VirtualTimestamp, SimEvent)> {
        self.heap
            .pop()
            .map(|Reverse((ts, _, event))| (VirtualTimestamp(ts), event))
    }

    /// Returns the number of queued events.
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// Returns `true` when no events remain queued.
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}
