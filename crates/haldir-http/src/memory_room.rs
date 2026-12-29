//! How many may be in here at a time. What one request can cost at worst says how many always fit, and that is few: with
//! 512 MB the slots were taken while half of the memory was free, and a third of the visitors under attack got no page.
//! So there are twice as many for as long as there is memory, and fewer the more of it is in use, by Haldir or by the site
//! on the same machine.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How long one look at the memory counts. It takes some microseconds.
const EVERY: Duration = Duration::from_millis(10);
/// What is left of the memory has room for one more for each so many bytes. At worst one costs more, but not all do at a time.
const EACH: u64 = 320 * 1024;
/// So much of it stays free, or a fifth of the limit if that is less. Those who are here already can need more in a moment.
const SPARE: u64 = 100 * 1024 * 1024;

/// Says how many bytes this service has in use of those that the system allows it, without what the system can take back.
#[derive(Clone)]
pub struct MemoryInUse(Arc<dyn Fn() -> Option<u64> + Send + Sync>);

impl MemoryInUse {
    pub fn new(look: impl Fn() -> Option<u64> + Send + Sync + 'static) -> Self { Self(Arc::new(look)) }

    pub fn look(&self) -> Option<u64> { (self.0)() }
}

impl fmt::Debug for MemoryInUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("MemoryInUse") }
}

/// The limit, and what is in use of it.
#[derive(Debug, Clone)]
pub(crate) struct Memory { limit: u64, in_use: MemoryInUse }

impl Memory {
    /// None if there is no limit, or nobody can say how much is in use.
    pub(crate) fn new(limit: Option<u64>, in_use: Option<MemoryInUse>) -> Option<Self> { limit.zip(in_use).map(|(limit, in_use)| Self { limit, in_use }) }

    /// For how many more there is room. It counts what is left and not a part of the limit: with half of a large machine as the
    /// limit, a fifth of that would be plenty, and visitors were turned away for nothing.
    fn room(&self) -> usize {
        let left = self.in_use.look().map_or(0, |in_use| self.limit.saturating_sub(in_use));
        usize::try_from(left.saturating_sub(SPARE.min(self.limit / 5)) / EACH).unwrap_or(usize::MAX)
    }
}

/// How many there are when memory is short, and how many while there is enough, of `wanted`. By the limit there is room for
/// `fit`, and with the least that a machine has for `least`. All that come in the same moment get in before any of them has
/// taken its memory, so there are never more than fit `at_worst`.
pub(crate) fn few_and_many(memory: Option<&Memory>, [fit, least, at_worst]: [usize; 3], wanted: usize) -> [usize; 2] {
    if memory.is_some() { [fit.min(least), fit.saturating_mul(2).min(at_worst).min(wanted).max(fit)] } else { [fit; 2] }
}

/// From `few` to `many`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ceiling { few: usize, many: usize, now: usize, memory: Option<Memory>, looked_at: Option<Instant> }

impl Ceiling {
    pub(crate) fn new(few: usize, many: usize, memory: Option<Memory>) -> Self { Self { few, many, now: few, memory, looked_at: None } }

    #[cfg(test)]
    pub(crate) fn fixed(all: usize) -> Self { Self::new(all, all, None) }

    pub(crate) fn most(&self) -> usize { self.many.max(self.few) }

    pub(crate) fn now(&mut self) -> usize {
        let Some(memory) = self.memory.as_ref().filter(|_| self.many > self.few) else { return self.few };
        if self.looked_at.is_none_or(|at| at.elapsed() >= EVERY) {
            (self.now, self.looked_at) = (self.few.saturating_add(memory.room()).min(self.many), Some(Instant::now()));
        }
        self.now
    }
}

/// Seats for connections. Those for which there is no memory are kept back.
pub(crate) struct Seats { all: Arc<Semaphore>, ceiling: Ceiling, kept_back: usize }

impl Seats {
    /// `all` has as many as `ceiling` has at most.
    pub(crate) fn new(all: Arc<Semaphore>, ceiling: Ceiling) -> Self { Self { all, ceiling, kept_back: 0 } }

    /// Whether one is free.
    pub(crate) fn any_free(&mut self) -> bool {
        let too_many = self.ceiling.most().saturating_sub(self.ceiling.now());
        if too_many > self.kept_back { self.kept_back += self.all.forget_permits(too_many - self.kept_back); }
        if too_many < self.kept_back {
            self.all.add_permits(self.kept_back - too_many);
            self.kept_back = too_many;
        }
        self.all.available_permits() > 0
    }

    /// Waits for one that comes free. None if it is kept back.
    pub(crate) async fn one(&mut self) -> Option<OwnedSemaphorePermit> {
        let seat = Arc::clone(&self.all).acquire_owned().await.ok()?;
        if self.ceiling.most().saturating_sub(self.ceiling.now()) <= self.kept_back { return Some(seat); }
        seat.forget();
        self.kept_back += 1;
        None
    }
}

#[cfg(test)]
#[path = "memory_room_tests.rs"]
mod tests;
