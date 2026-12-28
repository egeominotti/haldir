//! The requests on a connection. As long as all of them wait for a slot, the app knows nothing of them.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::places::Place;

#[derive(Default)]
pub(crate) struct Requests { waiting: AtomicUsize, at_work: AtomicUsize }

impl Requests {
    pub(crate) fn only_wait(&self) -> bool { self.waiting.load(Ordering::Relaxed) > 0 && self.at_work.load(Ordering::Relaxed) == 0 }
}

/// Counts one request on the connection that has this seat, until it is dropped.
pub(crate) struct Counted { seat: Arc<Place>, waits: bool }

impl Counted {
    /// It waits for a slot.
    pub(crate) fn waiting(seat: Arc<Place>) -> Self { Self::new(seat, true) }

    /// It has one.
    pub(crate) fn at_work(seat: Arc<Place>) -> Self { Self::new(seat, false) }

    fn new(seat: Arc<Place>, waits: bool) -> Self {
        let counted = Self { seat, waits };
        counted.count().fetch_add(1, Ordering::Relaxed);
        counted
    }

    fn count(&self) -> &AtomicUsize { if self.waits { &self.seat.requests.waiting } else { &self.seat.requests.at_work } }
}

impl Drop for Counted {
    fn drop(&mut self) { self.count().fetch_sub(1, Ordering::Relaxed); }
}
