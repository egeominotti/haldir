//! Answers that go on for long, and how long almost nothing has happened on them.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::line::{Moved, SOME_PROGRESS, now_ms};
use crate::places::{Place, since};

#[derive(Default)]
pub(crate) struct Answer {
    /// When it began, or 0.
    began: AtomicU64,
    /// It is a tunnel, and the line of its connection carries nothing else.
    tunnel: AtomicBool,
    /// It is meant to stay open: an event stream or a tunnel.
    stays_open: AtomicBool,
    /// The last one on this connection has no length, and has not come to its end.
    unfinished: AtomicBool,
    /// What the client took of it, or sent. Others may share the line on HTTP/2.
    pub(crate) carried: Moved<SOME_PROGRESS>,
}

impl Answer {
    pub(crate) fn is_unfinished(&self, unfinished: bool) { self.unfinished.store(unfinished, Ordering::Relaxed); }

    /// If the connection ends now, that must not look like the end of the answer.
    pub(crate) fn was_cut(&self) -> bool { self.unfinished.load(Ordering::Relaxed) }
}

impl Place {
    /// The app has answered. In a `tunnel` nobody says what goes through.
    pub(crate) fn answer_begins(&self, tunnel: bool) {
        self.answer.tunnel.store(tunnel, Ordering::Relaxed);
        self.answer.began.store(now_ms(), Ordering::Relaxed);
    }

    pub(crate) fn stay_open(&self) { self.answer.stays_open.store(true, Ordering::Relaxed); }

    pub(crate) fn stays_open(&self) -> bool { self.answer.stays_open.load(Ordering::Relaxed) }

    /// How long almost nothing has come or gone, if the app has answered.
    pub(crate) fn quiet(&self, now: u64) -> Option<Duration> {
        let began = Some(self.answer.began.load(Ordering::Relaxed)).filter(|began| *began > 0)?;
        let last = if self.answer.tunnel.load(Ordering::Relaxed) { self.line().last_crept() } else { self.answer.carried.last() };
        Some(since(began.max(last), now))
    }
}
