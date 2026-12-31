//! The line to one client: when it last carried something, and what still waits to be written to it.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, Version};
use futures_util::task::AtomicWaker;
use haldir_core::canonical_ip;

use crate::state::PeerInfo;

/// A client that moves less than this keeps Haldir waiting, whatever it sends or takes now and then.
pub(crate) const PROGRESS: usize = 16 * 1024;
/// Enough for a quarter of the time: the short one of [`crate::rules::Rules`] instead of the long one.
pub(crate) const SOME_PROGRESS: usize = PROGRESS / 4;
/// While so much of an HTTP/1 answer is not written yet, no more is read from the app. `hyper` alone would take
/// as much as the heads of a request may have, and each unread download would cost twice as much of the memory
/// that Linux allows the service. Other systems have no such limit, and on macOS this made pauses of half a second.
const UNWRITTEN: usize = if cfg!(target_os = "linux") { 32 * 1024 } else { 1 << 30 };

/// So long the end of a large answer may take after the system has all of it. A small one arrives in one go.
pub(crate) const TIME_TO_TAKE: Duration = Duration::from_millis(500);

/// Milliseconds since the first call, and never 0.
pub(crate) fn now_ms() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    u64::try_from(START.elapsed().as_millis()).unwrap_or(u64::MAX).saturating_add(1)
}

/// A part of a download can take long on a slow line, and longer if others share it, although the client takes
/// all it can.
#[derive(Clone, Default)]
pub(crate) struct Line(Arc<LineUse>);

#[derive(Default)]
struct LineUse {
    moved: Moved<PROGRESS>,
    crept: Moved<SOME_PROGRESS>,
    /// Only what went to the client.
    written: Moved<PROGRESS>,
    sent: AtomicU64,
    /// Somebody calls [`Line::written`].
    counted: AtomicBool,
    unwritten: AtomicUsize,
    room: AtomicWaker,
    turn: Turn,
}

/// See [`crate::begin::in_turns`].
#[derive(Default)]
struct Turn { goes_on: AtomicBool, read: AtomicUsize }

/// Counts bytes, and knows when the last `STEP` of them were complete.
#[derive(Default)]
pub(crate) struct Moved<const STEP: usize> { bytes: AtomicUsize, last: AtomicU64 }

impl<const STEP: usize> Moved<STEP> {
    pub(crate) fn last(&self) -> u64 { self.last.load(Ordering::Relaxed) }

    pub(crate) fn add(&self, bytes: usize) {
        let before = self.bytes.fetch_add(bytes, Ordering::Relaxed);
        if before % STEP + bytes >= STEP { self.last.store(now_ms(), Ordering::Relaxed); }
    }
}

impl Line {
    /// The line of `client`, who sent `req`. A proxy carries many clients over one HTTP/2 connection, and
    /// what it takes says nothing about one of them.
    pub(crate) fn of(req: &Request<Body>, client: IpAddr) -> Self {
        let peer = req.extensions().get::<PeerInfo>().map(|peer| canonical_ip(peer.proxy_v2_ip.unwrap_or(peer.tcp_peer)));
        let alone = peer == Some(client) || req.version() < Version::HTTP_2;
        req.extensions().get::<Self>().filter(|_| alone).cloned().unwrap_or_default()
    }

    pub(crate) fn moved(&self, bytes: usize) {
        self.0.moved.add(bytes);
        self.0.crept.add(bytes);
    }

    pub(crate) fn last_moved(&self) -> u64 { self.0.moved.last() }

    pub(crate) fn last_crept(&self) -> u64 { self.0.crept.last() }

    /// How much is left of [`TIME_TO_TAKE`].
    pub(crate) fn time_to_take(&self, now: u64) -> Duration {
        let last = self.0.written.last();
        if last == 0 { return Duration::ZERO; }
        TIME_TO_TAKE.saturating_sub(Duration::from_millis(now.saturating_sub(last)))
    }

    /// For who knows how much was `sent` since the line exists.
    pub(crate) fn moved_to(&self, sent: u64) {
        let before = self.0.sent.fetch_max(sent, Ordering::Relaxed);
        self.moved(usize::try_from(sent.saturating_sub(before)).unwrap_or(usize::MAX));
    }

    /// The socket of this line says how much it took.
    pub(crate) fn count_writes(&self) { self.0.counted.store(true, Ordering::Relaxed); }

    /// Whether it is that of a socket, and not of one of the clients of a proxy.
    pub(crate) fn is_counted(&self) -> bool { self.0.counted.load(Ordering::Relaxed) }

    pub(crate) fn written(&self, bytes: usize) {
        self.moved(bytes);
        self.0.written.add(bytes);
        let mut cur = self.0.unwritten.load(Ordering::Acquire);
        while let Err(next) = self.0.unwritten.compare_exchange_weak(
            cur,
            cur.saturating_sub(bytes),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            cur = next;
        }
        self.0.room.wake();
    }

    pub(crate) fn begin_turn(&self) {
        self.0.turn.read.store(0, Ordering::Relaxed);
        self.0.turn.goes_on.store(true, Ordering::Relaxed);
    }

    pub(crate) fn end_turn(&self) { self.0.turn.goes_on.store(false, Ordering::Relaxed); }

    pub(crate) fn has_read(&self, bytes: usize) { self.0.turn.read.fetch_add(bytes, Ordering::Relaxed); }

    /// Whether so much was read in this turn that the next must wait for its own.
    pub(crate) fn had_its_turn(&self, most: usize) -> bool { self.0.turn.goes_on.load(Ordering::Relaxed) && self.0.turn.read.load(Ordering::Relaxed) >= most }

    /// A new answer begins. What the last one left does not count: it may have been cut.
    pub(crate) fn begin_answer(&self) { self.0.unwritten.store(0, Ordering::Release); }

    pub(crate) fn answer(&self, bytes: usize) { self.0.unwritten.fetch_add(bytes, Ordering::AcqRel); }

    /// Waits until there is room for the next part of an answer.
    pub(crate) fn poll_room(&self, cx: &Context<'_>) -> Poll<()> {
        let full = || self.is_counted() && self.0.unwritten.load(Ordering::Acquire) >= UNWRITTEN;
        if !full() { return Poll::Ready(()); }
        self.0.room.register(cx.waker());
        if full() { Poll::Pending } else { Poll::Ready(()) }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::future::poll_fn;
    use futures_util::FutureExt;

    use super::*;

    /// 100 KB/s arrive in lots, and a lot was not always as large as [`PROGRESS`]. The line passed for one that stands.
    #[test]
    fn what_is_left_of_one_lot_counts_for_the_next() {
        let line = Line::default();
        line.written(PROGRESS + 900);
        let first = line.last_moved();
        std::thread::sleep(Duration::from_millis(5));
        line.written(PROGRESS - 1_000);
        assert_eq!(line.last_moved(), first, "too little");
        line.written(100);
        assert!(first > 0 && line.last_moved() > first);
    }

    #[tokio::test]
    async fn the_next_part_waits_until_the_last_ones_are_written() {
        let line = Line::default();
        let room = || { let line = line.clone(); async move { poll_fn(|cx| line.poll_room(cx)).await } };
        line.answer(UNWRITTEN);
        assert!(room().now_or_never().is_some(), "nobody would say that it was written");
        line.count_writes();
        assert!(room().now_or_never().is_none());
        let waits = tokio::spawn(room());
        tokio::task::yield_now().await;
        line.written(1);
        tokio::time::timeout(std::time::Duration::from_secs(5), waits).await.expect("woken").expect("join");
        // The rest of a cut answer is never written.
        line.answer(UNWRITTEN);
        line.begin_answer();
        assert!(room().now_or_never().is_some());
    }
}
