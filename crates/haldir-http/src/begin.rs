//! Starts the requests of HTTP/2 connections. Each connection can bring 128 at once, and all of them take memory from the
//! moment they are read, also those that will hear that there is no room. While they waited for a processor, nobody
//! counted them: 700 connections had 90,000 requests, and Haldir was killed for its memory.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use std::time::Duration;

use crate::effort::{Effort, counted, who_pays};
use crate::line::Line;
use crate::room::Room;
use crate::stream_end::StreamEnd;
use crate::unsent::UnsentRoom;

/// So many requests may wait for a processor. That is more than a busy site has.
const MANY: usize = 256;

/// Once a connection has read so much, others have their turn. A request can be 400 bytes and take 100 times as much memory.
/// With 16 KiB, each of 700 connections started forty requests at a time, and a visitor waited for seconds.
pub(crate) const ONE_TURN: usize = 1024;

/// Lets `conn`, which reads from `line`, read only [`ONE_TURN`] before it starts what it has read. It would else read all
/// that is there first: 128 requests of up to 120 KB each, on each processor.
pub(crate) fn in_turns<C: Future>(line: &Line, mut conn: Pin<&mut C>) -> impl Future<Output = C::Output> {
    poll_fn(move |cx| {
        line.begin_turn();
        let polled = conn.as_mut().poll(cx);
        line.end_turn();
        polled
    })
}

/// Lets each request run on its own. If too many have not begun yet, a new one begins at once, before its connection
/// reads the next: until it has to wait for something, which is where it is counted, or has its answer.
#[derive(Clone)]
pub(crate) struct Begin {
    not_begun: Arc<AtomicUsize>,
    /// For the requests over HTTP/3.
    pub(crate) requests: Room,
    /// For what those of their connections may have under way that upload something.
    pub(crate) windows: Room,
    /// For answers that wait for their clients, and how long that may take.
    pub(crate) unsent: UnsentRoom,
    pub(crate) unread_timeout: Duration,
    pub(crate) effort: Effort,
}

impl Begin {
    pub(crate) fn within(memory_limit: Option<u64>, unread_timeout: Duration) -> Self {
        let (requests, unsent) = (Room::within(memory_limit), UnsentRoom::within(memory_limit));
        Self { not_begun: Arc::default(), requests, windows: Room::for_windows(memory_limit), unsent, unread_timeout, effort: Effort::default() }
    }
}

struct NotBegun(Arc<AtomicUsize>);

impl Drop for NotBegun {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Relaxed); }
}

/// Their connection pays for them, and waits for its turn before it reads more of them. They do not wait themselves: what was
/// read takes memory until it is answered, and that rose by a third.
impl<F> hyper::rt::Executor<F> for Begin where F: Future<Output: Send> + Send + 'static {
    fn execute(&self, request: F) {
        let before = self.not_begun.fetch_add(1, Ordering::Relaxed);
        let waits = NotBegun(Arc::clone(&self.not_begun));
        let request = StreamEnd::new(self.unread_timeout).or_end(request);
        if before < MANY {
            let request = counted(who_pays(), request);
            tokio::spawn(async move { drop(waits); request.await });
            return;
        }
        let mut request = Box::pin(request);
        // It begins when it is asked for the second time, if the client has not given up by then. Its own task asks once more,
        // so nobody has to be woken here.
        let mut ask = || request.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending();
        if ask() && ask() { tokio::spawn(counted(who_pays(), request)); }
    }
}

#[cfg(test)]
mod tests {
    use hyper::rt::Executor as _;

    use super::*;

    /// The connections had the only processor, and none of the requests that they brought had begun.
    #[tokio::test]
    async fn only_so_many_requests_have_not_begun() {
        let (begin, begun, done) = (Begin::within(None, Duration::from_secs(60)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        for _ in 0..10 * MANY {
            let (begun, done) = (Arc::clone(&begun), Arc::clone(&done));
            begin.execute(async move {
                begun.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(20)).await;
                done.fetch_add(1, Ordering::Relaxed);
            });
        }
        assert_eq!(begun.load(Ordering::Relaxed), 9 * MANY);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!((begun.load(Ordering::Relaxed), done.load(Ordering::Relaxed)), (10 * MANY, 10 * MANY), "each of them ends");
        assert_eq!(begin.not_begun.load(Ordering::Relaxed), 0);
    }
}
