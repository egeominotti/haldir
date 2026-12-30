//! Ends one answer over HTTP/2 or HTTP/3 whose client does not take it. The body of the answer cannot do that: what it gave
//! last waits in the library that sends it, and nobody asks for more before the client has made room.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::sleep;

use crate::ending::Ending;
use crate::http_conn::OpenRequest;
use crate::line::{Line, now_ms};
use crate::places::{Place, since};

/// See [`end_soon`].
const FOR_THE_REST: Duration = Duration::from_secs(10);
/// However much its connection carries, the last part of an answer has to be gone after so many times what a client has that
/// takes nothing.
const AT_MOST_TIMES: u32 = 10;

tokio::task_local! { static THIS: StreamEnd; }

#[derive(Clone)]
pub(crate) struct StreamEnd(Arc<State>);

struct State {
    ending: Ending,
    /// So long the client may leave an answer alone.
    unread_timeout: Duration,
    /// The line of its connection, once the last part of the answer is on its way.
    last_part: OnceLock<Line>,
    /// If it is one of the app.
    place: OnceLock<Arc<Place>>,
    /// Keeps its connection from counting as unused when the permit is free again and the last part still on its way.
    open: OnceLock<OpenRequest>,
    done: Notify,
}

/// Tells [`end_soon`] that the request is done, also if its connection is gone.
struct Done(StreamEnd);

impl Drop for Done {
    fn drop(&mut self) { self.0.0.done.notify_one(); }
}

impl StreamEnd {
    pub(crate) fn new(unread_timeout: Duration) -> Self {
        Self(Arc::new(State { ending: Ending::default(), unread_timeout, last_part: OnceLock::new(), place: OnceLock::new(), open: OnceLock::new(), done: Notify::new() }))
    }

    /// Of the request that the current task is for. Over HTTP/1.1 there is none, and the connection ends instead.
    pub(crate) fn of_this_request() -> Option<Self> { THIS.try_with(Clone::clone).ok() }

    pub(crate) fn end(&self) { self.0.ending.end(); }

    /// The answer is one of the app: `place` has its permit, and `open` belongs to its connection.
    pub(crate) fn belongs_to(&self, place: Arc<Place>, open: Option<OpenRequest>) {
        let _ = self.0.place.set(place);
        if let Some(open) = open { let _ = self.0.open.set(open); }
    }

    pub(crate) fn place(&self) -> Option<&Arc<Place>> { self.0.place.get() }

    /// The rest of the answer only has to be sent. It ends if `line` carries nothing for too long: on a slow one, a hundred
    /// pictures take their time, and each waits for the others.
    pub(crate) fn last_part_is_on(&self, line: &Line) { let _ = self.0.last_part.set(line.clone()); }

    /// Completes when the answer has to end.
    pub(crate) async fn over(&self) {
        let (mut ending, mut stands) = (pin!(self.0.ending.wait()), None);
        poll_fn(|cx| {
            if ending.as_mut().poll(cx).is_ready() { return Poll::Ready(()); }
            // Who hands over the last part is polled just before this.
            let Some(line) = self.0.last_part.get() else { return Poll::Pending };
            stands.get_or_insert_with(|| Box::pin(stands_still(line, self.0.unread_timeout))).as_mut().poll(cx)
        }).await;
    }

    /// Runs what belongs to one request.
    pub(crate) async fn within<F: Future>(self, request: F) -> F::Output {
        let _done = Done(self.clone());
        THIS.scope(self, request).await
    }

    /// The same until the answer has to end. That drops it, and the client hears of an error.
    pub(crate) async fn or_end(self, request: impl Future) {
        tokio::select! { biased; _ = self.clone().within(request) => {} () = self.over() => {} }
    }
}

async fn stands_still(line: &Line, timeout: Duration) {
    let began = now_ms();
    loop {
        let now = now_ms();
        let left = timeout.saturating_sub(since(line.last_moved().max(began), now));
        let left = left.min(timeout.saturating_mul(AT_MOST_TIMES).saturating_sub(since(began, now)));
        if left.is_zero() { return; }
        sleep(left).await;
    }
}

/// For who has given the last part of the answer to a request with this `end`: completes when its client has all of it, and
/// ends it if that takes too long.
pub(crate) async fn end_soon(end: Option<StreamEnd>) {
    let Some(end) = end else { return };
    tokio::select! { () = end.0.done.notified() => {} () = sleep(FOR_THE_REST.min(end.0.unread_timeout)) => end.end() }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::time::Instant;

    use tokio::time::timeout;

    use crate::line::PROGRESS;

    use super::*;

    const SOON: Duration = Duration::from_millis(50);

    fn this() -> StreamEnd { StreamEnd::of_this_request().expect("within a request") }

    #[tokio::test]
    async fn an_answer_ends_when_it_is_told_to_or_its_last_part_stands_still() {
        assert!(StreamEnd::of_this_request().is_none(), "only within a request");
        let told = async { this().end(); pending::<()>().await };
        assert!(timeout(SOON, StreamEnd::new(Duration::MAX).or_end(told)).await.is_ok());

        let of_the_app = StreamEnd::new(SOON).or_end(pending::<()>());
        assert!(timeout(4 * SOON, of_the_app).await.is_err(), "more is to come from the app");
        // A line that carries much for `busy`, and one that never stops.
        for (busy, longest) in [(Duration::ZERO, SOON), (4 * SOON, 5 * SOON), (Duration::MAX, 10 * SOON)] {
            let (line, began) = (Line::default(), Instant::now());
            let last = async { this().last_part_is_on(&line); pending::<()>().await };
            let carries = async { while began.elapsed() < busy { line.moved(PROGRESS); sleep(SOON / 10).await; } pending::<()>().await };
            tokio::select! { () = StreamEnd::new(SOON).or_end(last) => {} () = carries => {} }
            // It may have carried for the last time one step before `busy` was over, and clocks count whole milliseconds.
            let took = began.elapsed() + SOON / 10 + Duration::from_millis(3);
            assert!((longest..longest + 8 * SOON).contains(&took), "{busy:?}: {took:?}");
        }
    }

    #[tokio::test]
    async fn the_rest_of_an_answer_has_some_time_and_who_waits_for_it_hears_when_it_is_done() {
        end_soon(None).await;
        let stuck = StreamEnd::new(SOON);
        let (rest, request) = (end_soon(Some(stuck.clone())), stuck.or_end(pending::<()>()));
        assert!(timeout(20 * SOON, async { tokio::join!(rest, request) }).await.is_ok());

        let taken = StreamEnd::new(Duration::from_secs(60));
        taken.clone().or_end(ready(())).await;
        assert!(timeout(SOON, end_soon(Some(taken))).await.is_ok(), "the request is done");
        let gone = StreamEnd::new(Duration::from_secs(60));
        let mut request = Box::pin(gone.clone().or_end(pending::<()>()));
        assert!(timeout(SOON, request.as_mut()).await.is_err());
        drop(request);
        assert!(timeout(SOON, end_soon(Some(gone))).await.is_ok(), "its connection is gone");
    }
}
