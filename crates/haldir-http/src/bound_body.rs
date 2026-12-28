//! The body of the app's answer while it holds its permit, and how one that nobody reads gives it back.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use futures_util::Stream;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::http_conn::OpenRequest;
use crate::inline_permit::{InlinePermit, count_unread_closed};
use crate::line::SOME_PROGRESS;
use crate::places::{Ending, Place};
use crate::quic_activity::QuicActivity;
use crate::stream_end::StreamEnd;

/// Watched bodies are handed on in parts of one default HTTP/2 frame, so that each of many slow
/// streams on one connection still shows progress.
const MAX_PART_BYTES: usize = 16 * 1024;
/// The same behind a proxy, whose connection says nothing about one client: there only a part that is gone shows that it
/// takes something, and with larger ones a client that gets 10 KiB a second would pass for one that stands still.
const BEHIND_A_PROXY: usize = SOME_PROGRESS;
/// QUIC says itself what it has sent. Sixteen downloads at once were a third slower with parts of 16 KiB.
const OVER_QUIC: usize = 64 * 1024;
/// How often a QUIC connection is looked at.
const QUIC_CHECK: Duration = Duration::from_millis(200);

/// How long the client may leave the answer alone.
pub(crate) struct Watch { pub(crate) timeout: Duration, pub(crate) quic: Option<QuicActivity> }

/// Streams the body of the app's answer with these `headers` while holding `permit`.
pub(crate) fn permit_bound_body<S>(stream: S, headers: &HeaderMap, mut permit: InlinePermit) -> Body
where
    S: Stream<Item = io::Result<Bytes>> + Send + 'static,
{
    permit.place.answer_begins(false);
    if headers.get(CONTENT_TYPE).is_some_and(|kind| kind.as_bytes().starts_with(b"text/event-stream")) { permit.stays_open(); }
    let (stream, watch, ending) = (Box::pin(stream), permit.watch.take(), permit.place.ending().clone());
    let Some(watch) = watch else {
        permit.place.line().begin_answer();
        let without_length = permit.open.as_ref().filter(|_| !headers.contains_key(CONTENT_LENGTH)).map(OpenRequest::seat);
        return Body::from_stream(PermitBoundStream { stream, given: 0, permit, without_length });
    };
    let end = StreamEnd::of_this_request();
    if let Some(end) = &end { end.belongs_to(permit.place.place(), permit.open.clone()); }
    let longest = if watch.quic.is_some() { OVER_QUIC } else if permit.place.line().is_counted() { MAX_PART_BYTES } else { BEHIND_A_PROXY };
    let held = Arc::new(Mutex::new(Some(Held {
        stream: Some(stream), permit, rest: Bytes::new(), longest, given: 0, unread_since: Some(Instant::now()), reader: None,
    })));
    let watchdog = tokio::spawn(end_unread(Arc::downgrade(&held), watch, ending, end)).abort_handle();
    Body::from_stream(WatchedStream { held, ended: false, watchdog })
}

/// `given` is the length of the last part: the client has taken it once the next one is asked for. `without_length` is
/// the seat of its connection if the answer has none.
struct PermitBoundStream<S> { stream: Pin<Box<S>>, given: usize, permit: InlinePermit, without_length: Option<Arc<Place>> }

impl<S: Stream<Item = io::Result<Bytes>>> Stream for PermitBoundStream<S> {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        ready!(this.permit.place.line().poll_room(cx));
        this.permit.place.client_moved(std::mem::take(&mut this.given));
        let part = this.stream.as_mut().poll_next(cx);
        match &part {
            Poll::Ready(Some(Ok(part))) => {
                this.given = part.len();
                this.permit.place.line().answer(part.len());
                this.permit.place.wait_for_client();
            }
            _ => this.permit.place.client_is_done(),
        }
        if let Some(seat) = &this.without_length { seat.answer.is_unfinished(!matches!(part, Poll::Ready(None))); }
        part
    }
}

struct Held<S> {
    /// Nothing after its end.
    stream: Option<Pin<Box<S>>>,
    permit: InlinePermit,
    /// What is left of the last chunk.
    rest: Bytes,
    /// Of a part.
    longest: usize,
    given: usize,
    /// Set from when a part is handed over until the transport comes back for the next one. `None`
    /// while the upstream is awaited, which may take for ever.
    unread_since: Option<Instant>,
    /// Who waits for the upstream. A connection does not find out by itself that the body was taken away.
    reader: Option<Waker>,
}

/// A body that [`end_unread`] can take the permit and the upstream connection away from: a stalled
/// transport does not poll it, so it cannot give up by itself.
struct WatchedStream<S> { held: Arc<Mutex<Option<Held<S>>>>, ended: bool, watchdog: AbortHandle }

async fn end_unread<S>(held: Weak<Mutex<Option<Held<S>>>>, Watch { timeout, mut quic }: Watch, ending: Ending, stream: Option<StreamEnd>) {
    let longest_wait = if quic.is_some() { QUIC_CHECK.min(timeout) } else { timeout };
    let mut wait = longest_wait;
    loop {
        let reclaimed = tokio::select! { () = tokio::time::sleep(wait) => false, () = ending.wait() => true };
        let last_sent = quic.as_mut().map(QuicActivity::last_sent);
        let Some(held) = held.upgrade() else { return };
        let mut guard = held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(body) = guard.as_ref() else { return };
        let unread = body.unread_since.map_or(Duration::ZERO, |since| {
            last_sent.map_or(since, |sent| sent.max(since)).elapsed()
        });
        wait = timeout.saturating_sub(unread).min(longest_wait);
        if wait.is_zero() || reclaimed {
            let mut unread_body = guard.take();
            drop(guard);
            let reader = unread_body.as_mut().and_then(|body| body.reader.take());
            drop(unread_body);
            if let Some(reader) = reader { reader.wake(); }
            // What was handed over waits for the client, and nobody asks this body any more.
            if let Some(stream) = stream { stream.end(); }
            if !reclaimed { count_unread_closed(); }
            return;
        }
    }
}

impl<S> Drop for WatchedStream<S> { fn drop(&mut self) { self.watchdog.abort(); } }

impl<S: Stream<Item = io::Result<Bytes>>> Stream for WatchedStream<S> {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended { return Poll::Ready(None); }
        let held = Arc::clone(&self.held);
        let mut guard = held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(body) = guard.as_mut() else {
            // Ending here without an error would make the cut response look complete.
            self.ended = true;
            return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into())));
        };
        body.unread_since = None;
        body.permit.place.client_moved(std::mem::take(&mut body.given));
        if body.rest.is_empty() {
            match body.stream.as_mut().map_or(Poll::Ready(None), |stream| stream.as_mut().poll_next(cx)) {
                Poll::Pending => {
                    body.reader = Some(cx.waker().clone());
                    body.permit.place.client_is_done();
                    return Poll::Pending;
                }
                Poll::Ready(Some(Ok(chunk))) => body.rest = chunk,
                // The app is done, and the client perhaps not. `Unsent` drops this body once nobody needs the permit any more,
                // and sees to it that the last part does not wait for ever.
                Poll::Ready(None) => {
                    body.stream = None;
                    body.permit.place.wait_for_client();
                    self.ended = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(error) => { (*guard, self.ended) = (None, true); return Poll::Ready(error); }
            }
        }
        body.unread_since = Some(Instant::now());
        body.permit.place.wait_for_client();
        let len = body.rest.len().min(body.longest);
        body.given = len;
        Poll::Ready(Some(Ok(body.rest.split_to(len))))
    }
}
