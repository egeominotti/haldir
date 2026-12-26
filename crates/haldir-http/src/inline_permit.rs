//! The slots of `http.inline_proxy_permits`: how many of them one client may hold, and how a
//! response that nobody reads gives its slot back.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode, Version};
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use haldir_core::{HaldirConfig, ipv6_prefix_cidr_for_ip};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::http_guards::{PerIpConnGuard, PerIpConnLimiter};

/// One client may hold at most this fraction of the slots.
const CLIENT_SHARE_DIVISOR: usize = 4;
/// Watched bodies are handed on in parts of one default HTTP/2 frame, so that each of many slow
/// streams on one connection still shows progress.
const MAX_PART_BYTES: usize = 16 * 1024;
/// How often a QUIC connection is looked at within one unread timeout.
const QUIC_CHECKS_PER_TIMEOUT: u32 = 8;

#[derive(Clone)]
pub(crate) struct InlineBulkhead {
    slots: Arc<Semaphore>,
    client_share: usize,
    held_per_client: PerIpConnLimiter,
    unread_timeout: Duration,
}

impl InlineBulkhead {
    pub(crate) fn new(permits: usize, unread_timeout: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(permits)),
            client_share: (permits / CLIENT_SHARE_DIVISOR).max(1),
            held_per_client: PerIpConnLimiter::new(),
            unread_timeout,
        }
    }

    pub(crate) fn unread_timeout(&self) -> Duration { self.unread_timeout }

    /// Takes a slot for a request of `client_ip`, or answers `503` if there is none left or the
    /// client holds its share. Allowlisted clients have no share; an IPv6 client is its prefix
    /// where bans are per prefix.
    pub(crate) fn try_acquire(
        &self, policy: &HaldirConfig, client_ip: IpAddr, req: &Request<Body>,
    ) -> Result<InlinePermit, Response> {
        let share = if policy.is_allowlisted(client_ip) {
            None
        } else {
            let client = ipv6_prefix_cidr_for_ip(client_ip, policy.enforce.ipv6_prefix_ban_len)
                .map_or(client_ip, |net| net.network());
            let Some(share) = self.held_per_client.try_acquire(client, self.client_share) else {
                metrics::counter!("haldir_inline_shed_per_ip_total").increment(1);
                return Err(shed());
            };
            Some(share)
        };
        let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() else { return Err(shed()) };
        // HTTP/2 and HTTP/3 clients can leave one stream unread while their connection goes on. For
        // HTTP/1.1 and WebSocket it is the connection that stops: see `PrefixedIo`.
        let watched = matches!(req.version(), Version::HTTP_2 | Version::HTTP_3);
        let watch = watched.then(|| Watch {
            timeout: self.unread_timeout,
            quic: req.extensions().get::<quinn::Connection>().map(QuicActivity::new),
        });
        Ok(InlinePermit { _slot: slot, _share: share, watch })
    }
}

fn shed() -> Response {
    metrics::counter!("haldir_inline_shed_total").increment(1);
    (StatusCode::SERVICE_UNAVAILABLE, "inline proxy busy").into_response()
}

/// Counts a response or tunnel ended because its client took nothing of it for too long.
pub(crate) fn count_unread_closed() {
    metrics::counter!("haldir_inline_unread_closed_total").increment(1);
}

/// One slot of `http.inline_proxy_permits`, and the share of the client it counts towards.
pub(crate) struct InlinePermit {
    _slot: OwnedSemaphorePermit,
    _share: Option<PerIpConnGuard>,
    watch: Option<Watch>,
}

struct Watch { timeout: Duration, quic: Option<QuicActivity> }

/// When an HTTP/3 connection last sent response data. QUIC takes megabytes for one stream at once and
/// gives room that comes free to any of its streams. So on a slow line one stream can stand still for
/// minutes, although the client reads all it is sent.
struct QuicActivity { conn: quinn::Connection, frames: u64, last_sent: Instant }

impl QuicActivity {
    fn new(conn: &quinn::Connection) -> Self {
        Self { conn: conn.clone(), frames: conn.stats().frame_tx.stream, last_sent: Instant::now() }
    }

    fn last_sent(&mut self) -> Instant {
        let frames = self.conn.stats().frame_tx.stream;
        if frames != self.frames {
            self.frames = frames;
            self.last_sent = Instant::now();
        }
        self.last_sent
    }
}

/// Streams an upstream body while holding `permit`.
pub(crate) fn permit_bound_body<S>(stream: S, mut permit: InlinePermit) -> Body
where
    S: Stream<Item = io::Result<Bytes>> + Send + 'static,
{
    let (stream, watch) = (Box::pin(stream), permit.watch.take());
    let Some(watch) = watch else {
        return Body::from_stream(PermitBoundStream { stream, _permit: permit });
    };
    let held = Arc::new(Mutex::new(Some(Held {
        stream, _permit: permit, rest: Bytes::new(), unread_since: Some(Instant::now()),
    })));
    let watchdog = tokio::spawn(end_unread(Arc::downgrade(&held), watch)).abort_handle();
    Body::from_stream(WatchedStream { held, ended: false, watchdog })
}

struct PermitBoundStream<S> { stream: Pin<Box<S>>, _permit: InlinePermit }

impl<S: Stream> Stream for PermitBoundStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.stream.as_mut().poll_next(cx)
    }
}

struct Held<S> {
    stream: Pin<Box<S>>,
    _permit: InlinePermit,
    /// What is left of the last chunk.
    rest: Bytes,
    /// Set from when a part is handed over until the transport comes back for the next one. `None`
    /// while the upstream is awaited, which may take for ever.
    unread_since: Option<Instant>,
}

/// A body that [`end_unread`] can take the permit and the upstream connection away from: a stalled
/// transport does not poll it, so it cannot give up by itself.
struct WatchedStream<S> { held: Arc<Mutex<Option<Held<S>>>>, ended: bool, watchdog: AbortHandle }

async fn end_unread<S>(held: Weak<Mutex<Option<Held<S>>>>, Watch { timeout, mut quic }: Watch) {
    let longest_wait = if quic.is_some() { timeout / QUIC_CHECKS_PER_TIMEOUT } else { timeout };
    let mut wait = longest_wait;
    loop {
        tokio::time::sleep(wait).await;
        let last_sent = quic.as_mut().map(QuicActivity::last_sent);
        let Some(held) = held.upgrade() else { return };
        let mut guard = held.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(body) = guard.as_ref() else { return };
        let unread = body.unread_since.map_or(Duration::ZERO, |since| {
            last_sent.map_or(since, |sent| sent.max(since)).elapsed()
        });
        wait = timeout.saturating_sub(unread).min(longest_wait);
        if wait.is_zero() {
            let unread_body = guard.take();
            drop(guard);
            drop(unread_body);
            count_unread_closed();
            return;
        }
    }
}

impl<S> Drop for WatchedStream<S> {
    fn drop(&mut self) { self.watchdog.abort(); }
}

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
        if body.rest.is_empty() {
            match body.stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => body.rest = chunk,
                Poll::Ready(end) => {
                    *guard = None;
                    self.ended = true;
                    return Poll::Ready(end);
                }
            }
        }
        body.unread_since = Some(Instant::now());
        let len = body.rest.len().min(MAX_PART_BYTES);
        Poll::Ready(Some(Ok(body.rest.split_to(len))))
    }
}
