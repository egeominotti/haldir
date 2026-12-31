//! Serves HTTP on one accepted connection, and ends it when it is idle or Haldir stops.

use std::cell::RefCell;
use std::convert::Infallible;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::http::Version;
use axum::routing::future::RouteFuture;
use futures_util::future::{Either, Ready, ready};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::conn::auto as hyper_auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::time::Instant;
use tower::Service as _;
use tracing::debug;

use crate::begin::{Begin, in_turns};
use crate::buffers::{HTTP1_BUFFER, HTTP2_UNSENT_PER_STREAM};
use crate::conn::AcceptOptions;
use crate::http_guards::PerIpConnGuard;
use crate::invented::keep_from_caches;
use crate::line::Line;
use crate::places::{Ending, Place, Taken};
use crate::proxy_headers::ReceivedOverTls;
use crate::state::PeerInfo;
use crate::unsent::UnsentRoom;

/// Connection permits kept alive across HTTP/1.1 protocol upgrades (e.g. WebSocket)
/// until both the HTTP connection and any upgraded tunnel have ended.
pub(crate) struct ConnGuards {
    seat_permit: Mutex<Option<OwnedSemaphorePermit>>,
    _per_ip_guard: Option<PerIpConnGuard>,
    pv2_ip_guard: OnceLock<PerIpConnGuard>,
    _drain: mpsc::Sender<()>,
}

impl ConnGuards {
    pub(crate) fn new(seat_permit: OwnedSemaphorePermit, per_ip_guard: Option<PerIpConnGuard>, drain: mpsc::Sender<()>) -> Self {
        Self { seat_permit: Mutex::new(Some(seat_permit)), _per_ip_guard: per_ip_guard, pv2_ip_guard: OnceLock::new(), _drain: drain }
    }

    pub(crate) fn set_pv2_guard(&self, guard: PerIpConnGuard) { let _ = self.pv2_ip_guard.set(guard); }

    pub(crate) fn release_seat_permit(&self) {
        let permit = self.seat_permit.lock().unwrap_or_else(PoisonError::into_inner).take();
        drop(permit);
    }
}

/// Whether requests are open on a connection, and since when there are none.
#[derive(Clone)]
struct ConnUse(Arc<ConnState>);

struct ConnState { usage: Mutex<Use>, _guards: Arc<ConnGuards>, shutdown_rx: watch::Receiver<bool> }

struct Use { open: usize, unused_since: Instant, seat: Taken }

impl ConnUse {
    fn new(seat: Taken, guards: Arc<ConnGuards>, shutdown_rx: watch::Receiver<bool>) -> Self {
        Self(Arc::new(ConnState { usage: Mutex::new(Use { open: 0, unused_since: Instant::now(), seat }), _guards: guards, shutdown_rx }))
    }

    fn lock(&self) -> MutexGuard<'_, Use> { self.0.usage.lock().unwrap_or_else(PoisonError::into_inner) }

    fn open(&self) -> OpenRequest {
        let mut conn = self.lock();
        conn.open += 1;
        conn.seat.client_is_done();
        drop(conn);
        OpenRequest(self.clone())
    }

    /// Completes once no request has been open for `limit`.
    async fn unused_for(self, limit: Duration) {
        loop {
            let left = {
                let conn = self.lock();
                if conn.open > 0 { limit } else { limit.saturating_sub(conn.unused_since.elapsed()) }
            };
            if left.is_zero() { return; }
            tokio::time::sleep(left).await;
        }
    }
}

/// Belongs to a request until it is answered, and to a proxied response until it is sent.
pub(crate) struct OpenRequest(ConnUse);

impl OpenRequest {
    /// The seat of its connection.
    pub(crate) fn seat(&self) -> Arc<Place> { self.0.lock().seat.place() }

    /// Shutdown signal of its listener.
    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<bool> { self.0.0.shutdown_rx.clone() }
}

impl Clone for OpenRequest {
    fn clone(&self) -> Self { self.0.open() }
}

impl Drop for OpenRequest {
    fn drop(&mut self) {
        let mut conn = self.0.lock();
        conn.open = conn.open.saturating_sub(1);
        conn.unused_since = Instant::now();
        if conn.open == 0 { conn.seat.wait_for_client(); }
    }
}

/// The answer of the router.
struct Answer {
    answer: RouteFuture<Infallible>,
    /// Over HTTP/2, where the client may leave it alone.
    unsent: Option<(UnsentRoom, PeerInfo, Line)>,
    may_begin: bool,
}

impl Future for Answer {
    type Output = Result<axum::response::Response, h2::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // `hyper` looks whether the client has given up only when it has asked for the answer once. It often has at once, and
        // each such request would open a connection to the app for nothing.
        if !std::mem::replace(&mut self.may_begin, true) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let answer = std::task::ready!(Pin::new(&mut self.answer).poll(cx)).unwrap_or_else(|never| match never {});
        let answer = keep_from_caches(answer);
        Poll::Ready(Ok(match &self.unsent { Some((room, peer, line)) => room.answer(answer, peer, line), None => answer }))
    }
}

struct PeerInjectService {
    unsent: UnsentRoom,
    router: RefCell<Router>,
    fallback: Router,
    peer_info: PeerInfo,
    tls: bool,
    conn_use: ConnUse,
    ending: Ending,
    leaving: Ending,
    line: Line,
}

impl hyper::service::Service<hyper::Request<Incoming>> for PeerInjectService {
    type Response = axum::response::Response;
    type Error = h2::Error;
    type Future = Either<Answer, Ready<Result<Self::Response, h2::Error>>>;

    #[inline]
    fn call(&self, mut req: hyper::Request<Incoming>) -> Self::Future {
        req.extensions_mut().insert(self.peer_info);
        if self.tls {
            req.extensions_mut().insert(ReceivedOverTls);
        }
        req.extensions_mut().insert(self.conn_use.open());
        req.extensions_mut().insert(self.line.clone());
        let http2 = req.version() == Version::HTTP_2;
        if http2 {
            // The client could not know it yet. A browser sends this one again if it hears that nothing was done with it.
            if self.leaving.is_set() { return Either::Right(ready(Err(h2::Reason::REFUSED_STREAM.into()))); }
        } else {
            // On HTTP/1 there is no way to end a request but with its connection.
            req.extensions_mut().insert(self.ending.clone());
        }
        let answer = if let Ok(mut app) = self.router.try_borrow_mut() { app.call(req) } else { self.fallback.clone().call(req) };
        Either::Left(Answer { answer, may_begin: !http2, unsent: http2.then(|| (self.unsent.clone(), self.peer_info, self.line.clone())) })
    }
}

/// Waits until the client sends something, and leaves it there. Says whether it did. `readable` alone is no proof:
/// on Linux it completes at once for a new connection.
pub(crate) async fn says_something(stream: &TcpStream) -> bool { stream.peek(&mut [0u8; 1]).await.is_ok_and(|bytes| bytes > 0) }

/// Whoever gives up more at once, before they were begun, loses the connection.
const GIVEN_UP_AT_ONCE: usize = 20;
/// That of a proxy in `trusted_proxies` has the requests of many visitors, who would lose theirs too. One needs 25 bytes at
/// least, so no more than this fit in what is read before they are begun ([`in_turns`]).
const GIVEN_UP_BEHIND_A_PROXY: usize = 4096;

pub(crate) async fn serve_http_conn<I>(
    io: I, tls: bool, peer_info: PeerInfo, (router, begin): (Router, Begin), opts: AcceptOptions,
    (seat, guards): (Taken, Arc<ConnGuards>), mut shutdown_rx: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer = peer_info.tcp_peer;
    let given_up = if seat.client().is_some() { GIVEN_UP_AT_ONCE } else { GIVEN_UP_BEHIND_A_PROXY };
    let (ending, leaving, line) = (seat.ending().clone(), seat.leaving().clone(), seat.line().clone());
    let conn_use = ConnUse::new(seat, guards, shutdown_rx.clone());
    let svc = PeerInjectService {
        unsent: begin.unsent.clone(), fallback: router.clone(), router: RefCell::new(router), peer_info, tls,
        conn_use: conn_use.clone(), ending, leaving: leaving.clone(), line: line.clone(),
    };
    let io = TokioIo::new(io);
    let shutdown = async { tokio::select! { _ = shutdown_rx.wait_for(|stop| *stop) => {} () = leaving.wait() => {} } };

    if opts.enable_http2 {
        let mut builder = hyper_auto::Builder::new(begin);
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(opts.header_read_timeout)
            .max_buf_size(HTTP1_BUFFER)
            .keep_alive(true);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(128)
            .max_pending_accept_reset_streams(given_up)
            .max_send_buf_size(HTTP2_UNSENT_PER_STREAM)
            .initial_connection_window_size(opts.protocol_window)
            .initial_stream_window_size(opts.protocol_window)
            .keep_alive_interval(Some(Duration::from_secs(20)))
            .keep_alive_timeout(Duration::from_secs(10));
        let conn = pin!(builder.serve_connection_with_upgrades(io, svc));
        let stop = async {
            tokio::select! { () = shutdown => {} () = conn_use.unused_for(opts.idle_timeout) => {} }
        };
        if let Err(err) = finish_after(stop, &line, conn, |conn| conn.graceful_shutdown()).await {
            debug!(peer = %peer, error = %err, "HTTP/1+2 connection closed with error");
        }
    } else {
        let mut builder = http1::Builder::new();
        builder.timer(TokioTimer::new()).header_read_timeout(opts.header_read_timeout).max_buf_size(HTTP1_BUFFER).keep_alive(true);
        let conn = pin!(builder.serve_connection(io, svc).with_upgrades());
        if let Err(err) = finish_after(shutdown, &line, conn, |conn| conn.graceful_shutdown()).await {
            debug!(peer = %peer, error = %err, "HTTP/1 connection closed with error");
        }
    }
}

/// Runs `conn` to its end. When `stop` completes, `finish` asks it to take no further requests; those
/// that are open go on.
async fn finish_after<C: Future>(
    stop: impl Future<Output = ()>, line: &Line, mut conn: Pin<&mut C>, finish: impl FnOnce(Pin<&mut C>),
) -> C::Output {
    tokio::select! {
        biased;
        ended = in_turns(line, conn.as_mut()) => return ended,
        () = stop => finish(conn.as_mut()),
    }
    in_turns(line, conn).await
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn who_says_nothing_is_not_taken_for_somebody_who_begins() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut client = TcpStream::connect(listener.local_addr().expect("address")).await.expect("connect");
        let (stream, _) = listener.accept().await.expect("accept");
        let says = || tokio::time::timeout(Duration::from_millis(50), says_something(&stream));
        assert!(says().await.is_err());
        client.write_all(b"x").await.expect("write");
        assert_eq!((says().await, says().await), (Ok(true), Ok(true)));
    }

    #[tokio::test]
    async fn who_goes_without_a_word_does_not_begin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        drop(TcpStream::connect(listener.local_addr().expect("address")).await.expect("connect"));
        let (stream, _) = listener.accept().await.expect("accept");
        assert!(!says_something(&stream).await);
    }
}
