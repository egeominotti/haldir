//! One HTTP/3 request, from its stream to the router and back.

use std::future::poll_fn;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{CONNECTION, HOST, HeaderName, HeaderValue, TRANSFER_ENCODING, UPGRADE};
use axum::http::{Method, Request, Response, StatusCode, Version};
use axum::response::IntoResponse as _;
use bytes::Buf as _;
use futures_util::{FutureExt as _, StreamExt as _};
use h3::quic::SendStream as _;
use h3::server::{RequestResolver, RequestStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt as _;
use tracing::{debug, warn};

use crate::begin::Begin;
use crate::line::Line;
use crate::proxy_headers::ReceivedOverTls;
use crate::quic_activity::QuicActivity;
use crate::quic_recv::{self, OF_THE_HEAD};
use crate::quic_streams::{self, Client};
use crate::quic_window::{QuicReceiveWindow, QuicSendWindow};
use crate::request_upload::{LINGER, LINGER_PAUSE};
use crate::room::{Share, network};
use crate::state::PeerInfo;
use crate::stream_end::StreamEnd;

const H3_MAX_REQ_BODY_CHUNKS: usize = 8;
const HEADER_KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const HEADER_PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

/// As many as fit into a head over HTTP/2, and one more for the name of the site. Each takes 250 bytes of memory, however short it is.
const MOST_HEADERS: usize = 480;

/// About so much a request takes, also one of which a single byte has arrived. 700 connections had 90,000 of them.
const ONE_REQUEST: usize = 10 * 1024 + OF_THE_HEAD;
/// So many requests of a connection need no share of the room that there is for all: with ten thousand open, visitors
/// have their pages a little later.
pub(crate) const WITHOUT_SHARE: usize = 4;
/// From here on a body is taken for an upload, which wants a larger window.
const AN_UPLOAD: usize = 16 * 1024;
/// When there may be room again.
const ROOM_AGAIN: Duration = Duration::from_millis(100);

/// What stands for a request, until this is dropped.
pub(crate) enum Counted { InTheRoom { _share: Share }, OfTheConnection { _one: OwnedSemaphorePermit } }

type WholeStream = RequestStream<quic_streams::BidiStream<Bytes>, Bytes>;
type RecvStream = RequestStream<quic_recv::RecvStream, Bytes>;
type Resolver = RequestResolver<quic_streams::Connection, Bytes>;

/// What all requests of one connection share.
#[derive(Clone)]
pub(crate) struct Http3Conn {
    pub(crate) tcp_peer: IpAddr,
    pub(crate) quic: quinn::Connection,
    pub(crate) line: Line,
    pub(crate) window: Arc<QuicSendWindow>,
    pub(crate) receive: Arc<QuicReceiveWindow>,
    pub(crate) router: Router,
    pub(crate) begin: Begin,
    /// See [`WITHOUT_SHARE`].
    pub(crate) without_share: Arc<Semaphore>,
    pub(crate) header_read_timeout: Duration,
}

impl Http3Conn {
    /// Waits until the next request may take memory.
    pub(crate) async fn counted(&self) -> Arc<Counted> {
        loop {
            if let Some(share) = self.begin.requests.share(network(self.tcp_peer), ONE_REQUEST) { return Arc::new(Counted::InTheRoom { _share: share }); }
            let one = Arc::clone(&self.without_share).acquire_owned();
            if let Ok(Ok(one)) = timeout(ROOM_AGAIN, one).await { return Arc::new(Counted::OfTheConnection { _one: one }); }
        }
    }

    pub(crate) async fn handle(self, resolver: Resolver, client: Client, counted: Arc<Counted>) {
        let end = StreamEnd::new(self.begin.unread_timeout);
        // As over HTTP/2, the request ends with the wish for an answer: when somebody leaves a page, its event stream is
        // quiet, and would keep its place for ever.
        tokio::select! { biased; () = client.gave_up => {}, () = end.clone().within(self.answer(resolver, &client.too_long, end, counted)) => {} }
    }

    async fn answer(self, mut resolver: Resolver, too_long: &Notify, end: StreamEnd, counted: Arc<Counted>) {
        let mut head = poll_fn(|cx| resolver.frame_stream.poll_next(cx));
        // All of it has arrived in most cases.
        let first = match (&mut head).now_or_never() {
            Some(first) => Some(first),
            None => {
                let _wants = self.receive.wants();
                tokio::select! { first = head => Some(first), () = too_long.notified() => None, () = sleep(self.header_read_timeout) => None }
            }
        };
        let Some(first) = first else {
            // Nothing was done with it, and the client may send it again. An ordinary end would be an error of the connection.
            metrics::counter!("haldir_http3_heads_not_read_total").increment(1);
            resolver.frame_stream.reset(h3::error::Code::H3_REQUEST_REJECTED.value());
            return;
        };
        if let Ok(head) = resolver.accept_with_frame(first) {
            // Most of what a request takes: not while a single byte of its head is there.
            Box::pin(self.serve(head.resolve(), end, counted)).await;
        }
    }

    async fn serve<E>(self, head: impl Future<Output = Result<(Request<()>, WholeStream), E>>, end: StreamEnd, counted: Arc<Counted>) {
        let Ok((req_head, stream)) = head.await else { return };
        metrics::counter!("haldir_http3_requests_total").increment(1);
        let (mut send_stream, recv_stream) = stream.split();
        let peer = PeerInfo { tcp_peer: self.tcp_peer, proxy_v2_ip: None };
        let resp = if req_head.headers().len() >= MOST_HEADERS {
            // Its client may never take the answer.
            drop(req_head);
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response()
        } else {
            let Some(req) = self.request(req_head, recv_stream, peer, Arc::clone(&counted)).await else { return };
            match self.router.oneshot(req).await { Ok(resp) => resp, Err(err) => match err {} }
        };
        // Until its client has taken the answer, or all of that is on its way.
        let _counted = counted;
        let (mut parts, body) = self.begin.unsent.answer(resp, &peer, &self.line).into_parts();
        parts.version = Version::HTTP_3;
        strip_h3_forbidden_headers(&mut parts.headers);

        let (tcp_peer, window, mut activity) = (self.tcp_peer, self.window, QuicActivity::new(&self.quic, self.line));
        let send = async {
            if let Err(err) = send_stream.send_response(Response::from_parts(parts, ())).await {
                debug!(peer = %tcp_peer, error = %err, "HTTP/3 send_response failed");
                return false;
            }
            let mut data = body.into_data_stream();
            while let Some(part) = data.next().await {
                match part {
                    Ok(bytes) if !bytes.is_empty() => {
                        if send_stream.send_data(bytes).await.is_err() { return false; }
                        window.follow();
                        activity.last_sent();
                    }
                    Ok(_) => {}
                    Err(err) => { warn!(peer = %tcp_peer, error = %err, "HTTP/3 response stream error"); return false; }
                }
            }
            let _ = send_stream.finish().await;
            true
        };
        let sent = tokio::select! { biased; sent = send => sent, () = end.over() => false };
        // Dropping the stream would end it cleanly, and the cut body would pass for a whole one.
        if !sent { send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR); }
    }

    async fn request(&self, head: Request<()>, mut recv_stream: RecvStream, peer: PeerInfo, counted: Arc<Counted>) -> Option<Request<Body>> {
        let (mut parts, ()) = head.into_parts();
        parts.version = Version::HTTP_3;
        if !parts.headers.contains_key(HOST)
            && let Some(auth) = parts.uri.authority()
            && let Ok(hv) = HeaderValue::from_str(auth.as_str())
        {
            parts.headers.insert(HOST, hv);
        }
        parts.extensions.insert(peer);
        parts.extensions.insert(self.quic.clone());
        parts.extensions.insert(self.line.clone());
        parts.extensions.insert(ReceivedOverTls);

        let ends = matches!(parts.method, Method::GET | Method::HEAD);
        // If its end is still to come, who waits for that is counted: see `forward_upstream`.
        let first = if ends { recv_stream.recv_data().now_or_never() } else { None };
        let body = match first {
            Some(Ok(None)) => Body::empty(),
            Some(Ok(Some(mut first))) => {
                let first = first.copy_to_bytes(first.remaining());
                spawn_h3_body_stream(Some(first), recv_stream, (self.line.clone(), self.receive.clone()), counted)
            }
            Some(Err(_)) => return None,
            // It may have a body.
            None => spawn_h3_body_stream(None, recv_stream, (self.line.clone(), self.receive.clone()), counted),
        };
        Some(Request::from_parts(parts, body))
    }
}

fn spawn_h3_body_stream(
    first: Option<Bytes>,
    mut recv_stream: RecvStream,
    (line, window): (Line, Arc<QuicReceiveWindow>),
    counted: Arc<Counted>,
) -> Body {
    let (body_tx, body_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(H3_MAX_REQ_BODY_CHUNKS);
    tokio::spawn(async move {
        let _counted = counted;
        let mut arrived = first.as_ref().map_or(0, Bytes::len);
        let mut wanted = match first { Some(bytes) => body_tx.send(Ok(bytes)).await.is_ok(), None => true };
        while wanted {
            // Without this, a client that never ends its requests would keep each of them after the answer.
            let wants = window.wants();
            let part = tokio::select! { biased; part = recv_stream.recv_data() => part, () = body_tx.closed() => break };
            match part {
                Ok(Some(mut chunk)) => {
                    wants.got_some();
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    line.moved(bytes.len());
                    arrived += bytes.len();
                    if arrived >= AN_UPLOAD { window.upload(); }
                    wanted = body_tx.send(Ok(bytes)).await.is_ok();
                }
                Ok(None) => {
                    drop(body_tx);
                    // Or the client hears that nobody wants its trailers, or the end of the stream if that comes later.
                    let _ = timeout(LINGER_PAUSE, recv_stream.recv_trailers()).await;
                    return;
                }
                Err(err) => { let _ = body_tx.send(Err(std::io::Error::other(err.to_string()))).await; return; }
            }
        }
        // Answered before the end. Chromium shows the answer only when it has sent everything.
        let rest = async { while let Ok(Ok(Some(_))) = timeout(LINGER_PAUSE, recv_stream.recv_data()).await {} };
        let _ = timeout(LINGER, rest).await;
        recv_stream.stop_sending(h3::error::Code::H3_NO_ERROR);
    });
    Body::from_stream(ReceiverStream::new(body_rx))
}

fn strip_h3_forbidden_headers(headers: &mut axum::http::HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
    headers.remove(&HEADER_KEEP_ALIVE);
    headers.remove(&HEADER_PROXY_CONNECTION);
}
