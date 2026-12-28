//! What waits for clients that do not take it. Over HTTP/2 each client says how much of an answer may come. With one byte, a
//! page of 16 KiB was handed over as a whole, its permit was free again, and nobody could end it any more: with 128 requests
//! on each of 64 connections a single address had 128 MiB.
//!
//! So an answer ends only when the library that sends it has let go of all of it, and something stands for it until then: a share
//! of one room for the last part and for answers of Haldir itself, or without a share there the permit of the answer. With
//! HTTP/3 the library lets go once the data has room in the send window of the connection, see `quic_window.rs`.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use axum::body::{Body, Bytes, HttpBody};
use axum::http::header::CONTENT_LENGTH;
use axum::response::Response;
use futures_util::task::AtomicWaker;
use hyper::body::{Frame, SizeHint};

use crate::line::Line;
use crate::places::Place;
use crate::room::{Room, Share, network};
use crate::state::PeerInfo;
use crate::stream_end::StreamEnd;

/// About so much an answer takes that waits, besides its body.
const BESIDES: usize = 4 * 1024;
#[derive(Clone)]
pub(crate) struct UnsentRoom(Room);

impl UnsentRoom {
    pub(crate) fn within(memory_limit: Option<u64>) -> Self { Self(Room::within(memory_limit)) }

    /// For `bytes` of an answer that wait.
    fn share(&self, client: IpAddr, bytes: usize) -> Option<Share> { self.0.share(client, bytes.saturating_add(BESIDES)) }

    /// An `answer` to a request of `peer` over HTTP/2 or HTTP/3, on whose connection `line` is. One that Haldir has made itself
    /// has no permit, and without a share of the room it has no body.
    pub(crate) fn answer(&self, mut answer: Response, peer: &PeerInfo, line: &Line) -> Response {
        let (end, client) = (StreamEnd::of_this_request(), network(peer.proxy_v2_ip.unwrap_or(peer.tcp_peer)));
        let mut share = None;
        // Those of the app and of the traps do not say how long they are.
        if let Some(len) = answer.body().size_hint().exact() {
            if let Some(end) = &end { end.last_part_is_on(line); }
            if len == 0 { return answer; }
            share = self.share(client, usize::try_from(len).unwrap_or(usize::MAX));
            if share.is_none() {
                metrics::counter!("haldir_http_answers_without_body_total").increment(1);
                answer.headers_mut().remove(CONTENT_LENGTH);
                *answer.body_mut() = Body::empty();
                return answer;
            }
        }
        let (room, line) = (self.clone(), line.clone());
        answer.map(|body| Body::new(Unsent { body: Some(body), is_whole: false, handed: Arc::default(), share, room, client, line, end }))
    }
}

/// How much of an answer the library that sends it has.
#[derive(Default)]
struct Handed {
    bytes: AtomicUsize,
    sent: AtomicWaker,
    /// Hears how much the client takes, if the answer still has its permit.
    place: OnceLock<Arc<Place>>,
}

impl Handed {
    fn left(&self) -> usize { self.bytes.load(Ordering::Acquire) }

    fn poll_sent(&self, cx: &Context<'_>) -> Poll<()> {
        if self.left() == 0 { return Poll::Ready(()); }
        self.sent.register(cx.waker());
        if self.left() == 0 { Poll::Ready(()) } else { Poll::Pending }
    }
}

/// A part of an answer until the library has let go of it.
struct Part { bytes: Bytes, handed: Arc<Handed> }

impl AsRef<[u8]> for Part {
    fn as_ref(&self) -> &[u8] { &self.bytes }
}

impl Drop for Part {
    fn drop(&mut self) {
        let len = self.bytes.len();
        let is_all = self.handed.bytes.fetch_sub(len, Ordering::AcqRel) == len;
        if let Some(place) = self.handed.place.get() {
            place.client_moved(len);
            if !is_all { place.wait_for_client(); }
        }
        if is_all { self.handed.sent.wake(); }
    }
}

struct Unsent {
    /// Holds the permit, if there is one.
    body: Option<Body>,
    /// The body has given all it had.
    is_whole: bool,
    handed: Arc<Handed>,
    share: Option<Share>,
    room: UnsentRoom,
    client: IpAddr,
    line: Line,
    end: Option<StreamEnd>,
}

impl Unsent {
    /// Nothing more is to come, and some of it is not sent yet.
    fn wait_for_the_last_part(&mut self) {
        self.is_whole = true;
        let left = self.handed.left();
        if left == 0 { return; }
        let place = self.end.as_ref().and_then(StreamEnd::place);
        if self.share.is_none() {
            let client = place.and_then(|place| place.client()).map_or(self.client, network);
            self.share = self.room.share(client, left);
        }
        if self.share.is_some() { self.body = None; } else if let Some(place) = place { let _ = self.handed.place.set(Arc::clone(place)); }
        if let Some(end) = &self.end { end.last_part_is_on(&self.line); }
    }
}

impl HttpBody for Unsent {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if !self.is_whole && let Some(body) = &mut self.body {
            if let Some(frame) = ready!(Pin::new(body).poll_frame(cx)) {
                return Poll::Ready(Some(frame.map(|frame| frame.map_data(|bytes| {
                    if bytes.is_empty() { return bytes; }
                    self.handed.bytes.fetch_add(bytes.len(), Ordering::AcqRel);
                    Bytes::from_owner(Part { bytes, handed: Arc::clone(&self.handed) })
                }))));
            }
            self.wait_for_the_last_part();
        }
        ready!(self.handed.poll_sent(cx));
        (self.body, self.share) = (None, None);
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool { (self.is_whole || self.body.as_ref().is_none_or(Body::is_end_stream)) && self.handed.left() == 0 }

    fn size_hint(&self) -> SizeHint { self.body.as_ref().map_or_else(|| SizeHint::with_exact(0), Body::size_hint) }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::task::Waker;

    use axum::response::IntoResponse as _;
    use futures_util::StreamExt as _;

    use super::*;
    use crate::places::{Ending, Places};

    fn peer(n: u8) -> PeerInfo { PeerInfo { tcp_peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)), proxy_v2_ip: None } }

    fn next(body: &mut Body) -> Poll<Option<Bytes>> {
        let frame = Pin::new(body).poll_frame(&mut Context::from_waker(Waker::noop()));
        frame.map(|frame| frame.map(|frame| frame.expect("frame").into_data().expect("data")))
    }

    #[test]
    fn an_own_answer_has_its_share_and_does_not_end_until_the_last_byte_is_sent() {
        let room = UnsentRoom(Room::of(1 << 20));
        let mut body = room.answer("0123456789".into_response(), &peer(1), &Line::default()).into_body();
        assert_eq!((body.size_hint().exact(), body.is_end_stream()), (Some(10), false));
        let Poll::Ready(Some(all)) = next(&mut body) else { panic!("no body") };
        assert_eq!(&all[..], b"0123456789");
        let last = all.slice(9..);
        drop(all);
        assert!(next(&mut body).is_pending() && !body.is_end_stream());
        assert_eq!(room.0.used(), (BESIDES + 10, 1));
        drop(last);
        assert_eq!((next(&mut body), body.is_end_stream()), (Poll::Ready(None), true));
        drop(body);
        assert_eq!(room.0.used(), (0, 0));
        assert!(room.answer("".into_response(), &peer(1), &Line::default()).body().is_end_stream());
    }

    /// Whoever holds the permit goes with the body.
    #[test]
    fn the_end_of_an_answer_of_the_app_has_a_share_or_keeps_the_permit() {
        for has_room in [true, false] {
            let (room, permit) = (UnsentRoom(Room::of(if has_room { 1 << 20 } else { 1 })), Arc::new(()));
            let other = room.share(network(peer(2).tcp_peer), 1);
            let held = Arc::clone(&permit);
            let page = futures_util::stream::iter(["one", "two"]).map(move |part| { let _ = &held; Ok::<_, std::io::Error>(Bytes::from(part)) });
            let mut body = room.answer(Response::new(Body::from_stream(page)), &peer(1), &Line::default()).into_body();
            let (one, two) = (next(&mut body), next(&mut body));
            assert_eq!((&one, &two), (&Poll::Ready(Some(Bytes::from("one"))), &Poll::Ready(Some(Bytes::from("two")))));
            assert_eq!(Arc::strong_count(&permit), 2);
            drop(one);
            assert!(next(&mut body).is_pending() && !body.is_end_stream());
            assert_eq!((Arc::strong_count(&permit), room.0.used().1), if has_room { (1, 2) } else { (2, 1) });
            drop(two);
            assert_eq!((next(&mut body), body.is_end_stream()), (Poll::Ready(None), true));
            assert_eq!((Arc::strong_count(&permit), room.0.used().1), (1, 1));
            drop(other);
        }
    }

    /// It goes on for as long as something is left: with 16 KiB taken, a client had done its part, and could keep the permit.
    #[tokio::test]
    async fn who_takes_only_the_beginning_of_the_last_part_keeps_haldir_waiting() {
        let (room, places) = (UnsentRoom(Room::of(1)), Places::default());
        let (place, _all_of_it) = (places.take(Some(peer(1).tcp_peer), Ending::default()), room.share(peer(2).tcp_peer, 1));
        let page = futures_util::stream::iter([20, 10]).map(|kib| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; kib << 10])));
        let end = StreamEnd::new(std::time::Duration::from_secs(20));
        end.belongs_to(place.place(), None);
        let mut body = end.within(async { room.answer(Response::new(Body::from_stream(page)), &peer(1), &Line::default()).into_body() }).await;
        let (one, two) = (next(&mut body), next(&mut body));
        place.wait_for_client();
        assert!(next(&mut body).is_pending());
        drop(one);
        assert!(place.waited().is_some());
        drop(two);
        assert_eq!(next(&mut body), Poll::Ready(None));
    }

    #[test]
    fn an_own_answer_without_a_share_has_no_body() {
        let room = UnsentRoom(Room::of(8 * BESIDES));
        let answer = || room.answer(([(CONTENT_LENGTH, BESIDES)], "x".repeat(BESIDES)).into_response(), &peer(1), &Line::default());
        let (one, two) = (answer(), answer());
        assert_eq!((one.body().size_hint().exact(), one.headers().contains_key(CONTENT_LENGTH)), (Some(BESIDES as u64), true));
        assert_eq!((two.status().as_u16(), two.body().size_hint().exact(), two.headers().contains_key(CONTENT_LENGTH)), (200, Some(0), false));
        drop((one, two));
        assert!(!answer().body().is_end_stream());
    }
}
