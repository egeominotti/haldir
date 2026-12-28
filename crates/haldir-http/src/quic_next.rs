//! The next request of an HTTP/3 connection. It leaves the queue once there is room to count it, and not before: until then
//! nobody reads the rest of an upload. While one was taken out first, nothing knew that it filled the window of the connection,
//! and the four uploads that Haldir had begun with stood still for ever.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use h3::quic::ConnectionErrorIncoming;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::quic_recv::OF_THE_HEAD;
use crate::quic_streams::{Opening, connection_error, poll_opening};
use crate::quic_waiting::{Stream, Waiting};
use crate::room::{Room, Share};

/// About so much a request takes, also one of which a single byte has arrived. 700 connections had 90,000 of them.
const ONE_REQUEST: usize = 10 * 1024 + OF_THE_HEAD;
/// So many requests of a connection need no share of the room that there is for all: with ten thousand open, visitors
/// have their pages a little later.
const WITHOUT_SHARE: usize = 4;
/// When there may be room again.
const ROOM_AGAIN: Duration = Duration::from_millis(100);

/// What stands for a request, until this is dropped.
pub(crate) enum Counted { InTheRoom { _share: Share }, OfTheConnection { _one: OwnedSemaphorePermit } }

#[derive(Clone)]
struct Counting { room: Room, client: IpAddr, without_share: Arc<Semaphore> }

impl Counting {
    /// Waits until the next request may take memory.
    async fn one(self) -> Arc<Counted> {
        loop {
            if let Some(share) = self.room.share(self.client, ONE_REQUEST) { return Arc::new(Counted::InTheRoom { _share: share }); }
            let one = Arc::clone(&self.without_share).acquire_owned();
            if let Ok(Ok(one)) = timeout(ROOM_AGAIN, one).await { return Arc::new(Counted::OfTheConnection { _one: one }); }
        }
    }
}

pub(crate) struct Next {
    quic: quinn::Connection,
    waiting: Waiting,
    counting: Counting,
    arrives: Opening<(quinn::SendStream, quinn::RecvStream)>,
    counted: Option<Pin<Box<dyn Future<Output = Arc<Counted>> + Send>>>,
    packs: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Next {
    /// Requests take a share of `room` for `client`.
    pub(crate) fn new(quic: quinn::Connection, waiting: Waiting, room: Room, client: IpAddr) -> Self {
        let counting = Counting { room, client, without_share: Arc::new(Semaphore::new(WITHOUT_SHARE)) };
        Self { quic, waiting, counting, arrives: None, counted: None, packs: None }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(Stream, Arc<Counted>), ConnectionErrorIncoming>> {
        loop {
            if self.waiting.is_empty() {
                let quic = &self.quic;
                let (send, recv) = ready!(poll_opening(&mut self.arrives, cx, || { let quic = quic.clone(); async move { quic.accept_bi().await } }))?;
                self.waiting.add(send, recv);
            }
            let counting = &self.counting;
            let Poll::Ready(counted) = self.counted.get_or_insert_with(|| Box::pin(counting.clone().one())).as_mut().poll(cx) else {
                // Meanwhile all that wait have room in the window of the connection.
                let waiting = &self.waiting;
                let packs = self.packs.get_or_insert_with(|| { let waiting = waiting.clone(); Box::pin(async move { waiting.pack().await }) });
                ready!(packs.as_mut().poll(cx));
                self.packs = None;
                return Poll::Ready(Err(self.quic.close_reason().map_or(ConnectionErrorIncoming::Timeout, connection_error)));
            };
            (self.counted, self.packs) = (None, None);
            // Without one, all that waited were refused.
            if let Some(next) = self.waiting.next() { return Poll::Ready(Ok((next, counted))); }
        }
    }
}
