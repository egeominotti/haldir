//! What comes on a stream of an HTTP/3 connection, packed. `h3` keeps each part of a head as it came until the head is whole,
//! and with `h3-quinn` a byte in a packet of its own kept all of the packet: eight heads of one address had 250 MiB.

use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use axum::body::Bytes;
use bytes::BytesMut;
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId};
use tokio::sync::Notify;

use crate::quic_frames::{Frames, Kept};
use crate::quic_streams::{connection_error, stream_id, var_int};
use crate::quic_waiting::Ahead;
use crate::room::{Room, Share};

/// So much is read at once, at first and at most: eight of these may wait for the app. Small parts share one such block.
const BLOCK: usize = 2 * 1024;
const LARGEST_BLOCK: usize = 4 * 1024;
/// The longest head that is decoded.
pub(crate) const LONGEST_HEAD: usize = 64 * 1024;
/// Those of browsers have less than 100 bytes.
const LONGEST_SETTINGS: usize = 1024;
/// With less than this left, a block is full.
const LITTLE: usize = 256;
/// What `h3` needs for each part that it keeps.
const PART: usize = 64;
/// So much of a head is counted with its request, and the rest in steps of this.
pub(crate) const OF_THE_HEAD: usize = 8 * 1024;
const STEP: usize = 16 * 1024;

/// `h3` keeps the parts of a head, or of settings, until all of them are there. This counts them.
pub(crate) struct Keeps { frames: Frames, room: Option<(Room, IpAddr)>, size: usize, left: usize, shares: Vec<Share> }

impl Keeps {
    /// Long heads take a share of `room` for `client`.
    pub(crate) fn heads(room: Room, client: IpAddr) -> Self {
        Self { frames: Frames::of_request(), room: Some((room, client)), size: 0, left: OF_THE_HEAD, shares: Vec::new() }
    }

    pub(crate) fn settings() -> Self { Self { frames: Frames::of_one_way_stream(), room: None, size: 0, left: 0, shares: Vec::new() } }

    fn has_room_for(&mut self, part: &[u8]) -> bool {
        let Kept { whole, open } = self.frames.go_on(part);
        if whole { (self.size, self.left) = (0, OF_THE_HEAD); self.shares.clear(); }
        if open == 0 { return true; }
        self.size += open;
        let Some((room, client)) = &self.room else { return self.size <= LONGEST_SETTINGS };
        while self.left < open + PART {
            let Some(share) = room.share(*client, STEP).filter(|_| self.size <= LONGEST_HEAD) else { return false };
            self.shares.push(share);
            self.left += STEP;
        }
        self.left -= open + PART;
        self.size <= LONGEST_HEAD
    }
}

pub(crate) struct RecvStream {
    stream: quinn::RecvStream,
    id: StreamId,
    /// What was read of it before, or how it failed.
    ahead: Ahead,
    /// Not written yet.
    block: BytesMut,
    next_block: usize,
    keeps: Keeps,
    /// For a request, until its head is there: hears that there is no room for all of it.
    too_long: Option<Arc<Notify>>,
    /// A part of the head is lost, because there was no room for it. Without that part, the rest would seem to end too soon, which
    /// is an error of the whole connection.
    refused: bool,
}

impl RecvStream {
    pub(crate) fn new(stream: quinn::RecvStream, ahead: Ahead, keeps: Keeps, too_long: Option<Arc<Notify>>) -> Result<Self, ConnectionErrorIncoming> {
        Ok(Self { id: stream_id(stream.id())?, stream, ahead, block: BytesMut::new(), next_block: BLOCK, keeps, too_long, refused: false })
    }

    pub(crate) fn head_is_there(&mut self) { self.too_long = None; }

    /// The next part, or an empty one at the end.
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, StreamErrorIncoming>> {
        if let Some(err) = &self.ahead.failed { return Poll::Ready(Err(read_error(err.clone()))); }
        if self.block.len() < LITTLE { self.block = BytesMut::zeroed(self.next_block); }
        let Poll::Ready(read) = self.stream.poll_read(cx, &mut self.block) else {
            // Nobody needs an empty one meanwhile.
            if self.block.len() == self.next_block { self.block = BytesMut::new(); }
            return Poll::Pending;
        };
        let read = match read {
            Ok(read) => read,
            Err(err) => {
                self.ahead.failed = Some(err.clone());
                return Poll::Ready(Err(read_error(err)));
            }
        };
        if read == self.next_block { self.next_block = (2 * read).min(LARGEST_BLOCK); }
        Poll::Ready(Ok(self.block.split_to(read).freeze()))
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.refused { return Poll::Pending; }
        let part = if self.ahead.bytes.is_empty() { ready!(self.poll_read(cx))? } else { std::mem::take(&mut self.ahead.bytes).into() };
        if part.is_empty() { return Poll::Ready(Ok(None)); }
        if self.keeps.has_room_for(&part) { return Poll::Ready(Ok(Some(part))); }
        // Whoever awaits the head ends the stream. After a body, this ends the request, and on the control stream the connection.
        let Some(too_long) = &self.too_long else { return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated { error_code: Code::H3_EXCESSIVE_LOAD.value() })) };
        too_long.notify_one();
        self.refused = true;
        Poll::Pending
    }

    fn stop_sending(&mut self, error_code: u64) { let _ = self.stream.stop(var_int(error_code)); }

    fn recv_id(&self) -> StreamId { self.id }
}

fn read_error(err: quinn::ReadError) -> StreamErrorIncoming {
    match err {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() },
        quinn::ReadError::ConnectionLost(err) => StreamErrorIncoming::ConnectionErrorIncoming { connection_error: connection_error(err) },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use h3::quic::RecvStream as _;
    use tokio::time::timeout;

    use crate::quic_waiting::tests::connection;

    use super::*;

    /// On a busy machine all of such a head was there before its request was refused. It was read on without the part that had
    /// found no room, and seemed to end too soon. That is an error of the connection, and ended all requests on it.
    #[tokio::test]
    async fn a_head_that_is_too_long_never_seems_to_end() {
        let (ours, theirs, _endpoints) = connection().await;
        let (mut send, _answer) = theirs.open_bi().await.expect("stream");
        let len = LONGEST_HEAD + 3 * LARGEST_BLOCK;
        let head = [&[1][..], &(0x8000_0000 | u32::try_from(len).expect("length")).to_be_bytes(), &vec![0; len]].concat();
        let sending = tokio::spawn(async move { let _ = send.write_all(&head).await; let _ = send.finish(); send });
        let (_send, recv) = ours.accept_bi().await.expect("stream");
        let too_long = Arc::new(Notify::new());
        let keeps = Keeps::heads(Room::of(1 << 20), IpAddr::from([192, 0, 2, 1]));
        let mut recv = RecvStream::new(recv, Ahead::default(), keeps, Some(Arc::clone(&too_long))).expect("stream");
        let mut taken = 0;
        for _ in 0..60 {
            let Ok(part) = timeout(Duration::from_millis(20), poll_fn(|cx| recv.poll_data(cx))).await else { continue };
            taken += part.expect("no error").expect("not the end").len();
        }
        assert!(timeout(Duration::ZERO, too_long.notified()).await.is_ok() && taken <= LONGEST_HEAD, "{taken} bytes");
        sending.abort();
    }
}
