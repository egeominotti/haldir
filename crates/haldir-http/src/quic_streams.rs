//! The streams of a QUIC connection, as `h3` wants them. With those of `h3-quinn`, a request did not notice that its client
//! no longer wanted the answer, and heads could take hundreds of MB: see [`crate::quic_recv`] and [`crate::quic_waiting`].

use std::future::{Future, pending};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use axum::body::Bytes;
use bytes::Buf;
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::VarInt;
use tokio::sync::{Notify, mpsc};

use crate::quic_recv::{Keeps, RecvStream};
use crate::quic_waiting::{Ahead, Waiting};
use crate::room::Room;

type Opening<T> = Option<Pin<Box<dyn Future<Output = Result<T, quinn::ConnectionError>> + Send>>>;

/// What else there is to know about a request while its head is awaited, or its answer.
pub(crate) struct Client {
    id: StreamId,
    /// Its head is longer than it may be, or there is no room for more of it.
    pub(crate) too_long: Arc<Notify>,
    /// It no longer wants the answer, or is gone.
    pub(crate) gave_up: Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// In the order in which `h3` hands out their requests.
pub(crate) struct Clients(mpsc::UnboundedReceiver<Client>);

impl Clients {
    /// The client of request `id`, if it is asked for once.
    pub(crate) fn of(&mut self, id: StreamId) -> Option<Client> { std::iter::from_fn(|| self.0.try_recv().ok()).find(|client| client.id == id) }
}

pub(crate) struct Connection {
    quic: quinn::Connection,
    room: Room,
    client: IpAddr,
    clients: mpsc::UnboundedSender<Client>,
    waiting: Waiting,
    accepting: Opening<(quinn::SendStream, quinn::RecvStream)>,
    accepting_uni: Opening<quinn::RecvStream>,
    opening: OpenStreams,
}

impl Connection {
    /// Long heads take a share of `room` for `client`. Those in `waiting` come first.
    pub(crate) fn new(quic: quinn::Connection, waiting: Waiting, room: Room, client: IpAddr) -> (Self, Clients) {
        let (clients, receiver) = mpsc::unbounded_channel();
        let opening = OpenStreams { quic: quic.clone(), opening: None };
        (Self { quic, room, client, clients, waiting, accepting: None, accepting_uni: None, opening }, Clients(receiver))
    }
}

fn poll_opening<T, F>(opening: &mut Opening<T>, cx: &mut Context<'_>, begin: impl FnOnce() -> F) -> Poll<Result<T, ConnectionErrorIncoming>>
where F: Future<Output = Result<T, quinn::ConnectionError>> + Send + 'static {
    let done = ready!(opening.get_or_insert_with(|| Box::pin(begin())).as_mut().poll(cx));
    *opening = None;
    Poll::Ready(done.map_err(connection_error))
}

pub(crate) fn stream_id(id: quinn::StreamId) -> Result<StreamId, ConnectionErrorIncoming> {
    u64::from(id).try_into().map_err(|_| ConnectionErrorIncoming::InternalError("stream id".to_owned()))
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        let quic = &self.quic;
        let stream = ready!(poll_opening(&mut self.accepting_uni, cx, || { let quic = quic.clone(); async move { quic.accept_uni().await } }))?;
        Poll::Ready(RecvStream::new(stream, Ahead::default(), Keeps::settings(), None))
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, ConnectionErrorIncoming>> {
        let quic = &self.quic;
        let (send, recv, ahead) = match self.waiting.next() {
            Some(first) => first,
            None => {
                let (send, recv) = ready!(poll_opening(&mut self.accepting, cx, || { let quic = quic.clone(); async move { quic.accept_bi().await } }))?;
                (send, recv, Ahead::default())
            }
        };
        let (too_long, stopped) = (Arc::new(Notify::new()), send.stopped());
        // If all of the answer has arrived, there is nothing left to give up.
        let gave_up = Box::pin(async move { if matches!(stopped.await, Ok(None)) { pending::<()>().await; } });
        let _ = self.clients.send(Client { id: stream_id(recv.id())?, too_long: Arc::clone(&too_long), gave_up });
        let keeps = Keeps::heads(self.room.clone(), self.client);
        Poll::Ready(Ok(BidiStream { send: SendStream::new(send)?, recv: RecvStream::new(recv, ahead, keeps, Some(too_long))? }))
    }

    fn opener(&self) -> OpenStreams { OpenStreams { quic: self.quic.clone(), opening: None } }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> { self.opening.poll_open_bidi(cx) }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> { self.opening.poll_open_send(cx) }

    fn close(&mut self, code: Code, reason: &[u8]) { quic::OpenStreams::<B>::close(&mut self.opening, code, reason); }
}

pub(crate) struct OpenStreams { quic: quinn::Connection, opening: Opening<quinn::SendStream> }

impl<B: Buf> quic::OpenStreams<B> for OpenStreams {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    /// A server has no requests of its own.
    fn poll_open_bidi(&mut self, _cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        Poll::Ready(Err(StreamErrorIncoming::Unknown("a server opens no request streams".into())))
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        let quic = &self.quic;
        let stream = ready!(poll_opening(&mut self.opening, cx, || { let quic = quic.clone(); async move { quic.open_uni().await } }));
        Poll::Ready(stream.and_then(SendStream::new).map_err(|connection_error| StreamErrorIncoming::ConnectionErrorIncoming { connection_error }))
    }

    fn close(&mut self, code: Code, reason: &[u8]) { self.quic.close(var_int(code.value()), reason); }
}

pub(crate) struct SendStream<B> { stream: quinn::SendStream, id: StreamId, writing: Option<WriteBuf<B>> }

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream) -> Result<Self, ConnectionErrorIncoming> { Ok(Self { id: stream_id(stream.id())?, stream, writing: None }) }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        while let Some(data) = &mut self.writing {
            if !data.has_remaining() { self.writing = None; break; }
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk())).map_err(write_error)?;
            data.advance(written);
        }
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            let connection_error = ConnectionErrorIncoming::InternalError("sent before the stream was ready".to_owned());
            return Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(self.stream.finish().map_err(|err| StreamErrorIncoming::Unknown(Box::new(err))))
    }

    fn reset(&mut self, reset_code: u64) { let _ = self.stream.reset(var_int(reset_code)); }

    fn send_id(&self) -> StreamId { self.id }
}

pub(crate) struct BidiStream<B> { send: SendStream<B>, recv: RecvStream }

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    /// This is done once the head is there, and `h3` keeps no more than what it has decoded.
    fn split(mut self) -> (SendStream<B>, RecvStream) {
        self.recv.head_is_there();
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> { self.recv.poll_data(cx) }

    fn stop_sending(&mut self, error_code: u64) { self.recv.stop_sending(error_code); }

    fn recv_id(&self) -> StreamId { self.recv.recv_id() }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> { self.send.poll_ready(cx) }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> { self.send.send_data(data) }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> { self.send.poll_finish(cx) }

    /// Nobody reads the rest either. A client that is still sending may hear only of that, and without this the reason was 0:
    /// it did not know that it may send the request again.
    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
        quic::RecvStream::stop_sending(&mut self.recv, reset_code);
    }

    fn send_id(&self) -> StreamId { self.send.send_id() }
}

pub(crate) fn var_int(value: u64) -> VarInt { VarInt::from_u64(value).unwrap_or(VarInt::MAX) }

pub(crate) fn connection_error(err: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match err {
        quinn::ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose { error_code: close.error_code.into() },
        quinn::ConnectionError::ConnectionClosed(close) => ConnectionErrorIncoming::ConnectionClosed { error_code: close.error_code.into() },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn write_error(err: quinn::WriteError) -> StreamErrorIncoming {
    match err {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() },
        quinn::WriteError::ConnectionLost(err) => StreamErrorIncoming::ConnectionErrorIncoming { connection_error: connection_error(err) },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}
