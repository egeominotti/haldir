use std::future::Future;
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::begin::ONE_TURN;
use crate::buffers::{FastUploads, Upload, bound_unsent};
use crate::closing::{again, close, is_over, say_last_words};
use crate::inline_permit::count_unread_closed;
use crate::line::Line;
use crate::places::Ending;
use crate::sending::SendWindow;

/// How often a peer that takes nothing is looked at within one unread timeout.
const CHECKS_PER_TIMEOUT: u32 = 8;
/// What was sent since then may still be on its way.
const JUST_NOW: Duration = Duration::from_secs(2);

pub(crate) struct PrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
    unread_timeout: Option<Duration>,
    upload: Upload,
    ending: Ending,
    end: End,
    sending: SendWindow,
    line: Line,
    /// Set while a write waits for the peer to make room.
    blocked: Option<Blocked>,
}

struct Blocked { since: Instant, next_check: Pin<Box<Sleep>> }

/// Nothing more is written, because the other end takes nothing or because that was all.
enum End { No, GivenUp, Closes(Pin<Box<dyn Future<Output = io::Result<()>> + Send>>) }

impl PrefixedIo {
    /// A write fails, and the connection is reset, once the peer has taken nothing for
    /// `unread_timeout`. A connection on which nothing is sent is left alone.
    pub(crate) fn new(prefix: Vec<u8>, inner: TcpStream, unread_timeout: Option<Duration>, uploads: FastUploads, sending: SendWindow) -> Self {
        bound_unsent(&inner);
        let (ending, line) = (sending.seat().ending().clone(), sending.seat().line().clone());
        line.count_writes();
        Self {
            prefix,
            pos: 0,
            upload: Upload::new(uploads, &inner),
            inner,
            unread_timeout,
            ending,
            end: End::No,
            line,
            sending,
            blocked: None,
        }
    }
}

/// A connection that is ended early is reset: a plain close would leave what the peer never took in the
/// kernel, where nobody counts it, and would end a response without a length like a complete one.
impl Drop for PrefixedIo {
    fn drop(&mut self) {
        if self.unread_timeout.is_none() || is_over(&self.inner) {
            if self.ending.is_set() { let _ = self.inner.set_zero_linger(); }
            return;
        }
        let just_sent = matches!(self.end, End::No) && !self.ending.is_set() && self.sending.quiet().is_some_and(|quiet| quiet < JUST_NOW);
        // The reason why TLS failed, or an answer after which `hyper` gave up. The other end should still hear it.
        let said = just_sent && say_last_words(&self.inner, self.sending.room(), !self.sending.seat().answer.was_cut());
        if !said { let _ = self.inner.set_zero_linger(); }
    }
}

/// Writes whether or not the socket was reported writable. Linux reports it only once a third of the
/// send buffer is free, and a slow peer can take minutes to read that much.
fn write_now(stream: &TcpStream, buf: &[u8]) -> io::Result<usize> {
    std::net::TcpStream::from(stream.as_fd().try_clone_to_owned()?).write(buf)
}

impl PrefixedIo {
    /// The system took `bytes` of what is for the other end.
    fn took(&mut self, bytes: usize) {
        self.line.written(bytes);
        if self.unread_timeout.is_some() { self.sending.wrote(bytes, &self.inner); }
    }
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        if self.line.had_its_turn(ONE_TURN) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.inner).poll_read(cx, buf);
        let this = &mut *self;
        let received = buf.filled().len() - before;
        this.line.moved(received);
        this.line.has_read(received);
        this.upload.received(received, &this.inner);
        read
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.upload.answered(buf.len(), &this.inner);
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(taken)) = &written { this.took(*taken); }
        let Some(timeout) = self.unread_timeout else { return written };
        if written.is_ready() {
            self.blocked = None;
            return written;
        }
        let wait = timeout / CHECKS_PER_TIMEOUT;
        loop {
            if let Some(blocked) = &mut self.blocked { ready!(blocked.next_check.as_mut().poll(cx)); }
            // Without a wait after a successful write: room that is left over would otherwise pass for
            // progress at every later check.
            if let Ok(taken) = write_now(&self.inner, buf) && taken > 0 {
                self.blocked = None;
                self.took(taken);
                return Poll::Ready(Ok(taken));
            }
            let now = Instant::now();
            match &mut self.blocked {
                None => self.blocked = Some(Blocked { since: now, next_check: Box::pin(tokio::time::sleep(wait)) }),
                Some(blocked) if now - blocked.since < timeout => blocked.next_check.as_mut().reset(now + wait),
                Some(_) => break,
            }
        }
        // A plain close ends a response without a length (HTTP/1.0) like a complete one, and leaves
        // what the peer never took in the kernel.
        self.end = End::GivenUp;
        count_unread_closed();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Until the other end has all of it, this counts as a connection.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(timeout) = this.unread_timeout else { return Pin::new(&mut this.inner).poll_shutdown(cx) };
        if matches!(this.end, End::No) {
            this.sending.ends();
            this.end = End::Closes(Box::pin(close(again(&this.inner)?, timeout)));
        }
        if let End::Closes(closes) = &mut this.end { closes.as_mut().poll(cx) } else { Poll::Ready(Ok(())) }
    }
}

#[cfg(test)]
#[path = "proxy_io_tests.rs"]
mod tests;
