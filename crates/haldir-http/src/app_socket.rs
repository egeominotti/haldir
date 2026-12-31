//! A connection to the app on which an answer is not lost.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

/// Some apps answer before the end of a request and close at once, with the rest unread. Haldir may
/// notice that first when it sends on, and the HTTP client gives up then, although the answer is
/// there. So what the app no longer takes is thrown away, and the reading tells how it ended.
pub(crate) struct AppSocket {
    stream: TokioIo<TcpStream>,
    discard_on_close: bool,
    is_closed: bool,
}

impl AppSocket {
    pub(crate) const fn new(stream: TokioIo<TcpStream>, discard_on_close: bool) -> Self {
        Self { stream, discard_on_close, is_closed: false }
    }

    /// `done`, or `all` bytes as written if the app has closed the connection.
    fn or_discard(&mut self, done: Poll<io::Result<usize>>, all: usize) -> Poll<io::Result<usize>> {
        if self.discard_on_close
            && let Poll::Ready(Err(err)) = &done
            && matches!(err.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset)
        {
            self.is_closed = true;
            return Poll::Ready(Ok(all));
        }
        done
    }
}

impl Read for AppSocket {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl Write for AppSocket {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.is_closed { return Poll::Ready(Ok(buf.len())); }
        let done = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.or_discard(done, buf.len())
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let all = bufs.iter().map(|buf| buf.len()).sum();
        if self.is_closed { return Poll::Ready(Ok(all)); }
        let done = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.or_discard(done, all)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_closed { return Poll::Ready(Ok(())); }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connection for AppSocket {
    fn connected(&self) -> Connected {
        self.stream.connected()
    }
}
