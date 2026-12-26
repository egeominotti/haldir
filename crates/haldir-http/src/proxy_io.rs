use std::future::Future as _;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::os::fd::AsFd as _;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use haldir_core::{ProxyV2Parse, parse_proxy_v2_header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::inline_permit::count_unread_closed;

const MAX_PROXY_V2_BUF: usize = 512;
/// How often a peer that takes nothing is looked at within one unread timeout.
const CHECKS_PER_TIMEOUT: u32 = 8;

pub(crate) async fn read_proxy_v2_preamble(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(Option<IpAddr>, Vec<u8>), &'static str> {
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let result = tokio::time::timeout(timeout, async {
        loop {
            let n = stream.read(&mut tmp).await.map_err(|_| "read_error")?;
            if n == 0 {
                return Err("eof_before_header");
            }
            if buf.len().saturating_add(n) > MAX_PROXY_V2_BUF {
                return Err("header_too_large");
            }
            buf.extend_from_slice(&tmp[..n]);
            match parse_proxy_v2_header(&buf) {
                Ok(ProxyV2Parse::NeedMore(_)) => continue,
                Ok(ProxyV2Parse::NotProxyV2) => return Ok((None, buf)),
                Ok(ProxyV2Parse::Parsed { src_ip, consumed }) => {
                    return Ok((src_ip, buf.split_off(consumed)));
                }
                Err(_) => return Err("malformed_header"),
            }
        }
    })
    .await;

    match result {
        Ok(inner) => inner,
        Err(_) => Err("timeout"),
    }
}

pub(crate) struct PrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
    unread_timeout: Option<Duration>,
    /// Set while a write waits for the peer to make room.
    blocked: Option<Blocked>,
}

struct Blocked { since: Instant, next_check: Pin<Box<Sleep>> }

impl PrefixedIo {
    /// A write fails, and the connection is reset, once the peer has taken nothing for
    /// `unread_timeout`. A connection on which nothing is sent is left alone.
    pub(crate) fn new(prefix: Vec<u8>, inner: TcpStream, unread_timeout: Option<Duration>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
            unread_timeout,
            blocked: None,
        }
    }
}

/// Writes whether or not the socket was reported writable. Linux reports it only once a third of the
/// send buffer is free, and a slow peer can take minutes to read that much.
fn write_now(stream: &TcpStream, buf: &[u8]) -> io::Result<usize> {
    std::net::TcpStream::from(stream.as_fd().try_clone_to_owned()?).write(buf)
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
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(cx, buf);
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
        let _ = self.inner.set_zero_linger();
        count_unread_closed();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpSocket};

    const TIMEOUT: Duration = Duration::from_millis(800);

    async fn connection() -> (TcpStream, PrefixedIo) {
        let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let client = TcpSocket::new_v4().expect("socket");
        client.set_recv_buffer_size(32 * 1024).expect("small receive buffer");
        let client = client.connect(server.local_addr().expect("addr")).await.expect("connect");
        let (accepted, _) = server.accept().await.expect("accept");
        (client, PrefixedIo::new(Vec::new(), accepted, Some(TIMEOUT)))
    }

    #[tokio::test]
    async fn a_write_fails_only_once_the_peer_takes_nothing() {
        let (mut client, mut io) = connection().await;
        let writer = tokio::spawn(async move {
            loop {
                if let Err(err) = io.write_all(&[b'x'; 64 * 1024]).await { break err.kind(); }
            }
        });
        let (started, mut part) = (Instant::now(), vec![0u8; 16 * 1024]);
        // Half a megabyte per timeout. The kernel passes on what was read in steps of up to 256 KiB.
        while started.elapsed() < TIMEOUT * 4 {
            client.read_exact(&mut part).await.expect("a peer that goes on reading was cut");
            tokio::time::sleep(TIMEOUT / 32).await;
        }
        assert!(!writer.is_finished(), "gave up while the peer was reading");
        // Room that the peer made earlier must not count again and again.
        let given_up = tokio::time::timeout(TIMEOUT * 2, writer).await.expect("gives up").expect("join");
        assert_eq!(given_up, io::ErrorKind::TimedOut);
        let mut rest = Vec::new();
        let end = client.read_to_end(&mut rest).await;
        assert!(end.is_err(), "the connection must be reset, not closed");
    }

    #[tokio::test]
    async fn a_connection_without_a_timeout_or_without_writes_is_left_alone() {
        let (_client, mut io) = connection().await;
        io.unread_timeout = None;
        let blocked = tokio::time::timeout(TIMEOUT * 2, io.write_all(&vec![b'x'; 64 * 1024 * 1024])).await;
        assert!(blocked.is_err(), "no timeout was asked for");

        let (_client, mut io) = connection().await;
        let quiet = tokio::time::timeout(TIMEOUT * 2, io.read_u8()).await;
        assert!(quiet.is_err(), "a quiet connection was ended");
    }
}
