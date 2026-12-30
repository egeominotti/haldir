use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use haldir_core::{ProxyV2Parse, parse_proxy_v2_header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const MAX_PROXY_V2_BUF: usize = 512;

/// What the server says to a client that has not logged in. The first key exchange and six refused
/// passwords or keys take 4 KiB of it, and each further exchange 2 to 3 KiB if the RSA key signs it.
/// That costs the server 3 ms and the client next to nothing, so he gets four to seven of them.
/// OpenSSH sets no limit, but no client that means to log in asks for new keys again and again.
/// `russh` tells nobody that it signs. Here it shows, as the client can make no answer shorter.
const MAX_OUTPUT_BEFORE_LOGIN: usize = 16 * 1024;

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

/// The connection of a client, for as long as the session lasts.
pub(crate) struct PrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: Option<TcpStream>,
    wrote: bool,
    back: Option<oneshot::Sender<TcpStream>>,
    /// Bytes the client still gets before he has logged in, and whether he has.
    before_login: Option<(usize, Arc<AtomicBool>)>,
}

impl PrefixedIo {
    /// The second value gets the connection back when the session has ended, if anything was sent on it.
    pub(crate) fn new(prefix: Vec<u8>, inner: TcpStream) -> (Self, oneshot::Receiver<TcpStream>) {
        let (back, ended) = oneshot::channel();
        (Self { prefix, pos: 0, inner: Some(inner), wrote: false, back: Some(back), before_login: None }, ended)
    }

    /// Hangs up on a client who makes the server say more than [`MAX_OUTPUT_BEFORE_LOGIN`] before
    /// `authenticated` is set.
    pub(crate) fn limit_before_login(&mut self, authenticated: Arc<AtomicBool>) {
        self.before_login = Some((MAX_OUTPUT_BEFORE_LOGIN, authenticated));
    }

    /// The connection is there until `drop`.
    fn inner(&mut self) -> io::Result<Pin<&mut TcpStream>> {
        self.inner.as_mut().map(Pin::new).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl Drop for PrefixedIo {
    fn drop(&mut self) {
        if let (true, Some(inner), Some(back)) = (self.wrote, self.inner.take(), self.back.take()) {
            let _ = back.send(inner);
        }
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
        self.inner()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.wrote = true;
        if self.before_login.as_ref().is_some_and(|(_, authenticated)| authenticated.load(Ordering::Relaxed)) {
            self.before_login = None;
        }
        if self.before_login.as_ref().is_some_and(|(left, _)| buf.len() > *left) {
            metrics::counter!("haldir_ssh_pre_auth_output_exceeded_total").increment(1);
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let written = ready!(self.inner()?.poll_write(cx, buf))?;
        if let Some((left, _)) = self.before_login.as_mut() {
            *left = left.saturating_sub(written);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner()?.poll_shutdown(cx)
    }
}
