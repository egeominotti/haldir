use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use haldir_core::{ProxyV2Parse, parse_proxy_v2_header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const MAX_PROXY_V2_BUF: usize = 512;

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
}

impl PrefixedIo {
    pub(crate) fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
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
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
