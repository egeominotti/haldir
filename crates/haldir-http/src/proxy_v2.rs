//! Whom a load balancer names with version 2 of the PROXY protocol.

use std::net::IpAddr;
use std::time::Duration;

use haldir_core::{ProxyV2Parse, parse_proxy_v2_header};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::debug;

const MAX_PROXY_V2_BUF: usize = 512;

/// The client that the trusted proxy `peer` names, and what was read after that. `None` if it does not keep to the protocol.
pub(crate) async fn named_by(peer: IpAddr, stream: &mut TcpStream, timeout: Duration) -> Option<(Option<IpAddr>, Vec<u8>)> {
    match read_proxy_v2_preamble(stream, timeout).await {
        Ok(named) => Some(named),
        Err(reason) => {
            metrics::counter!("haldir_proxy_v2_rejected_total").increment(1);
            debug!(%peer, %reason, "rejected PROXY protocol v2 preamble");
            None
        }
    }
}

async fn read_proxy_v2_preamble(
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
