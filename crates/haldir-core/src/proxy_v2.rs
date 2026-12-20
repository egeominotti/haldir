use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use crate::actor::canonical_ip;

const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const HEADER_LEN: usize = 16;
const VERSION_V2: u8 = 0x2;
const CMD_LOCAL: u8 = 0x0;
const CMD_PROXY: u8 = 0x1;
const AF_UNSPEC: u8 = 0x0;
const AF_INET: u8 = 0x1;
const AF_INET6: u8 = 0x2;
const AF_UNIX: u8 = 0x3;
const PROTO_MAX_VALID: u8 = 0x2;
const INET_PAYLOAD_MIN: usize = 12;
const INET6_PAYLOAD_MIN: usize = 36;
const UNIX_PAYLOAD_MIN: usize = 216;

/// Result of parsing a potential HAProxy PROXY protocol v2 preamble.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyV2Parse {
    /// More bytes are required before a decision or complete frame can be parsed.
    NeedMore(usize),
    /// A valid PROXY protocol v2 header was consumed.
    Parsed {
        src_ip: Option<IpAddr>,
        consumed: usize,
    },
    /// The buffer does not begin with the PROXY protocol v2 signature.
    NotProxyV2,
}

/// Errors returned for corrupted or invalid PROXY protocol v2 headers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProxyV2Error {
    #[error("malformed PROXY protocol v2 header")]
    Malformed,
}

/// Pure Sans-IO parser for binary HAProxy PROXY protocol v2 frames.
pub fn parse_proxy_v2_header(buf: &[u8]) -> Result<ProxyV2Parse, ProxyV2Error> {
    if buf.is_empty() {
        return Ok(ProxyV2Parse::NeedMore(HEADER_LEN));
    }

    let prefix_len = buf.len().min(PROXY_V2_SIGNATURE.len());
    let (Some(buf_prefix), Some(sig_prefix)) =
        (buf.get(..prefix_len), PROXY_V2_SIGNATURE.get(..prefix_len))
    else {
        return Err(ProxyV2Error::Malformed);
    };
    if buf_prefix != sig_prefix {
        return Ok(ProxyV2Parse::NotProxyV2);
    }

    if buf.len() < HEADER_LEN {
        return Ok(ProxyV2Parse::NeedMore(HEADER_LEN.saturating_sub(buf.len())));
    }

    let (Some(&ver_cmd), Some(&fam_proto), Some(&len_hi), Some(&len_lo)) =
        (buf.get(12), buf.get(13), buf.get(14), buf.get(15))
    else {
        return Err(ProxyV2Error::Malformed);
    };

    let version = ver_cmd >> 4;
    let cmd = ver_cmd & 0x0F;
    if version != VERSION_V2 {
        return Err(ProxyV2Error::Malformed);
    }

    let payload_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let total_len = HEADER_LEN
        .checked_add(payload_len)
        .ok_or(ProxyV2Error::Malformed)?;

    match cmd {
        CMD_LOCAL => {
            if buf.len() < total_len {
                return Ok(ProxyV2Parse::NeedMore(total_len.saturating_sub(buf.len())));
            }
            Ok(ProxyV2Parse::Parsed {
                src_ip: None,
                consumed: total_len,
            })
        }
        CMD_PROXY => {
            let fam = fam_proto >> 4;
            let proto = fam_proto & 0x0F;
            if proto > PROTO_MAX_VALID {
                return Err(ProxyV2Error::Malformed);
            }

            let min_payload = match fam {
                AF_UNSPEC => 0,
                AF_INET => INET_PAYLOAD_MIN,
                AF_INET6 => INET6_PAYLOAD_MIN,
                AF_UNIX => UNIX_PAYLOAD_MIN,
                _ => return Err(ProxyV2Error::Malformed),
            };
            if payload_len < min_payload {
                return Err(ProxyV2Error::Malformed);
            }

            if buf.len() < total_len {
                return Ok(ProxyV2Parse::NeedMore(total_len.saturating_sub(buf.len())));
            }

            let src_ip = match fam {
                AF_INET => {
                    let slice = buf.get(HEADER_LEN..HEADER_LEN + 4).ok_or(ProxyV2Error::Malformed)?;
                    let octets: [u8; 4] = slice.try_into().map_err(|_| ProxyV2Error::Malformed)?;
                    Some(IpAddr::V4(Ipv4Addr::from(octets)))
                }
                AF_INET6 => {
                    let slice = buf.get(HEADER_LEN..HEADER_LEN + 16).ok_or(ProxyV2Error::Malformed)?;
                    let octets: [u8; 16] = slice.try_into().map_err(|_| ProxyV2Error::Malformed)?;
                    Some(canonical_ip(IpAddr::V6(Ipv6Addr::from(octets))))
                }
                AF_UNSPEC | AF_UNIX => None,
                _ => return Err(ProxyV2Error::Malformed),
            };

            Ok(ProxyV2Parse::Parsed {
                src_ip,
                consumed: total_len,
            })
        }
        _ => Err(ProxyV2Error::Malformed),
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(20)]
fn verify_parse_proxy_v2_no_panic_and_bounds() {
    let bytes: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    if let Some(slice) = bytes.get(..len) {
        if let Ok(parsed) = parse_proxy_v2_header(slice) {
            match parsed {
                ProxyV2Parse::Parsed { consumed, .. } => {
                    assert!(consumed >= HEADER_LEN && consumed <= len);
                }
                ProxyV2Parse::NeedMore(n) => {
                    assert!(n > 0);
                }
                ProxyV2Parse::NotProxyV2 => {}
            }
        }
    }
}
