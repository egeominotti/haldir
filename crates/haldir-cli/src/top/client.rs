use std::io::ErrorKind;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::TcpStream;

use crate::error::CliError;

use super::plain::parse_prometheus_metrics;
use super::state::MetricsSnapshot;

const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const HTTP_POLL_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) body: String,
}

pub(crate) async fn poll_metrics(url: &str) -> (bool, MetricsSnapshot, Option<String>) {
    match http_get(url, "text/plain", &[], HTTP_POLL_TIMEOUT).await {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let parsed = parse_prometheus_metrics(&resp.body);
            match parsed.runtime_up {
                Some(up) if up > 0.0 => (true, parsed, None),
                Some(_) => (false, parsed, Some("the daemon is shutting down".to_owned())),
                None => (false, parsed, Some("this address does not serve Haldir metrics".to_owned())),
            }
        }
        Ok(resp) => (false, MetricsSnapshot::default(), Some(format!("metrics HTTP {}", resp.status))),
        Err(err) => (false, MetricsSnapshot::default(), Some(err.to_string())),
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Performs a bounded HTTP/1.1 GET over plain loopback/private TCP using `tokio::net` only.
pub(crate) async fn http_get(
    url: &str,
    accept: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<HttpResponse, CliError> {
    http_get_up_to(url, accept, extra_headers, timeout, MAX_HTTP_RESPONSE_BYTES).await
}

/// [`http_get`] with an explicit response size limit, for endpoints that list many rows.
pub(crate) async fn http_get_up_to(
    url: &str,
    accept: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<HttpResponse, CliError> {
    let (connect_addr, host, path) = parse_http_url(url)?;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\n"
    );
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    let raw = tokio::time::timeout(timeout, async {
        let stream = connect(&connect_addr).await?;
        write_all_tcp(&stream, req.as_bytes()).await?;
        read_to_end_tcp(&stream, max_bytes).await
    })
    .await
    .map_err(|_| timed_out(url, timeout))??;
    parse_http_response(&raw)
}

/// Performs a bounded HTTP/1.1 POST over plain loopback/private TCP using `tokio::net` only.
pub(crate) async fn http_post(
    url: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, CliError> {
    let (connect_addr, host, path) = parse_http_url(url)?;
    let mut head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut payload = head.into_bytes();
    payload.extend_from_slice(body);
    let raw = tokio::time::timeout(timeout, async {
        let stream = connect(&connect_addr).await?;
        write_all_tcp(&stream, &payload).await?;
        read_to_end_tcp(&stream, MAX_HTTP_RESPONSE_BYTES).await
    })
    .await
    .map_err(|_| timed_out(url, timeout))??;
    parse_http_response(&raw)
}

fn timed_out(url: &str, after: Duration) -> CliError {
    CliError::NoAnswer { url: url.to_owned(), secs: after.as_secs_f64() }
}

async fn connect(addr: &str) -> Result<TcpStream, CliError> {
    TcpStream::connect(addr)
        .await
        .map_err(|source| CliError::Connect { addr: addr.to_owned(), source })
}

pub(crate) async fn write_all_tcp(stream: &TcpStream, mut data: &[u8]) -> Result<(), CliError> {
    while !data.is_empty() {
        stream.writable().await.map_err(|e| CliError::Sim(format!("tcp writable: {e}")))?;
        match stream.try_write(data) {
            Ok(0) => return Err(CliError::Sim("tcp write returned 0 bytes".to_owned())),
            Ok(n) => data = data.get(n..).unwrap_or(&[]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(CliError::Sim(format!("tcp write: {e}"))),
        }
    }
    Ok(())
}

pub(crate) async fn read_to_end_tcp(stream: &TcpStream, max_bytes: usize) -> Result<Vec<u8>, CliError> {
    let (mut out, mut buf) = (Vec::with_capacity(4096), vec![0u8; 16 * 1024]);
    loop {
        stream.readable().await.map_err(|e| CliError::Sim(format!("tcp readable: {e}")))?;
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(CliError::Sim("HTTP response exceeded maximum size".to_owned()));
                }
                if let Some(slice) = buf.get(..n) {
                    out.extend_from_slice(slice);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(CliError::Sim(format!("tcp read: {e}"))),
        }
    }
    Ok(out)
}

fn parse_http_url(raw: &str) -> Result<(String, String, String), CliError> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        CliError::Config(format!("unsupported metrics_url '{trimmed}': expected http://host:port/path"))
    })?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (rest.get(..idx).unwrap_or(""), rest.get(idx..).unwrap_or("/")),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CliError::Config(format!("invalid host/port in metrics_url '{trimmed}'")));
    }
    let has_port = if authority.starts_with('[') {
        authority.contains("]:")
    } else {
        authority.contains(':')
    };
    let connect_addr = if has_port {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Ok((connect_addr, authority.to_owned(), path.to_owned()))
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, CliError> {
    let sep = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| CliError::Sim("malformed HTTP response: missing headers".to_owned()))?;
    let head = std::str::from_utf8(raw.get(..sep).unwrap_or(&[]))
        .map_err(|_| CliError::Sim("malformed HTTP headers".to_owned()))?;
    let raw_body = raw.get(sep.saturating_add(4)..).unwrap_or(&[]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| CliError::Sim("missing status line".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| CliError::Sim(format!("invalid HTTP status line '{status_line}'")))?;
    let (mut is_chunked, mut content_length) = (false, None);
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().ok();
            }
        }
    }
    let body_bytes = if is_chunked {
        decode_chunked(raw_body)?
    } else if let Some(len) = content_length {
        if raw_body.len() < len {
            return Err(CliError::Sim(format!(
                "truncated HTTP response body: expected {len} bytes, got {}",
                raw_body.len()
            )));
        }
        raw_body.get(..len).unwrap_or(raw_body).to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse {
        status,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, CliError> {
    let (mut out, mut pos, mut saw_zero_chunk) = (Vec::new(), 0usize, false);
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let rel_crlf = find_subslice(rest, b"\r\n")
            .ok_or_else(|| CliError::Sim("truncated HTTP chunk header".to_owned()))?;
        let line = std::str::from_utf8(rest.get(..rel_crlf).unwrap_or(&[]))
            .map_err(|_| CliError::Sim("invalid UTF-8 in chunk size".to_owned()))?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| CliError::Sim("invalid HTTP chunk size".to_owned()))?;
        pos = pos.saturating_add(rel_crlf).saturating_add(2);
        if size == 0 {
            saw_zero_chunk = true;
            break;
        }
        let end = pos.checked_add(size).ok_or_else(|| CliError::Sim("chunk overflow".to_owned()))?;
        out.extend_from_slice(
            input.get(pos..end).ok_or_else(|| CliError::Sim("truncated chunk payload".to_owned()))?,
        );
        if input.get(end..end.saturating_add(2)) != Some(b"\r\n") {
            return Err(CliError::Sim("truncated HTTP chunk trailer".to_owned()));
        }
        pos = end.saturating_add(2);
    }
    if !saw_zero_chunk {
        return Err(CliError::Sim(
            "truncated chunked HTTP response: missing terminating 0 chunk".to_owned(),
        ));
    }
    Ok(out)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        Some(0)
    } else {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}
