pub mod demo;
pub mod render;

use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use haldir_storage::SqliteStore;
use tokio::net::TcpStream;

use crate::error::CliError;
use crate::runtime_wiring::wait_for_shutdown_signal;

pub use demo::{DemoOptions, DemoReport, run_demo};
pub use render::{
    DashboardState, MazeProgress, MetricsSnapshot, RenderOptions, StoreSnapshot,
    parse_prometheus_metrics, render_dashboard, should_use_color,
};

const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const HTTP_POLL_TIMEOUT: Duration = Duration::from_secs(3);

/// Configuration options for the `haldir top` subcommand.
#[derive(Debug, Clone)]
pub struct TopOptions {
    pub metrics_url: String,
    pub sqlite_path: Option<PathBuf>,
    pub interval_ms: u64,
    pub once: bool,
    pub demo: bool,
    pub demo_steps: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) body: String,
}

/// Runs `haldir top` in live polling mode, single-shot `--once` mode, or `--demo` mode.
pub async fn run_top(opts: TopOptions) -> Result<(), CliError> {
    if opts.demo {
        let _ = run_demo(DemoOptions {
            steps: opts.demo_steps,
            interval_ms: opts.interval_ms,
            once: opts.once,
        })
        .await?;
        return Ok(());
    }

    let use_color = should_use_color();
    let clear_screen = !opts.once && use_color;
    let store = match opts.sqlite_path.as_deref() {
        Some(path) if path.exists() => Some(SqliteStore::open(path)?),
        _ => None,
    };
    let interval = Duration::from_millis(opts.interval_ms.max(100));

    loop {
        let (online, metrics, error_note) =
            match http_get(&opts.metrics_url, "text/plain", &[], HTTP_POLL_TIMEOUT).await {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    let parsed = parse_prometheus_metrics(&resp.body);
                    (parsed.runtime_up.is_none_or(|v| v > 0.0), parsed, None)
                }
                Ok(resp) => (
                    false,
                    MetricsSnapshot::default(),
                    Some(format!("metrics endpoint returned HTTP {}", resp.status)),
                ),
                Err(err) => (false, MetricsSnapshot::default(), Some(err.to_string())),
            };

        let store_snap = match &store {
            Some(handle) => read_store_snapshot(handle).await,
            None => None,
        };
        let events = store_snap.as_ref().map(|s| s.recent_events.clone()).unwrap_or_default();
        let state = DashboardState {
            title: "HALDIR TOP :: LIVE PERIMETER TELEMETRY".to_owned(),
            online,
            mode_label: "live poll".to_owned(),
            source_label: opts.metrics_url.clone(),
            error_note,
            metrics,
            store: store_snap,
            maze: None,
            events,
        };
        write_frame(&render_dashboard(&state, RenderOptions { use_color, clear_screen }));
        if opts.once {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            () = wait_for_shutdown_signal() => break,
        }
    }

    if let Some(handle) = store {
        let _ = handle.close_async().await;
    }
    Ok(())
}

pub(crate) async fn read_store_snapshot(store: &SqliteStore) -> Option<StoreSnapshot> {
    let counts = store.count_rows_async().await.ok()?;
    let active_enforcements = store
        .list_active_delivered_enforcements_async(now_unix_ms())
        .await
        .map(|rows| rows.len())
        .unwrap_or(0);
    let recent_events = store
        .list_audit_events_async(6)
        .await
        .map(|rows| {
            rows.into_iter()
                .map(|ev| format!("[{}] {:?} {:?} {}", ev.decision, ev.actor_class, ev.actor, ev.reason))
                .collect()
        })
        .unwrap_or_default();
    Some(StoreSnapshot { counts, active_enforcements, recent_events })
}

pub(crate) fn write_frame(frame: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(frame.as_bytes());
    let _ = out.flush();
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
    let (connect_addr, host, path) = parse_http_url(url)?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");

    let raw = tokio::time::timeout(timeout, async {
        let stream = TcpStream::connect(&connect_addr)
            .await
            .map_err(|err| CliError::Sim(format!("connect {connect_addr} failed: {err}")))?;
        write_all_tcp(&stream, req.as_bytes()).await?;
        read_to_end_tcp(&stream, MAX_HTTP_RESPONSE_BYTES).await
    })
    .await
    .map_err(|_| CliError::Sim(format!("HTTP request to {url} timed out")))??;
    parse_http_response(&raw)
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
    let (mut out, mut buf) = (Vec::with_capacity(4096), [0u8; 4096]);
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
    let connect_addr = if has_port { authority.to_owned() } else { format!("{authority}:80") };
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
        raw_body.get(..len.min(raw_body.len())).unwrap_or(raw_body).to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse { status, body: String::from_utf8_lossy(&body_bytes).into_owned() })
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, CliError> {
    let (mut out, mut pos) = (Vec::new(), 0usize);
    while pos < input.len() {
        let rest = input.get(pos..).unwrap_or(&[]);
        let rel_crlf = find_subslice(rest, b"\r\n")
            .ok_or_else(|| CliError::Sim("truncated HTTP chunk header".to_owned()))?;
        let line = std::str::from_utf8(rest.get(..rel_crlf).unwrap_or(&[]))
            .map_err(|_| CliError::Sim("invalid UTF-8 in chunk size".to_owned()))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| CliError::Sim(format!("invalid HTTP chunk size '{size_hex}'")))?;
        pos = pos.saturating_add(rel_crlf).saturating_add(2);
        if size == 0 {
            break;
        }
        let end = pos.checked_add(size).ok_or_else(|| CliError::Sim("chunk overflow".to_owned()))?;
        out.extend_from_slice(
            input.get(pos..end).ok_or_else(|| CliError::Sim("truncated chunk payload".to_owned()))?,
        );
        pos = end.saturating_add(2);
    }
    Ok(out)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() { Some(0) } else { haystack.windows(needle.len()).position(|w| w == needle) }
}
