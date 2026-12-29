use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::CanaryKind;
use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::persist::{DecoyState, SERVICE_REDIS, sanitize_decoy_text};
use crate::record::record_decoy_event;
use crate::server::{MAX_COMMANDS_PER_SESSION, MAX_LINE_BYTES, TLS_HANDSHAKE};

const MAX_RESP_ARGS: usize = 16;
/// Input read and dropped after a protocol error (and for how long), so that closing does not reset
/// the connection before the client has seen the reply.
const MAX_REJECTED_INPUT_BYTES: u64 = 64 * 1024;
const REJECTED_INPUT_LINGER: Duration = Duration::from_millis(500);

pub(crate) async fn handle_redis_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut enforced = false;

    for _ in 0..MAX_COMMANDS_PER_SESSION {
        let cmd_opt = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() { break; }
                continue;
            }
            res = tokio::time::timeout(idle_timeout, read_redis_command(&mut reader)) => match res {
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::InvalidData => {
                    record_decoy_event(
                        &state, SERVICE_REDIS, client_ip, "malformed_command",
                        state.canaries.redis.canary_id, CanaryKind::AwsAccessKey, !enforced,
                    ).await;
                    let _ = tokio::time::timeout(REJECTED_INPUT_LINGER.min(idle_timeout), async {
                        write_half.write_all(b"-ERR Protocol error: invalid bulk length\r\n").await?;
                        write_half.shutdown().await?;
                        let mut rest = reader.take(MAX_REJECTED_INPUT_BYTES);
                        tokio::io::copy_buf(&mut rest, &mut tokio::io::sink()).await
                    }).await;
                    break;
                }
                // A web page can make the browser of its visitor send this. Real Redis hangs up as well.
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::Unsupported => {
                    record_decoy_event(
                        &state, SERVICE_REDIS, client_ip, "http_or_tls",
                        state.canaries.redis.canary_id, CanaryKind::AwsAccessKey, false,
                    ).await;
                    break;
                }
                other => other.ok().and_then(Result::ok).flatten(),
            }
        };
        let Some(args) = cmd_opt else { break };
        if args.is_empty() { continue; }

        let (reply, detail, kind, should_quit) = build_redis_reply(&state, &args);
        let enforce_now = !enforced;
        enforced = true;
        record_decoy_event(
            &state, SERVICE_REDIS, client_ip, &detail,
            state.canaries.redis.canary_id, kind, enforce_now,
        ).await;

        let write_ok = tokio::time::timeout(idle_timeout, async {
            write_half.write_all(reply.as_bytes()).await?;
            write_half.flush().await
        }).await;
        if !matches!(write_ok, Ok(Ok(()))) || should_quit { break; }
    }
}

fn build_redis_reply(state: &DecoyState, args: &[String]) -> (String, String, CanaryKind, bool) {
    let cmd = args.first().map(|s| s.to_ascii_uppercase()).unwrap_or_default();
    let allowed = &state.policy().http.allowed_origin;
    let creds = &state.canaries.redis;

    match cmd.as_str() {
        "PING" => {
            let reply = match args.get(1) {
                Some(arg) => resp_bulk(&sanitize_decoy_text(arg, allowed, "PONG")),
                None => "+PONG\r\n".to_owned(),
            };
            (reply, "ping".to_owned(), CanaryKind::AwsAccessKey, false)
        }
        "AUTH" => ("+OK\r\n".to_owned(), "auth".to_owned(), CanaryKind::AwsAccessKey, false),
        "HELLO" => ("+OK\r\n".to_owned(), "hello".to_owned(), CanaryKind::AwsAccessKey, false),
        "CLIENT" => ("+OK\r\n".to_owned(), "client".to_owned(), CanaryKind::AwsAccessKey, false),
        "QUIT" => ("+OK\r\n".to_owned(), "quit".to_owned(), CanaryKind::AwsAccessKey, true),
        "INFO" => {
            let raw = concat!(
                "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n",
                "os:Linux 6.1.0 x86_64\r\narch_bits:64\r\ntcp_port:6379\r\n",
                "# Clients\r\nconnected_clients:3\r\n",
                "# Keyspace\r\ndb0:keys=4,expires=0,avg_ttl=0\r\n"
            );
            let safe = sanitize_decoy_text(raw, allowed, "redis_version:7.2.4\r\n");
            (resp_bulk(&safe), "info".to_owned(), CanaryKind::AwsAccessKey, false)
        }
        "KEYS" => (
            resp_array(&["config:prod", "aws:credentials", "session:admin", "db:primary"]),
            "keys".to_owned(), CanaryKind::AwsAccessKey, false,
        ),
        "CONFIG" => {
            let safe_pass = sanitize_decoy_text(&creds.api_key, allowed, "redacted");
            (
                resp_array(&["dir", "/var/lib/redis", "requirepass", &safe_pass]),
                "config".to_owned(), CanaryKind::ApiKey, false,
            )
        }
        "GET" => build_redis_get_reply(state, args.get(1).map(String::as_str)),
        _ => (
            "-ERR unknown command\r\n".to_owned(),
            format!("cmd:{}", cmd.to_ascii_lowercase()), CanaryKind::AwsAccessKey, false,
        ),
    }
}

fn build_redis_get_reply(state: &DecoyState, key: Option<&str>) -> (String, String, CanaryKind, bool) {
    let allowed = &state.policy().http.allowed_origin;
    let creds = &state.canaries.redis;
    let Some(key_name) = key else {
        return ("$-1\r\n".to_owned(), "get:missing".to_owned(), CanaryKind::AwsAccessKey, false);
    };
    let (raw, kind) = match key_name {
        "aws:credentials" => (
            json!({
                "aws_access_key_id": creds.aws_canary.token,
                "aws_secret_access_key": creds.aws_secret(),
                "region": "us-east-1"
            }).to_string(),
            CanaryKind::AwsAccessKey,
        ),
        "config:prod" => (
            json!({
                "service": "billing-api",
                "db_host": "prod-db-01.internal:5432",
                "api_key": creds.api_key
            }).to_string(),
            CanaryKind::ApiKey,
        ),
        "session:admin" => (
            json!({
                "user": "ops-admin",
                "role": "super_admin",
                "bearer_token": creds.bearer_token
            }).to_string(),
            CanaryKind::BearerToken,
        ),
        "db:primary" => (
            format!("postgres://billing_ro:{}@prod-db-01.internal:5432/billing_prod", creds.api_key),
            CanaryKind::ApiKey,
        ),
        _ => return ("$-1\r\n".to_owned(), format!("get:{key_name}"), CanaryKind::AwsAccessKey, false),
    };
    let safe = sanitize_decoy_text(&raw, allowed, "{}");
    (resp_bulk(&safe), format!("get:{key_name}"), kind, false)
}

fn resp_bulk(val: &str) -> String {
    format!("${}\r\n{val}\r\n", val.len())
}

fn resp_array(items: &[&str]) -> String {
    let mut out = format!("*{}\r\n", items.len());
    for item in items {
        out.push_str(&resp_bulk(item));
    }
    out
}

async fn read_redis_command<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<Option<Vec<String>>> {
    if reader.fill_buf().await?.starts_with(&TLS_HANDSHAKE) { return Err(from_a_browser()); }
    let Some(first_line) = read_bounded_line(reader, MAX_LINE_BYTES).await? else { return Ok(None); };
    let Some(count_str) = first_line.strip_prefix('*') else {
        if is_http(&first_line) { return Err(from_a_browser()); }
        return Ok(Some(first_line.split_ascii_whitespace().take(MAX_RESP_ARGS).map(str::to_owned).collect()));
    };

    let count: usize = count_str.parse().map_err(|_| invalid_data("invalid RESP array count"))?;
    if count == 0 || count > MAX_RESP_ARGS {
        return Err(invalid_data("RESP array count out of bounds"));
    }
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(len_line) = read_bounded_line(reader, MAX_LINE_BYTES).await? else { return Ok(None); };
        let Some(len_str) = len_line.strip_prefix('$') else {
            return Err(invalid_data("expected RESP bulk length"));
        };
        let arg_len: usize = len_str.parse().map_err(|_| invalid_data("invalid RESP bulk length"))?;
        if arg_len > MAX_LINE_BYTES {
            return Err(invalid_data("RESP bulk argument exceeds limit"));
        }
        let mut buf = vec![0u8; arg_len];
        reader.read_exact(&mut buf).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(invalid_data("missing CRLF after RESP bulk argument"));
        }
        args.push(String::from_utf8(buf).map_err(|_| invalid_data("non-UTF8 RESP argument"))?);
    }
    Ok(Some(args))
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() { Ok(None) } else { break };
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl.saturating_add(1);
            if buf.len().saturating_add(take) > max_bytes { return Err(invalid_data("line exceeds limit")); }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes { return Err(invalid_data("line exceeds limit")); }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) { buf.pop(); }
    String::from_utf8(buf).map(Some).map_err(|_| invalid_data("non-UTF8 line"))
}

/// A request line, or a header by which real Redis knows HTTP too.
fn is_http(line: &str) -> bool {
    line.split_ascii_whitespace().next_back().is_some_and(|last| last.starts_with("HTTP/1."))
        || line.get(..5).is_some_and(|name| name.eq_ignore_ascii_case("host:"))
}

fn from_a_browser() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, "HTTP or TLS")
}

fn invalid_data(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}
