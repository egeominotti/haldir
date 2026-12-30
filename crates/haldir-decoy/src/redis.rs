//! The fake Redis.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::persist::{DecoyState, SERVICE_REDIS, now_unix_ms, sanitize_decoy_text};
use crate::record::{Key, record_decoy_event};
use crate::redis_data::entries;
use crate::redis_reply::{Asked, answer};
use crate::redis_store::Session;
use crate::redis_wire::{Bad, read_command};

/// Input read and dropped after a protocol error (and for how long), so that closing does not reset
/// the connection before the client has seen the reply.
const MAX_REJECTED_INPUT_BYTES: u64 = 64 * 1024;
const REJECTED_INPUT_LINGER: Duration = Duration::from_millis(500);

/// Redis counts its clients. How many there were before says how long it has been running.
fn next_client(state: &DecoyState) -> u64 {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let before = state.uptime_secs(SERVICE_REDIS) / state.company.number("redis connections", 7, 90);
    before + COUNT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) async fn handle_redis_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let mut session = Session::new(next_client(&state), SocketAddr::new(client_ip, port).to_string(), now_unix_ms() / 1_000);
    let keys = state.keys_of(client_ip);
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut enforced = false;

    for _ in 0..state.commands_per_session() {
        let read = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() { break; }
                continue;
            }
            read = tokio::time::timeout(idle_timeout, read_command(&mut reader)) => read,
        };
        let args = match read {
            Ok(Ok(Some(args))) if args.is_empty() => continue,
            Ok(Ok(Some(args))) => args,
            Ok(Err(Bad::Protocol(reason))) => {
                record_decoy_event(&state, SERVICE_REDIS, client_ip, "malformed_command", Key::None, !enforced).await;
                let _ = tokio::time::timeout(REJECTED_INPUT_LINGER.min(idle_timeout), async {
                    write_half.write_all(format!("-ERR Protocol error: {reason}\r\n").as_bytes()).await?;
                    write_half.shutdown().await?;
                    let mut rest = reader.take(MAX_REJECTED_INPUT_BYTES);
                    tokio::io::copy_buf(&mut rest, &mut tokio::io::sink()).await
                }).await;
                break;
            }
            // A web page can make the browser of its visitor send this. Real Redis hangs up as well.
            Ok(Err(Bad::Browser)) => {
                record_decoy_event(&state, SERVICE_REDIS, client_ip, "http_or_tls", Key::None, false).await;
                break;
            }
            Ok(Ok(None) | Err(Bad::Gone)) | Err(_) => break,
        };

        let now = now_unix_ms() / 1_000;
        let asked = Asked { state: &state, entries: entries(&state.company, &keys, now), now };
        let (reply, ends) = answer(&asked, &mut session, &args);
        let mut text = String::new();
        reply.write(session.resp3, &mut text);
        // Only what the visitor wrote can be refused here. A full cache loses values like this.
        let text = sanitize_decoy_text(&text, &state.policy().http.allowed_origin, if session.resp3 { "_\r\n" } else { "$-1\r\n" });
        record_decoy_event(&state, SERVICE_REDIS, client_ip, &detail(&args), Key::shown_in(&text, &keys), !enforced).await;
        enforced = true;

        let write_ok = tokio::time::timeout(idle_timeout, async {
            write_half.write_all(text.as_bytes()).await?;
            write_half.flush().await
        }).await;
        if !matches!(write_ok, Ok(Ok(()))) || ends { break; }
    }
}

/// What the event says about a command.
fn detail(args: &[String]) -> String {
    let name = args[0].to_ascii_lowercase();
    match (name.as_str(), args.get(1)) {
        ("ping" | "auth" | "hello" | "client" | "quit" | "info" | "keys" | "config", _) => name,
        ("get", Some(key)) => format!("get:{key}"),
        ("get", None) => "get:missing".to_owned(),
        _ => format!("cmd:{name}"),
    }
}
