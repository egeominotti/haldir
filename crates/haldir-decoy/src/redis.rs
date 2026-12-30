//! The fake Redis.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use haldir_core::ReaderKeys;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::persist::{DecoyState, SERVICE_REDIS, now_unix_ms, sanitize_decoy_text};
use crate::record::Key;
use crate::redis_data::entries;
use crate::redis_reply::{Asked, answer};
use crate::redis_store::Session;
use crate::redis_wire::{Bad, read_command};
use crate::visit::{Sending, Visit};

/// Input read and dropped after a protocol error (and for how long), so that closing does not reset
/// the connection before the client has seen the reply.
const MAX_REJECTED_INPUT_BYTES: u64 = 64 * 1024;
const REJECTED_INPUT_LINGER: Duration = Duration::from_millis(500);

pub(crate) struct Talk {
    pub(crate) session: Session,
    pub(crate) keys: ReaderKeys,
}

impl Talk {
    /// What a command leads to. It has at least a name.
    pub(crate) fn answer(&mut self, state: &DecoyState, args: &[String], now_ms: u64) -> Sending {
        let asked = Asked { state, entries: entries(&state.company, &self.keys, now_ms), now_ms };
        let (reply, ends) = answer(&asked, &mut self.session, args);
        let mut text = String::new();
        reply.write(self.session.resp3, &mut text);
        // Only what the visitor wrote can be refused here. A full cache loses values like this.
        let text = sanitize_decoy_text(&text, &state.policy().http.allowed_origin, if self.session.resp3 { "_\r\n" } else { "$-1\r\n" });
        Sending { keys: self.keys.shown_in(&text), detail: Some(detail(args)), bytes: text.into_bytes(), ends, ..Sending::default() }
    }
}

/// Redis counts its clients. How many there were before says how long it has been running.
fn next_client(state: &DecoyState) -> u64 {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let before = state.uptime_secs(SERVICE_REDIS) / state.company.number("redis connections", 7, 90);
    before + COUNT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) async fn handle_redis_connection(stream: &mut TcpStream, mut visit: Visit) {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let session = Session::new(next_client(&visit.state), SocketAddr::new(visit.ip, port).to_string(), now_unix_ms() / 1_000);
    let mut talk = Talk { session, keys: visit.state.keys_of(visit.ip) };
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut enforced = false;

    for _ in 0..visit.state.commands_per_session() {
        let args = match visit.within(read_command(&mut reader)).await {
            Some(Ok(Some(args))) if args.is_empty() => continue,
            Some(Ok(Some(args))) => args,
            Some(Err(Bad::Protocol(reason))) => {
                visit.record("malformed_command", Key::None, !enforced).await;
                let _ = tokio::time::timeout(REJECTED_INPUT_LINGER.min(visit.idle_timeout), async {
                    write_half.write_all(format!("-ERR Protocol error: {reason}\r\n").as_bytes()).await?;
                    write_half.shutdown().await?;
                    let mut rest = reader.take(MAX_REJECTED_INPUT_BYTES);
                    tokio::io::copy_buf(&mut rest, &mut tokio::io::sink()).await
                }).await;
                return;
            }
            // A web page can make the browser of its visitor send this. Real Redis hangs up as well.
            Some(Err(Bad::Browser)) => return visit.record("http_or_tls", Key::None, false).await,
            Some(Ok(None) | Err(Bad::Gone)) | None => return,
        };
        let answer = visit.compute(move |state| {
            let sending = talk.answer(state, &args, now_unix_ms());
            (talk, sending)
        });
        let Some((back, sending)) = answer.await else { return };
        talk = back;
        if !visit.send(&mut write_half, sending, !enforced).await { return; }
        enforced = true;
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
