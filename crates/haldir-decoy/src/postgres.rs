//! The fake PostgreSQL: a hot standby, which answers questions and changes nothing.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::logins::{Attempt, Login};
use crate::persist::{DecoyState, SERVICE_POSTGRES, now_unix_ms, sanitize_decoy_text};
use crate::postgres_extended::Extended;
use crate::postgres_facts::{Error, release};
use crate::postgres_reply::Session;
use crate::postgres_wire::{proves, push, read_message, read_startup, setting, split_text};
use crate::record::{Key, record_decoy_event};
use crate::server::network_key;

const PROTOCOL_3: u32 = 196_608;
const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

struct Line<'s> {
    stream: &'s mut TcpStream,
    idle_timeout: Duration,
    shutdown: watch::Receiver<bool>,
}

impl Line<'_> {
    /// `None` when the connection is over.
    async fn startup(&mut self) -> Option<Vec<u8>> {
        tokio::select! {
            _ = self.shutdown.changed() => None,
            read = tokio::time::timeout(self.idle_timeout, read_startup(self.stream)) => read.ok()?.ok()?,
        }
    }

    async fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        tokio::select! {
            _ = self.shutdown.changed() => None,
            read = tokio::time::timeout(self.idle_timeout, read_message(self.stream)) => read.ok()?.ok()?,
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> bool {
        if bytes.is_empty() { return true; }
        let sent = tokio::time::timeout(self.idle_timeout, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        });
        matches!(sent.await, Ok(Ok(())))
    }

    async fn wait(&mut self, time: Duration) -> bool {
        if time.is_zero() { return true; }
        tokio::select! {
            _ = self.shutdown.changed() => false,
            () = tokio::time::sleep(time) => true,
        }
    }
}

pub(crate) async fn handle_postgres_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let mut line = Line { stream, idle_timeout, shutdown };
    let Some(mut session) = login(&mut line, client_ip, port, &state).await else { return };

    let keys = state.keys_of(client_ip);
    let release = release(&state.company);
    let mut extended = Extended::default();
    for _ in 0..state.commands_per_session() {
        let Some((tag, body)) = line.read().await else { return };
        let (bytes, wait, question) = match tag {
            b'X' => return,
            b'Q' if extended.has_failed() => continue,
            b'Q' => {
                let question = parse_cstr_lossy(&body);
                let (bytes, wait) = session.simple(&state, &keys, &question);
                (bytes, wait, Some(question))
            }
            b'P' | b'B' | b'D' | b'E' | b'C' | b'S' | b'H' | b'd' | b'c' | b'f' | b'F' => {
                let reply = extended.handle(&state, &keys, &mut session, tag, &body);
                (reply.bytes, reply.wait, reply.question)
            }
            other => {
                let error = Error::fatal("08P01", "frontend", format!("invalid frontend message type {other}"));
                let mut bytes = Vec::new();
                push(&mut bytes, b'E', &error.fields(release, "", false));
                line.write(&bytes).await;
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        // Only what the visitor sent and reads again can be refused here.
        let allowed = state.policy().http.allowed_origin.clone();
        let bytes = if sanitize_decoy_text(&text, &allowed, "").is_empty() && !text.is_empty() {
            let mut bytes = Vec::new();
            session.fail(&mut bytes, release, &Error::too_hard(), "");
            if tag == b'Q' { push(&mut bytes, b'Z', &[session.block]); } else { extended.fail(); }
            bytes
        } else {
            bytes.clone()
        };
        let shown = Key::shown_in(&String::from_utf8_lossy(&bytes), &keys);
        if let Some(question) = question {
            record_decoy_event(&state, SERVICE_POSTGRES, client_ip, classify_pg_query(&question), shown, false).await;
        } else if !matches!(shown, Key::None) {
            // A prepared question shows its rows later.
            record_decoy_event(&state, SERVICE_POSTGRES, client_ip, "select_query", shown, false).await;
        }
        if !line.wait(wait).await || !line.write(&bytes).await { return; }
    }
}

/// Everything up to the first question. `None` if nobody got in.
async fn login(line: &mut Line<'_>, client_ip: IpAddr, port: u16, state: &DecoyState) -> Option<Session> {
    let release = release(&state.company);
    let refuse = |error: Error| {
        let mut bytes = Vec::new();
        push(&mut bytes, b'E', &error.fields(release, "", false));
        bytes
    };
    // It says no to TLS and to Kerberos, and then hears the real first message.
    let mut asked = 0;
    let (number, body) = loop {
        let body = line.startup().await?;
        let (number, rest) = body.split_first_chunk::<4>().map(|(number, rest)| (u32::from_be_bytes(*number), rest.to_vec()))?;
        let no = match number { SSL_REQUEST => b"N", GSS_REQUEST => b"G", _ => break (number, rest) };
        asked += 1;
        if asked > 2 || !line.write(no).await { return None; }
    };
    if number == CANCEL_REQUEST { return None; }
    if number >> 16 != 3 {
        // Version 2 has errors of another form, so nothing is said to it.
        if number >> 16 != 2 {
            line.write(&refuse(Error::fatal("0A000", "protocol", format!("unsupported frontend protocol {}.{}: server supports 2.0 to 3.0", number >> 16, number & 0xffff)))).await;
        }
        return None;
    }
    let mut hello = Vec::new();
    // Of a later version it knows no more than 3.0, and says so.
    if number != PROTOCOL_3 { push(&mut hello, b'v', &[0, 3, 0, 0, 0, 0, 0, 0]); }
    let mut rest = body.as_slice();
    let (mut user, mut database, mut settings) = (String::new(), String::new(), Vec::new());
    while !rest.is_empty() && settings.len() < 8 {
        let (name, after) = split_text(rest);
        let (value, after) = split_text(after);
        rest = after;
        match name.as_str() {
            "" => break,
            "user" => user = value,
            "database" => database = value,
            "application_name" => settings.push(("application_name".to_owned(), value)),
            _ => {}
        }
    }
    if user.is_empty() {
        line.write(&refuse(Error::fatal("28000", "no_user", "no PostgreSQL user name specified in startup packet"))).await;
        return None;
    }
    if database.is_empty() { database.clone_from(&user); }

    let pid = state.next_postgres_pid();
    let digest = blake3::keyed_hash(&state.node_secret, &pid.to_le_bytes());
    let [a, b, c, d, cancel @ ..] = *digest.as_bytes();
    let salt = [a, b, c, d];
    push(&mut hello, b'R', &[0, 0, 0, 5, a, b, c, d]);
    if !line.write(&hello).await { return None; }
    let (tag, proof) = line.read().await?;
    if tag != b'p' { return None; }

    let keys = state.keys_of(client_ip);
    let app = state.company.db_user.as_str();
    let attempt = Attempt {
        visitor: network_key(client_ip, &state.policy()), service: SERVICE_POSTGRES, user: &user,
        users: &["postgres", "admin", app], app: (app, &keys.api_key), without_password: false,
    };
    let proof = parse_cstr_lossy(&proof);
    let login = state.logins.check(&attempt, |password| proves(&proof, &user, salt, password));
    let key = if login == Login::WithKey { Key::Used } else { Key::None };
    record_decoy_event(state, SERVICE_POSTGRES, client_ip, "handshake", key, true).await;
    let password = match login {
        Login::Refused => {
            line.write(&refuse(Error::fatal("28P01", "auth_failed", format!("password authentication failed for user \"{user:.63}\"")))).await;
            return None;
        }
        Login::Guessed(password) => password,
        Login::WithKey => keys.api_key.clone(),
    };
    if ![state.company.database.as_str(), "postgres", "template1"].contains(&database.as_str()) {
        line.write(&refuse(Error::fatal("3D000", "no_database", format!("database \"{database:.63}\" does not exist")))).await;
        return None;
    }

    let mut welcome = Vec::new();
    push(&mut welcome, b'R', &[0; 4]);
    let application = settings.first().map_or("", |(_, value)| value.as_str());
    let on = |on: bool| if on { "on" } else { "off" };
    for (name, value) in [
        ("application_name", application), ("client_encoding", "UTF8"), ("DateStyle", "ISO, MDY"), ("integer_datetimes", "on"), ("IntervalStyle", "postgres"), ("is_superuser", on(user != app)),
        ("server_encoding", "UTF8"), ("server_version", release.version), ("session_authorization", &user), ("standard_conforming_strings", "on"), ("TimeZone", "Etc/UTC"),
    ] {
        setting(&mut welcome, name, value);
    }
    let mut cancel_key = pid.to_be_bytes().to_vec();
    cancel_key.extend(cancel.iter().take(4));
    push(&mut welcome, b'K', &cancel_key);
    push(&mut welcome, b'Z', b"I");
    if !line.write(&welcome).await { return None; }
    Some(Session { user, password, database, address: client_ip, port, pid, began: now_unix_ms() / 1_000, settings, block: b'I' })
}

pub(crate) fn classify_pg_query(query: &str) -> &'static str {
    let upper = query.trim().to_ascii_uppercase();
    if upper.contains("VERSION") { "select_version" }
    else if upper.contains("PG_TABLES") || upper.contains("INFORMATION_SCHEMA") { "list_tables" }
    else if upper.contains("PG_DATABASE") { "list_databases" }
    else if upper.starts_with("SELECT") { "select_query" }
    else { "query" }
}

pub(crate) fn parse_cstr_lossy(payload: &[u8]) -> String {
    let slice = payload.split(|&b| b == 0).next().unwrap_or(payload);
    String::from_utf8_lossy(slice).into_owned()
}
