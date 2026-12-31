//! The fake PostgreSQL: a hot standby, which answers questions and changes nothing.

use haldir_core::{KeySet, ReaderKeys};
use tokio::net::TcpStream;

use crate::logins::{Attempt, Login};
use crate::persist::{DecoyState, now_unix_ms, sanitize_decoy_text};
use crate::postgres_extended::Extended;
use crate::postgres_facts::{Error, release};
use crate::postgres_reply::Session;
use crate::postgres_wire::{proves, push, read_message, read_startup, setting, split_text};
use crate::record::Key;
use crate::server::network_key;
use crate::sql_budget::Budget;
use crate::visit::{Sending, Visit, checked};

const PROTOCOL_3: u32 = 196_608;
const SSL_REQUEST: u32 = 80_877_103;
const GSS_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

/// Somebody who has logged in.
pub(crate) struct Talk {
    pub(crate) session: Session,
    pub(crate) extended: Extended,
    pub(crate) keys: ReaderKeys,
}

impl Talk {
    /// What a message leads to.
    pub(crate) fn answer(&mut self, state: &DecoyState, tag: u8, body: &[u8]) -> Sending {
        let budget = Budget::default();
        let (mut bytes, wait, question) = match tag {
            b'X' => return Sending { ends: true, ..Sending::default() },
            b'Q' if self.extended.has_failed() => return Sending::default(),
            b'Q' => {
                let question = parse_cstr_lossy(body);
                let (bytes, wait) = self.session.simple(state, &self.keys, &question, &budget);
                (bytes, wait, Some(question))
            }
            b'P' | b'B' | b'D' | b'E' | b'C' | b'S' | b'H' | b'd' | b'c' | b'f' | b'F' => {
                let reply = self.extended.handle(state, &self.keys, &mut self.session, tag, body, &budget);
                (reply.bytes, reply.wait, reply.question)
            }
            other => {
                let error = Error::fatal("08P01", "frontend", format!("invalid frontend message type {other}"));
                let mut bytes = Vec::new();
                push(&mut bytes, b'E', &error.fields(release(&state.company), "", false));
                return Sending { bytes, ends: true, ..Sending::default() };
            }
        };
        let keys = checked(state, &self.keys, &bytes).map(|keys| keys.and(budget.shown())).unwrap_or_else(|| {
            bytes = Vec::new();
            self.session.fail(&mut bytes, release(&state.company), &Error::too_hard(), "");
            if tag == b'Q' { push(&mut bytes, b'Z', &[self.session.block]); } else { self.extended.fail(); }
            KeySet::NONE
        });
        bytes.shrink_to_fit();
        Sending { bytes, wait, detail: question.map(|question| classify_pg_query(&question).to_owned()), keys, ends: false }
    }
}

async fn read(visit: &mut Visit, stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    visit.within(read_message(stream)).await?.ok()?
}

pub(crate) async fn handle_postgres_connection(stream: &mut TcpStream, mut visit: Visit) {
    let Some(mut talk) = login(stream, &mut visit).await else { return };
    for _ in 0..visit.state.commands_per_session() {
        let Some((tag, body)) = read(&mut visit, stream).await else { return };
        let answer = visit.compute(move |state| {
            let sending = talk.answer(state, tag, &body);
            (talk, sending)
        });
        let Some((back, sending)) = answer.await else { return };
        talk = back;
        if !visit.send(stream, sending, false).await { return; }
    }
}

/// Everything up to the first question. `None` if nobody got in.
async fn login(stream: &mut TcpStream, visit: &mut Visit) -> Option<Talk> {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let state = std::sync::Arc::clone(&visit.state);
    let release = release(&state.company);
    let refuse = |error: Error| {
        let mut bytes = Vec::new();
        push(&mut bytes, b'E', &error.fields(release, "", false));
        bytes
    };
    // It says no to TLS and to Kerberos, and then hears the real first message.
    let mut asked = 0;
    let (number, body) = loop {
        let body = visit.within(read_startup(stream)).await?.ok()??;
        let (number, rest) = body.split_first_chunk::<4>().map(|(number, rest)| (u32::from_be_bytes(*number), rest.to_vec()))?;
        let no = match number { SSL_REQUEST => b"N", GSS_REQUEST => b"G", _ => break (number, rest) };
        asked += 1;
        if asked > 2 || !visit.write(stream, no).await { return None; }
    };
    if number == CANCEL_REQUEST { return None; }
    if number >> 16 != 3 {
        // Version 2 has errors of another form, so nothing is said to it.
        if number >> 16 != 2 {
            visit.write(stream, &refuse(Error::fatal("0A000", "protocol", format!("unsupported frontend protocol {}.{}: server supports 2.0 to 3.0", number >> 16, number & 0xffff)))).await;
        }
        return None;
    }
    let mut hello = Vec::new();
    // Of a later version it knows no more than 3.0, and says so.
    if number != PROTOCOL_3 { push(&mut hello, b'v', &[0, 3, 0, 0, 0, 0, 0, 0]); }
    let allowed = state.policy().http.allowed_origin.clone();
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
            "application_name" => settings.push(("application_name".to_owned(), sanitize_decoy_text(&value, &allowed, ""))),
            _ => {}
        }
    }
    if user.is_empty() {
        visit.write(stream, &refuse(Error::fatal("28000", "no_user", "no PostgreSQL user name specified in startup packet"))).await;
        return None;
    }
    if database.is_empty() { database.clone_from(&user); }

    let pid = state.next_postgres_pid();
    let digest = blake3::keyed_hash(&state.node_secret, &pid.to_le_bytes());
    let [a, b, c, d, cancel @ ..] = *digest.as_bytes();
    let salt = [a, b, c, d];
    push(&mut hello, b'R', &[0, 0, 0, 5, a, b, c, d]);
    if !visit.write(stream, &hello).await { return None; }
    let (tag, proof) = read(visit, stream).await?;
    if tag != b'p' { return None; }

    let keys = state.keys_of(visit.ip);
    let app = state.company.db_user.as_str();
    let attempt = Attempt {
        visitor: network_key(visit.ip, &state.policy()), service: visit.service, user: &user,
        users: &["postgres", "admin", app], app: (app, &keys.api_key), without_password: false,
    };
    let proof = parse_cstr_lossy(&proof);
    let login = state.logins.check(&attempt, |password| proves(&proof, &user, salt, password));
    visit.record("handshake", if login == Login::WithKey { Key::Used } else { Key::None }, true).await;
    let password = match login {
        Login::Refused => {
            let msg = sanitize_decoy_text(
                &format!("password authentication failed for user \"{user:.63}\""),
                &allowed,
                "password authentication failed",
            );
            visit.write(stream, &refuse(Error::fatal("28P01", "auth_failed", msg))).await;
            return None;
        }
        Login::Guessed(password) => password,
        Login::WithKey => keys.api_key.clone(),
    };
    if ![state.company.database.as_str(), "postgres", "template1"].contains(&database.as_str()) {
        let msg = sanitize_decoy_text(
            &format!("database \"{database:.63}\" does not exist"),
            &allowed,
            "database does not exist",
        );
        visit.write(stream, &refuse(Error::fatal("3D000", "no_database", msg))).await;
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
    if checked(&state, &keys, &welcome).is_none() {
        visit.write(stream, &refuse(Error::too_hard())).await;
        return None;
    }
    if !visit.write(stream, &welcome).await { return None; }
    let session = Session { user, password, database, address: visit.ip, port, pid, began: now_unix_ms() / 1_000, settings, block: b'I' };
    Some(Talk { session, extended: Extended::default(), keys })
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
