//! The fake MariaDB: a copy that only reads, as the reports of many companies have one.

use std::time::Duration;

use haldir_core::{KeySet, ReaderKeys};
use tokio::net::TcpStream;

use crate::logins::{Attempt, Login};
use crate::mysql_catalog::version;
use crate::mysql_reply::{Reply, Session};
use crate::mysql_wire::{Client, NATIVE, Packet, Packets, greeting, proves, read_packet};
use crate::persist::{DecoyState, sanitize_decoy_text};
use crate::record::Key;
use crate::server::network_key;
use crate::sql_budget::Budget;
use crate::visit::{Sending, Visit, checked};

/// The limit that `max_statement_time` names.
const TIME_LIMIT: Duration = Duration::from_secs(1);

/// Somebody who has logged in.
pub(crate) struct Talk {
    pub(crate) session: Session,
    pub(crate) client: Client,
    pub(crate) keys: ReaderKeys,
}

impl Talk {
    /// What a command leads to.
    pub(crate) fn answer(&mut self, state: &DecoyState, number: u8, body: &[u8]) -> Sending {
        let Some((&command, rest)) = body.split_first() else { return Sending { ends: true, ..Sending::default() } };
        let budget = Budget::default();
        let mut packets = Packets::after(number, &self.client);
        let mut reply = Reply { packets: &mut packets, budget: &budget, wait: Duration::ZERO, detail: None };
        let ends = !self.session.command(state, &self.keys, command, rest, self.client.many_questions, &mut reply);
        let (wait, detail) = (reply.wait.min(TIME_LIMIT), reply.detail.map(str::to_owned));
        let mut bytes = packets.bytes;
        let keys = checked(state, &self.keys, &bytes).map(|keys| keys.and(budget.shown())).unwrap_or_else(|| {
            let mut refused = Packets::after(number, &self.client);
            refused.error(1969, "70100", "Query execution was interrupted (max_statement_time exceeded)");
            bytes = refused.bytes;
            KeySet::NONE
        });
        bytes.shrink_to_fit();
        Sending { bytes, wait, detail, keys, ends }
    }
}

async fn read(visit: &mut Visit, stream: &mut TcpStream) -> Option<Packet> {
    visit.within(read_packet(stream)).await?.ok()?
}

pub(crate) async fn handle_mysql_connection(stream: &mut TcpStream, mut visit: Visit) {
    let Some(mut talk) = login(stream, &mut visit).await else { return };
    for _ in 0..visit.state.commands_per_session() {
        let Some(Packet::Of(number, body)) = read(&mut visit, stream).await else { return };
        let answer = visit.compute(move |state| {
            let sending = talk.answer(state, number, &body);
            (talk, sending)
        });
        let Some((back, sending)) = answer.await else { return };
        talk = back;
        if !visit.send(stream, sending, false).await { return; }
    }
}

/// Everything up to the first command. `None` if nobody got in.
async fn login(stream: &mut TcpStream, visit: &mut Visit) -> Option<Talk> {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let state = std::sync::Arc::clone(&visit.state);
    let connection = state.next_mysql_conn_id();
    let salt = salt_of(&state.node_secret, connection);
    let mut hello = Packets::after(u8::MAX, &Client::default());
    hello.push(&greeting(version(&state.company), connection, &salt));
    if !visit.write(stream, &hello.bytes).await { return None; }

    let first = read(visit, stream).await?;
    let is_from_a_browser = first.is_from_a_browser();
    let Packet::Of(number @ 1, body) = first else {
        // Another protocol.
        visit.record(if is_from_a_browser { "http_or_tls" } else { "handshake" }, Key::None, !is_from_a_browser).await;
        let mut answer = Packets::after(0, &Client::default());
        answer.error(1156, "08S01", "Got packets out of order");
        visit.write(stream, &answer.bytes).await;
        return None;
    };
    let mut answer = Packets::after(number, &Client::default());
    let Some(mut client) = Client::read(&body, version(&state.company)) else {
        visit.record("handshake", Key::None, true).await;
        answer.error(1043, "08S01", "Bad handshake");
        visit.write(stream, &answer.bytes).await;
        return None;
    };
    let mut last = number;
    if client.plugin.as_deref().is_some_and(|plugin| plugin != NATIVE) {
        let mut body = vec![0xfe];
        body.extend_from_slice(NATIVE.as_bytes());
        body.push(0);
        body.extend_from_slice(&salt);
        body.push(0);
        answer.push(&body);
        let proof = if visit.write(stream, &answer.bytes).await { read(visit, stream).await } else { None };
        let Some(Packet::Of(number, proof)) = proof else {
            // They have named a user and tried a password, whether they stay or not.
            visit.record("handshake", Key::None, true).await;
            return None;
        };
        (client.proof, last) = (proof, number);
    }

    let keys = state.keys_of(visit.ip);
    let app = state.company.db_user.as_str();
    let attempt = Attempt {
        visitor: network_key(visit.ip, &state.policy()), service: visit.service, user: &client.user,
        users: &["root", "admin", app], app: (app, &keys.api_key), without_password: true,
    };
    let login = state.logins.check(&attempt, |password| proves(&client.proof, &salt, password));
    visit.record("handshake", if login == Login::WithKey { Key::Used } else { Key::None }, true).await;
    let allowed = state.policy().http.allowed_origin.clone();
    let mut answer = Packets::after(last, &client);
    let password = match login {
        Login::Refused => {
            let using = if client.proof.is_empty() { "NO" } else { "YES" };
            let raw = format!("Access denied for user '{:.80}'@'{}' (using password: {using})", client.user, visit.ip);
            let fallback = format!("Access denied for user ''@'{}' (using password: {using})", visit.ip);
            let msg = sanitize_decoy_text(&raw, &allowed, &fallback);
            answer.error(1045, "28000", &msg);
            visit.write(stream, &answer.bytes).await;
            return None;
        }
        Login::Guessed(password) => password,
        Login::WithKey => keys.api_key.clone(),
    };
    let mut session = Session { user: client.user.clone(), password, host: visit.ip.to_string(), port, connection, database: None, in_transaction: false, commands: 0, failed: None };
    let entered = client.database.as_deref().map_or(Ok(()), |name| session.enter(&state, name));
    match &entered {
        Ok(()) => answer.ok(),
        Err((code, sql_state, text)) => {
            let fallback = if *code == 1049 { "Unknown database ''" } else { "Access denied" };
            let msg = sanitize_decoy_text(text, &allowed, fallback);
            answer.error(*code, sql_state, &msg);
        }
    }
    (visit.write(stream, &answer.bytes).await && entered.is_ok()).then_some(Talk { session, client, keys })
}

fn salt_of(node_secret: &[u8; 32], connection: u32) -> [u8; 20] {
    let digest = blake3::keyed_hash(node_secret, &connection.to_le_bytes());
    let mut salt = [0u8; 20];
    for (place, byte) in salt.iter_mut().zip(digest.as_bytes()) {
        *place = 0x21 + byte % 94;
    }
    salt
}
