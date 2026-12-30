//! The fake MariaDB: a copy that only reads, as the reports of many companies have one.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::logins::{Attempt, Login};
use crate::mysql_reply::{Reply, Session};
use crate::mysql_catalog::version;
use crate::mysql_wire::{Client, NATIVE, Packets, greeting, proves, read_packet};
use crate::persist::{DecoyState, SERVICE_MYSQL, sanitize_decoy_text};
use crate::record::{Key, record_decoy_event};
use crate::server::network_key;

/// The limit that `max_statement_time` names.
const TIME_LIMIT: Duration = Duration::from_secs(1);

struct Line<'s> {
    stream: &'s mut TcpStream,
    idle_timeout: Duration,
    shutdown: watch::Receiver<bool>,
}

impl Line<'_> {
    async fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        tokio::select! {
            _ = self.shutdown.changed() => None,
            read = tokio::time::timeout(self.idle_timeout, read_packet(self.stream)) => read.ok()?.ok()?,
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> bool {
        let sent = tokio::time::timeout(self.idle_timeout, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        });
        matches!(sent.await, Ok(Ok(())))
    }

    async fn wait(&mut self, time: Duration) -> bool {
        tokio::select! {
            _ = self.shutdown.changed() => false,
            () = tokio::time::sleep(time) => true,
        }
    }
}

pub(crate) async fn handle_mysql_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    shutdown: watch::Receiver<bool>,
) {
    let port = stream.peer_addr().map_or(0, |addr| addr.port());
    let mut line = Line { stream, idle_timeout, shutdown };
    let connection = state.next_mysql_conn_id();
    let salt = salt_of(&state.node_secret, connection);
    let mut hello = Packets::after(u8::MAX, &Client::default());
    hello.push(&greeting(version(&state.company), connection, &salt));
    if !line.write(&hello.bytes).await { return; }

    let Some((number, body)) = line.read().await else { return };
    let mut answer = Packets::after(number, &Client::default());
    if number != 1 {
        // HTTP, or another protocol.
        record_decoy_event(&state, SERVICE_MYSQL, client_ip, "handshake", Key::None, true).await;
        let mut answer = Packets::after(0, &Client::default());
        answer.error(1156, "08S01", "Got packets out of order");
        line.write(&answer.bytes).await;
        return;
    }
    let Some(mut client) = Client::read(&body, version(&state.company)) else {
        record_decoy_event(&state, SERVICE_MYSQL, client_ip, "handshake", Key::None, true).await;
        answer.error(1043, "08S01", "Bad handshake");
        line.write(&answer.bytes).await;
        return;
    };
    let mut last = number;
    if client.plugin.as_deref().is_some_and(|plugin| plugin != NATIVE) {
        let mut body = vec![0xfe];
        body.extend_from_slice(NATIVE.as_bytes());
        body.push(0);
        body.extend_from_slice(&salt);
        body.push(0);
        answer.push(&body);
        if !line.write(&answer.bytes).await { return; }
        let Some((number, proof)) = line.read().await else { return };
        (client.proof, last) = (proof, number);
    }

    let keys = state.keys_of(client_ip);
    let app = state.company.db_user.as_str();
    let attempt = Attempt {
        visitor: network_key(client_ip, &state.policy()), service: SERVICE_MYSQL, user: &client.user,
        users: &["root", "admin", app], app: (app, &keys.api_key), without_password: true,
    };
    let login = state.logins.check(&attempt, |password| proves(&client.proof, &salt, password));
    let key = if login == Login::WithKey { Key::Used } else { Key::None };
    record_decoy_event(&state, SERVICE_MYSQL, client_ip, "handshake", key, true).await;
    let mut answer = Packets::after(last, &client);
    let password = match login {
        Login::Refused => {
            let using = if client.proof.is_empty() { "NO" } else { "YES" };
            answer.error(1045, "28000", &format!("Access denied for user '{:.80}'@'{client_ip}' (using password: {using})", client.user));
            line.write(&answer.bytes).await;
            return;
        }
        Login::Guessed(password) => password,
        Login::WithKey => keys.api_key.clone(),
    };
    let mut session = Session { user: client.user.clone(), password, host: client_ip.to_string(), port, connection, database: None, in_transaction: false, failed: None };
    match client.database.as_deref().map(|name| session.enter(&state, name)) {
        Some(Err((code, state, text))) => {
            answer.error(code, state, &text);
            line.write(&answer.bytes).await;
            return;
        }
        _ => answer.ok(),
    }
    if !line.write(&answer.bytes).await { return; }

    for _ in 0..state.commands_per_session() {
        let Some((number, body)) = line.read().await else { return };
        let Some((&command, rest)) = body.split_first() else { return };
        let mut answer = Packets::after(number, &client);
        let mut reply = Reply { packets: &mut answer, wait: Duration::ZERO, detail: None };
        if !session.command(&state, &keys, command, rest, client.many_questions, &mut reply) { return; }
        let (wait, detail) = (reply.wait.min(TIME_LIMIT), reply.detail);
        let text = String::from_utf8_lossy(&answer.bytes).into_owned();
        // Only what the visitor sent and reads again can be refused here.
        let allowed = state.policy().http.allowed_origin.clone();
        if sanitize_decoy_text(&text, &allowed, "").is_empty() && !text.is_empty() {
            answer = Packets::after(number, &client);
            answer.error(1969, "70100", "Query execution was interrupted (max_statement_time exceeded)");
        }
        if let Some(detail) = detail {
            record_decoy_event(&state, SERVICE_MYSQL, client_ip, detail, Key::shown_in(&text, &keys), false).await;
        }
        if !wait.is_zero() && !line.wait(wait).await { return; }
        if !line.write(&answer.bytes).await { return; }
    }
}

fn salt_of(node_secret: &[u8; 32], connection: u32) -> [u8; 20] {
    let digest = blake3::keyed_hash(node_secret, &connection.to_le_bytes());
    let mut salt = [0u8; 20];
    for (place, byte) in salt.iter_mut().zip(digest.as_bytes()) {
        *place = 0x21 + byte % 94;
    }
    salt
}
