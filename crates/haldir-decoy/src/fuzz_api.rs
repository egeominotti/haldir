//! What `fuzz/fuzz_targets/fuzz_decoy_*.rs` call: the code that reads from a connection and answers, without the
//! connection. Each function returns how many bytes the visitor would get.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};

use haldir_core::{CanaryEngine, HaldirConfig, KeyRing};
use haldir_enforce::BanTable;

use crate::elastic_http::{Read, read_request};
use crate::mysql_wire::{Client, Packet, read_packet};
use crate::persist::{DecoyState, ensure_decoy_canaries};
use crate::postgres_extended::Extended;
use crate::postgres_wire::{read_message, read_startup};
use crate::redis_wire::read_command;

const VISITOR: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
/// More than this would only repeat itself.
const MAX_COMMANDS: usize = 64;
const NOW_MS: u64 = 1_798_632_000_123;

/// A node like any other, without a database of its own.
fn node() -> &'static DecoyState {
    static NODE: OnceLock<DecoyState> = OnceLock::new();
    NODE.get_or_init(|| {
        let secret = [0x5a; 32];
        let engine = Arc::new(CanaryEngine::new(KeyRing::new(1, [0x42; 32], Vec::new()), Vec::new()));
        let (engine, canaries) = ensure_decoy_canaries(&engine, None, &secret);
        DecoyState::new(Arc::new(HaldirConfig::default()), Arc::new(BanTable::new(Vec::new())), engine, canaries, None, secret)
    })
}

/// Bytes in memory never let a reader wait. `None` if it would wait after all.
fn at_once<T>(reading: impl Future<Output = T>) -> Option<T> {
    match std::pin::pin!(reading).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(read) => Some(read),
        Poll::Pending => None,
    }
}

/// Commands of one connection.
pub fn fuzz_parse_redis_bytes(mut data: &[u8]) -> usize {
    let state = node();
    let session = crate::redis_store::Session::new(7, "192.0.2.7:4711".to_owned(), NOW_MS / 1_000);
    let mut talk = crate::redis::Talk { session, keys: state.keys_of(VISITOR) };
    let mut size = 0;
    for _ in 0..MAX_COMMANDS {
        let Some(Ok(Some(args))) = at_once(read_command(&mut data)) else { break };
        if args.is_empty() { continue; }
        let sending = talk.answer(state, &args, NOW_MS);
        size += sending.bytes.len();
        if sending.ends { break; }
    }
    size
}

/// The first packet of a client, and then its commands.
pub fn fuzz_parse_mysql_bytes(mut data: &[u8]) -> usize {
    let state = node();
    let mut client = match at_once(read_packet(&mut &*data)) {
        Some(Ok(Some(Packet::Of(1, body)))) => {
            let client = Client::read(&body, crate::mysql_catalog::version(&state.company));
            data = data.get(4 + body.len()..).unwrap_or_default();
            client.unwrap_or_default()
        }
        _ => Client::default(),
    };
    client.many_questions = true;
    let session = crate::mysql_reply::Session {
        user: "root".to_owned(), password: String::new(), host: VISITOR.to_string(), port: 4711, connection: 7, database: Some(state.company.database.clone()), in_transaction: false, commands: 0, failed: None,
    };
    let mut talk = crate::mysql::Talk { session, client, keys: state.keys_of(VISITOR) };
    let mut size = 0;
    for _ in 0..MAX_COMMANDS {
        let Some(Ok(Some(Packet::Of(number, body)))) = at_once(read_packet(&mut data)) else { break };
        let sending = talk.answer(state, number, &body);
        size += sending.bytes.len();
        if sending.ends { break; }
    }
    size
}

/// The first message of a client, and then its questions in both protocols.
pub fn fuzz_parse_postgres_bytes(mut data: &[u8]) -> usize {
    let state = node();
    if let Some(Ok(Some(hello))) = at_once(read_startup(&mut &*data)) { data = data.get(4 + hello.len()..).unwrap_or_default(); }
    let session = crate::postgres_reply::Session {
        user: "postgres".to_owned(), password: "postgres".to_owned(), database: state.company.database.clone(), address: VISITOR, port: 4711, pid: 77, began: NOW_MS / 1_000, settings: Vec::new(), block: b'I',
    };
    let mut talk = crate::postgres::Talk { session, extended: Extended::default(), keys: state.keys_of(VISITOR) };
    let mut size = 0;
    for _ in 0..MAX_COMMANDS {
        let Some(Ok(Some((tag, body)))) = at_once(read_message(&mut data)) else { break };
        let sending = talk.answer(state, tag, &body);
        size += sending.bytes.len();
        if sending.ends { break; }
    }
    size
}

/// Requests of one connection.
pub fn fuzz_parse_elastic_bytes(mut data: &[u8]) -> usize {
    let state = node();
    let keys = state.keys_of(VISITOR);
    let mut size = 0;
    for _ in 0..MAX_COMMANDS {
        let mut read = match at_once(read_request(&mut data, 8_192)) {
            None | Some(Err(_) | Ok(Read::End | Read::Tls)) => break,
            Some(Ok(read)) => read,
        };
        if let Read::TooLong(request) = &mut read {
            at_once(request.read_rest(&mut data));
            size += usize::from(request.any_page_can_send_it());
        }
        let sending = crate::elastic::respond(state, &keys, &read, NOW_MS / 1_000);
        size += sending.bytes.len();
        if sending.ends { break; }
    }
    size
}
