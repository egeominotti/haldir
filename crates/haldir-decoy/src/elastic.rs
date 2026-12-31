//! The fake Elasticsearch.

use std::time::Duration;

use haldir_core::{KeySet, ReaderKeys};
use tokio::io::BufReader;
use tokio::net::TcpStream;

use crate::elastic_data::Cluster;
use crate::elastic_facts::{Version, version};
use crate::elastic_http::{Read, Request, pretty, read_request};
use crate::elastic_reply::{Answer, answer};
use crate::persist::{DecoyState, now_unix_ms, sanitize_decoy_text};
use crate::record::Key;
use crate::visit::{Sending, Visit};

/// How long the rest of a request that is too long may take.
const REST_LINGER: Duration = Duration::from_millis(500);

/// What a request leads to, whether it is one or not.
pub(crate) fn respond(state: &DecoyState, keys: &ReaderKeys, read: &Read, now: u64) -> Sending {
    let cluster = Cluster::of(&state.company, keys, now);
    let (protocol, reply, detail, is_head, keep_alive) = match read {
        Read::Request(request) => {
            let (reply, detail) = reply_to(&cluster, request);
            let protocol = if request.protocol == "HTTP/1.0" { "HTTP/1.0" } else { "HTTP/1.1" };
            (protocol, reply, detail, request.method == "HEAD", request.keep_alive)
        }
        Read::TooLong(request) => (if request.is_line { "HTTP/1.0" } else { "HTTP/1.1" }, Answer::too_long(&cluster, request.is_line), "too_long".to_owned(), false, false),
        Read::Garbage | Read::Tls | Read::End => ("HTTP/1.0", Answer::illegal("text is empty (possibly HTTP/0.9)"), "not_http".to_owned(), false, false),
    };
    let allowed = state.policy().http.allowed_origin.clone();
    // Only what the visitor sent and reads again can be refused here.
    let checked = sanitize_decoy_text(&reply.body, &allowed, "");
    let reply = if checked.len() == reply.body.len() { reply } else { Answer::too_hard(&cluster) };
    let shown = if is_head { KeySet::NONE } else { keys.shown_in(&reply.body) };
    let bytes = write_answer(protocol, &reply, cluster.version, is_head).into_bytes();
    Sending { bytes, detail: Some(detail.to_ascii_lowercase()), keys: shown, ends: !keep_alive, ..Sending::default() }
}

pub(crate) async fn handle_elastic_connection(stream: &mut TcpStream, mut visit: Visit) {
    let keys = visit.state.keys_of(visit.ip);
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut enforced = false;
    let max_headers = version(&visit.state.company).max_headers();
    for _ in 0..visit.state.commands_per_session() {
        let read = match visit.within(read_request(&mut reader, max_headers)).await {
            Some(Ok(Read::End) | Err(_)) | None => return,
            Some(Ok(Read::Tls)) => return visit.record("tls_hello", Key::None, false).await,
            Some(Ok(Read::TooLong(mut request))) => {
                let _ = tokio::time::timeout(REST_LINGER, visit.within(request.read_rest(&mut reader))).await;
                Read::TooLong(request)
            }
            Some(Ok(read)) => read,
        };
        let any_page_can_send_it = match &read {
            Read::Request(request) => request.any_page_can_send_it,
            Read::TooLong(request) => request.any_page_can_send_it(),
            _ => false,
        };
        let keys = keys.clone();
        let Some(sending) = visit.compute(move |state| respond(state, &keys, &read, now_unix_ms() / 1_000)).await else { return };
        if !visit.send(&mut write_half, sending, !any_page_can_send_it && !enforced).await { return; }
        enforced |= !any_page_can_send_it;
    }
}

/// The answer, and what the event says about the question.
fn reply_to(cluster: &Cluster<'_>, request: &Request) -> (Answer, String) {
    if !request.protocol.starts_with("HTTP/1.") && !cluster.version.is_7() {
        let reason = format!("Unexpected http protocol version: {:.32}", request.protocol);
        return (Answer::illegal(&reason), "not_http".to_owned());
    }
    let (mut reply, params) = answer(cluster, request);
    if reply.is_json && (params.has("pretty") || reply.pretty && params.get("pretty").is_none()) { reply.body = pretty(&reply.body); }
    let path = request.target.split('?').next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let what = match (request.method.as_str(), parts.as_slice()) {
        _ if reply.status.starts_with("404") => "not_found".to_owned(),
        ("GET" | "HEAD", []) => "root".to_owned(),
        (_, [.., "_search"]) => "_search".to_owned(),
        ("GET" | "HEAD", [first, second, ..]) if first.starts_with('_') => format!("{first}_{second}"),
        ("GET" | "HEAD", [first, ..]) => if first.starts_with('_') { (*first).to_owned() } else { "index".to_owned() },
        (method, _) => format!("{method}:{path}"),
    };
    (reply, what)
}

fn write_answer(protocol: &str, reply: &Answer, version: &Version, is_head: bool) -> String {
    let protocol = if protocol == "HTTP/1.0" { "HTTP/1.0" } else { "HTTP/1.1" };
    let mut head = format!("{protocol} {}\r\n", reply.status);
    if !reply.allow.is_empty() { head.push_str(&format!("Allow: {}\r\n", reply.allow.join(","))); }
    let kind = match (reply.is_json, version.is_7()) {
        (true, true) => "application/json; charset=UTF-8",
        (true, false) => "application/json",
        (false, _) => "text/plain; charset=UTF-8",
    };
    head.push_str(&format!("X-elastic-product: Elasticsearch\r\ncontent-type: {kind}\r\n"));
    let (body, size) = (reply.body.as_str(), reply.body.len());
    match (reply.chunked && protocol != "HTTP/1.0", is_head) {
        (true, true) => format!("{head}Transfer-Encoding: chunked\r\n\r\n"),
        (true, false) if size == 0 => format!("{head}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        (true, false) => format!("{head}Transfer-Encoding: chunked\r\n\r\n{size:x}\r\n{body}\r\n0\r\n\r\n"),
        (false, _) => format!("{head}content-length: {size}\r\n\r\n{}", if is_head { "" } else { body }),
    }
}
