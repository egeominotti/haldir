//! The fake Elasticsearch.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::elastic_data::Cluster;
use crate::elastic_facts::Version;
use crate::elastic_http::{Read, Request, pretty, read_request};
use crate::elastic_reply::{Answer, answer};
use crate::persist::{DecoyState, SERVICE_ELASTICSEARCH, now_unix_ms, sanitize_decoy_text};
use crate::record::{Key, record_decoy_event};

pub(crate) async fn handle_elastic_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let keys = state.keys_of(client_ip);
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut enforced = false;
    for _ in 0..state.commands_per_session() {
        let read = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() { return; }
                continue;
            }
            read = tokio::time::timeout(idle_timeout, read_request(&mut reader)) => read,
        };
        let cluster = Cluster::of(&state.company, &keys, now_unix_ms() / 1_000);
        let (protocol, reply, detail, is_head, any_page_can_send_it, keep_alive) = match read {
            Ok(Ok(Read::Request(request))) => {
                let (reply, detail) = reply_to(&cluster, &request);
                (request.protocol, reply, detail, request.method == "HEAD", request.any_page_can_send_it, request.keep_alive)
            }
            Ok(Ok(Read::Tls)) => {
                record_decoy_event(&state, SERVICE_ELASTICSEARCH, client_ip, "tls_hello", Key::None, false).await;
                return;
            }
            Ok(Ok(Read::Garbage)) => ("HTTP/1.0".to_owned(), Answer::illegal("text is empty (possibly HTTP/0.9)"), "not_http".to_owned(), false, false, false),
            Ok(Ok(Read::TooLong)) => {
                let kind = if cluster.version.number == "7.17.9" { "too_long_frame_exception" } else { "too_long_http_line_exception" };
                let reply = Answer::error("400 Bad Request", kind, "An HTTP line is larger than 4096 bytes.", "");
                ("HTTP/1.1".to_owned(), reply, "too_long".to_owned(), false, false, false)
            }
            Ok(Ok(Read::End) | Err(_)) | Err(_) => return,
        };
        let allowed = state.policy().http.allowed_origin.clone();
        // Only what the visitor sent and reads again can be refused here.
        let checked = sanitize_decoy_text(&reply.body, &allowed, "");
        let reply = if checked.len() == reply.body.len() { reply } else { Answer::too_hard(&cluster) };
        let key = if is_head { Key::None } else { Key::shown_in(&reply.body, &keys) };
        record_decoy_event(
            &state, SERVICE_ELASTICSEARCH, client_ip, &detail.to_ascii_lowercase(), key, !any_page_can_send_it && !enforced,
        ).await;
        enforced |= !any_page_can_send_it;

        let bytes = write_answer(&protocol, &reply, cluster.version, is_head);
        let sent = tokio::time::timeout(idle_timeout, async {
            write_half.write_all(bytes.as_bytes()).await?;
            write_half.flush().await
        }).await;
        if !matches!(sent, Ok(Ok(()))) || !keep_alive { return; }
    }
}

/// The answer, and what the event says about the question.
fn reply_to(cluster: &Cluster<'_>, request: &Request) -> (Answer, String) {
    if !request.protocol.starts_with("HTTP/1.") && !cluster.version.is_7() {
        let reason = format!("Unexpected http protocol version: {:.32}", request.protocol);
        return (Answer::illegal(&reason), "not_http".to_owned());
    }
    let (mut reply, params) = answer(cluster, request);
    if params.has("pretty") || reply.pretty && params.get("pretty").is_none() { reply.body = pretty(&reply.body); }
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
