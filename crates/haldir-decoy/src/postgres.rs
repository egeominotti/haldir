use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::CanaryKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::persist::{DecoyState, SERVICE_POSTGRES, record_decoy_event, sanitize_decoy_text};
use crate::postgres_extended::ExtendedQuery;
use crate::server::{MAX_COMMANDS_PER_SESSION, MAX_LINE_BYTES};

const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
const PG_PROTOCOL_V3: u32 = 196_608;
const PG_SERVER_VERSION: &str = "16.4 (Ubuntu 16.4-0ubuntu0.24.04.1)";

pub(crate) async fn handle_postgres_connection(
    mut stream: TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if read_startup_packet(&mut stream, idle_timeout, &mut shutdown_rx).await.is_none() { return; }
    if !write_all_timed(&mut stream, idle_timeout, &build_auth_cleartext_packet()).await { return; }
    let Some((b'p', _)) = read_frontend_msg(&mut stream, idle_timeout, &mut shutdown_rx).await else { return; };

    record_decoy_event(
        &state, SERVICE_POSTGRES, client_ip, "handshake",
        state.canaries.postgres.canary_id, CanaryKind::AwsAccessKey, true,
    ).await;

    if !write_all_timed(&mut stream, idle_timeout, &build_post_auth_batch(&state)).await { return; }

    let mut extended = ExtendedQuery::default();
    for _ in 0..MAX_COMMANDS_PER_SESSION {
        let Some((tag, payload)) = read_frontend_msg(&mut stream, idle_timeout, &mut shutdown_rx).await else { break; };
        match tag {
            b'X' => break,
            b'Q' if !extended.skips_until_sync() => {
                let query = parse_cstr_lossy(&payload);
                record_query(&state, client_ip, &query).await;
                if !write_all_timed(&mut stream, idle_timeout, &build_query_reply(&state, &query)).await { break; }
            }
            _ => {
                let (reply, new_query) = extended.handle(&state, tag, &payload);
                if let Some(query) = new_query { record_query(&state, client_ip, &query).await; }
                if !write_all_timed(&mut stream, idle_timeout, &reply).await { break; }
            }
        }
    }
}

async fn record_query(state: &DecoyState, client_ip: IpAddr, query: &str) {
    record_decoy_event(
        state, SERVICE_POSTGRES, client_ip, classify_pg_query(query),
        state.canaries.postgres.canary_id, CanaryKind::AwsAccessKey, false,
    ).await;
}

async fn read_startup_packet(
    stream: &mut TcpStream, idle_timeout: Duration, shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<Vec<u8>> {
    for _ in 0..2 {
        let body = read_startup_frame(stream, idle_timeout, shutdown_rx).await?;
        if body.len() < 4 { return None; }
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        if code == PG_SSL_REQUEST_CODE {
            if !write_all_timed(stream, idle_timeout, b"N").await { return None; }
            continue;
        }
        return (code == PG_PROTOCOL_V3).then_some(body);
    }
    None
}

async fn read_startup_frame(
    stream: &mut TcpStream, idle_timeout: Duration, shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<Vec<u8>> {
    tokio::select! {
        _ = shutdown_rx.changed() => None,
        res = tokio::time::timeout(idle_timeout, async {
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let total = u32::from_be_bytes(len_buf) as usize;
            if !(8..=MAX_LINE_BYTES).contains(&total) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pg startup length"));
            }
            let mut payload = vec![0u8; total - 4];
            stream.read_exact(&mut payload).await?;
            Ok(payload)
        }) => res.ok().and_then(Result::ok)
    }
}

async fn read_frontend_msg(
    stream: &mut TcpStream, idle_timeout: Duration, shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<(u8, Vec<u8>)> {
    tokio::select! {
        _ = shutdown_rx.changed() => None,
        res = tokio::time::timeout(idle_timeout, async {
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await?;
            let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if !(4..=MAX_LINE_BYTES).contains(&total) {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pg msg length"));
            }
            let mut payload = vec![0u8; total - 4];
            stream.read_exact(&mut payload).await?;
            Ok((hdr[0], payload))
        }) => res.ok().and_then(Result::ok)
    }
}

async fn write_all_timed(stream: &mut TcpStream, idle_timeout: Duration, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(idle_timeout, async {
            stream.write_all(bytes).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

pub(crate) fn classify_pg_query(query: &str) -> &'static str {
    let upper = query.trim().to_ascii_uppercase();
    if upper.contains("VERSION") { "select_version" }
    else if upper.contains("PG_TABLES") || upper.contains("INFORMATION_SCHEMA") { "list_tables" }
    else if upper.contains("PG_DATABASE") { "list_databases" }
    else if upper.starts_with("SELECT") { "select_query" }
    else { "query" }
}

pub(crate) fn build_query_reply(state: &DecoyState, query: &str) -> Vec<u8> {
    let upper = query.trim().to_ascii_uppercase();
    let allowed = &state.policy().http.allowed_origin;
    let creds = &state.canaries.postgres;

    if upper.contains("VERSION") {
        let rows = [vec![format!("PostgreSQL {PG_SERVER_VERSION} on x86_64-pc-linux-gnu")]];
        return build_resultset(&["version"], &rows, "SELECT 1");
    }
    if upper.contains("PG_DATABASE") {
        let rows = [
            vec!["postgres".to_owned()],
            vec!["billing_prod".to_owned()],
            vec!["auth_core".to_owned()],
        ];
        return build_resultset(&["datname"], &rows, "SELECT 3");
    }
    if upper.contains("PG_TABLES") || upper.contains("INFORMATION_SCHEMA") {
        let rows = [
            vec!["public".to_owned(), "users".to_owned()],
            vec!["public".to_owned(), "api_credentials".to_owned()],
            vec!["public".to_owned(), "aws_integrations".to_owned()],
        ];
        return build_resultset(&["schemaname", "tablename"], &rows, "SELECT 3");
    }
    if upper.starts_with("SELECT") {
        let rows = [
            vec!["aws_access_key_id".to_owned(), sanitize_decoy_text(&creds.aws_canary.token, allowed, "redacted")],
            vec!["aws_secret_access_key".to_owned(), sanitize_decoy_text(creds.aws_secret(), allowed, "redacted")],
            vec!["billing_api_key".to_owned(), sanitize_decoy_text(&creds.api_key, allowed, "redacted")],
            vec!["ops_bearer_token".to_owned(), sanitize_decoy_text(&creds.bearer_token, allowed, "redacted")],
        ];
        return build_resultset(&["service", "credential"], &rows, "SELECT 4");
    }
    let mut out = build_command_complete("OK");
    out.extend_from_slice(&build_ready_for_query());
    out
}

fn build_auth_cleartext_packet() -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(b'R');
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(&3u32.to_be_bytes());
    out
}

fn build_post_auth_batch(state: &DecoyState) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    // AuthenticationOk (type = 0)
    out.push(b'R');
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());

    for (k, v) in [
        ("server_version", PG_SERVER_VERSION),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("TimeZone", "UTC"),
    ] {
        push_param_status(&mut out, k, v);
    }
    // Deterministic per-connection BackendKeyData
    let seq = state.next_postgres_pid();
    let secret = blake3::keyed_hash(&state.node_secret, &seq.to_le_bytes());
    let sb = secret.as_bytes();
    let secret_key = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]);
    out.push(b'K');
    out.extend_from_slice(&12u32.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&secret_key.to_be_bytes());

    out.extend_from_slice(&build_ready_for_query());
    out
}

fn push_param_status(buf: &mut Vec<u8>, key: &str, val: &str) {
    let len = 4 + key.len() + 1 + val.len() + 1;
    buf.push(b'S');
    buf.extend_from_slice(&(len as u32).to_be_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.push(0);
    buf.extend_from_slice(val.as_bytes());
    buf.push(0);
}

fn build_resultset(columns: &[&str], rows: &[Vec<String>], tag: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    // RowDescription ('T')
    let mut rd = Vec::new();
    rd.extend_from_slice(&(columns.len() as u16).to_be_bytes());
    for col in columns {
        rd.extend_from_slice(col.as_bytes());
        rd.push(0);
        rd.extend_from_slice(&0u32.to_be_bytes()); // table OID
        rd.extend_from_slice(&0u16.to_be_bytes()); // attr num
        rd.extend_from_slice(&25u32.to_be_bytes()); // TEXTOID
        rd.extend_from_slice(&(-1i16).to_be_bytes()); // typlen
        rd.extend_from_slice(&(-1i32).to_be_bytes()); // atttypmod
        rd.extend_from_slice(&0u16.to_be_bytes()); // text format
    }
    push_pg_frame(&mut out, b'T', &rd);

    // DataRow ('D')
    for row in rows {
        let mut dr = Vec::new();
        dr.extend_from_slice(&(row.len() as u16).to_be_bytes());
        for cell in row {
            dr.extend_from_slice(&(cell.len() as u32).to_be_bytes());
            dr.extend_from_slice(cell.as_bytes());
        }
        push_pg_frame(&mut out, b'D', &dr);
    }
    out.extend_from_slice(&build_command_complete(tag));
    out.extend_from_slice(&build_ready_for_query());
    out
}

fn build_command_complete(tag: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(tag.len() + 1);
    payload.extend_from_slice(tag.as_bytes());
    payload.push(0);
    let mut out = Vec::with_capacity(5 + payload.len());
    push_pg_frame(&mut out, b'C', &payload);
    out
}

pub(crate) fn build_ready_for_query() -> [u8; 6] {
    [b'Z', 0, 0, 0, 5, b'I']
}

pub(crate) fn push_pg_frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

pub(crate) fn parse_cstr_lossy(payload: &[u8]) -> String {
    let slice = payload.split(|&b| b == 0).next().unwrap_or(payload);
    String::from_utf8_lossy(slice).into_owned()
}
