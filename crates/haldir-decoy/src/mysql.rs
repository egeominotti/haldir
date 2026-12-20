use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::CanaryKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::persist::{DecoyState, SERVICE_MYSQL, record_decoy_event, sanitize_decoy_text};
use crate::server::{MAX_COMMANDS_PER_SESSION, MAX_LINE_BYTES};

const MYSQL_SERVER_VERSION: &str = "8.0.36-0ubuntu0.24.04.1";
const MYSQL_AUTH_PLUGIN: &str = "mysql_native_password";
const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0e;
const OK_PAYLOAD: [u8; 7] = [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
const EOF_PAYLOAD: [u8; 5] = [0xfe, 0x00, 0x00, 0x02, 0x00];

pub(crate) async fn handle_mysql_connection(
    mut stream: TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let handshake = build_handshake_v10_payload(&state);
    if !write_timed(&mut stream, idle_timeout, 0, &handshake).await {
        return;
    }

    let Some((hs_seq, _)) = read_timed(&mut stream, idle_timeout, &mut shutdown_rx).await else {
        return;
    };
    record_decoy_event(
        &state, SERVICE_MYSQL, client_ip, "handshake",
        state.canaries.mysql.canary_id, CanaryKind::AwsAccessKey, true,
    ).await;

    if !write_timed(&mut stream, idle_timeout, hs_seq.wrapping_add(1), &OK_PAYLOAD).await {
        return;
    }

    for _ in 0..MAX_COMMANDS_PER_SESSION {
        let Some((req_seq, payload)) = read_timed(&mut stream, idle_timeout, &mut shutdown_rx).await else {
            break;
        };
        let Some(&cmd) = payload.first() else { break };
        let reply_seq = req_seq.wrapping_add(1);
        match cmd {
            COM_QUIT => break,
            COM_PING => {
                if !write_timed(&mut stream, idle_timeout, reply_seq, &OK_PAYLOAD).await { break; }
            }
            COM_QUERY => {
                let query = String::from_utf8_lossy(payload.get(1..).unwrap_or(&[]));
                let detail = classify_mysql_query(&query);
                record_decoy_event(
                    &state, SERVICE_MYSQL, client_ip, detail,
                    state.canaries.mysql.canary_id, CanaryKind::AwsAccessKey, false,
                ).await;
                let packets = build_query_response_packets(&state, &query, reply_seq);
                if !matches!(
                    tokio::time::timeout(idle_timeout, write_packet_batch(&mut stream, &packets)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
            _ => {
                if !write_timed(&mut stream, idle_timeout, reply_seq, &OK_PAYLOAD).await { break; }
            }
        }
    }
}

async fn read_timed(
    stream: &mut TcpStream,
    idle_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<(u8, Vec<u8>)> {
    tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            None
        }
        res = tokio::time::timeout(idle_timeout, read_mysql_packet(stream, MAX_LINE_BYTES)) => {
            res.ok().and_then(Result::ok).flatten()
        }
    }
}

async fn write_timed(stream: &mut TcpStream, idle_timeout: Duration, seq: u8, payload: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(idle_timeout, async {
            write_mysql_packet(stream, seq, payload).await?;
            stream.flush().await
        }).await,
        Ok(Ok(()))
    )
}

fn derive_mysql_scramble(node_secret: &[u8; 32], conn_id: u32) -> [u8; 20] {
    let digest = blake3::keyed_hash(node_secret, &conn_id.to_le_bytes());
    let mut scramble = [0u8; 20];
    for (dst, &src) in scramble.iter_mut().zip(digest.as_bytes().iter()) {
        *dst = 0x21 + (src % 94);
    }
    scramble
}

fn build_handshake_v10_payload(state: &DecoyState) -> Vec<u8> {
    let conn_id = state.next_mysql_conn_id();
    let scramble = derive_mysql_scramble(&state.node_secret, conn_id);
    let mut buf = Vec::with_capacity(96);
    buf.push(0x0a); // Protocol v10
    buf.extend_from_slice(MYSQL_SERVER_VERSION.as_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&conn_id.to_le_bytes()); // per-connection connection_id
    buf.extend_from_slice(&scramble[..8]); // 8-byte auth-plugin-data-part-1
    buf.push(0x00); // filler
    buf.extend_from_slice(&0xa20du16.to_le_bytes()); // lower capabilities (protocol 4.1, no TLS)
    buf.push(0x21); // charset utf8_general_ci
    buf.extend_from_slice(&0x0002u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
    buf.extend_from_slice(&0x0008u16.to_le_bytes()); // upper capabilities (CLIENT_PLUGIN_AUTH)
    buf.push(21); // auth_plugin_data_len (8 + 12 + 1)
    buf.extend_from_slice(&[0u8; 10]); // reserved
    buf.extend_from_slice(&scramble[8..20]); // 12-byte auth-plugin-data-part-2
    buf.push(0x00); // trailing NUL
    buf.extend_from_slice(MYSQL_AUTH_PLUGIN.as_bytes());
    buf.push(0x00);
    buf
}

fn classify_mysql_query(query: &str) -> &'static str {
    let upper = query.trim().to_ascii_uppercase();
    if upper.contains("SHOW DATABASES") { "show_databases" }
    else if upper.contains("SHOW TABLES") { "show_tables" }
    else if upper.contains("VERSION") { "select_version" }
    else if upper.starts_with("SELECT") { "select_query" }
    else { "query" }
}

fn build_query_response_packets(state: &DecoyState, query: &str, start_seq: u8) -> Vec<(u8, Vec<u8>)> {
    let upper = query.trim().to_ascii_uppercase();
    let allowed = &state.policy().http.allowed_origin;
    let creds = &state.canaries.mysql;

    if upper.contains("SHOW DATABASES") {
        let rows = [
            vec!["information_schema".to_owned()],
            vec!["billing_prod".to_owned()],
            vec!["auth_core".to_owned()],
        ];
        return build_resultset(start_seq, &["Database"], &rows);
    }
    if upper.contains("SHOW TABLES") {
        let rows = [
            vec!["users".to_owned()],
            vec!["api_tokens".to_owned()],
            vec!["aws_integrations".to_owned()],
        ];
        return build_resultset(start_seq, &["Tables_in_billing_prod"], &rows);
    }
    if upper.contains("VERSION") {
        let rows = [vec![MYSQL_SERVER_VERSION.to_owned()]];
        return build_resultset(start_seq, &["version()"], &rows);
    }
    if upper.starts_with("SELECT") {
        let rows = [
            vec!["aws_iam_key".to_owned(), sanitize_decoy_text(&creds.aws_canary.token, allowed, "redacted")],
            vec!["aws_iam_secret".to_owned(), sanitize_decoy_text(creds.aws_secret(), allowed, "redacted")],
            vec!["billing_api_key".to_owned(), sanitize_decoy_text(&creds.api_key, allowed, "redacted")],
            vec!["ops_bearer_token".to_owned(), sanitize_decoy_text(&creds.bearer_token, allowed, "redacted")],
        ];
        return build_resultset(start_seq, &["service", "credential"], &rows);
    }
    vec![(start_seq, OK_PAYLOAD.to_vec())]
}

fn build_resultset(start_seq: u8, columns: &[&str], rows: &[Vec<String>]) -> Vec<(u8, Vec<u8>)> {
    let mut seq = start_seq;
    let mut packets = Vec::with_capacity(columns.len() + rows.len() + 3);
    packets.push((seq, vec![columns.len() as u8]));
    seq = seq.wrapping_add(1);
    for col in columns {
        packets.push((seq, build_column_def(col)));
        seq = seq.wrapping_add(1);
    }
    packets.push((seq, EOF_PAYLOAD.to_vec()));
    seq = seq.wrapping_add(1);
    for row in rows {
        let mut payload = Vec::new();
        for cell in row { push_lenenc_str(&mut payload, cell.as_bytes()); }
        packets.push((seq, payload));
        seq = seq.wrapping_add(1);
    }
    packets.push((seq, EOF_PAYLOAD.to_vec()));
    packets
}

fn build_column_def(name: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 + name.len() * 2);
    push_lenenc_str(&mut buf, b"def");
    push_lenenc_str(&mut buf, b"");
    push_lenenc_str(&mut buf, b"");
    push_lenenc_str(&mut buf, b"");
    push_lenenc_str(&mut buf, name.as_bytes());
    push_lenenc_str(&mut buf, name.as_bytes());
    buf.push(0x0c);
    buf.extend_from_slice(&0x0021u16.to_le_bytes()); // utf8
    buf.extend_from_slice(&256u32.to_le_bytes());
    buf.push(0xfd); // MYSQL_TYPE_VAR_STRING
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

fn push_lenenc_str(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 251 {
        buf.push(len as u8);
    } else if len < 65_536 {
        buf.push(0xfc);
        buf.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        buf.push(0xfd);
        buf.push((len & 0xff) as u8);
        buf.push(((len >> 8) & 0xff) as u8);
        buf.push(((len >> 16) & 0xff) as u8);
    }
    buf.extend_from_slice(bytes);
}

async fn write_packet_batch(stream: &mut TcpStream, packets: &[(u8, Vec<u8>)]) -> std::io::Result<()> {
    for (seq, payload) in packets { write_mysql_packet(stream, *seq, payload).await?; }
    stream.flush().await
}

async fn write_mysql_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len();
    let header = [(len & 0xff) as u8, ((len >> 8) & 0xff) as u8, ((len >> 16) & 0xff) as u8, seq];
    stream.write_all(&header).await?;
    stream.write_all(payload).await
}

async fn read_mysql_packet(stream: &mut TcpStream, max_bytes: usize) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    if len > max_bytes {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "MySQL packet exceeds limit"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some((header[3], payload)))
}
