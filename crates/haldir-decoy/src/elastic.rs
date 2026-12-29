use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use haldir_core::CanaryKind;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::persist::{DecoyState, SERVICE_ELASTICSEARCH, sanitize_decoy_text};
use crate::record::record_decoy_event;
use crate::server::{MAX_LINE_BYTES, TLS_HANDSHAKE};

const FALLBACK_ES_JSON: &str = r#"{"status":"ok"}"#;

/// Stands for the method where a client begins with TLS instead of a request.
const TLS: &str = "TLS";

struct RequestHead {
    method: String,
    target: String,
    any_page_can_send_it: bool,
}

pub(crate) async fn handle_elastic_connection(
    stream: &mut TcpStream,
    client_ip: IpAddr,
    state: Arc<DecoyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let req_opt = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return;
            }
            None
        }
        res = tokio::time::timeout(idle_timeout, read_http_head(stream, MAX_LINE_BYTES)) => {
            res.ok().and_then(Result::ok).flatten()
        }
    };
    let Some(RequestHead { method, target, any_page_can_send_it }) = req_opt else {
        return;
    };

    let (status_line, content_type, body, detail) = build_elastic_response(&state, &method, &target);
    record_decoy_event(
        &state,
        SERVICE_ELASTICSEARCH,
        client_ip,
        detail,
        state.canaries.elastic.canary_id,
        CanaryKind::AwsAccessKey,
        !any_page_can_send_it,
    )
    .await;

    if method == TLS {
        return;
    }
    let wire_body = if method == "HEAD" { "" } else { body.as_str() };
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: {content_type}\r\n\
         X-elastic-product: Elasticsearch\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {wire_body}",
        body.len()
    );
    let _ = tokio::time::timeout(idle_timeout, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await;
}

fn build_elastic_response(
    state: &DecoyState,
    method: &str,
    target: &str,
) -> (&'static str, &'static str, String, &'static str) {
    if method == TLS {
        return ("", "", String::new(), "tls_hello");
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let normalized = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    let allowed = &state.policy().http.allowed_origin;

    if matches!(method, "GET" | "HEAD") && normalized == "/" {
        let (cluster_uuid, node_name) = derive_elastic_identity(&state.node_secret);
        let raw = json!({
            "name": node_name,
            "cluster_name": "prod-search-cluster",
            "cluster_uuid": cluster_uuid,
            "version": {
                "number": "8.13.2",
                "build_flavor": "default",
                "build_type": "deb",
                "build_hash": "120612a988b3a2c44d8f1b7e6a9c0d1f3e5a7b9c",
                "build_date": "2024-04-05T14:45:26.420424304Z",
                "build_snapshot": false,
                "lucene_version": "9.10.0",
                "minimum_wire_compatibility_version": "7.17.0",
                "minimum_index_compatibility_version": "7.0.0"
            },
            "tagline": "You Know, for Search"
        })
        .to_string();
        let body = sanitize_decoy_text(&raw, allowed, FALLBACK_ES_JSON);
        return ("200 OK", "application/json", body, "root");
    }

    if method == "GET" && normalized == "/_cat/indices" {
        if query.contains("format=json") {
            let raw = json!([
                {"health": "green", "status": "open", "index": "prod-customers-2026", "docs.count": "48210", "store.size": "18.4mb"},
                {"health": "green", "status": "open", "index": "audit-secrets-2026", "docs.count": "1294", "store.size": "2.1mb"},
                {"health": "green", "status": "open", "index": "billing-ledger", "docs.count": "195402", "store.size": "64.8mb"}
            ])
            .to_string();
            let body = sanitize_decoy_text(&raw, allowed, "[]");
            return ("200 OK", "application/json", body, "_cat_indices");
        }
        let raw = concat!(
            "green open prod-customers-2026 9k2mPqRsTuVwXyZ1 1 1 48210 0 18.4mb 9.2mb\n",
            "green open audit-secrets-2026 4b8nLmKjHgFdSa29 1 1 1294 0 2.1mb 1.1mb\n",
            "green open billing-ledger 7p3wQxCvBnMlKj88 1 1 195402 0 64.8mb 32.4mb\n"
        );
        let body = sanitize_decoy_text(raw, allowed, "green open prod-customers-2026\n");
        return ("200 OK", "text/plain; charset=UTF-8", body, "_cat_indices");
    }

    if matches!(method, "GET" | "POST")
        && (normalized == "/_search" || normalized.ends_with("/_search"))
    {
        let creds = &state.canaries.elastic;
        let raw = json!({
            "took": 4,
            "timed_out": false,
            "_shards": {"total": 3, "successful": 3, "skipped": 0, "failed": 0},
            "hits": {
                "total": {"value": 3, "relation": "eq"},
                "max_score": 1.0,
                "hits": [
                    {
                        "_index": "audit-secrets-2026",
                        "_id": "sec-001",
                        "_score": 1.0,
                        "_source": {
                            "service": "aws-archive-sync",
                            "account_id": "482910443819",
                            "region": "us-east-1",
                            "aws_access_key_id": creds.aws_canary.token,
                            "aws_secret_access_key": creds.aws_secret()
                        }
                    },
                    {
                        "_index": "prod-customers-2026",
                        "_id": "cfg-002",
                        "_score": 1.0,
                        "_source": {
                            "service": "billing-api",
                            "db_host": "prod-db-01.internal:5432",
                            "internal_api_key": creds.api_key
                        }
                    },
                    {
                        "_index": "billing-ledger",
                        "_id": "ops-003",
                        "_score": 1.0,
                        "_source": {
                            "operator": "ops-deploy",
                            "environment": "production",
                            "bearer_token": creds.bearer_token
                        }
                    }
                ]
            }
        })
        .to_string();
        let body = sanitize_decoy_text(&raw, allowed, FALLBACK_ES_JSON);
        return ("200 OK", "application/json", body, "_search");
    }

    let raw = json!({
        "error": {
            "root_cause": [{
                "type": "index_not_found_exception",
                "reason": "no such index"
            }],
            "type": "index_not_found_exception",
            "reason": "no such index"
        },
        "status": 404
    })
    .to_string();
    let body = sanitize_decoy_text(&raw, allowed, FALLBACK_ES_JSON);
    ("404 Not Found", "application/json", body, "not_found")
}

fn derive_elastic_identity(node_secret: &[u8; 32]) -> (String, &'static str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    const NODE_NAMES: [&str; 4] = ["es-data-01", "es-data-02", "es-data-03", "es-data-04"];

    let digest = blake3::keyed_hash(node_secret, b"es-cluster-uuid-v1");
    let bytes = digest.as_bytes();
    let mut uuid = String::with_capacity(20);
    for &b in &bytes[..10] {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            uuid.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            uuid.push(char::from(lo));
        }
    }
    let node_name = NODE_NAMES[usize::from(bytes[10]) % NODE_NAMES.len()];
    (uuid, node_name)
}

async fn read_http_head(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> std::io::Result<Option<RequestHead>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let remaining = max_bytes.saturating_sub(buf.len());
        let to_copy = n.min(remaining);
        buf.extend_from_slice(&chunk[..to_copy]);
        if buf.starts_with(&TLS_HANDSHAKE) {
            return Ok(Some(RequestHead { method: TLS.to_owned(), target: String::new(), any_page_can_send_it: true }));
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
            break;
        }
        if buf.len() >= max_bytes {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let Some(first_line) = head.lines().next() else {
        return Ok(None);
    };
    let mut parts = first_line.split_ascii_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    let method = method.to_ascii_uppercase();
    let any_page_can_send_it = any_page_can_send(&method, &head);
    Ok(Some(RequestHead { method, target: target.to_owned(), any_page_can_send_it }))
}

/// Whether a web page can make the browser of its visitor send this without asking the server first
/// (CORS): the visitor has done nothing then.
fn any_page_can_send(method: &str, head: &str) -> bool {
    const SIMPLE_TYPES: [&str; 3] = ["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"];
    let headers = || {
        head.lines().skip(1).take_while(|line| !line.is_empty()).filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
    };
    let is_browser = headers().any(|(name, value)| match name.as_str() {
        "user-agent" => value.starts_with("Mozilla/"),
        "origin" | "referer" => true,
        other => other.starts_with("sec-fetch-"),
    });
    is_browser && match method {
        "GET" | "HEAD" => true,
        "POST" => headers().filter(|(name, _)| name == "content-type").all(|(_, value)| {
            let essence = value.split(';').next().unwrap_or_default().trim();
            SIMPLE_TYPES.iter().any(|simple| essence.eq_ignore_ascii_case(simple))
        }),
        // The question itself, which the browser asks on its own.
        "OPTIONS" => headers().any(|(name, _)| name == "access-control-request-method"),
        _ => false,
    }
}
