//! Optional bounded gzip response compression for Haldir's inline reverse proxy.

use std::io::Write as _;

use axum::body::Body;
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use flate2::Compression;
use flate2::write::GzEncoder;

const MIN_COMPRESS_BYTES: usize = 1_024;
const MAX_COMPRESS_BYTES: usize = 2 * 1024 * 1024;

/// Returns `true` when the client advertised `gzip` in `Accept-Encoding`.
pub(crate) fn client_accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',').any(|part| {
                let mut segs = part.trim().split(';');
                let enc = segs.next().unwrap_or("").trim();
                let q_zero = segs.any(|p| p.trim().eq_ignore_ascii_case("q=0"));
                enc.eq_ignore_ascii_case("gzip") && !q_zero
            })
        })
}

/// Compresses an eligible inline response body (`200 OK`, compressible text/JSON/JS/CSS/SVG MIME,
/// `1 KiB..=2 MiB`, not already compressed) when `http.proxy.compress_responses = true`.
pub(crate) async fn maybe_compress_response(
    enabled: bool,
    method: &Method,
    accepts_gzip: bool,
    resp: Response,
) -> Response {
    if !enabled || !accepts_gzip || *method == Method::HEAD || resp.status() != StatusCode::OK {
        return resp;
    }
    if resp.headers().contains_key(CONTENT_ENCODING) {
        return resp;
    }
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !is_compressible_mime(ct) {
        return resp;
    }
    if let Some(len) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && !(MIN_COMPRESS_BYTES..=MAX_COMPRESS_BYTES).contains(&len)
    {
        return resp;
    }

    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_COMPRESS_BYTES).await else {
        // Oversized or read error: cannot recover consumed stream; keep clean empty 502 guard
        // (unreachable when Content-Length is present, bounded otherwise).
        return Response::from_parts(parts, Body::empty());
    };
    if bytes.len() < MIN_COMPRESS_BYTES {
        return Response::from_parts(parts, Body::from(bytes));
    }

    let mut enc = GzEncoder::new(Vec::with_capacity(bytes.len() / 2), Compression::fast());
    if enc.write_all(&bytes).is_err() {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let Ok(compressed) = enc.finish() else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    if compressed.len() >= bytes.len() {
        return Response::from_parts(parts, Body::from(bytes));
    }

    parts.headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.insert(CONTENT_LENGTH, HeaderValue::from(compressed.len()));
    parts.headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    Response::from_parts(parts, Body::from(compressed))
}

fn is_compressible_mime(content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if mime == "text/event-stream" {
        return false;
    }
    mime.starts_with("text/")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "application/xhtml+xml"
                | "image/svg+xml"
        )
}
