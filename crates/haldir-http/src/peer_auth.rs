use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_enforce::{
    HEADER_SIGNATURE_ML_DSA_65, HEADER_TIMESTAMP, build_peer_v2_signing_payload,
    verify_peer_ml_dsa_65_header,
};

use crate::admin_guard::verify_strict_v2_hmac;
use crate::state::HttpState;

/// Verifies mandatory timestamp-bound `v2` HMAC-SHA256 plus NIST FIPS 204 `ML-DSA-65`
/// signature (when `http.peer_ml_dsa_verify_keys` is configured) on any peer mesh endpoint.
pub(crate) fn verify_peer_request_auth(
    state: &HttpState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(), Response> {
    {
        let secret_guard = state.peer_secret();
        let Some(secret) = secret_guard.as_deref() else {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "peer sync secret not configured",
            )
                .into_response());
        };
        verify_strict_v2_hmac(secret, headers, method, path, body)?;
    }
    let pq_keys = state.peer_ml_dsa_verify_keys();
    if !pq_keys.is_empty() {
        let Some(ts_secs) = headers
            .get(HEADER_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "missing timestamp for ML-DSA-65 verification",
            )
                .into_response());
        };
        let Some(pq_hdr) = headers
            .get(HEADER_SIGNATURE_ML_DSA_65)
            .and_then(|v| v.to_str().ok())
        else {
            metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
            return Err((
                StatusCode::UNAUTHORIZED,
                "missing X-Haldir-Signature-ML-DSA-65 header",
            )
                .into_response());
        };
        let signing_payload = build_peer_v2_signing_payload(ts_secs, method, path, body);
        if !verify_peer_ml_dsa_65_header(&pq_keys, &signing_payload, pq_hdr) {
            metrics::counter!("haldir_ingest_auth_failed_total").increment(1);
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid NIST FIPS 204 ML-DSA-65 peer signature",
            )
                .into_response());
        }
        metrics::counter!("haldir_peer_sync_pq_verified_total").increment(1);
    }
    Ok(())
}

pub(crate) fn is_valid_node_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn parse_hex_32(input: &str) -> Option<[u8; 32]> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(idx * 2)?)?;
        let lo = hex_nibble(*bytes.get(idx * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
