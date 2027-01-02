//! Authenticated STIX 2.1 Threat-Intelligence Bundle endpoint
//! (`GET` / `HEAD /_haldir/admin/stix-bundle.json`) for MISP, OpenCTI, Sentinel, and SIEM feeds.

use axum::extract::{Extension, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use haldir_core::{StixBundleInput, render_stix_bundle};

use crate::blocklist_feed::{format_etag, matches_if_none_match, verify_feed_auth_for};
use crate::persist::now_unix_ms;
use crate::state::{HttpState, PeerInfo};

const STIX_PATH: &str = "/_haldir/admin/stix-bundle.json";
const HEADER_STIX_INDICATORS: HeaderName = HeaderName::from_static("x-haldir-stix-indicators");

/// Serves `GET` / `HEAD /_haldir/admin/stix-bundle.json` on the control-plane admin listener.
pub(crate) async fn handle_stix_bundle_feed(
    State(state): State<HttpState>,
    method: Method,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = verify_feed_auth_for(&state, peer_ext.as_ref(), &headers, STIX_PATH) {
        return resp;
    }
    let now_ms = now_unix_ms();
    let (allowlist, entries) = state.ban_table.list_edl_entries(now_ms);
    let audits = match state.store.as_ref() {
        Some(store) => store.list_audit_events_async(512).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let (body, etag_bytes, count) = render_stix_bundle(&StixBundleInput {
        node_label: "haldir",
        now_ms,
        entries: &entries,
        allowlist: &allowlist,
        audit_events: &audits,
    });
    let etag_val = format_etag(etag_bytes);

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/stix+json;version=2.1"),
    );
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        resp_headers.insert(ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&count.to_string()) {
        resp_headers.insert(HEADER_STIX_INDICATORS, hv);
    }

    if matches_if_none_match(&headers, &etag_val) {
        return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
    }
    if let Ok(hv) = HeaderValue::from_str(&body.len().to_string()) {
        resp_headers.insert(CONTENT_LENGTH, hv);
    }
    if method == Method::HEAD {
        (StatusCode::OK, resp_headers).into_response()
    } else {
        (StatusCode::OK, resp_headers, body).into_response()
    }
}
