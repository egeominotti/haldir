use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::{CanaryKind, CanaryMatch, CoreEffect, Observation, PassiveOnlySanitizer};
use haldir_enforce::BanVerdict;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::audit_log::AuditRequest;
use crate::context::{extract_all_credential_hashes, resolve_request_context};
use crate::other_site::{record_only, sent_by_another_site};
use crate::http_guards::{bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection};
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms, sha256_bytes};
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;
use crate::tarpit_stream::read_body_for_trap;
use crate::vlm_svg::{TrapKind, expected_answers, render_trap_content};

const MAX_VERIFY_BODY_BYTES: usize = 16 * 1024;
static NEXT_CHALLENGE_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyQuery {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VerifySubmission {
    challenge_id: String,
    answer: String,
}

fn guard_verify_request(
    state: &HttpState,
    peer_ext: Option<Extension<PeerInfo>>,
    method: &str,
    headers: &HeaderMap,
) -> Result<RequestContext, Response> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Err(bad_request_close_response("invalid connection header"));
    }
    let peer = peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    });
    let ctx = resolve_request_context(peer, method, headers, state);
    if state.ban_table.check_with_credentials_fn(
        &ctx.actor_key,
        || extract_all_credential_hashes(headers),
        now_unix_ms(),
    ) == BanVerdict::Drop
    {
        return Err(drop_close_response());
    }
    Ok(ctx)
}

/// Renders a procedural inline `<svg>` visual-perceptual cognitive challenge (`GET /_internal/verify`).
///
/// Uses zero external images and omits `xmlns="http://..."` so the full HTML5 document passes
/// `PassiveOnlySanitizer::sanitize` cleanly with zero outbound URL references.
pub(crate) async fn handle_verify_get(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    headers: HeaderMap,
    Query(query): Query<VerifyQuery>,
) -> Response {
    if let Err(resp) = guard_verify_request(&state, peer_ext, "GET", &headers) {
        return resp;
    }
    let kind = query
        .kind
        .as_deref()
        .map(TrapKind::parse)
        .unwrap_or(TrapKind::MullerLyer);
    let nonce = query
        .nonce
        .filter(|s| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_else(|| format!("{:08x}", NEXT_CHALLENGE_NONCE.fetch_add(1, Ordering::Relaxed)));
    let challenge_id = sign_challenge_id(&state.node_secret, kind, &nonce);

    let (prompt, svg, options_html) = render_trap_content(kind, &nonce);
    let raw_html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Workspace Verification</title></head>\
<body><main><h1>Perceptual Verification Check</h1><p>{prompt}</p>\
<div class=\"challenge\">{svg}</div>\
<form method=\"post\" action=\"/_internal/verify\">\
<input type=\"hidden\" name=\"challenge_id\" value=\"{challenge_id}\">\
{options_html}\
<button type=\"submit\">Verify</button></form></main></body></html>"
    );

    let body = PassiveOnlySanitizer::sanitize(&raw_html, &state.policy().http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_else(|_| {
            "<!doctype html><html><body><p>Verification unavailable.</p></body></html>".to_owned()
        });

    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
        body,
    )
        .into_response()
}

/// Evaluates a visual challenge submission (`POST /_internal/verify`).
///
/// Submitting the textbook-illusion-bias answer classifies the actor as `ActorClass::AiAgent`,
/// applies `EnforcementAction::TarpitIp` into `BanTable` (and `SqliteStore`), and responds with
/// a validated passive-only cognitive tarpit payload. If another website had it sent, whoever sent it is a visitor of that
/// site and is not banned, but gets the same answer.
pub(crate) async fn handle_verify_post(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match guard_verify_request(&state, peer_ext, "POST", &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let body = match read_body_for_trap(&state, body, MAX_VERIFY_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };
    let Some(submission) = parse_submission(&headers, &body) else {
        return (StatusCode::BAD_REQUEST, "invalid verification submission").into_response();
    };
    let Some((kind, nonce)) = verify_challenge_id(&state.node_secret, &submission.challenge_id)
    else {
        return (StatusCode::BAD_REQUEST, "invalid challenge token").into_response();
    };

    let policy = state.policy();
    let (truth, bias_answers) = expected_answers(kind, &nonce);
    let answer = submission.answer.trim().to_ascii_lowercase();
    if answer == truth {
        let html = "<!doctype html><html><body><p>Verification accepted.</p></body></html>";
        let safe = PassiveOnlySanitizer::sanitize(html, &policy.http.allowed_origin)
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default();
        return (
            StatusCode::OK,
            [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
            safe,
        )
            .into_response();
    }

    if bias_answers.contains(&answer) {
        let canary_id = deterministic_canary_id(
            &state.node_secret,
            "vlm-svg-trap",
            &format!("{}:{nonce}", kind.as_str()),
        );
        let canary_match = CanaryMatch {
            canary_id,
            kind: CanaryKind::SemanticNonce,
            token_hash: sha256_bytes(submission.challenge_id.as_bytes()),
            source: format!("vlm_svg:{}", kind.as_str()),
        };
        let request = AuditRequest::new(&ctx, "/_internal/verify");
        let effects = if sent_by_another_site(&ctx, &uri, &headers) {
            record_only(&state, &ctx, canary_match, request);
            let nothing_else = policy.shadow_mode || policy.is_allowlisted(ctx.client_ip);
            if nothing_else { Vec::new() } else { vec![CoreEffect::ServeTarpit] }
        } else {
            evaluate_and_apply(&state, ctx.actor_key.clone(), Observation::CanaryTripped(canary_match.clone()), Some(canary_match), request)
        };
        metrics::counter!("haldir_vlm_trap_trips_total").increment(1);
        for effect in effects {
            match effect {
                CoreEffect::DenyBlocked => return drop_close_response(),
                CoreEffect::ServeTarpit => {
                    return serve_tarpit_sink_or_maze(
                        &state,
                        &ctx,
                        &Uri::from_static("/_internal/verify"),
                        &headers,
                        &[],
                        true,
                    );
                }
                _ => {}
            }
        }
        return (StatusCode::OK, "verification recorded").into_response();
    }

    (StatusCode::BAD_REQUEST, "verification mismatch").into_response()
}

fn sign_challenge_id(secret: &[u8; 32], kind: TrapKind, nonce: &str) -> String {
    let mac = compute_tag(secret, kind, nonce);
    let mut hex = String::with_capacity(16);
    for b in mac {
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{}:{nonce}:{hex}", kind.as_str())
}

fn verify_challenge_id(secret: &[u8; 32], raw: &str) -> Option<(TrapKind, String)> {
    let mut parts = raw.split(':');
    let kind_str = parts.next()?;
    let nonce = parts.next()?;
    let tag_hex = parts.next()?;
    if parts.next().is_some() || tag_hex.len() != 16 {
        return None;
    }
    let kind = TrapKind::parse(kind_str);
    if kind.as_str() != kind_str {
        return None;
    }
    let expected = compute_tag(secret, kind, nonce);
    let mut expected_hex = String::with_capacity(16);
    for b in expected {
        let _ = write!(&mut expected_hex, "{b:02x}");
    }
    if bool::from(tag_hex.as_bytes().ct_eq(expected_hex.as_bytes())) {
        Some((kind, nonce.to_owned()))
    } else {
        None
    }
}

fn compute_tag(secret: &[u8; 32], kind: TrapKind, nonce: &str) -> [u8; 8] {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return [0u8; 8];
    };
    mac.update(b"haldir-vlm-trap-v1\0");
    mac.update(kind.as_str().as_bytes());
    mac.update(b":");
    mac.update(nonce.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn parse_submission(headers: &HeaderMap, body: &Bytes) -> Option<VerifySubmission> {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        return serde_json::from_slice(body).ok();
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut challenge_id = None;
    let mut answer = None;
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "challenge_id" => challenge_id = Some(v.replace("%3A", ":").replace("%3a", ":")),
                "answer" => answer = Some(v.replace('+', " ")),
                _ => {}
            }
        }
    }
    Some(VerifySubmission {
        challenge_id: challenge_id?,
        answer: answer?,
    })
}
