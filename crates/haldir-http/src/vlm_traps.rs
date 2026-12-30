use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get};
use haldir_core::decoys::check_fields;
use haldir_core::{CanaryKind, CanaryMatch, CoreEffect, Observation, PassiveOnlySanitizer};
use haldir_enforce::BanVerdict;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::audit_log::AuditRequest;
use crate::context::{extract_all_credential_hashes, resolve_request_context};
use crate::other_site::{record_only, sent_by_another_site};
use crate::http_guards::{bad_request_close_response, drop_close_response, has_malicious_hop_by_hop_connection, refuse};
use crate::note::note_banned_request;
use crate::persist::{deterministic_canary_id, evaluate_and_apply, now_unix_ms, sha256_bytes};
use crate::standalone::answer_to_canary;
use crate::state::{HttpState, PeerInfo, RequestContext};
use crate::tarpit_sink::serve_tarpit_sink_or_maze;
use crate::tarpit_stream::read_body_for_trap;
use crate::vlm_svg::{TrapKind, Words, expected_answers, render_trap_content};

const MAX_VERIFY_BODY_BYTES: usize = 16 * 1024;
static NEXT_CHALLENGE_NONCE: AtomicU64 = AtomicU64::new(1);

/// The routes of the visual check. Its path is another one on every node, see [`haldir_core::decoys::check_path`].
pub(crate) fn check_route() -> MethodRouter<HttpState> {
    get(handle_verify_get).post(handle_verify_post)
}

struct VerifySubmission {
    challenge_id: String,
    answer: String,
}

fn guard_verify_request(
    state: &HttpState,
    peer_ext: Option<Extension<PeerInfo>>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<RequestContext, Response> {
    if has_malicious_hop_by_hop_connection(headers) {
        return Err(bad_request_close_response("invalid connection header"));
    }
    let peer = peer_ext.map(|e| e.0).unwrap_or(PeerInfo {
        tcp_peer: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        proxy_v2_ip: None,
    });
    let ctx = resolve_request_context(peer, method.as_str(), headers, state);
    let verdict = state.ban_table.check_with_credentials_fn(&ctx.actor_key, || extract_all_credential_hashes(headers), now_unix_ms());
    if verdict == BanVerdict::Allow { return answer_to_canary(state, &ctx, method, uri, headers).map_or(Ok(ctx), Err); }
    note_banned_request(state, &ctx, uri, headers);
    if verdict == BanVerdict::Drop { return Err(drop_close_response()); }
    Ok(ctx)
}

/// Renders a procedural inline `<svg>` visual-perceptual cognitive challenge.
///
/// Uses zero external images and omits `xmlns="http://..."` so the full HTML5 document passes
/// `PassiveOnlySanitizer::sanitize` cleanly with zero outbound URL references.
pub(crate) async fn handle_verify_get(
    State(state): State<HttpState>,
    peer_ext: Option<Extension<PeerInfo>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let page_path = state.stage.check_path.as_str();
    if let Err(resp) = guard_verify_request(&state, peer_ext, &Method::GET, &uri, &headers) {
        return resp;
    }
    let asked = |name: &str| uri.query().unwrap_or_default().split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='));
    let kind = asked("kind").map_or(TrapKind::MullerLyer, TrapKind::parse);
    let nonce = asked("nonce")
        .filter(|s| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{:08x}", NEXT_CHALLENGE_NONCE.fetch_add(1, Ordering::Relaxed)));
    let challenge_id = sign_challenge_id(&state.node_secret, kind, &nonce);

    let company = &state.stage.company;
    let (prompt, svg, options_html) = render_trap_content(kind, &nonce, company);
    let Words { title, button, names: [token_name, _] } = Words::of(company);
    let raw_html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
<body><h1>{title}</h1><p>{prompt}</p>{svg}\
<form method=\"post\" action=\"{page_path}\">\
<input type=\"hidden\" name=\"{token_name}\" value=\"{challenge_id}\">\
{options_html} <button type=\"submit\">{button}</button></form></body></html>"
    );

    let body = PassiveOnlySanitizer::sanitize(&raw_html, &state.policy().http.allowed_origin)
        .map(|safe| safe.as_str().to_owned())
        .unwrap_or_default();

    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
        body,
    )
        .into_response()
}

/// Evaluates a visual challenge submission.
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
    let ctx = match guard_verify_request(&state, peer_ext, &Method::POST, &uri, &headers) {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let body = match read_body_for_trap(&state, body, MAX_VERIFY_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };
    let Some(submission) = parse_submission(&headers, &body, check_fields(&state.stage.company)) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid verification submission");
    };
    let Some((kind, nonce)) = verify_challenge_id(&state.node_secret, &submission.challenge_id)
    else {
        return refuse(StatusCode::BAD_REQUEST, "invalid challenge token");
    };

    let policy = state.policy();
    let (truth, bias_answers) = expected_answers(kind, &nonce);
    let answer = submission.answer.trim().to_ascii_lowercase();
    // Right or recorded only: on to the front page, which says nothing about the answer.
    let go_on = || (StatusCode::SEE_OTHER, [(LOCATION, HeaderValue::from_static("/"))]).into_response();
    if answer == truth { return go_on(); }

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
        let request = AuditRequest::new(&ctx, uri.path());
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
                        &uri,
                        &headers,
                        &[],
                        true,
                    );
                }
                _ => {}
            }
        }
        return go_on();
    }

    refuse(StatusCode::BAD_REQUEST, "neither right nor the answer of a model")
}

fn sign_challenge_id(secret: &[u8; 32], kind: TrapKind, nonce: &str) -> String {
    let mac = compute_tag(secret, kind, nonce);
    let mut hex = String::with_capacity(16);
    for b in mac {
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("{nonce}.{}{hex}", kind.letter())
}

fn verify_challenge_id(secret: &[u8; 32], raw: &str) -> Option<(TrapKind, String)> {
    let (nonce, tag) = raw.split_once('.')?;
    let (letter, tag_hex) = tag.split_at_checked(1)?;
    let kind = TrapKind::of_letter(letter)?;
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

/// The fields by the names of this node.
fn parse_submission(headers: &HeaderMap, body: &Bytes, [token_name, answer_name]: [&str; 2]) -> Option<VerifySubmission> {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        let sent: serde_json::Value = serde_json::from_slice(body).ok()?;
        let field = |name: &str| sent.get(name)?.as_str().map(str::to_owned);
        return Some(VerifySubmission { challenge_id: field(token_name)?, answer: field(answer_name)? });
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut challenge_id = None;
    let mut answer = None;
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == token_name { challenge_id = Some(v.to_owned()); }
            if k == answer_name { answer = Some(v.replace('+', " ")); }
        }
    }
    Some(VerifySubmission {
        challenge_id: challenge_id?,
        answer: answer?,
    })
}
