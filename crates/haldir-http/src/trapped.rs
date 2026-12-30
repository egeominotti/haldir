//! What a visitor in the tarpit finds at addresses that decoys speak of. Everything else is a page of the maze.

use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use haldir_core::decoys::{ApiAnswer, Step, Token, internal_api as api_answer};
use haldir_core::{CanaryKind, CanaryMatch, ExploitTrapKind, TarpitSinkMode, archive_key_ids, normalize_path_cow};

use crate::audit_log::AuditRequest;
use crate::header_text::scan_for_canary;
use crate::internal_api_bait::maybe_handle_wp_users_decoy;
use crate::note::{ARCHIVE_TAKEN, is_key, note};
use crate::persist::{now_unix_ms, sha256_bytes};
use crate::state::{HttpConfigSnapshot, HttpState, RequestContext};
use crate::story::{Reader, tell};
use crate::waf_bridge::{detect_exploit_in_headers, render_exploit_decoy_response};

/// Headers in which a program sends a token.
const TOKEN_HEADERS: [HeaderName; 7] = [
    axum::http::header::AUTHORIZATION, HeaderName::from_static("x-api-key"), HeaderName::from_static("x-auth-token"),
    HeaderName::from_static("private-token"), HeaderName::from_static("x-vault-token"), HeaderName::from_static("api-key"), HeaderName::from_static("x-access-token"),
];

/// The same for every mode and every way into the tarpit, so that no answer changes with the way.
pub(crate) fn decoy_for_trapped(state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    maybe_handle_wp_users_decoy(state, ctx, method, uri, headers)
        .or_else(|| internal_api(state, ctx, uri, headers))
        .or_else(|| exploit_decoy(state, ctx, method, uri, headers))
}

fn exploit_decoy(state: &HttpState, ctx: &RequestContext, method: &str, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    let snap = state.snapshot();
    let policy = &snap.policy;
    if !policy.http.exploit_traps || policy.is_allowlisted(ctx.client_ip) { return None; }
    let raw_uri = uri.path_and_query().map_or_else(|| uri.path(), |pq| pq.as_str());
    let path = normalize_path_cow(uri.path()).map_or_else(|_| uri.path().to_owned(), |path| path.into_owned()).to_ascii_lowercase();
    let is_text = path.ends_with("/readme.txt") || path.ends_with("/changelog.txt");
    // No trap, because every WordPress gives these away, but a page of the maze would be odd there.
    let of_a_plugin = is_text && path.contains("/wp-content/");
    let kind = detect_exploit_in_headers(raw_uri, headers).map(|(kind, _)| kind).or_else(|| of_a_plugin.then_some(ExploitTrapKind::SecretFileProbe))?;
    // The sink has pages of its own for these, and forms that are sent with POST.
    if policy.http.tarpit_sink != TarpitSinkMode::Off && (is_text || !matches!(method, "GET" | "HEAD")) { return None; }
    Some(render_exploit_decoy_response(state, &snap, kind, &Reader::of(state, ctx, uri, headers), raw_uri))
}

/// The internal API that the other decoys name, and the encrypted copy of the database in it.
pub(crate) fn internal_api(state: &HttpState, ctx: &RequestContext, uri: &Uri, headers: &HeaderMap) -> Option<Response> {
    let path = normalize_path_cow(uri.path()).ok()?;
    if !path.starts_with(&state.stage.api_root) { return None; }
    let snap = state.snapshot();
    let archive = state.stage.archive(state, &snap, now_unix_ms())?;
    let token = token_of(&snap, headers);
    let ApiAnswer { step, status, content_type, body, challenge } = tell(state, &snap, &Reader::of(state, ctx, uri, headers), |story| api_answer(&path, token, archive.about(), story))?;
    metrics::counter!("haldir_decoy_chain_total", "step" => step.as_str()).increment(1);
    let mut answer = if step == Step::Fetched {
        note_archive_taken(state, ctx, &path);
        archive.bytes.clone().into_response()
    } else {
        body.as_str().to_owned().into_response()
    };
    *answer.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let out = answer.headers_mut();
    out.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Some(value) = challenge.and_then(|value| HeaderValue::from_str(&value).ok()) { out.insert(WWW_AUTHENTICATE, value); }
    if step == Step::Fetched && let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", archive.name)) { out.insert(CONTENT_DISPOSITION, value); }
    Some(answer)
}

fn token_of(snap: &HttpConfigSnapshot, headers: &HeaderMap) -> Token {
    if !TOKEN_HEADERS.iter().any(|name| headers.contains_key(name)) { return Token::Missing; }
    let found = scan_for_canary(&snap.canary_engine, "/", None, headers);
    if found.is_some_and(|found| is_key(found.kind)) { Token::Planted } else { Token::Unknown }
}

fn note_archive_taken(state: &HttpState, ctx: &RequestContext, path: &str) {
    let ip = ctx.client_ip.to_string();
    if !state.stage.seldom.is_due(&[b"archive", ip.as_bytes()], now_unix_ms()) { return; }
    let [_, bearer, _] = archive_key_ids(&state.node_secret);
    let token_hash = sha256_bytes(format!("{ARCHIVE_TAKEN}:{ip}").as_bytes());
    let canary = CanaryMatch { canary_id: bearer, kind: CanaryKind::BearerToken, token_hash, source: ARCHIVE_TAKEN.to_owned() };
    note(state, ctx.actor_key.clone(), canary, ARCHIVE_TAKEN, "audit_only", AuditRequest::new(ctx, path), Vec::new());
}
