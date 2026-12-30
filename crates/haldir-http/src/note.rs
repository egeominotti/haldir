//! Events for the history that change no ban.

use haldir_core::{ActorClass, ActorKey, AuditRecord, CanaryId, CanaryKind, CanaryMatch, CanaryTripRecord, ContainmentState, EnforcementAction, archive_key_ids, reader_bytes, reader_key_ids};
use haldir_storage::TripToSave;

use axum::http::{HeaderMap, Uri};

use crate::audit_log::{AuditRequest, emit_request_audit_log};
use crate::header_text::scan_for_canary;
use crate::persist::{now_unix_ms, persist_trip, sha256_bytes};
use crate::state::{HttpState, RequestContext};

/// A planted key that came from an address which is banned already.
pub(crate) const USED_WHILE_BANNED: &str = "planted_key_used_while_banned";
/// A key that stands nowhere but in the encrypted copy of the invented database.
pub(crate) const ARCHIVE_OPENED: &str = "sealed_archive_opened";
pub(crate) const ARCHIVE_TAKEN: &str = "sealed_archive_taken";

/// `decision` says what the visitor got, `given_keys` which planted keys were in it.
pub(crate) fn note(
    state: &HttpState, actor: ActorKey, canary: CanaryMatch, reason: &str, decision: &str, request: AuditRequest<'_>, given_keys: Vec<CanaryId>,
) {
    let (timestamp_ms, shadow_mode) = (now_unix_ms(), state.policy().shadow_mode);
    let action = EnforcementAction::AuditOnly { reason: reason.to_owned() };
    let audit = AuditRecord {
        timestamp_ms, actor: actor.clone(), actor_class: ActorClass::Unknown, containment: ContainmentState::Monitored, offense_count: 0,
        canary_id: Some(canary.canary_id), canary_kind: Some(canary.kind), action: Some(action.clone()), decision: decision.to_owned(), shadow_mode, reason: reason.to_owned(),
    };
    emit_request_audit_log(&audit, Some(request));
    let trip = CanaryTripRecord {
        timestamp_ms, actor, canary_id: canary.canary_id, kind: canary.kind, token_hash: canary.token_hash, source: canary.source, action, shadow_mode,
    };
    persist_trip(state, TripToSave { trip, cmds: Vec::new(), audit, offense: None, request: Some(request.to_save()), given_keys });
}

/// A clean visitor read a decoy that holds the keys of its reader. Once an hour for each reader and path.
pub(crate) fn note_decoy_read(state: &HttpState, ctx: &RequestContext, what: &str, path: &str) {
    if !state.stage.seldom.is_due(&[b"decoy read", &reader_bytes(ctx.client_ip), path.as_bytes()], now_unix_ms()) { return; }
    save_decoy_read(state, ctx, what, "decoy_served", path);
}

/// Somebody in the tarpit read one. The ban may have come from another node or an older version, and then nothing says yet that
/// they have the keys. Once an hour for each reader.
pub(crate) fn note_trapped_read(state: &HttpState, ctx: &RequestContext, path: &str) {
    if state.stage.seldom.is_due(&[TRAPPED_READ, &reader_bytes(ctx.client_ip)], now_unix_ms()) { save_decoy_read(state, ctx, "in_tarpit", "audit_only", path); }
}

const TRAPPED_READ: &[u8] = b"trapped read";
const BANNED_KEY: &[u8] = b"banned key";

/// A trip that is saved says what the notes about a banned visitor would say. Behind a proxy the same request comes once more,
/// on its way to the pages for them.
pub(crate) fn is_told(state: &HttpState, told: &TripToSave) {
    let (Some(reader), now_ms) = (told.trip.actor.ip().map(reader_bytes), now_unix_ms()) else { return };
    if is_key(told.trip.kind) { state.stage.seldom.is_due(&[BANNED_KEY, &reader, &told.trip.canary_id.0], now_ms); }
    if !told.given_keys.is_empty() { state.stage.seldom.is_due(&[TRAPPED_READ, &reader], now_ms); }
}

fn save_decoy_read(state: &HttpState, ctx: &RequestContext, what: &str, decision: &str, path: &str) {
    let ip = ctx.client_ip.to_string();
    let given = reader_key_ids(&state.node_secret, ctx.client_ip);
    let reason = format!("decoy_read:{what}");
    let canary = CanaryMatch { canary_id: given[2], kind: CanaryKind::ApiKey, token_hash: sha256_bytes(format!("{reason}:{ip}").as_bytes()), source: reason.clone() };
    note(state, ctx.actor_key.clone(), canary, &reason, decision, AuditRequest::new(ctx, path), given.to_vec());
}

/// Somebody who is banned uses a planted key. The ban stays as it is; that they had the key belongs in their history. Once an hour
/// for each address and key.
pub(crate) fn note_banned_key(state: &HttpState, ctx: &RequestContext, query: Option<&str>, path: &str, headers: &HeaderMap) {
    let Some(canary) = scan_for_canary(&state.canary_engine(), "/", query, headers).filter(|found| is_key(found.kind)) else { return };
    if !state.stage.seldom.is_due(&[BANNED_KEY, &reader_bytes(ctx.client_ip), &canary.canary_id.0], now_unix_ms()) { return; }
    let reason = if archive_key_ids(&state.node_secret).contains(&canary.canary_id) { ARCHIVE_OPENED } else { USED_WHILE_BANNED };
    note(state, ctx.actor_key.clone(), canary, reason, "audit_only", AuditRequest::new(ctx, path), Vec::new());
}

pub(crate) fn note_banned_request(state: &HttpState, ctx: &RequestContext, uri: &Uri, headers: &HeaderMap) {
    note_banned_key(state, ctx, uri.query(), uri.path(), headers);
}

pub(crate) const fn is_key(kind: CanaryKind) -> bool {
    matches!(kind, CanaryKind::BearerToken | CanaryKind::ApiKey | CanaryKind::AwsAccessKey)
}
