//! Requests that another website has the browser of its visitor send.

use axum::http::header::ORIGIN;
use axum::http::uri::Authority;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Uri};
use haldir_core::{ActorClass, AuditRecord, CanaryMatch, CanaryTripRecord, ContainmentState, EnforcementAction};
use haldir_storage::TripToSave;

use crate::audit_log::{AuditRequest, emit_request_audit_log};
use crate::persist::{now_unix_ms, persist_trip};
use crate::proxy_headers::visited_host;
use crate::state::{HttpState, RequestContext};

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Whether a browser says that a page of another site has sent this. All browsers send `Origin` with such a `POST`, `null` if
/// they do not want to say which it was, and newer ones `Sec-Fetch-Site` as well, over HTTPS.
pub(crate) fn sent_by_another_site(ctx: &RequestContext, uri: &Uri, headers: &HeaderMap) -> bool {
    let is_other = |site: &HeaderValue| matches!(site.as_bytes().trim_ascii(), b"cross-site" | b"same-site");
    if headers.get_all(SEC_FETCH_SITE).iter().any(is_other) { return true; }
    let mut own = Vec::from_iter(visited_host(uri, headers).as_ref().and_then(host_of));
    // A proxy may ask for the app by another name than the visitor did.
    if ctx.effective_peer_trusted { own.extend(headers.get_all(X_FORWARDED_HOST).iter().filter_map(host_of)); }
    !headers.get_all(ORIGIN).iter().all(|origin| {
        let origin = origin.to_str().ok().and_then(|origin| origin.trim().parse::<Uri>().ok());
        origin.filter(|origin| origin.scheme().is_some()).and_then(|origin| origin.host().map(str::to_ascii_lowercase)).is_some_and(|host| own.contains(&host))
    })
}

/// Without the port, which a proxy may have changed or left out.
fn host_of(value: &HeaderValue) -> Option<String> {
    Authority::try_from(value.as_bytes().trim_ascii()).ok().map(|name| name.host().to_ascii_lowercase())
}

/// Records a trip that says nothing about whoever sent the request, and so has no consequences for it.
pub(crate) fn record_only(state: &HttpState, ctx: &RequestContext, canary: CanaryMatch, request: AuditRequest<'_>) {
    let (timestamp_ms, shadow_mode, reason) = (now_unix_ms(), state.policy().shadow_mode, "semantic_canary_from_another_site".to_owned());
    let action = EnforcementAction::AuditOnly { reason: reason.clone() };
    let audit = AuditRecord {
        timestamp_ms, actor: ctx.actor_key.clone(), actor_class: ActorClass::Unknown, containment: ContainmentState::Monitored, offense_count: 0,
        canary_id: Some(canary.canary_id), canary_kind: Some(canary.kind), action: Some(action.clone()), decision: "audit_only".to_owned(), shadow_mode, reason,
    };
    emit_request_audit_log(&audit, Some(request));
    let trip = CanaryTripRecord {
        timestamp_ms, actor: ctx.actor_key.clone(), canary_id: canary.canary_id, kind: canary.kind, token_hash: canary.token_hash,
        source: canary.source, action, shadow_mode,
    };
    persist_trip(state, TripToSave { trip, cmds: Vec::new(), audit, offense: None, request: Some(request.to_save()), given_keys: Vec::new() });
}
