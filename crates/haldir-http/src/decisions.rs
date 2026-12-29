use axum::body::Body;
use axum::http::Request;
use axum::response::Response;
use haldir_core::WafMode;
use haldir_enforce::BanVerdict;

use crate::context::extract_all_credential_hashes;
use crate::http_guards::drop_close_response;
use crate::inline_permit::InlinePermit;
use crate::persist::now_unix_ms;
use crate::state::{HttpState, RequestContext};
use crate::tarpit_sink::serve_tarpit_sink_from_inline;

/// A permit for `req`, or the answer if there is none, or if its client was banned while it waited for one.
pub(crate) async fn permit_for(state: &HttpState, ctx: &RequestContext, req: Request<Body>) -> Result<(Request<Body>, InlinePermit), Response> {
    let permit = state.inline_permits.acquire(&state.policy(), ctx.client_ip, &req).await?;
    match state.ban_table.check_with_credentials_fn(&ctx.actor_key, || extract_all_credential_hashes(req.headers()), now_unix_ms()) {
        BanVerdict::Drop => {
            count_decision("block");
            Err(drop_close_response())
        }
        BanVerdict::Tarpit => {
            drop(permit);
            count_decision("tarpit");
            Err(serve_tarpit_sink_from_inline(state, ctx, req, true).await)
        }
        BanVerdict::Allow => {
            count_decision("allow");
            Ok((req, permit))
        }
    }
}

/// Counts one final verdict on one client request, whichever surface took it: the forward-auth
/// check endpoint or the inline proxy. Call it once per request.
pub(crate) fn count_decision(decision: &'static str) {
    metrics::counter!("haldir_check_decisions_total", "decision" => decision).increment(1);
}

/// Counts the verdict of an enforcing WAF mode; `detect` lets the request go on undecided.
pub(crate) fn count_waf_decision(mode: WafMode) {
    match mode {
        WafMode::Detect => {}
        WafMode::Tarpit => count_decision("tarpit"),
        WafMode::Block => count_decision("block"),
    }
}
