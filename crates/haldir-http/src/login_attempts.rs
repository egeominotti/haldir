use haldir_core::{
    HaldirConfig, LoginPathClass, WafFinding, WafFindingKind, WafMode, classify_login_submission,
    ipv6_prefix_cidr_for_ip,
};
use ipnet::IpNet;

use crate::persist::now_unix_ms;
use crate::state::{HttpState, RequestContext};

const LOGIN_FINGERPRINT: &str = "login:attempt_limit_exceeded";

/// Counts a credential submission and returns a finding once the client is over
/// `waf.login_attempt_limit` for the last 24 hours.
///
/// Only the request is known here, never whether the login succeeded, so every submission counts.
/// On `waf.login_observe_paths` the excess is reported in `detect` mode and the request goes on.
pub(crate) fn check_login_submission(
    state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, method: &str, path: &str,
) -> Option<WafFinding> {
    let class = classify_login_submission(&policy.waf, method, path)?;
    let client = ipv6_prefix_cidr_for_ip(ctx.client_ip, policy.enforce.ipv6_prefix_ban_len)
        .map_or(ctx.client_ip, |c| c.network());
    let attempts = state
        .waf_login_guard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .record(class, client, now_unix_ms());
    let limit = policy.waf.login_attempt_limit;
    if attempts <= limit {
        return None;
    }
    let finding = WafFinding {
        kind: WafFindingKind::LoginBruteForce,
        fingerprint: LOGIN_FINGERPRINT,
        location: "path",
    };
    if class == LoginPathClass::Enforced {
        return Some(finding);
    }
    // Report the crossing, not every request after it: attempts leave the window once an hour, so
    // a client that stays around the limit is logged at most once an hour.
    if attempts == limit.saturating_add(1) {
        report_observed(state, policy, ctx, path, finding);
    }
    None
}

fn report_observed(state: &HttpState, policy: &HaldirConfig, ctx: &RequestContext, path: &str, finding: WafFinding) {
    let mode = WafMode::Detect;
    state.waf_log.record(ctx, path, finding, mode, policy.shadow_mode);
    metrics::counter!(
        "haldir_waf_detections_total", "kind" => finding.kind.as_str(), "mode" => mode.as_str()
    )
    .increment(1);
}

/// Gives `network` its sign-in allowance back when an operator lifts a ban. Otherwise the first
/// sign-in after it would still be over the limit and restore the ban at once.
pub(crate) fn forget_login_attempts(state: &HttpState, network: IpNet) {
    let prefix_len = state.policy().enforce.ipv6_prefix_ban_len;
    let counted_as = ipv6_prefix_cidr_for_ip(network.network(), prefix_len)
        .filter(|prefix| prefix.contains(&network))
        .unwrap_or(network);
    state
        .waf_login_guard
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .forget(counted_as);
}
