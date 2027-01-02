use std::net::IpAddr;

use haldir_core::{
    LoginPathClass, WafFinding, WafFindingKind, WafRequestView, classify_login_submission,
    inspect_request, is_clean_static_asset_request, script_probe_slot,
};

use crate::EdgeEngine;
use crate::types::EdgeRequest;

pub(crate) fn evaluate_waf(
    engine: &mut EdgeEngine,
    client_ip: Option<IpAddr>,
    req: &EdgeRequest,
    raw_path: &str,
    query: Option<&str>,
    hdr_pairs: &[(&str, &str)],
    now_ms: u64,
) -> Option<WafFinding> {
    if !engine.cfg.waf.enabled {
        return None;
    }
    let view = WafRequestView {
        method: &req.method,
        path: raw_path,
        query,
        headers: hdr_pairs,
        body: req.body.as_deref().map(str::as_bytes),
        is_http10: req.is_http10,
    };
    if let Some(f) = inspect_request(&engine.cfg.waf, &view) {
        return Some(f);
    }
    let ip = client_ip?;
    if is_clean_static_asset_request(&req.method, raw_path, query) {
        return None;
    }
    if engine.rate_guard.check_and_record(ip, now_ms, engine.cfg.waf.rate_limit_rpm) {
        return Some(WafFinding {
            kind: WafFindingKind::AdaptiveRateLimit,
            fingerprint: "adaptive_rpm_exceeded",
            location: "rate_guard",
        });
    }
    let cookie = hdr_pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).map(|(_, v)| *v);
    if let Some(slot) = script_probe_slot(raw_path, cookie)
        && engine.script_probe_guard.check_and_record(
            ip,
            slot,
            now_ms,
            engine.cfg.waf.script_probe_threshold,
        )
    {
        return Some(WafFinding {
            kind: WafFindingKind::ScriptProbeFlood,
            fingerprint: "probe:distinct_scripts_exceeded",
            location: "path",
        });
    }
    if let Some(class) = classify_login_submission(&engine.cfg.waf, &req.method, raw_path) {
        let count = engine.login_guard.record(class, ip, now_ms);
        if class == LoginPathClass::Enforced
            && engine.cfg.waf.login_attempt_limit > 0
            && count > engine.cfg.waf.login_attempt_limit
        {
            return Some(WafFinding {
                kind: WafFindingKind::LoginBruteForce,
                fingerprint: "login:attempt_limit_exceeded",
                location: "path",
            });
        }
    }
    None
}
