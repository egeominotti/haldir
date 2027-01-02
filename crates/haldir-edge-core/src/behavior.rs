use std::net::IpAddr;

use haldir_core::{
    BehaviorKvRecord, BehaviorReaction, BehaviorSurface, RawRequestView, SinkSubmissionKind,
    canonical_ip, compute_http_fingerprint, derive_behavior_ip_hash, derive_behavior_sid,
    encode_behavior_kv_line, extract_static_features, status_flags_for_http_code,
};

use crate::EdgeEngine;
use crate::types::{EdgeDecision, EdgeInspectOutput, EdgeRequest, split_uri};

pub(crate) fn maybe_encode_behavior_kv(
    engine: &mut EdgeEngine,
    req: &EdgeRequest,
    out: &EdgeInspectOutput,
    now_ms: u64,
) -> Option<String> {
    if !engine.cfg.raw.behavior_kv_enabled {
        return None;
    }
    let parsed_ip = req.client_ip.as_deref()?.trim().parse::<IpAddr>().ok()?;
    let actor_ip_16 = match canonical_ip(parsed_ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let (raw_path, query) = split_uri(&req.uri);
    let hdr_pairs: Vec<(&str, &str)> =
        req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let host = hdr_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| *v);
    let header_names: Vec<&str> = hdr_pairs.iter().map(|(k, _)| *k).collect();
    let ua = hdr_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| *v);
    let fp = compute_http_fingerprint(&req.method, &header_names, ua, None);
    let sid = derive_behavior_sid(&engine.cfg.node_secret, &actor_ip_16, &fp);
    let ip_h = derive_behavior_ip_hash(&engine.cfg.node_secret, &actor_ip_16);
    let reaction = map_reaction(out);
    let (seq, dt_ms, prev_rx) = engine.behavior_tracker.advance(sid, now_ms, reaction);

    let mut extracted = extract_static_features(&RawRequestView {
        method: &req.method,
        path: raw_path,
        query,
        host,
        allowed_origin: Some(&engine.cfg.raw.allowed_origin),
        headers: &hdr_pairs,
    });
    let bits = status_flags_for_http_code(out.status);
    if bits != 0 {
        extracted.canonical_flags |= bits;
        extracted.static_features[23] = (extracted.canonical_flags as i32).clamp(-4096, 4096) as i16;
    }
    if out.beacon_flags != 0 {
        extracted.canonical_flags |= out.beacon_flags;
    }
    let bait_injected = matches!(reaction, BehaviorReaction::AllowBait);
    let record = BehaviorKvRecord {
        ts_ms: now_ms,
        sid,
        ip_h,
        seq,
        dt_ms,
        prev_rx,
        surface: BehaviorSurface::Inline,
        method: req.method.to_ascii_uppercase(),
        path_hash: extracted.path_hash,
        ua_hash: extracted.ua_hash,
        static_features: extracted.static_features,
        flags: extracted.canonical_flags,
        ja4: None,
        submission: SinkSubmissionKind::None,
        reaction,
        reason: out.reason.clone(),
        bait_injected,
        sink_stage: None,
        status_code: Some(out.status),
        shadow_mode: engine.cfg.raw.shadow_mode,
        sentinel_conf_q16: None,
        sentinel_anom_q16: None,
    };
    Some(encode_behavior_kv_line(&record))
}

fn map_reaction(out: &EdgeInspectOutput) -> BehaviorReaction {
    if out.reason.starts_with("shadow:") {
        return BehaviorReaction::ShadowTrap;
    }
    if out.reason.starts_with("detect:waf:") {
        return BehaviorReaction::WafDetect;
    }
    if out.reason == "wp_users_decoy" || out.reason == "wp_users_sitemap" {
        return BehaviorReaction::WpDecoy;
    }
    match out.decision {
        EdgeDecision::Allow => {
            if out.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("link")) {
                BehaviorReaction::AllowBait
            } else {
                BehaviorReaction::Allow
            }
        }
        EdgeDecision::Respond => {
            if out.ban_action.is_some() {
                BehaviorReaction::Tarpit
            } else {
                BehaviorReaction::Allow
            }
        }
        EdgeDecision::Tarpit => {
            if out.reason.starts_with("waf:") {
                BehaviorReaction::WafTarpit
            } else {
                BehaviorReaction::Tarpit
            }
        }
        EdgeDecision::Block => {
            if out.reason.starts_with("waf:") {
                BehaviorReaction::WafBlock
            } else {
                BehaviorReaction::Block
            }
        }
        EdgeDecision::BadRequest => BehaviorReaction::BadReq,
    }
}
