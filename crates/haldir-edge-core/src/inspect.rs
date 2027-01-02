use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    CanaryKind, CanonicalError, DEFAULT_HTTP_SEMANTIC_SCOPE, ReaderKeys, Story, WafMode,
    canonical_ip, derive_polymorphic_canary_id, derive_stealth_bait_prefix,
    detect_exploit_with_source_iter, format_stealth_bait_path, format_stealth_link_header,
    normalize_path_cow, polymorphic_time_bucket, render_exploit_decoy, stealth_link_rel,
};

use crate::EdgeEngine;
use crate::beacon::maybe_handle_edge_beacon;
use crate::types::{EdgeBanAction, EdgeDecision, EdgeInspectOutput, EdgeRequest, split_uri};
use crate::waf_eval::evaluate_waf;
use crate::wp_decoy::{render_wp_decoy_reply, wp_users_target};

pub(crate) fn evaluate_edge_request(
    engine: &mut EdgeEngine,
    req: &EdgeRequest,
    now_ms: u64,
) -> EdgeInspectOutput {
    let client_ip = match req.client_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match raw.parse::<IpAddr>() {
            Ok(parsed) => Some(canonical_ip(parsed)),
            Err(_) => return EdgeInspectOutput::fail_open("invalid_ip_fail_open"),
        },
    };
    let decoy_ip = client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let (raw_path, query) = split_uri(&req.uri);
    let (canonical, path_invalid) = match normalize_path_cow(raw_path) {
        Ok(c) => (c, false),
        Err(CanonicalError::NullByte) => {
            return EdgeInspectOutput {
                decision: EdgeDecision::BadRequest,
                status: 400,
                headers: vec![("content-type".to_owned(), "text/plain; charset=utf-8".to_owned())],
                body: Some("Bad Request\n".to_owned()),
                reason: "invalid_path_null_byte".to_owned(),
                ban_action: None,
                behavior_kv_line: None,
                beacon_flags: 0,
            };
        }
        Err(_) => (Cow::Borrowed("/"), true),
    };

    if let Some(beacon_out) = maybe_handle_edge_beacon(engine, client_ip, req, canonical.as_ref(), now_ms) {
        return beacon_out;
    }

    if client_ip.is_some_and(|ip| engine.cfg.is_allowlisted(ip)) {
        return EdgeInspectOutput::fail_open("allowlisted");
    }

    if client_ip.is_some()
        && let Some(banned) = req.already_banned.as_deref()
    {
        if banned.eq_ignore_ascii_case("drop") {
            return EdgeInspectOutput {
                decision: EdgeDecision::Block,
                status: 403,
                headers: vec![("content-type".to_owned(), "text/plain; charset=utf-8".to_owned())],
                body: Some("Forbidden\n".to_owned()),
                reason: "banned_drop".to_owned(),
                ban_action: None,
                behavior_kv_line: None,
                beacon_flags: 0,
            };
        }
        if banned.eq_ignore_ascii_case("tarpit") {
            return EdgeInspectOutput {
                decision: EdgeDecision::Tarpit,
                status: 200,
                headers: Vec::new(),
                body: None,
                reason: "banned_tarpit".to_owned(),
                ban_action: None,
                behavior_kv_line: None,
                beacon_flags: 0,
            };
        }
    }

    let hdr_pairs: Vec<(&str, &str)> =
        req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    let canary_hit = engine
        .canary_engine
        .scan_http_headers_and_uri_iter(canonical.as_ref(), query, hdr_pairs.iter().copied())
        .or_else(|| {
            path_invalid
                .then(|| engine.canary_engine.scan_raw_uri_segments(raw_path, query))
                .flatten()
        });
    if let Some(matched) = canary_hit {
        let reason = format!("canary:{}", matched.kind.as_str());
        return contain_or_shadow(engine, client_ip, reason, None, Vec::new(), 200, false);
    }

    if engine.cfg.raw.wp_users_decoy
        && !engine.cfg.raw.shadow_mode
        && let Some(target) = wp_users_target(&req.method, canonical.as_ref(), query, &req.headers)
    {
        let reply = render_wp_decoy_reply(
            &engine.cfg.node_secret,
            &engine.company,
            &engine.canary_engine,
            &engine.cfg.raw.allowed_origin,
            decoy_ip,
            now_ms,
            target,
        );
        return EdgeInspectOutput {
            decision: EdgeDecision::Tarpit,
            status: reply.status,
            headers: reply.headers,
            body: Some(reply.body),
            reason: reply.reason.to_owned(),
            ban_action: None,
            behavior_kv_line: None,
            beacon_flags: 0,
        };
    }

    if engine.cfg.raw.exploit_traps
        && let Some((kind, _)) = detect_exploit_with_source_iter(&req.uri, hdr_pairs.iter().copied())
    {
        let keys = ReaderKeys::of(&engine.canary_engine, &engine.cfg.node_secret, decoy_ip);
        let story = Story {
            company: &engine.company,
            keys: &keys,
            now_ms,
            origin: &engine.cfg.raw.allowed_origin,
        };
        let decoy = render_exploit_decoy(kind, &req.uri, &story);
        let headers = vec![
            ("content-type".to_owned(), decoy.content_type.to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ];
        return contain_or_shadow(
            engine,
            client_ip,
            format!("exploit_trap:{}", kind.as_str()),
            Some(decoy.body.as_str().to_owned()),
            headers,
            200,
            false,
        );
    }

    if let Some(finding) = evaluate_waf(engine, client_ip, req, raw_path, query, &hdr_pairs, now_ms)
    {
        let block = engine.cfg.raw.waf_mode == WafMode::Block;
        let reason = format!("waf:{}:{}", finding.kind.as_str(), finding.fingerprint);
        if engine.cfg.raw.waf_mode == WafMode::Detect {
            return EdgeInspectOutput::fail_open(&format!("detect:{reason}"));
        }
        return contain_or_shadow(
            engine,
            client_ip,
            reason,
            None,
            Vec::new(),
            if block { 403 } else { 200 },
            block,
        );
    }

    let mut headers = Vec::new();
    if engine.cfg.raw.inject_web_canaries {
        let bucket = polymorphic_time_bucket(now_ms);
        let prefix = derive_stealth_bait_prefix(
            &engine.cfg.node_secret,
            engine.cfg.raw.bait_path_prefix.as_deref(),
        );
        let id = derive_polymorphic_canary_id(
            &engine.cfg.node_secret,
            "edge-web-bait",
            canonical.as_ref(),
            bucket,
        );
        let token = engine.canary_engine.mint_stateless(
            CanaryKind::SemanticNonce,
            id,
            DEFAULT_HTTP_SEMANTIC_SCOPE,
        );
        let bait_path = format_stealth_bait_path(&prefix, &token);
        let rel = stealth_link_rel(&engine.cfg.node_secret);
        headers.push(("link".to_owned(), format_stealth_link_header(rel, &bait_path)));
        headers.push((
            "x-request-id".to_owned(),
            format_request_id(&engine.cfg.node_secret, canonical.as_ref(), bucket),
        ));
    }
    EdgeInspectOutput {
        decision: EdgeDecision::Allow,
        status: 200,
        headers,
        body: None,
        reason: "clean".to_owned(),
        ban_action: None,
        behavior_kv_line: None,
        beacon_flags: 0,
    }
}

fn contain_or_shadow(
    engine: &EdgeEngine,
    client_ip: Option<IpAddr>,
    reason: String,
    body: Option<String>,
    headers: Vec<(String, String)>,
    status: u16,
    block: bool,
) -> EdgeInspectOutput {
    if engine.cfg.raw.shadow_mode {
        return EdgeInspectOutput::fail_open(&format!("shadow:{reason}"));
    }
    let verdict = if block { "drop" } else { "tarpit" };
    EdgeInspectOutput {
        decision: if block { EdgeDecision::Block } else { EdgeDecision::Tarpit },
        status,
        headers,
        body,
        reason,
        ban_action: client_ip.map(|ip| EdgeBanAction {
            target: ip.to_string(),
            verdict,
            ttl_secs: engine.cfg.raw.ban_ttl_secs,
        }),
        behavior_kv_line: None,
        beacon_flags: 0,
    }
}

fn format_request_id(node_secret: &[u8; 32], path: &str, bucket: u64) -> String {
    let mut hasher = blake3::Hasher::new_keyed(node_secret);
    hasher.update(b"haldir-edge-reqid-v1:");
    hasher.update(path.as_bytes());
    hasher.update(&bucket.to_le_bytes());
    let b = hasher.finalize();
    let d = b.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-4{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6] & 0x0f, d[7], (d[8] & 0x3f) | 0x80, d[9], d[10], d[11], d[12], d[13], d[14], d[15]
    )
}
