//! Pure safe `@haldir/beacon` route handling inside `haldir-edge-core` (WASM-ready).

use std::net::IpAddr;

use haldir_core::{
    BEACON_JS_MIN, evaluate_beacon_payload, mint_beacon_nonce,
};

use crate::EdgeEngine;
use crate::types::{EdgeBanAction, EdgeDecision, EdgeInspectOutput, EdgeRequest};

/// Matches and handles `GET <prefix>/b.js`, `GET <prefix>/n`, and `POST <prefix>/t` when enabled.
pub(crate) fn maybe_handle_edge_beacon(
    engine: &EdgeEngine,
    client_ip: Option<IpAddr>,
    req: &EdgeRequest,
    raw_path: &str,
    now_ms: u64,
) -> Option<EdgeInspectOutput> {
    if !engine.cfg.raw.beacon_enabled {
        return None;
    }
    let prefix = engine.cfg.raw.beacon_path_prefix.trim().trim_end_matches('/');
    let rest = raw_path.strip_prefix(prefix)?;
    match rest {
        "/b.js" => Some(serve_script(&req.method)),
        "/n" => Some(serve_nonce(engine, client_ip, req, now_ms)),
        "/t" => Some(handle_telemetry(engine, client_ip, req, now_ms)),
        _ => None,
    }
}

fn serve_script(method: &str) -> EdgeInspectOutput {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return EdgeInspectOutput::respond(405, Vec::new(), None, "beacon_method_not_allowed");
    }
    let body = if method.eq_ignore_ascii_case("HEAD") {
        None
    } else {
        Some(BEACON_JS_MIN.to_owned())
    };
    EdgeInspectOutput::respond(
        200,
        vec![
            ("content-type".to_owned(), "application/javascript; charset=utf-8".to_owned()),
            ("cache-control".to_owned(), "public, max-age=3600".to_owned()),
            ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ],
        body,
        "beacon_script",
    )
}

fn serve_nonce(
    engine: &EdgeEngine,
    client_ip: Option<IpAddr>,
    req: &EdgeRequest,
    now_ms: u64,
) -> EdgeInspectOutput {
    if !req.method.eq_ignore_ascii_case("GET") {
        return EdgeInspectOutput::respond(405, Vec::new(), None, "beacon_method_not_allowed");
    }
    let Some(ip) = client_ip else {
        return EdgeInspectOutput::respond(
            200,
            vec![
                ("content-type".to_owned(), "application/json; charset=utf-8".to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
            ],
            Some(r#"{"n":""}"#.to_owned()),
            "beacon_nonce_no_ip",
        );
    };
    let ua = find_header(&req.headers, "user-agent");
    let nonce = mint_beacon_nonce(&engine.cfg.node_secret, ip, ua, now_ms);
    EdgeInspectOutput::respond(
        200,
        vec![
            ("content-type".to_owned(), "application/json; charset=utf-8".to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
            ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ],
        Some(format!(r#"{{"n":"{nonce}"}}"#)),
        "beacon_nonce",
    )
}

fn handle_telemetry(
    engine: &EdgeEngine,
    client_ip: Option<IpAddr>,
    req: &EdgeRequest,
    now_ms: u64,
) -> EdgeInspectOutput {
    if !req.method.eq_ignore_ascii_case("POST") {
        return EdgeInspectOutput::respond(405, Vec::new(), None, "beacon_method_not_allowed");
    }
    let no_content_headers = vec![("cache-control".to_owned(), "no-store".to_owned())];
    let (Some(ip), Some(body)) = (client_ip, req.body.as_deref()) else {
        return EdgeInspectOutput::respond(204, no_content_headers, None, "beacon_ignored");
    };
    let ua = find_header(&req.headers, "user-agent");
    let Ok(eval) = evaluate_beacon_payload(
        &engine.cfg.node_secret,
        ip,
        ua,
        body.as_bytes(),
        now_ms,
        engine.cfg.raw.beacon_action,
    ) else {
        return EdgeInspectOutput::respond(204, no_content_headers, None, "beacon_rejected");
    };

    let allowlisted = engine.cfg.is_allowlisted(ip);
    let ban_action = if eval.should_tarpit && !allowlisted && !engine.cfg.raw.shadow_mode {
        Some(EdgeBanAction {
            target: ip.to_string(),
            verdict: "tarpit",
            ttl_secs: engine.cfg.raw.ban_ttl_secs,
        })
    } else {
        None
    };

    let reason = if eval.should_tarpit && !allowlisted && engine.cfg.raw.shadow_mode {
        format!("shadow:{}", eval.reason)
    } else {
        eval.reason.to_owned()
    };

    EdgeInspectOutput {
        decision: EdgeDecision::Respond,
        status: 204,
        headers: no_content_headers,
        body: None,
        reason,
        ban_action,
        behavior_kv_line: None,
        beacon_flags: eval.flags,
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}
