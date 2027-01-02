use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{
    CognitiveTarpit, ReaderKeys, SinkSubmission, Story, canonical_ip, derive_sink_actor_id,
    detect_exploit_with_source_iter, evaluate_tarpit_sink, normalize_path, normalize_path_cow,
    render_exploit_decoy,
};

use crate::EdgeEngine;
use crate::types::{EdgeHttpResponse, EdgeRequest, split_uri};
use crate::wp_decoy::{render_wp_decoy_reply, wp_users_target};

pub(crate) fn render_tarpit_response(
    engine: &EdgeEngine,
    req: &EdgeRequest,
    now_ms: u64,
) -> EdgeHttpResponse {
    let client_ip = req
        .client_ip
        .trim()
        .parse::<IpAddr>()
        .map(canonical_ip)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let (raw_path, query) = split_uri(&req.uri);
    let canon_cow = normalize_path_cow(raw_path).unwrap_or(std::borrow::Cow::Borrowed("/"));
    let hdr_pairs: Vec<(&str, &str)> =
        req.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    if engine.cfg.raw.wp_users_decoy
        && let Some(target) = wp_users_target(&req.method, canon_cow.as_ref(), query, &req.headers)
    {
        let reply = render_wp_decoy_reply(
            &engine.cfg.node_secret,
            &engine.company,
            &engine.canary_engine,
            &engine.cfg.raw.allowed_origin,
            client_ip,
            now_ms,
            target,
        );
        return EdgeHttpResponse {
            status: reply.status,
            headers: reply.headers,
            body: reply.body,
            sink_stage: None,
        };
    }

    if engine.cfg.raw.exploit_traps
        && let Some((kind, _)) = detect_exploit_with_source_iter(&req.uri, hdr_pairs.iter().copied())
    {
        let keys = ReaderKeys::of(&engine.canary_engine, &engine.cfg.node_secret, client_ip);
        let story = Story {
            company: &engine.company,
            keys: &keys,
            now_ms,
            origin: &engine.cfg.raw.allowed_origin,
        };
        let decoy = render_exploit_decoy(kind, &req.uri, &story);
        return EdgeHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), decoy.content_type.to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
            ],
            body: decoy.body.as_str().to_owned(),
            sink_stage: None,
        };
    }

    let accept_json = req.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("application/json")
    }) || canon_cow.starts_with("/wp-json")
        || canon_cow.starts_with("/api/");

    let ua = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str());
    let Ok(canon_path) = normalize_path(canon_cow.as_ref()).or_else(|_| normalize_path("/")) else {
        return EdgeHttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/html; charset=utf-8".to_owned())],
            body: "<!doctype html><html><body>OK</body></html>\n".to_owned(),
            sink_stage: None,
        };
    };

    let sub = parse_sink_submission(query);
    let actor = derive_sink_actor_id(client_ip, ua, None);
    if let Some(render) = evaluate_tarpit_sink(
        engine.cfg.raw.tarpit_sink,
        &engine.cfg.node_secret,
        actor,
        &canon_path,
        &engine.cfg.raw.allowed_origin,
        engine.cfg.raw.maze_template,
        None,
        accept_json,
        &sub,
    ) {
        return EdgeHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".to_owned(), render.content_type.to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
            ],
            body: render.body.as_str().to_owned(),
            sink_stage: Some(render.stage_label.to_owned()),
        };
    }

    let maze = CognitiveTarpit::with_template(
        engine.cfg.node_secret,
        engine.cfg.raw.allowed_origin.clone(),
        engine.cfg.raw.maze_template,
    );
    let resp = maze.page(&canon_path, query.unwrap_or(""), accept_json, now_ms);
    let mut headers = vec![
        ("content-type".to_owned(), resp.content_type.to_owned()),
        ("cache-control".to_owned(), "no-store".to_owned()),
    ];
    for (k, v) in resp.headers {
        headers.push((k.to_owned(), v));
    }
    EdgeHttpResponse {
        status: 200,
        headers,
        body: resp.body.as_str().to_owned(),
        sink_stage: None,
    }
}

fn parse_sink_submission(query: Option<&str>) -> SinkSubmission<'_> {
    let mut sub = SinkSubmission::default();
    let Some(q) = query else {
        return sub;
    };
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if matches!(k, "sessionState" | "token" | "state" | "sync" | "s") {
            sub.sync_token = Some(v);
        } else if matches!(k, "answer" | "proof" | "code" | "solution") {
            sub.proof_code = Some(v);
        } else if k == "action" {
            sub.action = Some(v);
        } else if k == "rot" {
            sub.rot = v.parse().ok();
        } else if k == "col" {
            sub.col = v.parse().ok();
        }
        if !k.is_empty() && sub.field_names.len() < 16 {
            sub.field_names.push(k.to_owned());
        }
    }
    sub
}
