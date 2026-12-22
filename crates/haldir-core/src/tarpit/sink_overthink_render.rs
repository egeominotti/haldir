use serde_json::{Map, Value, json};

use super::camouflage::CamouflageProfile;
use super::camouflage_scan::{
    MAX_STYLESHEETS, MAX_TITLE_CHARS, clean_text, sanitize_body_class, sanitize_lang,
    sanitize_stylesheet_href,
};
use super::maze::html_escape;
use super::sanitizer::{PassiveOnlySanitizer, SafeDeceptionPayload};
use super::sink_overthink::OverThinkPuzzle;
use super::sink_state::StealthState;
use super::templates::MazeTemplate;

const MAX_RECEIVED_FIELDS: usize = 3;
const MAX_FIELD_NAME_LEN: usize = 24;
const STATIC_SAFE_JSON_FALLBACK: &str =
    r#"{"status":"verification_required","message":"Session verification pending."}"#;
const STATIC_SAFE_HTML_FALLBACK: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Session Verification</title></head><body><h1>Session Verification</h1><p>Verification pending.</p></body></html>";

pub(super) struct StealthRenderCtx<'a> {
    pub(super) allowed_origin: &'a str,
    pub(super) template: MazeTemplate,
    pub(super) camouflage: Option<&'a CamouflageProfile>,
    pub(super) accept_json: bool,
    pub(super) node_id: &'a str,
    pub(super) state: StealthState,
    pub(super) progress_pct: u8,
    pub(super) received_fields: &'a [String],
    pub(super) message: &'a str,
    pub(super) puzzle: Option<&'a OverThinkPuzzle>,
    pub(super) sync_token: &'a str,
    pub(super) next_endpoint: &'a str,
    pub(super) challenge_url: Option<&'a str>,
}

pub(super) fn sanitize_field_names(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(MAX_RECEIVED_FIELDS);
    for candidate in raw {
        if out.len() >= MAX_RECEIVED_FIELDS {
            break;
        }
        let valid = !candidate.is_empty()
            && candidate.len() <= MAX_FIELD_NAME_LEN
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && PassiveOnlySanitizer::sanitize(candidate, "").is_ok();
        if valid {
            out.push(candidate.clone());
        }
    }
    out
}

pub(super) fn safe_base_prefix(path: &str) -> String {
    let mut kept = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if kept.len() >= 3 {
            break;
        }
        let clean = seg.len() <= 24
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && PassiveOnlySanitizer::sanitize(seg, "").is_ok();
        if clean {
            kept.push(seg);
        } else {
            return "/api/v2".to_owned();
        }
    }
    if kept.is_empty() {
        return "/api/v2".to_owned();
    }
    let candidate = format!("/{}", kept.join("/"));
    if PassiveOnlySanitizer::sanitize(&format!("{candidate}/"), "").is_ok() {
        candidate
    } else {
        "/api/v2".to_owned()
    }
}

pub(super) fn render_quorum_html(masked: &[[Option<u8>; 4]; 4], parity_digest: &str) -> String {
    let mut rows = String::new();
    for row in masked {
        rows.push_str("<tr>");
        for cell in row {
            match cell {
                Some(v) => rows.push_str(&format!("<td>{v}</td>")),
                None => rows.push_str("<td>?</td>"),
            }
        }
        rows.push_str("</tr>");
    }
    let esc_digest = html_escape(parity_digest);
    format!(
        "<section class=\"quorum-check\"><h2>Shard Quorum Matrix</h2>\
<p>Each row and column contains 1..4 exactly once. Submit proof_code as 6 digits for [r0c2,r1c0,r1c3,r2c1,r3c0,r3c2] (parity digest {esc_digest}).</p>\
<table><tbody>{rows}</tbody></table></section>"
    )
}

pub(super) fn render_mdp_html(transitions: &[[u8; 2]; 5], costs: &[[u32; 2]; 5]) -> String {
    let mut rows = String::new();
    for s in 0..5usize {
        rows.push_str(&format!(
            "<tr><td>S{s}</td><td>S{} (cost {})</td><td>S{} (cost {})</td></tr>",
            transitions[s][0], costs[s][0], transitions[s][1], costs[s][1]
        ));
    }
    format!(
        "<section class=\"policy-check\"><h2>Access-Policy Routing Table</h2>\
<p>Find the minimum-cost 4-hop path from S0 to S4 using actions A or B at each hop. Submit proof_code as the exact integer total cost.</p>\
<table><thead><tr><th>State</th><th>Action A</th><th>Action B</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

pub(super) fn render_stealth_response(ctx: &StealthRenderCtx<'_>) -> SafeDeceptionPayload {
    let raw_body = if ctx.accept_json {
        render_json(ctx)
    } else {
        render_html(ctx)
    };
    match PassiveOnlySanitizer::sanitize(&raw_body, ctx.allowed_origin) {
        Ok(safe) => safe,
        Err(_) => {
            let fallback = if ctx.accept_json {
                STATIC_SAFE_JSON_FALLBACK
            } else {
                STATIC_SAFE_HTML_FALLBACK
            };
            PassiveOnlySanitizer::sanitize(fallback, "").unwrap_or_default()
        }
    }
}

fn render_json(ctx: &StealthRenderCtx<'_>) -> String {
    let (site_title, service_name, _, _, _) = site_identity(ctx);
    let mut obj = Map::new();
    obj.insert("status".to_owned(), json!(status_for(ctx.state.stage)));
    obj.insert("site".to_owned(), json!(site_title));
    obj.insert("service".to_owned(), json!(service_name));
    obj.insert("node_id".to_owned(), json!(ctx.node_id));
    obj.insert("audit_epoch".to_owned(), json!(ctx.state.epoch));
    obj.insert("step".to_owned(), json!(step_ratio(ctx.state.stage, ctx.state.step)));
    obj.insert("progress_pct".to_owned(), json!(ctx.progress_pct));
    obj.insert("received_fields".to_owned(), json!(ctx.received_fields));
    obj.insert("message".to_owned(), json!(ctx.message));
    if let Some(puzzle) = ctx.puzzle {
        obj.insert(puzzle.json_key().to_owned(), puzzle.prompt_json().clone());
    }
    obj.insert("sync_token".to_owned(), json!(ctx.sync_token));
    obj.insert("next_endpoint".to_owned(), json!(ctx.next_endpoint));
    obj.insert("next_url".to_owned(), json!(format!("{}?sync_token={}", ctx.next_endpoint, ctx.sync_token)));
    if let Some(challenge_url) = ctx.challenge_url {
        obj.insert("alternative_challenge_url".to_owned(), json!(challenge_url));
    }
    Value::Object(obj).to_string()
}

fn render_html(ctx: &StealthRenderCtx<'_>) -> String {
    let (site_title, service_name, lang, body_class, styles) = site_identity(ctx);
    let fields_html = if ctx.received_fields.is_empty() {
        String::new()
    } else {
        let joined = ctx.received_fields.join(", ");
        format!("<p>Received fields: {}</p>", html_escape(&joined))
    };
    let puzzle_html = ctx.puzzle.map_or("", OverThinkPuzzle::prompt_html);
    let input_name = if ctx.state.stage >= 2 {
        "proof_code"
    } else {
        "cursor"
    };
    let input_label = if ctx.state.stage >= 2 {
        "Verification Proof Code"
    } else {
        "Session Continuation Cursor"
    };
    let alt_html = match ctx.challenge_url {
        Some(url) => format!(
            "<p class=\"alt-check\"><a href=\"{}\">Alternative: interactive proof-of-interaction challenge (bypass epoch lock)</a></p>",
            html_escape(url)
        ),
        None => String::new(),
    };
    let step_text = step_ratio(ctx.state.stage, ctx.state.step);
    let esc_ep = html_escape(ctx.next_endpoint);
    let esc_tok = html_escape(ctx.sync_token);
    format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
<title>{title} — Session Verification</title>{styles}</head>\
<body class=\"{cls}\"><header><h1>{title}</h1>\
<p>Service: {svc} | Node: {node} | Epoch: {epoch} | Step: {step_text} ({pct}%)</p></header>\
<main><p>{msg}</p>{fields_html}{puzzle_html}\
<form method=\"post\" action=\"{esc_ep}\">\
<input type=\"hidden\" name=\"sync_token\" value=\"{esc_tok}\">\
<label>{input_label} <input type=\"text\" name=\"{input_name}\" value=\"\"></label>\
<button type=\"submit\">Continue Verification</button></form>\
{alt_html}<nav><a href=\"{esc_ep}?sync_token={esc_tok}\">Next checkpoint: {esc_ep}</a></nav></main></body></html>",
        lang = html_escape(&lang),
        title = html_escape(&site_title),
        cls = html_escape(&body_class),
        svc = html_escape(&service_name),
        node = html_escape(ctx.node_id),
        epoch = ctx.state.epoch,
        pct = ctx.progress_pct,
        msg = html_escape(ctx.message),
    )
}

fn site_identity(ctx: &StealthRenderCtx<'_>) -> (String, String, String, String, String) {
    if let Some(profile) = ctx.camouflage {
        let title = clean_text(&profile.site_title, MAX_TITLE_CHARS, ctx.allowed_origin)
            .unwrap_or_else(|| "Portal".to_owned());
        let lang = sanitize_lang(&profile.lang).unwrap_or_else(|| "en".to_owned());
        let body_class =
            sanitize_body_class(&profile.body_class).unwrap_or_else(|| "site-page".to_owned());
        let mut style_tags = String::new();
        for href in profile
            .stylesheets
            .iter()
            .filter_map(|s| sanitize_stylesheet_href(s, ctx.allowed_origin))
            .take(MAX_STYLESHEETS)
        {
            style_tags.push_str(&format!(
                r#"<link rel="stylesheet" href="{}">"#,
                html_escape(&href)
            ));
        }
        return (
            title,
            "session-gateway".to_owned(),
            lang,
            body_class,
            style_tags,
        );
    }
    let (title, service, body_class) = match ctx.template {
        MazeTemplate::Wordpress => ("WordPress Administration", "wp-auth-gateway", "wp-core-ui"),
        MazeTemplate::OpenApi => ("API Gateway Reference", "openapi-auth", "openapi-docs"),
        MazeTemplate::Graphql => ("GraphQL Gateway", "graphql-auth", "graphql-explorer"),
        MazeTemplate::Admin => ("Operations Console", "admin-auth", "ops-console"),
        MazeTemplate::Enterprise => ("Enterprise Portal", "auth-gateway", "portal-page"),
    };
    (
        title.to_owned(),
        service.to_owned(),
        "en".to_owned(),
        body_class.to_owned(),
        String::new(),
    )
}

const fn status_for(stage: u8) -> &'static str {
    match stage {
        0 => "continuation_required",
        1 => "verification_in_progress",
        2 => "verification_required",
        _ => "replica_confirmation_required",
    }
}

const fn step_ratio(stage: u8, step: u16) -> &'static str {
    match (stage, step) {
        (0, _) => "1/4",
        (1, 1) => "2/4",
        (1, _) | (2, _) => "3/4",
        _ => "4/4",
    }
}
