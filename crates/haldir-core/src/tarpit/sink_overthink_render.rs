use serde_json::json;

use super::camouflage::CamouflageProfile;
use super::camouflage_scan::{
    MAX_STYLESHEETS, MAX_TITLE_CHARS, clean_text, sanitize_body_class, sanitize_lang,
    sanitize_stylesheet_href,
};
use super::maze::html_escape;
use super::sanitizer::{PassiveOnlySanitizer, SafeDeceptionPayload};
use super::sink_overthink::OverThinkPuzzle;
use super::sink_overthink_puzzle::MISSING_LABELS;
use super::sink_state::StealthState;
use super::sink_words::{SinkWords, marked};
use super::templates::MazeTemplate;

const MAX_RECEIVED_FIELDS: usize = 3;
const MAX_FIELD_NAME_LEN: usize = 24;

pub(super) struct StealthRenderCtx<'a> {
    pub(super) words: SinkWords,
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
            return "/§base§".to_owned();
        }
    }
    if kept.is_empty() {
        return "/§base§".to_owned();
    }
    let candidate = format!("/{}", kept.join("/"));
    if PassiveOnlySanitizer::sanitize(&format!("{candidate}/"), "").is_ok() {
        candidate
    } else {
        "/§base§".to_owned()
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
    format!(
        "<section><h2>§h_square§</h2><p>§r_square§ {} (§h_sum§ {})</p><table><tbody>{rows}</tbody></table></section>",
        MISSING_LABELS.join(" "), html_escape(parity_digest),
    )
}

pub(super) fn render_mdp_html(transitions: &[[u8; 2]; 5], costs: &[[u32; 2]; 5]) -> String {
    let mut rows = String::new();
    for s in 0..5usize {
        rows.push_str(&format!(
            "<tr><td>S{s}</td><td>S{} / {}</td><td>S{} / {}</td></tr>",
            transitions[s][0], costs[s][0], transitions[s][1], costs[s][1]
        ));
    }
    format!(
        "<section><h2>§h_route§</h2><p>§r_route§</p><table><thead><tr><th>§h_place§</th><th>§h_move§ A</th><th>§h_move§ B</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

pub(super) fn render_stealth_response(ctx: &StealthRenderCtx<'_>) -> SafeDeceptionPayload {
    let raw_body = if ctx.accept_json {
        render_json(ctx)
    } else {
        render_html(ctx)
    };
    PassiveOnlySanitizer::sanitize(&ctx.words.fill(&raw_body), ctx.allowed_origin).unwrap_or_else(|_| {
        PassiveOnlySanitizer::sanitize(if ctx.accept_json { "{}" } else { "<!doctype html>\n" }, "").unwrap_or_default()
    })
}

fn render_json(ctx: &StealthRenderCtx<'_>) -> String {
    let (site_title, service_name, _, _, _) = site_identity(ctx);
    let mut all = json!({
        "status": format!("§{}§", status_for(ctx.state.stage)), "site": site_title, "service": service_name, "node_id": ctx.node_id,
        "audit_epoch": ctx.state.epoch, "step": step_ratio(ctx.state.stage, ctx.state.step), "progress_pct": ctx.progress_pct,
        "received_fields": ctx.received_fields, "message": ctx.message, "sync_token": ctx.sync_token, "next_endpoint": ctx.next_endpoint,
        "next_url": format!("{}?§sync_token§={}", ctx.next_endpoint, ctx.sync_token),
    });
    if let Some(all) = all.as_object_mut() {
        if let Some(puzzle) = ctx.puzzle { all.insert(puzzle.json_key().to_owned(), puzzle.prompt_json().clone()); }
        if let Some(url) = ctx.challenge_url { all.insert("alternative_challenge_url".to_owned(), json!(url)); }
    }
    marked(&all).to_string()
}

fn render_html(ctx: &StealthRenderCtx<'_>) -> String {
    let (site_title, service_name, lang, body_class, styles) = site_identity(ctx);
    let fields = if ctx.received_fields.is_empty() { String::new() } else { format!("<p>§we_got§: {}</p>", html_escape(&ctx.received_fields.join(", "))) };
    let puzzle = ctx.puzzle.map_or("", OverThinkPuzzle::prompt_html);
    let [name, label] = if ctx.state.stage >= 2 { ["§proof_code§", "§l_answer§"] } else { ["§cursor§", "§l_cursor§"] };
    let other = ctx.challenge_url.map(|url| format!("<p><a href=\"{}\">§instead§</a></p>", html_escape(url))).unwrap_or_default();
    let (to, token) = (html_escape(ctx.next_endpoint), html_escape(ctx.sync_token));
    format!(
        "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title} - §confirm§</title>{styles}</head>\
<body class=\"{class}\"><header><h1>{title}</h1><p>{service} / {node} / {epoch} / {step} ({percent}%)</p></header>\
<main><p>{message}</p>{fields}{puzzle}<form method=\"post\" action=\"{to}\"><input type=\"hidden\" name=\"§sync_token§\" value=\"{token}\">\
<label>{label} <input type=\"text\" name=\"{name}\" value=\"\"></label><button type=\"submit\">§go_on§</button></form>\
{other}<nav><a href=\"{to}?§sync_token§={token}\">§ahead§</a></nav></main></body></html>",
        lang = html_escape(&lang), title = html_escape(&site_title), class = html_escape(&body_class), service = html_escape(&service_name), node = html_escape(ctx.node_id),
        epoch = ctx.state.epoch, step = step_ratio(ctx.state.stage, ctx.state.step), percent = ctx.progress_pct, message = html_escape(ctx.message),
    )
}

fn site_identity(ctx: &StealthRenderCtx<'_>) -> (String, String, String, String, String) {
    if let Some(profile) = ctx.camouflage {
        let title = clean_text(&profile.site_title, MAX_TITLE_CHARS, ctx.allowed_origin)
            .unwrap_or_else(|| "§title_enterprise§".to_owned());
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
            "§svc_site§".to_owned(),
            lang,
            body_class,
            style_tags,
        );
    }
    let (title, service, body_class) = match ctx.template {
        MazeTemplate::Wordpress => ("§title_wordpress§", "§svc_wordpress§", "wp-core-ui"),
        MazeTemplate::OpenApi => ("§title_openapi§", "§svc_openapi§", ""),
        MazeTemplate::Graphql => ("§title_graphql§", "§svc_graphql§", ""),
        MazeTemplate::Admin => ("§title_admin§", "§svc_admin§", ""),
        MazeTemplate::Enterprise => ("§title_enterprise§", "§svc_enterprise§", ""),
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
