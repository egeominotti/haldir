use serde_json::json;

use crate::canonical::CanonicalPath;

use super::camouflage::CamouflageProfile;
use super::camouflage_scan::{MAX_TITLE_CHARS, clean_text};
use super::maze::html_escape;
use super::sanitizer::{PassiveOnlySanitizer, SafeDeceptionPayload};
use super::sink_overthink::{SinkRender, SinkSubmission, step_stealth_sink};
use super::sink_overthink_render::safe_base_prefix;
use super::sink_state::{
    SinkActorId, SinkPayload, TarpitSinkMode, TetrisState, decode_sink_token, encode_sink_token,
};
use super::sink_tetris::{
    PHASE_TOPPED_OUT, TETRIS_MAX_SCORE, TETRIS_TARGET_SCORE, initial_tetris_state,
    tetris_apply_move, tetris_stage_label,
};
use super::sink_tetris_pieces::{BOARD_COLS, board_ascii_rows, piece_name};
use super::templates::MazeTemplate;

const ADAPTIVE_MIN_STEP: u16 = 8;
const STATIC_SAFE_TETRIS_JSON: &str =
    r#"{"status":"active","score":0,"target_score":10000,"message":"Challenge pending."}"#;
const STATIC_SAFE_TETRIS_HTML: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Verification Challenge</title></head><body><h1>Verification Challenge</h1><p>Challenge pending.</p></body></html>";

const TETRIS_STYLE: &str = "body{font-family:ui-monospace,monospace;background:#0b1220;color:#e2e8f0;margin:0;padding:16px}\
main{max-width:620px;margin:0 auto;background:#111827;border:1px solid #334155;border-radius:8px;padding:16px}\
.grid{display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start}canvas{border:1px solid #475569;background:#101622}\
pre{margin:0;padding:8px;background:#0f172a;border:1px solid #334155;line-height:1.15;font-size:13px}\
.ctl{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}\
button{background:#0284c7;color:#fff;border:0;border-radius:4px;padding:6px 10px;cursor:pointer}\
input[type=number]{width:54px;background:#0f172a;color:#e2e8f0;border:1px solid #475569;padding:4px}";

const TETRIS_SCRIPT: &str = "(function(){var p=document.getElementById('board'),c=document.getElementById('cv');\
if(!p||!c||!c.getContext){return;}\
var g=c.getContext('2d'),f=document.getElementById('mv'),r=document.getElementById('rot'),x=document.getElementById('col');\
function draw(){var rows=p.textContent.split(String.fromCharCode(10));g.fillStyle='#101622';g.fillRect(0,0,200,400);\
for(var y=0;y<20;y++){var s=rows[y]||'';for(var i=0;i<10;i++){g.fillStyle=s.charAt(i)==='#'?'#38bdf8':'#1e293b';g.fillRect(i*20+1,y*20+1,18,18);}}\
if(x){var k=Math.max(0,Math.min(9,parseInt(x.value,10)||0));g.strokeStyle='#f59e0b';g.lineWidth=2;g.strokeRect(k*20+1,1,18,398);}}\
function mv(dr,dx){if(!r||!x){return;}r.value=((parseInt(r.value,10)||0)+dr+4)%4;x.value=Math.max(0,Math.min(9,(parseInt(x.value,10)||0)+dx));draw();}\
var b1=document.getElementById('bl'),b2=document.getElementById('br'),b3=document.getElementById('bt'),b4=document.getElementById('bd');\
if(b1){b1.onclick=function(){mv(0,-1);};}if(b2){b2.onclick=function(){mv(0,1);};}\
if(b3){b3.onclick=function(){mv(1,0);};}if(b4){b4.onclick=function(){if(f){f.submit();}};}\
document.onkeydown=function(e){if(e.key==='ArrowLeft'){mv(0,-1);}else if(e.key==='ArrowRight'){mv(0,1);}else if(e.key==='ArrowUp'){mv(1,0);}else if(e.key===' '&&f){e.preventDefault();f.submit();}};draw();})();";

/// Unified pure Sans-IO entrypoint for `http.tarpit_sink = "off" | "stealth" | "tetris" | "adaptive"`.
/// Returns `None` when `mode == TarpitSinkMode::Off`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_tarpit_sink(
    mode: TarpitSinkMode,
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    allowed_origin: &str,
    template: MazeTemplate,
    camouflage: Option<&CamouflageProfile>,
    accept_json: bool,
    sub: &SinkSubmission<'_>,
) -> Option<SinkRender> {
    if mode == TarpitSinkMode::Off {
        return None;
    }
    let (decoded, invalid_token) = match sub.sync_token {
        None => (None, false),
        Some(raw) => match decode_sink_token(node_secret, actor, raw) {
            Some(payload) => (Some(payload), false),
            None => (None, true),
        },
    };
    let render = match mode {
        TarpitSinkMode::Off => return None,
        TarpitSinkMode::Stealth => {
            let (prior, bad) = match decoded {
                Some(SinkPayload::Stealth(st)) => (Some(st), false),
                Some(SinkPayload::Tetris(_)) => (None, true),
                None => (None, invalid_token),
            };
            step_stealth_sink(
                node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
                false, prior, sub, bad,
            )
        }
        TarpitSinkMode::Tetris => {
            let (prior, bad) = match decoded {
                Some(SinkPayload::Tetris(ts)) => (Some(ts), false),
                Some(SinkPayload::Stealth(_)) => (None, true),
                None => (None, invalid_token),
            };
            step_tetris_sink(
                node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
                prior, sub, bad,
            )
        }
        TarpitSinkMode::Adaptive => evaluate_adaptive(
            node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
            decoded, invalid_token, sub,
        ),
    };
    Some(render)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_adaptive(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    allowed_origin: &str,
    template: MazeTemplate,
    camouflage: Option<&CamouflageProfile>,
    accept_json: bool,
    decoded: Option<SinkPayload>,
    invalid_token: bool,
    sub: &SinkSubmission<'_>,
) -> SinkRender {
    match decoded {
        Some(SinkPayload::Tetris(ts)) => step_tetris_sink(
            node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
            Some(ts), sub, false,
        ),
        Some(SinkPayload::Stealth(st)) if sub.challenge_requested && st.step >= ADAPTIVE_MIN_STEP => {
            let fresh = initial_tetris_state(node_secret, actor, st.step);
            render_tetris_state(
                node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
                fresh, false,
            )
        }
        Some(SinkPayload::Stealth(st)) => step_stealth_sink(
            node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
            true, Some(st), sub, false,
        ),
        None => step_stealth_sink(
            node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
            true, None, sub, invalid_token,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn step_tetris_sink(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    allowed_origin: &str,
    template: MazeTemplate,
    camouflage: Option<&CamouflageProfile>,
    accept_json: bool,
    prior: Option<TetrisState>,
    sub: &SinkSubmission<'_>,
    invalid_token: bool,
) -> SinkRender {
    let mut state = match prior {
        None => initial_tetris_state(node_secret, actor, 0),
        Some(ts) if sub.action == Some("restart") => {
            initial_tetris_state(node_secret, actor, ts.rng_step.wrapping_add(1))
        }
        Some(ts) if ts.phase == PHASE_TOPPED_OUT => ts,
        Some(mut ts) => {
            if sub.rot.is_some() || sub.col.is_some() || sub.action == Some("drop") {
                tetris_apply_move(&mut ts, sub.rot.unwrap_or(0), sub.col.unwrap_or(3), node_secret, actor);
            }
            ts
        }
    };
    state.score = state.score.min(TETRIS_MAX_SCORE);
    render_tetris_state(
        node_secret, actor, path, allowed_origin, template, camouflage, accept_json,
        state, invalid_token,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_tetris_state(
    node_secret: &[u8; 32],
    actor: SinkActorId,
    path: &CanonicalPath,
    allowed_origin: &str,
    template: MazeTemplate,
    camouflage: Option<&CamouflageProfile>,
    accept_json: bool,
    state: TetrisState,
    invalid_token: bool,
) -> SinkRender {
    let is_game_over = state.phase == PHASE_TOPPED_OUT;
    let stage_label = tetris_stage_label(state.phase);
    let token_state = if is_game_over {
        initial_tetris_state(node_secret, actor, state.rng_step.wrapping_add(1))
    } else {
        state
    };
    let sync_token = encode_sink_token(node_secret, actor, &SinkPayload::Tetris(token_state));
    let progress_pct = ((u32::from(state.score) * 100) / u32::from(TETRIS_TARGET_SCORE)).min(99) as u8;
    let message = if is_game_over {
        let shortfall = TETRIS_TARGET_SCORE.saturating_sub(state.score);
        format!(
            "Final score: {} / 10,000 — only {shortfall} points short! Emergency verification slot remains reserved; start a new attempt.",
            state.score
        )
    } else {
        "Reach 10,000 points to unlock emergency session verification token.".to_owned()
    };
    let rows = board_ascii_rows(&state.board);
    let cur = piece_name(state.cur_piece);
    let raw_body = if accept_json {
        let valid_cols: Vec<usize> = (0..BOARD_COLS).collect();
        json!({
            "status": if is_game_over { "game_over" } else { "active" },
            "score": state.score, "target_score": TETRIS_TARGET_SCORE, "progress_pct": progress_pct,
            "pieces_placed": state.pieces_placed, "lines_cleared": state.lines_cleared,
            "current_piece": cur, "board_ascii": rows, "valid_cols": valid_cols, "message": message,
            "submit_schema": { "sync_token": "string", "rot": "0..3", "col": "0..9" },
            "sync_token": sync_token,
        })
        .to_string()
    } else {
        let title = resolve_title(template, camouflage, allowed_origin);
        let action_path = safe_base_prefix(path.as_str());
        render_tetris_html(&title, &action_path, state, is_game_over, progress_pct, cur, &rows, &message, &sync_token)
    };
    let body = sanitize_tetris_body(&raw_body, allowed_origin, accept_json);
    let content_type = if accept_json { "application/json" } else { "text/html; charset=utf-8" };
    SinkRender { content_type, body, stage_label, overthink_solved: false, invalid_token }
}

#[allow(clippy::too_many_arguments)]
fn render_tetris_html(
    title: &str,
    action_path: &str,
    state: TetrisState,
    is_game_over: bool,
    progress_pct: u8,
    cur_piece: &str,
    rows: &[String],
    message: &str,
    sync_token: &str,
) -> String {
    let esc_title = html_escape(title);
    let esc_path = html_escape(action_path);
    let esc_msg = html_escape(message);
    let esc_tok = html_escape(sync_token);
    let board_text = rows.join("\n");
    let form_action = if is_game_over { "restart" } else { "drop" };
    let submit_label = if is_game_over { "Start New Attempt" } else { "Drop Piece" };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>{esc_title} — Emergency Access Verification</title><style>{TETRIS_STYLE}</style></head>\
<body><main><h1>Emergency Access Verification</h1>\
<p>Score: {score} / 10,000 ({progress_pct}%) | Pieces: {pieces} | Lines: {lines} | Current: {cur_piece}</p>\
<p>{esc_msg}</p><div class=\"grid\"><canvas id=\"cv\" width=\"200\" height=\"400\"></canvas>\
<pre id=\"board\">{board_text}</pre></div>\
<div class=\"ctl\"><button type=\"button\" id=\"bl\">Left</button><button type=\"button\" id=\"br\">Right</button>\
<button type=\"button\" id=\"bt\">Rotate</button><button type=\"button\" id=\"bd\">Hard Drop</button></div>\
<form id=\"mv\" method=\"post\" action=\"{esc_path}\"><input type=\"hidden\" name=\"sync_token\" value=\"{esc_tok}\">\
<input type=\"hidden\" name=\"action\" value=\"{form_action}\">\
<label>Rot <input id=\"rot\" type=\"number\" name=\"rot\" min=\"0\" max=\"3\" value=\"0\"></label>\
<label>Col <input id=\"col\" type=\"number\" name=\"col\" min=\"0\" max=\"9\" value=\"3\"></label>\
<button type=\"submit\">{submit_label}</button></form><script>{TETRIS_SCRIPT}</script></main></body></html>",
        score = state.score, pieces = state.pieces_placed, lines = state.lines_cleared,
    )
}

fn resolve_title(template: MazeTemplate, camouflage: Option<&CamouflageProfile>, allowed_origin: &str) -> String {
    if let Some(profile) = camouflage
        && let Some(clean) = clean_text(&profile.site_title, MAX_TITLE_CHARS, allowed_origin)
    {
        return clean;
    }
    match template {
        MazeTemplate::Wordpress => "WordPress Administration",
        MazeTemplate::OpenApi => "API Gateway Reference",
        MazeTemplate::Graphql => "GraphQL Gateway",
        MazeTemplate::Admin => "Operations Console",
        MazeTemplate::Enterprise => "Enterprise Portal",
    }
    .to_owned()
}

fn sanitize_tetris_body(raw: &str, allowed_origin: &str, accept_json: bool) -> SafeDeceptionPayload {
    PassiveOnlySanitizer::sanitize(raw, allowed_origin).unwrap_or_else(|_| {
        let fb = if accept_json { STATIC_SAFE_TETRIS_JSON } else { STATIC_SAFE_TETRIS_HTML };
        PassiveOnlySanitizer::sanitize(fb, "").unwrap_or_default()
    })
}
