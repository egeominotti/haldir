//! Everything Haldir counted since it started, in words, and where the numbers come from.

use ratatui::style::Style;
use ratatui::text::{Line, Span};

use super::health::assess;
use super::look::{FG, SUBTLE, bold, labelled, wrap};
use super::sanitize::clean_text;
use super::state::TuiState;
use super::timefmt::{format_full_time, format_span};
use super::trend::Trend;
use super::ui::notice_lines;
use super::wording::exploit_name;

const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

type Count = (&'static str, u64);

pub(crate) fn totals_lines(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let notices = assess(&state.vitals());
    // The first one is at the top of the screen already.
    if notices.len() > 1 {
        lines.push(heading("NOTES"));
        lines.extend(notices.iter().skip(1).flat_map(|notice| notice_lines(notice, "", width)));
        lines.push(Line::from(""));
    }
    if state.last_answer_ms.is_none() && !state.is_demo {
        lines.push(Line::from(" Haldir has not answered yet, so there are no totals."));
    } else {
        lines.extend(requests(state, width));
        for (title, counts) in sections(state) {
            lines.extend(section(title, &counts, width));
        }
        lines.extend(exploits(state, width));
    }
    lines.extend(saved(state, width));
    lines.push(heading("SOURCE"));
    lines.extend(source(state, width));
    lines
}

fn heading(text: &str) -> Line<'static> {
    Line::from(Span::styled(format!(" {text}"), bold(SUBTLE)))
}

fn row(label: &str, value: &str, width: usize) -> Vec<Line<'static>> {
    const NUMBER: usize = 12;
    let parts = wrap(label, width.saturating_sub(NUMBER + 3)).into_iter().enumerate();
    parts
        .map(|(n, part)| {
            let value = if n == 0 { value } else { "" };
            Line::from(vec![Span::styled(format!("{value:>NUMBER$}  "), bold(FG)), Span::raw(part)])
        })
        .collect()
}

/// What happened has a row each; what never happened is named in one sentence, because a zero is
/// an answer too.
fn section(title: &str, counts: &[Count], width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![heading(title)];
    let (some, none): (Vec<&Count>, Vec<&Count>) = counts.iter().partition(|(_, n)| *n > 0);
    lines.extend(some.iter().flat_map(|(label, n)| row(label, &n.to_string(), width)));
    if !none.is_empty() {
        let names: Vec<&str> = none.iter().map(|(label, _)| *label).collect();
        let text = format!("none: {}", names.join(" · "));
        let parts = wrap(&text, width.saturating_sub(15)).into_iter();
        lines.extend(
            parts.map(|part| Line::from(Span::styled(format!("{:14}{part}", ""), Style::default().fg(SUBTLE)))),
        );
    }
    lines.push(Line::from(""));
    lines
}

fn requests(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let m = &state.metrics;
    let mut lines = vec![heading("REQUESTS since Haldir started")];
    lines.extend(row("in all", &state.total_decisions().to_string(), width));
    lines.extend(row("let through", &m.check_allow.to_string(), width));
    lines.extend(row("sent to fake pages", &m.check_tarpit.to_string(), width));
    lines.extend(row("refused", &m.check_block.to_string(), width));
    let trend = &state.trend;
    let now = if state.online { format!("{:.1}", trend.per_second) } else { "?".to_owned() };
    lines.extend(row(&format!("a second right now (the most since you opened this: {:.1})", trend.peak), &now, width));
    if trend.samples.len() > 1 {
        lines.push(Line::from(format!("{:14}{}", "", graph(trend, width.saturating_sub(16)))));
        if trend.samples.contains(&None) {
            lines.push(Line::from(Span::styled(
                format!("{:14}x: no answer from Haldir", ""),
                Style::default().fg(SUBTLE),
            )));
        }
    }
    lines.push(Line::from(""));
    lines
}

/// The newest samples that fit. No answer is an `x`, which is not the same as no requests.
fn graph(trend: &Trend, width: usize) -> String {
    let highest = trend.samples.iter().flatten().max().copied().unwrap_or(0).max(1);
    let skip = trend.samples.len().saturating_sub(width);
    let level = |n: u64| n.saturating_mul(7).div_ceil(highest) as usize;
    let bar = |sample: &Option<u64>| sample.map_or('x', |n| LEVELS.get(level(n)).copied().unwrap_or('█'));
    trend.samples.iter().skip(skip).map(bar).collect()
}

fn sections(state: &TuiState) -> Vec<(&'static str, Vec<Count>)> {
    let m = &state.metrics;
    vec![
        (
            "TRAPS, each contact counted once",
            vec![
                ("in all", state.total_traps()),
                ("hidden links", state.hidden_link_trips()),
                ("trap pages and planted keys", state.planted_trips()),
                ("attacks recognised in a request", m.waf_detections),
                ("known exploits", m.exploit_traps),
                ("fake internal APIs", m.internal_api_decoys),
                ("fake databases and services", m.decoy_service_events),
                ("data leaks held back", m.response_dlp_blocks),
                ("bait tools for AI agents", m.mcp_bait_trips),
                ("hidden pictures for AI agents", m.vlm_trap_trips),
                ("fake SSH sessions", m.ssh_tarpit_sessions),
                ("moves in the fake shell", m.ssh_lateral_movement),
                ("reported by your firewall (WAF)", m.waf_bridge_alerts),
                ("reported by other programs", m.ingest_canary_trips),
                ("seen in the kernel (Tetragon)", m.tetragon_trips),
                ("guessed by the Sentinel model", m.sentinel_verdicts),
            ],
        ),
        (
            "ATTACKS RECOGNISED IN A REQUEST",
            vec![
                ("SQL injection", m.waf_sqli),
                ("script injection (XSS)", m.waf_xss),
                ("command injection", m.waf_shell),
                ("XML entity injection", m.waf_xxe),
                ("template injection", m.waf_ssti),
                ("NoSQL injection", m.waf_nosqli),
                ("malformed requests", m.waf_proto),
                ("too many requests", m.waf_rate),
                ("scans", m.waf_probe),
                ("too many logins", m.waf_login),
            ],
        ),
        (
            "FAKE SERVICES AND REPORTS",
            vec![
                ("contacts with the fake Redis", m.decoy_redis),
                ("contacts with the fake MySQL", m.decoy_mysql),
                ("contacts with the fake PostgreSQL", m.decoy_postgres),
                ("contacts with the fake Elasticsearch", m.decoy_elastic),
                ("reports by Coraza", m.waf_coraza),
                ("reports by ModSecurity", m.waf_modsecurity),
                ("reports by Cloudflare", m.waf_cloudflare),
                ("reports by other firewalls", m.waf_other),
                ("reports that led to fake pages", m.waf_action_tarpit),
                ("reports that led to a ban", m.waf_action_drop),
            ],
        ),
        (
            "BANS DELIVERED",
            vec![
                ("deliveries that worked", m.enforcer_ok),
                ("tries that failed, most are repeated", m.enforcer_err),
                ("to the kernel (XDP)", m.enforcer_xdp_ok),
                ("to Cloudflare", m.enforcer_cloudflare_ok),
                ("to CrowdSec", m.enforcer_crowdsec_ok),
                ("alerts", m.enforcer_alert_ok),
                ("to other nodes", m.enforcer_peer_ok),
                ("given up since the start", m.outbox_dead_letter_metric),
                ("restored at the start", m.rehydrated_enforcements),
                ("packets refused in the kernel", m.xdp_drop_v4.saturating_add(m.xdp_drop_v6)),
                ("packets let through in the kernel", m.xdp_pass_v4.saturating_add(m.xdp_pass_v6)),
                ("packets passed on to fake pages", m.xdp_tarpit_pass_v4.saturating_add(m.xdp_tarpit_pass_v6)),
            ],
        ),
        (
            "OTHER NODES",
            vec![
                ("bans taken over", m.peer_sync_applied),
                ("messages with a valid post-quantum signature", m.peer_pq_verified),
                ("bans caught up on", m.peer_anti_entropy_synced),
                ("messages sent again after a node came back", m.peer_self_heal_requeued),
                ("bans lifted by another node", m.peer_unban_received),
                ("messages of revoked nodes refused", m.peer_revoked_rejected),
            ],
        ),
        (
            "LIMITS AND TROUBLE",
            vec![
                ("requests let through unchecked", m.inline_fail_open),
                ("requests refused because all places were taken", m.inline_shed),
                ("fake pages not served, too many at once", m.tarpit_shed),
                ("connections refused, too many at once", m.http_connections_shed),
                ("SSH connections refused, too many at once", m.ssh_connections_shed),
                ("SSH sessions refused, too many at once", m.ssh_sessions_shed),
                ("fake SSH sessions refused, too many at once", m.ssh_tarpit_shed),
                ("events not saved", m.persist_dropped),
                ("failed TLS handshakes", m.tls_handshake_errors),
                ("connections without a valid PROXY header", m.proxy_v2_rejected),
                ("SSH connections without a valid PROXY header", m.ssh_proxy_v2_rejected),
                ("answers of the fake shell held back", m.ssh_sanitizer_blocked),
                ("reports refused for a wrong secret", m.ingest_auth_failed),
                ("Sentinel events left out", m.sentinel_events_dropped),
                ("Sentinel answers refused", m.sentinel_verdict_rejected),
                ("reconnections to Tetragon", m.tetragon_reconnects),
                ("configurations refused", m.config_reload_failures),
            ],
        ),
        (
            "ALSO COUNTED",
            vec![
                ("requests over HTTP/3", m.http3_requests),
                ("WebSocket connections", m.websocket_upgrades),
                ("calls to a language model", state.llm_calls()),
                ("events sent to the Sentinel", m.sentinel_events_sent),
                ("events received from Tetragon", m.tetragon_events),
                ("configurations loaded again", m.config_reloads),
            ],
        ),
    ]
}

fn exploits(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let kinds = &state.metrics.exploit_by_kind;
    if kinds.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![heading("KNOWN EXPLOITS")];
    lines.extend(kinds.iter().flat_map(|(kind, n)| row(&clean_text(exploit_name(kind)), &n.to_string(), width)));
    lines.push(Line::from(""));
    lines
}

fn saved(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let Some(c) = state.counts else { return Vec::new() };
    let counts = [
        ("contacts with traps, of all time", c.canary_trips),
        ("traps in use", c.canaries_active),
        ("messages waiting for delivery", c.outbox_pending),
        ("messages delivered", c.outbox_delivered),
        ("messages given up", c.outbox_dead_letter),
    ];
    section("IN THE DATABASE", &counts, width)
}

fn source(state: &TuiState, width: usize) -> Vec<Line<'static>> {
    let m = &state.metrics;
    let on = |value: Option<f64>| value.map(|v| if v > 0.0 { "yes" } else { "no" }.to_owned());
    let mut facts: Vec<(&str, Option<String>)> = vec![
        ("version", m.daemon_version.clone()),
        ("mode", Some(state.mode_label.clone())),
        ("asked at", Some(state.source_label.clone())),
        ("checks at", state.check_addr.clone()),
        ("database", state.sqlite_label.clone()),
        ("config", state.config_source.clone()),
        ("Landlock", on(m.landlock_enforced)),
        ("Sentinel", on(m.sentinel_connected)),
    ];
    let age = state.clock_ms().saturating_sub(state.last_updated_ms);
    let read = format!("{} UTC, {} ago", format_full_time(state.last_updated_ms), format_span(age));
    facts.push(("read", Some(read)));
    facts
        .into_iter()
        .filter_map(|(label, value)| Some((label, value?)))
        .flat_map(|(label, value)| labelled(label, &clean_text(&value), width, Style::default()))
        .collect()
}
