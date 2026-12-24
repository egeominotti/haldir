use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use super::sanitize::clean_text;
use super::state::TuiState;
use super::tabs_detail::{Moved, trap_surfaces};
use super::tabs_primary::sentinel_status;
use super::ui::{BRAND, CRIT, MUTED, OK, SUBTLE, WARN, double_block, fit_title};

const LABEL_WIDTH: usize = 25;

/// Renders canaries, outbox, enforcers and guards as one list that scrolls when it is too long.
pub(crate) fn render_health_panel(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState, moved: Moved) {
    let inner_width = area.width.saturating_sub(2);
    let mut panel = Panel { width: usize::from(inner_width), lines: Vec::new() };
    if moved.surfaces {
        panel.section("TRAP SURFACES");
        for (name, count, color) in trap_surfaces(state) {
            panel.stat(name, count.to_string(), color);
        }
    }
    if moved.waf {
        panel.section("ZERO-RULE & WAF BRIDGE BREAKDOWN");
        panel.lines.extend(waf_lines(state, inner_width));
    }
    if moved.exploits {
        panel.section("SIMD EXPLOIT SIGNATURES");
        panel.lines.extend(exploit_lines(state, inner_width));
    }
    panel.storage(state);
    panel.kernel_and_network(state);
    panel.guards(state);

    let total = panel.lines.len();
    let height = usize::from(area.height.saturating_sub(2)).max(1);
    state.traps_max_scroll = total.saturating_sub(height);
    state.traps_scroll = state.traps_scroll.min(state.traps_max_scroll);
    let start = state.traps_scroll;
    let title = if state.traps_max_scroll == 0 {
        "CANARIES & HEALTH".to_owned()
    } else {
        let range = format!("[{}-{} of {total} ↑↓]", start + 1, (start + height).min(total));
        fit_title(area.width, &[format!("CANARIES & HEALTH {range}"), format!("HEALTH {range}"), range])
    };
    let visible: Vec<Line<'static>> = panel.lines.into_iter().skip(start).take(height).collect();
    frame.render_widget(Paragraph::new(visible).block(double_block(&title, SUBTLE)), area);
}

/// Per-rule and per-source WAF counters, wrapped to `width` columns.
pub(crate) fn waf_lines(state: &TuiState, width: u16) -> Vec<Line<'static>> {
    let m = &state.metrics;
    let rule = if m.waf_detections > 0 { CRIT } else { BRAND };
    let drop = if m.waf_action_drop > 0 { CRIT } else { SUBTLE };
    let item = |label: &str, n: u64, color: Color| (label.to_owned(), n, color);
    [
        ("Zero-Rule: ", vec![
            item("SQLi:", m.waf_sqli, rule), item("XSS:", m.waf_xss, rule), item("Shell:", m.waf_shell, rule),
            item("Proto:", m.waf_proto, rule), item("Rate:", m.waf_rate, rule),
        ]),
        ("Extra WAF: ", vec![
            item("XXE:", m.waf_xxe, rule), item("SSTI:", m.waf_ssti, rule),
            item("NoSQLi:", m.waf_nosqli, rule), item("Probe:", m.waf_probe, rule),
            item("Login:", m.waf_login, rule),
        ]),
        ("", vec![
            item("Coraza: ", m.waf_coraza, BRAND), item("ModSecurity: ", m.waf_modsecurity, BRAND),
            item("Cloudflare: ", m.waf_cloudflare, BRAND), item("Other: ", m.waf_other, BRAND),
        ]),
        ("Actions -> ", vec![item("Tarpit: ", m.waf_action_tarpit, BRAND), item("Drop: ", m.waf_action_drop, drop)]),
    ]
    .into_iter()
    .flat_map(|(prefix, items)| flow(width, prefix, items))
    .collect()
}

pub(crate) fn exploit_lines(state: &TuiState, width: u16) -> Vec<Line<'static>> {
    let kinds = &state.metrics.exploit_by_kind;
    if kinds.is_empty() {
        return vec![Line::from(Span::styled("  No exploit signature seen yet.", Style::default().fg(MUTED)))];
    }
    flow(width, "", kinds.iter().map(|(kind, n)| (format!("{}: ", clean_text(kind)), *n, WARN)).collect())
}

/// Lays labelled numbers out left to right and wraps between items, never inside one.
fn flow(width: u16, prefix: &'static str, items: Vec<(String, u64, Color)>) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut spans = vec![Span::raw("  "), Span::styled(prefix, Style::default().fg(SUBTLE))];
    let mut used = 2 + prefix.len();
    let mut first = true;
    for (label, n, color) in items {
        let value = n.to_string();
        let size = label.chars().count() + value.len();
        if !first && used + 1 + size > usize::from(width) {
            lines.push(Line::from(std::mem::replace(&mut spans, vec![Span::raw("    ")])));
            (used, first) = (4, true);
        }
        if !first {
            spans.push(Span::raw(" "));
            used += 1;
        }
        spans.push(Span::styled(label, Style::default().fg(SUBTLE)));
        spans.push(bold(value, color));
        used += size;
        first = false;
    }
    lines.push(Line::from(spans));
    lines
}

fn bold(text: String, color: Color) -> Span<'static> {
    Span::styled(text, Style::default().fg(color).add_modifier(Modifier::BOLD))
}

struct Panel {
    width: usize,
    lines: Vec<Line<'static>>,
}

impl Panel {
    fn section(&mut self, title: &'static str) {
        self.lines.push(Line::from(vec![
            Span::styled("// ", Style::default().fg(SUBTLE)),
            bold(title.to_owned(), BRAND),
        ]));
    }

    /// One labelled value; a value that does not fit beside its label goes on lines of its own.
    fn stat(&mut self, label: &str, value: String, color: Color) {
        let label_span = Span::styled(format!("  {label:<LABEL_WIDTH$}"), Style::default().fg(SUBTLE));
        let beside = 2 + LABEL_WIDTH.max(label.chars().count());
        if beside + value.chars().count() <= self.width {
            self.lines.push(Line::from(vec![label_span, bold(value, color)]));
            return;
        }
        self.lines.push(Line::from(label_span));
        let chars: Vec<char> = value.chars().collect();
        for part in chars.chunks(self.width.saturating_sub(4).max(1)) {
            self.lines.push(Line::from(bold(format!("    {}", part.iter().collect::<String>()), color)));
        }
    }

    /// Counters that share one line, coloured `color` as soon as one of them is above zero.
    fn counters(&mut self, label: &str, values: &[u64], color: Color) {
        let text: Vec<String> = values.iter().map(u64::to_string).collect();
        let any = values.iter().any(|n| *n > 0);
        self.stat(label, text.join(" / "), if any { color } else { SUBTLE });
    }

    fn storage(&mut self, state: &TuiState) {
        self.section("CANARY REGISTRY (SQLite WAL)");
        let Some(st) = &state.store else {
            self.lines.push(Line::from(Span::styled("  No database (--sqlite-path)", Style::default().fg(MUTED))));
            return;
        };
        let c = st.counts;
        let revoked = c.canaries_total.saturating_sub(c.canaries_active);
        let registry = format!("{} / {} / {revoked}", c.canaries_active, c.canaries_total);
        self.stat("Active / Total / Rev", registry, if revoked > 0 { WARN } else { BRAND });
        self.stat("Trips / Audit Events", format!("{} / {}", c.canary_trips, c.audit_events), BRAND);
        self.section("TRANSACTIONAL OUTBOX");
        let queue = format!("{} / {}", c.outbox_pending, c.outbox_delivered);
        self.stat("Pending / Delivered", queue, if c.outbox_pending > 0 { WARN } else { BRAND });
        if c.outbox_dead_letter > 0 {
            self.stat("Dead-Letter", format!("{}  ([x] requeue)", c.outbox_dead_letter), CRIT);
        } else {
            self.stat("Dead-Letter", "0".to_owned(), SUBTLE);
        }
    }

    fn kernel_and_network(&mut self, state: &TuiState) {
        let m = &state.metrics;
        self.section("CILIUM TETRAGON & ENFORCERS");
        let tetragon = format!("{} / {} (reconn:{})", m.tetragon_events, m.tetragon_trips, m.tetragon_reconnects);
        let color = if m.tetragon_trips > 0 { WARN } else if m.tetragon_events > 0 { OK } else { SUBTLE };
        self.stat("Tetragon Events / Trips", tetragon, color);
        self.counters("Enforcer OK / Err", &[m.enforcer_ok, m.enforcer_err], if m.enforcer_err > 0 { CRIT } else { OK });
        self.counters("XDP / CF / CS / Alerts", &[m.enforcer_xdp_ok, m.enforcer_cloudflare_ok, m.enforcer_crowdsec_ok, m.enforcer_alert_ok], OK);
        self.counters("XDP drop (v4/v6)", &[m.xdp_drop_v4, m.xdp_drop_v6], CRIT);
        self.counters("XDP pass (v4/v6)", &[m.xdp_pass_v4, m.xdp_pass_v6], BRAND);
        self.counters("XDP tarpit pass (v4/v6)", &[m.xdp_tarpit_pass_v4, m.xdp_tarpit_pass_v6], WARN);
        self.counters("Mesh PQ/AE/Heal/Rev", &[m.peer_pq_verified, m.peer_anti_entropy_synced, m.peer_self_heal_requeued, m.peer_revoked_rejected], if m.peer_revoked_rejected > 0 { CRIT } else { OK });
        self.counters("Mesh sent/applied/unban", &[m.enforcer_peer_ok, m.peer_sync_applied, m.peer_unban_received], OK);
        if let Some((up, text)) = sentinel_status(state) {
            self.section("EDGE SENTINEL");
            self.stat("Sentinel", text, if up { OK } else { WARN });
        }
        self.section("PARALLEL DECEPTION & SANDBOX");
        self.counters("Decoy Redis/MySQL/ES/PG", &[m.decoy_redis, m.decoy_mysql, m.decoy_elastic, m.decoy_postgres], WARN);
        self.stat("H3 / WS / LLM (H/S)", format!("{} / {} / ({}/{})", m.http3_requests, m.websocket_upgrades, m.llm_calls_http, m.llm_calls_ssh), if state.llm_calls() > 0 { OK } else { SUBTLE });
        self.counters("SSH Lateral / Campaigns", &[m.ssh_lateral_movement, state.campaigns.len() as u64], CRIT);
        let enforced = m.landlock_enforced.is_some_and(|v| v > 0.0);
        let sandbox = if enforced { "Landlock: ENFORCED" } else { "Landlock: host-only" };
        self.stat("Kernel Sandbox", sandbox.to_owned(), if enforced { OK } else { SUBTLE });
    }

    fn guards(&mut self, state: &TuiState) {
        let m = &state.metrics;
        self.section("BACKPRESSURE & GUARDS");
        self.counters("Fail-open / Inline shed", &[m.inline_fail_open, m.inline_shed], WARN);
        self.counters("Tarpit shed (HTTP/SSH)", &[m.tarpit_shed, m.ssh_tarpit_shed], WARN);
        self.counters("Conn shed (HTTP/SSH)", &[m.http_connections_shed, m.ssh_connections_shed], CRIT);
        self.counters("SSH sessions shed", &[m.ssh_sessions_shed], CRIT);
        self.counters("PROXYv2 rej (HTTP/SSH)", &[m.proxy_v2_rejected, m.ssh_proxy_v2_rejected], CRIT);
        self.counters("TLS / Auth / Sanitizer", &[m.tls_handshake_errors, m.ingest_auth_failed, m.ssh_sanitizer_blocked], WARN);
        self.counters("Persist Dropped", &[m.persist_dropped], CRIT);
        if let Some(check) = &state.check_addr {
            self.stat("Check Listener", check.clone(), BRAND);
        }
    }
}
