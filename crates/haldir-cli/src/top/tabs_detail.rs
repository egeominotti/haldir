use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Wrap};

use super::state::TuiState;
use super::ui::{BRAND, CRIT, FG, MUTED, SUBTLE, WARN, card_block, double_block, stat_line};

/// Renders Tab 3 (`[3] Traps & Canaries`): trap surfaces, WAF Bridge breakdown, and health.
pub(crate) fn render_traps(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = if area.width >= 76 {
        Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area)
    } else {
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area)
    };
    let left_rows = Layout::vertical([Constraint::Min(10), Constraint::Length(6)]).split(cols[0]);
    render_trap_surfaces(frame, left_rows[0], state);
    render_waf_bridge_breakdown(frame, left_rows[1], state);
    render_canary_and_outbox(frame, cols[1], state);
}

fn render_trap_surfaces(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let route_env_note = state.store.as_ref().map_or(0, |s| s.counts.canary_trips);
    let surfaces: [(&str, u64, Color); 8] = [
        ("HTML Comment", state.demo_html_trap_hits, BRAND),
        ("Route / Env", route_env_note, BRAND),
        ("MCP Bait", m.mcp_bait_trips, BRAND),
        ("VLM Optical SVG", m.vlm_trap_trips, BRAND),
        ("Exploit Traps", m.exploit_traps, if m.exploit_traps > 0 { CRIT } else { BRAND }),
        ("WAF Bridge", m.waf_bridge_alerts, if m.waf_bridge_alerts > 0 { CRIT } else { BRAND }),
        ("PQ-SSH Tarpit", m.ssh_tarpit_sessions, BRAND),
        ("Tetragon/Ingest", m.ingest_canary_trips, BRAND),
    ];
    let peak = surfaces.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);
    let block = double_block("TRAP SURFACES", SUBTLE);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let row_h = if inner.height >= 16 { 2 } else { 1 };
    let mut constraints: Vec<Constraint> =
        surfaces.iter().map(|_| Constraint::Length(row_h)).collect();
    constraints.push(Constraint::Min(0));
    let rows = Layout::vertical(constraints).split(inner);

    for (i, (name, count, color)) in surfaces.iter().enumerate() {
        let Some(row_area) = rows.get(i).copied() else { break };
        if row_area.height == 0 {
            break;
        }
        let ratio = (*count as f64 / peak as f64).clamp(0.0, 1.0);
        let label = format!("{name:<16} {count}");
        if row_area.width >= 26 {
            let gauge = Gauge::default()
                .ratio(ratio)
                .label(Span::styled(label, Style::default().add_modifier(Modifier::BOLD)))
                .gauge_style(Style::default().fg(*color).bg(Color::Black));
            frame.render_widget(gauge, Rect::new(row_area.x, row_area.y, row_area.width, 1));
        } else {
            let bar = compact_bar(*count, peak, 8);
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(format!("{name:<14} "), Style::default().fg(FG)),
                    Span::styled(bar, Style::default().fg(*color)),
                    Span::styled(
                        format!(" {count}"),
                        Style::default().fg(*color).add_modifier(Modifier::BOLD),
                    ),
                ])),
                row_area,
            );
        }
    }
}

fn render_waf_bridge_breakdown(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let drop_col = if m.waf_action_drop > 0 { CRIT } else { SUBTLE };
    let total_col = if m.waf_bridge_alerts > 0 { CRIT } else { BRAND };
    let lines = vec![
        Line::from(vec![
            Span::styled("  Coraza: ", Style::default().fg(SUBTLE)),
            Span::styled(format!("{:<6}", m.waf_coraza), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled("  ModSecurity: ", Style::default().fg(SUBTLE)),
            Span::styled(m.waf_modsecurity.to_string(), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("  Cloudflare: ", Style::default().fg(SUBTLE)),
            Span::styled(format!("{:<4}", m.waf_cloudflare), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled("  Other: ", Style::default().fg(SUBTLE)),
            Span::styled(m.waf_other.to_string(), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("  Actions -> ", Style::default().fg(MUTED)),
            Span::styled("Tarpit: ", Style::default().fg(SUBTLE)),
            Span::styled(format!("{:<6}", m.waf_action_tarpit), Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
            Span::styled("  Drop: ", Style::default().fg(SUBTLE)),
            Span::styled(m.waf_action_drop.to_string(), Style::default().fg(drop_col).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("  Total WAF Bridge Alerts: ", Style::default().fg(SUBTLE)),
            Span::styled(
                m.waf_bridge_alerts.to_string(),
                Style::default().fg(total_col).add_modifier(Modifier::BOLD),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(card_block("WAF BRIDGE BREAKDOWN", SUBTLE)),
        area,
    );
}

fn render_canary_and_outbox(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let mut lines = vec![section_title("CANARY REGISTRY (SQLite WAL)")];
    match &state.store {
        Some(st) => {
            let c = st.counts;
            let revoked = c.canaries_total.saturating_sub(c.canaries_active);
            lines.push(stat_line(
                "Active / Total",
                &format!("{} / {}", c.canaries_active, c.canaries_total),
                BRAND,
            ));
            lines.push(stat_line("Revoked Canaries", &revoked.to_string(), if revoked > 0 { WARN } else { SUBTLE }));
            lines.push(stat_line("Recorded Trips", &c.canary_trips.to_string(), BRAND));
            lines.push(stat_line("Audit Events", &c.audit_events.to_string(), BRAND));
            lines.push(Line::from(""));
            lines.push(section_title("TRANSACTIONAL OUTBOX"));
            lines.push(stat_line("Pending", &c.outbox_pending.to_string(), if c.outbox_pending > 0 { WARN } else { SUBTLE }));
            lines.push(stat_line("Delivered", &c.outbox_delivered.to_string(), BRAND));
            lines.push(stat_line("Dead-Letter", &c.outbox_dead_letter.to_string(), if c.outbox_dead_letter > 0 { CRIT } else { SUBTLE }));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "  (no SQLite DB — pass --config or --sqlite-path)",
                Style::default().fg(MUTED),
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(section_title("BACKPRESSURE & GUARDS"));
    lines.push(stat_line(
        "Fail-open / Inline shed",
        &format!("{} / {}", m.inline_fail_open, m.inline_shed),
        if m.inline_fail_open > 0 || m.inline_shed > 0 { WARN } else { SUBTLE },
    ));
    lines.push(stat_line(
        "Tarpit shed (HTTP/SSH)",
        &format!("{} / {}", m.tarpit_shed, m.ssh_tarpit_shed),
        if m.tarpit_shed > 0 || m.ssh_tarpit_shed > 0 { WARN } else { SUBTLE },
    ));
    lines.push(stat_line(
        "Conn shed (HTTP/SSH)",
        &format!("{} / {}", m.http_connections_shed, m.ssh_connections_shed),
        if m.http_connections_shed > 0 || m.ssh_connections_shed > 0 { CRIT } else { SUBTLE },
    ));
    lines.push(stat_line(
        "PROXYv2 rej (HTTP/SSH)",
        &format!("{} / {}", m.proxy_v2_rejected, m.ssh_proxy_v2_rejected),
        if m.proxy_v2_rejected > 0 || m.ssh_proxy_v2_rejected > 0 { CRIT } else { SUBTLE },
    ));
    lines.push(stat_line(
        "TLS / Auth / Sanitizer",
        &format!("{} / {} / {}", m.tls_handshake_errors, m.ingest_auth_failed, m.ssh_sanitizer_blocked),
        if m.tls_handshake_errors > 0 || m.ingest_auth_failed > 0 || m.ssh_sanitizer_blocked > 0 { WARN } else { SUBTLE },
    ));
    lines.push(stat_line(
        "Persist Dropped",
        &m.persist_dropped.to_string(),
        if m.persist_dropped > 0 { CRIT } else { SUBTLE },
    ));
    if let Some(check) = state.check_addr.as_deref() {
        lines.push(stat_line("Check Listener", check, BRAND));
    }

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(double_block("CANARIES & HEALTH", SUBTLE)),
        area,
    );
}

fn section_title(title: &str) -> Line<'_> {
    Line::from(vec![
        Span::styled("// ", Style::default().fg(SUBTLE)),
        Span::styled(title, Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
    ])
}

fn compact_bar(val: u64, peak: u64, width: usize) -> String {
    let filled = usize::try_from(val.saturating_mul(width as u64).checked_div(peak).unwrap_or(0))
        .unwrap_or(width)
        .min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width.saturating_sub(filled)))
}
