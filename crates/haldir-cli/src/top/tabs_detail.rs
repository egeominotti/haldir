use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Wrap};

use super::state::TuiState;
use super::ui::{BRAND, CRIT, FG, MUTED, OK, SUBTLE, WARN, card_block, double_block, stat_line};

/// Renders Tab 3 (`[3] Traps & Canaries`): trap surfaces, WAF/Exploit breakdowns, Tetragon & health.
pub(crate) fn render_traps(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let cols = if area.width >= 76 {
        Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area)
    } else {
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area)
    };
    let left_rows =
        Layout::vertical([Constraint::Min(11), Constraint::Length(7), Constraint::Length(5)])
            .split(cols[0]);
    render_trap_surfaces(frame, left_rows[0], state);
    render_waf_bridge_breakdown(frame, left_rows[1], state);
    render_exploit_breakdown(frame, left_rows[2], state);
    render_canary_and_outbox(frame, cols[1], state);
}

fn render_trap_surfaces(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let m = &state.metrics;
    let route_env_note = state.store.as_ref().map_or(0, |s| s.counts.canary_trips);
    let html_trips = state.html_comment_trips();
    let tet_ingest = m.tetragon_trips.saturating_add(m.ingest_canary_trips);
    let surfaces: [(&str, u64, Color); 11] = [
        ("HTML Comment", html_trips, BRAND),
        ("Route / Env", route_env_note, BRAND),
        ("Zero-Rule WAF", m.waf_detections, if m.waf_detections > 0 { CRIT } else { BRAND }),
        ("Internal APIs", m.internal_api_decoys, if m.internal_api_decoys > 0 { WARN } else { BRAND }),
        ("Decoy TCP", m.decoy_service_events, if m.decoy_service_events > 0 { WARN } else { BRAND }),
        ("WAF Bridge", m.waf_bridge_alerts, if m.waf_bridge_alerts > 0 { CRIT } else { BRAND }),
        ("Exploit Traps", m.exploit_traps, if m.exploit_traps > 0 { CRIT } else { BRAND }),
        ("MCP Bait", m.mcp_bait_trips, BRAND),
        ("VLM Optical SVG", m.vlm_trap_trips, BRAND),
        ("PQ-SSH Tarpit", m.ssh_tarpit_sessions, BRAND),
        ("Tetragon/Ingest", tet_ingest, if tet_ingest > 0 { WARN } else { BRAND }),
    ];
    let peak = surfaces.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);
    let block = double_block("TRAP SURFACES", SUBTLE);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let row_h = if inner.height >= 22 { 2 } else { 1 };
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
    let zwaf_col = if m.waf_detections > 0 { CRIT } else { BRAND };
    let bridge_col = if m.waf_bridge_alerts > 0 { CRIT } else { BRAND };
    let b = |c| Style::default().fg(c).add_modifier(Modifier::BOLD);
    let s = Style::default().fg(SUBTLE);
    let lines = vec![
        Line::from(vec![
            Span::styled("  Zero-Rule: ", s),
            Span::styled(format!("SQLi:{} XSS:{} Shell:{} Proto:{} Rate:{}", m.waf_sqli, m.waf_xss, m.waf_shell, m.waf_proto, m.waf_rate), b(zwaf_col)),
        ]),
        Line::from(vec![
            Span::styled("  Extra WAF: ", s),
            Span::styled(format!("XXE:{} SSTI:{} NoSQLi:{} Probe:{}", m.waf_xxe, m.waf_ssti, m.waf_nosqli, m.waf_probe), b(zwaf_col)),
        ]),
        Line::from(vec![
            Span::styled("  Coraza: ", s), Span::styled(format!("{} ", m.waf_coraza), b(BRAND)),
            Span::styled("ModSecurity: ", s), Span::styled(format!("{} ", m.waf_modsecurity), b(BRAND)),
            Span::styled("Cloudflare: ", s), Span::styled(format!("{} ", m.waf_cloudflare), b(BRAND)),
            Span::styled("Other: ", s), Span::styled(m.waf_other.to_string(), b(BRAND)),
        ]),
        Line::from(vec![
            Span::styled("  Actions -> ", Style::default().fg(MUTED)),
            Span::styled("Tarpit: ", s), Span::styled(format!("{:<6}", m.waf_action_tarpit), b(BRAND)),
            Span::styled("  Drop: ", s), Span::styled(m.waf_action_drop.to_string(), b(drop_col)),
        ]),
        Line::from(vec![
            Span::styled("  Totals -> Zero-Rule: ", s), Span::styled(format!("{:<5}", m.waf_detections), b(zwaf_col)),
            Span::styled(" WAF Bridge: ", s), Span::styled(m.waf_bridge_alerts.to_string(), b(bridge_col)),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines).block(card_block("ZERO-RULE & WAF BRIDGE BREAKDOWN", SUBTLE)), area);
}

fn render_exploit_breakdown(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let kinds = &state.metrics.exploit_by_kind;
    let lines = if kinds.is_empty() {
        vec![Line::from(Span::styled(
            "  No SIMD exploit trap signatures triggered yet.",
            Style::default().fg(MUTED),
        ))]
    } else {
        kinds
            .chunks(2)
            .take(3)
            .map(|pair| {
                let mut spans = Vec::new();
                for (i, (kind, count)) in pair.iter().enumerate() {
                    if i > 0 {
                        spans.push(Span::styled("  ·  ", Style::default().fg(MUTED)));
                    } else {
                        spans.push(Span::raw("  "));
                    }
                    spans.push(Span::styled(format!("{kind}: "), Style::default().fg(SUBTLE)));
                    spans.push(Span::styled(
                        count.to_string(),
                        Style::default().fg(WARN).add_modifier(Modifier::BOLD),
                    ));
                }
                Line::from(spans)
            })
            .collect()
    };
    frame.render_widget(
        Paragraph::new(lines).block(card_block("SIMD EXPLOIT SIGNATURES", SUBTLE)),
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
                "Active / Total / Rev",
                &format!("{} / {} / {}", c.canaries_active, c.canaries_total, revoked),
                if revoked > 0 { WARN } else { BRAND },
            ));
            lines.push(stat_line(
                "Trips / Audit Events",
                &format!("{} / {}", c.canary_trips, c.audit_events),
                BRAND,
            ));
            lines.push(section_title("TRANSACTIONAL OUTBOX"));
            lines.push(stat_line(
                "Pending / Delivered",
                &format!("{} / {}", c.outbox_pending, c.outbox_delivered),
                if c.outbox_pending > 0 { WARN } else { BRAND },
            ));
            lines.push(stat_line(
                "Dead-Letter",
                &if c.outbox_dead_letter > 0 {
                    format!("{}  (press [x] to requeue)", c.outbox_dead_letter)
                } else {
                    "0".to_owned()
                },
                if c.outbox_dead_letter > 0 { CRIT } else { SUBTLE },
            ));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "  (no SQLite DB — pass --config or --sqlite-path)",
                Style::default().fg(MUTED),
            )));
        }
    }
    lines.push(section_title("CILIUM TETRAGON & ENFORCERS"));
    lines.push(stat_line(
        "Tetragon Events / Trips",
        &format!("{} / {} (reconn:{})", m.tetragon_events, m.tetragon_trips, m.tetragon_reconnects),
        if m.tetragon_trips > 0 { WARN } else if m.tetragon_events > 0 { OK } else { SUBTLE },
    ));
    lines.push(stat_line(
        "Enforcer OK / Err",
        &format!("{} / {}", m.enforcer_ok, m.enforcer_err),
        if m.enforcer_err > 0 { CRIT } else if m.enforcer_ok > 0 { OK } else { SUBTLE },
    ));
    lines.push(stat_line(
        "XDP / CF / CS / Alerts",
        &format!("{} / {} / {} / {}", m.enforcer_xdp_ok, m.enforcer_cloudflare_ok, m.enforcer_crowdsec_ok, m.enforcer_alert_ok),
        if m.enforcer_xdp_ok > 0 { OK } else { BRAND },
    ));
    lines.push(stat_line(
        "XDP drop/pass (v4/v6)",
        &format!("{}/{} drop · {}/{} pass", m.xdp_drop_v4, m.xdp_drop_v6, m.xdp_pass_v4, m.xdp_pass_v6),
        if m.xdp_drop_v4 > 0 || m.xdp_drop_v6 > 0 { CRIT } else { SUBTLE },
    ));
    lines.push(stat_line(
        "PQ Mesh (PQ/AE/Heal/Rev)",
        &format!("{}/{}/{}/{}", m.peer_pq_verified, m.peer_anti_entropy_synced, m.peer_self_heal_requeued, m.peer_revoked_rejected),
        if m.peer_revoked_rejected > 0 { CRIT } else if m.peer_pq_verified > 0 || m.peer_anti_entropy_synced > 0 { OK } else { SUBTLE },
    ));
    lines.push(section_title("PARALLEL DECEPTION & SANDBOX"));
    lines.push(stat_line(
        "Decoy Redis/MySQL/ES/PG",
        &format!("{} / {} / {} / {}", m.decoy_redis, m.decoy_mysql, m.decoy_elastic, m.decoy_postgres),
        if m.decoy_service_events > 0 { WARN } else { SUBTLE },
    ));
    lines.push(stat_line(
        "H3 / WS / LLM (H/S)",
        &format!("{} / {} / ({}/{})", m.http3_requests, m.websocket_upgrades, m.llm_calls_http, m.llm_calls_ssh),
        if m.llm_calls_http > 0 || m.llm_calls_ssh > 0 { OK } else { SUBTLE },
    ));
    lines.push(stat_line(
        "SSH Lateral / Campaigns",
        &format!("{} / {}", m.ssh_lateral_movement, state.campaigns.len()),
        if m.ssh_lateral_movement > 0 || !state.campaigns.is_empty() { CRIT } else { SUBTLE },
    ));
    let landlock_ok = m.landlock_enforced.is_some_and(|v| v > 0.0);
    lines.push(stat_line(
        "Kernel Sandbox",
        if landlock_ok { "Landlock: ENFORCED" } else { "Landlock: host-only" },
        if landlock_ok { OK } else { SUBTLE },
    ));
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
