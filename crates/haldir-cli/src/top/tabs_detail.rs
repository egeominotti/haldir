use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph};

use super::state::TuiState;
use super::traps_panel::{exploit_lines, render_health_panel, waf_lines};
use super::ui::{BRAND, CRIT, FG, SUBTLE, WARN, card_block, double_block};

const SURFACES: usize = 12;
/// Rows the surface list needs, borders included.
const SURFACES_HEIGHT: u16 = SURFACES as u16 + 2;
const MIN_PANEL_HEIGHT: u16 = 8;

/// Breakdowns that found no room of their own and go into the scrollable panel instead.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Moved {
    pub(crate) surfaces: bool,
    pub(crate) waf: bool,
    pub(crate) exploits: bool,
}

/// Renders Tab 3 (`[3] Traps & Canaries`). Whatever does not fit as a card is listed in the
/// scrollable panel, so every number can be reached at any terminal size.
pub(crate) fn render_traps(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let mut moved = Moved { surfaces: false, waf: true, exploits: true };
    let panel = if area.width >= 76 && area.height >= SURFACES_HEIGHT {
        let cols =
            Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area);
        let inner_width = cols[0].width.saturating_sub(2);
        let mut free = area.height - SURFACES_HEIGHT;
        let mut cards = Vec::new();
        for (title, lines, moved) in [
            ("ZERO-RULE & WAF BRIDGE BREAKDOWN", waf_lines(state, inner_width), &mut moved.waf),
            ("SIMD EXPLOIT SIGNATURES", exploit_lines(state, inner_width), &mut moved.exploits),
        ] {
            let height = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(2);
            if height <= free {
                free -= height;
                *moved = false;
                cards.push((title, lines, height));
            }
        }
        let mut constraints = vec![Constraint::Min(SURFACES_HEIGHT)];
        constraints.extend(cards.iter().map(|(_, _, height)| Constraint::Length(*height)));
        let rows = Layout::vertical(constraints).split(cols[0]);
        render_trap_surfaces(frame, rows[0], state);
        for ((title, lines, _), row) in cards.into_iter().zip(rows.iter().skip(1)) {
            frame.render_widget(Paragraph::new(lines).block(card_block(title, SUBTLE)), *row);
        }
        cols[1]
    } else if area.height >= SURFACES_HEIGHT + MIN_PANEL_HEIGHT {
        let rows = Layout::vertical([Constraint::Length(SURFACES_HEIGHT), Constraint::Min(MIN_PANEL_HEIGHT)])
            .split(area);
        render_trap_surfaces(frame, rows[0], state);
        rows[1]
    } else {
        moved.surfaces = true;
        area
    };
    render_health_panel(frame, panel, state, moved);
}

/// Hits per trap surface, in display order.
pub(crate) fn trap_surfaces(state: &TuiState) -> [(&'static str, u64, Color); SURFACES] {
    let m = &state.metrics;
    let hot = |n: u64, color: Color| if n > 0 { color } else { BRAND };
    let tet_ingest = m.tetragon_trips.saturating_add(m.ingest_canary_trips);
    [
        ("HTML Comment", state.html_comment_trips(), BRAND),
        ("Route / Env", state.route_env_trips(), BRAND),
        ("Zero-Rule WAF", m.waf_detections, hot(m.waf_detections, CRIT)),
        ("Response DLP", m.response_dlp_blocks, hot(m.response_dlp_blocks, CRIT)),
        ("Internal APIs", m.internal_api_decoys, hot(m.internal_api_decoys, WARN)),
        ("Decoy TCP", m.decoy_service_events, hot(m.decoy_service_events, WARN)),
        ("WAF Bridge", m.waf_bridge_alerts, hot(m.waf_bridge_alerts, CRIT)),
        ("Exploit Traps", m.exploit_traps, hot(m.exploit_traps, CRIT)),
        ("MCP Bait", m.mcp_bait_trips, BRAND),
        ("VLM Optical SVG", m.vlm_trap_trips, BRAND),
        ("PQ-SSH Tarpit", m.ssh_tarpit_sessions, BRAND),
        ("Tetragon/Ingest", tet_ingest, hot(tet_ingest, WARN)),
    ]
}

fn render_trap_surfaces(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let surfaces = trap_surfaces(state);
    let peak = surfaces.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);
    let block = double_block("TRAP SURFACES", SUBTLE);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let row_h = if usize::from(inner.height) >= 2 * SURFACES { 2 } else { 1 };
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
        // Padded, because the gauge centres its label: equal widths keep the columns aligned.
        let label = format!("{name:<16} {count:<7}");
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

fn compact_bar(val: u64, peak: u64, width: usize) -> String {
    let filled = usize::try_from(val.saturating_mul(width as u64).checked_div(peak).unwrap_or(0))
        .unwrap_or(width)
        .min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width.saturating_sub(filled)))
}
