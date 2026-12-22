use std::collections::BTreeSet;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use super::actions::extract_ip_from_target;
use super::filters::InspectTarget;
pub use super::modals_confirm::export_snapshot_json;
pub(crate) use super::modals_confirm::{render_confirm_modal, render_help_modal};
use super::sanitize::clean_text;
use super::state::TuiState;
use super::timefmt::format_full_time;
use super::ui::{BRAND, CRIT, FG, MUTED, OK, SUBTLE, WARN, base_style, decision_color, double_block};

/// Renders the centered Forensic Kill-Chain Inspector modal (`Enter` / double-click / right-click).
pub(crate) fn render_detail_modal(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let popup = centered_rect(area, 82, 22);
    state.hitboxes.modal_rect = Some(popup);
    frame.render_widget(Clear, popup);
    let target = state.selected_unban_target();
    let (title, border, mut lines) = match state.action_target() {
        Some(InspectTarget::Event(ev)) => {
            let dec_color = decision_color(&ev.decision);
            let shadow_text =
                if ev.shadow_mode { "YES (shadow / observe-only)" } else { "NO (enforced)" };
            let shadow_color = if ev.shadow_mode { WARN } else { OK };
            let time =
                if ev.timestamp_ms > 0 { format_full_time(ev.timestamp_ms) } else { ev.time.clone() };
            (
                "INCIDENT INSPECTOR — AUDIT EVENT & KILL-CHAIN",
                BRAND,
                vec![
                    detail_line("Timestamp (UTC)", &time, BRAND),
                    detail_line("Decision", &ev.decision, dec_color),
                    detail_line("Actor Class", &ev.actor_class, BRAND),
                    detail_line("Actor Key", &ev.actor, FG),
                    detail_line("Shadow Mode", shadow_text, shadow_color),
                    Line::from(""),
                    section_header("REASON / URI / WAF RULE"),
                    Line::from(Span::styled(clean_text(&ev.reason).into_owned(), Style::default().fg(FG))),
                ],
            )
        }
        Some(InspectTarget::Ban(ban)) => {
            let act_color = decision_color(&ban.action);
            (
                "INCIDENT INSPECTOR — ACTIVE ENFORCEMENT",
                BRAND,
                vec![
                    detail_line("Enforcement ID", &ban.id, BRAND),
                    detail_line("Action", &ban.action, act_color),
                    detail_line("Target", &ban.target, FG),
                    detail_line("Status / TTL", &ban.status, SUBTLE),
                    detail_line("Origin / Time", &ban.created, MUTED),
                ],
            )
        }
        None => (
            "INCIDENT INSPECTOR",
            CRIT,
            vec![Line::from(Span::styled(
                "No record is currently selected in the active view.",
                Style::default().fg(MUTED),
            ))],
        ),
    };

    if let Some(target) = target {
        lines.push(Line::from(""));
        lines.push(section_header("ACTOR KILL-CHAIN SUMMARY"));
        let concerns = |raw: &str| extract_ip_from_target(raw).is_some_and(|ip| target.covers(ip));
        let mut count = 0usize;
        let mut reasons: BTreeSet<&str> = BTreeSet::new();
        let (mut newest, mut oldest) = (None::<&str>, None::<&str>);
        for ev in &state.events {
            if concerns(&ev.actor) {
                count = count.saturating_add(1);
                if newest.is_none() {
                    newest = Some(ev.time.as_str());
                }
                oldest = Some(ev.time.as_str());
                let _ = reasons.insert(ev.reason.as_str());
            }
        }
        let active_bans = state
            .bans
            .iter()
            .filter(|b| concerns(&b.target) || b.target.parse() == Ok(target))
            .count();
        let span_txt = match (oldest, newest) {
            (Some(a), Some(b)) if a != b => format!("{a} -> {b} UTC"),
            (Some(a), _) => format!("{a} UTC"),
            _ => "no retained audit rows".to_owned(),
        };
        let surfaces: String = reasons.into_iter().take(4).collect::<Vec<_>>().join(" · ");
        lines.push(detail_line("Actor", &target.to_string(), BRAND));
        lines.push(detail_line(
            "Events / Active Bans",
            &format!("{count} event(s) · {active_bans} active ban(s) · {span_txt}"),
            if active_bans > 0 { WARN } else { SUBTLE },
        ));
        if !surfaces.is_empty() {
            lines.push(detail_line("Surfaces Hit", &surfaces, FG));
        }
    }

    let block = modal_block(title, border);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let parts = Layout::vertical([Constraint::Min(4), Constraint::Length(1)]).split(inner);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), parts[0]);

    let mut btn_spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x = parts[1].x;
    if let Some(target) = target
        && !state.is_demo
    {
        let lbl = format!(" [ u: Unban {target} ] ");
        let w = u16::try_from(lbl.chars().count()).unwrap_or(24).min(parts[1].width);
        state.hitboxes.modal_primary_btn = Some(Rect::new(cursor_x, parts[1].y, w, 1));
        cursor_x = cursor_x.saturating_add(w).saturating_add(2);
        btn_spans.push(Span::styled(
            lbl,
            Style::default().fg(Color::Black).bg(WARN).add_modifier(Modifier::BOLD),
        ));
        btn_spans.push(Span::raw("  "));
    }
    let close_lbl = " [ Esc / Click: Close ] ";
    let cw = u16::try_from(close_lbl.chars().count())
        .unwrap_or(24)
        .min(parts[1].x.saturating_add(parts[1].width).saturating_sub(cursor_x));
    state.hitboxes.modal_secondary_btn = Some(Rect::new(cursor_x, parts[1].y, cw, 1));
    btn_spans.push(Span::styled(
        close_lbl.to_owned(),
        Style::default().fg(Color::Black).bg(SUBTLE).add_modifier(Modifier::BOLD),
    ));
    frame.render_widget(Paragraph::new(Line::from(btn_spans)), parts[1]);
}

pub(crate) fn modal_block(title: &str, border_color: Color) -> Block<'_> {
    double_block(title, border_color).style(base_style())
}

pub(crate) fn section_header(title: &str) -> Line<'_> {
    Line::from(vec![
        Span::styled("// ", Style::default().fg(SUBTLE)),
        Span::styled(title, Style::default().fg(BRAND).add_modifier(Modifier::BOLD)),
    ])
}

fn detail_line(label: &str, value: &str, color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<18} "), Style::default().fg(SUBTLE)),
        Span::styled(
            clean_text(value).into_owned(),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ])
}

pub(crate) fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let w = max_width.min(area.width.saturating_sub(2)).max(16);
    let h = max_height.min(area.height.saturating_sub(2)).max(8);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect::new(x, y, w, h)
}
