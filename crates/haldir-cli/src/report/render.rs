use std::fmt::Write as _;

use haldir_core::{
    ActorClass, ActorKey, CanaryId, CanaryKind, ContainmentState, CoordinatedCampaign,
    EnforcementAction, EnforcementCommand, canonical_ip,
};

use crate::error::CliError;
use crate::planted_keys::HandOver;

use super::{ActorTimeline, ForensicReport, TimelineStep};

/// Renders an executive-ready Markdown forensic and perimeter ROI report.
pub fn render_markdown(report: &ForensicReport) -> String {
    let mut out = String::with_capacity(2048);
    let generated_utc = format_utc_iso8601(report.generated_at_ms);
    let window_label = if report.window_hours == 0 {
        "All retained events".to_owned()
    } else {
        format!("Last {} hour(s)", report.window_hours)
    };
    let filter_label = report.actor_filter.as_deref().unwrap_or("All actors");

    let _ = writeln!(out, "# Haldir Forensic & Perimeter ROI Report\n");
    let _ = writeln!(out, "- **Generated (UTC):** `{generated_utc}`");
    let _ = writeln!(out, "- **SQLite Database:** `{}`", sanitize_inline(&report.sqlite_path));
    let _ = writeln!(out, "- **Window:** {window_label}");
    if let Some(since_ms) = report.summary.complete_since_ms {
        let _ = writeln!(out, "- **Incomplete:** only events since `{}` were read; older ones of this window are left out (`--limit`, at most 50000)", format_utc_iso8601(since_ms));
    }
    let _ = writeln!(out, "- **Actor Filter:** `{}`\n", sanitize_inline(filter_label));

    write_summary_section(&mut out, report);
    super::mitre::write_mitre_section(&mut out, &report.mitre_coverage);
    write_campaigns_section(&mut out, &report.coordinated_campaigns);
    write_passed_keys_section(&mut out, &report.passed_keys);
    write_timelines_section(&mut out, &report.timelines);
    out
}

/// Renders the forensic report as pretty-printed JSON with a trailing POSIX newline.
pub fn render_json(report: &ForensicReport) -> Result<String, CliError> {
    let mut json = serde_json::to_string_pretty(report)?;
    json.push('\n');
    Ok(json)
}

fn write_summary_section(out: &mut String, report: &ForensicReport) {
    let s = &report.summary;
    let llm_cost = if s.defender_llm_calls == 0 {
        "0 calls (Tier-0)".to_owned()
    } else {
        format!("{} calls", s.defender_llm_calls)
    };

    let _ = writeln!(out, "## Executive Summary & ROI\n\n| Metric | Value |\n| --- | --- |");
    let _ = writeln!(out, "| Unique Actors Contained / Observed | {} ({} AI agents, {} scanners, {} human attackers) |", s.unique_actors, s.ai_agents_trapped, s.scanners_contained, s.human_attackers_contained);
    let _ = writeln!(out, "| AI Agents Trapped | {} |", s.ai_agents_trapped);
    let _ = writeln!(out, "| Tarpit Requests Absorbed | {} |", s.tarpit_requests_absorbed);
    let _ = writeln!(out, "| Defender LLM Cost | {llm_cost} |");
    let _ = writeln!(out, "| Stolen Credentials Revoked | {} |", s.credentials_revoked);
    let _ = writeln!(out, "| WAF Bridge / Exploit Traps | {} WAF / {} exploit |", s.waf_bridge_events, s.exploit_trap_events);
    let _ = writeln!(out, "| Active Enforcements & Outbox Health | {} active ({} delivered, {} pending, {} dead-letter) |", s.active_enforcements, s.outbox_delivered, s.outbox_pending, s.outbox_dead_letter);
    let _ = writeln!(out, "| Canary Registry | {} active / {} revoked |", s.canaries_active, s.canaries_revoked);
    let _ = writeln!(out, "| Coordinated Kill-Chain Campaigns | {} |", s.coordinated_campaigns);
    if s.unreadable_events > 0 {
        let _ = writeln!(out, "| Audit Events Left Out | {} (damaged, or saved by a newer version) |", s.unreadable_events);
    }
    let _ = writeln!(out, "| Audit Events Analyzed | {} ({} shadow) |\n", s.total_events, s.shadow_events);
}

fn write_campaigns_section(out: &mut String, campaigns: &[CoordinatedCampaign]) {
    let _ = writeln!(out, "## Coordinated Kill-Chain Campaigns\n");
    if campaigns.is_empty() {
        let _ = writeln!(out, "_No multi-layer or cross-IP coordinated campaigns detected in this window._\n");
        return;
    }
    for c in campaigns {
        let sev = sanitize_inline(&c.severity.to_ascii_uppercase());
        let _ = writeln!(out, "### [{sev}] Campaign `{}`\n", sanitize_inline(&c.campaign_id));
        let layers: Vec<String> = c.layers.iter().map(|l| l.as_str().to_owned()).collect();
        let stages: Vec<String> = c.stages.iter().map(|s| s.as_str().to_owned()).collect();
        let _ = writeln!(
            out,
            "- **Actor IPs ({}):** {} | **Events:** {} | **Window:** `{}` -> `{}`",
            c.actor_ips.len(),
            join_sanitized(&c.actor_ips),
            c.event_count,
            format_utc_iso8601(c.first_seen_ms),
            format_utc_iso8601(c.last_seen_ms)
        );
        let _ = writeln!(out, "- **Layers Touched:** {} | **Kill-Chain Stages:** {}", join_sanitized(&layers), join_sanitized(&stages));
        let _ = writeln!(out, "- **Linked Canaries:** {}", join_sanitized(&c.linked_canary_ids));
        let _ = writeln!(out, "- **Summary:** {}\n", sanitize_inline(&c.summary));
    }
}

/// Nothing if there are none: most reports have none.
fn write_passed_keys_section(out: &mut String, passed: &[HandOver]) {
    if passed.is_empty() { return; }
    let _ = writeln!(out, "## Planted Keys Used By Somebody Else\n\nHaldir gives each reader of a decoy keys of their own, so these addresses belong together.\n");
    for one in passed {
        let _ = writeln!(
            out, "- `{}` took a fake {} at `{}`, and `{}` used it at `{}`",
            one.taken_by, one.what, format_utc_iso8601(one.taken_ms), one.used_by, format_utc_iso8601(one.used_ms)
        );
    }
    let _ = writeln!(out);
}

fn write_timelines_section(out: &mut String, timelines: &[ActorTimeline]) {
    let _ = writeln!(out, "## Per-Attacker Kill-Chain Timelines\n");
    if timelines.is_empty() {
        let _ = writeln!(out, "_No matching security incidents were recorded in the selected database, time window, or actor filter._");
        return;
    }

    for t in timelines {
        let _ = writeln!(out, "### Actor: `{}`\n", sanitize_inline(&t.actor));
        let _ = writeln!(
            out,
            "- **Class:** `{}` | **Highest Containment:** `{}` | **Max Offenses:** {}",
            sanitize_table_cell(&t.actor_class),
            sanitize_table_cell(&t.highest_containment),
            t.max_offense_count
        );
        let _ = writeln!(
            out,
            "- **Duration:** {} (`{}` -> `{}`) | **Events:** {} | **Tarpit Hops:** {}",
            format_duration(t.duration_secs),
            format_utc_iso8601(t.first_seen_ms),
            format_utc_iso8601(t.last_seen_ms),
            t.event_count,
            t.tarpit_steps
        );
        let _ = writeln!(out, "- **Tripped Surfaces:** {}", join_sanitized(&t.canaries_tripped));
        let _ = writeln!(out, "- **Active Bans / Actions:** {}\n", join_sanitized(&t.active_actions));
        for step in &t.steps {
            write_timeline_step(out, step);
        }
        let _ = writeln!(out);
    }
}

fn write_timeline_step(out: &mut String, step: &TimelineStep) {
    let (hms, dec, reason) = (format_utc_hms(step.timestamp_ms), sanitize_inline(&step.decision), sanitize_inline(&step.reason));
    let mut tags = Vec::new();
    if let Some(kind) = step.canary_kind.as_deref() {
        tags.push(format!("canary:{}", sanitize_inline(kind)));
    }
    if step.shadow_mode {
        tags.push("shadow".to_owned());
    }
    if tags.is_empty() {
        let _ = writeln!(out, "- [{hms} UTC] `{dec}` — {reason}");
    } else {
        let _ = writeln!(out, "- [{hms} UTC] `{dec}` ({}) — {reason}", tags.join(", "));
    }
}

fn join_sanitized(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.iter().map(|s| sanitize_inline(s)).collect::<Vec<_>>().join(", ")
    }
}

/// Formats a Unix millisecond timestamp as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_utc_iso8601(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1_000;
    let day_secs = total_secs % 86_400;
    let (y, m, d) = civil_from_days((total_secs / 86_400).min(3_652_059) as i64);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", day_secs / 3_600, (day_secs % 3_600) / 60, day_secs % 60)
}

pub(crate) fn format_utc_hms(unix_ms: u64) -> String {
    let day_secs = (unix_ms / 1_000) % 86_400;
    format!("{:02}:{:02}:{:02}", day_secs / 3_600, (day_secs % 3_600) / 60, day_secs % 60)
}

pub(crate) fn format_duration(total_secs: u64) -> String {
    if total_secs >= 3_600 {
        format!("{}h{:02}m{:02}s", total_secs / 3_600, (total_secs % 3_600) / 60, total_secs % 60)
    } else if total_secs >= 60 {
        format!("{}m{:02}s", total_secs / 60, total_secs % 60)
    } else {
        format!("{total_secs}s")
    }
}

pub(crate) fn format_actor(actor: &ActorKey) -> String {
    match actor {
        ActorKey::Ip(ip) => canonical_ip(*ip).to_string(),
        ActorKey::Session { ip, fingerprint } => {
            format!("sess:{}:{}", canonical_ip(*ip), encode_hex(fingerprint.get(..3).unwrap_or(&[])))
        }
        ActorKey::Workload { namespace, pod, .. } => format!("pod:{namespace}/{pod}"),
    }
}

pub(crate) fn format_canary_ref(kind: Option<CanaryKind>, id: Option<CanaryId>) -> Option<String> {
    match (kind, id) {
        (Some(k), Some(cid)) => Some(format!("{}:{}", canary_kind_label(k), encode_hex(cid.0.get(..4).unwrap_or(&[])))),
        (Some(k), None) => Some(canary_kind_label(k).to_owned()),
        (None, Some(cid)) => Some(format!("canary:{}", encode_hex(cid.0.get(..4).unwrap_or(&[])))),
        (None, None) => None,
    }
}

pub(crate) fn format_active_action(cmd: &EnforcementCommand, now_ms: u64) -> String {
    let expiry = if cmd.ttl_secs == 0 {
        "permanent".to_owned()
    } else {
        let exp_ms = cmd.created_at_ms.saturating_add(cmd.ttl_secs.saturating_mul(1_000));
        format!("{} left", format_duration(exp_ms.saturating_sub(now_ms) / 1_000))
    };
    match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => format!("drop_ip:{} ({expiry})", canonical_ip(*ip)),
        EnforcementAction::DropCidr { cidr, .. } => format!("drop_cidr:{} ({expiry})", cidr.trunc()),
        EnforcementAction::TarpitCidr { cidr, .. } => format!("tarpit_cidr:{} ({expiry})", cidr.trunc()),
        EnforcementAction::TarpitIp { actor, .. } => format!("tarpit_ip:{} ({expiry})", format_actor(actor)),
        EnforcementAction::RevokeCredential { canary_id, .. } => {
            format!("revoke_credential:canary:{} ({expiry})", encode_hex(canary_id.0.get(..4).unwrap_or(&[])))
        }
        EnforcementAction::IsolateWorkload { cluster, namespace, pod, .. } => {
            format!("isolate_workload:{cluster}/{namespace}/{pod} ({expiry})")
        }
        EnforcementAction::AuditOnly { .. } => format!("audit_only ({expiry})"),
    }
}

pub(crate) const fn actor_class_label(c: ActorClass) -> &'static str {
    match c {
        ActorClass::Unknown => "unknown", ActorClass::Benign => "benign",
        ActorClass::Scanner => "scanner", ActorClass::HumanAttacker => "human_attacker",
        ActorClass::AiAgent => "ai_agent",
    }
}

pub(crate) const fn containment_label(s: ContainmentState) -> &'static str {
    match s {
        ContainmentState::PassThrough => "pass_through", ContainmentState::Monitored => "monitored",
        ContainmentState::DecoyStateful => "decoy_stateful", ContainmentState::Tarpitted => "tarpitted",
        ContainmentState::Blocked => "blocked",
    }
}

pub(crate) const fn canary_kind_label(k: CanaryKind) -> &'static str {
    match k {
        CanaryKind::Route => "route", CanaryKind::BearerToken => "bearer_token",
        CanaryKind::ApiKey => "api_key", CanaryKind::AwsAccessKey => "aws_access_key",
        CanaryKind::SshPubKey => "ssh_pub_key", CanaryKind::SemanticNonce => "semantic_nonce",
        CanaryKind::McpBaitTool => "mcp_bait_tool",
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn civil_from_days(days_since_epoch: i64) -> (i64, u64, u64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m, d)
}

fn sanitize_inline(input: &str) -> String {
    input.chars().map(|c| if c == '`' { '\'' } else if c.is_control() { ' ' } else { c }).collect()
}

fn sanitize_table_cell(input: &str) -> String {
    sanitize_inline(input).replace('|', "\\|")
}
