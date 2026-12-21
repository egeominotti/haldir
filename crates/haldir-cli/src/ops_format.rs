use std::fmt::Write as _;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand};
use haldir_storage::DeadLetterRow;

use crate::ops_cmd::{BanListEntry, BansListOutput};
use crate::secrets::encode_hex_lower;
use crate::top::discovery::format_actor;

/// Formats `haldir bans list` output as a human-readable table.
pub fn format_bans_table(out: &BansListOutput) -> String {
    if out.bans.is_empty() {
        return format!("No active bans (source={}).\n", out.source);
    }
    let mut text = format!(
        "Active bans: {} (source={})\n{:<12} {:<10} {:<16} {}\n",
        out.count, out.source, "KIND", "VERDICT", "EXPIRES_MS", "TARGET"
    );
    for b in &out.bans {
        let _ = writeln!(
            text,
            "{:<12} {:<10} {:<16} {}",
            b.kind, b.verdict, b.expires_at_ms, b.target
        );
    }
    text
}

/// Formats `haldir bans dead-letters` output as a human-readable table.
pub fn format_dead_letters_table(rows: &[DeadLetterRow]) -> String {
    if rows.is_empty() {
        return "No dead-letter outbox rows.\n".to_owned();
    }
    let mut text = format!(
        "{:<8} {:<10} {:<15} {}\n",
        "ID", "ATTEMPTS", "UPDATED_MS", "LAST_ERROR"
    );
    for r in rows {
        let err_str = r.last_error.as_deref().unwrap_or("-");
        let _ = writeln!(
            text,
            "{:<8} {:<10} {:<15} {}",
            r.id, r.attempts, r.updated_at_ms, err_str
        );
    }
    text
}

pub(crate) fn command_to_ban_entry(cmd: &EnforcementCommand) -> BanListEntry {
    let (kind, target, verdict) = match &cmd.action {
        EnforcementAction::DropIp { ip, .. } => ("ip", ip.to_string(), "drop"),
        EnforcementAction::DropCidr { cidr, .. } => ("cidr", cidr.trunc().to_string(), "drop"),
        EnforcementAction::TarpitCidr { cidr, .. } => ("cidr", cidr.trunc().to_string(), "tarpit"),
        EnforcementAction::TarpitIp { actor, .. } => {
            let k = match actor {
                ActorKey::Ip(_) => "ip",
                ActorKey::Session { .. } => "session",
                ActorKey::Workload { .. } => "workload",
            };
            (k, format_actor(actor), "tarpit")
        }
        EnforcementAction::RevokeCredential { canary_id, .. } => (
            "credential",
            format!("canary:{}", encode_hex_lower(&canary_id.0)),
            "revoke",
        ),
        EnforcementAction::IsolateWorkload {
            cluster,
            namespace,
            pod,
            ..
        } => (
            "workload",
            format!("{cluster}/{namespace}/{pod}"),
            "isolate",
        ),
        EnforcementAction::AuditOnly { reason } => ("audit", reason.clone(), "audit_only"),
    };
    let expires_at_ms = if cmd.ttl_secs == 0 {
        0
    } else {
        cmd.created_at_ms
            .saturating_add(cmd.ttl_secs.saturating_mul(1_000))
    };
    BanListEntry {
        kind: kind.to_owned(),
        target,
        verdict: verdict.to_owned(),
        expires_at_ms,
    }
}
