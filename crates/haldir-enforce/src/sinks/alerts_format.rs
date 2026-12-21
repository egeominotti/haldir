use std::net::IpAddr;

use haldir_core::{ActorKey, EnforcementAction, EnforcementCommand, canonical_ip};
use serde_json::{Value, json};

use crate::encode_hex_lower;
use crate::sinks::{effective_ttl_secs, format_rfc3339_utc};

pub(super) struct CommandSummary {
    pub(super) action: &'static str,
    pub(super) disposition: &'static str,
    pub(super) target: String,
    pub(super) src_ip: Option<IpAddr>,
    pub(super) src_cidr: Option<String>,
    pub(super) ttl_secs: u64,
    pub(super) severity_id: u8,
    pub(super) discord_color: u32,
    pub(super) idem_hex: String,
    pub(super) idem_prefix: String,
}

pub(super) fn summarize_command(cmd: &EnforcementCommand) -> CommandSummary {
    let idem_hex = encode_hex_lower(&cmd.idempotency_key);
    let idem_prefix = encode_hex_lower(&cmd.idempotency_key[..8]);
    let (action, disposition, target, src_ip, src_cidr, ttl_secs, severity_id, discord_color) =
        match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let ip = canonical_ip(*ip);
                (
                    "drop_ip",
                    "Blocked",
                    ip.to_string(),
                    Some(ip),
                    None,
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                    4,
                    0x00E7_4C3C,
                )
            }
            EnforcementAction::DropCidr { cidr, ttl_secs } => {
                let canon = crate::ban_table::canonicalize_net(*cidr).trunc();
                let s = canon.to_string();
                (
                    "drop_cidr",
                    "Blocked",
                    s.clone(),
                    None,
                    Some(s),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                    4,
                    0x00E7_4C3C,
                )
            }
            EnforcementAction::TarpitIp { actor, ttl_secs } => (
                "tarpit_ip",
                "Tarpitted",
                describe_actor(actor),
                actor.ip(),
                None,
                effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                3,
                0x00F3_9C12,
            ),
            EnforcementAction::TarpitCidr { cidr, ttl_secs } => {
                let canon = crate::ban_table::canonicalize_net(*cidr).trunc();
                let s = canon.to_string();
                (
                    "tarpit_cidr",
                    "Tarpitted",
                    s.clone(),
                    None,
                    Some(s),
                    effective_ttl_secs(cmd.ttl_secs, Some(*ttl_secs)),
                    3,
                    0x00F3_9C12,
                )
            }
            EnforcementAction::RevokeCredential { canary_id, .. } => (
                "revoke_credential",
                "Revoked",
                format!("canary:{}", encode_hex_lower(&canary_id.0)),
                None,
                None,
                cmd.ttl_secs,
                3,
                0x00F3_9C12,
            ),
            EnforcementAction::IsolateWorkload {
                cluster,
                namespace,
                pod,
                pod_ip,
            } => (
                "isolate_workload",
                "Isolated",
                format!("{cluster}/{namespace}/{pod}"),
                pod_ip.map(canonical_ip),
                None,
                cmd.ttl_secs,
                4,
                0x00E7_4C3C,
            ),
            EnforcementAction::AuditOnly { reason } => (
                "audit_only",
                "Logged",
                reason.clone(),
                None,
                None,
                cmd.ttl_secs,
                1,
                0x0034_98DB,
            ),
        };
    CommandSummary {
        action,
        disposition,
        target,
        src_ip,
        src_cidr,
        ttl_secs,
        severity_id,
        discord_color,
        idem_hex,
        idem_prefix,
    }
}

fn describe_actor(actor: &ActorKey) -> String {
    match actor {
        ActorKey::Ip(ip) => canonical_ip(*ip).to_string(),
        ActorKey::Session { ip, fingerprint } => {
            format!(
                "{} (session:{})",
                canonical_ip(*ip),
                encode_hex_lower(&fingerprint[..4])
            )
        }
        ActorKey::Workload {
            cluster,
            namespace,
            pod,
            ..
        } => format!("{cluster}/{namespace}/{pod}"),
    }
}

pub(super) fn format_slack(s: &CommandSummary) -> Value {
    let text = format!(
        "Haldir enforcement: {} on {} (ttl={}s, key={})",
        s.action, s.target, s.ttl_secs, s.idem_prefix
    );
    json!({
        "text": text,
        "blocks": [
            { "type": "section", "text": { "type": "mrkdwn", "text": format!("*Haldir Enforcement: `{}`*", s.action) } },
            { "type": "section", "fields": [
                { "type": "mrkdwn", "text": format!("*Action:*\n`{}`", s.action) },
                { "type": "mrkdwn", "text": format!("*Target:*\n`{}`", s.target) },
                { "type": "mrkdwn", "text": format!("*TTL:*\n`{}s`", s.ttl_secs) },
                { "type": "mrkdwn", "text": format!("*Idempotency Key:*\n`{}`", s.idem_prefix) }
            ]}
        ]
    })
}

pub(super) fn format_discord(s: &CommandSummary, created_at_ms: u64) -> Value {
    json!({
        "content": format!("Haldir enforcement: {} on {} (ttl={}s)", s.action, s.target, s.ttl_secs),
        "embeds": [{
            "title": "Haldir Enforcement",
            "color": s.discord_color,
            "fields": [
                { "name": "Action", "value": s.action, "inline": true },
                { "name": "Target", "value": s.target, "inline": true },
                { "name": "TTL", "value": format!("{}s", s.ttl_secs), "inline": true },
                { "name": "Idempotency Key", "value": s.idem_prefix, "inline": false }
            ],
            "timestamp": format_rfc3339_utc(created_at_ms),
        }]
    })
}

pub(super) fn format_ocsf(s: &CommandSummary, created_at_ms: u64) -> Value {
    let src_endpoint = if let Some(ip) = s.src_ip {
        json!({ "ip": ip.to_string() })
    } else if let Some(cidr) = s.src_cidr.as_deref() {
        json!({ "subnet_uid": cidr })
    } else {
        json!({})
    };
    json!({
        "class_uid": 2004,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": s.severity_id,
        "time": created_at_ms,
        "metadata": {
            "product": { "name": "Haldir", "vendor_name": "Haldir" },
            "version": "1.1.0"
        },
        "finding_info": {
            "uid": s.idem_hex,
            "title": format!("Haldir Enforcement: {}", s.action),
        },
        "src_endpoint": src_endpoint,
        "action": s.action,
        "disposition": s.disposition,
    })
}
