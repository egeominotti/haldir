//! How long an enforcement command still has to run when it is delivered.

use haldir_core::{EnforcementAction, EnforcementCommand};

/// The time the action itself asks for, or else that of the command. `0` means no end.
fn effective_ttl_secs(cmd: &EnforcementCommand) -> u64 {
    match cmd.action {
        EnforcementAction::DropIp { ttl_secs, .. }
        | EnforcementAction::DropCidr { ttl_secs, .. }
        | EnforcementAction::TarpitIp { ttl_secs, .. }
        | EnforcementAction::TarpitCidr { ttl_secs, .. }
            if ttl_secs > 0 =>
        {
            ttl_secs
        }
        _ => cmd.ttl_secs,
    }
}

/// When the time of `cmd` is over; only for a command that has an end.
pub(crate) fn ends_ms(cmd: &EnforcementCommand) -> u64 {
    cmd.created_at_ms.saturating_add(effective_ttl_secs(cmd).saturating_mul(1_000))
}

/// Whether `cmd` ended at or before `now_ms`.
pub(crate) fn is_over(cmd: &EnforcementCommand, now_ms: u64) -> bool {
    effective_ttl_secs(cmd) > 0 && ends_ms(cmd) <= now_ms
}

/// `cmd` as if it were issued at `now_ms` for the seconds it has left (at least one, rounded up).
pub(crate) fn at_delivery(cmd: &EnforcementCommand, now_ms: u64) -> EnforcementCommand {
    let ttl_secs = effective_ttl_secs(cmd);
    let elapsed_secs = now_ms.saturating_sub(cmd.created_at_ms) / 1_000;
    let left = if ttl_secs == 0 { 0 } else { ttl_secs.saturating_sub(elapsed_secs).max(1) };
    let mut out = cmd.clone();
    out.created_at_ms = now_ms;
    set_ttl_secs(&mut out, left);
    out
}

/// Sets the time of the command and of its action.
pub(crate) fn set_ttl_secs(cmd: &mut EnforcementCommand, secs: u64) {
    cmd.ttl_secs = secs;
    match &mut cmd.action {
        EnforcementAction::DropIp { ttl_secs, .. }
        | EnforcementAction::DropCidr { ttl_secs, .. }
        | EnforcementAction::TarpitIp { ttl_secs, .. }
        | EnforcementAction::TarpitCidr { ttl_secs, .. } => *ttl_secs = secs,
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => {}
    }
}
