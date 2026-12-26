use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};

use super::apply::{is_cidr_superseded_by_unban, is_superseded_by_unban};
use super::ops::canonicalize_net;
use super::types::BanSnapshot;

/// What [`BanTable::apply`](super::BanTable::apply) did with a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The table changed.
    Applied,
    /// Refused: the target was unbanned after the command was created.
    LiftedByUnban,
    /// Nothing to change: the same or a newer rule is already held, or the command has expired,
    /// targets an allowlisted address, or is not one the table enforces.
    Unchanged,
}

impl ApplyOutcome {
    /// `applied` says whether `cmd` changed `snapshot`; if it did not, finds out why.
    pub(super) fn of(applied: bool, snapshot: &BanSnapshot, cmd: &EnforcementCommand) -> Self {
        let lifted = |ip| is_superseded_by_unban(snapshot, canonical_ip(ip), cmd.created_at_ms);
        let refused = match &cmd.action {
            _ if applied => return Self::Applied,
            EnforcementAction::DropIp { ip, .. } => lifted(*ip),
            EnforcementAction::TarpitIp { actor, .. } => actor.ip().is_some_and(lifted),
            EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
                is_cidr_superseded_by_unban(snapshot, canonicalize_net(*cidr).trunc(), cmd.created_at_ms)
            }
            _ => false,
        };
        if refused { Self::LiftedByUnban } else { Self::Unchanged }
    }
}
