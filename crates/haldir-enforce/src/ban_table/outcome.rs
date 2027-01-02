use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};

use super::apply::{is_cidr_superseded_by_unban, is_superseded_by_unban};
use super::ops::canonicalize_net;
use super::types::{GlobalSnapshot, IpShardSnapshot};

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
    pub(super) fn of_ip(applied: bool, shard: &IpShardSnapshot, cmd: &EnforcementCommand) -> Self {
        if applied {
            return Self::Applied;
        }
        let lifted = |ip| is_superseded_by_unban(shard, canonical_ip(ip), cmd.created_at_ms);
        let refused = match &cmd.action {
            EnforcementAction::DropIp { ip, .. } => lifted(*ip),
            EnforcementAction::TarpitIp { actor, .. } => actor.ip().is_some_and(lifted),
            _ => false,
        };
        if refused { Self::LiftedByUnban } else { Self::Unchanged }
    }

    pub(super) fn of_global(applied: bool, global: &GlobalSnapshot, cmd: &EnforcementCommand) -> Self {
        if applied {
            return Self::Applied;
        }
        let refused = match &cmd.action {
            EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
                is_cidr_superseded_by_unban(global, canonicalize_net(*cidr).trunc(), cmd.created_at_ms)
            }
            _ => false,
        };
        if refused { Self::LiftedByUnban } else { Self::Unchanged }
    }
}
