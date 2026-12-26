//! Drivers whose target keeps an entry for every banned address or network.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use ipnet::IpNet;

use crate::EnforceError;
use crate::ban_table::canonicalize_net;

/// An entry that has to leave its driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    /// An address as /32 or /128, or a network.
    pub target: IpNet,
    /// An operator lifted the ban. Otherwise its time is over, and what another node added to a
    /// shared list for a later ban stays.
    pub unban: bool,
}

/// Targets whose entry stays for another ban, with the time in milliseconds when that one ends.
pub type StillBanned = Vec<(IpNet, u64)>;

/// What [`OutboxWorker`](crate::OutboxWorker) has to know of a driver to take its entries back
/// (`formal/tla/HaldirRelease.tla`). Its name must be one of [`haldir_storage::ENTRY_DRIVERS`]:
/// that is whom an unban asks.
pub trait EntryKeeper: Send + Sync {
    /// Whether an entry has no end of its own and stays until it is released.
    fn is_lasting(&self) -> bool {
        false
    }

    /// Whether the entries are in the memory of the kernel, so that a reboot removes them.
    fn is_in_kernel(&self) -> bool {
        false
    }

    /// How many entries to remove at once. All of them fail together, and one timeout is for all.
    fn batch(&self) -> usize {
        1_000
    }

    /// How long to leave the target alone now, unless an operator waits for an unban. So it is also
    /// about how long an ended ban stays in a driver that does not end it itself.
    fn pause(&self) -> Duration {
        Duration::from_secs(1)
    }

    /// Whether executing `cmd` makes an entry.
    fn keeps(&self, cmd: &EnforcementCommand) -> bool;

    /// Removes the entries of all `releases` that Haldir made. One that is not there counts as removed.
    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>>;
}

/// The address (as /32 or /128) or network that `action` bans.
pub(crate) fn banned_target(action: &EnforcementAction) -> Option<IpNet> {
    match action {
        EnforcementAction::DropIp { ip, .. } => Some(IpNet::from(canonical_ip(*ip))),
        EnforcementAction::TarpitIp { actor, .. } => actor.ip().map(|ip| IpNet::from(canonical_ip(ip))),
        EnforcementAction::DropCidr { cidr, .. } | EnforcementAction::TarpitCidr { cidr, .. } => {
            Some(canonicalize_net(*cidr).trunc())
        }
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => None,
    }
}
