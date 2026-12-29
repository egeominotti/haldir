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
    /// Whatever Haldir added has to go: an operator lifted the ban, or the end in the entry is known to
    /// be wrong. Otherwise the time of the ban is over, and what another node added to a shared list
    /// for a later ban stays.
    pub unban: bool,
}

/// Targets whose entry stays for another ban, with the time in milliseconds when that one ends.
pub type StillBanned = Vec<(IpNet, u64)>;

/// What came of each of several commands.
pub type Answers<'a> = Pin<Box<dyn Future<Output = Vec<Result<(), EnforceError>>> + Send + 'a>>;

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

    /// Makes the place for the entries again if somebody else removed or replaced it, such as a reload
    /// of the host firewall, and returns whether it did. Then the entries are gone as well, or old.
    fn remake<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<bool, EnforceError>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }

    /// Shadow mode has begun (`true`) or ended. Meanwhile the driver brings no ban to the kernel by
    /// itself, for example with a new allowlist: when it ends, all of them are brought back.
    fn leave_alone(&self, _shadow_mode: bool) {}

    /// How many entries [`Self::make_all`] makes in one step. With 1 it is not used.
    fn at_once(&self) -> usize {
        1
    }

    /// Makes the entries of `cmds`, which are in force, in one step: all of them or none.
    fn make_all<'a>(
        &'a self,
        _cmds: &'a [EnforcementCommand],
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async { Err(EnforceError::Transport("makes one entry at a time".to_owned())) })
    }

    /// Whether [`Self::tell_all`] is to be used: a remote service that takes many commands in one request.
    fn takes_many(&self) -> bool {
        false
    }

    /// Carries out all of `cmds`, taking no longer than `within`, and returns what came of each, in the
    /// same order. [`EnforceError::TryLater`] for those there was no time for.
    fn tell_all<'a>(
        &'a self,
        _cmds: &'a [EnforcementCommand],
        _within: Duration,
    ) -> Answers<'a> {
        Box::pin(async { Vec::new() })
    }

    /// The targets that have an entry. Only for a driver whose place somebody else can fill with old
    /// ones; others return none.
    fn targets<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<IpNet>, EnforceError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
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
