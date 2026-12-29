//! How the OS firewall lets a target through again.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;

use haldir_core::{EnforcementCommand, FirewallBackend};
use ipnet::IpNet;
use tracing::info;

use super::{FirewallCommandEnforcer, NFT_ARGS, PF_TABLE};
use crate::entries::{EntryKeeper, Release, StillBanned};
use crate::firewall_nft::{render_all_prefixes, render_release_address, render_release_prefix};
use crate::worker::current_unix_ms;
use crate::EnforceError;

/// What `pfctl` says when nothing was ever banned.
const NO_PF_TABLE: &str = "Table does not exist";

impl FirewallCommandEnforcer {
    /// The arguments that make `pfctl` remove `releases` from the table of Haldir.
    pub fn pf_release_args(releases: &[Release]) -> Vec<String> {
        let mut args = ["-t", PF_TABLE, "-T", "delete"].map(str::to_owned).to_vec();
        args.extend(releases.iter().map(|release| written(release.target)));
        args
    }

    /// pf does not look at its rules for a connection that it knows, so one that was open before the ban
    /// would go on. `added` are the arguments of the ban, with the target at the end.
    pub(super) async fn end_open_connections(&self, added: &[String]) -> Result<(), EnforceError> {
        let Some(target) = added.last() else { return Ok(()) };
        self.run("pfctl", &["-k".to_owned(), target.clone()], None).await
    }

    /// The transaction with which `nft` removes `releases`. An address is in the set of addresses, or
    /// as /32 or /128 in the set of prefixes, or in both.
    pub fn nft_release_input(releases: &[Release]) -> String {
        let mut input = release_addresses(releases);
        releases.iter().for_each(|release| input.push_str(&render_release_prefix(release.target)));
        input
    }

    /// A banned prefix that overlaps with others is in the set in pieces, see
    /// [`render_all_prefixes`]. Then, and when `nft` refuses, the set is written anew from the table.
    async fn release_nft(&self, releases: &[Release]) -> Result<(), EnforceError> {
        let args = NFT_ARGS.map(str::to_owned);
        let input = Self::nft_release_input(releases);
        let Some(bans) = &self.bans else {
            return self.run("nft", &args, Some(input)).await;
        };
        let now_ms = current_unix_ms();
        let mut anew = release_addresses(releases);
        let mut overlap = false;
        for v4 in [true, false] {
            let targets: Vec<IpNet> =
                releases.iter().map(|r| r.target).filter(|net| matches!(net, IpNet::V4(_)) == v4).collect();
            if targets.is_empty() {
                continue;
            }
            let all = bans.dropped_prefixes(v4, now_ms);
            overlap |= all.iter().any(|(net, _)| targets.iter().any(|t| t.contains(net) || net.contains(t)));
            anew.push_str(&render_all_prefixes(v4, all, now_ms));
        }
        if !overlap && self.run("nft", &args, Some(input)).await.is_ok() {
            return Ok(());
        }
        self.run("nft", &args, Some(anew)).await
    }
}

impl EntryKeeper for FirewallCommandEnforcer {
    fn is_lasting(&self) -> bool {
        self.backend == FirewallBackend::Pf
    }

    fn is_in_kernel(&self) -> bool {
        true
    }

    /// The usual configuration of nftables starts with `flush ruleset`, so a reload of the host
    /// firewall also removes the table of Haldir.
    fn remake<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<bool, EnforceError>> + Send + 'a>> {
        Box::pin(self.remake_table())
    }

    fn leave_alone(&self, shadow_mode: bool) {
        self.shadow_mode.store(shadow_mode, Ordering::SeqCst);
    }

    /// Each transaction takes `nft` tens of milliseconds, however small it is.
    fn at_once(&self) -> usize {
        if self.backend == FirewallBackend::Nftables && !self.dry_run { 500 } else { 1 }
    }

    fn make_all<'a>(
        &'a self,
        cmds: &'a [EnforcementCommand],
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(self.block_all(cmds))
    }

    fn targets<'a>(&'a self) -> Pin<Box<dyn Future<Output = Result<Vec<IpNet>, EnforceError>> + Send + 'a>> {
        Box::pin(self.blocked_targets())
    }

    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        self.target(cmd).is_some()
    }

    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            if self.dry_run {
                let targets: Vec<String> = releases.iter().map(|release| written(release.target)).collect();
                info!(program = self.program(), ?targets, "firewall dry-run skipped the removal of blocked addresses");
                return Ok(Vec::new());
            }
            let done = match self.backend {
                FirewallBackend::None => Ok(()),
                FirewallBackend::Nftables => match self.release_nft(releases).await {
                    Err(_) if self.make_if_gone().await? => self.release_nft(releases).await,
                    done => done,
                },
                FirewallBackend::Pf => match self.run("pfctl", &Self::pf_release_args(releases), None).await {
                    Err(EnforceError::FirewallCommand { reason, .. }) if reason.contains(NO_PF_TABLE) => Ok(()),
                    done => done,
                },
            };
            done.map(|()| Vec::new())
        })
    }
}

fn release_addresses(releases: &[Release]) -> String {
    let hosts = releases.iter().filter(|r| r.target.prefix_len() == r.target.max_prefix_len());
    hosts.map(|release| render_release_address(release.target.addr())).collect()
}

/// An address as `execute` writes it, without the length of its prefix.
fn written(target: IpNet) -> String {
    if target.prefix_len() == target.max_prefix_len() {
        target.addr().to_string()
    } else {
        target.to_string()
    }
}
