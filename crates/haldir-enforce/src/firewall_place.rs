//! The table of the `nftables` backend: how it is made, made again when somebody else removed or
//! replaced it, and filled with many bans.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use haldir_core::{EnforcementCommand, FirewallBackend};
use ipnet::IpNet;

use super::{FirewallCommandEnforcer, NFT_ARGS, PF_TABLE, Target};
use crate::EnforceError;
use crate::firewall_nft::{
    LIST_CHAIN, LIST_HANDLE, LIST_TABLE, listed_handle, listed_targets, render_all_prefixes, render_nft_bootstrap,
};
use crate::worker::current_unix_ms;

/// How often to write the table while somebody else keeps replacing it, before the next look.
const WRITES: usize = 3;

impl FirewallCommandEnforcer {
    /// Creates the table, sets, chain and rules of the `nftables` backend. Safe to repeat. The other
    /// backends and a dry run need nothing.
    pub async fn prepare(&self) -> Result<(), EnforceError> {
        if self.backend != FirewallBackend::Nftables || self.dry_run {
            return Ok(());
        }
        let _known = self.known.lock().await;
        self.write_table().await
    }

    /// To be called with the lock, so that the allowlist written last is the newest.
    async fn write_table(&self) -> Result<(), EnforceError> {
        let input = render_nft_bootstrap(&self.allowlist.load());
        self.run("nft", &NFT_ARGS.map(str::to_owned), Some(input)).await
    }

    /// Which table is there. `None` if there is none, or if `nft` cannot tell: before 0.9.3 it does not
    /// know `-t`.
    async fn table_handle(&self) -> Option<u64> {
        listed_handle(&self.output("nft", &LIST_HANDLE.map(str::to_owned), None).await.ok()?)
    }

    /// The targets that have an entry in the table.
    pub(super) async fn blocked_targets(&self) -> Result<Vec<IpNet>, EnforceError> {
        if self.backend != FirewallBackend::Nftables || self.dry_run {
            return Ok(Vec::new());
        }
        let listing = self.output("nft", &LIST_TABLE.map(str::to_owned), None).await?;
        Ok(listed_targets(&listing))
    }

    /// Whether the kernel drops what is banned: the table of the `nftables` backend is there with its
    /// chain, or pf is on and has a rule that blocks the table. Needs the same rights as a ban.
    pub async fn check_prepared(&self) -> Result<(), EnforceError> {
        match self.backend {
            FirewallBackend::None => Ok(()),
            FirewallBackend::Nftables => self.run("nft", &LIST_CHAIN.map(str::to_owned), None).await,
            FirewallBackend::Pf => {
                let failed = |reason: &str| EnforceError::FirewallCommand { program: "pfctl", reason: reason.to_owned() };
                let info = self.output("pfctl", &["-s", "info"].map(str::to_owned), None).await?;
                if !info.contains("Status: Enabled") {
                    return Err(failed("pf is not enabled"));
                }
                let rules = self.output("pfctl", &["-s", "rules"].map(str::to_owned), None).await?;
                let from = format!(" from <{PF_TABLE}> ");
                if rules.lines().any(|rule| rule.starts_with("block ") && rule.contains(&from)) {
                    return Ok(());
                }
                Err(failed("no rule blocks the table haldir_blocked"))
            }
        }
    }

    /// Makes the table again if it is gone, and returns whether it was. The same if another one is in
    /// its place: a file with saved rules of the host firewall can have the table of Haldir in it, with
    /// the bans and the allowlist of the day it was written.
    pub(super) async fn make_if_gone(&self) -> Result<bool, EnforceError> {
        if self.dry_run || self.backend != FirewallBackend::Nftables {
            return Ok(false);
        }
        let mut known = self.known.lock().await;
        let there = self.check_prepared().await.is_ok();
        let mut handle = if there { self.table_handle().await } else { None };
        if there && (handle.is_none() || handle == *known) {
            return Ok(false);
        }
        // The first look finds the table made at the start, or one that has replaced it since.
        let first = there && known.is_none();
        if !first {
            // Before the attempt: `nft` may make the table and answer too late.
            self.emptied.store(true, Ordering::SeqCst);
        }
        // A restart of the host firewall flushes the rules and then loads its file, so the table may be
        // replaced right after it was written. It was not if it is the same before and after.
        for _ in 0..WRITES {
            self.write_table().await?;
            let written = self.table_handle().await;
            if written == handle {
                *known = handle;
                break;
            }
            handle = written;
        }
        Ok(!first)
    }

    /// [`Self::make_if_gone`] that returns whether the table was made again, by whichever method of
    /// this driver, since the last call.
    pub(super) async fn remake_table(&self) -> Result<bool, EnforceError> {
        self.make_if_gone().await?;
        Ok(self.emptied.swap(false, Ordering::SeqCst))
    }

    /// The input for `nft` that writes the prefixes of these address families (`true`: IPv4) as the
    /// ban table has them now.
    fn prefixes_anew(&self, families: impl IntoIterator<Item = bool>) -> Option<String> {
        let bans = self.bans.as_ref()?;
        let now_ms = current_unix_ms();
        let render = |v4| render_all_prefixes(v4, bans.dropped_prefixes(v4, now_ms), now_ms);
        Some(families.into_iter().map(render).collect())
    }

    /// Blocks the targets of `cmds` in one transaction. The prefixes are written anew from the ban
    /// table, since those that overlap cannot be added one by one.
    pub(super) async fn block_all(&self, cmds: &[EnforcementCommand]) -> Result<(), EnforceError> {
        let mut input = String::new();
        let mut anew = BTreeSet::new();
        for cmd in cmds {
            match (self.target(cmd), &self.bans) {
                (Some((Target::Prefix(net), _)), Some(_)) => {
                    anew.insert(matches!(net, IpNet::V4(_)));
                }
                _ => input.push_str(&self.nft_input(cmd).unwrap_or_default()),
            }
        }
        input.push_str(&self.prefixes_anew(anew).unwrap_or_default());
        if input.is_empty() {
            return Ok(());
        }
        self.run("nft", &NFT_ARGS.map(str::to_owned), Some(input)).await
    }

    /// [`Self::prepare`] with a new allowlist, for a caller that is not async. In a thread of its own,
    /// since a thread of the runtime is not allowed to wait for a future.
    ///
    /// The host firewall may be reloaded at any moment, and what is written then is a new and empty
    /// table. Unless it was the same one before and after, the worker brings the bans back. If `nft`
    /// fails, it writes the allowlist at its next look, as it does at the first.
    pub(super) fn renew_blocking(&self) -> Result<(), EnforceError> {
        let failed = |reason: String| EnforceError::FirewallCommand { program: "nft", reason };
        let renew = || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            runtime.map_err(|err| failed(err.to_string()))?.block_on(async {
                let mut known = self.known.lock().await;
                let before = self.table_handle().await;
                let mut written = self.write_table().await;
                let on = !self.shadow_mode.load(Ordering::SeqCst);
                if let (Ok(()), Some(prefixes)) = (&written, self.prefixes_anew([true, false]).filter(|_| on)) {
                    // An address that has left the allowlist kept the prefix around it out.
                    written = self.run("nft", &NFT_ARGS.map(str::to_owned), Some(prefixes)).await;
                }
                if written.is_err() {
                    *known = None;
                }
                let same = before.is_some() && written.is_ok() && self.table_handle().await == before;
                self.emptied.fetch_or(!same, Ordering::SeqCst);
                written
            })
        };
        std::thread::scope(|scope| match std::thread::Builder::new().spawn_scoped(scope, renew) {
            Ok(thread) => thread.join().unwrap_or_else(|_| Err(failed("thread failed".to_owned()))),
            Err(err) => Err(failed(err.to_string())),
        })
    }
}
