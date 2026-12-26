use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{EnforcementAction, EnforcementCommand, FirewallBackend, canonical_ip};
use ipnet::IpNet;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};

use crate::ban_table::{BanTable, canonicalize_net, is_allowlisted, is_prefix_exempt};
use crate::firewall_nft::{
    LIST_CHAIN, render_all_prefixes, render_block_address, render_block_prefix, render_nft_bootstrap,
};
use crate::{EnforceError, Enforcer, EntryKeeper};

#[path = "firewall_release.rs"]
mod release;

/// `nft` applies its standard input as one transaction.
const NFT_ARGS: [&str; 2] = ["-f", "-"];
const PF_TABLE: &str = "haldir_blocked";
/// Default timeout applied to external `nft`/`pfctl` child process execution.
pub const DEFAULT_FIREWALL_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// OS firewall enforcement driver invoking `nft` or `pfctl` with strictly typed addresses.
///
/// Never constructs shell command strings, never drops allowlisted IPs, and acts exclusively
/// on [`EnforcementAction::DropIp`] and [`EnforcementAction::DropCidr`] (skipping `TarpitIp`,
/// `RevokeCredential`, `IsolateWorkload`, and `AuditOnly`).
#[derive(Debug, Clone)]
pub struct FirewallCommandEnforcer {
    backend: FirewallBackend,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
    bans: Option<Arc<BanTable>>,
    dry_run: bool,
    command_timeout: Duration,
}

enum Target {
    Address(IpAddr),
    Prefix(IpNet),
}

impl FirewallCommandEnforcer {
    /// Creates a new [`FirewallCommandEnforcer`] for `backend`.
    pub fn new(backend: FirewallBackend, allowlist: Vec<IpNet>, dry_run: bool) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        Self {
            backend,
            allowlist: Arc::new(ArcSwap::from_pointee(normalized)),
            bans: None,
            dry_run,
            command_timeout: DEFAULT_FIREWALL_COMMAND_TIMEOUT,
        }
    }

    /// Atomically replaces the active allowlist CIDRs checked before firewall execution.
    pub fn replace_allowlist(&self, allowlist: Vec<IpNet>) {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized));
    }

    /// Overrides the per-command execution timeout (clamped to >= 1ms).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Takes verdicts and times from `bans` instead of from the single command, so that a late or
    /// shorter one does not replace a newer or longer ban in the kernel.
    pub fn with_ban_table(mut self, bans: Arc<BanTable>) -> Self {
        self.bans = Some(bans);
        self
    }

    /// The target of `cmd` and its time in seconds, or `None` when the command must be skipped
    /// (backend disabled, non-`DropIp`/`DropCidr` directive, allowlisted target, or zero TTL).
    fn target(&self, cmd: &EnforcementCommand) -> Option<(Target, u64)> {
        let (target, action_ttl) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return None;
                }
                (Target::Address(canon), *ttl_secs)
            }
            EnforcementAction::DropCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if is_prefix_exempt(&self.allowlist.load(), canon, self.name()) {
                    return None;
                }
                (Target::Prefix(canon), *ttl_secs)
            }
            _ => return None,
        };
        let effective_ttl = if action_ttl > 0 { action_ttl } else { cmd.ttl_secs };
        (effective_ttl > 0 && self.backend != FirewallBackend::None).then_some((target, effective_ttl))
    }

    /// Builds the exact argv vector for `cmd`, or returns `None` when the command must be skipped.
    /// `nft` reads what to do from its standard input, see [`Self::nft_input`].
    pub fn build_args(&self, cmd: &EnforcementCommand) -> Option<Vec<String>> {
        let (target, _) = self.target(cmd)?;
        let args = match self.backend {
            FirewallBackend::None => return None,
            FirewallBackend::Nftables => NFT_ARGS.map(str::to_owned).to_vec(),
            FirewallBackend::Pf => {
                let target = match target {
                    Target::Address(ip) => ip.to_string(),
                    Target::Prefix(net) => net.to_string(),
                };
                ["-t", PF_TABLE, "-T", "add", &target].map(str::to_owned).to_vec()
            }
        };
        Some(args)
    }

    /// The transaction `nft` applies for `cmd`: the target is blocked for the time given and at no
    /// moment let through, also when it was blocked before.
    pub fn nft_input(&self, cmd: &EnforcementCommand) -> Option<String> {
        if self.backend != FirewallBackend::Nftables {
            return None;
        }
        Some(match self.target(cmd)? {
            (Target::Address(ip), secs) => render_block_address(ip, secs),
            (Target::Prefix(net), secs) => render_block_prefix(net, secs),
        })
    }

    /// Applies `input`, the [`Self::nft_input`] of `cmd`. The set of prefixes refuses one that
    /// overlaps with another. So when the ban table has one that does, or `nft` finds one that the
    /// table no longer has, the whole set is written anew from the table.
    async fn run_nft(&self, cmd: &EnforcementCommand, input: String) -> Result<(), EnforceError> {
        let args = NFT_ARGS.map(str::to_owned);
        let prefix = match (&self.bans, self.target(cmd)) {
            (Some(bans), Some((Target::Prefix(net), _))) => Some((bans, net)),
            _ => None,
        };
        let Some((bans, net)) = prefix else {
            return self.run("nft", &args, Some(input)).await;
        };
        let v4 = matches!(net, IpNet::V4(_));
        let all = bans.dropped_prefixes(v4, cmd.created_at_ms);
        let overlaps = |other: &IpNet| *other != net && (other.contains(&net) || net.contains(other));
        if !all.iter().any(|(other, _)| overlaps(other)) && self.run("nft", &args, Some(input)).await.is_ok() {
            return Ok(());
        }
        self.run("nft", &args, Some(render_all_prefixes(v4, all, cmd.created_at_ms))).await
    }

    /// Creates the table, sets, chain and rules of the `nftables` backend. Safe to repeat. The other
    /// backends and a dry run need nothing.
    pub async fn prepare(&self) -> Result<(), EnforceError> {
        if self.backend != FirewallBackend::Nftables || self.dry_run {
            return Ok(());
        }
        let input = render_nft_bootstrap(&self.allowlist.load());
        self.run("nft", &NFT_ARGS.map(str::to_owned), Some(input)).await
    }

    /// [`Self::prepare`] for a caller that is not async. In a thread of its own, since a thread of
    /// the runtime is not allowed to wait for a future.
    fn prepare_blocking(&self) -> Result<(), EnforceError> {
        let failed = |reason: String| EnforceError::FirewallCommand { program: "nft", reason };
        let prepare = || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            runtime.map_err(|err| failed(err.to_string()))?.block_on(self.prepare())
        };
        std::thread::scope(|scope| match std::thread::Builder::new().spawn_scoped(scope, prepare) {
            Ok(thread) => thread.join().unwrap_or_else(|_| Err(failed("thread failed".to_owned()))),
            Err(err) => Err(failed(err.to_string())),
        })
    }

    /// Fails if `nft` cannot find what [`Self::prepare`] creates. Changes nothing.
    pub async fn check_prepared(&self) -> Result<(), EnforceError> {
        if self.backend != FirewallBackend::Nftables {
            return Ok(());
        }
        self.run("nft", &LIST_CHAIN.map(str::to_owned), None).await
    }

    async fn run(
        &self,
        program: &'static str,
        args: &[String],
        input: Option<String>,
    ) -> Result<(), EnforceError> {
        let failed = |reason: String| EnforceError::FirewallCommand { program, reason };
        let mut command = Command::new(program);
        command
            .args(args)
            .kill_on_drop(true)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let running = async {
            let mut child = command.spawn().map_err(|err| failed(format!("failed to spawn process: {err}")))?;
            if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
                // A program that stops early closes the pipe. Its exit status and message say why.
                let _ = stdin.write_all(input.as_bytes()).await;
            }
            child.wait_with_output().await.map_err(|err| failed(format!("failed to read the result: {err}")))
        };
        let output = tokio::time::timeout(self.command_timeout, running).await.map_err(|_| {
            failed(format!("command timed out after {}ms", self.command_timeout.as_millis()))
        })??;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        Err(failed(if trimmed.is_empty() {
            format!("exit status {}", output.status)
        } else {
            format!("exit status {}: {trimmed}", output.status)
        }))
    }

    const fn program(&self) -> Option<&'static str> {
        match self.backend {
            FirewallBackend::None => None,
            FirewallBackend::Nftables => Some("nft"),
            FirewallBackend::Pf => Some("pfctl"),
        }
    }
}

impl Enforcer for FirewallCommandEnforcer {
    fn name(&self) -> &'static str {
        match self.backend {
            FirewallBackend::None => "firewall_none",
            FirewallBackend::Nftables => "firewall_nftables",
            FirewallBackend::Pf => "firewall_pf",
        }
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            let current = match &self.bans {
                Some(bans) => bans.in_force(cmd, cmd.created_at_ms),
                None => Some(cmd.clone()),
            };
            let Some(cmd) = current else {
                return Ok(());
            };
            let (Some(program), Some(args)) = (self.program(), self.build_args(&cmd)) else {
                return Ok(());
            };
            let input = self.nft_input(&cmd);

            if self.dry_run {
                info!(
                    enforcer = self.name(),
                    program,
                    ?args,
                    input,
                    "firewall dry-run skipped external command execution"
                );
                return Ok(());
            }

            match input {
                Some(input) => self.run_nft(&cmd, input).await,
                None => self.run(program, &args, None).await,
            }
        })
    }

    fn anchors_ttl_at_delivery(&self) -> bool {
        true
    }

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        Some(self)
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        FirewallCommandEnforcer::replace_allowlist(self, allowlist.to_vec());
        if self.backend == FirewallBackend::Nftables && !self.dry_run
            && let Err(err) = self.prepare_blocking()
        {
            warn!(error = %err, "the new allowlist did not reach nftables: addresses blocked there stay blocked until their ban ends");
        }
    }
}
