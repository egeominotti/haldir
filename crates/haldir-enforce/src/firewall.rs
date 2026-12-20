use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use haldir_core::{EnforcementAction, EnforcementCommand, FirewallBackend, canonical_ip};
use ipnet::IpNet;
use tokio::process::Command;
use tracing::info;

use crate::ban_table::{canonicalize_net, is_allowlisted};
use crate::{EnforceError, Enforcer};

const NFT_TABLE: &str = "haldir";
const NFT_SET_V4: &str = "blocked_v4";
const NFT_SET_V6: &str = "blocked_v6";
const PF_TABLE: &str = "haldir_blocked";
/// Default timeout applied to external `nft`/`pfctl` child process execution.
pub const DEFAULT_FIREWALL_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// OS firewall enforcement driver invoking `nft` or `pfctl` via strictly typed `IpAddr` argv.
///
/// Never constructs shell command strings, never drops allowlisted IPs, and acts exclusively
/// on [`EnforcementAction::DropIp`] (skipping `TarpitIp`, `RevokeCredential`,
/// `IsolateWorkload`, and `AuditOnly`).
#[derive(Debug, Clone)]
pub struct FirewallCommandEnforcer {
    backend: FirewallBackend,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
    dry_run: bool,
    command_timeout: Duration,
}

impl FirewallCommandEnforcer {
    /// Creates a new [`FirewallCommandEnforcer`] for `backend`.
    pub fn new(backend: FirewallBackend, allowlist: Vec<IpNet>, dry_run: bool) -> Self {
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();
        Self {
            backend,
            allowlist: Arc::new(ArcSwap::from_pointee(normalized)),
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

    /// Builds the exact argv vector for `cmd`, or returns `None` when the command must be
    /// skipped (backend disabled, non-`DropIp`/`DropCidr` directive, allowlisted target, or zero TTL).
    pub fn build_args(&self, cmd: &EnforcementCommand) -> Option<Vec<String>> {
        let (target_str, is_v4, action_ttl) = match &cmd.action {
            EnforcementAction::DropIp { ip, ttl_secs } => {
                let canon = canonical_ip(*ip);
                if is_allowlisted(&self.allowlist.load(), canon) {
                    return None;
                }
                (canon.to_string(), canon.is_ipv4(), *ttl_secs)
            }
            EnforcementAction::DropCidr { cidr, ttl_secs } => {
                let canon = canonicalize_net(*cidr).trunc();
                if self.allowlist.load().iter().any(|a| a.contains(&canon)) {
                    return None;
                }
                (canon.to_string(), matches!(canon, IpNet::V4(_)), *ttl_secs)
            }
            _ => return None,
        };

        let effective_ttl = if action_ttl > 0 { action_ttl } else { cmd.ttl_secs };
        if effective_ttl == 0 {
            return None;
        }

        match self.backend {
            FirewallBackend::None => None,
            FirewallBackend::Nftables => {
                let set_name = if is_v4 { NFT_SET_V4 } else { NFT_SET_V6 };
                let element = format!("{{ {target_str} timeout {effective_ttl}s }}");
                Some(vec![
                    "add".to_owned(),
                    "element".to_owned(),
                    "inet".to_owned(),
                    NFT_TABLE.to_owned(),
                    set_name.to_owned(),
                    element,
                ])
            }
            FirewallBackend::Pf => Some(vec![
                "-t".to_owned(),
                PF_TABLE.to_owned(),
                "-T".to_owned(),
                "add".to_owned(),
                target_str,
            ]),
        }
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
            let (Some(program), Some(args)) = (self.program(), self.build_args(cmd)) else {
                return Ok(());
            };

            if self.dry_run {
                info!(
                    enforcer = self.name(),
                    program,
                    ?args,
                    "firewall dry-run skipped external command execution"
                );
                return Ok(());
            }

            let mut command = Command::new(program);
            command.args(&args).kill_on_drop(true);
            let output = match tokio::time::timeout(self.command_timeout, command.output()).await {
                Ok(Ok(output)) => output,
                Ok(Err(err)) => {
                    return Err(EnforceError::FirewallCommand {
                        program,
                        reason: format!("failed to spawn process: {err}"),
                    });
                }
                Err(_) => {
                    return Err(EnforceError::FirewallCommand {
                        program,
                        reason: format!(
                            "command timed out after {}ms",
                            self.command_timeout.as_millis()
                        ),
                    });
                }
            };

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let trimmed = stderr.trim();
                let reason = if trimmed.is_empty() {
                    format!("exit status {}", output.status)
                } else {
                    format!("exit status {}: {trimmed}", output.status)
                };
                return Err(EnforceError::FirewallCommand { program, reason });
            }

            Ok(())
        })
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        FirewallCommandEnforcer::replace_allowlist(self, allowlist.to_vec());
    }
}
