//! Removing entries from the BPF maps.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use aya::maps::MapError;
use aya::maps::lpm_trie::Key as LpmKey;
use haldir_core::EnforcementCommand;

use super::EbpfXdpEnforcer;
use crate::EnforceError;
use crate::entries::{EntryKeeper, Release, StillBanned};
use crate::xdp::{XdpMapKey, plan_xdp_update, xdp_release_keys};

impl EntryKeeper for EbpfXdpEnforcer {
    fn is_in_kernel(&self) -> bool {
        true
    }

    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        plan_xdp_update(cmd, &self.allowlist.load(), 0).is_some()
    }

    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        let keys: Vec<XdpMapKey> = releases.iter().flat_map(|release| xdp_release_keys(release.target)).collect();
        let (v4, v6) = (Arc::clone(&self.blocklist_v4), Arc::clone(&self.blocklist_v6));
        let (cidr_v4, cidr_v6) = (Arc::clone(&self.cidr_v4), Arc::clone(&self.cidr_v6));
        Box::pin(async move {
            let remove = move || {
                for key in keys {
                    match key {
                        XdpMapKey::V4(key) => {
                            let mut map = v4.lock().map_err(|_| poisoned("BLOCKLIST_V4"))?;
                            removed("BLOCKLIST_V4", map.remove(&key))?;
                        }
                        XdpMapKey::V6(key) => {
                            let mut map = v6.lock().map_err(|_| poisoned("BLOCKLIST_V6"))?;
                            removed("BLOCKLIST_V6", map.remove(&key))?;
                        }
                        XdpMapKey::CidrV4 { prefix_len, octets } => {
                            let mut guard = cidr_v4.lock().map_err(|_| poisoned("BLOCKLIST_CIDR_V4"))?;
                            if let Some(trie) = guard.as_mut() {
                                removed("BLOCKLIST_CIDR_V4", trie.remove(&LpmKey::new(prefix_len, octets)))?;
                            }
                        }
                        XdpMapKey::CidrV6 { prefix_len, key } => {
                            let mut guard = cidr_v6.lock().map_err(|_| poisoned("BLOCKLIST_CIDR_V6"))?;
                            if let Some(trie) = guard.as_mut() {
                                removed("BLOCKLIST_CIDR_V6", trie.remove(&LpmKey::new(prefix_len, key)))?;
                            }
                        }
                    }
                }
                Ok(Vec::new())
            };
            tokio::task::spawn_blocking(remove)
                .await
                .map_err(|err| EnforceError::Ebpf(format!("XDP map release task failed: {err}")))?
        })
    }
}

fn poisoned(map: &str) -> EnforceError {
    EnforceError::Ebpf(format!("{map} mutex poisoned"))
}

/// The kernel reports a key that is not in the map as `ENOENT`.
fn removed(map: &str, result: Result<(), MapError>) -> Result<(), EnforceError> {
    match result {
        Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
        Err(MapError::SyscallError(err)) if err.io_error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(EnforceError::Ebpf(format!("{map} remove: {err}"))),
    }
}
