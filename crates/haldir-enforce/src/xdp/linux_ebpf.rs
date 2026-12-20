use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use aya::maps::lpm_trie::LpmTrie;
use aya::maps::{HashMap, MapData};
use haldir_core::EnforcementCommand;
use haldir_ebpf_common::{BlockEntry, Ipv6Key};
use ipnet::IpNet;
use tracing::warn;

use super::linux_loader::load_and_attach_xdp;
use super::linux_maps::{
    monotonic_clock_ns, open_hash_map, open_lpm_trie, purge_allowlisted_blocklist_entries,
    reconcile_allowlist_maps,
};
use super::{XdpMapKey, plan_xdp_update};
use crate::ban_table::{canonicalize_net, is_allowlisted};
use crate::{EnforceError, Enforcer};

/// Linux XDP enforcement driver syncing pinned BPF maps under `/sys/fs/bpf/haldir`.
///
/// When loaded via [`EbpfXdpEnforcer::open_or_load`] with `program_path` + `interface`,
/// owns the live `aya::Ebpf` handle so the attached XDP program stays active for the
/// lifetime of Haldir and detaches cleanly on shutdown.
pub struct EbpfXdpEnforcer {
    _ebpf: Option<Mutex<aya::Ebpf>>,
    blocklist_v4: Arc<Mutex<HashMap<MapData, u32, BlockEntry>>>,
    blocklist_v6: Arc<Mutex<HashMap<MapData, Ipv6Key, BlockEntry>>>,
    allowlist_v4: Mutex<LpmTrie<MapData, [u8; 4], u8>>,
    allowlist_v6: Mutex<LpmTrie<MapData, Ipv6Key, u8>>,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
    clock_ns: Arc<dyn Fn() -> Result<u64, EnforceError> + Send + Sync>,
}

impl std::fmt::Debug for EbpfXdpEnforcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfXdpEnforcer")
            .field("allowlist_len", &self.allowlist.load().len())
            .finish()
    }
}

impl EbpfXdpEnforcer {
    /// Opens pinned `BLOCKLIST_V4` and `BLOCKLIST_V6` maps under `pin_path`, reconciles
    /// `ALLOWLIST_V4`/`ALLOWLIST_V6` `LpmTrie` maps (inserting active CIDRs and removing
    /// stale pinned keys), and purges any stale pinned blocklist entries covered by `allowlist`.
    pub fn open(pin_path: impl AsRef<Path>, allowlist: Vec<IpNet>) -> Result<Self, EnforceError> {
        Self::open_with_clock(pin_path, allowlist, Arc::new(monotonic_clock_ns))
    }

    /// Loads and attaches `haldir_xdp` from `program_path` onto `interface` when configured
    /// (pinning maps under `pin_path`), then opens/reconciles the pinned maps and allowlists.
    pub fn open_or_load(
        pin_path: impl AsRef<Path>,
        program_path: Option<&Path>,
        interface: Option<&str>,
        allowlist: Vec<IpNet>,
    ) -> Result<Self, EnforceError> {
        let root = pin_path.as_ref();
        let attached = match (program_path, interface) {
            (Some(prog), Some(iface)) => {
                let (ebpf, _mode) = load_and_attach_xdp(root, prog, iface)?;
                Some(Mutex::new(ebpf))
            }
            (Some(_), None) => {
                return Err(EnforceError::Ebpf(
                    "enforce.ebpf_interface must be set when enforce.ebpf_program_path is configured"
                        .to_owned(),
                ));
            }
            (None, _) => None,
        };
        let mut enforcer = Self::open_with_clock(root, allowlist, Arc::new(monotonic_clock_ns))?;
        enforcer._ebpf = attached;
        Ok(enforcer)
    }

    /// Opens pinned BPF maps using a caller-supplied fallible monotonic clock returning nanoseconds.
    pub fn open_with_clock(
        pin_path: impl AsRef<Path>,
        allowlist: Vec<IpNet>,
        clock_ns: Arc<dyn Fn() -> Result<u64, EnforceError> + Send + Sync>,
    ) -> Result<Self, EnforceError> {
        let root = pin_path.as_ref();
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();

        let mut blocklist_v4 = open_hash_map::<u32, BlockEntry>(root, "BLOCKLIST_V4")?;
        let mut blocklist_v6 = open_hash_map::<Ipv6Key, BlockEntry>(root, "BLOCKLIST_V6")?;
        let mut allowlist_v4 = open_lpm_trie::<[u8; 4], u8>(root, "ALLOWLIST_V4")?;
        let mut allowlist_v6 = open_lpm_trie::<Ipv6Key, u8>(root, "ALLOWLIST_V6")?;

        reconcile_allowlist_maps(&mut allowlist_v4, &mut allowlist_v6, &normalized)?;
        purge_allowlisted_blocklist_entries(&mut blocklist_v4, &mut blocklist_v6, &normalized)?;

        Ok(Self {
            _ebpf: None,
            blocklist_v4: Arc::new(Mutex::new(blocklist_v4)),
            blocklist_v6: Arc::new(Mutex::new(blocklist_v6)),
            allowlist_v4: Mutex::new(allowlist_v4),
            allowlist_v6: Mutex::new(allowlist_v6),
            allowlist: Arc::new(ArcSwap::from_pointee(normalized)),
            clock_ns,
        })
    }

    /// Atomically updates the userspace allowlist cache, reconciles kernel `ALLOWLIST_V4`/
    /// `ALLOWLIST_V6` (inserting new CIDRs and removing stale pinned keys), and purges any
    /// `BLOCKLIST_V4`/`BLOCKLIST_V6` entries now covered by `new_allowlist`.
    pub fn replace_allowlist(&self, new_allowlist: Vec<IpNet>) -> Result<(), EnforceError> {
        let normalized: Vec<IpNet> = new_allowlist.into_iter().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized.clone()));

        let mut allow_v4 = self
            .allowlist_v4
            .lock()
            .map_err(|_| EnforceError::Ebpf("ALLOWLIST_V4 mutex poisoned".to_owned()))?;
        let mut allow_v6 = self
            .allowlist_v6
            .lock()
            .map_err(|_| EnforceError::Ebpf("ALLOWLIST_V6 mutex poisoned".to_owned()))?;
        reconcile_allowlist_maps(&mut allow_v4, &mut allow_v6, &normalized)?;
        drop(allow_v6);
        drop(allow_v4);

        let mut block_v4 = self
            .blocklist_v4
            .lock()
            .map_err(|_| EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned()))?;
        let mut block_v6 = self
            .blocklist_v6
            .lock()
            .map_err(|_| EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned()))?;
        purge_allowlisted_blocklist_entries(&mut block_v4, &mut block_v6, &normalized)?;
        Ok(())
    }
}

impl Enforcer for EbpfXdpEnforcer {
    fn name(&self) -> &'static str {
        "ebpf_xdp"
    }

    fn execute<'a>(
        &'a self,
        cmd: &'a EnforcementCommand,
    ) -> Pin<Box<dyn Future<Output = Result<(), EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            let now_ns = (self.clock_ns)()?;
            let initial_allowlist = self.allowlist.load();
            let Some(update) = plan_xdp_update(cmd, &initial_allowlist, now_ns) else {
                return Ok(());
            };

            let blocklist_v4 = Arc::clone(&self.blocklist_v4);
            let blocklist_v6 = Arc::clone(&self.blocklist_v6);
            let allowlist = Arc::clone(&self.allowlist);

            tokio::task::spawn_blocking(move || {
                for write in update.writes() {
                    match write.key {
                        XdpMapKey::V4(key) => {
                            let ip = IpAddr::V4(Ipv4Addr::from(key.to_ne_bytes()));
                            let mut map = blocklist_v4.lock().map_err(|_| {
                                EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned())
                            })?;
                            let current_allowlist = allowlist.load();
                            if is_allowlisted(&current_allowlist, ip) {
                                continue;
                            }
                            map.insert(&key, &write.entry, 0).map_err(|err| {
                                EnforceError::Ebpf(format!("BLOCKLIST_V4 insert: {err}"))
                            })?;
                        }
                        XdpMapKey::V6(key) => {
                            let ip = IpAddr::V6(Ipv6Addr::from(key.octets));
                            let mut map = blocklist_v6.lock().map_err(|_| {
                                EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned())
                            })?;
                            let current_allowlist = allowlist.load();
                            if is_allowlisted(&current_allowlist, ip) {
                                continue;
                            }
                            map.insert(&key, &write.entry, 0).map_err(|err| {
                                EnforceError::Ebpf(format!("BLOCKLIST_V6 insert: {err}"))
                            })?;
                        }
                    }
                }
                Ok(())
            })
            .await
            .map_err(|err| EnforceError::Ebpf(format!("XDP map update task failed: {err}")))?
        })
    }

    fn replace_allowlist(&self, allowlist: &[IpNet]) {
        if let Err(err) = EbpfXdpEnforcer::replace_allowlist(self, allowlist.to_vec()) {
            warn!(error = %err, "failed to reconcile XDP kernel allowlist maps on hot-reload");
        }
    }
}
