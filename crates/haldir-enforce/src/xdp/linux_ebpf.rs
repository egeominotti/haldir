use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, MapData, PerCpuArray};
use haldir_core::EnforcementCommand;
use haldir_ebpf_common::{BlockEntry, CidrBlockEntry, Ipv6Key, XdpStats};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tracing::warn;

use super::linux_loader::load_and_attach_xdp_many;
use super::linux_maps::{
    insert_cidr, monotonic_clock_ns, open_hash_map, open_lpm_trie, open_per_cpu_array,
    purge_allowlisted_blocklist_entries, purge_allowlisted_cidr_blocklist, purge_expired_cidrs,
    read_xdp_stats_map, reconcile_allowlist_maps,
};
use super::{XdpMapKey, plan_xdp_update, plan_xdp_update_in_force};
use crate::ban_table::{BanTable, canonicalize_net, is_allowlisted};
use crate::{EnforceError, Enforcer, EntryKeeper};

#[path = "linux_release.rs"]
mod release;

/// Linux XDP enforcement driver syncing pinned BPF maps under `/sys/fs/bpf/haldir`.
///
/// Supports multi-NIC XDP attachment, exact IP + CIDR `LpmTrie` blocklists, allowlist
/// precedence reconciliation, and lock-free per-CPU packet telemetry via `XDP_STATS`.
pub struct EbpfXdpEnforcer {
    _ebpf: Option<Mutex<aya::Ebpf>>,
    blocklist_v4: Arc<Mutex<HashMap<MapData, u32, BlockEntry>>>,
    blocklist_v6: Arc<Mutex<HashMap<MapData, Ipv6Key, BlockEntry>>>,
    cidr_v4: Arc<Mutex<Option<LpmTrie<MapData, [u8; 4], CidrBlockEntry>>>>,
    cidr_v6: Arc<Mutex<Option<LpmTrie<MapData, Ipv6Key, CidrBlockEntry>>>>,
    xdp_stats: Option<Mutex<PerCpuArray<MapData, XdpStats>>>,
    allowlist_v4: Mutex<LpmTrie<MapData, [u8; 4], u8>>,
    allowlist_v6: Mutex<LpmTrie<MapData, Ipv6Key, u8>>,
    allowlist: Arc<ArcSwap<Vec<IpNet>>>,
    bans: Option<Arc<BanTable>>,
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
        let interfaces: Vec<String> = interface.map(|i| vec![i.to_owned()]).unwrap_or_default();
        Self::open_or_load_many(pin_path, program_path, &interfaces, allowlist)
    }

    /// Loads and attaches `haldir_xdp` from `program_path` onto all `interfaces` when configured
    /// (pinning maps under `pin_path`), then opens/reconciles pinned maps, CIDR maps, and stats.
    pub fn open_or_load_many(
        pin_path: impl AsRef<Path>,
        program_path: Option<&Path>,
        interfaces: &[String],
        allowlist: Vec<IpNet>,
    ) -> Result<Self, EnforceError> {
        let root = pin_path.as_ref();
        let attached = match (program_path, interfaces.is_empty()) {
            (Some(prog), false) => {
                let (ebpf, _modes) = load_and_attach_xdp_many(root, prog, interfaces)?;
                Some(Mutex::new(ebpf))
            }
            (Some(_), true) => {
                return Err(EnforceError::Ebpf(
                    "at least one interface (ebpf_interface/ebpf_interfaces) is required when enforce.ebpf_program_path is configured"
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
        let mut cidr_v4 = open_lpm_trie::<[u8; 4], CidrBlockEntry>(root, "BLOCKLIST_CIDR_V4").ok();
        let mut cidr_v6 = open_lpm_trie::<Ipv6Key, CidrBlockEntry>(root, "BLOCKLIST_CIDR_V6").ok();
        let xdp_stats = open_per_cpu_array::<XdpStats>(root, "XDP_STATS").ok().map(Mutex::new);

        reconcile_allowlist_maps(&mut allowlist_v4, &mut allowlist_v6, &normalized)?;
        purge_allowlisted_blocklist_entries(&mut blocklist_v4, &mut blocklist_v6, &normalized)?;
        if let (Some(cv4), Some(cv6)) = (cidr_v4.as_mut(), cidr_v6.as_mut()) {
            purge_allowlisted_cidr_blocklist(cv4, cv6, &normalized)?;
            let now_ns = clock_ns()?;
            purge_expired_cidrs(cv4, "BLOCKLIST_CIDR_V4", now_ns)?;
            purge_expired_cidrs(cv6, "BLOCKLIST_CIDR_V6", now_ns)?;
        }

        Ok(Self {
            _ebpf: None,
            blocklist_v4: Arc::new(Mutex::new(blocklist_v4)),
            blocklist_v6: Arc::new(Mutex::new(blocklist_v6)),
            cidr_v4: Arc::new(Mutex::new(cidr_v4)),
            cidr_v6: Arc::new(Mutex::new(cidr_v6)),
            xdp_stats,
            allowlist_v4: Mutex::new(allowlist_v4),
            allowlist_v6: Mutex::new(allowlist_v6),
            allowlist: Arc::new(ArcSwap::from_pointee(normalized)),
            bans: None,
            clock_ns,
        })
    }

    /// Writes what `bans` holds for the target of a command instead of the command itself.
    pub fn with_ban_table(mut self, bans: Arc<BanTable>) -> Self {
        self.bans = Some(bans);
        self
    }

    fn purge_expired_prefixes(&self) -> Result<(), EnforceError> {
        let now_ns = (self.clock_ns)()?;
        let mut cv4 = self.cidr_v4.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V4 mutex poisoned".to_owned()))?;
        if let Some(trie) = cv4.as_mut() { purge_expired_cidrs(trie, "BLOCKLIST_CIDR_V4", now_ns)?; }
        drop(cv4);
        let mut cv6 = self.cidr_v6.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V6 mutex poisoned".to_owned()))?;
        if let Some(trie) = cv6.as_mut() { purge_expired_cidrs(trie, "BLOCKLIST_CIDR_V6", now_ns)?; }
        Ok(())
    }

    /// Reads and aggregates per-CPU XDP packet counters from `XDP_STATS` when available.
    pub fn read_stats(&self) -> Option<XdpStats> {
        let guard = self.xdp_stats.as_ref()?.lock().ok()?;
        read_xdp_stats_map(&guard).ok()
    }

    /// Atomically updates the userspace allowlist cache, reconciles kernel `ALLOWLIST_V4`/
    /// `ALLOWLIST_V6`, and purges any exact or CIDR blocklist entries covered by `new_allowlist`.
    pub fn replace_allowlist(&self, new_allowlist: Vec<IpNet>) -> Result<(), EnforceError> {
        let normalized: Vec<IpNet> = new_allowlist.into_iter().map(canonicalize_net).collect();
        self.allowlist.store(Arc::new(normalized.clone()));

        let mut allow_v4 = self.allowlist_v4.lock().map_err(|_| EnforceError::Ebpf("ALLOWLIST_V4 mutex poisoned".to_owned()))?;
        let mut allow_v6 = self.allowlist_v6.lock().map_err(|_| EnforceError::Ebpf("ALLOWLIST_V6 mutex poisoned".to_owned()))?;
        reconcile_allowlist_maps(&mut allow_v4, &mut allow_v6, &normalized)?;
        drop((allow_v6, allow_v4));

        let mut block_v4 = self.blocklist_v4.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned()))?;
        let mut block_v6 = self.blocklist_v6.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned()))?;
        purge_allowlisted_blocklist_entries(&mut block_v4, &mut block_v6, &normalized)?;
        drop((block_v6, block_v4));

        let mut cv4 = self.cidr_v4.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V4 mutex poisoned".to_owned()))?;
        let mut cv6 = self.cidr_v6.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V6 mutex poisoned".to_owned()))?;
        if let (Some(m4), Some(m6)) = (cv4.as_mut(), cv6.as_mut()) {
            purge_allowlisted_cidr_blocklist(m4, m6, &normalized)?;
        }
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
            let planned = match &self.bans {
                Some(bans) => plan_xdp_update_in_force(cmd, bans, &initial_allowlist, now_ns),
                None => plan_xdp_update(cmd, &initial_allowlist, now_ns),
            };
            let Some(update) = planned else {
                return Ok(());
            };

            let blocklist_v4 = Arc::clone(&self.blocklist_v4);
            let blocklist_v6 = Arc::clone(&self.blocklist_v6);
            let cidr_v4 = Arc::clone(&self.cidr_v4);
            let cidr_v6 = Arc::clone(&self.cidr_v6);
            let allowlist = Arc::clone(&self.allowlist);

            tokio::task::spawn_blocking(move || {
                for write in update.writes() {
                    match write.key {
                        XdpMapKey::V4(key) => {
                            let ip = IpAddr::V4(Ipv4Addr::from(key.to_ne_bytes()));
                            let mut map = blocklist_v4.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned()))?;
                            if is_allowlisted(&allowlist.load(), ip) { continue; }
                            map.insert(&key, &write.entry, 0).map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V4 insert: {err}")))?;
                        }
                        XdpMapKey::V6(key) => {
                            let ip = IpAddr::V6(Ipv6Addr::from(key.octets));
                            let mut map = blocklist_v6.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned()))?;
                            if is_allowlisted(&allowlist.load(), ip) { continue; }
                            map.insert(&key, &write.entry, 0).map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V6 insert: {err}")))?;
                        }
                        XdpMapKey::CidrV4 { prefix_len, octets } => {
                            let mut guard = cidr_v4.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V4 mutex poisoned".to_owned()))?;
                            if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(octets), prefix_len.min(32) as u8)
                                && allowlist.load().iter().any(|a| a.contains(&IpNet::V4(net)))
                            {
                                continue;
                            }
                            if let Some(map) = guard.as_mut() {
                                insert_cidr(map, "BLOCKLIST_CIDR_V4", &LpmKey::new(prefix_len, octets), write.entry, now_ns)?;
                            }
                        }
                        XdpMapKey::CidrV6 { prefix_len, key } => {
                            let mut guard = cidr_v6.lock().map_err(|_| EnforceError::Ebpf("BLOCKLIST_CIDR_V6 mutex poisoned".to_owned()))?;
                            if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(key.octets), prefix_len.min(128) as u8) {
                                let canon = canonicalize_net(IpNet::V6(net));
                                if allowlist.load().iter().any(|a| a.contains(&canon)) { continue; }
                            }
                            if let Some(map) = guard.as_mut() {
                                insert_cidr(map, "BLOCKLIST_CIDR_V6", &LpmKey::new(prefix_len, key), write.entry, now_ns)?;
                            }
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

    fn anchors_ttl_at_delivery(&self) -> bool {
        true
    }

    fn entries(&self) -> Option<&dyn EntryKeeper> {
        Some(self)
    }

    fn purge_expired(&self) {
        if let Err(err) = self.purge_expired_prefixes() {
            warn!(error = %err, "failed to remove expired prefixes from the XDP blocklist");
        }
    }

    fn xdp_stats(&self) -> Option<XdpStats> {
        self.read_stats()
    }
}
