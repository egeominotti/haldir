use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, Map, MapData};
use haldir_core::EnforcementCommand;
use haldir_ebpf_common::{BlockEntry, Ipv6Key};
use ipnet::IpNet;

use super::linux_loader::load_and_attach_xdp;
use super::{
    XdpMapKey, plan_xdp_update, xdp_v4_key_is_allowlisted_normalized,
    xdp_v6_key_is_allowlisted_normalized,
};
use crate::ban_table::canonicalize_net;
use crate::{EnforceError, Enforcer};

/// Linux XDP enforcement driver syncing pinned BPF maps under `/sys/fs/bpf/haldir`.
///
/// When loaded via [`EbpfXdpEnforcer::open_or_load`] with `program_path` + `interface`,
/// owns the live `aya::Ebpf` handle so the attached XDP program stays active for the
/// lifetime of Haldir and detaches cleanly on shutdown.
pub struct EbpfXdpEnforcer {
    _ebpf: Option<Mutex<aya::Ebpf>>,
    blocklist_v4: Mutex<HashMap<MapData, u32, BlockEntry>>,
    blocklist_v6: Mutex<HashMap<MapData, Ipv6Key, BlockEntry>>,
    allowlist: Vec<IpNet>,
    clock_ns: Arc<dyn Fn() -> Result<u64, EnforceError> + Send + Sync>,
}

impl std::fmt::Debug for EbpfXdpEnforcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfXdpEnforcer")
            .field("allowlist_len", &self.allowlist.len())
            .finish()
    }
}

impl EbpfXdpEnforcer {
    /// Opens pinned `BLOCKLIST_V4` and `BLOCKLIST_V6` hash maps under `pin_path`, seeds all
    /// allowlist CIDRs (including `/0`..`/32` IPv4 mirrored to `::ffff:a.b.c.d/(96 + p)` and
    /// `/0`..`/128` IPv6) into `ALLOWLIST_V4`/`ALLOWLIST_V6` `LpmTrie` maps, and purges any
    /// stale pinned blocklist entries covered by `allowlist` CIDRs.
    ///
    /// Uses `rustix::time::clock_gettime(ClockId::Monotonic)` for zero-`unsafe`
    /// nanosecond timestamps matching eBPF `bpf_ktime_get_ns()` (excluding suspend time).
    pub fn open(pin_path: impl AsRef<Path>, allowlist: Vec<IpNet>) -> Result<Self, EnforceError> {
        Self::open_with_clock(pin_path, allowlist, Arc::new(monotonic_clock_ns))
    }

    /// Loads and attaches `haldir_xdp` from `program_path` onto `interface` when configured
    /// (pinning maps under `pin_path`), then opens/syncs the pinned maps and allowlist `LpmTrie`s.
    /// Falls back to opening pre-pinned maps when `program_path` is `None`.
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

    /// Opens pinned BPF maps using a caller-supplied fallible monotonic clock returning
    /// nanoseconds.
    pub fn open_with_clock(
        pin_path: impl AsRef<Path>,
        allowlist: Vec<IpNet>,
        clock_ns: Arc<dyn Fn() -> Result<u64, EnforceError> + Send + Sync>,
    ) -> Result<Self, EnforceError> {
        let root = pin_path.as_ref();
        let normalized: Vec<IpNet> = allowlist.into_iter().map(canonicalize_net).collect();

        let mut blocklist_v4 = open_hash_map::<u32, BlockEntry>(root, "BLOCKLIST_V4")?;
        let mut blocklist_v6 = open_hash_map::<Ipv6Key, BlockEntry>(root, "BLOCKLIST_V6")?;

        // Seed all allowlist CIDRs natively into kernel `BPF_MAP_TYPE_LPM_TRIE` maps so
        // prefix rules (e.g. `/24`, `/16`, `/48`, `/64`, `/0`) enforce strictly ahead of
        // `BLOCKLIST_V4`/`BLOCKLIST_V6` in kernel space.
        let mut allow_v4 = open_lpm_trie::<[u8; 4], u8>(root, "ALLOWLIST_V4")?;
        let mut allow_v6 = open_lpm_trie::<Ipv6Key, u8>(root, "ALLOWLIST_V6")?;
        let allow_flag = 1u8;
        for net in &normalized {
            match net {
                IpNet::V4(v4) => {
                    let net_addr = v4.network();
                    let prefix_len = u32::from(v4.prefix_len());
                    let key_v4 = LpmKey::new(prefix_len, net_addr.octets());
                    let key_v6 = LpmKey::new(
                        96 + prefix_len,
                        Ipv6Key {
                            octets: net_addr.to_ipv6_mapped().octets(),
                        },
                    );
                    allow_v4
                        .insert(&key_v4, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V4 insert: {err}")))?;
                    allow_v6
                        .insert(&key_v6, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 insert: {err}")))?;
                }
                IpNet::V6(v6) => {
                    let key_v6 = LpmKey::new(
                        u32::from(v6.prefix_len()),
                        Ipv6Key {
                            octets: v6.network().octets(),
                        },
                    );
                    allow_v6
                        .insert(&key_v6, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 insert: {err}")))?;
                }
            }
        }

        // Purge any stale pinned blocklist entries covered by configured allowlist CIDRs.
        purge_allowlisted_blocklist_entries(&mut blocklist_v4, &mut blocklist_v6, &normalized)?;

        Ok(Self {
            _ebpf: None,
            blocklist_v4: Mutex::new(blocklist_v4),
            blocklist_v6: Mutex::new(blocklist_v6),
            allowlist: normalized,
            clock_ns,
        })
    }
}

fn purge_allowlisted_blocklist_entries(
    blocklist_v4: &mut HashMap<MapData, u32, BlockEntry>,
    blocklist_v6: &mut HashMap<MapData, Ipv6Key, BlockEntry>,
    normalized_allowlist: &[IpNet],
) -> Result<(), EnforceError> {
    if normalized_allowlist.is_empty() {
        return Ok(());
    }
    let mut stale_v4 = Vec::new();
    for entry in blocklist_v4.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V4 scan: {err}")))?;
        if xdp_v4_key_is_allowlisted_normalized(key, normalized_allowlist) {
            stale_v4.push(key);
        }
    }
    for key in stale_v4 {
        blocklist_v4
            .remove(&key)
            .map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V4 allowlist purge: {err}")))?;
    }

    let mut stale_v6 = Vec::new();
    for entry in blocklist_v6.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V6 scan: {err}")))?;
        if xdp_v6_key_is_allowlisted_normalized(key, normalized_allowlist) {
            stale_v6.push(key);
        }
    }
    for key in stale_v6 {
        blocklist_v6
            .remove(&key)
            .map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V6 allowlist purge: {err}")))?;
    }
    Ok(())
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
            let Some(update) = plan_xdp_update(cmd, &self.allowlist, now_ns) else {
                return Ok(());
            };

            for write in update.writes() {
                match write.key {
                    XdpMapKey::V4(key) => {
                        let mut map = self.blocklist_v4.lock().map_err(|_| {
                            EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned())
                        })?;
                        map.insert(&key, &write.entry, 0).map_err(|err| {
                            EnforceError::Ebpf(format!("BLOCKLIST_V4 insert: {err}"))
                        })?;
                    }
                    XdpMapKey::V6(key) => {
                        let mut map = self.blocklist_v6.lock().map_err(|_| {
                            EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned())
                        })?;
                        map.insert(&key, &write.entry, 0).map_err(|err| {
                            EnforceError::Ebpf(format!("BLOCKLIST_V6 insert: {err}"))
                        })?;
                    }
                }
            }

            Ok(())
        })
    }
}

fn open_pinned_map(root: &Path, name: &str) -> Result<Map, EnforceError> {
    let path = root.join(name);
    let data = MapData::from_pin(&path).map_err(|err| {
        EnforceError::Ebpf(format!("failed to open pinned map {}: {err}", path.display()))
    })?;
    Map::from_map_data(data).map_err(|err| {
        EnforceError::Ebpf(format!("failed to decode pinned map {}: {err}", path.display()))
    })
}

fn open_hash_map<K: aya::Pod, V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<HashMap<MapData, K, V>, EnforceError> {
    let path = root.join(name);
    let map = open_pinned_map(root, name)?;
    HashMap::try_from(map).map_err(|err| {
        EnforceError::Ebpf(format!("failed to wrap pinned map {}: {err}", path.display()))
    })
}

fn open_lpm_trie<K: aya::Pod, V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<LpmTrie<MapData, K, V>, EnforceError> {
    let path = root.join(name);
    let map = open_pinned_map(root, name)?;
    LpmTrie::try_from(map).map_err(|err| {
        EnforceError::Ebpf(format!("failed to wrap pinned map {}: {err}", path.display()))
    })
}

fn monotonic_clock_ns() -> Result<u64, EnforceError> {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).map_err(|_| {
        EnforceError::Ebpf(format!("negative CLOCK_MONOTONIC seconds: {}", ts.tv_sec))
    })?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| {
        EnforceError::Ebpf(format!("negative CLOCK_MONOTONIC nanoseconds: {}", ts.tv_nsec))
    })?;
    if nanos >= 1_000_000_000 {
        return Err(EnforceError::Ebpf(format!(
            "out-of-range CLOCK_MONOTONIC nanoseconds: {nanos}"
        )));
    }
    Ok(secs.saturating_mul(1_000_000_000).saturating_add(nanos))
}
