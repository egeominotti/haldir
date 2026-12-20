use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aya::maps::{HashMap, Map, MapData};
use haldir_core::EnforcementCommand;
use haldir_ebpf_common::{BlockEntry, Ipv6Key};
use ipnet::IpNet;

use super::{XdpMapKey, plan_xdp_update, xdp_v4_key_is_allowlisted, xdp_v6_key_is_allowlisted};
use crate::ban_table::canonicalize_net;
use crate::{EnforceError, Enforcer};

/// Linux XDP enforcement driver syncing pinned BPF maps under `/sys/fs/bpf/haldir`.
pub struct EbpfXdpEnforcer {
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
    /// Opens pinned `BLOCKLIST_V4` and `BLOCKLIST_V6` maps under `pin_path`, seeds host
    /// `/32` and `/128` allowlist entries into `ALLOWLIST_V4`/`ALLOWLIST_V6`, and purges any
    /// stale pinned blocklist entries covered by `allowlist` CIDRs.
    ///
    /// Uses `rustix::time::clock_gettime(ClockId::Monotonic)` for zero-`unsafe`
    /// nanosecond timestamps matching eBPF `bpf_ktime_get_ns()` (excluding suspend time).
    pub fn open(pin_path: impl AsRef<Path>, allowlist: Vec<IpNet>) -> Result<Self, EnforceError> {
        Self::open_with_clock(pin_path, allowlist, Arc::new(monotonic_clock_ns))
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

        // Seed host allowlist entries into pinned HashMap allowlist maps for kernel-side
        // precedence. Broader CIDRs are enforced before insertion in `plan_xdp_update` and
        // purged from stale pinned blocklist maps below.
        let mut allow_v4 = open_hash_map::<u32, u8>(root, "ALLOWLIST_V4")?;
        let mut allow_v6 = open_hash_map::<Ipv6Key, u8>(root, "ALLOWLIST_V6")?;
        let allow_flag = 1u8;
        for net in &normalized {
            match net {
                IpNet::V4(v4) if v4.prefix_len() == 32 => {
                    let addr = v4.addr();
                    let key_v4 = u32::from_ne_bytes(addr.octets());
                    let key_v6 = Ipv6Key {
                        octets: addr.to_ipv6_mapped().octets(),
                    };
                    allow_v4
                        .insert(&key_v4, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V4 insert: {err}")))?;
                    allow_v6
                        .insert(&key_v6, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 insert: {err}")))?;
                }
                IpNet::V6(v6) if v6.prefix_len() == 128 => {
                    let key_v6 = Ipv6Key {
                        octets: v6.addr().octets(),
                    };
                    allow_v6
                        .insert(&key_v6, &allow_flag, 0)
                        .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 insert: {err}")))?;
                }
                _ => {}
            }
        }

        // Purge any stale pinned blocklist entries covered by configured allowlist CIDRs
        // (including non-host CIDRs such as 192.0.2.0/24 across restarts).
        purge_allowlisted_blocklist_entries(&mut blocklist_v4, &mut blocklist_v6, &normalized)?;

        Ok(Self {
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
    allowlist: &[IpNet],
) -> Result<(), EnforceError> {
    if allowlist.is_empty() {
        return Ok(());
    }
    let mut stale_v4 = Vec::new();
    for entry in blocklist_v4.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_V4 scan: {err}")))?;
        if xdp_v4_key_is_allowlisted(key, allowlist) {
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
        if xdp_v6_key_is_allowlisted(key, allowlist) {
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

fn open_hash_map<K: aya::Pod, V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<HashMap<MapData, K, V>, EnforceError> {
    let path = root.join(name);
    let data = MapData::from_pin(&path).map_err(|err| {
        EnforceError::Ebpf(format!("failed to open pinned map {}: {err}", path.display()))
    })?;
    let map = Map::from_map_data(data).map_err(|err| {
        EnforceError::Ebpf(format!("failed to decode pinned map {}: {err}", path.display()))
    })?;
    HashMap::try_from(map).map_err(|err| {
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
