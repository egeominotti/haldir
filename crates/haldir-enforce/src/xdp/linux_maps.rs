use std::path::Path;

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{HashMap, Map, MapData, PerCpuArray};
use haldir_ebpf_common::{BlockEntry, CidrBlockEntry, Ipv6Key, XdpStats};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use super::{
    build_xdp_allowlist_keys, expired_xdp_keys, xdp_v4_key_is_allowlisted_normalized,
    xdp_v6_key_is_allowlisted_normalized,
};
use crate::EnforceError;

/// Reconciles pinned `ALLOWLIST_V4` and `ALLOWLIST_V6` `LpmTrie` maps to match
/// `normalized_allowlist` exactly: inserts active CIDRs first, then removes stale pinned keys.
pub(super) fn reconcile_allowlist_maps(
    allow_v4: &mut LpmTrie<MapData, [u8; 4], u8>,
    allow_v6: &mut LpmTrie<MapData, Ipv6Key, u8>,
    normalized_allowlist: &[IpNet],
) -> Result<(), EnforceError> {
    let desired = build_xdp_allowlist_keys(normalized_allowlist);
    let allow_flag = 1u8;

    for &(prefix_len, octets) in &desired.v4 {
        let key = LpmKey::new(prefix_len, octets);
        allow_v4
            .insert(&key, &allow_flag, 0)
            .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V4 insert: {err}")))?;
    }
    for &(prefix_len, octets) in &desired.v6 {
        let key = LpmKey::new(prefix_len, Ipv6Key { octets });
        allow_v6
            .insert(&key, &allow_flag, 0)
            .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 insert: {err}")))?;
    }

    let mut stale_v4 = Vec::new();
    for entry in allow_v4.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V4 scan: {err}")))?;
        if !desired.v4.contains(&(key.prefix_len(), key.data())) {
            stale_v4.push(key);
        }
    }
    for key in stale_v4 {
        allow_v4
            .remove(&key)
            .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V4 stale purge: {err}")))?;
    }

    let mut stale_v6 = Vec::new();
    for entry in allow_v6.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 scan: {err}")))?;
        if !desired.v6.contains(&(key.prefix_len(), key.data().octets)) {
            stale_v6.push(key);
        }
    }
    for key in stale_v6 {
        allow_v6
            .remove(&key)
            .map_err(|err| EnforceError::Ebpf(format!("ALLOWLIST_V6 stale purge: {err}")))?;
    }

    Ok(())
}

pub(super) fn purge_allowlisted_blocklist_entries(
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

fn open_pinned_map(root: &Path, name: &str) -> Result<Map, EnforceError> {
    let path = root.join(name);
    let data = MapData::from_pin(&path).map_err(|err| {
        EnforceError::Ebpf(format!("failed to open pinned map {}: {err}", path.display()))
    })?;
    Map::from_map_data(data).map_err(|err| {
        EnforceError::Ebpf(format!("failed to decode pinned map {}: {err}", path.display()))
    })
}

pub(super) fn open_hash_map<K: aya::Pod, V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<HashMap<MapData, K, V>, EnforceError> {
    let path = root.join(name);
    let map = open_pinned_map(root, name)?;
    HashMap::try_from(map).map_err(|err| {
        EnforceError::Ebpf(format!("failed to wrap pinned map {}: {err}", path.display()))
    })
}

pub(super) fn open_lpm_trie<K: aya::Pod, V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<LpmTrie<MapData, K, V>, EnforceError> {
    let path = root.join(name);
    let map = open_pinned_map(root, name)?;
    LpmTrie::try_from(map).map_err(|err| {
        EnforceError::Ebpf(format!("failed to wrap pinned map {}: {err}", path.display()))
    })
}

pub(super) fn open_per_cpu_array<V: aya::Pod>(
    root: &Path,
    name: &str,
) -> Result<PerCpuArray<MapData, V>, EnforceError> {
    let path = root.join(name);
    let map = open_pinned_map(root, name)?;
    PerCpuArray::try_from(map).map_err(|err| {
        EnforceError::Ebpf(format!("failed to wrap pinned map {}: {err}", path.display()))
    })
}

pub(super) fn read_xdp_stats_map(
    stats_map: &PerCpuArray<MapData, XdpStats>,
) -> Result<XdpStats, EnforceError> {
    let values = stats_map
        .get(&0, 0)
        .map_err(|err| EnforceError::Ebpf(format!("XDP_STATS per-cpu read: {err}")))?;
    let mut total = XdpStats::default();
    for cpu_val in values.iter() {
        total = total.saturating_add(*cpu_val);
    }
    Ok(total)
}

pub(super) fn purge_allowlisted_cidr_blocklist(
    cidr_v4: &mut LpmTrie<MapData, [u8; 4], CidrBlockEntry>,
    cidr_v6: &mut LpmTrie<MapData, Ipv6Key, CidrBlockEntry>,
    normalized_allowlist: &[IpNet],
) -> Result<(), EnforceError> {
    if normalized_allowlist.is_empty() {
        return Ok(());
    }
    let mut stale_v4 = Vec::new();
    for entry in cidr_v4.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_CIDR_V4 scan: {err}")))?;
        if let Ok(net) = Ipv4Net::new(std::net::Ipv4Addr::from(key.data()), key.prefix_len().min(32) as u8)
            && normalized_allowlist.iter().any(|a| a.contains(&IpNet::V4(net)))
        {
            stale_v4.push(key);
        }
    }
    for key in stale_v4 {
        cidr_v4.remove(&key).map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_CIDR_V4 purge: {err}")))?;
    }

    let mut stale_v6 = Vec::new();
    for entry in cidr_v6.keys() {
        let key = entry.map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_CIDR_V6 scan: {err}")))?;
        if let Ok(net) = Ipv6Net::new(std::net::Ipv6Addr::from(key.data().octets), key.prefix_len().min(128) as u8) {
            let canon = crate::ban_table::canonicalize_net(IpNet::V6(net));
            if normalized_allowlist.iter().any(|a| a.contains(&canon)) {
                stale_v6.push(key);
            }
        }
    }
    for key in stale_v6 {
        cidr_v6.remove(&key).map_err(|err| EnforceError::Ebpf(format!("BLOCKLIST_CIDR_V6 purge: {err}")))?;
    }
    Ok(())
}

/// Removes the prefixes whose ban is over at `now_ns` from the trie called `name`.
pub(super) fn purge_expired_cidrs<K: aya::Pod>(
    trie: &mut LpmTrie<MapData, K, CidrBlockEntry>,
    name: &str,
    now_ns: u64,
) -> Result<(), EnforceError> {
    let mut entries = Vec::new();
    for entry in trie.iter() {
        let (key, value) = entry.map_err(|err| EnforceError::Ebpf(format!("{name} scan: {err}")))?;
        entries.push((key, value.to_block_entry()));
    }
    for key in expired_xdp_keys(entries, now_ns) {
        trie.remove(&key).map_err(|err| EnforceError::Ebpf(format!("{name} expired purge: {err}")))?;
    }
    Ok(())
}

/// Inserts `entry`. A full trie refuses it, unlike the LRU maps: then prefixes whose ban is over
/// make room, and it is tried once more.
pub(super) fn insert_cidr<K: aya::Pod>(
    trie: &mut LpmTrie<MapData, K, CidrBlockEntry>,
    name: &str,
    key: &LpmKey<K>,
    entry: BlockEntry,
    now_ns: u64,
) -> Result<(), EnforceError> {
    let entry = CidrBlockEntry::from_block_entry(entry);
    if trie.insert(key, &entry, 0).is_ok() {
        return Ok(());
    }
    purge_expired_cidrs(trie, name, now_ns)?;
    trie.insert(key, &entry, 0).map_err(|err| EnforceError::Ebpf(format!("{name} insert: {err}")))
}

pub(super) fn monotonic_clock_ns() -> Result<u64, EnforceError> {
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
