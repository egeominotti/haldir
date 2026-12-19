use std::net::IpAddr;

use haldir_core::{EnforcementAction, EnforcementCommand, canonical_ip};
use haldir_ebpf_common::{ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, Ipv6Key};
use ipnet::IpNet;

use crate::ban_table::{canonicalize_net, is_allowlisted};

/// Typed BPF map key matching `haldir-ebpf` (`u32` network byte order or `Ipv6Key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpMapKey {
    V4(u32),
    V6(Ipv6Key),
}

/// Single key/value write targeting `BLOCKLIST_V4` or `BLOCKLIST_V6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpMapWrite {
    pub key: XdpMapKey,
    pub entry: BlockEntry,
}

/// Planned XDP map update for an [`EnforcementCommand`].
///
/// IPv4 rules are mirrored into `::ffff:a.b.c.d` inside `BLOCKLIST_V6` so on-wire
/// IPv4-mapped IPv6 packets cannot bypass XDP enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpMapUpdate {
    pub primary: XdpMapWrite,
    pub mapped_v6: Option<XdpMapWrite>,
}

impl XdpMapUpdate {
    /// Iterates over all BPF map writes required to apply this update atomically in sequence.
    pub fn writes(&self) -> impl Iterator<Item = XdpMapWrite> {
        std::iter::once(self.primary).chain(self.mapped_v6)
    }
}

/// Pure, cross-platform planner mapping an [`EnforcementCommand`] to XDP BPF map writes.
///
/// Guarantees:
/// - Allowlisted IPs (including IPv4-mapped IPv6 aliases) always return `None`.
/// - `DropIp` maps to [`ACTION_DROP`].
/// - `TarpitIp` maps to [`ACTION_PASS_TO_TARPIT`] so tarpit traffic is never dropped at L3.
/// - IPv4 keys use network-byte-order `u32::from_ne_bytes(v4.octets())` and are mirrored
///   into `::ffff:a.b.c.d` (`Ipv6Key`).
/// - Non-IP directives (`RevokeCredential`, `IsolateWorkload`, `AuditOnly`) return `None`.
pub fn plan_xdp_update(
    cmd: &EnforcementCommand,
    allowlist: &[IpNet],
    now_ns: u64,
) -> Option<XdpMapUpdate> {
    let normalized_allowlist: Vec<IpNet> = allowlist.iter().copied().map(canonicalize_net).collect();

    let (ip, action_ttl, action_code) = match &cmd.action {
        EnforcementAction::DropIp { ip, ttl_secs } => {
            (canonical_ip(*ip), *ttl_secs, ACTION_DROP)
        }
        EnforcementAction::TarpitIp { actor, ttl_secs } => {
            let ip = actor.ip()?;
            (canonical_ip(ip), *ttl_secs, ACTION_PASS_TO_TARPIT)
        }
        EnforcementAction::RevokeCredential { .. }
        | EnforcementAction::IsolateWorkload { .. }
        | EnforcementAction::AuditOnly { .. } => return None,
    };

    if is_allowlisted(&normalized_allowlist, ip) {
        return None;
    }

    let effective_ttl = if action_ttl > 0 {
        action_ttl
    } else {
        cmd.ttl_secs
    };
    if effective_ttl == 0 {
        return None;
    }

    let expires_ns = now_ns.saturating_add(effective_ttl.saturating_mul(1_000_000_000));
    let entry = BlockEntry::new(action_code, expires_ns);

    match ip {
        IpAddr::V4(v4) => {
            let primary = XdpMapWrite {
                key: XdpMapKey::V4(u32::from_ne_bytes(v4.octets())),
                entry,
            };
            let mapped_v6 = XdpMapWrite {
                key: XdpMapKey::V6(Ipv6Key {
                    octets: v4.to_ipv6_mapped().octets(),
                }),
                entry,
            };
            Some(XdpMapUpdate {
                primary,
                mapped_v6: Some(mapped_v6),
            })
        }
        IpAddr::V6(v6) => Some(XdpMapUpdate {
            primary: XdpMapWrite {
                key: XdpMapKey::V6(Ipv6Key {
                    octets: v6.octets(),
                }),
                entry,
            },
            mapped_v6: None,
        }),
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod linux_ebpf {
    use std::future::Future;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use aya::maps::{HashMap, Map, MapData};
    use haldir_core::EnforcementCommand;
    use haldir_ebpf_common::{BlockEntry, Ipv6Key};
    use ipnet::IpNet;

    use super::{XdpMapKey, plan_xdp_update};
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
        /// Opens pinned `BLOCKLIST_V4` and `BLOCKLIST_V6` maps under `pin_path` (and seeds
        /// host `/32` and `/128` allowlist entries into `ALLOWLIST_V4`/`ALLOWLIST_V6`).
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

            let blocklist_v4 = open_hash_map::<u32, BlockEntry>(root, "BLOCKLIST_V4")?;
            let blocklist_v6 = open_hash_map::<Ipv6Key, BlockEntry>(root, "BLOCKLIST_V6")?;

            // Seed host allowlist entries into pinned HashMap allowlist maps for kernel-side
            // precedence. Broader CIDRs are enforced before insertion in `plan_xdp_update`.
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

            Ok(Self {
                blocklist_v4: Mutex::new(blocklist_v4),
                blocklist_v6: Mutex::new(blocklist_v6),
                allowlist: normalized,
                clock_ns,
            })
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
                let Some(update) = plan_xdp_update(cmd, &self.allowlist, now_ns) else {
                    return Ok(());
                };

                for write in update.writes() {
                    match write.key {
                        XdpMapKey::V4(key) => {
                            let mut map = self
                                .blocklist_v4
                                .lock()
                                .map_err(|_| EnforceError::Ebpf("BLOCKLIST_V4 mutex poisoned".to_owned()))?;
                            map.insert(&key, &write.entry, 0).map_err(|err| {
                                EnforceError::Ebpf(format!("BLOCKLIST_V4 insert: {err}"))
                            })?;
                        }
                        XdpMapKey::V6(key) => {
                            let mut map = self
                                .blocklist_v6
                                .lock()
                                .map_err(|_| EnforceError::Ebpf("BLOCKLIST_V6 mutex poisoned".to_owned()))?;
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
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub use linux_ebpf::EbpfXdpEnforcer;
