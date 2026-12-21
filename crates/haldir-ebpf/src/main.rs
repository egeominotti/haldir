#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    btf_maps::{LpmTrie, LruHashMap, PerCpuArray, lpm_trie::Key as LpmKey},
    helpers::bpf_ktime_get_ns,
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use haldir_ebpf_common::{
    BlockEntry, CidrBlockEntry, Ipv6Key, XdpStats, XdpVerdict, evaluate_xdp_lookup,
};

const MAX_ALLOWLIST_ENTRIES: usize = 65_536;
const MAX_BLOCKLIST_ENTRIES: usize = 262_144;
const MAX_BLOCKLIST_CIDR_ENTRIES: usize = 16_384;

const ETH_HLEN: usize = 14;
const ETH_TYPE_OFFSET: usize = 12;
const VLAN_HLEN: usize = 4;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;

const IPV4_MIN_HLEN: usize = 20;
const IPV4_SRC_OFFSET: usize = 12;

const IPV6_HLEN: usize = 40;
const IPV6_SRC_OFFSET: usize = 8;

/// Allowlisted IPv4 CIDRs keyed in network byte order (`[u8; 4]`) via kernel `BPF_MAP_TYPE_LPM_TRIE`.
/// Checked strictly before `BLOCKLIST_V4` to uphold `InvXdpAllowlistPrecedence`.
#[btf_map(pin_by_name)]
static ALLOWLIST_V4: LpmTrie<[u8; 4], u8, MAX_ALLOWLIST_ENTRIES> = LpmTrie::new();

/// Allowlisted IPv6 CIDRs (including mirrored `::ffff:a.b.c.d/(96 + p)`) via kernel `BPF_MAP_TYPE_LPM_TRIE`.
/// Checked strictly before `BLOCKLIST_V6` to uphold `InvXdpAllowlistPrecedence`.
#[btf_map(pin_by_name)]
static ALLOWLIST_V6: LpmTrie<Ipv6Key, u8, MAX_ALLOWLIST_ENTRIES> = LpmTrie::new();

/// Blocklisted IPv4 addresses keyed in network byte order (`u32::from_ne_bytes(addr.octets())`).
/// Uses `BPF_MAP_TYPE_LRU_HASH` so volumetric floods auto-evict stale entries instead of `ENOSPC`.
#[btf_map(pin_by_name)]
static BLOCKLIST_V4: LruHashMap<u32, BlockEntry, MAX_BLOCKLIST_ENTRIES> = LruHashMap::new();

/// Blocklisted IPv6 addresses (`BPF_MAP_TYPE_LRU_HASH` for `/64` rotation flood resilience).
#[btf_map(pin_by_name)]
static BLOCKLIST_V6: LruHashMap<Ipv6Key, BlockEntry, MAX_BLOCKLIST_ENTRIES> = LruHashMap::new();

/// Blocklisted IPv4 CIDR prefixes (`BPF_MAP_TYPE_LPM_TRIE`), checked strictly AFTER `ALLOWLIST_V4`
/// and exact `BLOCKLIST_V4` (`PASS_TO_TARPIT` supersedes CIDR `DROP`).
#[btf_map(pin_by_name)]
static BLOCKLIST_CIDR_V4: LpmTrie<[u8; 4], CidrBlockEntry, MAX_BLOCKLIST_CIDR_ENTRIES> =
    LpmTrie::new();

/// Blocklisted IPv6 CIDR prefixes (e.g. `/64` rotation bans & mirrored `::ffff:a.b.c.d/(96+p)`),
/// checked strictly AFTER `ALLOWLIST_V6` and exact `BLOCKLIST_V6`.
#[btf_map(pin_by_name)]
static BLOCKLIST_CIDR_V6: LpmTrie<Ipv6Key, CidrBlockEntry, MAX_BLOCKLIST_CIDR_ENTRIES> =
    LpmTrie::new();

/// Per-CPU packet verdict telemetry counters read by userspace for `/metrics` and `haldir top`.
#[btf_map(pin_by_name)]
static XDP_STATS: PerCpuArray<XdpStats, 1> = PerCpuArray::new();

#[xdp]
pub fn haldir_xdp(ctx: XdpContext) -> u32 {
    match try_haldir_xdp(&ctx) {
        Ok(action) => action,
        // Fail open on truncated or unsupported packets.
        Err(()) => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn read_bytes<const N: usize>(start: usize, end: usize, offset: usize) -> Result<[u8; N], ()> {
    let ptr = start + offset;
    if ptr + N > end {
        return Err(());
    }
    // SAFETY: `ptr + N <= end` proves `[ptr, ptr + N)` is within the XDP packet buffer.
    // `offset` and `N` are small header constants, satisfying the eBPF verifier bounds check.
    Ok(unsafe { core::ptr::read_unaligned(ptr as *const [u8; N]) })
}

#[inline(always)]
const fn verdict_to_xdp_action(verdict: XdpVerdict) -> u32 {
    match verdict {
        XdpVerdict::Drop => xdp_action::XDP_DROP,
        XdpVerdict::Pass | XdpVerdict::PassToTarpit => xdp_action::XDP_PASS,
    }
}

#[inline(always)]
fn record_stat_v4(verdict: XdpVerdict) {
    if let Some(ptr) = XDP_STATS.get_ptr_mut(0) {
        // SAFETY: `XDP_STATS` is a `BPF_MAP_TYPE_PERCPU_ARRAY`; `get_ptr_mut(0)` returns a
        // valid, 8-byte aligned pointer to the current CPU's exclusive slot while XDP runs
        // non-preemptibly on this CPU.
        let stats = unsafe { &mut *ptr };
        match verdict {
            XdpVerdict::Pass => stats.pass_v4 = stats.pass_v4.wrapping_add(1),
            XdpVerdict::Drop => stats.drop_v4 = stats.drop_v4.wrapping_add(1),
            XdpVerdict::PassToTarpit => stats.tarpit_pass_v4 = stats.tarpit_pass_v4.wrapping_add(1),
        }
    }
}

#[inline(always)]
fn record_stat_v6(verdict: XdpVerdict) {
    if let Some(ptr) = XDP_STATS.get_ptr_mut(0) {
        // SAFETY: `XDP_STATS` is a `BPF_MAP_TYPE_PERCPU_ARRAY`; `get_ptr_mut(0)` returns a
        // valid, 8-byte aligned pointer to the current CPU's exclusive slot while XDP runs
        // non-preemptibly on this CPU.
        let stats = unsafe { &mut *ptr };
        match verdict {
            XdpVerdict::Pass => stats.pass_v6 = stats.pass_v6.wrapping_add(1),
            XdpVerdict::Drop => stats.drop_v6 = stats.drop_v6.wrapping_add(1),
            XdpVerdict::PassToTarpit => stats.tarpit_pass_v6 = stats.tarpit_pass_v6.wrapping_add(1),
        }
    }
}

#[inline(always)]
fn handle_ipv4(l3_start: usize, end: usize) -> Result<u32, ()> {
    if l3_start + IPV4_MIN_HLEN > end {
        return Ok(xdp_action::XDP_PASS);
    }
    let ver_ihl = read_bytes::<1>(l3_start, end, 0)?[0];
    let version = ver_ihl >> 4;
    let ihl = (ver_ihl & 0x0f) as usize;
    if version != 4 || ihl < 5 || l3_start + (ihl * 4) > end {
        return Ok(xdp_action::XDP_PASS);
    }

    let src_bytes = read_bytes::<4>(l3_start, end, IPV4_SRC_OFFSET)?;
    let lpm_key = LpmKey::new(32, src_bytes);

    // `ALLOWLIST_V4` is a pinned BTF `LpmTrie` (`BPF_F_NO_PREALLOC`), checked strictly FIRST.
    let verdict = if ALLOWLIST_V4.get(&lpm_key).is_some() {
        XdpVerdict::Pass
    } else {
        let block_key = u32::from_ne_bytes(src_bytes);
        // SAFETY: `BLOCKLIST_V4` is a pinned BTF LruHashMap; value is copied before any map mutation.
        let exact_verdict = match unsafe { BLOCKLIST_V4.get(&block_key) }.copied() {
            Some(entry) => {
                // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
                evaluate_xdp_lookup(false, Some(entry), unsafe { bpf_ktime_get_ns() })
            }
            None => XdpVerdict::Pass,
        };
        if !matches!(exact_verdict, XdpVerdict::Pass) {
            exact_verdict
        } else {
            match BLOCKLIST_CIDR_V4.get(&lpm_key).copied() {
                Some(cidr) => {
                    // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
                    evaluate_xdp_lookup(false, Some(cidr.to_block_entry()), unsafe { bpf_ktime_get_ns() })
                }
                None => XdpVerdict::Pass,
            }
        }
    };

    record_stat_v4(verdict);
    Ok(verdict_to_xdp_action(verdict))
}

#[inline(always)]
fn handle_ipv6(l3_start: usize, end: usize) -> Result<u32, ()> {
    if l3_start + IPV6_HLEN > end {
        return Ok(xdp_action::XDP_PASS);
    }
    let ver = read_bytes::<1>(l3_start, end, 0)?[0];
    if (ver >> 4) != 6 {
        return Ok(xdp_action::XDP_PASS);
    }

    let octets = read_bytes::<16>(l3_start, end, IPV6_SRC_OFFSET)?;
    let key = Ipv6Key { octets };
    let lpm_key = LpmKey::new(128, key);

    // `ALLOWLIST_V6` is a pinned BTF `LpmTrie` (`BPF_F_NO_PREALLOC`), checked strictly FIRST.
    let verdict = if ALLOWLIST_V6.get(&lpm_key).is_some() {
        XdpVerdict::Pass
    } else {
        // SAFETY: `BLOCKLIST_V6` is a pinned BTF LruHashMap; value is copied before any map mutation.
        let exact_verdict = match unsafe { BLOCKLIST_V6.get(&key) }.copied() {
            Some(entry) => {
                // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
                evaluate_xdp_lookup(false, Some(entry), unsafe { bpf_ktime_get_ns() })
            }
            None => XdpVerdict::Pass,
        };
        if !matches!(exact_verdict, XdpVerdict::Pass) {
            exact_verdict
        } else {
            match BLOCKLIST_CIDR_V6.get(&lpm_key).copied() {
                Some(cidr) => {
                    // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
                    evaluate_xdp_lookup(false, Some(cidr.to_block_entry()), unsafe { bpf_ktime_get_ns() })
                }
                None => XdpVerdict::Pass,
            }
        }
    };

    record_stat_v6(verdict);
    Ok(verdict_to_xdp_action(verdict))
}

#[inline(always)]
const fn is_vlan_ethertype(eth_type: u16) -> bool {
    eth_type == ETH_P_8021Q || eth_type == ETH_P_8021AD
}

#[inline(always)]
fn try_haldir_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let start = ctx.data();
    let end = ctx.data_end();

    if start + ETH_HLEN > end {
        return Ok(xdp_action::XDP_PASS);
    }
    let mut l3_offset = ETH_HLEN;
    let mut l3_eth_type = u16::from_be_bytes(read_bytes::<2>(start, end, ETH_TYPE_OFFSET)?);

    // Unroll up to 2 stacked VLAN tags (802.1Q / 802.1ad QinQ) with static bounds for the verifier.
    if is_vlan_ethertype(l3_eth_type) {
        if start + l3_offset + VLAN_HLEN > end {
            return Ok(xdp_action::XDP_PASS);
        }
        l3_eth_type = u16::from_be_bytes(read_bytes::<2>(start, end, l3_offset + 2)?);
        l3_offset += VLAN_HLEN;

        if is_vlan_ethertype(l3_eth_type) {
            if start + l3_offset + VLAN_HLEN > end {
                return Ok(xdp_action::XDP_PASS);
            }
            l3_eth_type = u16::from_be_bytes(read_bytes::<2>(start, end, l3_offset + 2)?);
            l3_offset += VLAN_HLEN;
        }
    }

    let l3_start = start + l3_offset;
    match l3_eth_type {
        ETH_P_IP => handle_ipv4(l3_start, end),
        ETH_P_IPV6 => handle_ipv6(l3_start, end),
        _ => Ok(xdp_action::XDP_PASS),
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
