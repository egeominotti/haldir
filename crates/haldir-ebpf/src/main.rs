#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    btf_maps::{HashMap, LpmTrie, lpm_trie::Key as LpmKey},
    helpers::bpf_ktime_get_ns,
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use haldir_ebpf_common::{BlockEntry, Ipv6Key, XdpVerdict, evaluate_xdp_lookup};

const MAX_ALLOWLIST_ENTRIES: usize = 65_536;
const MAX_BLOCKLIST_ENTRIES: usize = 262_144;

const ETH_HLEN: usize = 14;
const ETH_TYPE_OFFSET: usize = 12;
const VLAN_HLEN: usize = 4;
const VLAN_TYPE_OFFSET: usize = ETH_HLEN + 2;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;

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
#[btf_map(pin_by_name)]
static BLOCKLIST_V4: HashMap<u32, BlockEntry, MAX_BLOCKLIST_ENTRIES> = HashMap::new();

/// Blocklisted IPv6 addresses.
#[btf_map(pin_by_name)]
static BLOCKLIST_V6: HashMap<Ipv6Key, BlockEntry, MAX_BLOCKLIST_ENTRIES> = HashMap::new();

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
    let allow_key = LpmKey::new(32, src_bytes);

    // `ALLOWLIST_V4` is a pinned BTF `LpmTrie` (`BPF_F_NO_PREALLOC`), so lookup is safe.
    let in_allowlist = ALLOWLIST_V4.get(&allow_key).is_some();
    let verdict = if in_allowlist {
        evaluate_xdp_lookup(true, None, 0)
    } else {
        let block_key = u32::from_ne_bytes(src_bytes);
        // SAFETY: `BLOCKLIST_V4` is a pinned BTF HashMap; the returned reference is
        // immediately copied by value before any map mutation can occur.
        let entry = unsafe { BLOCKLIST_V4.get(&block_key) }.copied();
        let now_ns = if entry.is_some() {
            // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
            unsafe { bpf_ktime_get_ns() }
        } else {
            0
        };
        evaluate_xdp_lookup(false, entry, now_ns)
    };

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
    let allow_key = LpmKey::new(128, key);

    // `ALLOWLIST_V6` is a pinned BTF `LpmTrie` (`BPF_F_NO_PREALLOC`), so lookup is safe.
    let in_allowlist = ALLOWLIST_V6.get(&allow_key).is_some();
    let verdict = if in_allowlist {
        evaluate_xdp_lookup(true, None, 0)
    } else {
        // SAFETY: `BLOCKLIST_V6` is a pinned BTF HashMap; the returned reference is
        // immediately copied by value before any map mutation can occur.
        let entry = unsafe { BLOCKLIST_V6.get(&key) }.copied();
        let now_ns = if entry.is_some() {
            // SAFETY: `bpf_ktime_get_ns` takes no arguments and is safe in XDP context.
            unsafe { bpf_ktime_get_ns() }
        } else {
            0
        };
        evaluate_xdp_lookup(false, entry, now_ns)
    };

    Ok(verdict_to_xdp_action(verdict))
}

#[inline(always)]
fn try_haldir_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let start = ctx.data();
    let end = ctx.data_end();

    if start + ETH_HLEN > end {
        return Ok(xdp_action::XDP_PASS);
    }
    let eth_type = u16::from_be_bytes(read_bytes::<2>(start, end, ETH_TYPE_OFFSET)?);

    let (l3_start, l3_eth_type) = if eth_type == ETH_P_8021Q {
        if start + ETH_HLEN + VLAN_HLEN > end {
            return Ok(xdp_action::XDP_PASS);
        }
        let inner = u16::from_be_bytes(read_bytes::<2>(start, end, VLAN_TYPE_OFFSET)?);
        (start + ETH_HLEN + VLAN_HLEN, inner)
    } else {
        (start + ETH_HLEN, eth_type)
    };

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
