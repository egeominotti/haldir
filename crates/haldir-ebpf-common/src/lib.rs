#![no_std]
#![cfg_attr(not(feature = "user"), forbid(unsafe_code))]
#![cfg_attr(feature = "user", deny(unsafe_code))]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Shared `#![no_std]` eBPF/XDP ABI and verdict evaluator for Haldir.
//!
//! Shared verbatim between the Linux `aya-ebpf` XDP program (`haldir-ebpf`),
//! cross-platform userspace code (`haldir-enforce`), property tests, and Kani proofs.

/// Drop packet at XDP (`XDP_DROP`).
pub const ACTION_DROP: u32 = 1;

/// Pass packet to the userspace tarpit pool (`XDP_PASS`), never dropping at L3.
pub const ACTION_PASS_TO_TARPIT: u32 = 2;

/// BPF map value stored in `BLOCKLIST_V4` and `BLOCKLIST_V6`.
///
/// Explicitly padded with `_pad: u32` so the struct contains zero implicit
/// uninitialized padding bytes and satisfies `aya::Pod` soundness requirements.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockEntry {
    pub action: u32,
    pub _pad: u32,
    pub expires_ns: u64,
}

const _: () = assert!(core::mem::size_of::<BlockEntry>() == 16);
const _: () = assert!(core::mem::align_of::<BlockEntry>() == 8);
const _: () = assert!(core::mem::offset_of!(BlockEntry, action) == 0);
const _: () = assert!(core::mem::offset_of!(BlockEntry, _pad) == 4);
const _: () = assert!(core::mem::offset_of!(BlockEntry, expires_ns) == 8);

impl BlockEntry {
    /// Constructs a `BlockEntry` with `_pad` deterministically zeroed.
    #[must_use]
    pub const fn new(action: u32, expires_ns: u64) -> Self {
        Self {
            action,
            _pad: 0,
            expires_ns,
        }
    }
}

/// 4-byte-aligned BPF map value for `BLOCKLIST_CIDR_V4` / `BLOCKLIST_CIDR_V6` (`LpmTrie`).
/// Splitting `expires_ns` keeps `align_of == 4` (zero padding) so `[u8; 4]` & `Ipv6Key` align.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrBlockEntry {
    pub action: u32,
    pub expires_ns_lo: u32,
    pub expires_ns_hi: u32,
}

const _: () = assert!(core::mem::size_of::<CidrBlockEntry>() == 12);
const _: () = assert!(core::mem::align_of::<CidrBlockEntry>() == 4);
const _: () = assert!(core::mem::offset_of!(CidrBlockEntry, action) == 0);
const _: () = assert!(core::mem::offset_of!(CidrBlockEntry, expires_ns_lo) == 4);
const _: () = assert!(core::mem::offset_of!(CidrBlockEntry, expires_ns_hi) == 8);

impl CidrBlockEntry {
    #[must_use]
    pub const fn from_block_entry(entry: BlockEntry) -> Self {
        Self { action: entry.action, expires_ns_lo: entry.expires_ns as u32, expires_ns_hi: (entry.expires_ns >> 32) as u32 }
    }

    #[must_use]
    pub const fn to_block_entry(self) -> BlockEntry {
        BlockEntry::new(self.action, (self.expires_ns_lo as u64) | ((self.expires_ns_hi as u64) << 32))
    }
}

/// BPF map key for IPv6 addresses in `ALLOWLIST_V6` and `BLOCKLIST_V6`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Key {
    pub octets: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<Ipv6Key>() == 16);
const _: () = assert!(core::mem::align_of::<Ipv6Key>() == 1);

/// Per-CPU packet verdict counters stored in `XDP_STATS` (`BPF_MAP_TYPE_PERCPU_ARRAY`).
///
/// All fields are 8-byte aligned `u64` with zero implicit padding, satisfying `aya::Pod`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XdpStats {
    pub pass_v4: u64,
    pub drop_v4: u64,
    pub tarpit_pass_v4: u64,
    pub pass_v6: u64,
    pub drop_v6: u64,
    pub tarpit_pass_v6: u64,
}

const _: () = assert!(core::mem::size_of::<XdpStats>() == 48);
const _: () = assert!(core::mem::align_of::<XdpStats>() == 8);
const _: () = assert!(core::mem::offset_of!(XdpStats, pass_v4) == 0);
const _: () = assert!(core::mem::offset_of!(XdpStats, drop_v4) == 8);
const _: () = assert!(core::mem::offset_of!(XdpStats, tarpit_pass_v4) == 16);
const _: () = assert!(core::mem::offset_of!(XdpStats, pass_v6) == 24);
const _: () = assert!(core::mem::offset_of!(XdpStats, drop_v6) == 32);
const _: () = assert!(core::mem::offset_of!(XdpStats, tarpit_pass_v6) == 40);

impl XdpStats {
    /// Saturating element-wise sum used when aggregating per-CPU XDP counters in userspace.
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            pass_v4: self.pass_v4.saturating_add(other.pass_v4),
            drop_v4: self.drop_v4.saturating_add(other.drop_v4),
            tarpit_pass_v4: self.tarpit_pass_v4.saturating_add(other.tarpit_pass_v4),
            pass_v6: self.pass_v6.saturating_add(other.pass_v6),
            drop_v6: self.drop_v6.saturating_add(other.drop_v6),
            tarpit_pass_v6: self.tarpit_pass_v6.saturating_add(other.tarpit_pass_v6),
        }
    }
}

/// High-level XDP decision returned by [`evaluate_xdp_lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpVerdict {
    Pass,
    Drop,
    PassToTarpit,
}

/// Evaluates an XDP packet lookup against allowlist membership and an optional block entry.
///
/// Guarantees:
/// - `InvXdpAllowlistPrecedence`: `in_allowlist == true` always returns [`XdpVerdict::Pass`].
/// - TTL expiry: `now_ns >= entry.expires_ns` always returns [`XdpVerdict::Pass`].
/// - Tarpit reachability: `ACTION_PASS_TO_TARPIT` never returns [`XdpVerdict::Drop`].
/// - Unknown action codes fail open to [`XdpVerdict::Pass`].
#[must_use]
pub const fn evaluate_xdp_lookup(
    in_allowlist: bool,
    entry: Option<BlockEntry>,
    now_ns: u64,
) -> XdpVerdict {
    if in_allowlist {
        return XdpVerdict::Pass;
    }
    match entry {
        None => XdpVerdict::Pass,
        Some(entry) => {
            if now_ns >= entry.expires_ns {
                return XdpVerdict::Pass;
            }
            match entry.action {
                ACTION_DROP => XdpVerdict::Drop,
                ACTION_PASS_TO_TARPIT => XdpVerdict::PassToTarpit,
                _ => XdpVerdict::Pass,
            }
        }
    }
}

/// Evaluates an XDP packet lookup against allowlist membership, an exact-IP blocklist
/// entry, and an enclosing CIDR `LpmTrie` blocklist entry.
///
/// Guarantees:
/// - `InvXdpAllowlistPrecedence`: `in_allowlist == true` ALWAYS returns [`XdpVerdict::Pass`],
///   superseding both exact-IP and CIDR blocklists.
/// - `InvTarpitReachable`: an active exact-IP `ACTION_PASS_TO_TARPIT` ALWAYS supersedes a
///   broader CIDR `ACTION_DROP` so tarpitted AI agents remain reachable.
/// - Missing or expired exact-IP entries fall through to the CIDR entry; unknown action
///   codes and expired entries fail open to [`XdpVerdict::Pass`].
#[must_use]
pub const fn evaluate_xdp_lookup_with_cidr(
    in_allowlist: bool,
    exact_entry: Option<BlockEntry>,
    cidr_entry: Option<BlockEntry>,
    now_ns: u64,
) -> XdpVerdict {
    if in_allowlist {
        return XdpVerdict::Pass;
    }
    if let Some(entry) = exact_entry
        && now_ns < entry.expires_ns
    {
        return match entry.action {
            ACTION_DROP => XdpVerdict::Drop,
            ACTION_PASS_TO_TARPIT => XdpVerdict::PassToTarpit,
            _ => XdpVerdict::Pass,
        };
    }
    evaluate_xdp_lookup(false, cidr_entry, now_ns)
}

// SAFETY: `BlockEntry` is `#[repr(C)]` with fields `(u32, u32, u64)` totaling 16 bytes
// with zero implicit padding bytes, and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for BlockEntry {}

// SAFETY: `CidrBlockEntry` is `#[repr(C)]` with three `u32` fields (12 bytes, alignment 4,
// zero implicit padding bytes), and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for CidrBlockEntry {}

// SAFETY: `Ipv6Key` is `#[repr(C)]` wrapping `[u8; 16]` (16 bytes, alignment 1,
// zero padding bytes), and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for Ipv6Key {}

// SAFETY: `XdpStats` is `#[repr(C)]` with six `u64` counters (48 bytes, alignment 8,
// zero implicit padding bytes), and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for XdpStats {}

#[cfg(kani)]
#[kani::proof]
fn verify_xdp_allowlist_precedence_and_ttl() {
    let in_allowlist: bool = kani::any();
    let has_entry: bool = kani::any();
    let action: u32 = kani::any();
    let pad: u32 = kani::any();
    let expires_ns: u64 = kani::any();
    let now_ns: u64 = kani::any();

    let constructed = BlockEntry::new(action, expires_ns);
    assert!(constructed._pad == 0);

    let entry = if has_entry {
        Some(BlockEntry {
            action,
            _pad: pad,
            expires_ns,
        })
    } else {
        None
    };

    let verdict = evaluate_xdp_lookup(in_allowlist, entry, now_ns);
    let zero_pad_entry = if has_entry { Some(constructed) } else { None };
    assert!(verdict == evaluate_xdp_lookup(in_allowlist, zero_pad_entry, now_ns));

    if in_allowlist {
        assert!(verdict == XdpVerdict::Pass);
    } else {
        match entry {
            None => assert!(verdict == XdpVerdict::Pass),
            Some(e) if now_ns >= e.expires_ns => assert!(verdict == XdpVerdict::Pass),
            Some(e) if e.action == ACTION_DROP => assert!(verdict == XdpVerdict::Drop),
            Some(e) if e.action == ACTION_PASS_TO_TARPIT => {
                assert!(verdict == XdpVerdict::PassToTarpit);
                assert!(verdict != XdpVerdict::Drop);
            }
            Some(_) => assert!(verdict == XdpVerdict::Pass),
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn verify_xdp_cidr_allowlist_and_tarpit_precedence() {
    let in_allowlist: bool = kani::any();
    let has_exact: bool = kani::any();
    let has_cidr: bool = kani::any();
    let exact_action: u32 = kani::any();
    let exact_exp: u64 = kani::any();
    let cidr_action: u32 = kani::any();
    let cidr_exp: u64 = kani::any();
    let now_ns: u64 = kani::any();

    let exact = has_exact.then_some(BlockEntry::new(exact_action, exact_exp));
    let cidr = has_cidr.then_some(BlockEntry::new(cidr_action, cidr_exp));
    let verdict = evaluate_xdp_lookup_with_cidr(in_allowlist, exact, cidr, now_ns);

    if in_allowlist {
        assert!(verdict == XdpVerdict::Pass);
    } else if has_exact && now_ns < exact_exp {
        if exact_action == ACTION_PASS_TO_TARPIT {
            assert!(verdict == XdpVerdict::PassToTarpit);
            assert!(verdict != XdpVerdict::Drop);
        } else if exact_action == ACTION_DROP {
            assert!(verdict == XdpVerdict::Drop);
        } else {
            assert!(verdict == XdpVerdict::Pass);
        }
    } else {
        assert!(verdict == evaluate_xdp_lookup(false, cidr, now_ns));
    }
}
