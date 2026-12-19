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

/// BPF map key for IPv6 addresses in `ALLOWLIST_V6` and `BLOCKLIST_V6`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Key {
    pub octets: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<Ipv6Key>() == 16);
const _: () = assert!(core::mem::align_of::<Ipv6Key>() == 1);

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

// SAFETY: `BlockEntry` is `#[repr(C)]` with fields `(u32, u32, u64)` totaling 16 bytes
// with zero implicit padding bytes, and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for BlockEntry {}

// SAFETY: `Ipv6Key` is `#[repr(C)]` wrapping `[u8; 16]` (16 bytes, alignment 1,
// zero padding bytes), and every initialized byte pattern is valid.
#[cfg(feature = "user")]
#[allow(unsafe_code)]
unsafe impl aya::Pod for Ipv6Key {}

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
