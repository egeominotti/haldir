use core::mem::{align_of, offset_of, size_of};
use haldir_ebpf_common::{
    ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, Ipv6Key, XdpStats, XdpVerdict,
    evaluate_xdp_lookup, evaluate_xdp_lookup_with_cidr,
};
use proptest::prelude::*;

const ALLOWLIST_CONST_VERDICT: XdpVerdict =
    evaluate_xdp_lookup(true, Some(BlockEntry::new(ACTION_DROP, u64::MAX)), 0);

#[test]
fn test_allowlist_always_passes_even_with_active_drop_entry() {
    assert_eq!(ALLOWLIST_CONST_VERDICT, XdpVerdict::Pass);
    assert_eq!(
        evaluate_xdp_lookup(true, Some(BlockEntry::new(ACTION_DROP, u64::MAX)), 100),
        XdpVerdict::Pass
    );
    assert_eq!(
        evaluate_xdp_lookup(
            true,
            Some(BlockEntry {
                action: ACTION_DROP,
                _pad: 0,
                expires_ns: u64::MAX,
            }),
            100
        ),
        XdpVerdict::Pass
    );
    assert_eq!(
        evaluate_xdp_lookup(true, Some(BlockEntry::new(ACTION_PASS_TO_TARPIT, u64::MAX)), 100),
        XdpVerdict::Pass
    );
    assert_eq!(evaluate_xdp_lookup(true, None, 100), XdpVerdict::Pass);
}

#[test]
fn test_tarpit_action_never_drops() {
    let entry = Some(BlockEntry::new(ACTION_PASS_TO_TARPIT, 1_000));
    assert_eq!(
        evaluate_xdp_lookup(false, entry, 999),
        XdpVerdict::PassToTarpit
    );
    assert_eq!(evaluate_xdp_lookup(false, entry, 1_000), XdpVerdict::Pass);
    assert_eq!(evaluate_xdp_lookup(false, entry, 1_001), XdpVerdict::Pass);
    assert_eq!(evaluate_xdp_lookup(true, entry, 999), XdpVerdict::Pass);
}

#[test]
fn test_expired_drop_entry_passes() {
    let entry = Some(BlockEntry::new(ACTION_DROP, 500));
    assert_eq!(evaluate_xdp_lookup(false, entry, 500), XdpVerdict::Pass);
    assert_eq!(evaluate_xdp_lookup(false, entry, 501), XdpVerdict::Pass);
    assert_eq!(evaluate_xdp_lookup(false, entry, u64::MAX), XdpVerdict::Pass);
    assert_eq!(
        evaluate_xdp_lookup(false, Some(BlockEntry::new(ACTION_DROP, 0)), 0),
        XdpVerdict::Pass
    );
}

#[test]
fn test_active_drop_entry_drops_non_allowlisted() {
    let entry = Some(BlockEntry::new(ACTION_DROP, 500));
    assert_eq!(evaluate_xdp_lookup(false, entry, 0), XdpVerdict::Drop);
    assert_eq!(evaluate_xdp_lookup(false, entry, 499), XdpVerdict::Drop);
    assert_eq!(
        evaluate_xdp_lookup(false, Some(BlockEntry::new(ACTION_DROP, u64::MAX)), u64::MAX - 1),
        XdpVerdict::Drop
    );
}

#[test]
fn test_missing_entry_and_unknown_action_pass() {
    assert_eq!(evaluate_xdp_lookup(false, None, 123), XdpVerdict::Pass);
    for action in [0_u32, 3, 99, u32::MAX] {
        assert_eq!(
            evaluate_xdp_lookup(false, Some(BlockEntry::new(action, u64::MAX)), 1),
            XdpVerdict::Pass
        );
    }
}

#[test]
fn test_abi_layout_has_no_implicit_padding() {
    assert_eq!(size_of::<BlockEntry>(), 16);
    assert_eq!(align_of::<BlockEntry>(), 8);
    assert_eq!(
        size_of::<BlockEntry>(),
        size_of::<u32>() + size_of::<u32>() + size_of::<u64>()
    );
    assert_eq!(offset_of!(BlockEntry, action), 0);
    assert_eq!(offset_of!(BlockEntry, _pad), 4);
    assert_eq!(offset_of!(BlockEntry, expires_ns), 8);

    let constructed = BlockEntry::new(ACTION_DROP, 42);
    assert_eq!(constructed.action, ACTION_DROP);
    assert_eq!(constructed._pad, 0);
    assert_eq!(constructed.expires_ns, 42);

    assert_eq!(size_of::<Ipv6Key>(), 16);
    assert_eq!(align_of::<Ipv6Key>(), 1);
    let key = Ipv6Key { octets: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
    assert_eq!(key.octets[15], 1);
}

proptest! {
    #[test]
    fn prop_allowlist_precedence_ttl_and_tarpit_safety(
        in_allowlist in any::<bool>(),
        has_entry in any::<bool>(),
        action in any::<u32>(),
        pad in any::<u32>(),
        expires_ns in any::<u64>(),
        now_ns in any::<u64>(),
    ) {
        let constructed = BlockEntry::new(action, expires_ns);
        prop_assert_eq!(constructed._pad, 0);

        let entry = has_entry.then_some(BlockEntry { action, _pad: pad, expires_ns });
        let verdict = evaluate_xdp_lookup(in_allowlist, entry, now_ns);
        let verdict_zero_pad = evaluate_xdp_lookup(in_allowlist, has_entry.then_some(constructed), now_ns);
        prop_assert_eq!(verdict, verdict_zero_pad);

        if in_allowlist {
            prop_assert_eq!(verdict, XdpVerdict::Pass);
        } else {
            match entry {
                None => prop_assert_eq!(verdict, XdpVerdict::Pass),
                Some(e) if now_ns >= e.expires_ns => prop_assert_eq!(verdict, XdpVerdict::Pass),
                Some(e) if e.action == ACTION_DROP => prop_assert_eq!(verdict, XdpVerdict::Drop),
                Some(e) if e.action == ACTION_PASS_TO_TARPIT => {
                    prop_assert_eq!(verdict, XdpVerdict::PassToTarpit);
                    prop_assert_ne!(verdict, XdpVerdict::Drop);
                }
                Some(_) => prop_assert_eq!(verdict, XdpVerdict::Pass),
            }
        }
    }

    #[test]
    fn prop_cidr_lookup_preserves_allowlist_and_tarpit_precedence(
        in_allowlist in any::<bool>(),
        exact_action in prop::option::of((any::<u32>(), any::<u64>())),
        cidr_action in prop::option::of((any::<u32>(), any::<u64>())),
        now_ns in any::<u64>(),
    ) {
        let exact = exact_action.map(|(a, exp)| BlockEntry::new(a, exp));
        let cidr = cidr_action.map(|(a, exp)| BlockEntry::new(a, exp));
        let verdict = evaluate_xdp_lookup_with_cidr(in_allowlist, exact, cidr, now_ns);

        if in_allowlist {
            prop_assert_eq!(verdict, XdpVerdict::Pass);
        } else if let Some(e) = exact && now_ns < e.expires_ns && e.action == ACTION_PASS_TO_TARPIT {
            prop_assert_eq!(verdict, XdpVerdict::PassToTarpit);
        } else if let Some(e) = exact && now_ns < e.expires_ns && e.action == ACTION_DROP {
            prop_assert_eq!(verdict, XdpVerdict::Drop);
        } else if let Some(c) = cidr && now_ns < c.expires_ns && c.action == ACTION_DROP {
            prop_assert_eq!(verdict, XdpVerdict::Drop);
        } else if let Some(c) = cidr && now_ns < c.expires_ns && c.action == ACTION_PASS_TO_TARPIT {
            prop_assert_eq!(verdict, XdpVerdict::PassToTarpit);
        } else {
            prop_assert_eq!(verdict, XdpVerdict::Pass);
        }
    }
}

#[test]
fn test_xdp_stats_abi_layout_and_saturating_add() {
    assert_eq!(size_of::<XdpStats>(), 48);
    assert_eq!(align_of::<XdpStats>(), 8);
    assert_eq!(offset_of!(XdpStats, pass_v4), 0);
    assert_eq!(offset_of!(XdpStats, drop_v4), 8);
    assert_eq!(offset_of!(XdpStats, tarpit_pass_v4), 16);
    assert_eq!(offset_of!(XdpStats, pass_v6), 24);
    assert_eq!(offset_of!(XdpStats, drop_v6), 32);
    assert_eq!(offset_of!(XdpStats, tarpit_pass_v6), 40);

    let a = XdpStats {
        pass_v4: u64::MAX,
        drop_v4: 10,
        tarpit_pass_v4: 2,
        pass_v6: 5,
        drop_v6: u64::MAX - 1,
        tarpit_pass_v6: 1,
    };
    let b = XdpStats {
        pass_v4: 5,
        drop_v4: 7,
        tarpit_pass_v4: 3,
        pass_v6: 9,
        drop_v6: 10,
        tarpit_pass_v6: 4,
    };
    let sum = a.saturating_add(b);
    assert_eq!(sum.pass_v4, u64::MAX);
    assert_eq!(sum.drop_v4, 17);
    assert_eq!(sum.tarpit_pass_v4, 5);
    assert_eq!(sum.pass_v6, 14);
    assert_eq!(sum.drop_v6, u64::MAX);
    assert_eq!(sum.tarpit_pass_v6, 5);
}

#[test]
fn test_evaluate_xdp_lookup_with_cidr_concrete_precedence() {
    let drop_cidr = Some(BlockEntry::new(ACTION_DROP, 2_000));
    let tarpit_exact = Some(BlockEntry::new(ACTION_PASS_TO_TARPIT, 1_500));
    let expired_exact = Some(BlockEntry::new(ACTION_PASS_TO_TARPIT, 500));

    // Allowlist always wins over CIDR drop.
    assert_eq!(evaluate_xdp_lookup_with_cidr(true, None, drop_cidr, 1_000), XdpVerdict::Pass);
    // Exact PASS_TO_TARPIT overrides CIDR DROP so trapped AI agents remain reachable.
    assert_eq!(
        evaluate_xdp_lookup_with_cidr(false, tarpit_exact, drop_cidr, 1_000),
        XdpVerdict::PassToTarpit
    );
    // Expired exact entry falls through to active CIDR DROP.
    assert_eq!(
        evaluate_xdp_lookup_with_cidr(false, expired_exact, drop_cidr, 1_000),
        XdpVerdict::Drop
    );
    // Expired CIDR passes.
    assert_eq!(evaluate_xdp_lookup_with_cidr(false, None, drop_cidr, 2_000), XdpVerdict::Pass);
}

#[test]
fn test_cidr_block_entry_lpm_alignment_and_roundtrip() {
    use haldir_ebpf_common::CidrBlockEntry;
    assert_eq!(size_of::<CidrBlockEntry>(), 12);
    assert_eq!(align_of::<CidrBlockEntry>(), 4);
    assert!(size_of::<[u8; 4]>().is_multiple_of(align_of::<CidrBlockEntry>()));
    assert!(size_of::<Ipv6Key>().is_multiple_of(align_of::<CidrBlockEntry>()));
    for (action, exp) in [
        (ACTION_DROP, 0u64),
        (ACTION_DROP, 0x0123_4567_89ab_cdef),
        (ACTION_PASS_TO_TARPIT, u64::MAX),
    ] {
        let orig = BlockEntry::new(action, exp);
        assert_eq!(CidrBlockEntry::from_block_entry(orig).to_block_entry(), orig);
    }
}
