use core::mem::{align_of, offset_of, size_of};
use haldir_ebpf_common::{
    ACTION_DROP, ACTION_PASS_TO_TARPIT, BlockEntry, Ipv6Key, XdpVerdict, evaluate_xdp_lookup,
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
}
