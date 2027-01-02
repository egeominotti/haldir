#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use haldir_core::{BeaconActionMode, evaluate_beacon_payload, mint_beacon_nonce, verify_beacon_nonce};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let secret = [0x42u8; 32];
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let now_ms = 1_798_850_000_000u64;
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = verify_beacon_nonce(&secret, ip, Some(s), s, now_ms);
    }
    let _ = mint_beacon_nonce(&secret, ip, std::str::from_utf8(data).ok(), now_ms);
    let _ = evaluate_beacon_payload(&secret, ip, Some("Mozilla/5.0"), data, now_ms, BeaconActionMode::TarpitOnCanary);
});
