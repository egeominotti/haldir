#![no_main]

use haldir_core::{ProxyV2Parse, parse_proxy_v2_header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = parse_proxy_v2_header(data) {
        match parsed {
            ProxyV2Parse::Parsed { consumed, .. } => {
                assert!(consumed >= 16 && consumed <= data.len());
            }
            ProxyV2Parse::NeedMore(needed) => {
                assert!(needed > 0);
            }
            ProxyV2Parse::NotProxyV2 => {}
        }
    }
});
