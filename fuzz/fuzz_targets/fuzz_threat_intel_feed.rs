#![no_main]

use haldir_core::{HaldirConfig, parse_threat_intel_feed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(cfg) = HaldirConfig::from_toml("allowlist_cidrs = [\"198.51.100.0/24\"]")
    {
        let _ = parse_threat_intel_feed(text, &cfg.allowlist_cidrs, 256);
    }
});
