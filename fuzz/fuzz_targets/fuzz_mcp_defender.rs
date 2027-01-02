#![no_main]

use haldir_core::{HaldirConfig, McpAccessPolicy, parse_mcp_defender_request, validate_mcp_ban_cidr};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_mcp_defender_request(data);
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(cfg) = HaldirConfig::from_toml("allowlist_cidrs = [\"198.51.100.0/24\"]")
    {
        let _ = validate_mcp_ban_cidr(
            text,
            600,
            &cfg.allowlist_cidrs,
            McpAccessPolicy { allow_actions: true, max_ban_ttl_secs: 3600 },
        );
    }
});
