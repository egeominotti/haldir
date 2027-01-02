#![no_main]

use haldir_core::{AiGuardConfig, inspect_ai_guard};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = AiGuardConfig { enabled: true, ..AiGuardConfig::default() };
    let _ = inspect_ai_guard(&cfg, "/v1/chat/completions", data);
    let _ = inspect_ai_guard(&cfg, "/mcp", data);
});
