#![no_main]

use haldir_core::{WatchLogFormat, parse_access_log_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_access_log_line(s, WatchLogFormat::Auto);
        let _ = parse_access_log_line(s, WatchLogFormat::CaddyJson);
        let _ = parse_access_log_line(s, WatchLogFormat::NginxCombined);
    }
});
