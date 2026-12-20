#![no_main]

use haldir_core::PassiveOnlySanitizer;
use libfuzzer_sys::fuzz_target;

fn check(raw: &str, origin: &str) {
    if let Ok(safe) = PassiveOnlySanitizer::sanitize(raw, origin) {
        assert_eq!(safe.as_str(), raw);
    }
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (origin, payload) = match text.split_once('\0') {
        Some((orig, body)) => (orig, body),
        None => ("https://example.com", text.as_ref()),
    };

    check(payload, origin);
    check(payload, "https://example.com");
    check(payload, "");

    if let Ok(exact) = std::str::from_utf8(data) {
        check(exact, "https://example.com");
    }
});
