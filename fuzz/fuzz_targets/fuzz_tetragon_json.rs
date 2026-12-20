#![no_main]

use haldir_tetragon::{TetragonFilterConfig, map_json_event, map_json_event_with_forensics};
use libfuzzer_sys::fuzz_target;

fn check_line(line: &str, cfg: &TetragonFilterConfig) {
    let plain = map_json_event(line, cfg);
    let forensic = map_json_event_with_forensics(line, cfg);
    assert_eq!(plain.is_ok(), forensic.is_ok());
    if let (Ok(a), Ok(b)) = (plain, forensic) {
        assert_eq!(a, b.map(|mapped| mapped.observation));
    }
}

fuzz_target!(|data: &[u8]| {
    let cfg = TetragonFilterConfig::default();
    if let Ok(exact) = std::str::from_utf8(data) {
        check_line(exact, &cfg);
    }
    let lossy = String::from_utf8_lossy(data);
    for line in lossy.lines().take(16) {
        check_line(line, &cfg);
    }
});
