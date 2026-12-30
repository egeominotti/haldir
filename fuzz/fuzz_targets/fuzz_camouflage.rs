#![no_main]

use haldir_core::{CamouflageProfile, CognitiveTarpit, MazeTemplate, normalize_path};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.splitn(4, '\0');
    let home_html = parts.next().unwrap_or("");
    let not_found_raw = parts.next();
    let headers_raw = parts.next().unwrap_or("");
    let tail = parts.next().unwrap_or("");

    let (origin, candidate_path) = match tail.split_once('\n') {
        Some((orig, path)) => (orig, path),
        None => ("https://example.com", tail),
    };

    let headers: Vec<(&str, &str)> = headers_raw
        .lines()
        .take(16)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();

    let not_found = not_found_raw.filter(|s| !s.is_empty());
    let profile = CamouflageProfile::extract_from_samples(home_html, not_found, &headers, origin);
    let tarpit = CognitiveTarpit::with_camouflage(
        [0x42; 32],
        origin,
        MazeTemplate::Enterprise,
        Some(profile),
    );

    let (candidate_path, query) = candidate_path.split_once('?').unwrap_or((candidate_path, ""));
    let now_ms = u64::from_le_bytes(std::array::from_fn(|i| data.get(i).copied().unwrap_or(0)));
    if let Ok(path) = normalize_path(candidate_path).or_else(|_| normalize_path("/catalog/item")) {
        for now_ms in [now_ms, now_ms % 4_102_444_800_000] {
            for is_json in [false, true] {
                assert!(!tarpit.page(&path, query, is_json, now_ms).content_type.is_empty());
            }
        }
    }
});
