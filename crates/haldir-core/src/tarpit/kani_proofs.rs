use super::*;

#[kani::proof]
#[kani::unwind(12)]
pub fn verify_passive_sanitizer_blocks_active_offense() {
    assert!(PassiveOnlySanitizer::sanitize("/dev/tcp/1/1", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("/dev/udp/1/1", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("ncat", "http://a").is_err());
    assert!(PassiveOnlySanitizer::sanitize("mkfifo", "http://a").is_err());
}

#[kani::proof]
#[kani::unwind(16)]
pub fn verify_passive_sanitizer_escape_normalization() {
    assert_eq!(escape::normalize_escapes("a\\/b").as_deref(), Some("a/b"));
    assert_eq!(escape::normalize_escapes("ok"), None);
}

#[kani::proof]
#[kani::unwind(16)]
pub fn verify_passive_sanitizer_parse_origin() {
    assert!(urls::parse_origin("http://x@a").is_none());
    assert!(urls::parse_origin("ftp://a").is_none());
    assert!(urls::parse_origin("http://a:80").is_some());
}
