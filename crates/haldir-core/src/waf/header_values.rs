//! The headers of which applications use the value.

use super::decode::{STACK_DECODE_BYTES, visit_cookie_values};
use super::{MAX_FIELD_SCAN_BYTES, WafFinding, detect_in_text, inspect_slice};
use crate::policy::WafConfig;

pub(super) fn inspect_headers(
    cfg: &WafConfig,
    headers: &[(&str, &str)],
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("user-agent") {
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), false, MAX_FIELD_SCAN_BYTES, "header:user-agent", stack, scratch) {
                return Some(f);
            }
        } else if name.eq_ignore_ascii_case("referer") {
            let has_query = val.contains('?');
            // The backend gets the header as it was sent, but who takes its query apart reads `+` as a blank.
            // When there is no `%` or `+`, `inspect_slice` below already scans `as_sent` verbatim.
            if has_query {
                let as_sent = val.as_bytes().get(..MAX_FIELD_SCAN_BYTES).unwrap_or(val.as_bytes());
                if (as_sent.contains(&b'%') || as_sent.contains(&b'+'))
                    && let Some((kind, fingerprint)) = detect_in_text(cfg, as_sent, false)
                {
                    return Some(WafFinding { kind, fingerprint, location: "header:referer" });
                }
            }
            if let Some(f) = inspect_slice(cfg, val.as_bytes(), has_query, MAX_FIELD_SCAN_BYTES, "header:referer", stack, scratch) {
                return Some(f);
            }
        } else if name.eq_ignore_ascii_case("cookie")
            && let Some(f) = visit_cookie_values(val, |v| {
                inspect_slice(cfg, v, false, MAX_FIELD_SCAN_BYTES, "header:cookie", stack, scratch)
            })
        {
            return Some(f);
        }
    }
    None
}
