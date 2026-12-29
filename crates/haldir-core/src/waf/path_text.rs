//! Values in the path of a request: `/product/42/reviews` of most sites today is what
//! `/product.php?id=42&tab=reviews` was before, and reaches the same database.

use super::decode::STACK_DECODE_BYTES;
use super::{MAX_FIELD_SCAN_BYTES, WafFinding, inspect_slice};
use crate::policy::WafConfig;

pub(super) const LOCATION: &str = "path";

/// Runs every detector on the path as one text, since a payload may hold slashes of its own, and on
/// each segment, since some payloads show only from the start of their value (`42 or 1=1`).
pub(super) fn inspect_path(
    cfg: &WafConfig,
    path: &str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    let path = path.as_bytes();
    let path = path.get(..MAX_FIELD_SCAN_BYTES).unwrap_or(path);
    if is_plain(path) {
        return None;
    }
    let mut inspect = |text: &[u8]| inspect_slice(cfg, text, false, MAX_FIELD_SCAN_BYTES, LOCATION, stack, scratch);
    inspect(path).or_else(|| segments(path).filter(|segment| !is_plain(segment)).find_map(inspect))
}

/// Whether `text` has only characters without which no payload can do.
pub(super) fn is_plain(text: &[u8]) -> bool {
    text.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b',' | b':' | b'@'))
}

/// `/**/` is a blank to a database and ends no segment.
fn segments(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(path);
    std::iter::from_fn(move || {
        let text = rest?;
        let ends = |at: usize| {
            let is_star = |i: Option<usize>| i.and_then(|i| text.get(i)) == Some(&b'*');
            text.get(at) == Some(&b'/') && !is_star(at.checked_sub(1)) && !is_star(Some(at + 1))
        };
        let end = (0..text.len()).find(|&at| ends(at));
        rest = end.and_then(|at| text.get(at + 1..));
        text.get(..end.unwrap_or(text.len()))
    })
}
