//! `X-Request-Id`: a number that never comes twice and says nothing, as proxies and frameworks write it. It once was the token of
//! the bait link, and whoever compared the two headers knew what was in front of the site.

use std::cell::RefCell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderValue;

static NEXT: AtomicU64 = AtomicU64::new(0);
static STARTED: OnceLock<u128> = OnceLock::new();
/// Every request needs one, and 32 of them at once cost hardly more than one.
const AT_ONCE: usize = 32 * 16;
thread_local! {
    /// Random bytes, and how many of them are used up.
    static READY: RefCell<([u8; AT_ONCE], usize)> = const { RefCell::new(([0; AT_ONCE], AT_ONCE)) };
}

fn random(node_secret: &[u8; 32]) -> [u8; 16] {
    READY.with_borrow_mut(|(ready, used)| {
        let found = ready.get(*used..).and_then(|left| left.first_chunk::<16>()).copied();
        if let Some(id) = found { *used += 16; return id; }
        let started = STARTED.get_or_init(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_nanos()));
        let mut hasher = blake3::Hasher::new_keyed(node_secret);
        hasher.update(b"request id\0").update(&started.to_le_bytes()).update(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        hasher.finalize_xof().fill(ready);
        *used = 16;
        ready.first_chunk().copied().unwrap_or_default()
    })
}

/// Some nodes write it with dashes and some without, but each always in the same way.
pub(crate) fn request_id(node_secret: &[u8; 32]) -> Option<HeaderValue> {
    let mut id = random(node_secret);
    let with_dashes = node_secret.iter().fold(0u8, |sum, byte| sum ^ byte) % 2 == 0;
    // Version 4, variant 1 (RFC 9562).
    if with_dashes { (id[6], id[8]) = (id[6] & 0x0f | 0x40, id[8] & 0x3f | 0x80); }
    let (mut text, mut at) = ([0u8; 36], 0);
    for (n, byte) in id.iter().enumerate() {
        if with_dashes && matches!(n, 4 | 6 | 8 | 10) { text[at] = b'-'; at += 1; }
        for digit in [byte >> 4, byte & 15] { text[at] = if digit < 10 { b'0' + digit } else { b'a' + digit - 10 }; at += 1; }
    }
    HeaderValue::from_bytes(text.get(..at)?).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::request_id;

    #[test]
    fn it_never_comes_twice_and_has_one_form_on_each_node() {
        let mut lens = BTreeSet::new();
        for node in 0..8u8 {
            let ids: Vec<String> = (0..200).map(|_| request_id(&[node, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1]).expect("id").to_str().expect("text").to_owned()).collect();
            assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 200);
            let len = ids[0].len();
            assert!(ids.iter().all(|id| id.len() == len && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')), "{ids:?}");
            if len == 36 { assert!(ids.iter().all(|id| id.as_bytes()[14] == b'4' && b"89ab".contains(&id.as_bytes()[19])), "{ids:?}"); }
            lens.insert(len);
        }
        assert_eq!(lens, BTreeSet::from([32, 36]));
    }
}
