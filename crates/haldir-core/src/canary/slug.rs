//! Names of authors that WordPress never had. Plugins that hide the logins of a site put hashes in their place, and so do we:
//! 32 hexadecimal digits, in which nobody but the node sees the id.

use subtle::ConstantTimeEq;

use super::crypto::{compute_stateless_mac, hash_token};
use super::{CanaryEngine, CanaryId, CanaryKind, CanaryMatch};

const LEN: usize = 32;
const SCOPE: &str = "http:author";

fn parts(secret: &[u8; 32], version: u8, id: CanaryId) -> Option<([u8; 8], [u8; 8])> {
    let mac = compute_stateless_mac(secret, version, CanaryKind::Route, id, SCOPE)?;
    let tag: [u8; 8] = mac.get(..8)?.try_into().ok()?;
    Some((turn(secret, tag, id.0), tag))
}

/// Hides an id, or shows it again.
fn turn(secret: &[u8; 32], tag: [u8; 8], mut id: [u8; 8]) -> [u8; 8] {
    let digest = blake3::Hasher::new_keyed(secret).update(b"author mask\0").update(&tag).finalize();
    for (byte, hide) in id.iter_mut().zip(digest.as_bytes()) { *byte ^= hide; }
    id
}

impl CanaryEngine {
    pub fn mint_author(&self, id: CanaryId) -> String {
        let (version, secret) = (self.keyring.active_version, &self.keyring.active_secret);
        let (hidden, tag) = parts(secret, version, id).unwrap_or_default();
        hidden.iter().chain(&tag).map(|byte| format!("{byte:02x}")).collect()
    }

    /// Looks at the part behind `/author/` only: elsewhere sites have hashes of their own.
    pub(super) fn scan_author(&self, path: &str) -> Option<CanaryMatch> {
        let at = path.find("/author/")? + "/author/".len();
        let name = path.get(at..)?.split('/').next().filter(|name| name.len() == LEN)?;
        let mut raw = [0u8; LEN / 2];
        for (byte, digits) in raw.iter_mut().zip(name.as_bytes().as_chunks::<2>().0) {
            let digit = |digit: u8| char::from(digit).to_digit(16).and_then(|digit| u8::try_from(digit).ok());
            *byte = digit(digits[0])? << 4 | digit(digits[1])?;
        }
        let (hidden, tag): ([u8; 8], [u8; 8]) = (raw.get(..8)?.try_into().ok()?, raw.get(8..)?.try_into().ok()?);
        let id = self.keyring.keys().find_map(|(version, secret)| {
            let id = CanaryId(turn(secret, tag, hidden));
            let (_, expected) = parts(secret, version, id)?;
            bool::from(expected.ct_eq(&tag)).then_some(id)
        })?;
        if self.static_by_id.get(&id).is_some_and(|canary| canary.revoked) { return None; }
        Some(CanaryMatch { canary_id: id, kind: CanaryKind::Route, token_hash: hash_token(name), source: "path".to_owned() })
    }
}
