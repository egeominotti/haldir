//! The outer form of a token. The version of the key stood at its begin, and is 1 almost everywhere, so tokens of all nodes
//! began with `AQ`; the last character held two bits and was one of four. Now both are hidden with the secret of the node, and
//! nothing about a token tells where it comes from. Tokens of the old form, which are in files and logs, still count.


use super::crypto::{
    STATELESS_MAC_LEN, STATELESS_MAC_OFFSET, STATELESS_TOKEN_B64_LEN, compute_stateless_mac,
};
use super::{CanaryId, CanaryKind, KeyRing, encode_stateless_frame_bytes, parse_stateless_frame_bytes};
use subtle::ConstantTimeEq;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// Bits of the last character that carry nothing.
const SPARE: u8 = 0x0f;

/// What hides version and id, and fills the spare bits.
fn mask(secret: &[u8; 32], mac: &[u8; STATELESS_MAC_LEN]) -> ([u8; STATELESS_MAC_OFFSET], u8) {
    let digest = blake3::Hasher::new_keyed(secret).update(b"token mask\0").update(mac).finalize();
    let mut head = [0u8; STATELESS_MAC_OFFSET];
    head.copy_from_slice(&digest.as_bytes()[..STATELESS_MAC_OFFSET]);
    (head, digest.as_bytes()[STATELESS_MAC_OFFSET] & SPARE)
}

/// Hides, or shows again.
fn turn(head: [u8; STATELESS_MAC_OFFSET], version: u8, id: CanaryId) -> (u8, CanaryId) {
    let [first, rest @ ..] = head;
    let mut out = id.0;
    for (byte, hide) in out.iter_mut().zip(rest) { *byte ^= hide; }
    (version ^ first, CanaryId(out))
}

pub(super) fn mint(keyring: &KeyRing, kind: CanaryKind, id: CanaryId, scope: &str) -> Option<[u8; STATELESS_TOKEN_B64_LEN]> {
    let (version, secret) = (keyring.active_version, &keyring.active_secret);
    let mac = compute_stateless_mac(secret, version, kind, id, scope)?;
    let (head, spare) = mask(secret, &mac);
    let (version, id) = turn(head, version, id);
    let mut token = encode_stateless_frame_bytes(version, id, mac)?;
    let last = token.last_mut()?;
    *last = *ALPHABET.get(usize::from(value(*last)? | spare))?;
    Some(token)
}

fn value(sign: u8) -> Option<u8> {
    ALPHABET.iter().position(|&known| known == sign).and_then(|at| u8::try_from(at).ok())
}

/// A text that may be a token. Its MAC has not been looked at.
pub(super) struct Candidate<'a> {
    keyring: &'a KeyRing,
    first: u8,
    hidden: CanaryId,
    mac: [u8; STATELESS_MAC_LEN],
    last_spare: u8,
}

impl<'a> Candidate<'a> {
    pub(super) fn read(keyring: &'a KeyRing, text: &str) -> Option<Self> {
        let token: &[u8; STATELESS_TOKEN_B64_LEN] = text.as_bytes().try_into().ok()?;
        let last = value(*token.last()?)?;
        let last_spare = last & SPARE;
        let mut whole = *token;
        *whole.last_mut()? = *ALPHABET.get(usize::from(last & !SPARE))?;
        let (first, hidden, mac) = parse_stateless_frame_bytes(&whole)?;
        let matches_new = keyring.keys().any(|(version, secret)| {
            let (head, spare) = mask(secret, &mac);
            let (found, _) = turn(head, first, hidden);
            found == version && spare == last_spare
        });
        let matches_old = last_spare == 0 && keyring.secret_for_version(first).is_some();
        (matches_new || matches_old).then_some(Self { keyring, first, hidden, mac, last_spare })
    }

    /// The id, if the token was minted for this kind and this scope.
    pub(super) fn verify(&self, kind: CanaryKind, scope: &str) -> Option<CanaryId> {
        for (version, secret) in self.keyring.keys() {
            let (head, spare) = mask(secret, &self.mac);
            let (found, id) = turn(head, self.first, self.hidden);
            if found == version
                && spare == self.last_spare
                && let Some(mac) = compute_stateless_mac(secret, version, kind, id, scope)
                && bool::from(self.mac.ct_eq(&mac))
            {
                return Some(id);
            }
        }
        if self.last_spare == 0
            && let Some(secret) = self.keyring.secret_for_version(self.first)
            && let Some(mac) =
                compute_stateless_mac(secret, self.first, kind, self.hidden, scope)
            && bool::from(self.mac.ct_eq(&mac))
        {
            return Some(self.hidden);
        }
        None
    }
}
