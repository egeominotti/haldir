use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{CanaryId, CanaryKind, KeyRing, encode_stateless_frame_bytes};

type HmacSha256 = Hmac<Sha256>;

const STATELESS_DOMAIN: &[u8] = b"haldir-canary-v1\0";
pub(super) const AWS_AKIA_DOMAIN: &[u8] = b"haldir-aws-akia-v1\0";
pub(super) const AWS_SECRET_DOMAIN: &[u8] = b"haldir-aws-secret-v1\0";

pub(super) const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub(super) const STATELESS_ID_OFFSET: usize = 1;
pub(super) const STATELESS_MAC_OFFSET: usize = 9;
pub(super) const STATELESS_MAC_LEN: usize = 16;
pub(super) const STATELESS_RAW_LEN: usize = 1 + 8 + STATELESS_MAC_LEN; // 25 bytes
pub(super) const STATELESS_DECODE_BUF_LEN: usize = 27; // URL_SAFE_NO_PAD estimate for 34 chars
pub(super) const STATELESS_TOKEN_B64_LEN: usize = 34; // ceil(25 / 3) * 4 without padding
pub(super) const AWS_AKIA_TOTAL_LEN: usize = 20;
pub(super) const AWS_AKIA_SUFFIX_LEN: usize = 16;
pub(super) const AWS_SECRET_RAW_LEN: usize = 30; // 30 bytes -> exact 40 chars standard base64 without padding

pub(super) struct ParsedStateless<'a> {
    pub(super) version: u8,
    pub(super) canary_id: CanaryId,
    pub(super) provided_mac: [u8; STATELESS_MAC_LEN],
    pub(super) secret: &'a [u8; 32],
}

impl ParsedStateless<'_> {
    pub(super) fn verify_mac(&self, expected_kind: CanaryKind, scope: &str) -> bool {
        let Some(expected_mac) = compute_stateless_mac(
            self.secret,
            self.version,
            expected_kind,
            self.canary_id,
            scope,
        ) else {
            return false;
        };
        bool::from(self.provided_mac.ct_eq(&expected_mac))
    }
}

pub(super) fn compute_stateless_mac(
    secret: &[u8; 32],
    version: u8,
    kind: CanaryKind,
    canary_id: CanaryId,
    scope: &str,
) -> Option<[u8; STATELESS_MAC_LEN]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(STATELESS_DOMAIN);
    mac.update(&[version, kind.tag()]);
    mac.update(&canary_id.0);
    mac.update(&(scope.len() as u64).to_le_bytes());
    mac.update(scope.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let tag_slice = bytes.get(..STATELESS_MAC_LEN)?;
    tag_slice.try_into().ok()
}

pub(super) fn mint_stateless_bytes_with_keyring(
    keyring: &KeyRing,
    kind: CanaryKind,
    canary_id: CanaryId,
    scope: &str,
) -> Option<[u8; STATELESS_TOKEN_B64_LEN]> {
    let version = keyring.active_version;
    let mac_tag =
        compute_stateless_mac(&keyring.active_secret, version, kind, canary_id, scope)?;
    encode_stateless_frame_bytes(version, canary_id, mac_tag)
}

pub(super) fn compute_domain_hmac(
    secret: &[u8; 32],
    domain: &[u8],
    version: u8,
    canary_id: CanaryId,
) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(domain);
    mac.update(&[version]);
    mac.update(&canary_id.0);
    let bytes = mac.finalize().into_bytes();
    bytes.as_slice().try_into().ok()
}

pub(super) fn hash_token(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

const fn is_base32_char(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'2'..=b'7')
}

fn is_valid_aws_akia(key: &str) -> bool {
    key.len() == AWS_AKIA_TOTAL_LEN
        && key.starts_with("AKIA")
        && key.bytes().skip(4).all(is_base32_char)
}

pub(super) fn extract_sigv4_access_key(params: &str) -> Option<&str> {
    for part in params.split(',') {
        let Some((raw_key, raw_val)) = part.split_once('=') else {
            continue;
        };
        if !raw_key.trim().eq_ignore_ascii_case("Credential") {
            continue;
        }
        let Some(access_key) = raw_val.trim().split('/').next() else {
            continue;
        };
        if is_valid_aws_akia(access_key) {
            return Some(access_key);
        }
    }
    None
}
