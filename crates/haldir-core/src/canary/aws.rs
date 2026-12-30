//! AWS key pairs. A real key carries the number of its account, and tools that look for secrets read
//! it there. So a key says the same account as the decoy around it, and every key of the invented
//! account is known to be one of ours without a list of them.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use super::crypto::{
    AWS_AKIA_DOMAIN, AWS_AKIA_SUFFIX_LEN, AWS_AKIA_TOTAL_LEN, AWS_SECRET_DOMAIN, AWS_SECRET_RAW_LEN,
    BASE32_ALPHABET, compute_domain_hmac, hash_token,
};
use super::{CanaryEngine, CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, RegisteredCanary};

/// Begin of every id that fits into a key. The other five bytes are what the key has room for.
const ID_START: [u8; 3] = *b"aws";
const TAG_BITS: u32 = 39;
const TAG: u64 = (1 << TAG_BITS) - 1;
const ACCOUNT: u64 = (1 << 40) - 1;

/// Id for an AWS key of the invented account. `what` says which one.
pub fn aws_canary_id(node_secret: &[u8; 32], what: &[u8]) -> CanaryId {
    let digest = blake3::Hasher::new_keyed(node_secret).update(b"aws key\0").update(what).finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    id_of(u64::from_be_bytes(bytes) & TAG)
}

fn id_of(tag: u64) -> CanaryId {
    let mut id = tag.to_be_bytes();
    id[..3].copy_from_slice(&ID_START);
    CanaryId(id)
}

fn tag_of(id: CanaryId) -> Option<u64> {
    let tag = u64::from_be_bytes(id.0) & 0xff_ffff_ffff;
    (id.0.starts_with(&ID_START) && tag <= TAG).then_some(tag)
}

/// The 80 bits behind `AKIA`: a one, the account, the tag.
fn key_id(account: u64, tag: u64) -> String {
    let bits = (1u128 << 79) | (u128::from(account & ACCOUNT) << TAG_BITS) | u128::from(tag & TAG);
    let digits = (0..AWS_AKIA_SUFFIX_LEN).rev().map(|at| (bits >> (5 * at)) as usize & 0x1f);
    let digits = digits.filter_map(|digit| BASE32_ALPHABET.get(digit)).map(|&byte| char::from(byte));
    "AKIA".chars().chain(digits).collect()
}

fn read_key_id(key: &str) -> Option<(u64, u64)> {
    let digits = key.strip_prefix("AKIA").filter(|digits| digits.len() == AWS_AKIA_SUFFIX_LEN)?;
    let bits = digits.bytes().try_fold(0u128, |bits, byte| {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return None,
        };
        Some((bits << 5) | u128::from(digit))
    })?;
    (bits >> 79 == 1).then_some(((bits >> TAG_BITS) as u64 & ACCOUNT, bits as u64 & TAG))
}

impl CanaryEngine {
    /// Sets the invented account ([`crate::Company::account`]). From then on every key of it counts as
    /// planted, and [`Self::mint_aws_keypair`] encodes it into those with an id from [`aws_canary_id`].
    pub fn set_aws_account(&mut self, account: u64) {
        self.aws_account = Some(account);
    }

    /// Deterministically derives a realistic 20-char AWS access key (`AKIA` + 16 Base32 chars)
    /// and a 40-char HMAC-derived secret access key from the active keyring secret.
    ///
    /// `created_at_ms` is initialized to `0` to keep `haldir-core` pure Sans-IO; callers
    /// stamp the persistence timestamp before storing in SQLite.
    pub fn mint_aws_keypair(&self, canary_id: CanaryId) -> RegisteredCanary {
        let keyring = &self.keyring;
        let derive = |domain| {
            compute_domain_hmac(&keyring.active_secret, domain, keyring.active_version, canary_id)
                .unwrap_or([0u8; 32])
        };
        let token = if let (Some(account), Some(tag)) = (self.aws_account, tag_of(canary_id)) {
            key_id(account, tag)
        } else {
            let digits = derive(AWS_AKIA_DOMAIN).into_iter().take(AWS_AKIA_SUFFIX_LEN);
            let digits = digits.filter_map(|byte| BASE32_ALPHABET.get(usize::from(byte & 0x1f)));
            "AKIA".chars().chain(digits.map(|&byte| char::from(byte))).collect()
        };
        let secret = derive(AWS_SECRET_DOMAIN);
        RegisteredCanary {
            id: canary_id,
            kind: CanaryKind::AwsAccessKey,
            token,
            secret: Some(STANDARD_NO_PAD.encode(secret.get(..AWS_SECRET_RAW_LEN).unwrap_or(&[]))),
            scope: DEFAULT_AWS_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: 0,
        }
    }

    /// Matches a registered key, or any key of the invented account.
    pub(super) fn match_aws(&self, access_key: &str, source: &str) -> Option<CanaryMatch> {
        if access_key.len() != AWS_AKIA_TOTAL_LEN {
            return None;
        }
        if let Some(found) = self.match_static(CanaryKind::AwsAccessKey, access_key, source) {
            return Some(found);
        }
        let (account, tag) = read_key_id(access_key)?;
        let canary_id = id_of(tag);
        let ours = self.aws_account == Some(account);
        if !ours || self.static_by_id.get(&canary_id).is_some_and(|canary| canary.revoked) {
            return None;
        }
        Some(CanaryMatch {
            canary_id,
            kind: CanaryKind::AwsAccessKey,
            token_hash: hash_token(access_key),
            source: source.to_owned(),
        })
    }
}
