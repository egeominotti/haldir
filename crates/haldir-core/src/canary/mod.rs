use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;

mod crypto;
#[cfg(kani)]
mod kani_proofs;
mod scan;
mod scan_match;
pub mod stealth;
mod types;

pub use stealth::{
    POLYMORPHIC_BAIT_BUCKET_SECS, STEALTH_BAIT_PREFIXES, derive_polymorphic_canary_id,
    derive_ssh_default_credentials, derive_stealth_bait_prefix, format_stealth_bait_path,
    format_stealth_html_comment, format_stealth_link_header, polymorphic_time_bucket,
    stealth_anchor_label, stealth_json_ld_metadata,
};

pub use types::{
    CanaryId, CanaryKind, CanaryMatch, DEFAULT_AWS_SCOPE, DEFAULT_HTTP_API_KEY_SCOPE,
    DEFAULT_HTTP_BEARER_SCOPE, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE, KeyRing,
    RegisteredCanary,
};

use crypto::{
    AWS_AKIA_DOMAIN, AWS_AKIA_SUFFIX_LEN, AWS_AKIA_TOTAL_LEN, AWS_SECRET_DOMAIN,
    AWS_SECRET_RAW_LEN, BASE32_ALPHABET, STATELESS_DECODE_BUF_LEN, STATELESS_ID_OFFSET,
    STATELESS_MAC_OFFSET, STATELESS_RAW_LEN, STATELESS_TOKEN_B64_LEN, compute_domain_hmac,
    compute_stateless_mac, hash_token,
};

const fn kind_index(kind: CanaryKind) -> usize {
    match kind {
        CanaryKind::Route => 0,
        CanaryKind::BearerToken => 1,
        CanaryKind::ApiKey => 2,
        CanaryKind::AwsAccessKey => 3,
        CanaryKind::SshPubKey => 4,
        CanaryKind::SemanticNonce => 5,
        CanaryKind::McpBaitTool => 6,
    }
}

/// Pure Sans-IO hybrid cryptographic canary engine combining stateless HMAC tokens
/// with a revocable in-memory registry for fixed-format artifacts (AWS `AKIA`, SSH fingerprints).
#[derive(Debug, Clone)]
pub struct CanaryEngine {
    keyring: KeyRing,
    static_by_id: HashMap<CanaryId, RegisteredCanary>,
    /// Active (non-revoked) `(kind, sha256(token))` index mapped to registration-ordered
    /// IDs so latest-wins lookup is O(1) and revoking a duplicate falls back cleanly.
    static_index: HashMap<(CanaryKind, [u8; 32]), Vec<CanaryId>>,
    /// Active (non-revoked) static canary counts indexed by [`kind_index`] so hot-path
    /// lookups skip SHA-256 hashing whenever no static canary of that kind is registered.
    static_kind_counts: [usize; 8],
}

impl CanaryEngine {
    /// Constructs a canary engine from a versioned [`KeyRing`] and pre-loaded static canaries.
    pub fn new(keyring: KeyRing, static_canaries: Vec<RegisteredCanary>) -> Self {
        let capacity = static_canaries.len();
        let mut engine = Self {
            keyring,
            static_by_id: HashMap::with_capacity(capacity),
            static_index: HashMap::with_capacity(capacity),
            static_kind_counts: [0; 8],
        };
        for canary in static_canaries {
            engine.register_static(canary);
        }
        engine
    }

    /// Mints a stateless 34-character URL-safe base64 token encoding:
    /// `key_version (1B) || canary_id (8B) || truncated HMAC-SHA256 (16B)`.
    pub fn mint_stateless(&self, kind: CanaryKind, canary_id: CanaryId, scope: &str) -> String {
        mint_stateless_with_keyring(&self.keyring, kind, canary_id, scope)
    }

    /// Verifies a stateless canary token in constant time using `subtle::ConstantTimeEq`.
    pub fn verify_stateless(
        &self,
        expected_kind: CanaryKind,
        token: &str,
        scope: &str,
    ) -> Option<CanaryId> {
        let canary_id = verify_stateless_with_keyring(&self.keyring, expected_kind, token, scope)?;
        if self.static_by_id.get(&canary_id).is_some_and(|c| c.revoked) {
            return None;
        }
        Some(canary_id)
    }

    /// Deterministically derives a realistic 20-char AWS access key (`AKIA` + 16 Base32 chars)
    /// and a 40-char HMAC-derived secret access key from the active keyring secret.
    ///
    /// `created_at_ms` is initialized to `0` to keep `haldir-core` pure Sans-IO; callers
    /// stamp the persistence timestamp before storing in SQLite.
    pub fn mint_aws_keypair(&self, canary_id: CanaryId) -> RegisteredCanary {
        let version = self.keyring.active_version;
        let id_digest =
            compute_domain_hmac(&self.keyring.active_secret, AWS_AKIA_DOMAIN, version, canary_id)
                .unwrap_or([0u8; 32]);
        let secret_digest = compute_domain_hmac(
            &self.keyring.active_secret,
            AWS_SECRET_DOMAIN,
            version,
            canary_id,
        )
        .unwrap_or([0u8; 32]);

        let mut access_key_id = String::with_capacity(AWS_AKIA_TOTAL_LEN);
        access_key_id.push_str("AKIA");
        for &byte in id_digest.iter().take(AWS_AKIA_SUFFIX_LEN) {
            let idx = usize::from(byte & 0x1F);
            if let Some(&ch) = BASE32_ALPHABET.get(idx) {
                access_key_id.push(char::from(ch));
            }
        }

        let secret_slice = secret_digest.get(..AWS_SECRET_RAW_LEN).unwrap_or(&[]);
        let secret_access_key = STANDARD_NO_PAD.encode(secret_slice);

        RegisteredCanary {
            id: canary_id,
            kind: CanaryKind::AwsAccessKey,
            token: access_key_id,
            secret: Some(secret_access_key),
            scope: DEFAULT_AWS_SCOPE.to_owned(),
            revoked: false,
            created_at_ms: 0,
        }
    }

    /// Inserts or updates a static canary entry in the in-memory lookup table.
    ///
    /// If multiple active entries share the same `(kind, token)`, lookups are
    /// deterministic and return the most recently registered active entry.
    pub fn register_static(&mut self, canary: RegisteredCanary) {
        if let Some(prev) = self.static_by_id.remove(&canary.id)
            && !prev.revoked
        {
            self.remove_from_index(prev.kind, hash_token(&prev.token), prev.id);
        }

        if !canary.revoked {
            let key = (canary.kind, hash_token(&canary.token));
            let ids = self.static_index.entry(key).or_default();
            let was_present = ids.contains(&canary.id);
            ids.retain(|existing| *existing != canary.id);
            ids.push(canary.id);
            if !was_present {
                let slot = &mut self.static_kind_counts[kind_index(canary.kind)];
                *slot = slot.saturating_add(1);
            }
        }

        self.static_by_id.insert(canary.id, canary);
    }

    pub(super) fn has_active_static(&self, kind: CanaryKind) -> bool {
        self.static_kind_counts[kind_index(kind)] > 0
    }

    /// Returns `true` if a static canary with `id` is registered (whether active or revoked).
    pub fn has_canary(&self, id: CanaryId) -> bool {
        self.static_by_id.contains_key(&id)
    }

    /// Revokes a registered static canary by ID. Returns `true` if the canary existed and
    /// transitioned from active to revoked, or `false` if absent or already revoked.
    pub fn revoke(&mut self, id: CanaryId) -> bool {
        let Some(canary) = self.static_by_id.get_mut(&id) else {
            return false;
        };
        if canary.revoked {
            return false;
        }
        canary.revoked = true;
        let kind = canary.kind;
        let token_hash = hash_token(&canary.token);
        self.remove_from_index(kind, token_hash, id);
        true
    }

    fn remove_from_index(&mut self, kind: CanaryKind, token_hash: [u8; 32], id: CanaryId) {
        let key = (kind, token_hash);
        let (removed, should_remove_bucket) = if let Some(ids) = self.static_index.get_mut(&key) {
            let before = ids.len();
            ids.retain(|existing| *existing != id);
            (before.saturating_sub(ids.len()), ids.is_empty())
        } else {
            (0, false)
        };
        if removed > 0 {
            let slot = &mut self.static_kind_counts[kind_index(kind)];
            *slot = slot.saturating_sub(removed);
        }
        if should_remove_bucket {
            self.static_index.remove(&key);
        }
    }
}

pub(super) fn encode_stateless_frame_bytes(
    version: u8,
    canary_id: CanaryId,
    mac_tag: [u8; crypto::STATELESS_MAC_LEN],
) -> Option<[u8; STATELESS_TOKEN_B64_LEN]> {
    let mut raw = [0u8; STATELESS_RAW_LEN];
    raw[0] = version;
    raw[STATELESS_ID_OFFSET..STATELESS_MAC_OFFSET].copy_from_slice(&canary_id.0);
    raw[STATELESS_MAC_OFFSET..STATELESS_RAW_LEN].copy_from_slice(&mac_tag);
    let mut out = [0u8; STATELESS_TOKEN_B64_LEN];
    let written = URL_SAFE_NO_PAD.encode_slice(raw, &mut out).ok()?;
    (written == STATELESS_TOKEN_B64_LEN).then_some(out)
}

pub(super) fn encode_stateless_frame(
    version: u8,
    canary_id: CanaryId,
    mac_tag: [u8; crypto::STATELESS_MAC_LEN],
) -> String {
    let Some(bytes) = encode_stateless_frame_bytes(version, canary_id, mac_tag) else {
        return String::new();
    };
    String::from_utf8(bytes.to_vec()).unwrap_or_default()
}

pub(super) fn parse_stateless_frame_bytes(
    bytes: &[u8],
) -> Option<(u8, CanaryId, [u8; crypto::STATELESS_MAC_LEN])> {
    if bytes.len() != STATELESS_TOKEN_B64_LEN {
        return None;
    }

    let mut buf = [0u8; STATELESS_DECODE_BUF_LEN];
    let written = URL_SAFE_NO_PAD.decode_slice(bytes, &mut buf).ok()?;
    if written != STATELESS_RAW_LEN {
        return None;
    }

    let raw = buf.get(..STATELESS_RAW_LEN)?;
    let &version = raw.first()?;
    let id_slice = raw.get(STATELESS_ID_OFFSET..STATELESS_MAC_OFFSET)?;
    let mac_slice = raw.get(STATELESS_MAC_OFFSET..STATELESS_RAW_LEN)?;
    let id_bytes: [u8; 8] = id_slice.try_into().ok()?;
    let mac_bytes: [u8; crypto::STATELESS_MAC_LEN] = mac_slice.try_into().ok()?;
    Some((version, CanaryId(id_bytes), mac_bytes))
}

pub(super) fn parse_stateless_frame(
    token: &str,
) -> Option<(u8, CanaryId, [u8; crypto::STATELESS_MAC_LEN])> {
    parse_stateless_frame_bytes(token.as_bytes())
}

pub(super) fn mint_stateless_with_keyring(
    keyring: &KeyRing,
    kind: CanaryKind,
    canary_id: CanaryId,
    scope: &str,
) -> String {
    let version = keyring.active_version;
    let Some(mac_tag) =
        compute_stateless_mac(&keyring.active_secret, version, kind, canary_id, scope)
    else {
        return String::new();
    };
    encode_stateless_frame(version, canary_id, mac_tag)
}

pub(super) fn verify_stateless_with_keyring(
    keyring: &KeyRing,
    expected_kind: CanaryKind,
    token: &str,
    scope: &str,
) -> Option<CanaryId> {
    let (version, canary_id, provided_mac) = parse_stateless_frame(token)?;
    let secret = keyring.secret_for_version(version)?;
    let expected_mac = compute_stateless_mac(secret, version, expected_kind, canary_id, scope)?;

    if bool::from(provided_mac.ct_eq(&expected_mac)) {
        Some(canary_id)
    } else {
        None
    }
}
