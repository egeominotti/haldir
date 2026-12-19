use std::collections::HashMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::canonical::CanonicalPath;

type HmacSha256 = Hmac<Sha256>;

const STATELESS_DOMAIN: &[u8] = b"haldir-canary-v1\0";
const AWS_AKIA_DOMAIN: &[u8] = b"haldir-aws-akia-v1\0";
const AWS_SECRET_DOMAIN: &[u8] = b"haldir-aws-secret-v1\0";

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STATELESS_ID_OFFSET: usize = 1;
const STATELESS_MAC_OFFSET: usize = 9;
const STATELESS_MAC_LEN: usize = 16;
const STATELESS_RAW_LEN: usize = 1 + 8 + STATELESS_MAC_LEN; // 25 bytes
const STATELESS_DECODE_BUF_LEN: usize = 27; // URL_SAFE_NO_PAD estimate for 34 chars
const STATELESS_TOKEN_B64_LEN: usize = 34; // ceil(25 / 3) * 4 without padding
const AWS_AKIA_TOTAL_LEN: usize = 20;
const AWS_AKIA_SUFFIX_LEN: usize = 16;
const AWS_SECRET_RAW_LEN: usize = 30; // 30 bytes -> exact 40 chars standard base64 without padding

/// Default scope bound into stateless HTTP route canaries scanned from URI paths.
pub const DEFAULT_HTTP_ROUTE_SCOPE: &str = "http:route";
/// Default scope bound into stateless HTTP Bearer token canaries.
pub const DEFAULT_HTTP_BEARER_SCOPE: &str = "http:bearer";
/// Default scope bound into stateless HTTP API key canaries.
pub const DEFAULT_HTTP_API_KEY_SCOPE: &str = "http:api_key";
/// Default scope bound into stateless semantic nonce canaries embedded in paths, queries, or cookies.
pub const DEFAULT_HTTP_SEMANTIC_SCOPE: &str = "http:semantic";
/// Default scope assigned to minted AWS IAM decoy access keypairs.
pub const DEFAULT_AWS_SCOPE: &str = "aws:iam";

/// Compact 64-bit unique identifier for a cryptographic canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanaryId(pub [u8; 8]);

/// Category of decoy trap artifact tracked by Haldir.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryKind {
    Route,
    BearerToken,
    ApiKey,
    AwsAccessKey,
    SshPubKey,
    SemanticNonce,
    McpBaitTool,
}

impl CanaryKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Route => 1,
            Self::BearerToken => 2,
            Self::ApiKey => 3,
            Self::AwsAccessKey => 4,
            Self::SshPubKey => 5,
            Self::SemanticNonce => 6,
            Self::McpBaitTool => 7,
        }
    }
}

/// Stateful canary record suitable for SQLite persistence and in-memory matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredCanary {
    pub id: CanaryId,
    pub kind: CanaryKind,
    pub token: String,
    pub secret: Option<String>,
    pub scope: String,
    pub revoked: bool,
    pub created_at_ms: u64,
}

/// Verified canary match emitted by HTTP or SSH hot-path scanners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryMatch {
    pub canary_id: CanaryId,
    pub kind: CanaryKind,
    pub token_hash: [u8; 32],
    pub source: String,
}

/// Versioned HMAC secret ring enabling zero-downtime canary key rotation.
#[derive(Clone)]
pub struct KeyRing {
    active_version: u8,
    active_secret: [u8; 32],
    previous: Vec<(u8, [u8; 32])>,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let previous_versions: Vec<u8> = self.previous.iter().map(|(v, _)| *v).collect();
        f.debug_struct("KeyRing")
            .field("active_version", &self.active_version)
            .field("active_secret", &"<redacted>")
            .field("previous_versions", &previous_versions)
            .finish()
    }
}

impl KeyRing {
    /// Creates a new keyring with an active signing version and optional previous versions
    /// accepted during verification.
    pub fn new(active_version: u8, active_secret: [u8; 32], previous: Vec<(u8, [u8; 32])>) -> Self {
        Self {
            active_version,
            active_secret,
            previous,
        }
    }

    fn secret_for_version(&self, version: u8) -> Option<&[u8; 32]> {
        if version == self.active_version {
            return Some(&self.active_secret);
        }
        self.previous
            .iter()
            .find(|(v, _)| *v == version)
            .map(|(_, secret)| secret)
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
}

impl CanaryEngine {
    /// Constructs a canary engine from a versioned [`KeyRing`] and pre-loaded static canaries.
    pub fn new(keyring: KeyRing, static_canaries: Vec<RegisteredCanary>) -> Self {
        let capacity = static_canaries.len();
        let mut engine = Self {
            keyring,
            static_by_id: HashMap::with_capacity(capacity),
            static_index: HashMap::with_capacity(capacity),
        };
        for canary in static_canaries {
            engine.register_static(canary);
        }
        engine
    }

    /// Mints a stateless 34-character URL-safe base64 token encoding:
    /// `key_version (1B) || canary_id (8B) || truncated HMAC-SHA256 (16B)`.
    pub fn mint_stateless(&self, kind: CanaryKind, canary_id: CanaryId, scope: &str) -> String {
        let version = self.keyring.active_version;
        let Some(mac_tag) =
            compute_stateless_mac(&self.keyring.active_secret, version, kind, canary_id, scope)
        else {
            return String::new();
        };

        let mut raw = [0u8; STATELESS_RAW_LEN];
        raw[0] = version;
        raw[STATELESS_ID_OFFSET..STATELESS_MAC_OFFSET].copy_from_slice(&canary_id.0);
        raw[STATELESS_MAC_OFFSET..STATELESS_RAW_LEN].copy_from_slice(&mac_tag);
        URL_SAFE_NO_PAD.encode(raw)
    }

    /// Verifies a stateless canary token in constant time using `subtle::ConstantTimeEq`.
    pub fn verify_stateless(
        &self,
        expected_kind: CanaryKind,
        token: &str,
        scope: &str,
    ) -> Option<CanaryId> {
        if token.len() != STATELESS_TOKEN_B64_LEN {
            return None;
        }

        let mut buf = [0u8; STATELESS_DECODE_BUF_LEN];
        let written = URL_SAFE_NO_PAD.decode_slice(token.as_bytes(), &mut buf).ok()?;
        if written != STATELESS_RAW_LEN {
            return None;
        }

        let raw = buf.get(..STATELESS_RAW_LEN)?;
        let &version = raw.first()?;
        let id_slice = raw.get(STATELESS_ID_OFFSET..STATELESS_MAC_OFFSET)?;
        let provided_mac = raw.get(STATELESS_MAC_OFFSET..STATELESS_RAW_LEN)?;
        let id_bytes: [u8; 8] = id_slice.try_into().ok()?;
        let canary_id = CanaryId(id_bytes);

        let secret = self.keyring.secret_for_version(version)?;
        let expected_mac = compute_stateless_mac(secret, version, expected_kind, canary_id, scope)?;

        if bool::from(provided_mac.ct_eq(&expected_mac)) {
            Some(canary_id)
        } else {
            None
        }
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
            ids.retain(|existing| *existing != canary.id);
            ids.push(canary.id);
        }

        self.static_by_id.insert(canary.id, canary);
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
        let should_remove_bucket = if let Some(ids) = self.static_index.get_mut(&key) {
            ids.retain(|existing| *existing != id);
            ids.is_empty()
        } else {
            false
        };
        if should_remove_bucket {
            self.static_index.remove(&key);
        }
    }

    /// Scans HTTP canonical path, optional query string, and headers without touching or
    /// buffering any request body.
    ///
    /// Lower-severity `SemanticNonce` hits are held as a fallback and returned only if no
    /// higher-severity canary (`Route`, `AwsAccessKey`, `BearerToken`, `ApiKey`) matches
    /// anywhere in the path, query string, or headers.
    pub fn scan_http_headers_and_uri(
        &self,
        path: &CanonicalPath,
        query: Option<&str>,
        headers: &[(String, String)],
    ) -> Option<CanaryMatch> {
        let path_str = path.as_str();
        if let Some(m) = self.match_static(CanaryKind::Route, path_str, "path") {
            return Some(m);
        }

        let mut semantic_match: Option<CanaryMatch> = None;

        for segment in path_str.split('/') {
            if let Some(m) = self.scan_path_segment(segment, &mut semantic_match) {
                return Some(m);
            }
        }

        if let Some(q) = query {
            for pair in q.split('&') {
                let value = pair.split_once('=').map_or(pair, |(_, v)| v).trim();
                if value.is_empty() {
                    continue;
                }
                if let Some(m) =
                    self.check_stateless(CanaryKind::ApiKey, value, DEFAULT_HTTP_API_KEY_SCOPE, "query")
                {
                    return Some(m);
                }
                if let Some(m) = self.match_static(CanaryKind::ApiKey, value, "query") {
                    return Some(m);
                }
                if semantic_match.is_none() {
                    semantic_match = self.check_stateless(
                        CanaryKind::SemanticNonce,
                        value,
                        DEFAULT_HTTP_SEMANTIC_SCOPE,
                        "query",
                    );
                }
            }
        }

        for (name, value) in headers {
            if name.eq_ignore_ascii_case("authorization") {
                if let Some(m) = self.scan_authorization_header(value) {
                    return Some(m);
                }
            } else if name.eq_ignore_ascii_case("x-api-key") {
                let candidate = value.trim();
                if candidate.is_empty() {
                    continue;
                }
                if let Some(m) = self.check_stateless(
                    CanaryKind::ApiKey,
                    candidate,
                    DEFAULT_HTTP_API_KEY_SCOPE,
                    "x_api_key",
                ) {
                    return Some(m);
                }
                if let Some(m) = self.match_static(CanaryKind::ApiKey, candidate, "x_api_key") {
                    return Some(m);
                }
            } else if name.eq_ignore_ascii_case("cookie")
                && let Some(m) = self.scan_cookie_header(value, &mut semantic_match)
            {
                return Some(m);
            }
        }

        semantic_match
    }

    /// Matches an SSH public-key SHA-256 fingerprint (e.g. `SHA256:...`) against active
    /// static `SshPubKey` canaries in constant time.
    pub fn match_ssh_pubkey(&self, fingerprint_sha256: &str) -> Option<CanaryMatch> {
        let candidate = fingerprint_sha256.trim();
        if candidate.is_empty() {
            return None;
        }
        self.match_static(CanaryKind::SshPubKey, candidate, "ssh_pubkey")
    }

    fn scan_path_segment(
        &self,
        segment: &str,
        semantic_match: &mut Option<CanaryMatch>,
    ) -> Option<CanaryMatch> {
        let candidate = if segment.len() == STATELESS_TOKEN_B64_LEN {
            segment
        } else if segment.len() > STATELESS_TOKEN_B64_LEN.saturating_add(1) {
            let sep_idx = segment.len().checked_sub(STATELESS_TOKEN_B64_LEN + 1)?;
            if *segment.as_bytes().get(sep_idx)? != b'-' {
                return None;
            }
            segment.get(sep_idx.saturating_add(1)..)?
        } else {
            return None;
        };

        if let Some(m) =
            self.check_stateless(CanaryKind::Route, candidate, DEFAULT_HTTP_ROUTE_SCOPE, "path")
        {
            return Some(m);
        }
        if semantic_match.is_none() {
            *semantic_match = self.check_stateless(
                CanaryKind::SemanticNonce,
                candidate,
                DEFAULT_HTTP_SEMANTIC_SCOPE,
                "path",
            );
        }
        None
    }

    fn scan_authorization_header(&self, value: &str) -> Option<CanaryMatch> {
        let trimmed = value.trim();
        let ws_idx = trimmed.find(|c: char| c.is_ascii_whitespace())?;
        let scheme = trimmed.get(..ws_idx)?;
        let rest = trimmed.get(ws_idx..)?.trim();

        if scheme.eq_ignore_ascii_case("bearer") {
            if rest.is_empty() {
                return None;
            }
            if let Some(m) = self.check_stateless(
                CanaryKind::BearerToken,
                rest,
                DEFAULT_HTTP_BEARER_SCOPE,
                "authorization_bearer",
            ) {
                return Some(m);
            }
            return self.match_static(CanaryKind::BearerToken, rest, "authorization_bearer");
        }

        if scheme.eq_ignore_ascii_case("aws4-hmac-sha256") {
            let access_key = extract_sigv4_access_key(rest)?;
            return self.match_static(CanaryKind::AwsAccessKey, access_key, "authorization_sigv4");
        }

        None
    }

    fn scan_cookie_header(
        &self,
        value: &str,
        semantic_match: &mut Option<CanaryMatch>,
    ) -> Option<CanaryMatch> {
        for pair in value.split(';') {
            let Some((_, raw_val)) = pair.split_once('=') else {
                continue;
            };
            let trimmed = raw_val.trim();
            let candidate = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if candidate.is_empty() {
                continue;
            }
            if let Some(m) = self.check_stateless(
                CanaryKind::BearerToken,
                candidate,
                DEFAULT_HTTP_BEARER_SCOPE,
                "cookie",
            ) {
                return Some(m);
            }
            if let Some(m) = self.check_stateless(
                CanaryKind::ApiKey,
                candidate,
                DEFAULT_HTTP_API_KEY_SCOPE,
                "cookie",
            ) {
                return Some(m);
            }
            if let Some(m) = self.match_static(CanaryKind::BearerToken, candidate, "cookie") {
                return Some(m);
            }
            if let Some(m) = self.match_static(CanaryKind::ApiKey, candidate, "cookie") {
                return Some(m);
            }
            if semantic_match.is_none() {
                *semantic_match = self.check_stateless(
                    CanaryKind::SemanticNonce,
                    candidate,
                    DEFAULT_HTTP_SEMANTIC_SCOPE,
                    "cookie",
                );
            }
        }
        None
    }

    fn check_stateless(
        &self,
        expected_kind: CanaryKind,
        candidate: &str,
        scope: &str,
        source: &str,
    ) -> Option<CanaryMatch> {
        let canary_id = self.verify_stateless(expected_kind, candidate, scope)?;
        Some(CanaryMatch {
            canary_id,
            kind: expected_kind,
            token_hash: hash_token(candidate),
            source: source.to_owned(),
        })
    }

    fn match_static(
        &self,
        expected_kind: CanaryKind,
        candidate: &str,
        source: &str,
    ) -> Option<CanaryMatch> {
        let token_hash = hash_token(candidate);
        let id = *self.static_index.get(&(expected_kind, token_hash))?.last()?;
        let canary = self.static_by_id.get(&id)?;
        if canary.revoked || canary.kind != expected_kind {
            return None;
        }
        if !ct_eq_bytes(canary.token.as_bytes(), candidate.as_bytes()) {
            return None;
        }
        Some(CanaryMatch {
            canary_id: canary.id,
            kind: canary.kind,
            token_hash,
            source: source.to_owned(),
        })
    }
}

fn compute_stateless_mac(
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

fn compute_domain_hmac(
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

fn hash_token(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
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

fn extract_sigv4_access_key(params: &str) -> Option<&str> {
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

#[cfg(kani)]
#[kani::proof]
fn verify_stateless_verify_no_panic_and_tamper_rejected() {
    let keyring = KeyRing::new(1, [0x42u8; 32], Vec::new());
    let engine = CanaryEngine::new(keyring, Vec::new());

    let raw: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    if let Some(slice) = raw.get(..len) {
        if let Ok(s) = std::str::from_utf8(slice) {
            let _ = engine.verify_stateless(CanaryKind::BearerToken, s, DEFAULT_HTTP_BEARER_SCOPE);
        }
    }

    let id = CanaryId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let token = engine.mint_stateless(CanaryKind::BearerToken, id, DEFAULT_HTTP_BEARER_SCOPE);
    assert_eq!(
        engine.verify_stateless(CanaryKind::BearerToken, &token, DEFAULT_HTTP_BEARER_SCOPE),
        Some(id)
    );

    let mut tampered = token.into_bytes();
    if let Some(byte) = tampered.get_mut(32) {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
    }
    if let Ok(tampered_str) = std::str::from_utf8(&tampered) {
        assert_eq!(
            engine.verify_stateless(
                CanaryKind::BearerToken,
                tampered_str,
                DEFAULT_HTTP_BEARER_SCOPE
            ),
            None
        );
    }
}
