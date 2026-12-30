use std::fmt;

use serde::{Deserialize, Serialize};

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
    /// Returns the canonical snake_case label for this canary category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::BearerToken => "bearer_token",
            Self::ApiKey => "api_key",
            Self::AwsAccessKey => "aws_access_key",
            Self::SshPubKey => "ssh_pub_key",
            Self::SemanticNonce => "semantic_nonce",
            Self::McpBaitTool => "mcp_bait_tool",
        }
    }

    pub(super) const fn tag(self) -> u8 {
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
    pub(super) active_version: u8,
    pub(super) active_secret: [u8; 32],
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

    /// Every key that still counts, the one of today first.
    pub(super) fn keys(&self) -> impl Iterator<Item = (u8, &[u8; 32])> {
        std::iter::once((self.active_version, &self.active_secret)).chain(self.previous.iter().map(|(version, secret)| (*version, secret)))
    }

    pub(super) fn secret_for_version(&self, version: u8) -> Option<&[u8; 32]> {
        if version == self.active_version {
            return Some(&self.active_secret);
        }
        self.previous
            .iter()
            .find(|(v, _)| *v == version)
            .map(|(_, secret)| secret)
    }
}
