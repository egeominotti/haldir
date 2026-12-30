use super::crypto::{ct_eq_bytes, hash_token};
use super::token::Candidate;
use super::{CanaryEngine, CanaryKind, CanaryMatch};

impl CanaryEngine {
    /// Matches an SSH public-key SHA-256 fingerprint (e.g. `SHA256:...`) against active
    /// static `SshPubKey` canaries in constant time.
    pub fn match_ssh_pubkey(&self, fingerprint_sha256: &str) -> Option<CanaryMatch> {
        let candidate = fingerprint_sha256.trim();
        if candidate.is_empty() {
            return None;
        }
        self.match_static(CanaryKind::SshPubKey, candidate, "ssh_pubkey")
    }

    /// Matches an MCP tool name against active static `McpBaitTool` canaries in constant time.
    pub fn match_mcp_bait_tool(&self, tool_name: &str) -> Option<CanaryMatch> {
        let candidate = tool_name.trim();
        if candidate.is_empty() {
            return None;
        }
        self.match_static(CanaryKind::McpBaitTool, candidate, "mcp_bait_tool")
    }

    pub(super) fn parse_stateless(&self, candidate: &str) -> Option<Candidate<'_>> {
        Candidate::read(&self.keyring, candidate)
    }

    pub(super) fn check_parsed_stateless(
        &self,
        parsed: &Candidate<'_>,
        expected_kind: CanaryKind,
        candidate: &str,
        scope: &str,
        source: &str,
    ) -> Option<CanaryMatch> {
        let canary_id = parsed.verify(expected_kind, scope)?;
        if self.static_by_id.get(&canary_id).is_some_and(|c| c.revoked) {
            return None;
        }
        Some(CanaryMatch {
            canary_id,
            kind: expected_kind,
            token_hash: hash_token(candidate),
            source: source.to_owned(),
        })
    }

    pub(super) fn match_static(
        &self,
        expected_kind: CanaryKind,
        candidate: &str,
        source: &str,
    ) -> Option<CanaryMatch> {
        if !self.has_active_static(expected_kind) {
            return None;
        }
        self.match_static_with_hash(expected_kind, candidate, hash_token(candidate), source)
    }

    pub(super) fn match_static_with_hash(
        &self,
        expected_kind: CanaryKind,
        candidate: &str,
        token_hash: [u8; 32],
        source: &str,
    ) -> Option<CanaryMatch> {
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
