use crate::canonical::CanonicalPath;

use super::crypto::{
    STATELESS_TOKEN_B64_LEN, ct_eq_bytes, extract_sigv4_access_key, hash_token,
};
use super::{
    CanaryEngine, CanaryKind, CanaryMatch, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE,
};

impl CanaryEngine {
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
                if let Some(m) = self.check_stateless(
                    CanaryKind::ApiKey,
                    value,
                    DEFAULT_HTTP_API_KEY_SCOPE,
                    "query",
                ) {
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

    /// Matches an MCP tool name against active static `McpBaitTool` canaries in constant time.
    pub fn match_mcp_bait_tool(&self, tool_name: &str) -> Option<CanaryMatch> {
        let candidate = tool_name.trim();
        if candidate.is_empty() {
            return None;
        }
        self.match_static(CanaryKind::McpBaitTool, candidate, "mcp_bait_tool")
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
