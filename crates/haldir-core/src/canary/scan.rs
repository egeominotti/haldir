use crate::canonical::CanonicalPath;

use super::crypto::{AWS_AKIA_TOTAL_LEN, STATELESS_TOKEN_B64_LEN};
use super::{
    CanaryEngine, CanaryKind, CanaryMatch, DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE,
};

const MAX_RAW_URI_SEGMENTS: usize = 128;
const MAX_RAW_URI_SCAN_BYTES: usize = 8 * 1024;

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
        self.scan_http_headers_and_uri_iter(
            path.as_str(),
            query,
            headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )
    }

    /// Zero-allocation iterator variant of [`Self::scan_http_headers_and_uri`].
    pub fn scan_http_headers_and_uri_iter<'a>(
        &self,
        canonical_path: &str,
        raw_query: Option<&str>,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Option<CanaryMatch> {
        if let Some(m) = self.match_static(CanaryKind::Route, canonical_path, "path") {
            return Some(m);
        }

        if let Some(author) = self.scan_author(canonical_path) {
            return Some(author);
        }

        let mut semantic_match: Option<CanaryMatch> = None;

        if canonical_path.len() >= STATELESS_TOKEN_B64_LEN {
            for segment in canonical_path.split('/') {
                if let Some(m) = self.scan_path_segment(segment, &mut semantic_match) {
                    return Some(m);
                }
            }
        }

        if let Some(q) = raw_query
            && (q.len() >= STATELESS_TOKEN_B64_LEN || self.has_static_credential())
            && let Some(m) = self.scan_query_pairs(q.split('&'), &mut semantic_match)
        {
            return Some(m);
        }

        for (name, value) in headers {
            let hit = if name.eq_ignore_ascii_case("authorization") {
                self.scan_authorization_header(value)
            } else if name.eq_ignore_ascii_case("cookie") {
                self.scan_cookie_header(value, &mut semantic_match)
            } else if name.eq_ignore_ascii_case("x-api-key") {
                self.match_credential(value.trim(), "x_api_key")
            } else if name.eq_ignore_ascii_case("x-auth-token") {
                self.match_credential(value.trim(), "x_auth_token")
            } else if name.eq_ignore_ascii_case("api-key") {
                self.match_credential(value.trim(), "api_key")
            } else if name.eq_ignore_ascii_case("x-access-token") {
                self.match_credential(value.trim(), "x_access_token")
            } else if name.eq_ignore_ascii_case("private-token") {
                self.match_credential(value.trim(), "private_token")
            } else if name.eq_ignore_ascii_case("x-vault-token") {
                self.match_credential(value.trim(), "x_vault_token")
            } else {
                None
            };
            if hit.is_some() {
                return hit;
            }
        }

        semantic_match
    }

    /// Bounded fallback scanner for raw URIs whose canonicalization failed with a non-null error
    /// (such as `InvalidPercentEncoding` or `TooLong`).
    ///
    /// Scans up to 128 non-empty `/`-delimited segments within an 8 KiB prefix (plus up to 128
    /// query parameters within an 8 KiB prefix) so malformed/overlong paths cannot hide canaries.
    pub fn scan_raw_uri_segments(
        &self,
        raw_path: &str,
        query: Option<&str>,
    ) -> Option<CanaryMatch> {
        let path_end = raw_path.floor_char_boundary(raw_path.len().min(MAX_RAW_URI_SCAN_BYTES));
        let bounded_path = raw_path.get(..path_end).unwrap_or("");
        if let Some(m) = self.match_static(CanaryKind::Route, bounded_path, "path") {
            return Some(m);
        }

        let mut semantic_match: Option<CanaryMatch> = None;
        for segment in bounded_path
            .split('/')
            .filter(|s| !s.is_empty())
            .take(MAX_RAW_URI_SEGMENTS)
        {
            if let Some(m) = self.scan_path_segment(segment, &mut semantic_match) {
                return Some(m);
            }
        }

        if let Some(q) = query {
            let q_end = q.floor_char_boundary(q.len().min(MAX_RAW_URI_SCAN_BYTES));
            let bounded_q = q.get(..q_end).unwrap_or("");
            if let Some(m) = self.scan_query_pairs(
                bounded_q.split('&').take(MAX_RAW_URI_SEGMENTS),
                &mut semantic_match,
            ) {
                return Some(m);
            }
        }

        semantic_match
    }

    fn scan_query_pairs<'a>(
        &self,
        pairs: impl Iterator<Item = &'a str>,
        semantic_match: &mut Option<CanaryMatch>,
    ) -> Option<CanaryMatch> {
        for pair in pairs {
            let (name, value) = pair.split_once('=').unwrap_or(("", pair));
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if name.eq_ignore_ascii_case("x-amz-credential")
                && let Some(m) = value.get(..AWS_AKIA_TOTAL_LEN).and_then(|key| self.match_aws(key, "query"))
            {
                return Some(m);
            }
            let parsed = self.parse_stateless(value);
            if let Some(m) = self.match_parsed_credential(parsed.as_ref(), value, "query") {
                return Some(m);
            }
            if semantic_match.is_none()
                && let Some(p) = parsed.as_ref()
            {
                *semantic_match = self.check_parsed_stateless(
                    p, CanaryKind::SemanticNonce, value, DEFAULT_HTTP_SEMANTIC_SCOPE, "query",
                );
            }
        }
        None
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

        let parsed = self.parse_stateless(candidate)?;
        if let Some(m) = self.check_parsed_stateless(
            &parsed, CanaryKind::Route, candidate, DEFAULT_HTTP_ROUTE_SCOPE, "path",
        ) {
            return Some(m);
        }
        if semantic_match.is_none() {
            *semantic_match = self.check_parsed_stateless(
                &parsed, CanaryKind::SemanticNonce, candidate, DEFAULT_HTTP_SEMANTIC_SCOPE, "path",
            );
        }
        None
    }
}
