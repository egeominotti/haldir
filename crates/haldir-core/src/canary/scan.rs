use crate::canonical::CanonicalPath;

use super::crypto::{STATELESS_TOKEN_B64_LEN, extract_sigv4_access_key, hash_token};
use super::{
    CanaryEngine, CanaryKind, CanaryMatch, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_ROUTE_SCOPE, DEFAULT_HTTP_SEMANTIC_SCOPE,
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

        let has_static_api_key = self.has_active_static(CanaryKind::ApiKey);
        let has_static_bearer = self.has_active_static(CanaryKind::BearerToken);
        let has_static_aws = self.has_active_static(CanaryKind::AwsAccessKey);
        let mut semantic_match: Option<CanaryMatch> = None;

        if canonical_path.len() >= STATELESS_TOKEN_B64_LEN {
            for segment in canonical_path.split('/') {
                if let Some(m) = self.scan_path_segment(segment, &mut semantic_match) {
                    return Some(m);
                }
            }
        }

        if let Some(q) = raw_query
            && (has_static_api_key || q.len() >= STATELESS_TOKEN_B64_LEN)
            && let Some(m) = self.scan_query_pairs(q.split('&'), &mut semantic_match)
        {
            return Some(m);
        }

        for (name, value) in headers {
            if name.eq_ignore_ascii_case("authorization") {
                if let Some(m) =
                    self.scan_authorization_header(value, has_static_bearer, has_static_aws)
                {
                    return Some(m);
                }
            } else if name.eq_ignore_ascii_case("x-api-key") {
                let candidate = value.trim();
                if candidate.is_empty() {
                    continue;
                }
                if let Some(m) = self.check_stateless(
                    CanaryKind::ApiKey, candidate, DEFAULT_HTTP_API_KEY_SCOPE, "x_api_key",
                ) {
                    return Some(m);
                }
                if let Some(m) = self.match_static(CanaryKind::ApiKey, candidate, "x_api_key") {
                    return Some(m);
                }
            } else if name.eq_ignore_ascii_case("cookie")
                && (has_static_bearer || has_static_api_key || value.len() >= STATELESS_TOKEN_B64_LEN)
                && let Some(m) = self.scan_cookie_header(
                    value, has_static_bearer, has_static_api_key, &mut semantic_match,
                )
            {
                return Some(m);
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
            let value = pair.split_once('=').map_or(pair, |(_, v)| v).trim();
            if value.is_empty() {
                continue;
            }
            let parsed = self.parse_stateless(value);
            if let Some(p) = parsed.as_ref()
                && let Some(m) = self.check_parsed_stateless(
                    p, CanaryKind::ApiKey, value, DEFAULT_HTTP_API_KEY_SCOPE, "query",
                )
            {
                return Some(m);
            }
            if let Some(m) = self.match_static(CanaryKind::ApiKey, value, "query") {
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

    fn scan_authorization_header(
        &self,
        value: &str,
        has_static_bearer: bool,
        has_static_aws: bool,
    ) -> Option<CanaryMatch> {
        if !has_static_bearer && !has_static_aws && value.len() < 7 + STATELESS_TOKEN_B64_LEN {
            return None;
        }
        let trimmed = value.trim();
        let ws_idx = trimmed.as_bytes().iter().position(u8::is_ascii_whitespace)?;
        let scheme = trimmed.get(..ws_idx)?;
        let rest = trimmed.get(ws_idx..)?.trim();

        if scheme.eq_ignore_ascii_case("bearer") {
            // Many backends split the value at blanks, so text behind the token does not disguise it.
            let token = rest.split_ascii_whitespace().next()?;
            let whole = (token.len() < rest.len()).then_some(rest);
            return std::iter::once(token).chain(whole).find_map(|token| {
                self.check_stateless(
                    CanaryKind::BearerToken, token, DEFAULT_HTTP_BEARER_SCOPE, "authorization_bearer",
                )
                .or_else(|| self.match_static(CanaryKind::BearerToken, token, "authorization_bearer"))
            });
        }

        if scheme.eq_ignore_ascii_case("aws4-hmac-sha256") {
            if !has_static_aws {
                return None;
            }
            let access_key = extract_sigv4_access_key(rest)?;
            return self.match_static(CanaryKind::AwsAccessKey, access_key, "authorization_sigv4");
        }

        None
    }

    fn scan_cookie_header(
        &self,
        value: &str,
        has_static_bearer: bool,
        has_static_api_key: bool,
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
            let parsed = self.parse_stateless(candidate);
            if let Some(p) = parsed.as_ref() {
                if let Some(m) = self.check_parsed_stateless(
                    p, CanaryKind::BearerToken, candidate, DEFAULT_HTTP_BEARER_SCOPE, "cookie",
                ) {
                    return Some(m);
                }
                if let Some(m) = self.check_parsed_stateless(
                    p, CanaryKind::ApiKey, candidate, DEFAULT_HTTP_API_KEY_SCOPE, "cookie",
                ) {
                    return Some(m);
                }
            }
            if has_static_bearer || has_static_api_key {
                let digest = hash_token(candidate);
                if has_static_bearer
                    && let Some(m) = self.match_static_with_hash(
                        CanaryKind::BearerToken, candidate, digest, "cookie",
                    )
                {
                    return Some(m);
                }
                if has_static_api_key
                    && let Some(m) = self.match_static_with_hash(
                        CanaryKind::ApiKey, candidate, digest, "cookie",
                    )
                {
                    return Some(m);
                }
            }
            if semantic_match.is_none()
                && let Some(p) = parsed.as_ref()
            {
                *semantic_match = self.check_parsed_stateless(
                    p, CanaryKind::SemanticNonce, candidate, DEFAULT_HTTP_SEMANTIC_SCOPE, "cookie",
                );
            }
        }
        None
    }
}
