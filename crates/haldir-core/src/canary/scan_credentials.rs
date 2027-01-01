//! Planted keys in the places where a client puts its credentials. Somebody who found a key does not
//! know what it is for, so each place takes a bearer token as well as an API key.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use super::token::Candidate;
use super::crypto::{STATELESS_TOKEN_B64_LEN, extract_sigv4_access_key, hash_token};
use super::{
    CanaryEngine, CanaryKind, CanaryMatch, DEFAULT_HTTP_API_KEY_SCOPE, DEFAULT_HTTP_BEARER_SCOPE,
    DEFAULT_HTTP_SEMANTIC_SCOPE,
};

/// More than any name and password that a browser sends. Longer ones are not looked at.
const MAX_BASIC: usize = 512;
const BASIC: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

impl CanaryEngine {
    pub(super) fn has_static_credential(&self) -> bool {
        self.has_active_static(CanaryKind::BearerToken) || self.has_active_static(CanaryKind::ApiKey)
    }

    pub(super) fn match_credential(&self, candidate: &str, source: &str) -> Option<CanaryMatch> {
        self.match_parsed_credential(self.parse_stateless(candidate).as_ref(), candidate, source)
    }

    pub(super) fn match_parsed_credential(
        &self, parsed: Option<&Candidate<'_>>, candidate: &str, source: &str,
    ) -> Option<CanaryMatch> {
        if candidate.is_empty() {
            return None;
        }
        let stateless = parsed.and_then(|parsed| {
            [(CanaryKind::BearerToken, DEFAULT_HTTP_BEARER_SCOPE), (CanaryKind::ApiKey, DEFAULT_HTTP_API_KEY_SCOPE)]
                .into_iter()
                .find_map(|(kind, scope)| self.check_parsed_stateless(parsed, kind, candidate, scope, source))
        });
        if stateless.is_some() || !self.has_static_credential() {
            return stateless;
        }
        let digest = hash_token(candidate);
        self.match_static_with_hash(CanaryKind::BearerToken, candidate, digest, source)
            .or_else(|| self.match_static_with_hash(CanaryKind::ApiKey, candidate, digest, source))
    }

    pub(super) fn scan_authorization_header(&self, value: &str) -> Option<CanaryMatch> {
        let trimmed = value.trim();
        let at = trimmed.as_bytes().iter().position(u8::is_ascii_whitespace)?;
        let (scheme, rest) = (trimmed.get(..at)?, trimmed.get(at..)?.trim());
        if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("token") {
            // Many backends split the value at blanks, so text behind the token does not disguise it.
            let token = rest.split_ascii_whitespace().next()?;
            let whole = (token.len() < rest.len()).then_some(rest);
            return std::iter::once(token).chain(whole)
                .find_map(|token| self.match_credential(token, "authorization_bearer"));
        }
        if scheme.eq_ignore_ascii_case("aws4-hmac-sha256") {
            return self.match_aws(extract_sigv4_access_key(rest)?, "authorization_sigv4");
        }
        if scheme.eq_ignore_ascii_case("basic") {
            return self.scan_basic(rest);
        }
        None
    }

    fn scan_basic(&self, encoded: &str) -> Option<CanaryMatch> {
        let shortest = if self.has_static_credential() { 1 } else { STATELESS_TOKEN_B64_LEN };
        if encoded.len() < shortest || encoded.len() > MAX_BASIC {
            return None;
        }
        let mut buffer = [0u8; MAX_BASIC];
        let len = BASIC.decode_slice(encoded, &mut buffer).ok()?;
        let text = std::str::from_utf8(buffer.get(..len)?).ok()?;
        let (name, password) = text.split_once(':').unwrap_or((text, ""));
        [password, name].into_iter().find_map(|part| self.match_credential(part.trim(), "authorization_basic"))
    }

    pub(super) fn scan_cookie_header(
        &self, value: &str, semantic_match: &mut Option<CanaryMatch>,
    ) -> Option<CanaryMatch> {
        let has_static = self.has_static_credential();
        if value.len() < STATELESS_TOKEN_B64_LEN && !has_static {
            return None;
        }
        for pair in value.split(';') {
            let Some((_, raw)) = pair.split_once('=') else { continue };
            if !has_static && raw.len() < STATELESS_TOKEN_B64_LEN {
                continue;
            }
            let trimmed = raw.trim();
            let candidate = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(trimmed);
            let parsed = (candidate.len() == STATELESS_TOKEN_B64_LEN)
                .then(|| self.parse_stateless(candidate))
                .flatten();
            if (parsed.is_some() || has_static)
                && let Some(found) = self.match_parsed_credential(parsed.as_ref(), candidate, "cookie")
            {
                return Some(found);
            }
            if semantic_match.is_none()
                && let Some(parsed) = parsed.as_ref()
            {
                *semantic_match = self.check_parsed_stateless(
                    parsed, CanaryKind::SemanticNonce, candidate, DEFAULT_HTTP_SEMANTIC_SCOPE, "cookie",
                );
            }
        }
        None
    }
}
