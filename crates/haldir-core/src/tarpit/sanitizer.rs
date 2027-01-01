use std::borrow::Cow;
use std::fmt;

use serde::Serialize;
use thiserror::Error;

use super::commands::check_forbidden_patterns_with_scratch;
use super::escape::check_normalized_views;
use super::urls::{check_urls, parse_origin};

/// Validated deception payload guaranteed to have passed [`PassiveOnlySanitizer::sanitize`].
///
/// The inner `String` is strictly private to this module so no external crate or sibling
/// module can construct unsanitized text or deserialize raw payloads without sanitization.
/// `Default` only yields the empty passive string `""`; [`PassiveOnlySanitizer::sanitize`] is
/// the sole constructor of [`SafeDeceptionPayload`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SafeDeceptionPayload(String);

impl SafeDeceptionPayload {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SafeDeceptionPayload {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for SafeDeceptionPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Reason a candidate deception payload was rejected by [`PassiveOnlySanitizer`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SanitizerViolation {
    #[error("payload contains forbidden reverse-shell pattern: {pattern}")]
    ReverseShell { pattern: &'static str },
    #[error("payload attempts attacker-host secret access: {pattern}")]
    AttackerHostSecretAccess { pattern: &'static str },
    #[error("payload contains outbound exfiltration URL targeting disallowed host: {host}")]
    OutboundExfiltrationUrl { host: String },
    #[error("payload contains malformed URL: {url}")]
    MalformedUrl { url: String },
}

/// Deterministic, strictly passive legal-boundary guard for all tarpit and LLM outputs.
pub struct PassiveOnlySanitizer;

impl PassiveOnlySanitizer {
    /// Validates `raw` against active hack-back signatures and same-origin URL constraints.
    ///
    /// Returns [`SafeDeceptionPayload`] only when `raw` passes every check on both its direct
    /// text and an iteratively normalized JSON slash/unicode-escape view (`\/`, `\\/`, `\u002f`,
    /// `\u003a`, and ASCII `\u00XX` escapes).
    pub fn sanitize(
        raw: &str,
        allowed_origin: &str,
    ) -> Result<SafeDeceptionPayload, SanitizerViolation> {
        let lower = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(raw.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw)
        };
        let mut quote_scratch = (String::new(), String::new());
        check_forbidden_patterns_with_scratch(&lower, &mut quote_scratch)?;

        let allowed = parse_origin(allowed_origin);
        check_urls(&lower, allowed.as_ref())?;
        check_normalized_views(&lower, |view| {
            check_forbidden_patterns_with_scratch(view, &mut quote_scratch)?;
            check_urls(view, allowed.as_ref())
        })?;

        Ok(SafeDeceptionPayload(raw.to_owned()))
    }
}
