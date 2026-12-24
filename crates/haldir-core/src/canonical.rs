mod audit_path;
#[cfg(kani)]
mod kani_proofs;

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use audit_path::{AUDIT_PATH_REDACTED, MAX_AUDIT_PATH_BYTES, audit_safe_path};

/// Maximum accepted raw HTTP path length in bytes.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum number of iterative percent-decoding passes to defeat nested encoding evasion.
pub const MAX_DECODE_PASSES: usize = 5;

/// A canonicalized, rooted HTTP path guaranteed to contain no null bytes,
/// no duplicate slashes, and no `.` or `..` path segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct CanonicalPath(String);

impl CanonicalPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CanonicalPath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors produced when normalizing untrusted HTTP paths.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanonicalError {
    #[error("path contains null byte")]
    NullByte,
    #[error("path exceeds maximum length of {max} bytes (got {len})")]
    TooLong { len: usize, max: usize },
    #[error("path contains invalid percent-encoding")]
    InvalidPercentEncoding,
    #[error("path is not valid UTF-8")]
    InvalidUtf8,
    #[error("path is not in canonical form")]
    NonCanonical,
}

impl TryFrom<String> for CanonicalPath {
    type Error = CanonicalError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() > MAX_PATH_BYTES {
            return Err(CanonicalError::TooLong {
                len: value.len(),
                max: MAX_PATH_BYTES,
            });
        }
        if value.as_bytes().contains(&0) {
            return Err(CanonicalError::NullByte);
        }
        if !value.starts_with('/')
            || (value.len() > 1 && value.ends_with('/'))
            || value.contains("//")
            || value.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(CanonicalError::NonCanonical);
        }
        Ok(Self(value))
    }
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_into(input: &[u8], out: &mut [u8]) -> Result<(usize, bool), CanonicalError> {
    let mut changed = false;
    let mut idx = 0usize;
    let mut out_len = 0usize;

    while let Some(&byte) = input.get(idx) {
        if byte == 0 {
            return Err(CanonicalError::NullByte);
        }
        let decoded = if byte == b'%' {
            let Some(&hi_byte) = input.get(idx.saturating_add(1)) else {
                return Err(CanonicalError::InvalidPercentEncoding);
            };
            let Some(&lo_byte) = input.get(idx.saturating_add(2)) else {
                return Err(CanonicalError::InvalidPercentEncoding);
            };
            let (Some(hi), Some(lo)) = (hex_val(hi_byte), hex_val(lo_byte)) else {
                return Err(CanonicalError::InvalidPercentEncoding);
            };
            let val = (hi << 4) | lo;
            if val == 0 {
                return Err(CanonicalError::NullByte);
            }
            changed = true;
            idx = idx.saturating_add(3);
            val
        } else {
            idx = idx.saturating_add(1);
            byte
        };
        let slot = out.get_mut(out_len).ok_or(CanonicalError::InvalidPercentEncoding)?;
        *slot = decoded;
        out_len = out_len.saturating_add(1);
    }

    Ok((out_len, changed))
}

fn percent_decode_once(input: &[u8]) -> Result<(Vec<u8>, bool), CanonicalError> {
    let mut out = vec![0u8; input.len()];
    let (written, changed) = percent_decode_into(input, &mut out)?;
    out.truncate(written);
    Ok((out, changed))
}

fn is_already_canonical_bytes(bytes: &[u8]) -> bool {
    if bytes.first() != Some(&b'/') {
        return false;
    }
    if bytes.len() == 1 {
        return true;
    }
    if bytes.last() == Some(&b'/') {
        return false;
    }

    let mut seg_start = 1usize;
    let mut idx = 1usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == 0 || byte == b'%' || byte == b'\\' {
            return false;
        }
        if byte == b'/' {
            let seg_len = idx - seg_start;
            if seg_len == 0
                || (seg_len == 1 && bytes.get(seg_start) == Some(&b'.'))
                || (seg_len == 2
                    && bytes.get(seg_start) == Some(&b'.')
                    && bytes.get(seg_start + 1) == Some(&b'.'))
            {
                return false;
            }
            seg_start = idx + 1;
        }
        idx += 1;
    }

    let seg_len = bytes.len() - seg_start;
    if (seg_len == 1 && bytes.get(seg_start) == Some(&b'.'))
        || (seg_len == 2
            && bytes.get(seg_start) == Some(&b'.')
            && bytes.get(seg_start + 1) == Some(&b'.'))
    {
        return false;
    }
    true
}

fn is_already_canonical(raw: &str) -> bool {
    is_already_canonical_bytes(raw.as_bytes())
}

fn encoded_zero_len(bytes: &[u8], pos: usize, allow_pct30: bool) -> Option<usize> {
    if bytes.get(pos) == Some(&b'0') {
        Some(1)
    } else if allow_pct30 && bytes.get(pos..pos.saturating_add(3)) == Some(b"%30") {
        Some(3)
    } else {
        None
    }
}

fn has_encoded_zero_pair(bytes: &[u8], pos: usize, allow_pct30: bool) -> bool {
    let Some(step1) = encoded_zero_len(bytes, pos, allow_pct30) else {
        return false;
    };
    encoded_zero_len(bytes, pos.saturating_add(step1), allow_pct30).is_some()
}

/// Linearly scans `raw` for a literal NUL byte or percent-encoded NUL up to
/// [`MAX_DECODE_PASSES`] encoding layers (`%00`, `%2500`, `%252500`, `%25252500`,
/// `%2525252500`, and `%25` + `%30`/`0` variants) without heap allocation.
pub fn contains_encoded_or_raw_null(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == 0 {
            return true;
        }
        if b == b'%' {
            let mut cur = idx.saturating_add(1);
            let mut layers = 0usize;
            while layers.saturating_add(1) < MAX_DECODE_PASSES
                && bytes.get(cur..cur.saturating_add(2)) == Some(b"25")
            {
                cur = cur.saturating_add(2);
                layers = layers.saturating_add(1);
            }
            if has_encoded_zero_pair(bytes, cur, layers > 0) {
                return true;
            }
        }
        idx = idx.saturating_add(1);
    }
    false
}

/// Deterministically normalizes an untrusted HTTP path, borrowing `raw` (or its
/// trailing-slash-trimmed prefix) with zero heap allocation whenever possible:
/// - rejects literal or encoded null bytes before length or percent-decoding checks
/// - rejects paths exceeding [`MAX_PATH_BYTES`]
/// - performs bounded iterative percent-decoding (up to [`MAX_DECODE_PASSES`] passes)
/// - rejects malformed `%` escapes and invalid UTF-8
/// - collapses duplicate slashes and resolves `.` and `..` path segments
pub fn normalize_path_cow(raw: &str) -> Result<Cow<'_, str>, CanonicalError> {
    if raw.len() <= MAX_PATH_BYTES {
        if is_already_canonical(raw) {
            return Ok(Cow::Borrowed(raw));
        }
        if let Some(trimmed) = raw.strip_suffix('/')
            && !trimmed.is_empty()
            && is_already_canonical(trimmed)
        {
            return Ok(Cow::Borrowed(trimmed));
        }
    }
    if contains_encoded_or_raw_null(raw) {
        return Err(CanonicalError::NullByte);
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(CanonicalError::TooLong {
            len: raw.len(),
            max: MAX_PATH_BYTES,
        });
    }

    let decoded_cow = if raw.as_bytes().contains(&b'%') {
        let mut current = raw.to_owned();
        for _ in 0..MAX_DECODE_PASSES {
            let (decoded, changed) = percent_decode_once(current.as_bytes())?;
            if !changed {
                break;
            }
            current = String::from_utf8(decoded).map_err(|_| CanonicalError::InvalidUtf8)?;
        }
        Cow::Owned(current)
    } else {
        Cow::Borrowed(raw)
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded_cow.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                let _ = segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        return Ok(Cow::Borrowed("/"));
    }

    let mut normalized = String::with_capacity(decoded_cow.len().saturating_add(1));
    for seg in segments {
        normalized.push('/');
        normalized.push_str(seg);
    }

    Ok(Cow::Owned(normalized))
}

/// Deterministically normalizes an untrusted HTTP path into an owned [`CanonicalPath`].
pub fn normalize_path(raw: &str) -> Result<CanonicalPath, CanonicalError> {
    normalize_path_cow(raw).map(|c| CanonicalPath(c.into_owned()))
}
