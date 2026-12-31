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
            return Err(CanonicalError::TooLong { len: value.len(), max: MAX_PATH_BYTES });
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
            let (Some(&hi_byte), Some(&lo_byte)) =
                (input.get(idx.saturating_add(1)), input.get(idx.saturating_add(2)))
            else {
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
    !((seg_len == 1 && bytes.get(seg_start) == Some(&b'.'))
        || (seg_len == 2
            && bytes.get(seg_start) == Some(&b'.')
            && bytes.get(seg_start + 1) == Some(&b'.')))
}

fn is_already_canonical(raw: &str) -> bool {
    is_already_canonical_bytes(raw.as_bytes())
}

fn decode_null_window_pass(src: &[u8], dst: &mut [u8], max_out: usize) -> Option<usize> {
    let limit = max_out.min(dst.len());
    let (mut idx, mut out) = (0usize, 0usize);
    while out < limit {
        let Some(&byte) = src.get(idx) else { break };
        if byte == 0 { return None; }
        let decoded = if byte == b'%' {
            let (Some(&h), Some(&l)) = (src.get(idx.saturating_add(1)), src.get(idx.saturating_add(2))) else { break };
            let (Some(hi), Some(lo)) = (hex_val(h), hex_val(l)) else { break };
            let val = (hi << 4) | lo;
            if val == 0 { return None; }
            idx = idx.saturating_add(3);
            val
        } else {
            idx = idx.saturating_add(1);
            byte
        };
        if let Some(slot) = dst.get_mut(out) { *slot = decoded; }
        out = out.saturating_add(1);
        if out == 3 && dst.get(..3) != Some(b"%25") {
            return (dst.get(..3) != Some(b"%00")).then_some(out);
        }
    }
    Some(out)
}

fn encoded_null_at_pct25(tail: &[u8]) -> bool {
    const PASS_CAPS: [usize; MAX_DECODE_PASSES - 1] = [81, 27, 9, 3];
    let (mut buf_a, mut buf_b) = ([0u8; 81], [0u8; 81]);
    let mut cur_len = 0usize;
    for (pass, &cap) in PASS_CAPS.iter().enumerate() {
        let (src, dst): (&[u8], &mut [u8]) = match pass {
            0 => (tail, &mut buf_a),
            p if p % 2 == 1 => (buf_a.get(..cur_len).unwrap_or(&[]), &mut buf_b),
            _ => (buf_b.get(..cur_len).unwrap_or(&[]), &mut buf_a),
        };
        let Some(len) = decode_null_window_pass(src, dst, cap) else { return true };
        if len < 3 || dst.get(..3) != Some(b"%25") { return false; }
        cur_len = len;
    }
    false
}

/// Linearly scans `raw` for a literal NUL byte or percent-encoded NUL up to
/// [`MAX_DECODE_PASSES`] encoding layers without heap allocation.
pub fn contains_encoded_or_raw_null(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == 0 { return true; }
        if b != b'%' { continue; }
        match bytes.get(idx.saturating_add(1)..idx.saturating_add(3)) {
            Some(b"00") => return true,
            Some(b"25") if encoded_null_at_pct25(bytes.get(idx..).unwrap_or(&[])) => return true,
            _ => {}
        }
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
    if contains_encoded_or_raw_null(raw) { return Err(CanonicalError::NullByte); }
    if raw.len() > MAX_PATH_BYTES {
        return Err(CanonicalError::TooLong { len: raw.len(), max: MAX_PATH_BYTES });
    }

    let decoded_cow = if raw.as_bytes().contains(&b'%') {
        let mut current = raw.to_owned();
        for _ in 0..MAX_DECODE_PASSES {
            let (decoded, changed) = percent_decode_once(current.as_bytes())?;
            if !changed { break; }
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
            ".." => { let _ = segments.pop(); }
            other => segments.push(other),
        }
    }

    if segments.is_empty() { return Ok(Cow::Borrowed("/")); }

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
