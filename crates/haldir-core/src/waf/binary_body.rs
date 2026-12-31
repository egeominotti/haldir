//! Bodies that are no text although their label does not say so: compressed data, protobuf, files.

use super::decode::STACK_DECODE_BYTES;
use super::{WafFinding, inspect_slice};
use crate::policy::WafConfig;

/// Shorter pieces of text are chance: `'^5` is an SQL injection, and with pieces of 8 bytes 1 of 400
/// compressed bodies of 8 KiB still contains one. With 16 bytes it is about 1 of 80,000.
const MIN_RUN_BYTES: usize = 16;

/// Runs the detectors on a body that a backend uses as a text. In binary data they read only the
/// pieces of text: the lexers skip what they do not know, and what is left of 1 in 100 compressed
/// bodies looks like an attack (`0`, `^`, `3` and `#` with other bytes between them).
pub(super) fn inspect_text(
    cfg: &WafConfig,
    body: &[u8],
    limit: usize,
    location: &'static str,
    stack: &mut [u8; STACK_DECODE_BYTES],
    scratch: &mut Vec<u8>,
) -> Option<WafFinding> {
    if !is_binary(body) {
        return inspect_slice(cfg, body, false, limit, location, stack, scratch);
    }
    text_runs(body).find_map(|run| inspect_slice(cfg, run, false, limit, location, stack, scratch))
}

/// Text in an older character set has no control characters, and text in UTF-8 is valid.
pub(super) fn is_binary(body: &[u8]) -> bool {
    body.iter().filter(|b| is_control(**b)).nth(3).is_some()
        && std::str::from_utf8(body).is_err_and(|e| e.error_len().is_some())
}

/// Whether a form field has a name that an application can ask for. Java, jQuery and curl label
/// compressed data as a form if nobody says what it is, and 1 in 16 such bodies has a piece between
/// `&` and `=` that looks like an attack.
pub(super) fn has_text_name(field: &[u8]) -> bool {
    let name = field.split(|b| *b == b'=').next().unwrap_or(field);
    std::str::from_utf8(name).is_ok() && !name.iter().any(|b| is_control(*b))
}

fn text_runs(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.utf8_chunks()
        .flat_map(|chunk| chunk.valid().as_bytes().split(|b| is_control(*b)))
        .filter(|run| run.len() >= MIN_RUN_BYTES)
}

/// Control characters that do not occur in texts, unlike blanks, line ends and escape sequences.
pub(super) const fn is_control(b: u8) -> bool {
    b < b' ' && !matches!(b, b'\t'..=b'\r' | 0x1b)
}

/// Media types of files, which a backend stores and does not read as text.
pub fn is_binary_mime(mime: &str) -> bool {
    let starts_ci = |p: &str| mime.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    let is_svg = mime.as_bytes().windows(3).any(|w| w.eq_ignore_ascii_case(b"svg"));
    (starts_ci("image/") && !is_svg)
        || starts_ci("audio/")
        || starts_ci("video/")
        || starts_ci("font/")
        || mime.eq_ignore_ascii_case("application/octet-stream")
        // A chunk of a resumable upload (tus).
        || mime.eq_ignore_ascii_case("application/offset+octet-stream")
        || mime.eq_ignore_ascii_case("application/pdf")
        || mime.eq_ignore_ascii_case("application/zip")
        || mime.eq_ignore_ascii_case("application/gzip")
}
