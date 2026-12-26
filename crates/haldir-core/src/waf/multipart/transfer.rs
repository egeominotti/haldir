//! Bodies of parts that a backend decodes before the application gets them: Django and formidable
//! read `Content-Transfer-Encoding: base64`, Go reads `quoted-printable`, and Werkzeug 1 both.

use super::part::{MultipartPart, find_ci};

/// What a base64 decoder does with text behind complete padding (`YQ==`).
#[derive(Clone, Copy)]
enum Padding {
    /// Nothing more is read, as in Node.js and older Python versions such as 3.9.
    Ends,
    /// `=` is skipped like any byte outside the alphabet, as in Python 3.13.15, 3.14.8 and 3.15.3.
    Skipped,
    /// Backends that decode each line (Werkzeug 1) or each chunk (formidable) by itself.
    Restarts,
}

/// The body of `part` in each form a backend may decode it to. No form is longer than the body.
///
/// The header lines are only searched for the names: a folded or repeated header is read in one way
/// here and in another there, and a needless attempt yields harmless bytes.
pub(super) fn decoded_bodies(part: &MultipartPart<'_>) -> impl Iterator<Item = Vec<u8>> {
    let headers = part.headers.as_bytes();
    let has = |name: &str| find_ci(headers, name).next().is_some();
    let is_encoded = has("content-transfer-encoding");
    let is_base64 = is_encoded && has("base64");
    let is_url_safe = is_base64 && part.body.iter().any(|b| matches!(b, b'-' | b'_'));
    let goes_on = is_base64
        && part.body.iter().skip_while(|b| **b != b'=').any(|b| b.is_ascii_alphanumeric());
    let is_quoted = is_encoded && has("quoted-printable");
    let text = part.body;
    let base64 = [
        (is_base64, false, Padding::Ends),
        (is_url_safe, true, Padding::Ends),
        (goes_on, false, Padding::Skipped),
        (goes_on, false, Padding::Restarts),
        (goes_on && is_url_safe, true, Padding::Restarts),
    ];
    let base64 = base64.into_iter().filter(|(applies, ..)| *applies);
    base64
        .map(move |(_, url_safe, padding)| decode_base64(text, url_safe, padding))
        .chain(is_quoted.then_some(text).into_iter().map(decode_quoted_printable))
        .filter(|body| !body.is_empty())
}

/// Decodes like Python: bytes outside the alphabet are skipped. Node.js also reads the URL-safe
/// alphabet. An incomplete end counts, as the inspected prefix can cut a value anywhere.
fn decode_base64(text: &[u8], url_safe: bool, padding: Padding) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let (mut bits, mut digits, mut pads) = (0u32, 0u8, 0u8);
    for &byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            b'=' if digits >= 2 => {
                pads += 1;
                match padding {
                    Padding::Ends if digits + pads >= 4 => break,
                    Padding::Restarts if digits + pads >= 4 => (digits, pads) = (0, 0),
                    _ => {}
                }
                continue;
            }
            _ => continue,
        };
        pads = 0;
        bits = (bits << 6) | u32::from(value);
        digits = (digits + 1) % 4;
        // Each digit but the first of four completes a byte.
        let unused = match digits {
            2 => 4,
            3 => 2,
            0 => 0,
            _ => continue,
        };
        out.push((bits >> unused) as u8);
    }
    out
}

/// Decodes like Go: `=` and two hex digits are a byte, `=` at the end of a line joins it to the next
/// one, and any other `=` stands for itself.
fn decode_quoted_printable(text: &[u8]) -> Vec<u8> {
    let hex = |at: usize| text.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0usize;
    while let Some(&byte) = text.get(at) {
        at += 1;
        if byte != b'=' {
            out.push(byte);
        } else if let (Some(high), Some(low)) = (hex(at), hex(at + 1)) {
            out.push((high * 16 + low) as u8);
            at += 2;
        } else {
            let rest = text.get(at..).unwrap_or(&[]);
            let blanks = rest.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\r')).count();
            match rest.get(blanks) {
                Some(b'\n') => at += blanks + 1,
                Some(_) => out.push(byte),
                None => break,
            }
        }
    }
    out
}
