//! Character sets that a backend decodes itself and in which no detector can read a payload.

use super::part::find_ci;

#[derive(Clone, Copy)]
enum Charset {
    Utf7,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Ebcdic,
}

/// The text of `body` in UTF-8 if it is in UTF-16, UTF-32, UTF-7 or EBCDIC, in each way that a backend may
/// read it. A text is at most half as long again as `body`.
///
/// Parsers for JSON and XML find out about all but UTF-7 from the first bytes, without any label.
/// `content_type` may name each of them, and body-parser accepts every name with `utf-` for JSON.
pub(super) fn decoded_texts<'a>(body: &'a [u8], content_type: &str) -> impl Iterator<Item = String> + 'a {
    charsets_of(body, content_type).iter().map(|charset| match charset {
        Charset::Utf7 => decode_utf7(body),
        Charset::Utf16Le => decode_units(units(body).map(u16::from_le_bytes)),
        Charset::Utf16Be => decode_units(units(body).map(u16::from_be_bytes)),
        Charset::Utf32Le => decode_codes(units(body).map(u32::from_le_bytes)),
        Charset::Utf32Be => decode_codes(units(body).map(u32::from_be_bytes)),
        Charset::Ebcdic => body.iter().map(|byte| char::from(EBCDIC.get(usize::from(*byte)).copied().unwrap_or(b' '))).collect(),
    })
}

/// The ASCII characters of EBCDIC. `!`, `[` and `]` have several places, because they differ between the code
/// pages 037, 500 and 1047, and everything else is a blank.
#[rustfmt::skip]
const EBCDIC: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x20, 0x09, 0x20, 0x7f, 0x20, 0x20, 0x20, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x20, 0x0a, 0x08, 0x20, 0x18, 0x19, 0x20, 0x20, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x0a, 0x17, 0x1b, 0x20, 0x20, 0x20, 0x20, 0x20, 0x05, 0x06, 0x07,
    0x20, 0x20, 0x16, 0x20, 0x20, 0x20, 0x20, 0x04, 0x20, 0x20, 0x20, 0x20, 0x14, 0x15, 0x20, 0x1a,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x5b, 0x2e, 0x3c, 0x28, 0x2b, 0x21,
    0x26, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x21, 0x24, 0x2a, 0x29, 0x3b, 0x20,
    0x2d, 0x2f, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x2c, 0x25, 0x5f, 0x3e, 0x3f,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x60, 0x3a, 0x23, 0x40, 0x27, 0x3d, 0x22,
    0x20, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x20, 0x7e, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x20, 0x20, 0x20, 0x5b, 0x20, 0x20,
    0x5e, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x5b, 0x5d, 0x20, 0x5d, 0x20, 0x20,
    0x7b, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x7d, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x5c, 0x20, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
];

fn charsets_of(body: &[u8], content_type: &str) -> &'static [Charset] {
    let names = |text: &[u8], name: &str| find_ci(text, name).next().is_some();
    let is_named = |name: &str| names(content_type.as_bytes(), name);
    // The first character of a document in JSON or XML.
    let is_start = |byte: &u8| matches!(byte, b'\t' | b'\n' | b'\r' | b' ' | b'"' | b'<' | b'[' | b'{');
    match body {
        [0xff, 0xfe, 0, 0, ..] => &[Charset::Utf32Le, Charset::Utf16Le],
        [0, 0, 0xfe, 0xff, ..] => &[Charset::Utf32Be],
        // `<?xml`, by which a parser of XML knows the character set of mainframes.
        [0x4c, 0x6f, 0xa7, 0x94, 0x93, ..] => &[Charset::Ebcdic],
        [0xff, 0xfe, ..] => &[Charset::Utf16Le],
        [0xfe, 0xff, ..] => &[Charset::Utf16Be],
        [first, 0, 0, 0, ..] if is_start(first) => &[Charset::Utf32Le],
        [0, 0, 0, first, ..] if is_start(first) => &[Charset::Utf32Be],
        [first, 0, ..] if is_start(first) => &[Charset::Utf16Le],
        [0, first, ..] if is_start(first) => &[Charset::Utf16Be],
        // Without a mark a backend guesses the order of the bytes.
        _ if is_named("utf-16") || is_named("utf16") || is_named("ucs-2") => &[Charset::Utf16Le, Charset::Utf16Be],
        _ if is_named("utf-32") || is_named("utf32") => &[Charset::Utf32Le, Charset::Utf32Be],
        _ if is_named("utf-7") || (body.starts_with(b"<?xml") && names(body.get(..128).unwrap_or(body), "utf-7")) => {
            &[Charset::Utf7]
        }
        _ => &[],
    }
}

fn units<const N: usize>(body: &[u8]) -> impl Iterator<Item = [u8; N]> {
    body.as_chunks().0.iter().copied()
}

/// Leaves out the byte order mark, behind which the text starts.
fn decode_units(units: impl Iterator<Item = u16>) -> String {
    let chars = char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    chars.filter(|c| *c != '\u{feff}').collect()
}

fn decode_codes(codes: impl Iterator<Item = u32>) -> String {
    let chars = codes.map(|code| char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
    chars.filter(|c| *c != '\u{feff}').collect()
}

/// Text in ASCII with other characters as UTF-16 in base64: `+ACc-` is a quote, `+-` a plus sign.
fn decode_utf7(body: &[u8]) -> String {
    let mut text = String::with_capacity(body.len());
    let mut rest = body;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != b'+' {
            text.push(char::from(byte));
            continue;
        }
        let (mut bits, mut count, mut units) = (0u32, 0u32, Vec::new());
        while let Some((digit, tail)) = rest.split_first().and_then(|(b, tail)| Some((base64_digit(*b)?, tail))) {
            rest = tail;
            bits = bits << 6 | digit;
            count += 6;
            if count >= 16 {
                count -= 16;
                units.push((bits >> count) as u16);
            }
        }
        if rest.len() == tail.len() && rest.starts_with(b"-") { text.push('+'); }
        text.push_str(&decode_units(units.into_iter()));
        rest = rest.strip_prefix(b"-").unwrap_or(rest);
    }
    text
}

fn base64_digit(byte: u8) -> Option<u32> {
    let digit = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(digit))
}
