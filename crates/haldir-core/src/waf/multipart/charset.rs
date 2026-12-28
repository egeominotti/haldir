//! Character sets that a backend decodes itself and in which no detector can read a payload.

use super::part::find_ci;

#[derive(Clone, Copy)]
enum Charset {
    Utf7,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

/// The text of `body` in UTF-8 if it is in UTF-16, UTF-32 or UTF-7, in each way that a backend may
/// read it. A text is at most half as long again as `body`.
///
/// Parsers for JSON and XML find out about the first two from the first bytes, without any label.
/// `content_type` may name each of them, and body-parser accepts every name with `utf-` for JSON.
pub(super) fn decoded_texts<'a>(body: &'a [u8], content_type: &str) -> impl Iterator<Item = String> + 'a {
    charsets_of(body, content_type).iter().map(|charset| match charset {
        Charset::Utf7 => decode_utf7(body),
        Charset::Utf16Le => decode_units(units(body).map(u16::from_le_bytes)),
        Charset::Utf16Be => decode_units(units(body).map(u16::from_be_bytes)),
        Charset::Utf32Le => decode_codes(units(body).map(u32::from_le_bytes)),
        Charset::Utf32Be => decode_codes(units(body).map(u32::from_be_bytes)),
    })
}

fn charsets_of(body: &[u8], content_type: &str) -> &'static [Charset] {
    let names = |text: &[u8], name: &str| find_ci(text, name).next().is_some();
    let is_named = |name: &str| names(content_type.as_bytes(), name);
    // The first character of a document in JSON or XML.
    let is_start = |byte: &u8| matches!(byte, b'\t' | b'\n' | b'\r' | b' ' | b'"' | b'<' | b'[' | b'{');
    match body {
        [0xff, 0xfe, 0, 0, ..] => &[Charset::Utf32Le, Charset::Utf16Le],
        [0, 0, 0xfe, 0xff, ..] => &[Charset::Utf32Be],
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
