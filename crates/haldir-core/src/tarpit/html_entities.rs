use super::html_entity_names::decode_text_entity;

const MAX_NUMERIC_ENTITY_BODY: usize = 16;
const MAX_SIGNIFICANT_ENTITY_DIGITS: usize = 7;

const NAMED_ENTITIES: [(&str, char); 12] = [
    ("nbsp;", ' '),
    ("ndash;", '\u{2013}'),
    ("mdash;", '\u{2014}'),
    ("rsquo;", '\''),
    ("lsquo;", '\''),
    ("apos;", '\''),
    ("hellip;", '\u{2026}'),
    ("quot;", '"'),
    ("amp;", '&'),
    ("colon;", ':'),
    ("sol;", '/'),
    ("bsol;", '\\'),
];

/// Decodes common named entities and decimal/hex numeric HTML character references
/// in a single pass so `&amp;#8230;` and `&amp;mdash;` are never double-decoded.
/// Control characters, invalid surrogates, and oversized codepoints are stripped.
pub(super) fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(tail) = input.get(i..) else { break };
        let Some(rel_amp) = tail.find('&') else {
            out.push_str(tail);
            break;
        };
        if rel_amp > 0
            && let Some(prefix) = tail.get(..rel_amp)
        {
            out.push_str(prefix);
        }
        i = i.saturating_add(rel_amp);
        let Some(after_amp) = input.get(i.saturating_add(1)..) else {
            out.push('&');
            break;
        };

        if let Some((ch, consumed)) =
            decode_named_entity(after_amp).or_else(|| decode_text_entity(after_amp))
        {
            out.push(ch);
            i = i.saturating_add(1).saturating_add(consumed);
            continue;
        }
        if let Some((decoded, consumed)) = decode_numeric_entity(after_amp) {
            if let Some(ch) = decoded {
                out.push(ch);
            }
            i = i.saturating_add(1).saturating_add(consumed);
            continue;
        }

        out.push('&');
        i = i.saturating_add(1);
    }

    out
}

/// Lenient single-pass HTML entity decoder for security inspection that skips arbitrary
/// leading zeros and optional trailing `;`, lowercasing ASCII inline. Returns `None`
/// (zero heap allocation) when no entity decodes.
pub(super) fn decode_html_entities_lenient_lower(input: &str) -> Option<String> {
    if !input.contains('&') {
        return None;
    }

    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(tail) = input.get(i..) else { break };
        let Some(rel_amp) = tail.find('&') else {
            if let Some(buf) = out.as_mut() {
                push_ascii_lowercase(buf, tail);
            }
            break;
        };
        if rel_amp > 0
            && let Some(buf) = out.as_mut()
            && let Some(prefix) = tail.get(..rel_amp)
        {
            push_ascii_lowercase(buf, prefix);
        }
        i = i.saturating_add(rel_amp);
        let Some(after_amp) = input.get(i.saturating_add(1)..) else {
            if let Some(buf) = out.as_mut() {
                buf.push('&');
            }
            break;
        };

        if let Some((ch, consumed)) = decode_named_entity(after_amp) {
            let buf = out.get_or_insert_with(|| init_lower_prefix(input, i));
            buf.push(ch.to_ascii_lowercase());
            i = i.saturating_add(1).saturating_add(consumed);
            continue;
        }
        if let Some((decoded, consumed)) = decode_numeric_entity_lenient(after_amp) {
            let buf = out.get_or_insert_with(|| init_lower_prefix(input, i));
            if let Some(ch) = decoded {
                buf.push(ch.to_ascii_lowercase());
            }
            i = i.saturating_add(1).saturating_add(consumed);
            continue;
        }

        if let Some(buf) = out.as_mut() {
            buf.push('&');
        }
        i = i.saturating_add(1);
    }

    out
}

fn init_lower_prefix(input: &str, end: usize) -> String {
    let mut buf = String::with_capacity(input.len());
    if let Some(prefix) = input.get(..end) {
        push_ascii_lowercase(&mut buf, prefix);
    }
    buf
}

fn push_ascii_lowercase(out: &mut String, s: &str) {
    if !s.bytes().any(|b| b.is_ascii_uppercase()) {
        out.push_str(s);
        return;
    }
    for ch in s.chars() {
        out.push(ch.to_ascii_lowercase());
    }
}

fn decode_named_entity(after_amp: &str) -> Option<(char, usize)> {
    for &(entity, ch) in &NAMED_ENTITIES {
        if after_amp.starts_with(entity) {
            return Some((ch, entity.len()));
        }
    }
    None
}

fn decode_numeric_entity(after_amp: &str) -> Option<(Option<char>, usize)> {
    let rest = after_amp.strip_prefix('#')?;
    let window_len = rest.len().min(MAX_NUMERIC_ENTITY_BODY.saturating_add(1));
    let semi_rel = rest.as_bytes().get(..window_len)?.iter().position(|&b| b == b';')?;
    let body = rest.get(..semi_rel)?;
    if body.is_empty() {
        return None;
    }

    let code = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else {
        if !body.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        body.parse::<u32>().ok()
    };

    let safe_char = filter_safe_entity_char(code);
    let consumed = 1usize.saturating_add(semi_rel).saturating_add(1);
    Some((safe_char, consumed))
}

fn decode_numeric_entity_lenient(after_amp: &str) -> Option<(Option<char>, usize)> {
    let rest = after_amp.strip_prefix('#')?;
    let (is_hex, after_prefix) = if let Some(hex_rest) =
        rest.strip_prefix('x').or_else(|| rest.strip_prefix('X'))
    {
        (true, hex_rest)
    } else {
        (false, rest)
    };

    let total_digits = after_prefix
        .bytes()
        .take_while(|&b| {
            if is_hex {
                b.is_ascii_hexdigit()
            } else {
                b.is_ascii_digit()
            }
        })
        .count();
    if total_digits == 0 {
        return None;
    }

    let digits = after_prefix.get(..total_digits)?;
    let leading_zeros = digits.bytes().take_while(|&b| b == b'0').count();
    let significant = digits.get(leading_zeros..).unwrap_or("");
    let code = if significant.is_empty() {
        Some(0u32)
    } else if significant.len() <= MAX_SIGNIFICANT_ENTITY_DIGITS {
        u32::from_str_radix(significant, if is_hex { 16 } else { 10 }).ok()
    } else {
        None
    };

    let has_semi = after_prefix.as_bytes().get(total_digits) == Some(&b';');
    let consumed = 1usize
        .saturating_add(usize::from(is_hex))
        .saturating_add(total_digits)
        .saturating_add(usize::from(has_semi));
    Some((filter_safe_entity_char_lenient(code), consumed))
}

fn filter_safe_entity_char(code: Option<u32>) -> Option<char> {
    code.and_then(char::from_u32)
        .filter(|&ch| ch >= ' ' && ch != '\x7f' && !ch.is_control())
}

fn filter_safe_entity_char_lenient(code: Option<u32>) -> Option<char> {
    code.and_then(char::from_u32)
        .filter(|&ch| matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && ch != '\x7f' && !ch.is_control()))
}
