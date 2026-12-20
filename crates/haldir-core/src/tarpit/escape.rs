use super::html_entities::decode_html_entities_lenient;

const MAX_ESCAPE_PASSES: usize = 4;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_decoded_ascii(ch: char) -> bool {
    ch.is_ascii() && (!ch.is_ascii_control() || matches!(ch, '\n' | '\r' | '\t'))
}

fn decode_escapes_once(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == b'\\' {
            if bytes.get(idx.saturating_add(1)) == Some(&b'/') {
                out.push('/');
                changed = true;
                idx = idx.saturating_add(2);
                continue;
            }
            if bytes.get(idx.saturating_add(1)) == Some(&b'\\') {
                out.push('\\');
                changed = true;
                idx = idx.saturating_add(2);
                continue;
            }
            if bytes.get(idx.saturating_add(1)) == Some(&b'x')
                && let (Some(&h0), Some(&h1)) = (
                    bytes.get(idx.saturating_add(2)),
                    bytes.get(idx.saturating_add(3)),
                )
                && let (Some(n0), Some(n1)) = (hex_nibble(h0), hex_nibble(h1))
            {
                let ch = char::from((n0 << 4) | n1);
                if is_safe_decoded_ascii(ch) {
                    out.push(ch.to_ascii_lowercase());
                    changed = true;
                    idx = idx.saturating_add(4);
                    continue;
                }
            }
            if bytes.get(idx.saturating_add(1)) == Some(&b'u')
                && let (Some(&h0), Some(&h1), Some(&h2), Some(&h3)) = (
                    bytes.get(idx.saturating_add(2)),
                    bytes.get(idx.saturating_add(3)),
                    bytes.get(idx.saturating_add(4)),
                    bytes.get(idx.saturating_add(5)),
                )
                && let (Some(n0), Some(n1), Some(n2), Some(n3)) =
                    (hex_nibble(h0), hex_nibble(h1), hex_nibble(h2), hex_nibble(h3))
            {
                let code = (u16::from(n0) << 12)
                    | (u16::from(n1) << 8)
                    | (u16::from(n2) << 4)
                    | u16::from(n3);
                if let Some(ch) = char::from_u32(u32::from(code))
                    && is_safe_decoded_ascii(ch)
                {
                    out.push(ch.to_ascii_lowercase());
                    changed = true;
                    idx = idx.saturating_add(6);
                    continue;
                }
            }
        }
        if let Some(ch) = input.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    (out, changed)
}

pub(super) fn check_normalized_views<E>(
    lower: &str,
    mut check: impl FnMut(&str) -> Result<(), E>,
) -> Result<(), E> {
    if !lower.contains('\\') && !lower.contains('&') {
        return Ok(());
    }
    let mut current = lower.to_owned();
    for _ in 0..MAX_ESCAPE_PASSES {
        let mut pass_changed = false;
        if current.contains('&') {
            let decoded = decode_html_entities_lenient(&current).to_ascii_lowercase();
            if decoded != current {
                check(&decoded)?;
                pass_changed = true;
                current = decoded;
            }
        }
        if current.contains('\\') {
            let (next, changed) = decode_escapes_once(&current);
            if changed {
                check(&next)?;
                pass_changed = true;
                current = next;
            }
        }
        if !pass_changed {
            break;
        }
    }
    Ok(())
}

#[cfg(kani)]
pub(super) fn normalize_escapes(lower: &str) -> Option<String> {
    let mut last: Option<String> = None;
    let _ = check_normalized_views::<std::convert::Infallible>(lower, |view| {
        last = Some(view.to_owned());
        Ok(())
    });
    last
}
