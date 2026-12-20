const MAX_ESCAPE_PASSES: usize = 4;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
                    && ch.is_ascii()
                    && !ch.is_ascii_control()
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

pub(super) fn normalize_escapes(lower: &str) -> Option<String> {
    if !lower.contains('\\') {
        return None;
    }
    let mut current = lower.to_owned();
    let mut any_changed = false;
    for _ in 0..MAX_ESCAPE_PASSES {
        let (next, changed) = decode_escapes_once(&current);
        if !changed {
            break;
        }
        any_changed = true;
        current = next;
    }
    any_changed.then_some(current)
}
