use std::borrow::Cow;

/// Replaces characters that would drive the terminal or reorder text (control characters, bidi
/// overrides, zero-width marks). Paths, user agents and WAF messages come from attackers.
pub(crate) fn clean_text(raw: &str) -> Cow<'_, str> {
    if raw.chars().any(is_unsafe) {
        Cow::Owned(raw.chars().map(replace_unsafe).collect())
    } else {
        Cow::Borrowed(raw)
    }
}

fn is_unsafe(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn replace_unsafe(ch: char) -> char {
    match ch {
        '\n' | '\r' | '\t' => ' ',
        c if is_unsafe(c) => '\u{FFFD}',
        c => c,
    }
}
