//! What `LIKE` and the simplest regular expressions fit.

/// `%` stands for anything and `_` for one character, unless a `\` stands in front.
pub(crate) fn like(pattern: &str, text: &str, any_case: bool) -> bool {
    let fold = |text: &str| -> Vec<char> { if any_case { text.to_lowercase().chars().collect() } else { text.chars().collect() } };
    let (pattern, text) = (fold(pattern), fold(text));
    let (mut p, mut t, mut star) = (0, 0, None);
    while t < text.len() {
        let (plain, width) = match pattern.get(p) {
            Some('\\') if p + 1 < pattern.len() => (pattern.get(p + 1), 2),
            Some('%') => {
                star = Some((p, t));
                p += 1;
                continue;
            }
            Some('_') => (text.get(t), 1),
            other => (other, 1),
        };
        if plain.is_some() && plain == text.get(t) {
            (p, t) = (p + width, t + 1);
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            (p, t) = (at + 1, from + 1);
        } else {
            return false;
        }
    }
    pattern.iter().skip(p).all(|c| *c == '%')
}

/// The patterns that psql sends: `^pg_toast` and `^(users)$`.
pub(super) fn simple_pattern(pattern: &str, text: &str) -> Option<bool> {
    let start = pattern.strip_prefix('^');
    let rest = start.unwrap_or(pattern);
    let end = rest.strip_suffix('$');
    let word = end.unwrap_or(rest).trim_start_matches('(').trim_end_matches(')');
    if word.contains(['.', '*', '[', '(', ')', '|', '+', '?', '\\', '{', '^', '$']) { return None; }
    Some(match (start, end) {
        (Some(_), Some(_)) => text == word,
        (Some(_), None) => text.starts_with(word),
        (None, Some(_)) => text.ends_with(word),
        (None, None) => text.contains(word),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_fit_as_in_a_database() {
        for (pattern, text, fits) in [("us%", "users", true), ("%er_", "users", true), ("us", "users", false), ("a\\_b", "a_b", true), ("a\\_b", "axb", false), ("%", "", true), ("US%", "users", false)] {
            assert_eq!(like(pattern, text, false), fits, "{pattern}");
        }
        assert!(like("US%", "users", true));
        assert_eq!((simple_pattern("^pg_toast", "pg_toast"), simple_pattern("^(a)$", "ab"), simple_pattern("a.*", "ab")), (Some(true), Some(false), None));
    }
}
