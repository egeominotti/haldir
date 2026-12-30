//! Small pieces of text that several decoys are made of.

use haldir_core::Company;
use serde_json::Value;

pub(crate) const BASE64_URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// The alphabet of bcrypt.
pub(crate) const CRYPT: &[u8] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// `len` characters of an alphabet, always the same ones for the same `what`.
pub(crate) fn random(company: &Company, what: &str, len: usize, alphabet: &[u8]) -> String {
    let digits = company.hex(what, len * 2);
    digits.as_bytes().chunks(2).filter_map(|pair| {
        let byte = usize::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        alphabet.get(byte % alphabet.len().max(1)).map(|c| char::from(*c))
    }).collect()
}

/// An id as Elasticsearch makes them: 16 bytes in base64 for addresses, which leaves four choices for the end.
pub(crate) fn random_id(company: &Company, what: &str) -> String {
    let mut id = random(company, what, 21, BASE64_URL);
    id.push(company.choose(what, ['A', 'Q', 'g', 'w']));
    id
}

/// `f81d4fae-7dec-41d0-a765-00a0c91e6bf6`
pub(crate) fn uuid(company: &Company, what: &str) -> String {
    let hex = company.hex(what, 30);
    let part = |from: usize, to: usize| hex.get(from..to).unwrap_or_default();
    let variant = company.choose(what, ['8', '9', 'a', 'b']);
    format!("{}-{}-4{}-{variant}{}-{}", part(0, 8), part(8, 12), part(12, 15), part(15, 18), part(18, 30))
}

/// A JSON object whose fields stay in this order. `serde_json` sorts them.
pub(crate) fn object(fields: &[(&str, Value)]) -> String {
    let fields: Vec<String> = fields.iter().map(|(name, value)| format!("{}:{value}", Value::from(*name))).collect();
    format!("{{{}}}", fields.join(","))
}

/// `*` stands for anything and `?` for one character. Read once, it can be held against many names.
pub(crate) struct Pattern {
    chars: Vec<char>,
    /// So many characters a name must have at least.
    shortest: usize,
}

impl Pattern {
    pub(crate) fn of(text: &str) -> Self {
        let mut chars: Vec<char> = text.chars().collect();
        // Several stars say no more than one.
        chars.dedup_by(|a, b| *a == '*' && *b == '*');
        Self { shortest: chars.iter().filter(|c| **c != '*').count(), chars }
    }

    pub(crate) fn fits(&self, text: &str) -> bool {
        if text.len() < self.shortest { return false; }
        let (pattern, text): (&[char], Vec<char>) = (&self.chars, text.chars().collect());
        let (mut p, mut t, mut star) = (0, 0, None);
        while t < text.len() {
            match pattern.get(p) {
                Some('*') => {
                    star = Some((p, t));
                    p += 1;
                }
                Some(c) if *c == '?' || *c == text[t] => (p, t) = (p + 1, t + 1),
                _ => match star {
                    Some((at, from)) => {
                        star = Some((at, from + 1));
                        (p, t) = (at + 1, from + 1);
                    }
                    None => return false,
                },
            }
        }
        pattern[p..].iter().all(|c| *c == '*')
    }
}

pub(crate) fn fits(pattern: &str, text: &str) -> bool {
    Pattern::of(pattern).fits(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_fits_as_in_a_shell() {
        for (pattern, text, fit) in [
            ("*", "", true), ("*", "abc", true), ("a*", "abc", true), ("*c", "abc", true), ("a*b*c", "axxbyyc", true),
            ("a?c", "abc", true), ("a?c", "ac", false), ("", "a", false), ("abc", "abc", true), ("*b", "abc", false), ("a**c", "abc", true), ("**", "", true), ("??", "\u{e9}\u{e9}", true), ("??", "\u{e9}", false),
        ] {
            assert_eq!(fits(pattern, text), fit, "{pattern} {text}");
        }
    }

    #[test]
    fn ids_have_the_shape_of_real_ones() {
        let company = Company::of(&[7; 32]);
        let (id, uuid) = (random_id(&company, "x"), uuid(&company, "x"));
        assert!(id.len() == 22 && id.bytes().all(|byte| BASE64_URL.contains(&byte)), "{id}");
        assert_eq!(uuid.split('-').map(str::len).collect::<Vec<_>>(), [8, 4, 4, 4, 12], "{uuid}");
        assert_eq!(object(&[("b", 1.into()), ("a", "x\"".into())]), r#"{"b":1,"a":"x\""}"#);
    }
}
