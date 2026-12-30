//! Splits a question to a database into words. Its length is limited by whoever reads it from the connection.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sort {
    Word,
    /// A name in quotes, whose letters keep their case.
    Name,
    Text,
    Number,
    /// `@@version`
    Variable,
    Sign,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Word {
    pub(crate) kind: Sort,
    pub(crate) text: String,
    /// Where it begins and ends in the question.
    pub(crate) at: usize,
    pub(crate) end: usize,
}

impl Word {
    pub(crate) fn is(&self, text: &str) -> bool {
        matches!(self.kind, Sort::Word | Sort::Sign) && self.text.eq_ignore_ascii_case(text)
    }
}

const SIGNS: [&str; 10] = ["<=", ">=", "<>", "!=", "||", "::", ":=", "!~", "&&", "->"];

/// A quote without an end becomes a sign at its place, where nobody expects one.
pub(crate) fn words(text: &str, maria: bool) -> Vec<Word> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let rest = text.get(at..).unwrap_or_default();
        let after = |sign: &str| rest.find(sign).map_or(bytes.len(), |place| at + place + sign.len());
        // MariaDB runs what stands in `/*!40101 ... */` and `/*M!100100 ... */`.
        if let Some(sign) = ["/*!", "/*M!"].into_iter().find(|sign| maria && rest.starts_with(sign)) {
            at += sign.len() + rest.bytes().skip(sign.len()).take_while(u8::is_ascii_digit).count();
            continue;
        }
        if maria && rest.starts_with("*/") { at += 2; continue; }
        if rest.starts_with("/*") { at = after("*/"); continue; }
        if rest.starts_with("--") || maria && byte == b'#' { at = after("\n"); continue; }
        if byte.is_ascii_whitespace() { at += 1; continue; }

        let quote = match byte {
            b'\'' => Some((Sort::Text, 0)),
            b'"' => Some((if maria { Sort::Text } else { Sort::Name }, 0)),
            b'`' if maria => Some((Sort::Name, 0)),
            b'e' | b'E' if !maria && bytes.get(at + 1) == Some(&b'\'') => Some((Sort::Text, 1)),
            _ => None,
        };
        if let Some((kind, skip)) = quote {
            let escapes = maria || skip == 1;
            match quoted(text, at + skip, escapes) {
                Some((inner, end)) => found.push(Word { kind, text: inner, at, end }),
                None => {
                    found.push(Word { kind: Sort::Sign, text: "'".to_owned(), at, end: bytes.len() });
                    break;
                }
            }
            at = found.last().map_or(bytes.len(), |word| word.end);
            continue;
        }
        // `$$ any text $$` and `$name$ any text $name$`
        if !maria && byte == b'$' && let Some(sign) = rest.get(1..).and_then(|rest| rest.split_once('$')).map(|(name, _)| name).filter(|name| name.chars().all(|c| c.is_alphabetic() || c == '_')) {
            let from = sign.len() + 2;
            let inner = rest.get(from..).and_then(|inner| inner.split_once(rest.get(..from)?)).map_or("", |(inner, _)| inner);
            let end = (at + 2 * from + inner.len()).min(bytes.len());
            found.push(Word { kind: Sort::Text, text: inner.to_owned(), at, end });
            at = end;
            continue;
        }
        let length = |from: usize, part: fn(char) -> bool| rest.get(from..).unwrap_or_default().chars().take_while(|c| part(*c)).map(char::len_utf8).sum::<usize>();
        let in_name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
        let (kind, size) = if rest.starts_with("@@") {
            (Sort::Variable, 2 + length(2, |c| c.is_alphanumeric() || c == '_' || c == '.'))
        } else if maria && rest.starts_with("0x") && rest.as_bytes().get(2).is_some_and(u8::is_ascii_hexdigit) {
            let size = 2 + length(2, |c| c.is_ascii_hexdigit());
            let digits = rest.get(2..size).unwrap_or_default().as_bytes();
            let bytes: Vec<u8> = digits.rchunks(2).rev().filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()).collect();
            found.push(Word { kind: Sort::Text, text: String::from_utf8_lossy(&bytes).into_owned(), at, end: at + size });
            at += size;
            continue;
        } else if byte.is_ascii_digit() || byte == b'.' && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
            (Sort::Number, length(0, |c| c.is_ascii_digit() || c == '.'))
        } else if rest.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '$') {
            (Sort::Word, length(0, in_name))
        } else if let Some(sign) = SIGNS.iter().find(|sign| rest.starts_with(**sign)) {
            (Sort::Sign, sign.len())
        } else {
            (Sort::Sign, rest.chars().next().map_or(1, char::len_utf8))
        };
        let end = at + size;
        let skip = if kind == Sort::Variable { 2 } else { 0 };
        found.push(Word { kind, text: text.get(at + skip..end).unwrap_or_default().to_owned(), at, end });
        at = end;
    }
    found
}

/// The text between two quotes and the place after the second one.
fn quoted(text: &str, at: usize, escapes: bool) -> Option<(String, usize)> {
    let mut chars = text.get(at..)?.char_indices();
    let (_, quote) = chars.next()?;
    let mut inner = String::new();
    while let Some((place, c)) = chars.next() {
        if c == '\\' && escapes {
            inner.push(match chars.next()?.1 {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            });
        } else if c == quote {
            // Two of them stand for one.
            if !chars.as_str().starts_with(quote) { return Some((inner, at + place + c.len_utf8())); }
            inner.push(quote);
            chars.next();
        } else {
            inner.push(c);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(text: &str, maria: bool) -> Vec<String> {
        words(text, maria).into_iter().map(|word| word.text).collect()
    }

    #[test]
    fn a_question_falls_into_words() {
        assert_eq!(texts("SELECT `a b`, 'it''s' -- x\nFROM t /* y */ WHERE n>=1.5;", true), ["SELECT", "a b", ",", "it's", "FROM", "t", "WHERE", "n", ">=", "1.5", ";"]);
        assert_eq!(texts("/*!40101 SET NAMES utf8 */", true), ["SET", "NAMES", "utf8"]);
        assert_eq!(texts("/*M!100100 SET NAMES utf8 */", true), ["SET", "NAMES", "utf8"]);
        assert_eq!(texts("select E'a\\n', \"B\", x::text", false), ["select", "a\n", ",", "B", ",", "x", "::", "text"]);
        assert_eq!(texts("concat(0x7e4142,1)", true), ["concat", "(", "~AB", ",", "1", ")"]);
        assert_eq!(texts("SELECT @@version, 'open", true), ["SELECT", "version", ",", "'"]);
        assert_eq!(texts("\u{1F980} \u{e9}", false), ["\u{1F980}", "\u{e9}"]);
        let found = words("SELECT 'a' b", false);
        assert_eq!((found[1].at, found[1].end, found[2].at), (7, 10, 11));
    }
}
