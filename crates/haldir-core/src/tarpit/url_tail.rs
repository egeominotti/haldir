use super::url_scan::value_names_a_host;
use super::urls::{decoded_host, value_authority};

/// Longer than any host name, even with every byte percent-encoded.
const MAX_HOST_LEN: usize = 768;

/// Characters that make a URL parser refuse the host.
const NOT_IN_HOST: [char; 5] = [' ', '[', ']', '<', '>'];

/// Reads the rest of an authority that goes on behind the punctuation at which `take_authority`
/// stops: `https://shop.example;@evil.test/` opens `evil.test`.
#[derive(Default)]
pub(super) struct AuthorityTail {
    /// Ends of the last text read outside quotes and of the last one read inside parentheses. A URL
    /// that starts before that end has the same end, so the scan stays linear.
    read_to: [usize; 2],
}

impl AuthorityTail {
    /// The other host a URL leads to when it is read to its real end, if any. `authority` is the
    /// start of `rest`, which begins at offset `at` of the text, and `close` is what ends the value
    /// that holds the URL, if one does.
    pub(super) fn other_host(
        &mut self,
        rest: &str,
        authority: &str,
        at: usize,
        close: Option<char>,
    ) -> Option<String> {
        let quote = close.filter(|c| matches!(c, '"' | '\''));
        if !authority.is_empty() && !rest.starts_with(' ') {
            let next_byte = rest.as_bytes().get(authority.len()).copied();
            if let Some(q) = quote {
                if next_byte.is_none_or(|b| b == q as u8 || matches!(b, b'/' | b'\\' | b'?' | b'#')) {
                    return None;
                }
            } else if next_byte.is_none_or(|b| {
                matches!(b, b'/' | b'\\' | b'?' | b'#' | b'>')
                    || b.is_ascii_whitespace()
                    || close.is_some_and(|c| b == c as u8)
            }) {
                if let Some(read_to) = self.read_to.get_mut(usize::from(close == Some(')'))) {
                    *read_to = (*read_to).max(at.saturating_add(authority.len()));
                }
                return None;
            }
        }
        let full = if let Some(quote) = quote {
            // Behind `//` a blank begins a comment, but behind a scheme it is part of the userinfo.
            value_authority(rest.trim_start_matches(' '), quote)
        } else {
            let read_to = self.read_to.get_mut(usize::from(close == Some(')')))?;
            let end = if at < *read_to { *read_to - at } else { glued_len(rest, close) };
            // The URL before this one had the same host behind its last `@`, and text without an `@`
            // is too long for a host here.
            if at < *read_to && end > MAX_HOST_LEN {
                return None;
            }
            *read_to = at.saturating_add(end);
            rest.get(..end)?.to_owned()
        };
        // In the list `https://a.example,https://b.example` the next scheme is no part of the host.
        let full = full.strip_suffix("https:").or_else(|| full.strip_suffix("http:")).unwrap_or(&full);
        // What ends a sentence, a list item or a bracket. `get(` in `config.get(` is no domain.
        let full = full.trim_end_matches(['.', ',', ';', ':', '!', '?', '\'', '"', '`', ')', ']', '}', '>', '*', '~']);
        let tail = full.get(authority.len()..).filter(|tail| !tail.is_empty())?;
        let host = decoded_host(full).unwrap_or_else(|| full.to_owned());
        let has_userinfo = tail.contains('@');
        // Without any punctuation it can still be an IPv4 address written as one number.
        let is_word = authority.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric());
        if (has_userinfo || is_word) && value_names_a_host(full) {
            return Some(host);
        }
        if quote.is_some() && host.contains(NOT_IN_HOST) {
            return None;
        }
        // A line break can also separate the URL from a next line, unless a path follows at once:
        // `a.com<TAB>pany/x` opens `a.company`.
        let is_new = has_userinfo
            || decoded_host(tail).as_deref().unwrap_or(tail).contains('.')
            || (quote.is_some() && is_before_path(rest, full));
        (is_new && ends_in_a_domain(&host)).then_some(host)
    }
}

/// Whether a path, query or fragment directly follows `full` in the quoted value `rest`, which can
/// hold tabs and line breaks that `full` does not.
fn is_before_path(rest: &str, full: &str) -> bool {
    let mut chars = rest.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n'));
    chars.nth(full.chars().count()).is_some_and(|c| matches!(c, '/' | '\\' | '?' | '#'))
}

/// Whether the value `authority` is a host with punctuation in front of its domain (`=x.b.test`),
/// which a wildcard DNS record answers for.
pub(super) fn value_ends_in_a_domain(authority: &str) -> bool {
    let decoded = decoded_host(authority);
    let host = decoded.as_deref().unwrap_or(authority);
    !host.contains(NOT_IN_HOST) && ends_in_a_domain(host)
}

/// Whatever stands in front of it, a name belongs to whoever holds its last two labels. Nobody can
/// hold `com,b.test`, the end of `a.com,b.test`.
fn ends_in_a_domain(host: &str) -> bool {
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()));
    let mut labels = name.map_or(host, |(name, _)| name).trim_end_matches('.').rsplit('.');
    let is_held = |label: &str| {
        label.chars().any(|c| !c.is_ascii_digit())
            && label.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_') || !c.is_ascii())
    };
    labels.next().is_some_and(is_held) && labels.next().is_some_and(is_held)
}

/// Length of the text in front of the first character that ends an authority in running text or in
/// an unquoted value. A quote does too, unless userinfo ends right behind it: `'@evil.test`.
fn glued_len(rest: &str, close: Option<char>) -> usize {
    let mut chars = rest.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let ends = match c {
            '"' | '\'' | '`' => chars.peek().is_none_or(|&(_, next)| next != '@'),
            '/' | '\\' | '?' | '#' | '>' => true,
            _ => c.is_ascii_whitespace() || close == Some(c),
        };
        if ends {
            return at;
        }
    }
    rest.len()
}
