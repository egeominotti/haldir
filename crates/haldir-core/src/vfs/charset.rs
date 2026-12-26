use std::rc::Rc;

/// Longest name in `[:name:]`, with its closing `:]`.
const MAX_CLASS_NAME: usize = 8;

/// A bracket expression such as `[a-z_]` or `[^[:space:]]`, in filename patterns and in `grep`.
#[derive(Debug, Clone)]
pub(super) struct CharSet {
    negated: bool,
    /// Sorted and without overlaps, so that a lookup does not depend on the length of the pattern.
    /// Shared, because `[a-z]{1000}` puts a copy into the compiled pattern each time.
    ranges: Rc<[(char, char)]>,
    /// Whether a range such as `z-a` was left out, which is an error in `grep`.
    pub(super) has_reversed_range: bool,
}

impl CharSet {
    pub(super) fn new(negated: bool, ranges: &[(char, char)]) -> Self {
        let mut sorted = ranges.to_vec();
        sorted.retain(|(low, high)| low <= high);
        let has_reversed_range = sorted.len() < ranges.len();
        sorted.sort_unstable();
        let mut merged: Vec<(char, char)> = Vec::with_capacity(sorted.len());
        for (low, high) in sorted {
            match merged.last_mut() {
                Some(last) if low <= last.1 => last.1 = last.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        Self {
            negated,
            ranges: merged.into(),
            has_reversed_range,
        }
    }

    pub(super) fn digit(negated: bool) -> Self {
        Self::new(negated, &[('0', '9')])
    }

    /// Letters, digits and `_`, which make up a word for `grep`.
    pub(super) fn word(negated: bool) -> Self {
        Self::new(negated, &[('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')])
    }

    pub(super) fn space(negated: bool) -> Self {
        Self::new(negated, &[('\t', '\r'), (' ', ' ')])
    }

    /// Parses what follows an opening `[`. Returns the set and how many characters it took, or
    /// `None` if it is not closed. With `escapes`, a backslash makes the next character ordinary.
    pub(super) fn parse(chars: &[char], negators: &[char], escapes: bool) -> Option<(Self, usize)> {
        let negated = chars.first().is_some_and(|c| negators.contains(c));
        let first = usize::from(negated);
        let mut ranges = Vec::new();
        let mut idx = first;
        loop {
            let ch = *chars.get(idx)?;
            if ch == ']' && idx > first {
                return Some((Self::new(negated, &ranges), idx.saturating_add(1)));
            }
            if ch == '['
                && let Some((class, used)) = named_class(chars.get(idx..)?)
            {
                ranges.extend_from_slice(class);
                idx = idx.saturating_add(used);
                continue;
            }
            let (low, next) = member(chars, idx, escapes)?;
            let after_dash = next.saturating_add(1);
            idx = next;
            let mut high = low;
            if chars.get(next) == Some(&'-') && chars.get(after_dash).is_some_and(|c| *c != ']') {
                (high, idx) = member(chars, after_dash, escapes)?;
            }
            ranges.push((low, high));
        }
    }

    pub(super) fn contains(&self, ch: char, fold_case: bool) -> bool {
        let has = |c: char| {
            let after = self.ranges.partition_point(|&(low, _)| low <= c);
            let candidate = after.checked_sub(1).and_then(|idx| self.ranges.get(idx));
            candidate.is_some_and(|&(_, high)| c <= high)
        };
        let listed = has(ch)
            || (fold_case && (has(ch.to_ascii_lowercase()) || has(ch.to_ascii_uppercase())));
        listed != self.negated
    }
}

fn member(chars: &[char], idx: usize, escapes: bool) -> Option<(char, usize)> {
    let next = idx.saturating_add(1);
    match *chars.get(idx)? {
        '\\' if escapes => Some((*chars.get(next)?, next.saturating_add(1))),
        ch => Some((ch, next)),
    }
}

/// Reads `[:name:]` at the start of `chars`; returns its ranges and length.
fn named_class(chars: &[char]) -> Option<(&'static [(char, char)], usize)> {
    let body: String = chars.iter().skip(2).take(MAX_CLASS_NAME).collect();
    let (name, _) = body
        .split_once(":]")
        .filter(|_| chars.get(1) == Some(&':'))?;
    let ranges: &[(char, char)] = match name {
        "alpha" => &[('a', 'z'), ('A', 'Z')],
        "digit" => &[('0', '9')],
        "alnum" => &[('a', 'z'), ('A', 'Z'), ('0', '9')],
        "upper" => &[('A', 'Z')],
        "lower" => &[('a', 'z')],
        "space" => &[('\t', '\r'), (' ', ' ')],
        "blank" => &[('\t', '\t'), (' ', ' ')],
        "punct" => &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')],
        "xdigit" => &[('0', '9'), ('a', 'f'), ('A', 'F')],
        "print" => &[(' ', '~')],
        "graph" => &[('!', '~')],
        "cntrl" => &[('\0', '\x1f'), ('\x7f', '\x7f')],
        _ => return None,
    };
    Some((ranges, name.len().saturating_add(4)))
}
