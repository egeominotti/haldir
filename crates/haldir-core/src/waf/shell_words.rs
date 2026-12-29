//! One simple command, read the way a shell reads it: without its quotes, backslashes and empty variables.

/// Longest command that is looked at. What an attacker runs shows at its beginning.
const MAX_COMMAND_BYTES: usize = 192;

/// The words of a command, up to the next separator.
pub(super) struct Command {
    text: [u8; MAX_COMMAND_BYTES],
    len: usize,
    is_first_over: bool,
    /// The first word is written so that its name does not show: `i''d`, `w\hoami`, `i$@d`, `$'\x69d'`.
    pub(super) is_hidden: bool,
    /// All of the first word is in quotes, as a value in CSV or in code is.
    pub(super) is_quoted: bool,
    /// A `(` or `{` stands in front: `(id)`, `{ id; }`, `{cat,/etc/passwd}`.
    pub(super) is_grouped: bool,
    /// Its output goes to a file or to another output: `id>/tmp/x`, `id 2>&1`.
    pub(super) is_redirected: bool,
    /// What ended the command, `None` at the end of the text.
    pub(super) end: Option<u8>,
}

impl Command {
    pub(super) fn read(input: &[u8]) -> Self {
        let mut command = Self { text: [0; MAX_COMMAND_BYTES], len: 0, is_first_over: false, is_hidden: false, is_quoted: false, is_grouped: false, is_redirected: false, end: None };
        let mut quote = None;
        let (mut i, mut in_braces) = (0usize, false);
        while let Some(&c) = input.get(i).filter(|_| i < MAX_COMMAND_BYTES) {
            let next = input.get(i + 1).copied();
            i += 1;
            match (quote, c) {
                (Some(open), _) if c == open => {
                    quote = None;
                    let is_joined = next.is_some_and(is_name);
                    if command.in_first_word() {
                        command.is_hidden |= is_joined;
                        command.is_quoted &= !is_joined;
                    }
                }
                (None, b'$') if next == Some(b'\'') => {
                    command.is_hidden |= command.in_first_word();
                    i = command.push_escaped(input, i + 1);
                }
                // The application closes its own quote behind the command: `1";id"`.
                (None, b'\'' | b'"') if !command.at_word_start() && !closes(input, i, c) => { command.end = Some(c); break; }
                (None, b'\'' | b'"') => {
                    if command.in_first_word() {
                        // `whoami"` closes a quote of the application, `who"ami` hides a name.
                        let behind = if next == Some(c) { input.get(i + 1).copied() } else { next };
                        let is_inside = !command.at_word_start() && behind.is_some_and(is_name);
                        command.is_hidden |= is_inside;
                        command.is_quoted |= command.at_word_start();
                    }
                    quote = Some(c);
                }
                (None | Some(b'"'), b'\\') => {
                    let Some(escaped) = next else { break };
                    command.is_hidden |= quote.is_none() && command.in_first_word() && escaped.is_ascii_lowercase();
                    // A backslash before a line end joins the two lines.
                    if escaped != b'\n' { command.push(escaped); }
                    i += 1;
                }
                (None | Some(b'"'), b'$') if !command.at_word_start() && let Some(len) = empty_variable(input.get(i..).unwrap_or(&[])) => {
                    command.is_hidden |= command.in_first_word() && input.get(i + len).copied().is_some_and(is_name);
                    i += len;
                }
                (Some(_), _) => command.push(c),
                (None, b' ' | b'\t') => command.end_word(),
                (None, b',') if in_braces => {
                    command.is_grouped = true;
                    command.end_word();
                }
                (None, b'}') if in_braces => {
                    // `{id}` is a placeholder: a shell looks for a command of that name.
                    if !command.is_grouped { command.len = 0; }
                    break;
                }
                (None, b'(') if command.len == 0 => command.is_grouped = true,
                (None, b'{') if command.len == 0 => {
                    in_braces = !matches!(next, Some(b' ' | b'\t'));
                    command.is_grouped = !in_braces;
                }
                (None, b'<' | b'>') => {
                    // `2>&1` and `2>/dev/null` belong together.
                    let is_number = matches!(command.last_word(), [b'0'..=b'9']);
                    if is_number { command.len -= 1; }
                    if let (Some(b'&'), Some(b'0'..=b'9')) = (next, input.get(i + 1)) {
                        command.is_redirected = true;
                        i += 2;
                        continue;
                    }
                    command.end_word();
                    command.push(c);
                    while matches!(input.get(i), Some(b' ' | b'\t')) { i += 1; }
                    command.is_redirected |= c == b'>' && input.get(i) == Some(&b'/');
                }
                (None, b'#') if command.at_word_start() => { command.end = Some(c); break; }
                (None, b';' | b'|' | b'&' | b'\n' | b'\r' | b'(' | b')' | b'`') => { command.end = Some(c); break; }
                (None, _) => command.push(c),
            }
        }
        command
    }

    pub(super) fn words(&self) -> impl Iterator<Item = &[u8]> + Clone {
        self.text.get(..self.len).unwrap_or(&[]).split(|b| *b == 0).filter(|word| !word.is_empty())
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.text.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    fn end_word(&mut self) {
        if !self.at_word_start() {
            self.push(0);
            self.is_first_over = true;
        }
    }

    fn at_word_start(&self) -> bool {
        self.len.checked_sub(1).is_none_or(|last| self.text.get(last) == Some(&0))
    }

    fn last_word(&self) -> &[u8] {
        self.text.get(..self.len).and_then(|text| text.rsplit(|b| *b == 0).next()).unwrap_or(&[])
    }

    const fn in_first_word(&self) -> bool {
        !self.is_first_over
    }

    /// Reads the rest of `$'…'` from `i` on and returns the offset behind it.
    fn push_escaped(&mut self, input: &[u8], mut i: usize) -> usize {
        while let Some(&c) = input.get(i) {
            i += 1;
            if c == b'\'' || i > MAX_COMMAND_BYTES { break; }
            if c != b'\\' { self.push(c); continue; }
            let (radix, skip, most) = if input.get(i) == Some(&b'x') { (16, 1, 2) } else { (8, 0, 3) };
            let digits = input.get(i + skip..).unwrap_or(&[]).iter().take(most).map_while(|d| char::from(*d).to_digit(radix));
            let (len, value) = digits.fold((0usize, 0u32), |(len, value), digit| (len + 1, value * radix + digit));
            if len > 0 {
                self.push(u8::try_from(value & 0xff).unwrap_or(0));
                i += skip + len;
            }
        }
        i
    }
}

const fn is_name(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b'\\' | b'$')
}

/// Whether the quote that opens before `i` closes within the same word.
fn closes(input: &[u8], i: usize, quote: u8) -> bool {
    let rest = input.get(i..).unwrap_or(&[]);
    rest.iter().take(MAX_COMMAND_BYTES).take_while(|b| !b.is_ascii_whitespace()).any(|b| *b == quote)
}

/// The length of a variable (behind its `$`) that is empty in the shell of an application: `$@`, `$*`, `$9`, `${x}`.
fn empty_variable(rest: &[u8]) -> Option<usize> {
    match rest {
        [b'@' | b'*' | b'1'..=b'9', ..] => Some(1),
        [b'{', name @ ..] => {
            let len = name.iter().take(32).position(|b| *b == b'}')?;
            name.get(..len)?.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'*')).then_some(len + 2)
        }
        _ => None,
    }
}

/// Whether `pattern` with the wildcards `?` and `*` names `path`. As in a shell, they stand for no `/`.
pub(super) fn is_match(pattern: &[u8], path: &[u8]) -> bool {
    let (mut p, mut t, mut retry) = (0usize, 0usize, None);
    while let Some(&byte) = path.get(t) {
        match pattern.get(p) {
            Some(b'*') => { retry = Some((p, t)); p += 1; }
            Some(b'?') if byte != b'/' => { p += 1; t += 1; }
            Some(&c) if c == byte => { p += 1; t += 1; }
            _ => {
                let Some((star, at)) = retry.filter(|&(_, at)| path.get(at) != Some(&b'/')) else { return false };
                retry = Some((star, at + 1));
                p = star + 1;
                t = at + 1;
            }
        }
    }
    pattern.get(p..).unwrap_or(&[]).iter().all(|b| *b == b'*')
}
