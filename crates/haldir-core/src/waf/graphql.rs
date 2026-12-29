//! Fields of a GraphQL document that a client printed over several lines. `id` alone on a line is the
//! most common one, and a command in a shell.

/// Reads a document from its start, once, up to each line end it is asked about.
pub(super) struct Selections<'a> {
    text: &'a [u8],
    at: usize,
    /// Selections that are open, and round brackets, in which there are arguments and no fields.
    depth: usize,
    brackets: usize,
    definition: Definition,
    is_valid: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Definition { None, Operation, Fragment }

impl<'a> Selections<'a> {
    pub(super) const fn new(text: &'a [u8]) -> Self {
        Self { text, at: 0, depth: 0, brackets: 0, definition: Definition::None, is_valid: true }
    }

    /// Whether the line behind the line end `end` stands among the fields of an object. All in front of
    /// it has to be GraphQL, without a character that joins or feeds commands. The fields of an
    /// operation itself are entry points and never `id`, so the shell's own `{⏎id⏎}` is none.
    pub(super) fn is_field_line(&mut self, end: usize) -> bool {
        while self.is_valid && self.at < end { self.is_valid = self.step(end); }
        let outer = usize::from(self.definition != Definition::Fragment);
        self.is_valid && self.brackets == 0 && self.depth > outer
    }

    fn step(&mut self, end: usize) -> bool {
        let rest = self.text.get(self.at..end).unwrap_or(&[]);
        let Some(&first) = rest.first() else { return false };
        let is_argument = self.brackets > 0;
        let mut len = 1;
        match first {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => {}
            b'#' => len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len()),
            b'_' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' => {
                len = rest.iter().position(|b| !b.is_ascii_alphanumeric() && *b != b'_').unwrap_or(rest.len());
                if self.definition == Definition::None {
                    self.definition = match rest.get(..len) {
                        Some(b"query" | b"mutation" | b"subscription") => Definition::Operation,
                        Some(b"fragment") => Definition::Fragment,
                        _ => return false,
                    };
                }
            }
            b'(' => self.brackets += 1,
            b')' if is_argument => self.brackets -= 1,
            b'{' if !is_argument => {
                if self.definition == Definition::None { self.definition = Definition::Operation; }
                self.depth += 1;
            }
            b'}' if !is_argument && self.depth > 0 => {
                self.depth -= 1;
                if self.depth == 0 { self.definition = Definition::None; }
            }
            // Aliases, directives and `...`.
            b':' | b'@' | b'.' => {}
            b'"' if is_argument => match string_len(rest) {
                Some(string) => len = string,
                None => return false,
            },
            b'$' | b'!' | b'=' | b'[' | b']' | b'{' | b'}' | b'-' | b'+' if is_argument => {}
            _ => return false,
        }
        self.at += len;
        true
    }
}

/// The length of the string at the start of `text`, which ends on its line, as in a shell.
fn string_len(text: &[u8]) -> Option<usize> {
    let mut i = 1;
    loop {
        match text.get(i)? {
            b'"' => return Some(i + 1),
            b'\n' => return None,
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
}
