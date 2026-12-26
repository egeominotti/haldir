use super::xss_shell_lexer::eq_ci;

/// Languages of a code block that are also names of commands. `id` or `whoami` is no language.
const LANGUAGES: &[&[u8]] = &[
    b"sh", b"bash", b"dash", b"zsh", b"ash", b"ksh", b"powershell", b"pwsh", b"python", b"python3",
    b"perl", b"php", b"ruby", b"awk", b"sed", b"env",
];

/// Reads the Markdown code block whose fence starts at `at`: three or more backticks and one of
/// [`LANGUAGES`] alone on a line, closed by a line that starts with as many backticks. Returns the
/// text between the two lines and the offset behind the closing backticks.
///
/// To a shell the same text is a command in backticks, so whatever is not exactly this form stays
/// one, and so does a command in backticks within the block.
pub(super) fn code_block(input: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let (before, fence) = input.split_at_checked(at)?;
    // Only the first backtick of a run opens a fence, so a long run is counted once.
    if fence.first() != Some(&b'`') || before.last() == Some(&b'`') {
        return None;
    }
    let ticks = run_of_ticks(fence);
    if ticks < 3 || !starts_block(before) {
        return None;
    }
    let info_at = at + ticks;
    let info_len = input.get(info_at..)?.iter().position(|&b| b == b'\n')?;
    let language = input.get(info_at..info_at + info_len)?.trim_ascii();
    if !LANGUAGES.iter().any(|&name| eq_ci(language, name)) {
        return None;
    }
    let body_at = info_at + info_len + 1;
    let mut line_at = body_at;
    // The first line with enough backticks decides, so repeated openings are read only once.
    for line in input.get(body_at..)?.split_inclusive(|&b| b == b'\n') {
        let indent = line.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'>')).count();
        let rest = line.get(indent..).unwrap_or(&[]);
        let closing = run_of_ticks(rest);
        if closing >= ticks {
            let is_closed = closing == ticks && rest.get(closing).is_none_or(u8::is_ascii_whitespace);
            return is_closed.then_some((input.get(body_at..line_at)?, line_at + indent + closing));
        }
        line_at += line.len();
    }
    None
}

fn run_of_ticks(text: &[u8]) -> usize {
    text.iter().take_while(|&&b| b == b'`').count()
}

/// Whether the line that ends with `before` holds only what Markdown allows in front of a block:
/// blanks, `>` of a quotation, and the mark of a list item (`-` or `1.`) with a blank behind it.
fn starts_block(before: &[u8]) -> bool {
    let is_mark = |b: &u8| matches!(b, b' ' | b'\t' | b'>' | b'-' | b'*' | b'+' | b'.' | b')') || b.is_ascii_digit();
    let len = before.iter().rev().take_while(|b| is_mark(b)).count();
    let (head, line) = before.split_at(before.len() - len);
    if !head.last().is_none_or(|&b| b == b'\n') {
        return false;
    }
    let skip_blanks = |s: &[u8]| s.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'>')).count();
    let line = line.get(skip_blanks(line)..).unwrap_or(&[]);
    let digits = line.iter().take_while(|b| b.is_ascii_digit()).count();
    let mark = match line.get(digits) {
        None => return digits == 0,
        Some(b'.' | b')') if (1..=3).contains(&digits) => digits + 1,
        Some(b'-' | b'*' | b'+') if digits == 0 => 1,
        Some(_) => return false,
    };
    let rest = line.get(mark..).unwrap_or(&[]);
    !rest.is_empty() && rest.iter().all(|b| matches!(b, b' ' | b'\t'))
}
