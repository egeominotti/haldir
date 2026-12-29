//! `id` as the name of a column, in a table of Markdown (`| id | integer |`) or CSV (`name;id;price`).

use super::shell_lexer::SUBST_CMDS;

/// Commands that say or do something without any argument, besides [`SUBST_CMDS`].
const BARE_CMDS: &[&[u8]] = &[
    b"arp", b"busybox", b"crontab", b"df", b"dir", b"dmesg", b"du", b"echo", b"exit", b"halt", b"history", b"hostname",
    b"ifconfig", b"ipconfig", b"kill", b"logname", b"lsblk", b"lscpu", b"lsmod", b"lsof", b"mount", b"ncat", b"netstat",
    b"poweroff", b"ps", b"pwd", b"reboot", b"shutdown", b"ss", b"su", b"sudo", b"systeminfo", b"tasklist", b"touch",
    b"uptime", b"ver", b"vi", b"vim", b"who",
];

/// Whether the `id` at `at` is one cell of at least three on its line, and the others are words. A row of
/// Markdown has a separator at both ends, and two cells are enough. To a shell most such lines are commands
/// as well, but none of them does more than `id`, because no other cell is a known command or has arguments.
///
/// A line with another `id` is no row, so whoever stops at the first command looks at each line only once.
pub(super) fn is_column_name(input: &[u8], at: usize) -> bool {
    let (Some(before), Some(after)) = (input.get(..at), input.get(at + 2..)) else { return false };
    let before = before.rsplit(|b| *b == b'\n').next().unwrap_or(before);
    let after = after.split(|b| matches!(b, b'\n' | b'\r')).next().unwrap_or(after);
    let separator = match (before.trim_ascii().last(), after.trim_ascii().first()) {
        (Some(left), Some(right)) if left != right => return false,
        (None, Some(one)) | (Some(one), _) if matches!(one, b'|' | b';') => *one,
        _ => return false,
    };
    let line = input.get(at - before.len()..at + 2 + after.len()).unwrap_or(&[]).trim_ascii();
    let row = line.strip_prefix(b"|").and_then(|line| line.strip_suffix(b"|")).filter(|_| separator == b'|');
    let (mut cells, mut ids) = (0usize, 0usize);
    for cell in row.unwrap_or(line).split(|b| *b == separator).map(<[u8]>::trim_ascii) {
        // The first one may stand behind the name of a parameter: `fields=name|id|price`.
        let cell = if cells == 0 { cell.rsplit(|b| *b == b'=').next().unwrap_or(cell) } else { cell };
        cells += 1;
        if cell == b"id" { ids += 1; } else if !is_label(cell) { return false; }
    }
    ids == 1 && cells >= if row.is_some() { 2 } else { 3 }
}

/// One word, or several that start with a capital letter, as the names of commands do not.
fn is_label(cell: &[u8]) -> bool {
    let is_letter = |b: &u8| b.is_ascii_alphabetic() || !b.is_ascii();
    let is_word = |word: &[u8]| word.iter().all(|b| is_letter(b) || b.is_ascii_digit() || *b == b'_');
    let mut words = cell.split(|b| *b == b' ');
    let Some(first) = words.next().filter(|word| word.len() > 1 && word.first().is_some_and(is_letter)) else { return false };
    let is_command = [SUBST_CMDS, BARE_CMDS].iter().any(|names| names.iter().any(|name| first.eq_ignore_ascii_case(name)));
    !is_command && is_word(first) && (first.len() == cell.len() || first.first().is_some_and(u8::is_ascii_uppercase)) && words.all(is_word)
}
