//! The lines that were typed in a session.

use std::collections::VecDeque;
use std::fmt::Write as _;

use haldir_core::ShellOutput;

/// What one session may keep of its lines.
const MAX_LINES: usize = 64;
const MAX_BYTES: usize = 64 * 1024;
/// The model gets the last ones only.
const LINES_FOR_THE_MODEL: usize = 16;

#[derive(Default)]
pub(super) struct History {
    /// Each with whether it was typed in a shell. A command given to `ssh` is in no history.
    lines: VecDeque<(String, bool)>,
    bytes: usize,
    /// How many typed lines are no longer kept.
    dropped: usize,
    is_cleared: bool,
}

impl History {
    pub(super) fn push(&mut self, line: &str, is_typed: bool) {
        self.bytes = self.bytes.saturating_add(line.len());
        self.lines.push_back((line.to_owned(), is_typed));
        while (self.lines.len() > MAX_LINES || self.bytes > MAX_BYTES)
            && let Some((oldest, was_typed)) = self.lines.pop_front()
        {
            self.bytes = self.bytes.saturating_sub(oldest.len());
            self.dropped = self.dropped.saturating_add(usize::from(was_typed));
        }
    }

    pub(super) fn last_lines(&self) -> Vec<String> {
        self.lines.iter().skip(self.lines.len().saturating_sub(LINES_FOR_THE_MODEL)).map(|(line, _)| line.clone()).collect()
    }

    /// The builtin of bash. `saved` is what `~/.bash_history` holds from earlier sessions.
    pub(super) fn list<'a>(&mut self, mut args: impl Iterator<Item = &'a str>, saved: &str) -> ShellOutput {
        let mut out = ShellOutput { stdout: String::new(), stderr: String::new(), exit_code: 0 };
        let wanted = match args.next() {
            None => usize::MAX,
            Some("-c") => {
                *self = Self { is_cleared: true, ..Self::default() };
                return out;
            }
            Some(option) if option.starts_with('-') => return out,
            Some(number) => match number.parse() {
                Ok(count) => count,
                Err(_) => {
                    out.stderr = format!("bash: history: {number}: numeric argument required\n");
                    out.exit_code = 1;
                    return out;
                }
            },
        };
        let saved: Vec<&str> = if self.is_cleared { Vec::new() } else { saved.lines().collect() };
        // Like bash, which forgets the oldest lines first, and does not count anew.
        let first = saved.len().saturating_add(self.dropped);
        let saved = saved.into_iter().take(if self.dropped == 0 { usize::MAX } else { 0 }).enumerate();
        let typed = self.lines.iter().filter(|(_, is_typed)| *is_typed).enumerate();
        let typed = typed.map(|(at, (line, _))| (first.saturating_add(at), line.as_str()));
        let all: Vec<(usize, &str)> = saved.chain(typed).collect();
        for (at, line) in all.iter().skip(all.len().saturating_sub(wanted)) {
            let _ = writeln!(out.stdout, "{:>5}  {line}", at.saturating_add(1));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(history: &mut History, args: &str, saved: &str) -> String {
        history.list(args.split_whitespace(), saved).stdout
    }

    #[test]
    fn lists_the_saved_lines_and_then_the_typed_ones() {
        let mut history = History::default();
        history.push("ls", true);
        history.push("uname -a", false);
        history.push("history", true);
        assert_eq!(listed(&mut history, "", "cd /srv\nuptime\n"), "    1  cd /srv\n    2  uptime\n    3  ls\n    4  history\n");
        assert_eq!(listed(&mut history, "2", "cd /srv\n"), "    2  ls\n    3  history\n");
        assert_eq!(history.list(["x"].into_iter(), "").exit_code, 1);
        assert_eq!(listed(&mut history, "-c", "cd /srv\n"), "");
        history.push("id", true);
        assert_eq!(listed(&mut history, "", "cd /srv\n"), "    1  id\n");
    }

    #[test]
    fn keeps_a_bounded_number_of_lines_and_bytes() {
        let mut history = History::default();
        for number in 0..1_000 {
            history.push(&format!("echo {number}"), true);
        }
        assert_eq!(history.lines.len(), MAX_LINES);
        assert_eq!(history.last_lines().len(), LINES_FOR_THE_MODEL);
        assert!(listed(&mut history, "", "saved\n").ends_with(" 1001  echo 999\n"));
        for _ in 0..100 {
            history.push(&"x".repeat(4_096), true);
        }
        assert!(history.bytes <= MAX_BYTES && history.lines.iter().map(|(line, _)| line.len()).sum::<usize>() == history.bytes);
    }
}
