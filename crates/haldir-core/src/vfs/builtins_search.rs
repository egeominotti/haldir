use std::collections::VecDeque;
use std::ops::ControlFlow;

use super::budget::ScanBudget;
use super::grep_options::GrepOptions;
use super::metadata::device_numbers;
use super::overlay::{EffectiveKind, effective_kind, missing_errno, read_file_in};
use super::parser::push_bounded;
use super::path::{basename, normalize_vfs_path, path_below};
use super::regex::Matcher;
use super::tree::steps;
use super::types::IS_A_DIRECTORY;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

/// One `grep` command while it goes through its files.
struct Search<'a, 'b> {
    options: GrepOptions<'a>,
    matcher: Matcher,
    budget: &'b mut ScanBudget,
    show_name: bool,
    matched: bool,
    /// Whether a line was printed before, which `--` separates from the next group of lines.
    printed: bool,
    stdout: String,
}

impl VirtualFs {
    pub(super) fn cmd_grep(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        let usage_error = |stderr: String| ShellOutput {
            stdout: String::new(),
            stderr,
            exit_code: 2,
        };
        let options = match GrepOptions::parse(args) {
            Ok(options) => options,
            Err(message) => return usage_error(message),
        };
        let matcher =
            Matcher::new(&options.patterns, options.syntax, options.matching, budget);
        let matcher = match matcher {
            Ok(matcher) => matcher,
            Err(problem) => return usage_error(format!("grep: {problem}\n")),
        };
        let operands = match options.operands.as_slice() {
            [] if options.recursive => vec![""],
            [] => vec!["-"],
            given => given.to_vec(),
        };
        let mut search = Search {
            show_name: options.with_filename.unwrap_or(operands.len() > 1),
            options,
            matcher,
            budget,
            matched: false,
            printed: false,
            stdout: String::new(),
        };
        let mut stderr = String::new();
        let mut had_error = false;
        for raw in operands {
            let searched = if raw == "-" {
                search.file("(standard input)", stdin.unwrap_or(""))
            } else {
                match self.grep_operand(cwd, raw, &mut search) {
                    Ok(searched) => searched,
                    Err(errno) => {
                        had_error = true;
                        if !search.options.no_messages {
                            let line = format!("grep: {raw}: {errno}\n");
                            let _ = push_bounded(&mut stderr, &line, MAX_SHELL_OUTPUT_BYTES);
                        }
                        ControlFlow::Continue(())
                    }
                }
            };
            if searched.is_break() {
                break;
            }
        }
        let exit_code = match (search.matched, had_error) {
            (true, _) if search.options.quiet => 0,
            (_, true) => 2,
            (matched, false) => i32::from(!matched),
        };
        ShellOutput {
            stdout: search.stdout,
            stderr,
            exit_code,
        }
    }

    /// Searches one file or directory. An empty operand is the current directory.
    fn grep_operand(
        &self,
        cwd: &str,
        raw: &str,
        search: &mut Search<'_, '_>,
    ) -> Result<ControlFlow<()>, &'static str> {
        let is_cwd =
            raw.is_empty() && search.options.recursive && search.options.operands.is_empty();
        let root = normalize_vfs_path(cwd, if is_cwd { "." } else { raw })
            .map_err(|err| err.errno_text())?;
        match effective_kind(&self.base, &self.overlay, &root) {
            Some(EffectiveKind::File) => {
                let content = read_file_in(&self.base, &self.overlay, &root).unwrap_or("");
                return Ok(search.file(raw, content));
            }
            Some(EffectiveKind::Dir) if search.options.recursive => {}
            Some(EffectiveKind::Dir) => return Err(IS_A_DIRECTORY),
            None => return Err(missing_errno(&self.base, &self.overlay, &root)),
        }
        search.show_name = search.options.with_filename.unwrap_or(true);
        for (path, kind) in steps(&self.base, &self.overlay, &root) {
            if !search.budget.visit(path) {
                return Ok(ControlFlow::Break(()));
            }
            let label = path_below(raw, &root, path);
            if kind == Some(EffectiveKind::File)
                && device_numbers(path).is_none()
                && search.selects(&label, raw.len())
                && let Some(content) = read_file_in(&self.base, &self.overlay, path)
                && search.file(&label, content).is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

impl Search<'_, '_> {
    /// Applies `--include`, `--exclude` and `--exclude-dir` to a file found below an operand whose
    /// name takes the first `operand_len` bytes of `label`.
    fn selects(&mut self, label: &str, operand_len: usize) -> bool {
        let name = basename(label);
        let dirs = label
            .strip_suffix(name)
            .and_then(|dirs| dirs.get(operand_len..))
            .unwrap_or("");
        let Self {
            options, budget, ..
        } = self;
        let mut any = |globs: &[super::glob::Glob], name: &str| {
            globs.iter().any(|glob| glob.matches(name, budget))
        };
        (options.include.is_empty() || any(&options.include, name))
            && !any(&options.exclude, name)
            && (options.exclude_dir.is_empty()
                || !dirs
                    .split('/')
                    .any(|dir| !dir.is_empty() && any(&options.exclude_dir, dir)))
    }

    /// Searches one file. Breaks if the command is over: the result is known, or a limit reached.
    fn file(&mut self, label: &str, content: &str) -> ControlFlow<()> {
        if !self.budget.spend(content.len()) {
            return ControlFlow::Break(());
        }
        let before = self.options.before.or(self.options.context);
        let after = self.options.after.or(self.options.context);
        let has_groups = before.is_some() || after.is_some();
        let (before, after) = (before.unwrap_or(0), after.unwrap_or(0));
        let prints_lines = !self.options.count && self.options.list_matching.is_none();
        let is_binary = !self.options.text && content.contains('\0');
        let is_skipped = is_binary && self.options.skip_binary;
        let content = if is_skipped { "" } else { content };
        let mut count = 0usize;
        // Lines that are printed if a match follows, and how many still follow the last match.
        let mut leading: VecDeque<(usize, &str)> = VecDeque::new();
        let mut trailing = 0usize;
        let mut next_line = usize::MAX;
        for (idx, line) in content.split_terminator('\n').enumerate() {
            let is_open = count < self.options.max_count;
            if !is_open && trailing == 0 {
                break;
            }
            let found = is_open && self.matcher.find(line, 0, self.budget).is_some();
            if self.budget.is_spent() {
                return ControlFlow::Break(());
            }
            if is_open && found != self.options.invert {
                count = count.saturating_add(1);
                self.matched = true;
                if self.options.quiet {
                    return ControlFlow::Break(());
                }
                if self.options.list_matching.is_some() {
                    break;
                }
                if !prints_lines {
                    continue;
                }
                if is_binary {
                    return self.push(&format!("grep: {label}: binary file matches\n"));
                }
                let first = leading.front().map_or(idx, |(first, _)| *first);
                if has_groups && self.printed && first != next_line {
                    self.push("--\n")?;
                }
                for (idx, line) in leading.drain(..) {
                    self.line(label, '-', idx, line)?;
                }
                self.line(label, ':', idx, line)?;
                self.printed = true;
                trailing = after;
                next_line = idx.saturating_add(1);
            } else if trailing > 0 && prints_lines {
                self.line(label, '-', idx, line)?;
                trailing = trailing.saturating_sub(1);
                next_line = idx.saturating_add(1);
            } else if before > 0 && prints_lines {
                if leading.len() >= before {
                    leading.pop_front();
                }
                leading.push_back((idx, line));
            }
        }
        match self.options.list_matching {
            _ if self.options.quiet => ControlFlow::Continue(()),
            Some(wanted) if (count > 0) == wanted => self.push(&format!("{label}\n")),
            None if self.options.count && self.show_name => {
                self.push(&format!("{label}:{count}\n"))
            }
            None if self.options.count => self.push(&format!("{count}\n")),
            _ => ControlFlow::Continue(()),
        }
    }

    /// Prints a matching line, or a line of context if `separator` is `-`.
    fn line(&mut self, label: &str, separator: char, idx: usize, line: &str) -> ControlFlow<()> {
        let mut prefix = String::new();
        if self.show_name {
            prefix.push_str(label);
            prefix.push(separator);
        }
        if self.options.line_numbers {
            prefix.push_str(&format!("{}{separator}", idx.saturating_add(1)));
        }
        if !self.options.only_matching {
            self.push(&prefix)?;
            self.push(line)?;
            return self.push("\n");
        }
        if separator == '-' || self.options.invert {
            return ControlFlow::Continue(());
        }
        let mut from = 0usize;
        while let Some((start, end)) = self.matcher.find(line, from, self.budget) {
            from = end;
            if start < end {
                let part = line.get(start..end).unwrap_or("");
                self.push(&format!("{prefix}{part}\n"))?;
            } else {
                // An empty match is not printed; look for the next one a character later.
                let Some(ch) = line.get(end..).and_then(|rest| rest.chars().next()) else {
                    break;
                };
                from = end.saturating_add(ch.len_utf8());
            }
        }
        ControlFlow::Continue(())
    }

    fn push(&mut self, text: &str) -> ControlFlow<()> {
        if text.is_empty() || push_bounded(&mut self.stdout, text, MAX_SHELL_OUTPUT_BYTES) {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }
}
