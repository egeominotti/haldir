use super::budget::ScanBudget;
use super::overlay::{EffectiveKind, effective_kind, missing_errno, read_file_in};
use super::parser::{err_output, ok_output, push_bounded};
use super::path::normalize_vfs_path;
use super::text_slice::SliceOptions;
use super::types::IS_A_DIRECTORY;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_head(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        self.cmd_slice(cwd, SliceOptions::parse("head", args), stdin, budget)
    }

    pub(super) fn cmd_tail(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        self.cmd_slice(cwd, SliceOptions::parse("tail", args), stdin, budget)
    }

    fn cmd_slice(
        &self,
        cwd: &str,
        options: Result<SliceOptions<'_>, ShellOutput>,
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        let options = match options {
            Ok(parsed) => parsed,
            Err(out) => return out,
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;

        for raw in &options.targets {
            let content = if *raw == "-" {
                stdin.unwrap_or("")
            } else {
                match read_vfs_file(self, cwd, options.prog, raw) {
                    Ok(c) => c,
                    Err(msg) => {
                        let _ = push_bounded(&mut stderr, &msg, MAX_SHELL_OUTPUT_BYTES);
                        exit_code = 1;
                        continue;
                    }
                }
            };
            if stdout.len() >= MAX_SHELL_OUTPUT_BYTES || !budget.spend(content.len()) {
                continue;
            }
            if options.headers {
                let gap = if stdout.is_empty() { "" } else { "\n" };
                let name = if *raw == "-" { "standard input" } else { raw };
                let header = format!("{gap}==> {name} <==\n");
                if !push_bounded(&mut stdout, &header, MAX_SHELL_OUTPUT_BYTES) {
                    continue;
                }
            }
            let _ = push_bounded(&mut stdout, options.select(content), MAX_SHELL_OUTPUT_BYTES);
        }

        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    pub(super) fn cmd_wc(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        let (mut show_l, mut show_w, mut show_c) = (false, false, false);
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                for ch in flags.chars() {
                    match ch {
                        'l' => show_l = true,
                        'w' => show_w = true,
                        'c' => show_c = true,
                        _ => return err_output(&format!("wc: invalid option -- '{ch}'\n")),
                    }
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if !show_l && !show_w && !show_c {
            (show_l, show_w, show_c) = (true, true, true);
        }
        if targets.is_empty() {
            let (l, w, c) = count_lwc(stdin.unwrap_or(""));
            return ok_output(&format_wc(l, w, c, (show_l, show_w, show_c), None));
        }

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;
        let (mut tot_l, mut tot_w, mut tot_c) = (0usize, 0usize, 0usize);

        for raw in &targets {
            let content = if *raw == "-" {
                stdin.unwrap_or("")
            } else {
                match read_vfs_file(self, cwd, "wc", raw) {
                    Ok(c) => c,
                    Err(msg) => {
                        let _ = push_bounded(&mut stderr, &msg, MAX_SHELL_OUTPUT_BYTES);
                        exit_code = 1;
                        continue;
                    }
                }
            };
            if !budget.spend(content.len()) {
                break;
            }
            let (l, w, c) = count_lwc(content);
            tot_l = tot_l.saturating_add(l);
            tot_w = tot_w.saturating_add(w);
            tot_c = tot_c.saturating_add(c);
            let label = (*raw != "-").then_some(*raw);
            let _ = push_bounded(
                &mut stdout,
                &format_wc(l, w, c, (show_l, show_w, show_c), label),
                MAX_SHELL_OUTPUT_BYTES,
            );
        }
        if targets.len() > 1 {
            let _ = push_bounded(
                &mut stdout,
                &format_wc(
                    tot_l,
                    tot_w,
                    tot_c,
                    (show_l, show_w, show_c),
                    Some("total"),
                ),
                MAX_SHELL_OUTPUT_BYTES,
            );
        }
        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }
}

fn read_vfs_file<'a>(
    vfs: &'a VirtualFs,
    cwd: &str,
    prog: &str,
    raw: &str,
) -> Result<&'a str, String> {
    let problem = |action: &str, errno: &str| match (prog, action) {
        ("wc", _) => format!("wc: {raw}: {errno}\n"),
        (_, "open") => format!("{prog}: cannot open '{raw}' for reading: {errno}\n"),
        _ => format!("{prog}: error reading '{raw}': {errno}\n"),
    };
    let norm = normalize_vfs_path(cwd, raw).map_err(|err| problem("open", err.errno_text()))?;
    match effective_kind(&vfs.base, &vfs.overlay, &norm) {
        Some(EffectiveKind::File) => Ok(read_file_in(&vfs.base, &vfs.overlay, &norm).unwrap_or("")),
        Some(EffectiveKind::Dir) => Err(problem("read", IS_A_DIRECTORY)),
        None => Err(problem("open", missing_errno(&vfs.base, &vfs.overlay, &norm))),
    }
}

fn count_lwc(input: &str) -> (usize, usize, usize) {
    let lines = input.bytes().filter(|&b| b == b'\n').count();
    let words = input.split_whitespace().count();
    (lines, words, input.len())
}

fn format_wc(
    lines: usize,
    words: usize,
    bytes: usize,
    flags: (bool, bool, bool),
    label: Option<&str>,
) -> String {
    let mut parts = Vec::with_capacity(3);
    if flags.0 {
        parts.push(lines.to_string());
    }
    if flags.1 {
        parts.push(words.to_string());
    }
    if flags.2 {
        parts.push(bytes.to_string());
    }
    let mut out = parts.join(" ");
    if let Some(name) = label {
        out.push(' ');
        out.push_str(name);
    }
    out.push('\n');
    out
}
