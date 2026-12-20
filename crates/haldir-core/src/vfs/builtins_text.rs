use super::overlay::{EffectiveKind, effective_kind, read_file_in};
use super::parser::{err_output, ok_output, push_bounded};
use super::path::normalize_vfs_path;
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_head(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> ShellOutput {
        self.cmd_slice_lines(cwd, args, stdin, true)
    }

    pub(super) fn cmd_tail(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> ShellOutput {
        self.cmd_slice_lines(cwd, args, stdin, false)
    }

    fn cmd_slice_lines(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
        is_head: bool,
    ) -> ShellOutput {
        let prog = if is_head { "head" } else { "tail" };
        let (count, targets) = match parse_line_count(prog, args) {
            Ok(parsed) => parsed,
            Err(out) => return out,
        };

        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;

        if targets.is_empty() {
            if let Some(input) = stdin {
                push_sliced_lines(&mut stdout, input, count, is_head, MAX_SHELL_OUTPUT_BYTES);
            }
            return ok_output(&stdout);
        }

        let multi = targets.len() > 1;
        for (i, raw) in targets.iter().enumerate() {
            let content = if *raw == "-" {
                stdin.unwrap_or("")
            } else {
                match read_vfs_file(self, cwd, prog, raw) {
                    Ok(c) => c,
                    Err(msg) => {
                        let _ = push_bounded(&mut stderr, &msg, MAX_SHELL_OUTPUT_BYTES);
                        exit_code = 1;
                        continue;
                    }
                }
            };
            if stdout.len() >= MAX_SHELL_OUTPUT_BYTES {
                continue;
            }
            if multi {
                if i > 0 && !push_bounded(&mut stdout, "\n", MAX_SHELL_OUTPUT_BYTES) {
                    continue;
                }
                if !push_bounded(&mut stdout, &format!("==> {raw} <==\n"), MAX_SHELL_OUTPUT_BYTES) {
                    continue;
                }
            }
            push_sliced_lines(&mut stdout, content, count, is_head, MAX_SHELL_OUTPUT_BYTES);
        }

        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    pub(super) fn cmd_wc(&self, cwd: &str, args: &[String], stdin: Option<&str>) -> ShellOutput {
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

fn parse_line_count<'a>(
    prog: &str,
    args: &'a [String],
) -> Result<(usize, Vec<&'a str>), ShellOutput> {
    let mut count = 10usize;
    let mut targets = Vec::new();
    let mut idx = 0usize;

    while let Some(arg) = args.get(idx) {
        if arg == "-n" {
            let Some(val) = args.get(idx.saturating_add(1)) else {
                return Err(err_output(&format!(
                    "{prog}: option requires an argument -- 'n'\n"
                )));
            };
            count = parse_count(prog, val)?;
            idx = idx.saturating_add(2);
        } else if let Some(val) = arg.strip_prefix("-n") {
            count = parse_count(prog, val)?;
            idx = idx.saturating_add(1);
        } else if let Some(digits) = arg.strip_prefix('-')
            && !digits.is_empty()
        {
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err_output(&format!(
                    "{prog}: invalid option -- '{digits}'\n"
                )));
            }
            count = parse_count(prog, digits)?;
            idx = idx.saturating_add(1);
        } else {
            targets.push(arg.as_str());
            idx = idx.saturating_add(1);
        }
    }
    Ok((count, targets))
}

fn parse_count(prog: &str, val: &str) -> Result<usize, ShellOutput> {
    val.parse::<usize>()
        .map_err(|_| err_output(&format!("{prog}: invalid number of lines: '{val}'\n")))
}

fn read_vfs_file<'a>(
    vfs: &'a VirtualFs,
    cwd: &str,
    prog: &str,
    raw: &str,
) -> Result<&'a str, String> {
    let Ok(norm) = normalize_vfs_path(cwd, raw) else {
        return Err(format!("{prog}: {raw}: No such file or directory\n"));
    };
    match effective_kind(&vfs.base, &vfs.overlay, &norm) {
        Some(EffectiveKind::File) => Ok(read_file_in(&vfs.base, &vfs.overlay, &norm).unwrap_or("")),
        Some(EffectiveKind::Dir) => Err(format!("{prog}: {raw}: Is a directory\n")),
        None => Err(format!("{prog}: {raw}: No such file or directory\n")),
    }
}

fn push_sliced_lines(
    out: &mut String,
    input: &str,
    count: usize,
    is_head: bool,
    max_bytes: usize,
) {
    if count == 0 || out.len() >= max_bytes {
        return;
    }
    if is_head {
        for line in input.split_inclusive('\n').take(count) {
            if !push_bounded(out, line, max_bytes) {
                break;
            }
        }
    } else {
        let lines: Vec<&str> = input.split_inclusive('\n').collect();
        for line in lines.iter().skip(lines.len().saturating_sub(count)) {
            if !push_bounded(out, line, max_bytes) {
                break;
            }
        }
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
