use super::overlay::{EffectiveKind, effective_kind, read_file_in};
use super::parser::{err_output, ok_output, push_bounded};
use super::path::{basename, glob_match, normalize_vfs_path};
use super::tree::{collect_all_effective, collect_descendant_files};
use super::{MAX_SHELL_OUTPUT_BYTES, ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_grep(
        &self,
        cwd: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> ShellOutput {
        let mut ignore_case = false;
        let mut line_numbers = false;
        let mut recursive = false;
        let mut positional = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                for ch in flags.chars() {
                    match ch {
                        'i' => ignore_case = true,
                        'n' => line_numbers = true,
                        'r' | 'R' => recursive = true,
                        _ => {}
                    }
                }
            } else {
                positional.push(arg.as_str());
            }
        }
        let Some(&pattern) = positional.first() else {
            return err_output("grep: missing pattern\n");
        };
        let targets = positional.get(1..).unwrap_or(&[]);
        if targets.is_empty() && stdin.is_none() {
            return err_output("grep: missing file operand\n");
        }
        let needle = if ignore_case {
            pattern.to_ascii_lowercase()
        } else {
            pattern.to_owned()
        };

        let mut sources: Vec<(String, Option<String>)> = Vec::new();
        let mut stderr = String::new();
        let mut had_error = false;
        if targets.is_empty() {
            sources.push(("(standard input)".to_owned(), None));
        } else {
            for &raw in targets {
                if raw == "-" && stdin.is_some() {
                    sources.push(("(standard input)".to_owned(), None));
                    continue;
                }
                let Ok(norm) = normalize_vfs_path(cwd, raw) else {
                    let _ = push_bounded(
                        &mut stderr,
                        &format!("grep: {raw}: No such file or directory\n"),
                        MAX_SHELL_OUTPUT_BYTES,
                    );
                    had_error = true;
                    continue;
                };
                match effective_kind(&self.base, &self.overlay, &norm) {
                    Some(EffectiveKind::File) => sources.push((raw.to_owned(), Some(norm))),
                    Some(EffectiveKind::Dir) if recursive => {
                        for p in collect_descendant_files(&self.base, &self.overlay, &norm) {
                            sources.push((p.clone(), Some(p)));
                        }
                    }
                    Some(EffectiveKind::Dir) => {
                        let _ = push_bounded(
                            &mut stderr,
                            &format!("grep: {raw}: Is a directory\n"),
                            MAX_SHELL_OUTPUT_BYTES,
                        );
                        had_error = true;
                    }
                    None => {
                        let _ = push_bounded(
                            &mut stderr,
                            &format!("grep: {raw}: No such file or directory\n"),
                            MAX_SHELL_OUTPUT_BYTES,
                        );
                        had_error = true;
                    }
                }
            }
        }

        let show_prefix = recursive || sources.len() > 1;
        let mut stdout = String::new();
        'outer: for (label, maybe_path) in sources {
            let content = match maybe_path {
                Some(ref path) => {
                    let Some(c) = read_file_in(&self.base, &self.overlay, path) else {
                        continue;
                    };
                    c
                }
                None => stdin.unwrap_or(""),
            };
            for (idx, line) in content.lines().enumerate() {
                let matched = if ignore_case {
                    line.to_ascii_lowercase().contains(&needle)
                } else {
                    line.contains(&needle)
                };
                if matched {
                    if show_prefix
                        && (!push_bounded(&mut stdout, &label, MAX_SHELL_OUTPUT_BYTES)
                            || !push_bounded(&mut stdout, ":", MAX_SHELL_OUTPUT_BYTES))
                    {
                        break 'outer;
                    }
                    if line_numbers
                        && !push_bounded(
                            &mut stdout,
                            &format!("{}:", idx.saturating_add(1)),
                            MAX_SHELL_OUTPUT_BYTES,
                        )
                    {
                        break 'outer;
                    }
                    if !push_bounded(&mut stdout, line, MAX_SHELL_OUTPUT_BYTES)
                        || !push_bounded(&mut stdout, "\n", MAX_SHELL_OUTPUT_BYTES)
                    {
                        break 'outer;
                    }
                }
            }
        }

        let exit_code = if had_error {
            2
        } else if stdout.is_empty() {
            1
        } else {
            0
        };
        ShellOutput {
            stdout,
            stderr,
            exit_code,
        }
    }

    pub(super) fn cmd_find(&self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut start = cwd;
        let mut name_glob: Option<&str> = None;
        let mut type_filter: Option<EffectiveKind> = None;
        let mut idx = 0usize;

        while let Some(arg) = args.get(idx) {
            match arg.as_str() {
                "-name" => {
                    name_glob = args.get(idx.saturating_add(1)).map(String::as_str);
                    idx = idx.saturating_add(2);
                }
                "-type" => {
                    type_filter = match args.get(idx.saturating_add(1)).map(String::as_str) {
                        Some("f") => Some(EffectiveKind::File),
                        Some("d") => Some(EffectiveKind::Dir),
                        _ => None,
                    };
                    idx = idx.saturating_add(2);
                }
                s if !s.starts_with('-') && idx == 0 => {
                    start = s;
                    idx = idx.saturating_add(1);
                }
                _ => {
                    idx = idx.saturating_add(1);
                }
            }
        }

        let Ok(root) = normalize_vfs_path(cwd, start) else {
            return err_output(&format!("find: '{start}': No such file or directory\n"));
        };
        if effective_kind(&self.base, &self.overlay, &root).is_none() {
            return err_output(&format!("find: '{start}': No such file or directory\n"));
        }

        let all = collect_all_effective(&self.base, &self.overlay, &root);
        let mut stdout = String::new();
        for (path, kind) in all {
            if let Some(req_kind) = type_filter
                && req_kind != kind
            {
                continue;
            }
            if let Some(glob) = name_glob
                && !glob_match(glob, basename(&path))
            {
                continue;
            }
            if !push_bounded(&mut stdout, &path, MAX_SHELL_OUTPUT_BYTES)
                || !push_bounded(&mut stdout, "\n", MAX_SHELL_OUTPUT_BYTES)
            {
                break;
            }
        }
        ok_output(&stdout)
    }
}
