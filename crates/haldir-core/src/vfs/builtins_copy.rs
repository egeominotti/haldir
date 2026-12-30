use std::collections::BTreeSet;

use super::access::READ;
use super::budget::ScanBudget;
use super::metadata::device_numbers;
use super::overlay::{EffectiveKind, effective_kind, missing_errno};
use super::parser::{OperandErrors, err_output};
use super::path::{basename, is_descendant, join_child, normalize_vfs_path, path_below};
use super::tree::{copy_tree, move_tree, tree_size, walk};
use super::types::{NOT_A_DIRECTORY, PERMISSION_DENIED};
use super::{ShellOutput, VfsQuotaError, VirtualFs};

/// One `cp` or `mv` command while it goes through its sources.
struct Transfer<'a> {
    is_move: bool,
    recursive: bool,
    /// Destination as typed, and its path.
    target: &'a str,
    target_path: String,
    into_dir: bool,
    seen_sources: BTreeSet<String>,
    created: BTreeSet<String>,
    errors: OperandErrors,
}

impl VirtualFs {
    pub(super) fn cmd_cp(
        &mut self,
        cwd: &str,
        args: &[String],
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        self.copy_or_move("cp", cwd, args, budget)
    }

    pub(super) fn cmd_mv(
        &mut self,
        cwd: &str,
        args: &[String],
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        self.copy_or_move("mv", cwd, args, budget)
    }

    fn copy_or_move(
        &mut self,
        prog: &str,
        cwd: &str,
        args: &[String],
        budget: &mut ScanBudget,
    ) -> ShellOutput {
        let usage = |problem: &str| {
            err_output(&format!(
                "{prog}: {problem}\nTry '{prog} --help' for more information.\n"
            ))
        };
        let mut recursive = false;
        // Destination given with `-t`; all operands are sources then.
        let mut target_dir = None;
        let mut operands: Vec<&str> = Vec::new();
        let mut only_operands = false;
        let mut rest = args.iter().map(String::as_str);
        while let Some(arg) = rest.next() {
            if only_operands || arg == "-" || !arg.starts_with('-') {
                operands.push(arg);
            } else if arg == "--" {
                only_operands = true;
            } else if let Some(long) = arg.strip_prefix("--") {
                recursive |= matches!(long, "recursive" | "archive");
                if let Some(value) = long.strip_prefix("target-directory") {
                    target_dir = value.strip_prefix('=').or_else(|| rest.next());
                    if target_dir.is_none() {
                        return usage("option '--target-directory' requires an argument");
                    }
                }
            } else {
                let (letters, value) = arg.split_once('t').unwrap_or((arg, ""));
                recursive |= letters.contains(['r', 'R', 'a']);
                if letters.len() < arg.len() {
                    target_dir = Some(value).filter(|v| !v.is_empty()).or_else(|| rest.next());
                    if target_dir.is_none() {
                        return usage("option requires an argument -- 't'");
                    }
                }
            }
        }
        let (target, sources) = match (target_dir, operands.split_last()) {
            (_, None) => return usage("missing file operand"),
            (Some(dir), Some(_)) => (dir, operands.as_slice()),
            (None, Some((last, sources))) => (*last, sources),
        };
        if sources.is_empty() {
            return usage(&format!(
                "missing destination file operand after '{target}'"
            ));
        }

        // An invalid destination has no path; creating it fails below with the right error.
        let target_result = normalize_vfs_path(cwd, target);
        let invalid = target_result.as_ref().err().map(VfsQuotaError::errno_text);
        let target_path = target_result.unwrap_or_default();
        let target_kind = effective_kind(&self.base, &self.overlay, &target_path);
        let needs_dir = target_dir.is_some() || sources.len() > 1;
        if needs_dir && target_kind != Some(EffectiveKind::Dir) {
            let errno = match target_kind {
                Some(_) => NOT_A_DIRECTORY,
                None => invalid
                    .unwrap_or_else(|| missing_errno(&self.base, &self.overlay, &target_path)),
            };
            let what = target_dir.map_or("target", |_| "target directory");
            return err_output(&format!("{prog}: {what} '{target}': {errno}\n"));
        }
        let mut transfer = Transfer {
            is_move: prog == "mv",
            recursive,
            target,
            target_path,
            into_dir: target_kind == Some(EffectiveKind::Dir),
            seen_sources: BTreeSet::new(),
            created: BTreeSet::new(),
            errors: OperandErrors::default(),
        };
        for raw in sources {
            if budget.is_spent() {
                break;
            }
            if let Err(problem) = self.transfer_one(cwd, raw, &mut transfer, budget) {
                transfer.errors.fail(&format!("{prog}: {problem}\n"));
            }
        }
        transfer.errors.into_output()
    }

    /// Copies or moves one source. A move that fails leaves everything as it was.
    fn transfer_one(
        &mut self,
        cwd: &str,
        raw: &str,
        transfer: &mut Transfer<'_>,
        budget: &mut ScanBudget,
    ) -> Result<(), String> {
        let cannot_stat = |errno: &str| format!("cannot stat '{raw}': {errno}");
        let (src, src_kind) = self.resolve(cwd, raw).map_err(cannot_stat)?;
        if !budget.visit(&src) {
            return Ok(());
        }
        let is_dir = src_kind == EffectiveKind::Dir;
        let is_move = transfer.is_move;
        if is_dir && !is_move && !transfer.recursive {
            return Err(format!("-r not specified; omitting directory '{raw}'"));
        }
        if !is_move && !transfer.seen_sources.insert(src.clone()) {
            let kind = if is_dir { "directory" } else { "file" };
            transfer.errors.warn(&format!(
                "cp: warning: source {kind} '{raw}' specified more than once\n"
            ));
            return Ok(());
        }

        let (dst, shown) = if transfer.into_dir {
            let dst = join_child(&transfer.target_path, basename(&src));
            let shown = path_below(transfer.target, &transfer.target_path, &dst);
            (dst, shown)
        } else {
            (transfer.target_path.clone(), transfer.target.to_owned())
        };
        let failed = |errno: &str| match (is_move, is_dir) {
            (true, _) => format!("cannot move '{raw}' to '{shown}': {errno}"),
            (false, true) => format!("cannot create directory '{shown}': {errno}"),
            (false, false) => format!("cannot create regular file '{shown}': {errno}"),
        };
        if !self.may(&src, src_kind, READ) {
            return Err(match (is_move, is_dir) {
                (true, _) => failed(PERMISSION_DENIED),
                (false, true) => format!("cannot access '{raw}': {PERMISSION_DENIED}"),
                (false, false) => format!("cannot open '{raw}' for reading: {PERMISSION_DENIED}"),
            });
        }
        if src == dst {
            return Err(format!("'{raw}' and '{shown}' are the same file"));
        }
        if is_dir && is_descendant(&src, &dst) {
            return Err(if is_move {
                format!("cannot move '{raw}' to a subdirectory of itself, '{shown}'")
            } else {
                format!("cannot copy a directory, '{raw}', into itself, '{shown}'")
            });
        }
        match effective_kind(&self.base, &self.overlay, &dst) {
            Some(EffectiveKind::Dir) if !is_dir => {
                return Err(format!(
                    "cannot overwrite directory '{shown}' with non-directory"
                ));
            }
            Some(EffectiveKind::File) if is_dir => {
                return Err(format!(
                    "cannot overwrite non-directory '{shown}' with directory '{raw}'"
                ));
            }
            Some(_) if !is_dir && transfer.created.contains(&dst) => {
                return Err(format!(
                    "will not overwrite just-created '{shown}' with '{raw}'"
                ));
            }
            Some(_) if is_dir && is_move => {
                if walk(&self.base, &self.overlay, &dst).next().is_some() {
                    return Err(format!("cannot overwrite '{shown}': Directory not empty"));
                }
            }
            Some(_) => {}
            None => {
                if !transfer.into_dir {
                    self.resolve_new(cwd, transfer.target)
                        .map_err(|errno| match errno {
                            NOT_A_DIRECTORY => format!("cannot stat '{shown}': {errno}"),
                            _ => failed(errno),
                        })?;
                }
            }
        }
        if device_numbers(&dst).is_some() {
            return if is_move {
                Err(failed(PERMISSION_DENIED))
            } else {
                Ok(())
            };
        }

        if !budget.spend(tree_size(&self.base, &self.overlay, &src)) {
            return Ok(());
        }
        let changed = self.changed(&src);
        let transfer_tree = if is_move { move_tree } else { copy_tree };
        transfer_tree(&self.base, &mut self.overlay, &src, &dst)
            .map_err(|err| failed(err.errno_text()))?;
        if is_move {
            self.overlay.date(&dst, changed);
        }
        transfer.created.insert(dst);
        Ok(())
    }
}
