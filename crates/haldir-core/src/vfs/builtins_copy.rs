use super::overlay::{EffectiveKind, effective_kind, read_file_in, remove_recursive};
use super::parser::{err_output, ok_output};
use super::path::{basename, join_child, normalize_vfs_path, parent_path, path_depth};
use super::tree::copy_tree;
use super::{ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_cp(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut recursive = false;
        let mut positional = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
            } else {
                positional.push(arg.as_str());
            }
        }
        let (Some(&src_raw), Some(&dst_raw)) = (positional.first(), positional.get(1)) else {
            return err_output("cp: missing file operand\n");
        };
        let src = match normalize_vfs_path(cwd, src_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("cp: {err}\n")),
        };
        if src == "/" {
            return err_output("cp: cannot copy '/'\n");
        }
        let dst = match normalize_vfs_path(cwd, dst_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("cp: {err}\n")),
        };
        let Some(src_kind) = effective_kind(&self.base, &self.overlay, &src) else {
            return err_output(&format!(
                "cp: cannot stat '{src_raw}': No such file or directory\n"
            ));
        };
        let resolved_dst = if matches!(
            effective_kind(&self.base, &self.overlay, &dst),
            Some(EffectiveKind::Dir)
        ) {
            join_child(&dst, basename(&src))
        } else {
            dst
        };
        if resolved_dst == "/" {
            return err_output("cp: cannot overwrite '/'\n");
        }
        let dst_parent = parent_path(&resolved_dst);
        if !matches!(
            effective_kind(&self.base, &self.overlay, dst_parent),
            Some(EffectiveKind::Dir)
        ) {
            return err_output(&format!(
                "cp: cannot create '{dst_raw}': No such file or directory\n"
            ));
        }

        let mut working = self.overlay.clone();
        match src_kind {
            EffectiveKind::File => {
                if matches!(
                    effective_kind(&self.base, &working, &resolved_dst),
                    Some(EffectiveKind::Dir)
                ) {
                    return err_output(&format!(
                        "cp: cannot overwrite directory '{resolved_dst}' with non-directory\n"
                    ));
                }
                let content = read_file_in(&self.base, &self.overlay, &src)
                    .unwrap_or("")
                    .to_owned();
                if let Err(err) =
                    working.write_file(resolved_dst.clone(), content, path_depth(&resolved_dst))
                {
                    return err_output(&format!("cp: {err}\n"));
                }
            }
            EffectiveKind::Dir if !recursive => {
                return err_output(&format!(
                    "cp: -r not specified; omitting directory '{src_raw}'\n"
                ));
            }
            EffectiveKind::Dir => {
                if let Err(err) = copy_tree(&self.base, &mut working, &src, &resolved_dst) {
                    return err_output(&format!("cp: {err}\n"));
                }
            }
        }
        self.overlay = working;
        ok_output("")
    }

    pub(super) fn cmd_mv(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let positional: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let (Some(&src_raw), Some(&dst_raw)) = (positional.first(), positional.get(1)) else {
            return err_output("mv: missing file operand\n");
        };
        let src = match normalize_vfs_path(cwd, src_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("mv: {err}\n")),
        };
        let dst = match normalize_vfs_path(cwd, dst_raw) {
            Ok(p) => p,
            Err(err) => return err_output(&format!("mv: {err}\n")),
        };
        if src == "/" {
            return err_output("mv: cannot move '/'\n");
        }
        let Some(src_kind) = effective_kind(&self.base, &self.overlay, &src) else {
            return err_output(&format!(
                "mv: cannot stat '{src_raw}': No such file or directory\n"
            ));
        };
        let resolved_dst = if matches!(
            effective_kind(&self.base, &self.overlay, &dst),
            Some(EffectiveKind::Dir)
        ) {
            join_child(&dst, basename(&src))
        } else {
            dst
        };
        if src == resolved_dst {
            return ok_output("");
        }
        if resolved_dst.starts_with(&format!("{src}/")) {
            return err_output(&format!(
                "mv: cannot move '{src_raw}' to a subdirectory of itself\n"
            ));
        }
        let dst_parent = parent_path(&resolved_dst);
        if !matches!(
            effective_kind(&self.base, &self.overlay, dst_parent),
            Some(EffectiveKind::Dir)
        ) {
            return err_output(&format!(
                "mv: cannot move '{src_raw}' to '{dst_raw}': No such file or directory\n"
            ));
        }

        let mut working = self.overlay.clone();
        match src_kind {
            EffectiveKind::File => {
                if matches!(
                    effective_kind(&self.base, &working, &resolved_dst),
                    Some(EffectiveKind::Dir)
                ) {
                    return err_output(&format!(
                        "mv: cannot overwrite directory '{resolved_dst}' with non-directory\n"
                    ));
                }
                let content = read_file_in(&self.base, &self.overlay, &src)
                    .unwrap_or("")
                    .to_owned();
                if let Err(err) =
                    working.write_file(resolved_dst.clone(), content, path_depth(&resolved_dst))
                {
                    return err_output(&format!("mv: {err}\n"));
                }
            }
            EffectiveKind::Dir => {
                if let Err(err) = copy_tree(&self.base, &mut working, &src, &resolved_dst) {
                    return err_output(&format!("mv: {err}\n"));
                }
            }
        }
        if let Err(err) = remove_recursive(&self.base, &mut working, &src) {
            return err_output(&format!("mv: {err}\n"));
        }
        self.overlay = working;
        ok_output("")
    }
}
