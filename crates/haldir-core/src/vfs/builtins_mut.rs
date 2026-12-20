use super::overlay::{EffectiveKind, effective_kind, ensure_parent_dirs, remove_recursive};
use super::parser::{err_output, ok_output};
use super::path::{normalize_vfs_path, parent_path, path_depth};
use super::{ShellOutput, VirtualFs};

impl VirtualFs {
    pub(super) fn cmd_mkdir(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut parents = false;
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('p') {
                    parents = true;
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() {
            return err_output("mkdir: missing operand\n");
        }

        let mut working = self.overlay.clone();
        for raw in targets {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("mkdir: {err}\n")),
            };
            if norm == "/" {
                continue;
            }
            if parents {
                if let Err(err) = ensure_parent_dirs(&self.base, &mut working, &norm) {
                    return err_output(&format!("mkdir: {err}\n"));
                }
            } else {
                let parent = parent_path(&norm);
                if !matches!(
                    effective_kind(&self.base, &working, parent),
                    Some(EffectiveKind::Dir)
                ) {
                    return err_output(&format!(
                        "mkdir: cannot create directory '{raw}': No such file or directory\n"
                    ));
                }
            }
            if let Some(kind) = effective_kind(&self.base, &working, &norm) {
                if parents && kind == EffectiveKind::Dir {
                    continue;
                }
                return err_output(&format!(
                    "mkdir: cannot create directory '{raw}': File exists\n"
                ));
            }
            if let Err(err) = working.insert_dir(norm.clone(), path_depth(&norm)) {
                return err_output(&format!("mkdir: {err}\n"));
            }
        }
        self.overlay = working;
        ok_output("")
    }

    pub(super) fn cmd_touch(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        if args.is_empty() {
            return err_output("touch: missing file operand\n");
        }
        let mut working = self.overlay.clone();
        for raw in args {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("touch: {err}\n")),
            };
            if norm == "/" {
                continue;
            }
            if effective_kind(&self.base, &working, &norm).is_some() {
                continue;
            }
            let parent = parent_path(&norm);
            if !matches!(
                effective_kind(&self.base, &working, parent),
                Some(EffectiveKind::Dir)
            ) {
                return err_output(&format!(
                    "touch: cannot touch '{raw}': No such file or directory\n"
                ));
            }
            if let Err(err) = working.write_file(norm.clone(), String::new(), path_depth(&norm)) {
                return err_output(&format!("touch: {err}\n"));
            }
        }
        self.overlay = working;
        ok_output("")
    }

    pub(super) fn cmd_rm(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        let mut recursive = false;
        let mut force = false;
        let mut targets = Vec::new();
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-')
                && !flags.is_empty()
            {
                if flags.contains('r') || flags.contains('R') {
                    recursive = true;
                }
                if flags.contains('f') {
                    force = true;
                }
            } else {
                targets.push(arg.as_str());
            }
        }
        if targets.is_empty() && !force {
            return err_output("rm: missing operand\n");
        }

        let mut working = self.overlay.clone();
        for raw in targets {
            let norm = match normalize_vfs_path(cwd, raw) {
                Ok(p) => p,
                Err(err) => return err_output(&format!("rm: {err}\n")),
            };
            if norm == "/" {
                return err_output("rm: it is dangerous to operate recursively on '/'\n");
            }
            match effective_kind(&self.base, &working, &norm) {
                None => {
                    if !force {
                        return err_output(&format!(
                            "rm: cannot remove '{raw}': No such file or directory\n"
                        ));
                    }
                }
                Some(EffectiveKind::Dir) if !recursive => {
                    return err_output(&format!("rm: cannot remove '{raw}': Is a directory\n"));
                }
                Some(_) => {
                    if let Err(err) = remove_recursive(&self.base, &mut working, &norm) {
                        return err_output(&format!("rm: {err}\n"));
                    }
                }
            }
        }
        self.overlay = working;
        ok_output("")
    }
}
