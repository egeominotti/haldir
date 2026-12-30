use super::access::READ;
use super::overlay::{
    EffectiveKind, effective_kind, ensure_parent_dirs, missing_errno, read_file_in,
    remove_recursive,
};
use super::parser::{OperandErrors, err_output};
use super::path::{join_child, normalize_vfs_path, parent_path, path_depth};
use super::types::PERMISSION_DENIED;
use super::{ShellOutput, VfsQuotaError, VirtualFs};

impl VirtualFs {
    /// Resolves an operand that a command is about to create or replace. Fails with the errno text
    /// if the directory it belongs to does not exist, or if the visitor cannot even read what is there.
    pub(super) fn resolve_new(&self, cwd: &str, raw: &str) -> Result<String, &'static str> {
        let path = normalize_vfs_path(cwd, raw).map_err(|err| err.errno_text())?;
        let is_closed = |kind| !self.may(&path, kind, READ);
        match effective_kind(&self.base, &self.overlay, parent_path(&path)) {
            _ if !self.reaches(&path) => Err(PERMISSION_DENIED),
            _ if effective_kind(&self.base, &self.overlay, &path).is_some_and(is_closed) => Err(PERMISSION_DENIED),
            Some(EffectiveKind::Dir) => Ok(path),
            _ => Err(missing_errno(&self.base, &self.overlay, &path)),
        }
    }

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

        let mut errors = OperandErrors::default();
        for raw in targets {
            if let Err((name, errno)) = self.make_dir(cwd, raw, parents) {
                errors.fail(&format!(
                    "mkdir: cannot create directory '{name}': {errno}\n"
                ));
            }
        }
        errors.into_output()
    }

    /// Creates one directory. Fails with the name to report and the errno text.
    fn make_dir(
        &mut self,
        cwd: &str,
        raw: &str,
        parents: bool,
    ) -> Result<(), (String, &'static str)> {
        let failed = |errno: &'static str| (raw.to_owned(), errno);
        let path = if parents {
            let path = normalize_vfs_path(cwd, raw).map_err(|err| failed(err.errno_text()))?;
            if !self.reaches(&path) {
                return Err(failed(PERMISSION_DENIED));
            }
            ensure_parent_dirs(&self.base, &mut self.overlay, &path).map_err(|err| match &err {
                // Name the parent that is a file, relative if the operand was.
                VfsQuotaError::InvalidOperation { path } => {
                    let below_cwd = path.strip_prefix(join_child(cwd, "").as_str());
                    let name = below_cwd.filter(|_| !raw.starts_with('/')).unwrap_or(path);
                    (name.to_owned(), err.errno_text())
                }
                _ => failed(err.errno_text()),
            })?;
            path
        } else {
            self.resolve_new(cwd, raw).map_err(failed)?
        };
        match effective_kind(&self.base, &self.overlay, &path) {
            Some(EffectiveKind::Dir) if parents => Ok(()),
            Some(_) => Err(failed("File exists")),
            None => {
                let depth = path_depth(&path);
                self.overlay
                    .insert_dir(path, depth)
                    .map_err(|err| failed(err.errno_text()))
            }
        }
    }

    pub(super) fn cmd_touch(&mut self, cwd: &str, args: &[String]) -> ShellOutput {
        if args.is_empty() {
            return err_output("touch: missing file operand\n");
        }
        let mut errors = OperandErrors::default();
        for raw in args {
            let touched = self.resolve_new(cwd, raw).and_then(|path| {
                let content = match effective_kind(&self.base, &self.overlay, &path) {
                    Some(_) if self.overlay.entries.contains_key(&path) => {
                        self.overlay.date(&path, self.now);
                        return Ok(());
                    }
                    // Of the seed only a file of the visitor himself. The others are not his to change.
                    Some(kind) if kind == EffectiveKind::Dir || self.permissions(&path, kind).1 != self.host.user => return Ok(()),
                    Some(_) => read_file_in(&self.base, &self.overlay, &path).unwrap_or("").to_owned(),
                    None => String::new(),
                };
                let depth = path_depth(&path);
                self.overlay.write_file(path, content, depth).map_err(|err| err.errno_text())
            });
            if let Err(errno) = touched {
                errors.fail(&format!("touch: cannot touch '{raw}': {errno}\n"));
            }
        }
        errors.into_output()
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

        let mut errors = OperandErrors::default();
        for raw in targets {
            let path = match normalize_vfs_path(cwd, raw) {
                Ok(path) if path == "/" && recursive => {
                    errors.fail("rm: it is dangerous to operate recursively on '/'\n");
                    continue;
                }
                Ok(path) => path,
                Err(VfsQuotaError::InvalidPath { .. }) if force => continue,
                Err(err) => {
                    errors.fail(&format!(
                        "rm: cannot remove '{raw}': {}\n",
                        err.errno_text()
                    ));
                    continue;
                }
            };
            let removed = match effective_kind(&self.base, &self.overlay, &path) {
                _ if !self.reaches(&path) => Err(PERMISSION_DENIED),
                Some(kind) if !self.may(&path, kind, READ) => Err(PERMISSION_DENIED),
                None if force => Ok(()),
                None => Err(missing_errno(&self.base, &self.overlay, &path)),
                Some(EffectiveKind::Dir) if !recursive => Err("Is a directory"),
                Some(_) => remove_recursive(&self.base, &mut self.overlay, &path)
                    .map_err(|err| err.errno_text()),
            };
            if let Err(errno) = removed {
                errors.fail(&format!("rm: cannot remove '{raw}': {errno}\n"));
            }
        }
        errors.into_output()
    }
}
