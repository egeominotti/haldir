use super::overlay::{
    BaseEntry, EffectiveKind, OverlayEntry, OverlayState, effective_kind, ensure_parent_dirs,
    remove_recursive,
};
use super::path::{normalize_vfs_path, path_depth};
use super::{MAX_VFS_FILE_BYTES, VfsDelta, VfsQuotaError, VirtualFs};
use crate::Moment;

impl VfsDelta {
    fn path(&self) -> Option<&str> {
        match self {
            Self::Mkdir { path } | Self::WriteFile { path, .. } | Self::Remove { path } => Some(path),
            Self::Times { .. } => None,
        }
    }
}

impl VirtualFs {
    /// Exports the mutable overlay as a deterministic replayable sequence of [`VfsDelta`] records.
    pub fn export_overlay(&self) -> Vec<VfsDelta> {
        let mut removes = Vec::new();
        let mut mkdirs = Vec::new();
        let mut writes = Vec::new();

        for (path, change) in &self.overlay.entries {
            match &change.entry {
                OverlayEntry::Tombstone => removes.push(VfsDelta::Remove { path: path.clone() }),
                OverlayEntry::Dir => {
                    if matches!(self.base.get(path), Some(BaseEntry::File(_))) {
                        removes.push(VfsDelta::Remove { path: path.clone() });
                    }
                    mkdirs.push((path_depth(path), path.clone()));
                }
                OverlayEntry::File(content) => {
                    if matches!(self.base.get(path), Some(BaseEntry::Dir)) {
                        removes.push(VfsDelta::Remove { path: path.clone() });
                    }
                    writes.push(VfsDelta::WriteFile {
                        path: path.clone(),
                        content: content.clone(),
                    });
                }
            }
        }

        mkdirs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut deltas = Vec::with_capacity(
            removes
                .len()
                .saturating_add(mkdirs.len())
                .saturating_add(writes.len()),
        );
        deltas.extend(removes);
        deltas.extend(mkdirs.into_iter().map(|(_, path)| VfsDelta::Mkdir { path }));
        deltas.extend(writes);
        let at = deltas.iter().filter_map(VfsDelta::path).filter_map(|path| self.overlay.entries.get(path)).map(|change| change.at.secs()).collect();
        deltas.push(VfsDelta::Times { at });
        deltas
    }

    /// Atomically validates and applies a slice of [`VfsDelta`] records onto the overlay.
    ///
    /// If any delta violates a path or quota constraint, `self` is left completely unchanged.
    pub fn apply_deltas(&mut self, deltas: &[VfsDelta]) -> Result<(), VfsQuotaError> {
        self.overlay = self.applied(deltas, true)?;
        Ok(())
    }

    /// Loads what [`export_overlay`](Self::export_overlay) wrote for an earlier session. An older
    /// version did not count names towards the quota and accepted names of any length: such an
    /// overlay is loaded without the entries that no command can name any more. The disk below can
    /// differ too, after an update of Haldir or of the node: a change that no longer fits it, such
    /// as a folder where a file is now, is left out, and the others stay.
    pub fn restore_overlay(&mut self, deltas: &[VfsDelta]) -> Result<(), VfsQuotaError> {
        // What has no time of its own is from an older version.
        self.overlay.now = self.host.login;
        let restored = self.applied(deltas, false);
        self.overlay.now = self.now;
        self.overlay = OverlayState { now: self.now, ..restored? };
        Ok(())
    }

    fn applied(&self, deltas: &[VfsDelta], strict: bool) -> Result<OverlayState, VfsQuotaError> {
        let mut working = self.overlay.clone();
        working.counts_names = strict;
        for delta in deltas {
            match self.apply(&mut working, delta) {
                Err(VfsQuotaError::NameTooLong { .. } | VfsQuotaError::InvalidOperation { .. }) if !strict => {}
                result => result?,
            }
        }
        working.counts_names = true;
        if let Some(VfsDelta::Times { at }) = deltas.last() {
            for (path, at) in deltas.iter().filter_map(VfsDelta::path).zip(at) {
                if let Ok(path) = normalize_vfs_path("/", path) {
                    working.date(&path, Moment::at(*at));
                }
            }
        }
        Ok(working)
    }

    fn apply(&self, working: &mut OverlayState, delta: &VfsDelta) -> Result<(), VfsQuotaError> {
        let Some(path) = delta.path() else { return Ok(()) };
        let norm = normalize_vfs_path("/", path)?;
        let depth = path_depth(&norm);
        if norm == "/" {
            return match delta {
                VfsDelta::Mkdir { .. } => Ok(()),
                _ => Err(VfsQuotaError::InvalidOperation { path: norm }),
            };
        }
        match delta {
            VfsDelta::Mkdir { .. } => {
                ensure_parent_dirs(&self.base, working, &norm)?;
                if matches!(effective_kind(&self.base, working, &norm), Some(EffectiveKind::File)) {
                    return Err(VfsQuotaError::InvalidOperation { path: norm });
                }
                working.insert_dir(norm, depth)
            }
            VfsDelta::WriteFile { content, .. } => {
                // Validate file size before mutating parent directories.
                if content.len() > MAX_VFS_FILE_BYTES {
                    return Err(VfsQuotaError::FileTooLarge { len: content.len(), max: MAX_VFS_FILE_BYTES });
                }
                ensure_parent_dirs(&self.base, working, &norm)?;
                if matches!(effective_kind(&self.base, working, &norm), Some(EffectiveKind::Dir)) {
                    return Err(VfsQuotaError::InvalidOperation { path: norm });
                }
                working.write_file(norm, content.clone(), depth)
            }
            VfsDelta::Remove { .. } => remove_recursive(&self.base, working, &norm),
            VfsDelta::Times { .. } => Ok(()),
        }
    }
}
