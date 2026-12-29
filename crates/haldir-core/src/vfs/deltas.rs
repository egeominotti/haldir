use super::overlay::{
    BaseEntry, EffectiveKind, OverlayEntry, OverlayState, effective_kind, ensure_parent_dirs,
    remove_recursive,
};
use super::path::{normalize_vfs_path, path_depth};
use super::{MAX_VFS_FILE_BYTES, VfsDelta, VfsQuotaError, VirtualFs};

impl VirtualFs {
    /// Exports the mutable overlay as a deterministic replayable sequence of [`VfsDelta`] records.
    pub fn export_overlay(&self) -> Vec<VfsDelta> {
        let mut removes = Vec::new();
        let mut mkdirs = Vec::new();
        let mut writes = Vec::new();

        for (path, entry) in &self.overlay.entries {
            match entry {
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
    /// overlay is loaded without the entries that no command can name any more.
    pub fn restore_overlay(&mut self, deltas: &[VfsDelta]) -> Result<(), VfsQuotaError> {
        self.overlay = self.applied(deltas, false)?;
        Ok(())
    }

    fn applied(&self, deltas: &[VfsDelta], strict: bool) -> Result<OverlayState, VfsQuotaError> {
        let mut working = self.overlay.clone();
        working.counts_names = strict;
        for delta in deltas {
            let (VfsDelta::Mkdir { path }
            | VfsDelta::WriteFile { path, .. }
            | VfsDelta::Remove { path }) = delta;
            if !strict
                && matches!(
                    normalize_vfs_path("/", path),
                    Err(VfsQuotaError::NameTooLong { .. })
                )
            {
                continue;
            }
            match delta {
                VfsDelta::Mkdir { path } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        continue;
                    }
                    ensure_parent_dirs(&self.base, &mut working, &norm)?;
                    if matches!(
                        effective_kind(&self.base, &working, &norm),
                        Some(EffectiveKind::File)
                    ) {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    working.insert_dir(norm.clone(), path_depth(&norm))?;
                }
                VfsDelta::WriteFile { path, content } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    let depth = path_depth(&norm);
                    // Validate file size before mutating parent directories.
                    if content.len() > MAX_VFS_FILE_BYTES {
                        return Err(VfsQuotaError::FileTooLarge {
                            len: content.len(),
                            max: MAX_VFS_FILE_BYTES,
                        });
                    }
                    ensure_parent_dirs(&self.base, &mut working, &norm)?;
                    if matches!(
                        effective_kind(&self.base, &working, &norm),
                        Some(EffectiveKind::Dir)
                    ) {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    working.write_file(norm, content.clone(), depth)?;
                }
                VfsDelta::Remove { path } => {
                    let norm = normalize_vfs_path("/", path)?;
                    if norm == "/" {
                        return Err(VfsQuotaError::InvalidOperation { path: norm });
                    }
                    remove_recursive(&self.base, &mut working, &norm)?;
                }
            }
        }
        working.counts_names = true;
        Ok(working)
    }
}
