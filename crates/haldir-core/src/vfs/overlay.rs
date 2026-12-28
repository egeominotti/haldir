use std::collections::{BTreeMap, BTreeSet};

use super::path::{is_descendant, parent_path, path_depth};
use super::types::{NO_SUCH_FILE, NOT_A_DIRECTORY};
use super::{
    MAX_VFS_INODES, MAX_VFS_PATH_DEPTH, VfsQuotaError, VirtualFs, validate_overlay_write,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BaseEntry {
    File(String),
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum OverlayEntry {
    File(String),
    Dir,
    Tombstone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectiveKind {
    File,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OverlayState {
    pub(super) entries: BTreeMap<String, OverlayEntry>,
    pub(super) total_bytes: usize,
}

impl VirtualFs {
    /// Goes back to the seeded files and frees the memory of the changes.
    pub fn discard_changes(&mut self) {
        self.overlay = OverlayState::new();
    }
}

impl OverlayState {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    pub(super) fn insert_dir(&mut self, path: String, depth: usize) -> Result<(), VfsQuotaError> {
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        if let Some(existing) = self.entries.get(&path) {
            if matches!(existing, OverlayEntry::File(_)) {
                return Err(VfsQuotaError::InvalidOperation { path });
            }
            if matches!(existing, OverlayEntry::Dir) {
                return Ok(());
            }
            self.entries.insert(path, OverlayEntry::Dir);
            return Ok(());
        }
        let next_inodes =
            self.entries
                .len()
                .checked_add(1)
                .ok_or(VfsQuotaError::InodeLimitExceeded {
                    max: MAX_VFS_INODES,
                })?;
        if next_inodes > MAX_VFS_INODES {
            return Err(VfsQuotaError::InodeLimitExceeded {
                max: MAX_VFS_INODES,
            });
        }
        self.entries.insert(path, OverlayEntry::Dir);
        Ok(())
    }

    pub(super) fn write_file(
        &mut self,
        path: String,
        content: String,
        depth: usize,
    ) -> Result<(), VfsQuotaError> {
        let (old_bytes, is_new_inode) = match self.entries.get(&path) {
            Some(OverlayEntry::File(old)) => (old.len(), false),
            Some(OverlayEntry::Tombstone) => (0, false),
            Some(OverlayEntry::Dir) => return Err(VfsQuotaError::InvalidOperation { path }),
            None => (0, true),
        };
        let (_next_inodes, next_bytes) = validate_overlay_write(
            self.entries.len(),
            old_bytes,
            content.len(),
            self.total_bytes,
            depth,
            is_new_inode,
        )?;
        self.entries.insert(path, OverlayEntry::File(content));
        self.total_bytes = next_bytes;
        Ok(())
    }

    pub(super) fn remove_entry(
        &mut self,
        path: &str,
        exists_in_base: bool,
        depth: usize,
    ) -> Result<(), VfsQuotaError> {
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        if let Some(prev) = self.entries.remove(path)
            && let OverlayEntry::File(old) = prev
        {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
        if exists_in_base {
            let next_inodes =
                self.entries
                    .len()
                    .checked_add(1)
                    .ok_or(VfsQuotaError::InodeLimitExceeded {
                        max: MAX_VFS_INODES,
                    })?;
            if next_inodes > MAX_VFS_INODES {
                return Err(VfsQuotaError::InodeLimitExceeded {
                    max: MAX_VFS_INODES,
                });
            }
            self.entries
                .insert(path.to_owned(), OverlayEntry::Tombstone);
        }
        Ok(())
    }
}

pub(super) fn effective_kind(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    path: &str,
) -> Option<EffectiveKind> {
    if let Some(entry) = overlay.entries.get(path) {
        return match entry {
            OverlayEntry::File(_) => Some(EffectiveKind::File),
            OverlayEntry::Dir => Some(EffectiveKind::Dir),
            OverlayEntry::Tombstone => None,
        };
    }
    base.get(path).map(|entry| match entry {
        BaseEntry::File(_) => EffectiveKind::File,
        BaseEntry::Dir => EffectiveKind::Dir,
    })
}

/// Why `path`, which does not exist, cannot be reached: one of its parents is a file, or missing.
pub(super) fn missing_errno(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    path: &str,
) -> &'static str {
    let mut parent = parent_path(path);
    while parent != "/" {
        if effective_kind(base, overlay, parent) == Some(EffectiveKind::File) {
            return NOT_A_DIRECTORY;
        }
        parent = parent_path(parent);
    }
    NO_SUCH_FILE
}

pub(super) fn read_file_in<'a>(
    base: &'a BTreeMap<String, BaseEntry>,
    overlay: &'a OverlayState,
    path: &str,
) -> Option<&'a str> {
    if let Some(entry) = overlay.entries.get(path) {
        return match entry {
            OverlayEntry::File(content) => Some(content.as_str()),
            OverlayEntry::Dir | OverlayEntry::Tombstone => None,
        };
    }
    match base.get(path)? {
        BaseEntry::File(content) => Some(content.as_str()),
        BaseEntry::Dir => None,
    }
}

pub(super) fn ensure_parent_dirs(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    norm_path: &str,
) -> Result<(), VfsQuotaError> {
    let mut current = String::new();
    let segments: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() <= 1 {
        return Ok(());
    }
    for (idx, seg) in segments.iter().enumerate() {
        if idx.saturating_add(1) == segments.len() {
            break;
        }
        current.push('/');
        current.push_str(seg);
        match effective_kind(base, overlay, &current) {
            Some(EffectiveKind::Dir) => {}
            Some(EffectiveKind::File) => {
                return Err(VfsQuotaError::InvalidOperation { path: current });
            }
            None => {
                let depth = path_depth(&current);
                overlay.insert_dir(current.clone(), depth)?;
            }
        }
    }
    Ok(())
}

pub(super) fn remove_recursive(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    norm_path: &str,
) -> Result<(), VfsQuotaError> {
    let mut all_paths = BTreeSet::new();
    for path in overlay.entries.keys() {
        if is_descendant(norm_path, path) {
            all_paths.insert(path.clone());
        }
    }
    for path in base.keys() {
        if is_descendant(norm_path, path) {
            all_paths.insert(path.clone());
        }
    }
    // Children first: if the quota stops this halfway, no file is left without its directory.
    for path in all_paths.into_iter().rev() {
        let in_base = base.contains_key(&path);
        overlay.remove_entry(&path, in_base, path_depth(&path))?;
    }
    Ok(())
}
