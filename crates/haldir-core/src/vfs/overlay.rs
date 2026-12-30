use std::collections::{BTreeMap, BTreeSet};

use super::path::{is_descendant, normalize_vfs_path, parent_path, path_depth};
use super::types::{NO_SUCH_FILE, NOT_A_DIRECTORY, PERMISSION_DENIED};
use super::{
    MAX_VFS_INODES, MAX_VFS_PATH_DEPTH, VfsQuotaError, VirtualFs, validate_overlay_write,
};
use crate::Moment;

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

/// An entry and when it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Change {
    pub(super) entry: OverlayEntry,
    pub(super) at: Moment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectiveKind {
    File,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OverlayState {
    pub(super) entries: BTreeMap<String, Change>,
    /// The time that the next change gets.
    pub(super) now: Moment,
    /// Bytes of all files, without the names.
    pub(super) content_bytes: usize,
    /// Off while an overlay of an older version is loaded.
    pub(super) counts_names: bool,
}

impl VirtualFs {
    /// Goes back to the seeded files and frees the memory of the changes.
    pub fn discard_changes(&mut self) {
        self.overlay = OverlayState::new(self.now);
    }

    /// The path and kind of an operand that has to exist, or the errno text if it does not or a folder
    /// above it is closed.
    pub(super) fn resolve(&self, cwd: &str, raw: &str) -> Result<(String, EffectiveKind), &'static str> {
        let path = normalize_vfs_path(cwd, raw).map_err(|err| err.errno_text())?;
        match effective_kind(&self.base, &self.overlay, &path) {
            _ if !self.reaches(&path) => Err(PERMISSION_DENIED),
            Some(kind) => Ok((path, kind)),
            None => Err(missing_errno(&self.base, &self.overlay, &path)),
        }
    }
}

impl OverlayState {
    pub(super) fn new(now: Moment) -> Self {
        Self {
            entries: BTreeMap::new(),
            now,
            content_bytes: 0,
            counts_names: true,
        }
    }

    /// Bytes of the names of all entries but the tombstones, which only the few seeded paths have.
    pub(super) fn name_bytes(&self) -> usize {
        self.entries
            .iter()
            .filter(|(_, change)| change.entry != OverlayEntry::Tombstone)
            .fold(0, |sum, (path, _)| sum.saturating_add(path.len()))
    }

    fn insert(&mut self, path: String, entry: OverlayEntry) {
        let is_new = !self.entries.contains_key(&path);
        if is_new || entry == OverlayEntry::Tombstone {
            self.date(parent_path(&path), self.now);
        }
        self.entries.insert(path, Change { entry, at: self.now });
    }

    fn entry(&self, path: &str) -> Option<&OverlayEntry> {
        self.entries.get(path).map(|change| &change.entry)
    }

    /// Gives a change that is there already the time `at`.
    pub(super) fn date(&mut self, path: &str, at: Moment) {
        if let Some(change) = self.entries.get_mut(path) {
            change.at = at;
        }
    }

    /// Checks the quotas for an entry named `path` whose content grows from `old` to `new` bytes.
    /// Returns the bytes of all files after that.
    fn admit(&self, path: &str, old: usize, new: usize, depth: usize) -> Result<usize, VfsQuotaError> {
        let existing = self.entry(path);
        let names = match existing {
            _ if !self.counts_names => 0,
            None | Some(OverlayEntry::Tombstone) => self.name_bytes().saturating_add(path.len()),
            Some(_) => self.name_bytes(),
        };
        let used = self.content_bytes.saturating_add(names);
        validate_overlay_write(self.entries.len(), old, new, used, depth, existing.is_none())
            .map(|(_inodes, bytes)| bytes.saturating_sub(names))
    }

    pub(super) fn insert_dir(&mut self, path: String, depth: usize) -> Result<(), VfsQuotaError> {
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        if let Some(existing) = self.entry(&path) {
            if matches!(existing, OverlayEntry::File(_)) {
                return Err(VfsQuotaError::InvalidOperation { path });
            }
            if matches!(existing, OverlayEntry::Dir) {
                return Ok(());
            }
        }
        self.admit(&path, 0, 0, depth)?;
        self.insert(path, OverlayEntry::Dir);
        Ok(())
    }

    pub(super) fn write_file(
        &mut self,
        path: String,
        content: String,
        depth: usize,
    ) -> Result<(), VfsQuotaError> {
        let old_bytes = match self.entry(&path) {
            Some(OverlayEntry::File(old)) => old.len(),
            Some(OverlayEntry::Dir) => return Err(VfsQuotaError::InvalidOperation { path }),
            Some(OverlayEntry::Tombstone) | None => 0,
        };
        self.content_bytes = self.admit(&path, old_bytes, content.len(), depth)?;
        self.insert(path, OverlayEntry::File(content));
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
        self.date(parent_path(path), self.now);
        if let Some(prev) = self.entries.remove(path)
            && let OverlayEntry::File(old) = prev.entry
        {
            self.content_bytes = self.content_bytes.saturating_sub(old.len());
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
            self.insert(path.to_owned(), OverlayEntry::Tombstone);
        }
        Ok(())
    }
}

pub(super) fn effective_kind(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    path: &str,
) -> Option<EffectiveKind> {
    if let Some(entry) = overlay.entry(path) {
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
    if let Some(entry) = overlay.entry(path) {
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
