use std::collections::BTreeMap;
use std::ops::Bound;

use super::budget::ScanBudget;
use super::overlay::{
    BaseEntry, EffectiveKind, OverlayEntry, OverlayState, effective_kind, read_file_in,
    remove_recursive,
};
use super::path::{join_child, path_depth};
use super::{MAX_VFS_PATH_DEPTH, VfsQuotaError};

/// Where `path`, an entry of the tree at `src_root`, belongs in a copy at `dst_root`.
fn rebased(path: &str, src_root: &str, dst_root: &str) -> String {
    format!("{dst_root}{}", path.strip_prefix(src_root).unwrap_or(""))
}

/// Copies a file or directory. `dst_root` must not lie inside `src_root`.
pub(super) fn copy_tree(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    src_root: &str,
    dst_root: &str,
) -> Result<(), VfsQuotaError> {
    if src_root == "/" {
        return Err(VfsQuotaError::InvalidOperation {
            path: "/".to_owned(),
        });
    }
    for (src_path, kind) in collect_all_effective(base, overlay, src_root) {
        let dst_path = rebased(&src_path, src_root, dst_root);
        let depth = path_depth(&dst_path);
        if depth > MAX_VFS_PATH_DEPTH {
            return Err(VfsQuotaError::PathDepthExceeded {
                depth,
                max: MAX_VFS_PATH_DEPTH,
            });
        }
        match kind {
            EffectiveKind::Dir => {
                if matches!(
                    effective_kind(base, overlay, &dst_path),
                    Some(EffectiveKind::File)
                ) {
                    return Err(VfsQuotaError::InvalidOperation { path: dst_path });
                }
                overlay.insert_dir(dst_path, depth)?;
            }
            EffectiveKind::File => {
                if matches!(
                    effective_kind(base, overlay, &dst_path),
                    Some(EffectiveKind::Dir)
                ) {
                    return Err(VfsQuotaError::InvalidOperation { path: dst_path });
                }
                let content = read_file_in(base, overlay, &src_path)
                    .unwrap_or("")
                    .to_owned();
                overlay.write_file(dst_path, content, depth)?;
            }
        }
    }
    Ok(())
}

/// Moves a file or directory. Like rename(2), a move that fails changes nothing.
pub(super) fn move_tree(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &mut OverlayState,
    src_root: &str,
    dst_root: &str,
) -> Result<(), VfsQuotaError> {
    let saved_bytes = overlay.content_bytes;
    let saved: Vec<(String, Option<OverlayEntry>)> = collect_all_effective(base, overlay, src_root)
        .into_iter()
        .flat_map(|(path, _)| [rebased(&path, src_root, dst_root), path])
        .map(|path| {
            let entry = overlay.entries.get(&path).cloned();
            (path, entry)
        })
        .collect();
    let moved = copy_tree(base, overlay, src_root, dst_root)
        .and_then(|()| remove_recursive(base, overlay, src_root));
    if moved.is_err() {
        for (path, entry) in saved {
            match entry {
                Some(entry) => overlay.entries.insert(path, entry),
                None => overlay.entries.remove(&path),
            };
        }
        overlay.content_bytes = saved_bytes;
    }
    moved
}

/// Bytes that a copy of the tree at `root` reads, including its paths.
pub(super) fn tree_size(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> usize {
    walk(base, overlay, root)
        .map(|(path, _)| path)
        .chain([root])
        .map(|path| {
            read_file_in(base, overlay, path)
                .map_or(0, str::len)
                .saturating_add(path.len())
        })
        .fold(0, usize::saturating_add)
}

/// Entries below the directory `root`, without `root` itself, in path order. Nothing is copied, so
/// a caller can stop at any point.
pub(super) fn walk<'a>(
    base: &'a BTreeMap<String, BaseEntry>,
    overlay: &'a OverlayState,
    root: &str,
) -> impl Iterator<Item = (&'a str, EffectiveKind)> + use<'a> {
    steps(base, overlay, root).filter_map(|(path, kind)| Some((path, kind?)))
}

/// Like `walk`, but shows the removed entries too, without a kind. There can be as many of them as
/// of others, so a command that has a budget must pay for them.
pub(super) fn steps<'a>(
    base: &'a BTreeMap<String, BaseEntry>,
    overlay: &'a OverlayState,
    root: &str,
) -> impl Iterator<Item = (&'a str, Option<EffectiveKind>)> + use<'a> {
    let prefix = join_child(root, "");
    let range = (Bound::Excluded(prefix.as_str()), Bound::Unbounded);
    let mut base_keys = base
        .range::<str, _>(range)
        .map(|(path, _)| path.as_str())
        .peekable();
    let mut overlay_keys = overlay
        .entries
        .range::<str, _>(range)
        .map(|(path, _)| path.as_str())
        .peekable();
    std::iter::from_fn(move || {
        // Merges the two sorted key ranges; a path in both is taken once.
        match (base_keys.peek(), overlay_keys.peek()) {
            (Some(a), Some(b)) if a == b => {
                overlay_keys.next();
                base_keys.next()
            }
            (Some(a), Some(b)) if a > b => overlay_keys.next(),
            (Some(_), _) => base_keys.next(),
            (None, _) => overlay_keys.next(),
        }
    })
    .take_while(move |path| path.starts_with(prefix.as_str()))
    .map(|path| (path, effective_kind(base, overlay, path)))
}

/// Names and kinds of the entries of `dir`, sorted. Incomplete if `budget` runs out.
pub(super) fn list_children(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    dir: &str,
    budget: &mut ScanBudget,
) -> Vec<(String, EffectiveKind)> {
    let prefix_len = join_child(dir, "").len();
    steps(base, overlay, dir)
        .take_while(|(path, _)| budget.visit(path))
        .filter_map(|(path, kind)| Some((path.get(prefix_len..)?, kind?)))
        .filter(|(name, _)| !name.contains('/'))
        .map(|(name, kind)| (name.to_owned(), kind))
        .collect()
}

/// The entry `root` and everything below it, parents first.
fn collect_all_effective(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> Vec<(String, EffectiveKind)> {
    effective_kind(base, overlay, root)
        .map(|kind| (root, kind))
        .into_iter()
        .chain(walk(base, overlay, root))
        .map(|(path, kind)| (path.to_owned(), kind))
        .collect()
}
