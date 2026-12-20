use std::collections::{BTreeMap, BTreeSet};

use super::overlay::{BaseEntry, EffectiveKind, OverlayState, effective_kind, read_file_in};
use super::path::{is_descendant, join_child, path_depth};
use super::{MAX_VFS_PATH_DEPTH, VfsQuotaError};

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
    let snapshot = overlay.clone();
    let nodes = collect_all_effective(base, &snapshot, src_root);
    for (src_path, kind) in nodes {
        let rel = src_path.strip_prefix(src_root).unwrap_or("");
        let dst_path = if rel.is_empty() {
            dst_root.to_owned()
        } else if rel.starts_with('/') {
            format!("{dst_root}{rel}")
        } else {
            join_child(dst_root, rel)
        };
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
                let content = read_file_in(base, &snapshot, &src_path)
                    .unwrap_or("")
                    .to_owned();
                overlay.write_file(dst_path, content, depth)?;
            }
        }
    }
    Ok(())
}

pub(super) fn list_children(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    dir: &str,
) -> Vec<(String, EffectiveKind)> {
    let mut children: BTreeMap<String, EffectiveKind> = BTreeMap::new();
    let prefix = if dir == "/" {
        "/".to_owned()
    } else {
        format!("{dir}/")
    };

    for path in base.keys().chain(overlay.entries.keys()) {
        if let Some(rest) = path.strip_prefix(&prefix)
            && !rest.is_empty()
            && !rest.contains('/')
            && let Some(kind) = effective_kind(base, overlay, path)
        {
            children.insert(rest.to_owned(), kind);
        }
    }
    children.into_iter().collect()
}

pub(super) fn collect_all_effective(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> Vec<(String, EffectiveKind)> {
    let mut paths = BTreeSet::new();
    for path in base.keys().chain(overlay.entries.keys()) {
        if is_descendant(root, path) {
            paths.insert(path.clone());
        }
    }
    paths
        .into_iter()
        .filter_map(|p| effective_kind(base, overlay, &p).map(|k| (p, k)))
        .collect()
}

pub(super) fn collect_descendant_files(
    base: &BTreeMap<String, BaseEntry>,
    overlay: &OverlayState,
    root: &str,
) -> Vec<String> {
    collect_all_effective(base, overlay, root)
        .into_iter()
        .filter_map(|(p, k)| matches!(k, EffectiveKind::File).then_some(p))
        .collect()
}
