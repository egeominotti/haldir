use super::{MAX_VFS_NAME_BYTES, MAX_VFS_PATH_BYTES, MAX_VFS_PATH_DEPTH, VfsQuotaError};

/// Home directory of the seeded `deploy` user.
pub(super) const DEFAULT_HOME: &str = "/home/deploy";

pub(super) fn normalize_vfs_path(cwd: &str, raw: &str) -> Result<String, VfsQuotaError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(VfsQuotaError::InvalidPath {
            path: raw.to_owned(),
        });
    }
    let too_long = |len, max| Err(VfsQuotaError::NameTooLong { len, max });
    if raw.len() > MAX_VFS_PATH_BYTES {
        return too_long(raw.len(), MAX_VFS_PATH_BYTES);
    }
    let combined = if raw.starts_with('/') {
        raw.to_owned()
    } else if cwd == "/" {
        format!("/{raw}")
    } else {
        format!("{cwd}/{raw}")
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                let _ = segments.pop();
            }
            other if other.len() > MAX_VFS_NAME_BYTES => {
                return too_long(other.len(), MAX_VFS_NAME_BYTES);
            }
            other => segments.push(other),
        }
    }

    if segments.len() > MAX_VFS_PATH_DEPTH {
        return Err(VfsQuotaError::PathDepthExceeded {
            depth: segments.len(),
            max: MAX_VFS_PATH_DEPTH,
        });
    }

    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

pub(super) fn path_depth(path: &str) -> usize {
    if path == "/" {
        0
    } else {
        path.split('/').filter(|s| !s.is_empty()).count()
    }
}

pub(super) fn parent_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => path.get(..idx).unwrap_or("/"),
    }
}

pub(super) fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or(path),
        None => path,
    }
}

pub(super) fn join_child(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub(super) fn is_descendant(root: &str, candidate: &str) -> bool {
    if root == "/" {
        candidate != "/" && candidate.starts_with('/')
    } else {
        candidate == root || candidate.starts_with(&format!("{root}/"))
    }
}

/// Names `path`, an entry below `root`, by way of the operand that `root` was typed as.
pub(super) fn path_below(operand: &str, root: &str, path: &str) -> String {
    let below = path
        .strip_prefix(root)
        .unwrap_or(path)
        .trim_start_matches('/');
    let separator = if operand.is_empty() || operand.ends_with('/') {
        ""
    } else {
        "/"
    };
    format!("{operand}{separator}{below}")
}
