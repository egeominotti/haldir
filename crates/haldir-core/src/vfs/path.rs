use super::{MAX_VFS_PATH_DEPTH, VfsQuotaError};

pub(super) fn normalize_vfs_path(cwd: &str, raw: &str) -> Result<String, VfsQuotaError> {
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(VfsQuotaError::InvalidPath {
            path: raw.to_owned(),
        });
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

/// Iterative linear/bounded wildcard matcher supporting `*` and `?` without recursion or regex.
pub(super) fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if p.get(pi) == Some(&b'*') {
            star_idx = Some(pi);
            pi = pi.saturating_add(1);
            match_ti = ti;
        } else if p.get(pi) == Some(&b'?') || p.get(pi) == t.get(ti) {
            pi = pi.saturating_add(1);
            ti = ti.saturating_add(1);
        } else if let Some(si) = star_idx {
            pi = si.saturating_add(1);
            match_ti = match_ti.saturating_add(1);
            ti = match_ti;
        } else {
            return false;
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}
