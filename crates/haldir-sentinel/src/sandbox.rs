//! Linux Landlock `ABI::V5` pre-loop self-confinement for `haldir-sentinel`.
//!
//! Grants read-only access solely to the verified `.hmdl` model, `.pk` public key, and secret
//! keyfile, read-write access solely to the Unix socket parent directory, and zero execute rights.

use std::fs;
use std::path::{Path, PathBuf};

/// Minimal filesystem allowlist for `haldir-sentinel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelSandboxPaths {
    pub model_path: PathBuf,
    pub model_pk_path: PathBuf,
    pub secret_file: PathBuf,
    pub socket_path: PathBuf,
}

/// Resolved read-only and read-write filesystem allowlist for `haldir-sentinel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelSandboxPlan {
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
}

impl SentinelSandboxPlan {
    /// Derives the minimal non-root Landlock allowlist for `paths`.
    pub fn from_paths(paths: &SentinelSandboxPaths) -> Self {
        let mut ro_paths = Vec::with_capacity(3);
        push_unique_non_root(&mut ro_paths, paths.model_path.clone());
        push_unique_non_root(&mut ro_paths, paths.model_pk_path.clone());
        push_unique_non_root(&mut ro_paths, paths.secret_file.clone());

        let mut rw_paths = Vec::with_capacity(2);
        let sock_dir = parent_dir_of(&paths.socket_path);
        push_unique_non_root(&mut rw_paths, sock_dir.clone());
        if let Ok(canon) = fs::canonicalize(&sock_dir) {
            push_unique_non_root(&mut rw_paths, canon);
        }

        Self { ro_paths, rw_paths }
    }
}

/// Outcome of attempting to apply Linux Landlock self-confinement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxOutcome {
    Enforced { abi: &'static str, ro_paths: usize, rw_paths: usize },
    PartiallyEnforced { abi: &'static str, ro_paths: usize, rw_paths: usize },
    UnsupportedKernel,
    UnsupportedOs,
    Failed(String),
}

fn is_root_path(path: &Path) -> bool {
    path == Path::new("/") || fs::canonicalize(path).ok().is_some_and(|c| c == Path::new("/"))
}

fn parent_dir_of(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn push_unique_non_root(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !is_root_path(&path) && !list.contains(&path) {
        list.push(path);
    }
}

/// Applies Landlock `ABI::V5` confinement on Linux (graceful `BestEffort` on older kernels).
pub fn apply_sentinel_sandbox(paths: &SentinelSandboxPaths) -> SandboxOutcome {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = paths;
        SandboxOutcome::UnsupportedOs
    }

    #[cfg(target_os = "linux")]
    {
        use landlock::{
            ABI, Access, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
            RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
        };

        const TARGET_ABI: ABI = ABI::V5;
        const ABI_LABEL: &str = "v5";

        fn add_group(
            mut created: RulesetCreated,
            items: &[PathBuf],
            dir_access: BitFlags<AccessFs>,
            file_access: BitFlags<AccessFs>,
        ) -> Result<(RulesetCreated, usize), RulesetError> {
            let mut added = 0usize;
            for path in items {
                let Ok(fd) = PathFd::new(path) else { continue };
                let access = if path.is_dir() {
                    dir_access
                } else {
                    file_access
                };
                created = created.add_rule(PathBeneath::new(fd, access))?;
                added += 1;
            }
            Ok((created, added))
        }

        let plan = SentinelSandboxPlan::from_paths(paths);

        let all_handled = AccessFs::from_all(TARGET_ABI);
        let ro_dir = AccessFs::from_read(TARGET_ABI) & !AccessFs::Execute;
        let ro_file = ro_dir & AccessFs::from_file(TARGET_ABI);
        let rw_dir = all_handled & !AccessFs::Execute;
        let rw_file = rw_dir & AccessFs::from_file(TARGET_ABI);

        let result = (|| -> Result<(RulesetStatus, usize, usize), RulesetError> {
            let created = Ruleset::default().handle_access(all_handled)?.create()?;
            let (created, ro_count) = add_group(created, &plan.ro_paths, ro_dir, ro_file)?;
            let (created, rw_count) = add_group(created, &plan.rw_paths, rw_dir, rw_file)?;
            Ok((created.restrict_self()?.ruleset, ro_count, rw_count))
        })();

        match result {
            Ok((RulesetStatus::FullyEnforced, ro_count, rw_count)) => SandboxOutcome::Enforced {
                abi: ABI_LABEL,
                ro_paths: ro_count,
                rw_paths: rw_count,
            },
            Ok((RulesetStatus::PartiallyEnforced, ro_count, rw_count)) => {
                SandboxOutcome::PartiallyEnforced {
                    abi: ABI_LABEL,
                    ro_paths: ro_count,
                    rw_paths: rw_count,
                }
            }
            Ok((RulesetStatus::NotEnforced, _, _)) => SandboxOutcome::UnsupportedKernel,
            Err(err) => SandboxOutcome::Failed(err.to_string()),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn from_paths_rejects_root_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_link = dir.path().join("root_link");
        symlink(Path::new("/"), &root_link).expect("symlink to root");

        let blocked = SentinelSandboxPlan::from_paths(&SentinelSandboxPaths {
            model_path: root_link.clone(),
            model_pk_path: root_link.clone(),
            secret_file: root_link.clone(),
            socket_path: root_link.join("sentinel.sock"),
        });
        assert!(blocked.ro_paths.is_empty(), "ro_paths leaked root symlink: {:?}", blocked.ro_paths);
        assert!(blocked.rw_paths.is_empty(), "rw_paths leaked root symlink: {:?}", blocked.rw_paths);

        let model_file = dir.path().join("sentinel-v1.hmdl");
        let pk_file = dir.path().join("sentinel-model-mldsa65.pk");
        let secret_file = dir.path().join("haldir-sentinel.key");
        let sock_dir = dir.path().join("run");
        fs::create_dir_all(&sock_dir).expect("mkdir");

        let allowed = SentinelSandboxPlan::from_paths(&SentinelSandboxPaths {
            model_path: model_file.clone(),
            model_pk_path: pk_file.clone(),
            secret_file: secret_file.clone(),
            socket_path: sock_dir.join("sentinel.sock"),
        });
        assert_eq!(allowed.ro_paths, vec![model_file, pk_file, secret_file]);
        assert!(allowed.rw_paths.contains(&sock_dir));
        assert!(!allowed.rw_paths.iter().any(|p| p == Path::new("/")));
    }
}
