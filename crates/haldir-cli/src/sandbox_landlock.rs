#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use haldir_core::HaldirConfig;

#[cfg(target_os = "linux")]
use crate::sandbox::{SandboxOutcome, SandboxPlan, group_socket_dirs, writable_data_dirs};

#[cfg(target_os = "linux")]
pub(crate) fn prepare_writable_dirs(cfg: &HaldirConfig) {
    use std::os::unix::fs::DirBuilderExt;
    for dir in writable_data_dirs(cfg) {
        if dir != Path::new(".") && !dir.exists() {
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir);
        }
    }
    for dir in group_socket_dirs(cfg) {
        if dir != Path::new(".") && !dir.exists() {
            let _ = fs::DirBuilder::new().recursive(true).mode(0o750).create(&dir);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn apply_landlock(plan: &SandboxPlan) -> SandboxOutcome {
    use landlock::{
        ABI, Access, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
    };

    const TARGET_ABI: ABI = ABI::V5;
    const ABI_LABEL: &str = "v5";

    fn add_group(
        mut created: RulesetCreated,
        paths: &[PathBuf],
        dir_access: BitFlags<AccessFs>,
        file_access: BitFlags<AccessFs>,
    ) -> Result<(RulesetCreated, usize), RulesetError> {
        let mut added = 0usize;
        for path in paths {
            let Ok(fd) = PathFd::new(path) else { continue };
            let access = if path.is_dir() { dir_access } else { file_access };
            created = created.add_rule(PathBeneath::new(fd, access))?;
            added += 1;
        }
        Ok((created, added))
    }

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
        Ok((RulesetStatus::FullyEnforced, ro_paths, rw_paths)) => {
            tracing::info!(
                sandbox_status = "enforced",
                abi = ABI_LABEL,
                ro_paths,
                rw_paths,
                "linux landlock filesystem sandbox applied"
            );
            SandboxOutcome::Enforced { abi: ABI_LABEL, ro_paths, rw_paths }
        }
        Ok((RulesetStatus::PartiallyEnforced, ro_paths, rw_paths)) => {
            tracing::info!(
                sandbox_status = "partially_enforced",
                abi = ABI_LABEL,
                ro_paths,
                rw_paths,
                "linux landlock filesystem sandbox partially applied"
            );
            SandboxOutcome::PartiallyEnforced { abi: ABI_LABEL, ro_paths, rw_paths }
        }
        Ok((RulesetStatus::NotEnforced, _, _)) => {
            tracing::warn!(
                sandbox_status = "unsupported_kernel",
                "linux kernel does not support landlock filesystem sandboxing"
            );
            SandboxOutcome::UnsupportedKernel
        }
        Err(err) => {
            tracing::warn!(
                sandbox_status = "failed",
                error = %err,
                "linux landlock filesystem sandbox failed; continuing fail-open"
            );
            SandboxOutcome::Failed(err.to_string())
        }
    }
}
