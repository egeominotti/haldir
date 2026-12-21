use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

use crate::error::CliError;

const DEFAULT_SYSTEM_EXEC_DIRS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/opt",
];

const DEFAULT_SYSTEM_RO_PATHS: &[&str] = &[
    "/etc/ssl", "/etc/ca-certificates", "/etc/ca-certificates.conf", "/etc/pki",
    "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/gai.conf",
    "/etc/localtime", "/etc/passwd", "/etc/group", "/etc/ld.so.cache", "/etc/ld.so.conf",
    "/etc/ld.so.conf.d", "/etc/php", "/etc/alternatives", "/proc/self",
    "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random",
];

/// Configuration options for `haldir sandbox -- <COMMAND> [ARGS...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSandboxOptions {
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    pub exec_dirs: Vec<PathBuf>,
    pub include_default_sys: bool,
    pub strict: bool,
    pub command: Vec<String>,
}

/// Validated, W^X-separated Landlock confinement plan for launching an arbitrary backend process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendSandboxPlan {
    pub command: String,
    pub args: Vec<String>,
    pub exec_paths: Vec<PathBuf>,
    pub ro_paths: Vec<PathBuf>,
    pub rw_paths: Vec<PathBuf>,
    pub strict: bool,
    pub no_new_privs: bool,
}

/// Validates options and builds a strict W^X Linux Landlock plan where writable (`--rw`)
/// paths NEVER receive execute permissions and root `/` is forbidden in `--rw`.
pub fn build_backend_sandbox_plan(
    opts: &BackendSandboxOptions,
) -> Result<BackendSandboxPlan, CliError> {
    let Some((cmd, args)) = opts.command.split_first() else {
        return Err(CliError::Config(
            "haldir sandbox requires a target command after `--`".to_owned(),
        ));
    };
    if cmd.trim().is_empty() {
        return Err(CliError::Config("sandbox target command must not be empty".to_owned()));
    }

    let mut rw_paths = Vec::new();
    for p in &opts.rw_paths {
        if is_root_path(p) {
            return Err(CliError::Config(
                "refusing to grant --rw access to filesystem root `/`".to_owned(),
            ));
        }
        push_unique_non_root(&mut rw_paths, p.clone());
    }

    let mut exec_paths = Vec::new();
    for p in &opts.exec_dirs {
        if is_root_path(p) {
            return Err(CliError::Config(
                "refusing to grant --exec-dir access to filesystem root `/`".to_owned(),
            ));
        }
        if !rw_paths.contains(p) {
            push_unique_non_root(&mut exec_paths, p.clone());
        }
    }
    if opts.include_default_sys {
        for sys_exec in DEFAULT_SYSTEM_EXEC_DIRS.iter().map(Path::new).filter(|p| p.exists()) {
            let pb = sys_exec.to_path_buf();
            if !rw_paths.contains(&pb) {
                push_unique_non_root(&mut exec_paths, pb);
            }
        }
    }

    let mut ro_paths = Vec::new();
    for p in &opts.ro_paths {
        if is_root_path(p) {
            return Err(CliError::Config(
                "refusing to grant --ro access to filesystem root `/`".to_owned(),
            ));
        }
        push_unique_non_root(&mut ro_paths, p.clone());
    }
    if opts.include_default_sys {
        for sys_ro in DEFAULT_SYSTEM_RO_PATHS.iter().map(Path::new).filter(|p| p.exists()) {
            push_unique_non_root(&mut ro_paths, sys_ro.to_path_buf());
        }
    }

    Ok(BackendSandboxPlan {
        command: cmd.clone(),
        args: args.to_vec(),
        exec_paths,
        ro_paths,
        rw_paths,
        strict: opts.strict,
        no_new_privs: true,
    })
}

/// Formats a [`BackendSandboxPlan`] for human-readable `--dry-run` inspection.
pub fn format_backend_sandbox_plan(plan: &BackendSandboxPlan) -> String {
    let mut out = format!(
        "Haldir Landlock Backend Sandbox Plan\n  command: {} {}\n  strict: {}  no_new_privs: {}\n",
        plan.command,
        plan.args.join(" "),
        plan.strict,
        plan.no_new_privs
    );
    let _ = writeln!(out, "  exec_paths ({}, r-x):", plan.exec_paths.len());
    for p in &plan.exec_paths { let _ = writeln!(out, "    - {}", p.display()); }
    let _ = writeln!(out, "  ro_paths ({}, r-- noexec):", plan.ro_paths.len());
    for p in &plan.ro_paths { let _ = writeln!(out, "    - {}", p.display()); }
    let _ = writeln!(out, "  rw_paths ({}, rw- noexec W^X):", plan.rw_paths.len());
    for p in &plan.rw_paths { let _ = writeln!(out, "    - {}", p.display()); }
    out
}

/// Applies Linux Landlock W^X confinement + `PR_SET_NO_NEW_PRIVS` (100% pure safe Rust, zero
/// `unsafe`) and replaces the current process via `execve(2)` on Unix.
pub fn exec_backend_sandbox(opts: &BackendSandboxOptions) -> Result<(), CliError> {
    let plan = build_backend_sandbox_plan(opts)?;
    enforce_backend_landlock(&plan)?;

    let mut cmd = Command::new(&plan.command);
    cmd.args(&plan.args);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        Err(CliError::io(Path::new(&plan.command), err))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(|err| CliError::io(Path::new(&plan.command), err))?;
        if status.success() {
            Ok(())
        } else {
            Err(CliError::Config(format!("sandboxed command exited with status {status}")))
        }
    }
}

fn enforce_backend_landlock(plan: &BackendSandboxPlan) -> Result<(), CliError> {
    #[cfg(not(target_os = "linux"))]
    {
        if plan.strict {
            return Err(CliError::Config(
                "haldir sandbox --strict requires Linux >= 5.13 with Landlock LSM".to_owned(),
            ));
        }
        eprintln!("warning: haldir sandbox Landlock enforcement is only available on Linux; executing unconfined");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use landlock::{
            ABI, Access, AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
            RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
        };

        const TARGET_ABI: ABI = ABI::V5;

        fn add_group(
            mut created: RulesetCreated,
            paths: &[PathBuf],
            dir_access: BitFlags<AccessFs>,
            file_access: BitFlags<AccessFs>,
        ) -> Result<RulesetCreated, RulesetError> {
            for path in paths {
                let Ok(fd) = PathFd::new(path) else { continue };
                let access = if path.is_dir() { dir_access } else { file_access };
                created = created.add_rule(PathBeneath::new(fd, access))?;
            }
            Ok(created)
        }

        let all_handled = AccessFs::from_all(TARGET_ABI);
        let exec_dir = AccessFs::from_read(TARGET_ABI);
        let exec_file = exec_dir & AccessFs::from_file(TARGET_ABI);
        let ro_dir = AccessFs::from_read(TARGET_ABI) & !AccessFs::Execute;
        let ro_file = ro_dir & AccessFs::from_file(TARGET_ABI);
        let rw_dir = all_handled & !AccessFs::Execute;
        let rw_file = rw_dir & AccessFs::from_file(TARGET_ABI);

        let res = (|| -> Result<RulesetStatus, RulesetError> {
            let created = Ruleset::default().handle_access(all_handled)?.create()?;
            let created = add_group(created, &plan.exec_paths, exec_dir, exec_file)?;
            let created = add_group(created, &plan.ro_paths, ro_dir, ro_file)?;
            let created = add_group(created, &plan.rw_paths, rw_dir, rw_file)?;
            Ok(created.restrict_self()?.ruleset)
        })();

        match res {
            Ok(RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced) => Ok(()),
            Ok(RulesetStatus::NotEnforced) if plan.strict => Err(CliError::Config(
                "Linux kernel does not support Landlock LSM (--strict refuses unconfined exec)"
                    .to_owned(),
            )),
            Ok(RulesetStatus::NotEnforced) => {
                eprintln!("warning: kernel lacks Landlock LSM; executing backend without confinement");
                Ok(())
            }
            Err(err) if plan.strict => {
                Err(CliError::Config(format!("Landlock confinement failed (--strict): {err}")))
            }
            Err(err) => {
                eprintln!("warning: Landlock confinement failed ({err}); executing backend fail-open");
                Ok(())
            }
        }
    }
}

fn is_root_path(path: &Path) -> bool {
    path == Path::new("/") || fs::canonicalize(path).ok().is_some_and(|c| c == Path::new("/"))
}

fn push_unique_non_root(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !is_root_path(&path) && !list.contains(&path) {
        list.push(path);
    }
}
