use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;
use tempfile::TempDir;

use crate::error::CliError;
use crate::update_http::{
    MAX_DOWNLOAD_BYTES, MAX_SUMS_BYTES, build_http_client, check_default_release_platform,
    fetch_bytes, is_older_version, normalize_version, resolve_platform_asset, resolve_release_tag,
    validate_base_url,
};
use crate::update_install::{
    atomic_install_binary, rollback_binary, run_version_smoke, verify_and_extract_tar_gz,
    verify_archive_sha256,
};
use crate::update_systemd::{ServiceRestart, restart_service};

pub const DEFAULT_RELEASE_BASE: &str = "https://github.com/egeominotti/haldir";
const WAY_BACK: &str = "; go back with `haldir update --rollback --restart-systemd`";

/// Linux C library artifact selection for `haldir update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LibcArg {
    Auto,
    Musl,
    Glibc,
}

/// Options controlling `haldir update`.
#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub version: String,
    pub check_only: bool,
    pub rollback: bool,
    pub offline_dir: Option<PathBuf>,
    pub libc: LibcArg,
    pub base_url: Option<String>,
    pub target_bin: Option<PathBuf>,
    pub restart_systemd: bool,
    pub dry_run: bool,
    pub force: bool,
}

/// Structured output emitted by `haldir update`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutput {
    pub action: &'static str,
    pub status: &'static str,
    pub current_version: String,
    pub target_version: String,
    pub update_available: bool,
    pub target_asset: String,
    pub binary_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub systemd_restarted: bool,
    /// Why a restart that was asked for did not happen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd_note: Option<String>,
    pub dry_run: bool,
}

/// Executes `haldir update` (`--check`, `--rollback`, `--offline-dir`, or HTTPS release update).
pub async fn run_update(opts: UpdateOptions) -> Result<UpdateOutput, CliError> {
    let target_bin = match opts.target_bin.as_ref() {
        // A bare name would be looked up in `PATH` when it is run.
        Some(p) => std::path::absolute(p).map_err(|err| CliError::io(p, err))?,
        None => std::env::current_exe().map_err(|err| CliError::io("current_exe", err))?,
    };
    // Not the version of this process: a missing or broken target has to be installed again.
    let current_ver = if target_bin.is_file() {
        run_version_smoke(&target_bin).unwrap_or_else(|_| "unknown".to_owned())
    } else {
        "none".to_owned()
    };
    let current_semver = current_ver.strip_prefix("haldir ").unwrap_or(&current_ver).to_owned();
    let (bin_name, archive_name) = resolve_platform_asset(opts.libc, opts.offline_dir.as_deref())?;

    if opts.rollback {
        let restored = rollback_binary(&target_bin, opts.dry_run)?;
        let service = if !opts.dry_run && opts.restart_systemd {
            restart_service(&target_bin, false, "")?
        } else {
            ServiceRestart::default()
        };
        return Ok(UpdateOutput {
            action: "rollback",
            status: if opts.dry_run { "dry_run" } else { "rolled_back" },
            current_version: current_semver,
            target_version: restored,
            update_available: false,
            target_asset: archive_name,
            binary_path: target_bin.display().to_string(),
            sha256: None,
            systemd_restarted: service.restarted,
            systemd_note: service.note,
            dry_run: opts.dry_run,
        });
    }

    if let Some(offline_dir) = opts.offline_dir.as_deref() {
        return run_offline_update(
            &opts, offline_dir, &target_bin, &current_semver, &bin_name, &archive_name,
        );
    }

    let raw_base = opts
        .base_url
        .clone()
        .or_else(|| std::env::var("HALDIR_DOWNLOAD_BASE").ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE.to_owned());
    let (base_url, allow_http) = validate_base_url(&raw_base)?;
    check_default_release_platform(std::env::consts::OS, &base_url, DEFAULT_RELEASE_BASE)?;
    let normalized_ver = normalize_version(&opts.version)?;
    let client = build_http_client(allow_http)?;
    let tag = resolve_release_tag(&client, &base_url, &normalized_ver, allow_http).await?;
    let target_semver = tag.strip_prefix('v').unwrap_or(&tag).to_owned();
    // A pre-release or a build of the next version is not replaced by the older latest release.
    let update_available = target_semver != current_semver
        && !(normalized_ver == "latest" && is_older_version(&target_semver, &current_semver));

    if opts.check_only || (!update_available && !opts.force) || opts.dry_run {
        let (action, status, dry_run) = if opts.check_only {
            ("check", if update_available { "update_available" } else { "up_to_date" }, true)
        } else if !update_available && !opts.force {
            ("update", "up_to_date", opts.dry_run)
        } else {
            ("update", "dry_run", true)
        };
        // The file is up to date, which says nothing about the process that was started earlier.
        let service = if status == "up_to_date" && !dry_run && opts.restart_systemd {
            restart_service(&target_bin, true, WAY_BACK)?
        } else {
            ServiceRestart::default()
        };
        return Ok(UpdateOutput {
            action,
            status,
            current_version: current_semver,
            target_version: tag,
            update_available,
            target_asset: archive_name,
            binary_path: target_bin.display().to_string(),
            sha256: None,
            systemd_restarted: service.restarted,
            systemd_note: service.note,
            dry_run,
        });
    }

    let tmp = TempDir::new().map_err(|err| CliError::io("tempdir", err))?;
    let archive_url = format!("{base_url}/releases/download/{tag}/{archive_name}");
    let sums_url = format!("{base_url}/releases/download/{tag}/SHA256SUMS");
    let archive_path = tmp.path().join(&archive_name);

    let archive_bytes = fetch_bytes(&client, &archive_url, MAX_DOWNLOAD_BYTES).await?;
    fs::write(&archive_path, &archive_bytes).map_err(|err| CliError::io(&archive_path, err))?;
    let sums_bytes = fetch_bytes(&client, &sums_url, MAX_SUMS_BYTES).await?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| CliError::Config("SHA256SUMS is not valid UTF-8".to_owned()))?;

    let sha256 = verify_archive_sha256(&archive_path, &archive_name, &sums_text)?;
    let staged = verify_and_extract_tar_gz(&archive_path, &bin_name, &tmp.path().join("extract"))?;
    let installed_ver = atomic_install_binary(&staged, &target_bin)?;
    let service = if opts.restart_systemd { restart_service(&target_bin, false, WAY_BACK)? } else { ServiceRestart::default() };

    Ok(UpdateOutput {
        action: "update",
        status: "updated",
        current_version: current_semver,
        target_version: installed_ver,
        update_available,
        target_asset: archive_name,
        binary_path: target_bin.display().to_string(),
        sha256: Some(sha256),
        systemd_restarted: service.restarted,
        systemd_note: service.note,
        dry_run: false,
    })
}

fn run_offline_update(
    opts: &UpdateOptions,
    offline_dir: &Path,
    target_bin: &Path,
    current_semver: &str,
    bin_name: &str,
    archive_name: &str,
) -> Result<UpdateOutput, CliError> {
    let archive_path = offline_dir.join(archive_name);
    let sums_path = offline_dir.join("SHA256SUMS");
    if !archive_path.is_file() {
        return Err(CliError::Config(format!(
            "offline archive not found: `{}`",
            archive_path.display()
        )));
    }
    let sums_text = fs::read_to_string(&sums_path).map_err(|err| CliError::io(&sums_path, err))?;
    let sha256 = verify_archive_sha256(&archive_path, archive_name, &sums_text)?;
    if opts.dry_run || opts.check_only {
        return Ok(UpdateOutput {
            action: "offline_update",
            status: "dry_run",
            current_version: current_semver.to_owned(),
            target_version: "offline".to_owned(),
            update_available: true,
            target_asset: archive_name.to_owned(),
            binary_path: target_bin.display().to_string(),
            sha256: Some(sha256),
            systemd_restarted: false,
            systemd_note: None,
            dry_run: true,
        });
    }
    let tmp = TempDir::new().map_err(|err| CliError::io("tempdir", err))?;
    let staged = verify_and_extract_tar_gz(&archive_path, bin_name, &tmp.path().join("extract"))?;
    let installed_ver = atomic_install_binary(&staged, target_bin)?;
    let service = if opts.restart_systemd { restart_service(target_bin, false, WAY_BACK)? } else { ServiceRestart::default() };
    Ok(UpdateOutput {
        action: "offline_update",
        status: "updated",
        current_version: current_semver.to_owned(),
        target_version: installed_ver,
        update_available: true,
        target_asset: archive_name.to_owned(),
        binary_path: target_bin.display().to_string(),
        sha256: Some(sha256),
        systemd_restarted: service.restarted,
        systemd_note: service.note,
        dry_run: false,
    })
}

/// Formats `haldir update` output for human terminal display.
pub fn format_update_output(out: &UpdateOutput) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "action: {}", out.action);
    let _ = writeln!(s, "status: {}", out.status);
    let _ = writeln!(s, "current_version: {}", out.current_version);
    let _ = writeln!(s, "target_version: {}", out.target_version);
    let _ = writeln!(s, "asset: {}", out.target_asset);
    let _ = writeln!(s, "binary: {}", out.binary_path);
    if let Some(sha) = out.sha256.as_deref() {
        let _ = writeln!(s, "sha256: {sha}");
    }
    if out.systemd_restarted {
        let _ = writeln!(s, "systemd: restarted haldir.service");
    } else if let Some(note) = out.systemd_note.as_deref() {
        let _ = writeln!(s, "systemd: {note}");
    }
    s
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::time::Duration;

    use super::run_version_smoke;

    #[test]
    fn a_binary_that_is_still_open_for_writing_elsewhere_is_waited_for() {
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("haldir");
        let mut file = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o755).open(&path).expect("file");
        file.write_all(b"#!/bin/sh\necho haldir 1.2.3\n").expect("write");
        let writer = std::thread::spawn(move || { std::thread::sleep(Duration::from_millis(200)); drop(file); });
        assert_eq!(run_version_smoke(&path).expect("version"), "haldir 1.2.3");
        writer.join().expect("writer");
    }
}
