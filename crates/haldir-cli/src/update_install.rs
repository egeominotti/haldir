use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};
use tempfile::TempPath;

use crate::error::CliError;
use crate::secrets::encode_hex_lower;

/// Verifies `archive_path` against `SHA256SUMS` and returns the lowercase hex SHA-256 digest.
pub(crate) fn verify_archive_sha256(
    archive_path: &Path,
    archive_name: &str,
    sums_text: &str,
) -> Result<String, CliError> {
    let expected = find_expected_sha256(sums_text, archive_name).ok_or_else(|| {
        CliError::Config(format!("SHA256SUMS has no valid entry for `{archive_name}`"))
    })?;
    let actual = compute_file_sha256(archive_path)?;
    if actual != expected {
        return Err(CliError::Config(format!(
            "SHA-256 mismatch for `{archive_name}` (expected {expected}, got {actual})"
        )));
    }
    Ok(actual)
}

pub(crate) fn find_expected_sha256(sums_text: &str, archive_name: &str) -> Option<String> {
    for raw_line in sums_text.lines() {
        let mut parts = raw_line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file_col) = parts.next() else { continue };
        let normalized_file = file_col.strip_prefix('*').unwrap_or(file_col);
        if normalized_file == archive_name {
            let lower = hash.to_ascii_lowercase();
            if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(lower);
            }
            return None;
        }
    }
    None
}

fn compute_file_sha256(path: &Path) -> Result<String, CliError> {
    let mut file = File::open(path).map_err(|err| CliError::io(path, err))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|err| CliError::io(path, err))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex_lower(&hasher.finalize()))
}

/// Validates that `archive_path` contains exactly one flat regular file matching `bin_name`
/// or `haldir` (zero absolute paths, zero `..`, zero nested dirs, zero symlinks), then extracts it.
pub(crate) fn verify_and_extract_tar_gz(
    archive_path: &Path,
    bin_name: &str,
    extract_dir: &Path,
) -> Result<PathBuf, CliError> {
    let list_out = Command::new("tar")
        .args(["-tzf"])
        .arg(archive_path)
        .output()
        .map_err(|err| CliError::io(archive_path, err))?;
    if !list_out.status.success() {
        return Err(CliError::Config(format!(
            "failed to list archive `{}`",
            archive_path.display()
        )));
    }
    let verbose_out = Command::new("tar")
        .args(["-tvzf"])
        .arg(archive_path)
        .output()
        .map_err(|err| CliError::io(archive_path, err))?;
    if !verbose_out.status.success() {
        return Err(CliError::Config(format!(
            "failed to inspect archive `{}`",
            archive_path.display()
        )));
    }

    let list_text = String::from_utf8_lossy(&list_out.stdout);
    let entries: Vec<&str> = list_text.lines().filter(|l| !l.is_empty()).collect();
    if entries.len() != 1 {
        return Err(CliError::Config(format!(
            "refusing archive: expected exactly 1 entry (`{bin_name}` or `haldir`), found {}",
            entries.len()
        )));
    }
    let entry = entries[0];
    if entry.starts_with('/') || entry.contains("..") || entry.contains('/') {
        return Err(CliError::Config(format!(
            "refusing archive containing unsafe path `{entry}`"
        )));
    }
    if entry != bin_name && entry != "haldir" {
        return Err(CliError::Config(format!(
            "refusing archive containing unexpected entry `{entry}`"
        )));
    }

    let verbose_text = String::from_utf8_lossy(&verbose_out.stdout);
    for line in verbose_text.lines().filter(|l| !l.is_empty()) {
        if !line.starts_with('-') {
            return Err(CliError::Config(
                "refusing archive containing non-regular file entry".to_owned(),
            ));
        }
    }

    fs::create_dir_all(extract_dir).map_err(|err| CliError::io(extract_dir, err))?;
    let extract_out = Command::new("tar")
        .args(["-xzf"])
        .arg(archive_path)
        .arg("-C")
        .arg(extract_dir)
        .output()
        .map_err(|err| CliError::io(archive_path, err))?;
    if !extract_out.status.success() {
        return Err(CliError::Config(format!(
            "failed to extract archive `{}`",
            archive_path.display()
        )));
    }
    let extracted = extract_dir.join(entry);
    let meta = fs::symlink_metadata(&extracted).map_err(|err| CliError::io(&extracted, err))?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "extracted entry `{}` is not a regular file",
            extracted.display()
        )));
    }
    Ok(extracted)
}

/// Atomically installs `staged_bin` over `target_bin` with pre/post `--version` smoke checks
/// and automatic `.prev` backup + rollback on failure.
pub(crate) fn atomic_install_binary(
    staged_bin: &Path,
    target_bin: &Path,
) -> Result<String, CliError> {
    let parent = target_bin.parent().ok_or_else(|| {
        CliError::Config(format!("target binary `{}` has no parent directory", target_bin.display()))
    })?;
    fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;

    let new_bin = copy_beside(staged_bin, target_bin)?;
    run_version_smoke(&new_bin).map_err(|err| {
        CliError::Config(format!("pre-install smoke check failed for staged binary: {err}"))
    })?;

    let prev_path = prev_binary_path(target_bin);
    let had_prev = if target_bin.is_file() {
        // A target that does not run must not replace the copy `--rollback` needs, nor may the file
        // that is about to be installed: a repeated update would leave nothing to go back to.
        let worth_keeping = || -> Result<bool, CliError> {
            Ok(run_version_smoke(target_bin).is_ok()
                && compute_file_sha256(target_bin)? != compute_file_sha256(staged_bin)?)
        };
        if !prev_path.is_file() || worth_keeping()? {
            move_into_place(copy_beside(target_bin, &prev_path)?, &prev_path)?;
        }
        true
    } else {
        false
    };

    move_into_place(new_bin, target_bin)?;

    match run_version_smoke(target_bin) {
        Ok(ver) => Ok(ver),
        Err(err) => {
            if had_prev && prev_path.is_file() {
                let _ = fs::rename(&prev_path, target_bin);
            } else {
                let _ = fs::remove_file(target_bin);
            }
            Err(CliError::Config(format!(
                "post-install smoke check failed (rolled back): {err}"
            )))
        }
    }
}

/// Atomically restores `<target_bin>.prev` over `target_bin` after smoke-testing it.
pub(crate) fn rollback_binary(target_bin: &Path, dry_run: bool) -> Result<String, CliError> {
    let prev_path = prev_binary_path(target_bin);
    if !prev_path.is_file() {
        return Err(CliError::Config(format!(
            "rollback failed: previous binary not found at `{}`",
            prev_path.display()
        )));
    }
    let prev_ver = run_version_smoke(&prev_path).map_err(|err| {
        CliError::Config(format!(
            "rollback failed: `{}` failed --version smoke check ({err}); active binary untouched",
            prev_path.display()
        ))
    })?;
    if dry_run {
        return Ok(prev_ver);
    }
    move_into_place(copy_beside(&prev_path, target_bin)?, target_bin)?;
    run_version_smoke(target_bin)
}

/// Copies `source` to a new executable file in the directory of `target`. The data is on disk before
/// the file gets its name, or a power loss could leave an empty file under it. On every error, and
/// when it is not moved into place, the copy is removed.
fn copy_beside(source: &Path, target: &Path) -> Result<TempPath, CliError> {
    let mut from = File::open(source).map_err(|err| CliError::io(source, err))?;
    let dir = parent_dir(target);
    let mut copy = tempfile::Builder::new()
        .prefix(".haldir.update.")
        .tempfile_in(dir)
        .map_err(|err| CliError::io(dir, err))?;
    io::copy(&mut from, copy.as_file_mut()).map_err(|err| CliError::io(copy.path(), err))?;
    set_exec_mode(copy.path())?;
    copy.as_file().sync_all().map_err(|err| CliError::io(copy.path(), err))?;
    // Closed here: a file that is open for writing cannot be executed.
    Ok(copy.into_temp_path())
}

/// Replaces `target` in one step. An interruption leaves the old file or the new one.
fn move_into_place(copy: TempPath, target: &Path) -> Result<(), CliError> {
    copy.persist(target).map_err(|err| CliError::io(target, err.error))?;
    if let Ok(dir) = File::open(parent_dir(target)) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

pub(crate) fn prev_binary_path(target_bin: &Path) -> PathBuf {
    let mut os = target_bin.as_os_str().to_os_string();
    os.push(".prev");
    PathBuf::from(os)
}

pub(crate) fn run_version_smoke(bin: &Path) -> Result<String, CliError> {
    let mut tries = 0;
    let out = loop {
        match Command::new(bin).arg("--version").output() {
            // Written a moment ago: a process that another thread starts holds the file open until it
            // runs its own program.
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => break result.map_err(|err| CliError::io(bin, err))?,
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Config(format!(
            "`{} --version` exited with {} ({stderr})",
            bin.display(),
            out.status
        )));
    }
    let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if ver.is_empty() {
        return Err(CliError::Config(format!(
            "`{} --version` produced empty output",
            bin.display()
        )));
    }
    Ok(ver)
}

fn set_exec_mode(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|err| CliError::io(path, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
