use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, load_secret_key};

use crate::config::SshError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Loads an existing OpenSSH Ed25519 host key from `path`, or generates and atomically
/// persists a new key with `0600` permissions on Unix.
pub(crate) fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey, SshError> {
    if path.as_os_str().is_empty() {
        return Err(SshError::HostKey("host_key_path must not be empty".to_owned()));
    }
    if path.exists() {
        warn_if_permissive_key_file(path);
        return load_secret_key(path, None)
            .map_err(|err| SshError::HostKey(format!("failed to load '{}': {err}", path.display())));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            SshError::HostKey(format!(
                "failed to create host key dir '{}': {err}",
                parent.display()
            ))
        })?;
    }

    let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
        .map_err(|err| SshError::HostKey(format!("Ed25519 keygen failed: {err}")))?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| SshError::HostKey(format!("failed to encode OpenSSH host key: {err}")))?;

    let tmp_path = temp_sibling_path(path);
    write_private_key_file(&tmp_path, pem.as_bytes())?;

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        // Handle concurrent first-boot race by reading the winner's persisted key.
        if path.exists() {
            warn_if_permissive_key_file(path);
            return load_secret_key(path, None).map_err(|load_err| {
                SshError::HostKey(format!("failed to load '{}': {load_err}", path.display()))
            });
        }
        return Err(SshError::HostKey(format!(
            "failed to install host key '{}': {err}",
            path.display()
        )));
    }

    Ok(key)
}

fn temp_sibling_path(target: &Path) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ssh_host_ed25519_key");
    let pid = std::process::id();
    target.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"))
}

fn write_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), SshError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| {
        SshError::HostKey(format!(
            "failed to create temp host key '{}': {err}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        if let Err(err) = file.set_permissions(perms) {
            let _ = fs::remove_file(path);
            return Err(SshError::HostKey(format!(
                "failed to chmod 0600 '{}': {err}",
                path.display()
            )));
        }
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(SshError::HostKey(format!(
            "failed to write temp host key '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn warn_if_permissive_key_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format_args!("{mode:04o}"),
                "SSH host private key file has permissive group/world permissions; recommend chmod 0600"
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_permissive_key_file(_path: &Path) {}
