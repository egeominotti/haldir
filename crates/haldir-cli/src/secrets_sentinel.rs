use std::fs;
use std::path::Path;

use haldir_core::HaldirConfig;

use crate::error::CliError;

/// Default fallback filename for the shared `haldir-sentinel` BLAKE3 verdict MAC key.
pub const SENTINEL_KEY_FILENAME: &str = "haldir-sentinel.key";
pub(crate) const MIN_SENTINEL_SECRET_BYTES: usize = 16;

/// Resolves the shared `haldir-sentinel` BLAKE3 verdict MAC secret fail-closed
/// exclusively when `cfg.sentinel.enabled == true`.
pub(crate) fn load_sentinel_secret(
    cfg: &HaldirConfig,
    data_dir: &Path,
) -> Result<Option<Vec<u8>>, CliError> {
    if !cfg.sentinel.enabled {
        return Ok(None);
    }
    let mut sentinel_secret = crate::secrets::read_env_or_file(&cfg.sentinel.secret_env)?
        .map(String::into_bytes);
    let fallback = data_dir.join(SENTINEL_KEY_FILENAME);
    if sentinel_secret.is_none() && fallback.exists() {
        warn_if_permissive_key_file(&fallback);
        let raw = fs::read_to_string(&fallback).map_err(|err| CliError::io(&fallback, err))?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            sentinel_secret = Some(trimmed.as_bytes().to_vec());
        }
    }
    let Some(secret) = sentinel_secret else {
        return Err(CliError::Secret(format!(
            "sentinel.enabled = true requires a readable `{0}`, `{0}_FILE`, or `{1}`",
            cfg.sentinel.secret_env,
            fallback.display()
        )));
    };
    if secret.len() < MIN_SENTINEL_SECRET_BYTES {
        return Err(CliError::Secret(format!(
            "sentinel secret must contain at least {MIN_SENTINEL_SECRET_BYTES} non-whitespace bytes"
        )));
    }
    Ok(Some(secret))
}

#[cfg(unix)]
pub(crate) fn warn_if_permissive_key_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path)
        && (meta.permissions().mode() & 0o077) != 0
    {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{:04o}", meta.permissions().mode() & 0o777),
            "private key or secret file has permissive group/world permissions; recommend chmod 0600"
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn warn_if_permissive_key_file(_path: &Path) {}
