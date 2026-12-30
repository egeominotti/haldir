use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, decode_secret_key, load_secret_key};

use crate::config::SshError;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Loads the OpenSSH host key at `path`, or generates an Ed25519 key and atomically persists it
/// with `0600` permissions on Unix.
pub(crate) fn load_or_generate_host_key(path: &Path) -> Result<PrivateKey, SshError> {
    if path.as_os_str().is_empty() {
        return Err(SshError::HostKey("host_key_path must not be empty".to_owned()));
    }
    load_or_make(path, || random_key(Algorithm::Ed25519))
}

/// The keys that sshd has beside the one at `path`. They lie beside it too.
pub(crate) struct OtherHostKeys {
    path: PathBuf,
    wants_rsa: bool,
    wants_ecdsa: bool,
}

impl OtherHostKeys {
    /// `first` is the type of the key at `path`.
    pub(crate) fn beside(path: &Path, first: &Algorithm) -> Self {
        let is_rsa = matches!(first, Algorithm::Rsa { .. });
        Self { path: path.to_owned(), wants_rsa: !is_rsa, wants_ecdsa: !matches!(first, Algorithm::Ecdsa { .. }) }
    }

    /// Those that are there or made at once: ECDSA, and RSA if it was made at an earlier start. A
    /// server without one of them runs as well, so an error is only logged.
    pub(crate) fn at_once(&self) -> Vec<PrivateKey> {
        let mut keys = Vec::new();
        if self.wants_ecdsa {
            let curve = EcdsaCurve::NistP256;
            let path = self.path_of("ecdsa");
            keys.extend(logged(&path, load_or_make(&path, || random_key(Algorithm::Ecdsa { curve }))));
        }
        let path = self.path_of("rsa");
        if self.wants_rsa && path.exists() {
            keys.extend(logged(&path, load_or_make(&path, random_rsa_key)));
        }
        keys
    }

    /// Whether the RSA key has yet to be made. That takes some tenths of a second, on a slow machine
    /// more, so it must not hold up the start.
    pub(crate) fn lacks_rsa(&self) -> bool {
        self.wants_rsa && !self.path_of("rsa").exists()
    }

    pub(crate) fn make_rsa(&self) -> Option<PrivateKey> {
        let path = self.path_of("rsa");
        logged(&path, load_or_make(&path, random_rsa_key))
    }

    /// `ssh_host_rsa_key` for `ssh_host_ed25519_key`, or `my_key_rsa` for `my_key`.
    fn path_of(&self, kind: &str) -> PathBuf {
        let name = self.path.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
        let name = if name.contains("ed25519") { name.replacen("ed25519", kind, 1) } else { format!("{name}_{kind}") };
        self.path.with_file_name(name)
    }
}

fn logged(path: &Path, key: Result<PrivateKey, SshError>) -> Option<PrivateKey> {
    key.map_err(|err| {
        tracing::warn!(path = %path.display(), error = %err, "SSH runs without this host key; a real server has one more");
    })
    .ok()
}

fn random_key(algorithm: Algorithm) -> Result<PrivateKey, SshError> {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm)
        .map_err(|err| SshError::HostKey(format!("host key generation failed: {err}")))
}

/// 3072 bits, as `ssh-keygen -A` makes it. The RSA code of `russh` would take many times as long.
fn random_rsa_key() -> Result<PrivateKey, SshError> {
    let failed = |err: &dyn std::fmt::Display| SshError::HostKey(format!("RSA key generation failed: {err}"));
    let pair = KeyPair::generate(KeySize::Rsa3072).map_err(|err| failed(&err))?;
    let der: Pkcs8V1Der<'_> = pair.as_der().map_err(|err| failed(&err))?;
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der.as_ref()));
    decode_secret_key(&pem, None).map_err(|err| failed(&err))
}

fn load(path: &Path) -> Result<PrivateKey, SshError> {
    warn_if_permissive_key_file(path);
    load_secret_key(path, None)
        .map_err(|err| SshError::HostKey(format!("failed to load '{}': {err}", path.display())))
}

fn load_or_make(path: &Path, make: impl FnOnce() -> Result<PrivateKey, SshError>) -> Result<PrivateKey, SshError> {
    if path.exists() {
        return load(path);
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

    let key = make()?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| SshError::HostKey(format!("failed to encode OpenSSH host key: {err}")))?;

    let tmp_path = temp_sibling_path(path);
    write_private_key_file(&tmp_path, pem.as_bytes())?;

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        // Handle concurrent first-boot race by reading the winner's persisted key.
        if path.exists() {
            return load(path);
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
