use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use haldir_core::{HaldirConfig, KeyRing};
use haldir_enforce::PqSigningKeyPair;

use crate::error::CliError;
use crate::secrets_sentinel::{load_sentinel_secret, warn_if_permissive_key_file};

pub use crate::secrets_sentinel::SENTINEL_KEY_FILENAME;

pub const NODE_KEY_FILENAME: &str = "haldir-node.key";
pub const PEER_KEY_FILENAME: &str = "haldir-peer.key";
pub const ML_DSA_PK_FILENAME: &str = "haldir-mldsa65.pk";
pub const ML_DSA_SK_FILENAME: &str = "haldir-mldsa65.sk";
pub const ENV_ML_DSA_PK_FILE: &str = "HALDIR_ML_DSA_PK_FILE";
pub const ENV_ML_DSA_SK_FILE: &str = "HALDIR_ML_DSA_SK_FILE";

/// Loaded cryptographic material held in memory with redacted `Debug` output.
#[derive(Clone)]
pub struct LoadedSecrets {
    pub(crate) keyring: KeyRing,
    pub(crate) node_secret: [u8; 32],
    pub(crate) ingest_secret: Option<Vec<u8>>,
    pub(crate) webhook_secret: Option<Vec<u8>>,
    pub(crate) peer_secret: Option<Vec<u8>>,
    pub(crate) sentinel_secret: Option<Vec<u8>>,
    pub(crate) blocklist_feed_token: Option<Vec<u8>>,
    pub(crate) ml_dsa_keypair: Option<Arc<PqSigningKeyPair>>,
}

impl fmt::Debug for LoadedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedSecrets")
            .field("keyring", &self.keyring)
            .field("node_secret", &"<redacted>")
            .field("ingest_secret", &self.ingest_secret.as_ref().map(|_| "<redacted>"))
            .field("webhook_secret", &self.webhook_secret.as_ref().map(|_| "<redacted>"))
            .field("peer_secret", &self.peer_secret.as_ref().map(|_| "<redacted>"))
            .field("sentinel_secret", &self.sentinel_secret.as_ref().map(|_| "<redacted>"))
            .field("blocklist_feed_token", &self.blocklist_feed_token.as_ref().map(|_| "<redacted>"))
            .field("ml_dsa_keypair", &self.ml_dsa_keypair)
            .finish()
    }
}

impl LoadedSecrets {
    /// Constructs a [`LoadedSecrets`] bundle directly from caller-supplied key material.
    pub fn from_parts(
        keyring: KeyRing, node_secret: [u8; 32], ingest_secret: Option<Vec<u8>>,
        webhook_secret: Option<Vec<u8>>, ml_dsa_keypair: Option<Arc<PqSigningKeyPair>>,
    ) -> Self {
        Self { keyring, node_secret, ingest_secret, webhook_secret, peer_secret: None, sentinel_secret: None, blocklist_feed_token: None, ml_dsa_keypair }
    }

    pub fn with_peer_secret(mut self, peer_secret: Option<Vec<u8>>) -> Self { self.peer_secret = peer_secret; self }
    pub fn with_sentinel_secret(mut self, sentinel_secret: Option<Vec<u8>>) -> Self { self.sentinel_secret = sentinel_secret; self }
    pub fn with_blocklist_feed_token(mut self, token: Option<Vec<u8>>) -> Self { self.blocklist_feed_token = token; self }
}

/// Resolves the active canary keyring and node secret from `*_env`, `*_FILE`, or `<data_dir>/haldir-node.key`.
pub fn load_keyring_for_config(cfg: &HaldirConfig) -> Result<(KeyRing, [u8; 32]), CliError> {
    let data_dir = sqlite_data_dir(&cfg.storage.sqlite_path);
    let raw_secret = read_env_or_file(&cfg.canary.secret_env)?;
    let node_secret = match raw_secret {
        Some(raw) => decode_32_byte_secret(&raw),
        None => {
            let key_path = data_dir.join(NODE_KEY_FILENAME);
            if key_path.exists() {
                warn_if_permissive_key_file(&key_path);
                let raw = fs::read_to_string(&key_path).map_err(|err| CliError::io(&key_path, err))?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(CliError::Secret(format!("key file `{}` is empty", key_path.display())));
                }
                decode_32_byte_secret(trimmed)
            } else {
                return Err(CliError::Secret(format!(
                    "missing canary secret: set `{0}` (or `{0}_FILE`), or run `haldir init` to generate `{1}`",
                    cfg.canary.secret_env,
                    key_path.display()
                )));
            }
        }
    };

    let previous = match cfg.canary.previous_secrets_env.as_deref() {
        Some(env_name) => match read_env_or_file(env_name)? {
            Some(raw) => parse_previous_secrets(&raw)?,
            None => Vec::new(),
        },
        None => Vec::new(),
    };

    let keyring = KeyRing::new(cfg.canary.active_key_version, node_secret, previous);
    Ok((keyring, node_secret))
}

/// Resolves all runtime secrets without ever logging or exposing raw secret values.
pub fn load_secrets_for_config(cfg: &HaldirConfig) -> Result<LoadedSecrets, CliError> {
    let (keyring, node_secret) = load_keyring_for_config(cfg)?;
    let data_dir = sqlite_data_dir(&cfg.storage.sqlite_path);

    let ingest_secret = read_env_or_file(&cfg.canary.ingest_secret_env)?
        .map(|s| s.into_bytes());

    let webhook_secret = match cfg.enforce.webhook_secret_env.as_deref() {
        Some(var_name) => read_env_or_file(var_name)?.map(|s| s.into_bytes()),
        None => None,
    };
    let mut peer_secret = match cfg.enforce.peer_secret_env.as_deref() {
        Some(var_name) => read_env_or_file(var_name)?.map(|s| s.into_bytes()),
        None => None,
    };
    if peer_secret.is_none() && (!cfg.enforce.peer_urls.is_empty() || cfg.http.peer_listen_addr.is_some()) {
        let fallback = data_dir.join(PEER_KEY_FILENAME);
        if fallback.exists() {
            warn_if_permissive_key_file(&fallback);
            let raw = fs::read_to_string(&fallback).map_err(|err| CliError::io(&fallback, err))?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() { peer_secret = Some(trimmed.as_bytes().to_vec()); }
        }
    }
    if cfg.enforce.webhook_url.is_some() && webhook_secret.is_none() {
        return Err(CliError::Secret("enforce.webhook_url is configured without a readable enforce.webhook_secret_env (or *_FILE)".to_owned()));
    }
    if (!cfg.enforce.peer_urls.is_empty() || cfg.http.peer_listen_addr.is_some()) && peer_secret.is_none() {
        return Err(CliError::Secret("peer federation is configured without a readable enforce.peer_secret_env, *_FILE, or <data_dir>/haldir-peer.key".to_owned()));
    }
    let blocklist_feed_token = match cfg.http.blocklist_feed_token_env.as_deref() {
        Some(var_name) => match read_env_or_file(var_name)? {
            Some(tok) => Some(tok.into_bytes()),
            None => return Err(CliError::Secret(format!("http.blocklist_feed_token_env `{var_name}` (or `{var_name}_FILE`) is not set"))),
        },
        None => None,
    };
    let ml_dsa_keypair = load_ml_dsa_keypair(&data_dir)?;
    let sentinel_secret = load_sentinel_secret(cfg, &data_dir)?;
    Ok(LoadedSecrets::from_parts(keyring, node_secret, ingest_secret, webhook_secret, ml_dsa_keypair)
        .with_peer_secret(peer_secret)
        .with_sentinel_secret(sentinel_secret)
        .with_blocklist_feed_token(blocklist_feed_token))
}

pub(crate) fn sqlite_data_dir(sqlite_path: &str) -> PathBuf {
    let path = Path::new(sqlite_path);
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn decode_hex_exact<const N: usize>(input: &str) -> Option<[u8; N]> {
    let trimmed = input.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(idx * 2)?)?;
        let lo = hex_nibble(*bytes.get(idx * 2 + 1)?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_32_byte_secret(raw: &str) -> [u8; 32] {
    let trimmed = raw.trim();
    if let Some(hex_bytes) = decode_hex_exact::<32>(trimmed) {
        return hex_bytes;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(trimmed.as_bytes())
            && let Ok(exact) = <[u8; 32]>::try_from(decoded.as_slice())
        {
            return exact;
        }
    }
    blake3::derive_key("haldir-secret-32-v1", trimmed.as_bytes())
}

fn parse_previous_secrets(raw: &str) -> Result<Vec<(u8, [u8; 32])>, CliError> {
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((ver_str, secret_str)) = trimmed.split_once(':') else {
            return Err(CliError::Secret(
                "previous_secrets_env entries must use `version:secret` format".to_owned(),
            ));
        };
        let version: u8 = ver_str.trim().parse().map_err(|_| {
            CliError::Secret("invalid key version in previous_secrets_env".to_owned())
        })?;
        if secret_str.trim().is_empty() {
            return Err(CliError::Secret(
                "empty secret value in previous_secrets_env".to_owned(),
            ));
        }
        out.push((version, decode_32_byte_secret(secret_str)));
    }
    Ok(out)
}

pub(crate) fn read_env_or_file(var_name: &str) -> Result<Option<String>, CliError> {
    let name = var_name.trim();
    if name.is_empty() {
        return Err(CliError::Secret("secret environment variable name must not be empty".to_owned()));
    }
    if let Ok(val) = env::var(name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
        }
        return Err(CliError::Secret(format!("environment variable `{name}` is set but empty")));
    }

    let file_var = format!("{name}_FILE");
    if let Ok(path_str) = env::var(&file_var) {
        let trimmed_path = path_str.trim();
        if trimmed_path.is_empty() {
            return Err(CliError::Secret(format!("environment variable `{file_var}` is empty")));
        }
        let path = Path::new(trimmed_path);
        warn_if_permissive_key_file(path);
        let content = fs::read_to_string(path).map_err(|err| CliError::io(path, err))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(CliError::Secret(format!("secret file `{}` is empty", path.display())));
        }
        return Ok(Some(trimmed.to_owned()));
    }

    Ok(None)
}

fn load_ml_dsa_keypair(data_dir: &Path) -> Result<Option<Arc<PqSigningKeyPair>>, CliError> {
    let pk_env = env::var(ENV_ML_DSA_PK_FILE).ok();
    let sk_env = env::var(ENV_ML_DSA_SK_FILE).ok();
    let (pk_path, sk_path) = match (pk_env, sk_env) {
        (Some(pk), Some(sk)) => (PathBuf::from(pk.trim()), PathBuf::from(sk.trim())),
        (None, None) => {
            let pk = data_dir.join(ML_DSA_PK_FILENAME);
            let sk = data_dir.join(ML_DSA_SK_FILENAME);
            match (pk.exists(), sk.exists()) {
                (true, true) => (pk, sk),
                (false, false) => return Ok(None),
                (true, false) => {
                    return Err(CliError::Secret(format!(
                        "incomplete ML-DSA-65 keypair: found `{}` but missing `{}`", pk.display(), sk.display()
                    )));
                }
                (false, true) => {
                    return Err(CliError::Secret(format!(
                        "incomplete ML-DSA-65 keypair: found `{}` but missing `{}`", sk.display(), pk.display()
                    )));
                }
            }
        }
        _ => {
            return Err(CliError::Secret(format!(
                "both `{ENV_ML_DSA_PK_FILE}` and `{ENV_ML_DSA_SK_FILE}` must be set together"
            )));
        }
    };

    warn_if_permissive_key_file(&sk_path);
    let pk_bytes = fs::read(&pk_path).map_err(|err| CliError::io(&pk_path, err))?;
    let sk_bytes = fs::read(&sk_path).map_err(|err| CliError::io(&sk_path, err))?;
    let kp = PqSigningKeyPair::from_bytes(&pk_bytes, &sk_bytes)?;
    Ok(Some(Arc::new(kp)))
}
