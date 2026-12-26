use std::fs::{self, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use haldir_core::HaldirConfig;
use serde::Serialize;

use crate::error::CliError;
use crate::ops_cmd::resolve_sqlite_path_for_config;
use crate::peer_bundle::{
    PeerEnrollBundle, decode_enroll_token, render_stealth_nftables, validate_enroll_bundle,
};
use crate::peer_toml_patch::{toml_str, toml_str_array, upsert_toml_section};

/// Options for `haldir peer apply`.
#[derive(Debug, Clone)]
pub struct PeerApplyOptions {
    pub bundle_path: Option<PathBuf>,
    pub token: Option<String>,
    pub config_path: PathBuf,
    pub pki_dir: Option<PathBuf>,
    pub nft_out: Option<PathBuf>,
    pub systemd_dropin_out: Option<PathBuf>,
}

/// Secret-free summary returned by [`run_peer_apply`].
#[derive(Debug, Clone, Serialize)]
pub struct PeerApplyOutput {
    pub node_name: String,
    pub config_path: String,
    pub pki_dir: String,
    pub peer_secret_path: String,
    pub peer_urls_count: usize,
    pub peer_ml_dsa_keys_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nft_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd_dropin_path: Option<String>,
}

/// Applies a [`PeerEnrollBundle`] (from file or `haldir-mesh-v1:` token) to a Haldir node:
/// writes `0600` private keys & `0644` public certs/ML-DSA keys, atomically patches `haldir.toml`
/// (validating with `HaldirConfig::from_toml` before swap), and optionally emits isolated
/// `nftables` stealth rules and systemd `30-peer.conf` drop-in.
///
/// Everything that can be refused is checked before the first write, so that a refused bundle
/// leaves an enrolled node with the keys and certificates its peers know.
pub fn run_peer_apply(opts: &PeerApplyOptions) -> Result<PeerApplyOutput, CliError> {
    let bundle = load_bundle(opts)?;
    let orig_toml = fs::read_to_string(&opts.config_path)
        .map_err(|err| CliError::io(&opts.config_path, err))?;
    let existing_cfg = HaldirConfig::from_toml(&orig_toml)
        .map_err(|err| CliError::Config(format!("existing config invalid: {err}")))?;

    let db_path = resolve_sqlite_path_for_config(&opts.config_path, &existing_cfg);
    let data_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let pki_dir = opts.pki_dir.clone().unwrap_or_else(|| {
        opts.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("peer-pki")
    });

    let ca_cert_path = pki_dir.join("peer-ca.crt");
    let node_cert_path = pki_dir.join(format!("{}.crt", bundle.node_name));
    let node_key_path = pki_dir.join(format!("{}.key", bundle.node_name));
    let hmac_path = data_dir.join("haldir-peer.key");

    let mut ml_dsa_keys = Vec::with_capacity(bundle.peer_ml_dsa_pks.len());
    for entry in &bundle.peer_ml_dsa_pks {
        let raw_pk = STANDARD
            .decode(&entry.pk_b64)
            .map_err(|err| CliError::Config(format!("invalid base64 for {}: {err}", entry.name)))?;
        let pk_path = data_dir.join(format!("peer-{}-mldsa65.pk", entry.name));
        ml_dsa_keys.push((pk_path, raw_pk));
    }
    let ml_dsa_paths: Vec<String> = ml_dsa_keys.iter().map(|(path, _)| path.display().to_string()).collect();

    let http_updates = vec![
        ("peer_listen_addr", toml_str(&bundle.listen_addr)?),
        ("peer_allowed_cidrs", toml_str_array(&bundle.peer_allowed_cidrs)?),
        ("peer_tls_cert_path", toml_str(&node_cert_path.display().to_string())?),
        ("peer_tls_key_path", toml_str(&node_key_path.display().to_string())?),
        ("peer_tls_client_ca_path", toml_str(&ca_cert_path.display().to_string())?),
        ("peer_ml_dsa_verify_keys", toml_str_array(&ml_dsa_paths)?),
    ];
    let enforce_updates = vec![
        ("peer_urls", toml_str_array(&bundle.peer_urls)?),
        ("peer_secret_env", toml_str("HALDIR_PEER_SECRET")?),
        ("peer_ca_cert_path", toml_str(&ca_cert_path.display().to_string())?),
        ("peer_client_cert_path", toml_str(&node_cert_path.display().to_string())?),
        ("peer_client_key_path", toml_str(&node_key_path.display().to_string())?),
    ];

    let patched = upsert_toml_section(&orig_toml, "http", &http_updates);
    let patched = upsert_toml_section(&patched, "enforce", &enforce_updates);
    let _ = HaldirConfig::from_toml(&patched)
        .map_err(|err| CliError::Config(format!("patched config failed validation: {err}")))?;

    let cfg_mode = existing_file_mode(&opts.config_path).unwrap_or(0o640);
    let hmac_text = format!("{}\n", bundle.peer_hmac_key_hex);
    let nft_text = render_stealth_nftables(&bundle)?;
    let dropin_text =
        format!("[Service]\nEnvironment=\"HALDIR_PEER_SECRET_FILE={}\"\n", hmac_path.display());

    let mut files: Vec<(&Path, &[u8], u32)> = vec![
        (&ca_cert_path, bundle.ca_cert_pem.as_bytes(), 0o644),
        (&node_cert_path, bundle.node_cert_pem.as_bytes(), 0o644),
        (&node_key_path, bundle.node_key_pem.as_bytes(), 0o600),
        (&hmac_path, hmac_text.as_bytes(), 0o600),
    ];
    files.extend(ml_dsa_keys.iter().map(|(path, pk)| (path.as_path(), pk.as_slice(), 0o644)));
    // The configuration comes after everything it refers to.
    files.push((&opts.config_path, patched.as_bytes(), cfg_mode));
    files.extend(opts.nft_out.as_deref().map(|out| (out, nft_text.as_bytes(), 0o644)));
    files.extend(opts.systemd_dropin_out.as_deref().map(|out| (out, dropin_text.as_bytes(), 0o644)));
    for (target, ..) in &files {
        existing_target(target)?;
    }
    for (target, bytes, mode) in files {
        write_atomic_mode(target, bytes, mode)?;
    }

    Ok(PeerApplyOutput {
        node_name: bundle.node_name,
        config_path: opts.config_path.display().to_string(),
        pki_dir: pki_dir.display().to_string(),
        peer_secret_path: hmac_path.display().to_string(),
        peer_urls_count: bundle.peer_urls.len(),
        peer_ml_dsa_keys_count: ml_dsa_paths.len(),
        nft_path: opts.nft_out.as_ref().map(|path| path.display().to_string()),
        systemd_dropin_path: opts.systemd_dropin_out.as_ref().map(|path| path.display().to_string()),
    })
}

fn load_bundle(opts: &PeerApplyOptions) -> Result<PeerEnrollBundle, CliError> {
    match (&opts.bundle_path, &opts.token) {
        (Some(_), Some(_)) => Err(CliError::Config("pass either --bundle or --token, not both".to_owned())),
        (None, None) => Err(CliError::Config("either --bundle <file> or --token <token> is required".to_owned())),
        (Some(path), None) => {
            let text = fs::read_to_string(path).map_err(|err| CliError::io(path, err))?;
            if text.trim_start().starts_with(crate::peer_bundle::MESH_TOKEN_PREFIX) {
                decode_enroll_token(&text)
            } else {
                let bundle: PeerEnrollBundle = serde_json::from_str(&text)?;
                validate_enroll_bundle(&bundle)?;
                Ok(bundle)
            }
        }
        (None, Some(tok)) => decode_enroll_token(tok),
    }
}

fn existing_file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Metadata of the file that a write to `target` replaces, refusing what a file cannot replace: a
/// symlink, a directory, or a path that leads through something else than directories.
fn existing_target(target: &Path) -> Result<Option<Metadata>, CliError> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(CliError::Config(format!("refusing to write through symlink `{}`", target.display())))
        }
        Ok(meta) if meta.is_dir() => {
            Err(CliError::Config(format!("cannot write `{}`: it is a directory", target.display())))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CliError::io(target, err)),
    }
}

fn write_atomic_mode(target: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    let orig_meta = existing_target(target)?;
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
    }
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("haldir-peer");
    let tmp = target.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(mode); }
    let mut f = opts.open(&tmp).map_err(|err| CliError::io(&tmp, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
        let _ = f.set_permissions(fs::Permissions::from_mode(mode));
        if let Some(m) = &orig_meta { let _ = chown(&tmp, Some(m.uid()), Some(m.gid())); }
    }
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(CliError::io(&tmp, err));
    }
    drop(f);
    fs::rename(&tmp, target).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        CliError::io(target, err)
    })
}
