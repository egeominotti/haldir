use std::fs;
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
use crate::peer_files::{
    Owner, StagedFile, create_public_dir, database_owner, existing_file_mode, existing_target, stage_file,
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
/// Everything that can be refused is checked before the first write, and no file is replaced until all
/// of them are written, so that a failure leaves an enrolled node with the keys and certificates its
/// peers know. The private keys are given to the user of the daemon.
pub fn run_peer_apply(opts: &PeerApplyOptions) -> Result<PeerApplyOutput, CliError> {
    let bundle = load_bundle(opts)?;
    let orig_toml = fs::read_to_string(&opts.config_path)
        .map_err(|err| CliError::io(&opts.config_path, err))?;
    let existing_cfg = HaldirConfig::from_toml(&orig_toml)
        .map_err(|err| CliError::Config(format!("existing config invalid: {err}")))?;

    let db_path = resolve_sqlite_path_for_config(&opts.config_path, &existing_cfg);
    // Written into the configuration, which the daemon reads from another working directory.
    let absolute = |path: &Path| std::path::absolute(path).map_err(|err| CliError::io(path, err));
    let data_dir = absolute(&db_path)?.parent().unwrap_or_else(|| Path::new("/")).to_path_buf();
    let pki_dir = match opts.pki_dir.as_deref() {
        Some(dir) => absolute(dir)?,
        None => absolute(&opts.config_path)?.with_file_name("peer-pki"),
    };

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

    let service = database_owner(&db_path);
    let mut files: Vec<(&Path, &[u8], u32, Option<Owner>)> = vec![
        (&ca_cert_path, bundle.ca_cert_pem.as_bytes(), 0o644, None),
        (&node_cert_path, bundle.node_cert_pem.as_bytes(), 0o644, None),
        (&node_key_path, bundle.node_key_pem.as_bytes(), 0o600, service),
        (&hmac_path, hmac_text.as_bytes(), 0o600, service),
    ];
    files.extend(ml_dsa_keys.iter().map(|(path, pk)| (path.as_path(), pk.as_slice(), 0o644, None)));
    // The configuration comes after everything it refers to.
    files.push((&opts.config_path, patched.as_bytes(), cfg_mode, None));
    files.extend(opts.nft_out.as_deref().map(|out| (out, nft_text.as_bytes(), 0o644, None)));
    files.extend(opts.systemd_dropin_out.as_deref().map(|out| (out, dropin_text.as_bytes(), 0o644, None)));
    for (target, ..) in &files {
        existing_target(target)?;
    }
    create_public_dir(&pki_dir)?;
    let staged = files
        .into_iter()
        .map(|(target, bytes, mode, owner)| stage_file(target, bytes, mode, owner))
        .collect::<Result<Vec<_>, _>>()?;
    staged.into_iter().try_for_each(StagedFile::commit)?;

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
