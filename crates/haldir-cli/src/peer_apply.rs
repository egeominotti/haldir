use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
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

    fs::create_dir_all(&data_dir).map_err(|err| CliError::io(&data_dir, err))?;
    fs::create_dir_all(&pki_dir).map_err(|err| CliError::io(&pki_dir, err))?;

    let ca_cert_path = pki_dir.join("peer-ca.crt");
    let node_cert_path = pki_dir.join(format!("{}.crt", bundle.node_name));
    let node_key_path = pki_dir.join(format!("{}.key", bundle.node_name));
    let hmac_path = data_dir.join("haldir-peer.key");

    write_atomic_mode(&ca_cert_path, bundle.ca_cert_pem.as_bytes(), 0o644)?;
    write_atomic_mode(&node_cert_path, bundle.node_cert_pem.as_bytes(), 0o644)?;
    write_atomic_mode(&node_key_path, bundle.node_key_pem.as_bytes(), 0o600)?;
    write_atomic_mode(&hmac_path, format!("{}\n", bundle.peer_hmac_key_hex).as_bytes(), 0o600)?;

    let mut ml_dsa_paths = Vec::with_capacity(bundle.peer_ml_dsa_pks.len());
    for entry in &bundle.peer_ml_dsa_pks {
        let raw_pk = STANDARD
            .decode(&entry.pk_b64)
            .map_err(|err| CliError::Config(format!("invalid base64 for {}: {err}", entry.name)))?;
        let pk_path = data_dir.join(format!("peer-{}-mldsa65.pk", entry.name));
        write_atomic_mode(&pk_path, &raw_pk, 0o644)?;
        ml_dsa_paths.push(pk_path.display().to_string());
    }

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
    write_atomic_mode(&opts.config_path, patched.as_bytes(), cfg_mode)?;

    let nft_path = if let Some(nft_out) = &opts.nft_out {
        let nft = render_stealth_nftables(&bundle)?;
        write_atomic_mode(nft_out, nft.as_bytes(), 0o644)?;
        Some(nft_out.display().to_string())
    } else {
        None
    };

    let systemd_dropin_path = if let Some(dropin_out) = &opts.systemd_dropin_out {
        let content = format!(
            "[Service]\nEnvironment=\"HALDIR_PEER_SECRET_FILE={}\"\n",
            hmac_path.display()
        );
        write_atomic_mode(dropin_out, content.as_bytes(), 0o644)?;
        Some(dropin_out.display().to_string())
    } else {
        None
    };

    Ok(PeerApplyOutput {
        node_name: bundle.node_name,
        config_path: opts.config_path.display().to_string(),
        pki_dir: pki_dir.display().to_string(),
        peer_secret_path: hmac_path.display().to_string(),
        peer_urls_count: bundle.peer_urls.len(),
        peer_ml_dsa_keys_count: ml_dsa_paths.len(),
        nft_path,
        systemd_dropin_path,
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

fn upsert_toml_section(doc: &str, section: &str, updates: &[(&str, String)]) -> String {
    let header = format!("[{section}]");
    let lines: Vec<&str> = doc.lines().collect();
    let Some(sec_idx) = lines.iter().position(|l| l.trim() == header) else {
        let mut out = doc.to_owned();
        if !out.ends_with('\n') { out.push('\n'); }
        let _ = writeln!(out, "\n{header}");
        for (k, v) in updates { let _ = writeln!(out, "{k} = {v}"); }
        return out;
    };

    let mut sec_end = lines.len();
    for (idx, line) in lines.iter().enumerate().skip(sec_idx + 1) {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') && !t.starts_with("[[") {
            sec_end = idx;
            break;
        }
    }

    let mut applied = vec![false; updates.len()];
    let mut out_lines: Vec<String> = lines[..=sec_idx].iter().map(|s| (*s).to_owned()).collect();
    let mut i = sec_idx + 1;
    while i < sec_end {
        let trimmed = lines[i].trim();
        let matched = updates.iter().enumerate().find(|(_, (k, _))| matches_toml_key(trimmed, k));
        if let Some((u_idx, (k, v))) = matched {
            if !applied[u_idx] {
                out_lines.push(format!("{k} = {v}"));
                applied[u_idx] = true;
            }
            let mut depth = bracket_delta(lines[i]);
            i += 1;
            while depth > 0 && i < sec_end {
                depth += bracket_delta(lines[i]);
                i += 1;
            }
        } else {
            out_lines.push(lines[i].to_owned());
            i += 1;
        }
    }

    let mut trailing_blanks = Vec::new();
    while out_lines.last().is_some_and(|l| l.trim().is_empty()) && out_lines.len() > sec_idx + 1 {
        if let Some(blank) = out_lines.pop() { trailing_blanks.push(blank); }
    }
    for (idx, (k, v)) in updates.iter().enumerate() {
        if !applied[idx] { out_lines.push(format!("{k} = {v}")); }
    }
    out_lines.extend(trailing_blanks);
    out_lines.extend(lines[sec_end..].iter().map(|s| (*s).to_owned()));
    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

fn matches_toml_key(trimmed: &str, key: &str) -> bool {
    trimmed.strip_prefix(key).is_some_and(|rest| {
        let r = rest.trim_start();
        r.starts_with('=')
    })
}

fn bracket_delta(line: &str) -> i32 {
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for ch in line.chars() {
        if in_str {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_str = false; }
            continue;
        }
        match ch {
            '#' => break,
            '"' => in_str = true,
            '[' => depth += 1,
            ']' => depth -= 1,
            _ => {}
        }
    }
    depth
}

fn toml_str(val: &str) -> Result<String, CliError> { Ok(serde_json::to_string(val)?) }
fn toml_str_array(vals: &[String]) -> Result<String, CliError> { Ok(serde_json::to_string(vals)?) }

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

fn write_atomic_mode(target: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    let orig_meta = match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::Config(format!("refusing to write through symlink `{}`", target.display())));
        }
        Ok(meta) => Some(meta),
        Err(_) => None,
    };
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
