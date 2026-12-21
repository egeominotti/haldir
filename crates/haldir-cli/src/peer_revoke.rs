use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use haldir_core::{HaldirConfig, normalize_cert_serial_hex};
use haldir_http::inspect_pem_cert_serial_and_days;
use ipnet::IpNet;
use serde::Serialize;

use crate::error::CliError;
use crate::runtime_wiring::now_unix_ms;

/// Options for `haldir peer revoke` (instant compromised-node revocation in `haldir.toml`).
#[derive(Debug, Clone)]
pub struct PeerRevokeOptions {
    pub config_path: PathBuf,
    pub cert_path: Option<PathBuf>,
    pub serial: Option<String>,
    pub node_id: Option<String>,
    pub remove_cidrs: Vec<String>,
    pub remove_urls: Vec<String>,
}

/// Structured summary emitted by `haldir peer revoke`.
#[derive(Debug, Clone, Serialize)]
pub struct PeerRevokeOutput {
    pub config_path: String,
    pub added_serials: Vec<String>,
    pub added_node_ids: Vec<String>,
    pub removed_cidrs: usize,
    pub removed_urls: usize,
    pub total_revoked_serials: usize,
    pub total_revoked_node_ids: usize,
}

/// Atomically updates `haldir.toml` to revoke a peer's X.509 certificate serial and/or
/// `origin_node_id`, optionally pruning its CIDR from `peer_allowed_cidrs` and its URL
/// from `enforce.peer_urls`. Validates the resulting config before writing so invalid TOML
/// can never touch disk; activate live with zero downtime via `haldir reload`.
pub fn run_peer_revoke(opts: &PeerRevokeOptions) -> Result<PeerRevokeOutput, CliError> {
    if opts.cert_path.is_none()
        && opts.serial.is_none()
        && opts.node_id.is_none()
        && opts.remove_cidrs.is_empty()
        && opts.remove_urls.is_empty()
    {
        return Err(CliError::Config(
            "specify at least one of --cert, --serial, --node-id, --remove-cidr, or --remove-url"
                .to_owned(),
        ));
    }

    let mut serials_to_add = Vec::new();
    if let Some(cert_path) = opts.cert_path.as_deref() {
        let now_secs = (now_unix_ms() / 1_000) as i64;
        let path_str = cert_path.to_str().ok_or_else(|| {
            CliError::Config(format!("non-UTF-8 certificate path `{}`", cert_path.display()))
        })?;
        let (serial_hex, _) = inspect_pem_cert_serial_and_days(path_str, now_secs).ok_or_else(|| {
            CliError::Config(format!(
                "failed to parse X.509 certificate serial from `{}`",
                cert_path.display()
            ))
        })?;
        serials_to_add.push(serial_hex);
    }
    if let Some(raw_serial) = opts.serial.as_deref() {
        let norm = normalize_cert_serial_hex(raw_serial).ok_or_else(|| {
            CliError::Config(format!("invalid hex certificate serial `{raw_serial}`"))
        })?;
        if !serials_to_add.contains(&norm) {
            serials_to_add.push(norm);
        }
    }

    let mut node_ids_to_add = Vec::new();
    if let Some(raw_id) = opts.node_id.as_deref() {
        let trimmed = raw_id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(CliError::Config(format!("invalid peer node_id `{raw_id}`")));
        }
        node_ids_to_add.push(trimmed.to_ascii_lowercase());
    }

    let mut cidrs_to_remove = Vec::new();
    for raw in &opts.remove_cidrs {
        let parsed: IpNet = raw.trim().parse().map_err(|err| {
            CliError::Config(format!("invalid CIDR `{raw}` for --remove-cidr: {err}"))
        })?;
        cidrs_to_remove.push(parsed.trunc().to_string());
    }

    let raw_toml = fs::read_to_string(&opts.config_path)
        .map_err(|err| CliError::io(&opts.config_path, err))?;
    let mut doc: toml::Value = toml::from_str(&raw_toml)
        .map_err(|err| CliError::Config(format!("invalid TOML `{}`: {err}", opts.config_path.display())))?;
    let root = doc
        .as_table_mut()
        .ok_or_else(|| CliError::Config("haldir.toml root must be a TOML table".to_owned()))?;

    let http_tbl = ensure_table(root, "http")?;
    let mut added_serials = Vec::new();
    if !serials_to_add.is_empty() {
        let existing = ensure_string_array(http_tbl, "peer_tls_revoked_serials")?;
        for ser in serials_to_add {
            let already = existing.iter().any(|v| {
                v.as_str()
                    .and_then(normalize_cert_serial_hex)
                    .is_some_and(|n| n == ser)
            });
            if !already {
                existing.push(toml::Value::String(ser.clone()));
                added_serials.push(ser);
            }
        }
    }
    let total_revoked_serials = http_tbl
        .get("peer_tls_revoked_serials")
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len);

    let mut added_node_ids = Vec::new();
    if !node_ids_to_add.is_empty() {
        let existing = ensure_string_array(http_tbl, "peer_revoked_node_ids")?;
        for id in node_ids_to_add {
            let already = existing
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.trim().eq_ignore_ascii_case(&id)));
            if !already {
                existing.push(toml::Value::String(id.clone()));
                added_node_ids.push(id);
            }
        }
    }
    let total_revoked_node_ids = http_tbl
        .get("peer_revoked_node_ids")
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len);

    let mut removed_cidrs = 0usize;
    if !cidrs_to_remove.is_empty()
        && let Some(arr) = http_tbl.get_mut("peer_allowed_cidrs").and_then(toml::Value::as_array_mut)
    {
        let before = arr.len();
        arr.retain(|v| {
            let Some(s) = v.as_str() else { return true };
            let norm = s.trim().parse::<IpNet>().map(|n| n.trunc().to_string()).unwrap_or_else(|_| s.trim().to_owned());
            !cidrs_to_remove.contains(&norm)
        });
        removed_cidrs = before.saturating_sub(arr.len());
    }

    let mut removed_urls = 0usize;
    if !opts.remove_urls.is_empty() {
        let enforce_tbl = ensure_table(root, "enforce")?;
        if let Some(arr) = enforce_tbl.get_mut("peer_urls").and_then(toml::Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|v| {
                let Some(s) = v.as_str() else { return true };
                let s_trim = s.trim().trim_end_matches('/');
                !opts.remove_urls.iter().any(|u| {
                    let u_trim = u.trim().trim_end_matches('/');
                    s_trim == u_trim || s_trim.starts_with(u_trim)
                })
            });
            removed_urls = before.saturating_sub(arr.len());
        }
    }

    let rendered = toml::to_string_pretty(&doc)
        .map_err(|err| CliError::Config(format!("failed to serialize updated haldir.toml: {err}")))?;
    // Fail-closed validation BEFORE touching disk.
    HaldirConfig::from_toml(&rendered)
        .map_err(|err| CliError::Config(format!("revocation produced invalid haldir.toml: {err}")))?;

    write_config_atomic_preserving_owner(&opts.config_path, rendered.as_bytes())?;

    Ok(PeerRevokeOutput {
        config_path: opts.config_path.display().to_string(),
        added_serials,
        added_node_ids,
        removed_cidrs,
        removed_urls,
        total_revoked_serials,
        total_revoked_node_ids,
    })
}

fn ensure_table<'a>(
    root: &'a mut toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<&'a mut toml::map::Map<String, toml::Value>, CliError> {
    if !root.contains_key(key) {
        root.insert(key.to_owned(), toml::Value::Table(toml::map::Map::new()));
    }
    root.get_mut(key)
        .and_then(toml::Value::as_table_mut)
        .ok_or_else(|| CliError::Config(format!("[{key}] in haldir.toml must be a table")))
}

fn ensure_string_array<'a>(
    tbl: &'a mut toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<&'a mut Vec<toml::Value>, CliError> {
    if !tbl.contains_key(key) {
        tbl.insert(key.to_owned(), toml::Value::Array(Vec::new()));
    }
    tbl.get_mut(key)
        .and_then(toml::Value::as_array_mut)
        .ok_or_else(|| CliError::Config(format!("`{key}` in haldir.toml must be an array")))
}

fn write_config_atomic_preserving_owner(target: &std::path::Path, bytes: &[u8]) -> Result<(), CliError> {
    let orig_meta = match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::Config(format!("refusing to write through symlink `{}`", target.display())));
        }
        Ok(meta) => Some(meta),
        Err(_) => None,
    };
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("haldir.toml");
    let tmp_path = target.with_file_name(format!(".{name}.{}.revoke.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = orig_meta.as_ref().map_or(0o640, |m| m.permissions().mode() & 0o777);
        open.mode(mode);
    }
    let mut file = open.open(&tmp_path).map_err(|err| CliError::io(&tmp_path, err))?;
    if let Some(meta) = &orig_meta {
        let _ = file.set_permissions(meta.permissions());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, chown};
            let _ = chown(&tmp_path, Some(meta.uid()), Some(meta.gid()));
        }
    }
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::io(&tmp_path, err));
    }
    drop(file);
    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        CliError::io(target, err)
    })
}
