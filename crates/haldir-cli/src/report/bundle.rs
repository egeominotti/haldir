//! Tamper-evident, post-quantum `ML-DSA-65` signed forensic evidence bundle exporter & verifier.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use haldir_core::{AuditLedger, AuditRecord, HaldirConfig, build_audit_ledger, verify_audit_ledger};
use haldir_enforce::{PqSigningKeyPair, verify_ml_dsa_65_with_context};
use haldir_storage::SqliteStore;
use serde::{Deserialize, Serialize};

use crate::config_lookup::locate_config;
use crate::error::CliError;

use super::render::{render_json, render_markdown};
use super::stix::render_stix2_from_records;
use super::{ReportOptions, build_forensic_report};

/// Domain-separation context bound into every forensic bundle `ML-DSA-65` signature.
pub const ML_DSA_65_BUNDLE_CONTEXT: &[u8] = b"haldir-forensic-bundle-v1";

const REQUIRED_BUNDLE_FILES: [&str; 5] = [
    "report.md",
    "report.json",
    "stix-bundle.json",
    "events.json",
    "ledger.json",
];

/// Cryptographically signed manifest pinning every file's BLAKE3 digest and the audit chain tip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicBundleManifest {
    pub version: u8,
    pub generated_at_ms: u64,
    pub event_count: usize,
    pub chain_tip_hex: String,
    pub pq_algorithm: String,
    pub files: BTreeMap<String, String>,
}

/// Summary returned by [`export_signed_bundle`] and [`verify_signed_bundle`].
#[derive(Debug, Clone, Serialize)]
pub struct ForensicBundleSummary {
    pub bundle_dir: String,
    pub event_count: usize,
    pub chain_tip_hex: String,
    pub pq_algorithm: &'static str,
    pub files: Vec<String>,
}

/// Exports a complete offline-verifiable forensic evidence directory sealed with a BLAKE3
/// hash-chained ledger and a NIST FIPS 204 `ML-DSA-65` signature over `manifest.json`.
pub fn export_signed_bundle(
    opts: &ReportOptions,
    bundle_dir: &Path,
) -> Result<ForensicBundleSummary, CliError> {
    let (db_path, allowlist) = resolve_db_and_allowlist(opts)?;
    if !db_path.is_file() {
        return Err(CliError::Config(format!(
            "SQLite database not found at `{}`",
            db_path.display()
        )));
    }
    let store = SqliteStore::open(&db_path)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let db_label = db_path.display().to_string();
    let report = build_forensic_report(&store, &db_label, opts, now_ms)?;
    let active_cmds = store.list_active_enforcements(now_ms, 100_000)?;
    let events = store.list_audit_events(opts.limit.min(50_000))?;
    let _ = store.close();

    let md = render_markdown(&report);
    let json_report = render_json(&report)?;
    let stix_json = render_stix2_from_records(&db_label, now_ms, &active_cmds, &allowlist, &events);
    let events_json = serde_json::to_string_pretty(&events)? + "\n";
    let ledger = build_audit_ledger(&events);
    let ledger_json = serde_json::to_string_pretty(&ledger)? + "\n";

    fs::create_dir_all(bundle_dir).map_err(|err| CliError::io(bundle_dir, err))?;
    let artifacts = [
        ("report.md", md),
        ("report.json", json_report),
        ("stix-bundle.json", stix_json),
        ("events.json", events_json),
        ("ledger.json", ledger_json),
    ];
    let mut file_hashes = BTreeMap::new();
    for (name, content) in &artifacts {
        write_file_strict(&bundle_dir.join(name), content.as_bytes())?;
        file_hashes.insert((*name).to_owned(), blake3_hex(content.as_bytes()));
    }

    let manifest = ForensicBundleManifest {
        version: 1,
        generated_at_ms: now_ms,
        event_count: ledger.event_count,
        chain_tip_hex: ledger.chain_tip_hash.clone(),
        pq_algorithm: "ML-DSA-65".to_owned(),
        files: file_hashes,
    };
    let manifest_bytes = (serde_json::to_string_pretty(&manifest)? + "\n").into_bytes();
    let kp = PqSigningKeyPair::generate()
        .map_err(|err| CliError::Config(format!("ML-DSA-65 keygen failed: {err}")))?;
    let sig = kp
        .sign_with_context(&manifest_bytes, ML_DSA_65_BUNDLE_CONTEXT)
        .map_err(|err| CliError::Config(format!("ML-DSA-65 sign failed: {err}")))?;

    write_file_strict(&bundle_dir.join("manifest.json"), &manifest_bytes)?;
    write_file_strict(&bundle_dir.join("manifest.sig"), &sig)?;
    write_file_strict(&bundle_dir.join("manifest.pub"), &kp.public_key_bytes())?;

    Ok(ForensicBundleSummary {
        bundle_dir: bundle_dir.display().to_string(),
        event_count: ledger.event_count,
        chain_tip_hex: ledger.chain_tip_hash,
        pq_algorithm: "ML-DSA-65",
        files: REQUIRED_BUNDLE_FILES.iter().map(|s| (*s).to_owned()).collect(),
    })
}

/// Offline fail-closed verification of a signed forensic bundle directory using the embedded
/// `manifest.pub` (or use [`verify_signed_bundle_with_pubkey`] to pin an out-of-band key).
pub fn verify_signed_bundle(bundle_dir: &Path) -> Result<ForensicBundleSummary, CliError> {
    verify_signed_bundle_with_pubkey(bundle_dir, None)
}

/// Offline fail-closed verification of a signed forensic bundle directory, optionally pinning
/// an out-of-band NIST FIPS 204 `ML-DSA-65` public key (`--pubkey`).
pub fn verify_signed_bundle_with_pubkey(
    bundle_dir: &Path,
    pinned_pubkey: Option<&Path>,
) -> Result<ForensicBundleSummary, CliError> {
    let manifest_bytes = read_file_strict(&bundle_dir.join("manifest.json"))?;
    let sig_bytes = read_file_strict(&bundle_dir.join("manifest.sig"))?;
    let pk_path = pinned_pubkey
        .map(Path::to_path_buf)
        .unwrap_or_else(|| bundle_dir.join("manifest.pub"));
    let pk_bytes = read_file_strict(&pk_path)?;

    if !verify_ml_dsa_65_with_context(&pk_bytes, &manifest_bytes, &sig_bytes, ML_DSA_65_BUNDLE_CONTEXT) {
        return Err(CliError::Config(
            "forensic bundle ML-DSA-65 signature verification failed".to_owned(),
        ));
    }

    let manifest: ForensicBundleManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.version != 1 {
        return Err(CliError::Config(format!(
            "unsupported forensic bundle manifest version {}",
            manifest.version
        )));
    }
    if manifest.files.len() != REQUIRED_BUNDLE_FILES.len() {
        return Err(CliError::Config(format!(
            "forensic bundle manifest has unexpected artifact count {} (expected {})",
            manifest.files.len(),
            REQUIRED_BUNDLE_FILES.len()
        )));
    }
    for req in REQUIRED_BUNDLE_FILES {
        if !manifest.files.contains_key(req) {
            return Err(CliError::Config(format!(
                "forensic bundle manifest missing required artifact `{req}`"
            )));
        }
    }
    for entry in fs::read_dir(bundle_dir).map_err(|err| CliError::io(bundle_dir, err))? {
        let entry = entry.map_err(|err| CliError::io(bundle_dir, err))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return Err(CliError::Config("bundle contains non-UTF-8 filename".to_owned()));
        };
        let allowed = matches!(name, "manifest.json" | "manifest.sig" | "manifest.pub")
            || REQUIRED_BUNDLE_FILES.contains(&name);
        if !allowed {
            return Err(CliError::Config(format!(
                "forensic bundle contains unexpected unverified file `{name}`"
            )));
        }
    }
    for (name, expected_hex) in &manifest.files {
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(CliError::Config(format!("invalid manifest filename `{name}`")));
        }
        let bytes = read_file_strict(&bundle_dir.join(name))?;
        let actual = blake3_hex(&bytes);
        if &actual != expected_hex {
            return Err(CliError::Config(format!(
                "BLAKE3 digest mismatch for `{name}` (expected {expected_hex}, got {actual})"
            )));
        }
    }

    let events: Vec<AuditRecord> = serde_json::from_slice(&read_file_strict(&bundle_dir.join("events.json"))?)?;
    let ledger: AuditLedger = serde_json::from_slice(&read_file_strict(&bundle_dir.join("ledger.json"))?)?;
    verify_audit_ledger(&events, &ledger)
        .map_err(|err| CliError::Config(format!("audit ledger verification failed: {err}")))?;
    if ledger.chain_tip_hash != manifest.chain_tip_hex || ledger.event_count != manifest.event_count {
        return Err(CliError::Config(
            "forensic ledger tip or count does not match signed manifest".to_owned(),
        ));
    }

    Ok(ForensicBundleSummary {
        bundle_dir: bundle_dir.display().to_string(),
        event_count: manifest.event_count,
        chain_tip_hex: manifest.chain_tip_hex,
        pq_algorithm: "ML-DSA-65",
        files: manifest.files.into_keys().collect(),
    })
}

fn resolve_db_and_allowlist(opts: &ReportOptions) -> Result<(std::path::PathBuf, Vec<ipnet::IpNet>), CliError> {
    let allowlist = locate_config(opts.config_path.as_deref())
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| HaldirConfig::from_toml(&raw).ok())
        .map(|cfg| cfg.allowlist_cidrs)
        .unwrap_or_default();
    if let Some(p) = opts.sqlite_path.as_deref() {
        return Ok((p.to_path_buf(), allowlist));
    }
    let cfg_path = locate_config(opts.config_path.as_deref())?;
    let raw = fs::read_to_string(&cfg_path).map_err(|err| CliError::io(&cfg_path, err))?;
    let cfg = HaldirConfig::from_toml(&raw)
        .map_err(|e| CliError::Config(format!("invalid config `{}`: {e}", cfg_path.display())))?;
    let p = std::path::PathBuf::from(&cfg.storage.sqlite_path);
    let resolved = if p.is_absolute() {
        p
    } else {
        cfg_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).join(p)
    };
    Ok((resolved, allowlist))
}

fn write_file_strict(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::Config(format!(
            "refusing to write forensic bundle artifact through symlink `{}`",
            path.display()
        )));
    }
    fs::write(path, bytes).map_err(|err| CliError::io(path, err))
}

fn read_file_strict(path: &Path) -> Result<Vec<u8>, CliError> {
    let meta = fs::symlink_metadata(path).map_err(|err| CliError::io(path, err))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing to read non-regular or symlink forensic artifact `{}`",
            path.display()
        )));
    }
    fs::read(path).map_err(|err| CliError::io(path, err))
}

fn blake3_hex(bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}
