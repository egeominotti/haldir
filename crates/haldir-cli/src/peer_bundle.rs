use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use haldir_core::canonical_net;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::peer_pki::validate_node_name;

/// Prefix for compact single-string Post-Quantum mesh enrollment tokens.
pub const MESH_TOKEN_PREFIX: &str = "haldir-mesh-v1:";
/// Current wire format version for `PeerEnrollBundle`.
pub const PEER_BUNDLE_VERSION: u32 = 1;

/// Named NIST FIPS 204 `ML-DSA-65` public key entry embedded in a mesh enrollment bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerMlDsaKeyEntry {
    pub name: String,
    pub pk_b64: String,
}

/// Self-contained per-node Post-Quantum mTLS + `ML-DSA-65` enrollment bundle.
/// By construction this struct NEVER holds `peer-ca.key` so the Mesh CA remains offline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerEnrollBundle {
    pub version: u32,
    pub node_name: String,
    pub listen_addr: String,
    pub peer_urls: Vec<String>,
    pub peer_allowed_cidrs: Vec<String>,
    pub ca_cert_pem: String,
    pub node_cert_pem: String,
    pub node_key_pem: String,
    pub peer_hmac_key_hex: String,
    #[serde(default)]
    pub peer_ml_dsa_pks: Vec<PeerMlDsaKeyEntry>,
}

/// Options for `haldir peer pack`.
#[derive(Debug, Clone)]
pub struct PeerPackOptions {
    pub pki_dir: PathBuf,
    pub node_name: String,
    pub listen_addr: String,
    pub peer_urls: Vec<String>,
    pub peer_allowed_cidrs: Vec<String>,
    pub peer_ml_dsa_pks: Vec<String>,
    pub output: Option<PathBuf>,
    pub as_token: bool,
    pub force: bool,
}

/// Secret-free summary returned by [`run_peer_pack`].
#[derive(Debug, Clone, Serialize)]
pub struct PeerPackOutput {
    pub node_name: String,
    pub listen_addr: String,
    pub peer_urls: Vec<String>,
    pub peer_allowed_cidrs: Vec<String>,
    pub peer_ml_dsa_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// Packs a node's public Mesh CA cert, issued leaf cert/key, shared HMAC secret, and peer
/// `ML-DSA-65` public keys into a single enrollment bundle or `haldir-mesh-v1:` token.
/// Never reads or embeds `peer-ca.key`.
pub fn run_peer_pack(opts: &PeerPackOptions) -> Result<PeerPackOutput, CliError> {
    let node_name = validate_node_name(&opts.node_name)?;
    let ca_cert_path = opts.pki_dir.join("peer-ca.crt");
    let node_cert_path = opts.pki_dir.join(format!("{node_name}.crt"));
    let node_key_path = opts.pki_dir.join(format!("{node_name}.key"));
    let hmac_path = opts.pki_dir.join("haldir-peer.key");

    let ca_cert_pem = fs::read_to_string(&ca_cert_path).map_err(|e| CliError::io(&ca_cert_path, e))?;
    let node_cert_pem = fs::read_to_string(&node_cert_path).map_err(|e| CliError::io(&node_cert_path, e))?;
    let node_key_pem = fs::read_to_string(&node_key_path).map_err(|e| CliError::io(&node_key_path, e))?;
    let peer_hmac_key_hex = fs::read_to_string(&hmac_path)
        .map_err(|e| CliError::io(&hmac_path, e))?
        .trim()
        .to_owned();

    let mut peer_ml_dsa_pks = Vec::with_capacity(opts.peer_ml_dsa_pks.len());
    for raw in &opts.peer_ml_dsa_pks {
        let Some((name_raw, pk_path_raw)) = raw.split_once('=') else {
            return Err(CliError::Config(format!(
                "invalid --peer-mldsa-pk `{raw}`: expected `<peer-name>=<path-to-mldsa65.pk>`"
            )));
        };
        let peer_name = validate_safe_name(name_raw, "peer ML-DSA name")?;
        let pk_path = Path::new(pk_path_raw.trim());
        let pk_bytes = fs::read(pk_path).map_err(|e| CliError::io(pk_path, e))?;
        if pk_bytes.len() != haldir_enforce::ML_DSA_65_PK_LEN {
            return Err(CliError::Config(format!(
                "invalid ML-DSA-65 key `{}`: expected {}B, got {}B",
                pk_path.display(), haldir_enforce::ML_DSA_65_PK_LEN, pk_bytes.len()
            )));
        }
        peer_ml_dsa_pks.push(PeerMlDsaKeyEntry { name: peer_name, pk_b64: STANDARD.encode(&pk_bytes) });
    }

    let bundle = PeerEnrollBundle {
        version: PEER_BUNDLE_VERSION, node_name: node_name.clone(),
        listen_addr: opts.listen_addr.trim().to_owned(),
        peer_urls: opts.peer_urls.iter().map(|u| u.trim().to_owned()).collect(),
        peer_allowed_cidrs: opts.peer_allowed_cidrs.iter().map(|c| c.trim().to_owned()).collect(),
        ca_cert_pem, node_cert_pem, node_key_pem, peer_hmac_key_hex, peer_ml_dsa_pks,
    };
    validate_enroll_bundle(&bundle)?;

    let json_bytes = serde_json::to_vec_pretty(&bundle)?;
    let output_path = if let Some(out) = &opts.output {
        write_secret_bundle(out, &json_bytes, opts.force)?;
        Some(out.display().to_string())
    } else { None };
    let token = if opts.as_token || opts.output.is_none() { Some(encode_enroll_token(&bundle)?) } else { None };

    Ok(PeerPackOutput {
        node_name, listen_addr: bundle.listen_addr, peer_urls: bundle.peer_urls,
        peer_allowed_cidrs: bundle.peer_allowed_cidrs,
        peer_ml_dsa_count: bundle.peer_ml_dsa_pks.len(), output_path, token,
    })
}

/// Encodes a validated [`PeerEnrollBundle`] into a compact `haldir-mesh-v1:...` string.
pub fn encode_enroll_token(bundle: &PeerEnrollBundle) -> Result<String, CliError> {
    validate_enroll_bundle(bundle)?;
    let compact = serde_json::to_vec(bundle)?;
    Ok(format!("{MESH_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(compact)))
}

/// Decodes and validates a `haldir-mesh-v1:...` enrollment token.
pub fn decode_enroll_token(raw: &str) -> Result<PeerEnrollBundle, CliError> {
    let trimmed = raw.trim();
    let encoded = trimmed.strip_prefix(MESH_TOKEN_PREFIX).ok_or_else(|| {
        CliError::Config(format!("invalid mesh token: must start with `{MESH_TOKEN_PREFIX}`"))
    })?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| CliError::Config(format!("malformed base64 in mesh token: {err}")))?;
    let bundle: PeerEnrollBundle = serde_json::from_slice(&bytes)?;
    validate_enroll_bundle(&bundle)?;
    Ok(bundle)
}

/// Validates every cryptographic, network, and naming invariant of a [`PeerEnrollBundle`].
pub fn validate_enroll_bundle(b: &PeerEnrollBundle) -> Result<(), CliError> {
    if b.version != PEER_BUNDLE_VERSION {
        return Err(CliError::Config(format!(
            "unsupported peer bundle version {} (expected {PEER_BUNDLE_VERSION})",
            b.version
        )));
    }
    let _ = validate_node_name(&b.node_name)?;
    b.listen_addr.parse::<SocketAddr>().map_err(|err| {
        CliError::Config(format!("invalid bundle listen_addr `{}`: {err}", b.listen_addr))
    })?;
    if b.peer_urls.is_empty() {
        return Err(CliError::Config("bundle peer_urls must contain at least one peer URL".to_owned()));
    }
    for url in &b.peer_urls {
        validate_peer_url_scheme(url)?;
    }
    for cidr in &b.peer_allowed_cidrs {
        cidr.parse::<IpNet>().map_err(|err| {
            CliError::Config(format!("invalid bundle peer_allowed_cidr `{cidr}`: {err}"))
        })?;
    }
    if !b.ca_cert_pem.contains("BEGIN CERTIFICATE") || b.ca_cert_pem.contains("PRIVATE KEY") {
        return Err(CliError::Config("bundle ca_cert_pem must be a public X.509 certificate PEM".to_owned()));
    }
    if !b.node_cert_pem.contains("BEGIN CERTIFICATE") || b.node_cert_pem.contains("PRIVATE KEY") {
        return Err(CliError::Config("bundle node_cert_pem must be a public X.509 certificate PEM".to_owned()));
    }
    if b.node_cert_pem.trim() == b.ca_cert_pem.trim() {
        return Err(CliError::Config("bundle node_cert_pem must not be the mesh CA certificate".to_owned()));
    }
    if !b.node_key_pem.contains("PRIVATE KEY") {
        return Err(CliError::Config("bundle node_key_pem must be a PEM private key".to_owned()));
    }
    if b.peer_hmac_key_hex.len() < 32 || b.peer_hmac_key_hex.chars().any(char::is_whitespace) {
        return Err(CliError::Config("bundle peer_hmac_key_hex must be >= 32 non-whitespace chars".to_owned()));
    }
    for entry in &b.peer_ml_dsa_pks {
        let _ = validate_safe_name(&entry.name, "peer_ml_dsa_pks.name")?;
        let raw = STANDARD.decode(&entry.pk_b64).map_err(|err| {
            CliError::Config(format!("invalid base64 in ML-DSA-65 key `{}`: {err}", entry.name))
        })?;
        if raw.len() != haldir_enforce::ML_DSA_65_PK_LEN {
            return Err(CliError::Config(format!(
                "invalid ML-DSA-65 public key `{}`: expected {} bytes, got {}",
                entry.name,
                haldir_enforce::ML_DSA_65_PK_LEN,
                raw.len()
            )));
        }
    }
    Ok(())
}

/// Validates a safe filename-friendly peer or node identifier.
pub fn validate_safe_name(raw: &str, field: &str) -> Result<String, CliError> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || name.starts_with('.')
        || name.contains("..")
    {
        return Err(CliError::Config(format!("invalid {field} `{raw}`")));
    }
    Ok(name.to_owned())
}

fn validate_peer_url_scheme(url: &str) -> Result<(), CliError> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or_default();
        let host = if authority.starts_with('[') {
            authority.trim_start_matches('[').split(']').next().unwrap_or_default()
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && haldir_core::is_private_or_mesh_peer_ip(ip)
        {
            return Ok(());
        }
    }
    Err(CliError::Config(format!(
        "peer URL `{url}` must use https:// (plaintext http:// is allowed only for private/Tailscale IPs)"
    )))
}

fn write_secret_bundle(path: &Path, bytes: &[u8], force: bool) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Config(format!("refusing to write through symlink `{}`", path.display())));
        }
        if !force {
            return Err(CliError::Config(format!("`{}` already exists (pass --force to overwrite)", path.display())));
        }
        fs::remove_file(path).map_err(|err| CliError::io(path, err))?;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(|err| CliError::io(path, err))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|err| CliError::io(path, err))
}

/// Renders an isolated `table inet haldir_peer_stealth` nftables policy (never calls `flush ruleset`).
pub fn render_stealth_nftables(bundle: &PeerEnrollBundle) -> Result<String, CliError> {
    let sa: SocketAddr = bundle.listen_addr.parse().map_err(|err| {
        CliError::Config(format!("invalid listen_addr `{}`: {err}", bundle.listen_addr))
    })?;
    let port = sa.port();
    let (mut v4_allow, mut v6_allow) = (BTreeSet::new(), BTreeSet::new());
    v4_allow.insert("127.0.0.1/32".to_owned());
    v6_allow.insert("::1/128".to_owned());
    for raw in &bundle.peer_allowed_cidrs {
        match raw.parse::<IpNet>().map(canonical_net) {
            Ok(IpNet::V4(net)) => { v4_allow.insert(net.to_string()); }
            Ok(IpNet::V6(net)) => { v6_allow.insert(net.to_string()); }
            Err(err) => return Err(CliError::Config(format!("invalid CIDR `{raw}`: {err}"))),
        }
    }
    let mut out = String::with_capacity(512);
    out.push_str("# Isolated Haldir PQ-mTLS peer stealth firewall (safe alongside existing host firewalls)\n");
    // Without this, `nft -f` adds the rules behind the `drop` of a file applied before.
    out.push_str("add table inet haldir_peer_stealth\ndelete table inet haldir_peer_stealth\n");
    out.push_str("table inet haldir_peer_stealth {\n  chain input {\n    type filter hook input priority -20; policy accept;\n");
    let v4_list: Vec<&str> = v4_allow.iter().map(String::as_str).collect();
    let v6_list: Vec<&str> = v6_allow.iter().map(String::as_str).collect();
    let _ = writeln!(out, "    tcp dport {port} ip saddr {{ {} }} accept", v4_list.join(", "));
    let _ = writeln!(out, "    tcp dport {port} ip6 saddr {{ {} }} accept", v6_list.join(", "));
    let _ = writeln!(out, "    tcp dport {port} drop");
    out.push_str("  }\n}\n");
    Ok(out)
}
