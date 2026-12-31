use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::CliError;
use crate::peer_asn1::{
    OID_AKI, OID_BASIC_CONSTRAINTS, OID_EKU_CLIENT_AUTH, OID_EKU_SERVER_AUTH, OID_EXT_KEY_USAGE,
    OID_KEY_USAGE, OID_SAN, OID_SKI, der_bit_string, der_bool, der_cn_name, der_ed25519_alg_id,
    der_ext, der_int_u8, der_octet_string, der_oid, der_positive_int, der_san_entry, der_seq,
    der_tlv, der_x509_time, extract_cert_subject_and_ed25519_pubkey, pem_decode_first, pem_encode,
};
use crate::peer_bundle::validate_safe_name;
use crate::secrets::encode_hex_lower;

const DEFAULT_CA_CN: &str = "Haldir Peer Mesh CA";
const CLOCK_SKEW_BACKDATE_SECS: u64 = 300;
/// File names of the mesh CA (`peer-ca.{crt,key}`) and of the shared secret (`haldir-peer.key`).
const RESERVED_NODE_NAMES: [&str; 2] = ["peer-ca", "haldir-peer"];

/// Single node specification (`name=san1,san2`) for `haldir peer init-tls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerNodeSpec {
    pub name: String,
    pub sans: Vec<String>,
}

/// Options for `haldir peer init-tls`.
#[derive(Debug, Clone)]
pub struct PeerInitTlsOptions {
    pub out_dir: PathBuf,
    pub nodes: Vec<PeerNodeSpec>,
    pub days: u32,
    pub generate_secret: bool,
    pub force: bool,
}

/// Options for `haldir peer issue-cert`.
#[derive(Debug, Clone)]
pub struct PeerIssueCertOptions {
    pub ca_cert_path: PathBuf,
    pub ca_key_path: PathBuf,
    pub name: String,
    pub sans: Vec<String>,
    pub out_dir: PathBuf,
    pub days: u32,
    pub force: bool,
}

/// Issued node certificate/key output metadata.
#[derive(Debug, Clone, Serialize)]
pub struct IssuedPeerNode {
    pub name: String,
    pub sans: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
}

/// Output summary of `haldir peer init-tls`.
#[derive(Debug, Clone, Serialize)]
pub struct PeerInitTlsOutput {
    pub ca_cert_path: String,
    pub ca_key_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_secret_path: Option<String>,
    pub validity_days: u32,
    pub nodes: Vec<IssuedPeerNode>,
}

/// Parses `--node <name>=<san1>[,<san2>...]` into a validated [`PeerNodeSpec`].
pub fn parse_node_spec(raw: &str) -> Result<PeerNodeSpec, CliError> {
    let Some((name_raw, sans_raw)) = raw.split_once('=') else {
        return Err(CliError::Config(format!(
            "invalid --node `{raw}`: expected `<name>=<ip-or-dns>[,<ip-or-dns>...]`"
        )));
    };
    let name = validate_node_name(name_raw)?;
    let sans: Vec<String> = sans_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if sans.is_empty() {
        return Err(CliError::Config(format!(
            "invalid --node `{raw}`: at least one IP or DNS SAN is required"
        )));
    }
    for san in &sans {
        let _ = der_san_entry(san)?;
    }
    Ok(PeerNodeSpec { name, sans })
}

/// Bootstraps a self-contained Ed25519 X.509 v3 Mesh CA, per-node PQ-TLS 1.3 / mTLS
/// certificates (with IP/DNS SANs + `serverAuth`/`clientAuth`), and an optional shared
/// mode-`0600` HMAC peer key.
pub fn run_peer_init_tls(opts: &PeerInitTlsOptions) -> Result<PeerInitTlsOutput, CliError> {
    if opts.days == 0 || opts.days > 7300 {
        return Err(CliError::Config("certificate validity --days must be within 1..=7300".to_owned()));
    }
    for node in &opts.nodes { validate_node_name(&node.name)?; }
    fs::create_dir_all(&opts.out_dir).map_err(|err| CliError::io(&opts.out_dir, err))?;
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| CliError::Keygen("failed to generate Ed25519 Mesh CA keypair".to_owned()))?;
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref())
        .map_err(|_| CliError::Keygen("failed to parse generated Mesh CA keypair".to_owned()))?;

    let ca_subject_der = der_cn_name(DEFAULT_CA_CN);
    let ca_cert_der = build_ca_cert_der(&rng, &ca_kp, &ca_subject_der, opts.days)?;
    let ca_cert_path = opts.out_dir.join("peer-ca.crt");
    let ca_key_path = opts.out_dir.join("peer-ca.key");
    write_safe_file(&ca_cert_path, pem_encode("CERTIFICATE", &ca_cert_der).as_bytes(), 0o644, opts.force)?;
    write_safe_file(&ca_key_path, pem_encode("PRIVATE KEY", ca_pkcs8.as_ref()).as_bytes(), 0o600, opts.force)?;

    let ca_ski = ski_20(ca_kp.public_key().as_ref());
    let mut issued = Vec::with_capacity(opts.nodes.len());
    for node in &opts.nodes {
        let out = issue_leaf_with_ca(
            &rng, &ca_kp, &ca_subject_der, &ca_ski, &node.name, &node.sans,
            &opts.out_dir, opts.days, opts.force,
        )?;
        issued.push(out);
    }

    let peer_secret_path = if opts.generate_secret {
        let mut raw_secret = [0u8; 32];
        rng.fill(&mut raw_secret)
            .map_err(|_| CliError::Keygen("CSPRNG failure generating peer secret".to_owned()))?;
        let hex = format!("{}\n", encode_hex_lower(&raw_secret));
        let path = opts.out_dir.join("haldir-peer.key");
        write_safe_file(&path, hex.as_bytes(), 0o600, opts.force)?;
        Some(path.display().to_string())
    } else {
        None
    };

    Ok(PeerInitTlsOutput {
        ca_cert_path: ca_cert_path.display().to_string(),
        ca_key_path: ca_key_path.display().to_string(),
        peer_secret_path,
        validity_days: opts.days,
        nodes: issued,
    })
}

/// Issues an additional node certificate signed by an existing Mesh CA (`peer-ca.crt` + `peer-ca.key`).
pub fn run_peer_issue_cert(opts: &PeerIssueCertOptions) -> Result<IssuedPeerNode, CliError> {
    let name = validate_node_name(&opts.name)?;
    if opts.sans.is_empty() {
        return Err(CliError::Config("at least one --san <ip-or-dns> is required".to_owned()));
    }
    if opts.days == 0 || opts.days > 7300 {
        return Err(CliError::Config("certificate validity --days must be within 1..=7300".to_owned()));
    }
    let ca_cert_pem = fs::read_to_string(&opts.ca_cert_path).map_err(|err| CliError::io(&opts.ca_cert_path, err))?;
    let ca_key_pem = fs::read_to_string(&opts.ca_key_path).map_err(|err| CliError::io(&opts.ca_key_path, err))?;
    let ca_cert_der = pem_decode_first(&ca_cert_pem, "CERTIFICATE")?;
    let ca_key_der = pem_decode_first(&ca_key_pem, "PRIVATE KEY")?;
    let (ca_subject_der, ca_cert_pubkey) = extract_cert_subject_and_ed25519_pubkey(&ca_cert_der)?;
    let ca_kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&ca_key_der)
        .map_err(|_| CliError::Keygen("invalid Ed25519 PKCS#8 CA private key".to_owned()))?;
    if ca_cert_pubkey.as_slice() != ca_kp.public_key().as_ref() {
        return Err(CliError::Config("CA certificate public key does not match CA private key".to_owned()));
    }
    let ca_ski = ski_20(ca_kp.public_key().as_ref());

    fs::create_dir_all(&opts.out_dir).map_err(|err| CliError::io(&opts.out_dir, err))?;
    let rng = SystemRandom::new();
    issue_leaf_with_ca(
        &rng, &ca_kp, &ca_subject_der, &ca_ski, &name, &opts.sans, &opts.out_dir, opts.days, opts.force,
    )
}

#[allow(clippy::too_many_arguments)]
fn issue_leaf_with_ca(
    rng: &SystemRandom, ca_kp: &Ed25519KeyPair, ca_subject_der: &[u8], ca_ski: &[u8; 20],
    name: &str, sans: &[String], out_dir: &Path, days: u32, force: bool,
) -> Result<IssuedPeerNode, CliError> {
    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(rng)
        .map_err(|_| CliError::Keygen("failed to generate Ed25519 node keypair".to_owned()))?;
    let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref())
        .map_err(|_| CliError::Keygen("failed to parse generated node keypair".to_owned()))?;
    let leaf_cert_der = build_leaf_cert_der(
        rng, ca_kp, ca_subject_der, ca_ski, name, leaf_kp.public_key().as_ref(), sans, days,
    )?;
    let cert_path = out_dir.join(format!("{name}.crt"));
    let key_path = out_dir.join(format!("{name}.key"));
    write_safe_file(&cert_path, pem_encode("CERTIFICATE", &leaf_cert_der).as_bytes(), 0o644, force)?;
    write_safe_file(&key_path, pem_encode("PRIVATE KEY", leaf_pkcs8.as_ref()).as_bytes(), 0o600, force)?;
    Ok(IssuedPeerNode {
        name: name.to_owned(),
        sans: sans.to_vec(),
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
    })
}

fn build_ca_cert_der(
    rng: &SystemRandom, ca_kp: &Ed25519KeyPair, subject_der: &[u8], days: u32,
) -> Result<Vec<u8>, CliError> {
    let bc_val = der_seq(&[&der_bool(true), &der_int_u8(0)]);
    let ext_bc = der_ext(OID_BASIC_CONSTRAINTS, true, &bc_val);
    let ku_val = der_bit_string(1, &[0x06]); // keyCertSign (5) | cRLSign (6)
    let ext_ku = der_ext(OID_KEY_USAGE, true, &ku_val);
    let ski = ski_20(ca_kp.public_key().as_ref());
    let ext_ski = der_ext(OID_SKI, false, &der_octet_string(&ski));
    let exts = der_tlv(0xa3, &der_seq(&[&ext_bc, &ext_ku, &ext_ski]));
    sign_tbs(rng, ca_kp, subject_der, subject_der, ca_kp.public_key().as_ref(), days, &exts)
}

#[allow(clippy::too_many_arguments)]
fn build_leaf_cert_der(
    rng: &SystemRandom, ca_kp: &Ed25519KeyPair, issuer_der: &[u8], ca_ski: &[u8; 20],
    cn: &str, leaf_pub: &[u8], sans: &[String], days: u32,
) -> Result<Vec<u8>, CliError> {
    let ext_bc = der_ext(OID_BASIC_CONSTRAINTS, true, &der_seq(&[]));
    let ext_ku = der_ext(OID_KEY_USAGE, true, &der_bit_string(7, &[0x80])); // digitalSignature (0)
    let eku_val = der_seq(&[&der_oid(OID_EKU_SERVER_AUTH), &der_oid(OID_EKU_CLIENT_AUTH)]);
    let ext_eku = der_ext(OID_EXT_KEY_USAGE, false, &eku_val);
    let mut san_blobs = Vec::with_capacity(sans.len());
    for s in sans {
        san_blobs.push(der_san_entry(s)?);
    }
    let san_refs: Vec<&[u8]> = san_blobs.iter().map(Vec::as_slice).collect();
    let ext_san = der_ext(OID_SAN, false, &der_seq(&san_refs));
    let aki_val = der_seq(&[&der_tlv(0x80, ca_ski)]);
    let ext_aki = der_ext(OID_AKI, false, &aki_val);
    let exts = der_tlv(0xa3, &der_seq(&[&ext_bc, &ext_ku, &ext_eku, &ext_san, &ext_aki]));
    let subject_der = der_cn_name(cn);
    sign_tbs(rng, ca_kp, issuer_der, &subject_der, leaf_pub, days, &exts)
}

fn sign_tbs(
    rng: &SystemRandom, signer: &Ed25519KeyPair, issuer_der: &[u8], subject_der: &[u8],
    pubkey: &[u8], days: u32, exts_tlv: &[u8],
) -> Result<Vec<u8>, CliError> {
    let mut serial_raw = [0u8; 16];
    rng.fill(&mut serial_raw)
        .map_err(|_| CliError::Keygen("CSPRNG failure generating cert serial".to_owned()))?;
    serial_raw[0] = (serial_raw[0] & 0x7f) | 0x01;
    let version = der_tlv(0xa0, &der_int_u8(2)); // v3
    let serial = der_positive_int(&serial_raw);
    let alg_id = der_ed25519_alg_id();
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let not_before = der_x509_time(now_secs.saturating_sub(CLOCK_SKEW_BACKDATE_SECS));
    let not_after = der_x509_time(now_secs.saturating_add(u64::from(days).saturating_mul(86_400)));
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = der_seq(&[&alg_id, &der_bit_string(0, pubkey)]);
    let tbs = der_seq(&[&version, &serial, &alg_id, issuer_der, &validity, subject_der, &spki, exts_tlv]);
    let sig = signer.sign(&tbs);
    let sig_bits = der_bit_string(0, sig.as_ref());
    Ok(der_seq(&[&tbs, &alg_id, &sig_bits]))
}

fn ski_20(pubkey: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(pubkey);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

/// Validates a node name, which names the node's `<name>.crt` and `<name>.key` beside the mesh's own
/// files: a node called `peer-ca` would be handed the CA private key.
pub(crate) fn validate_node_name(raw: &str) -> Result<String, CliError> {
    let name = validate_safe_name(raw, "peer node name")?;
    if RESERVED_NODE_NAMES.iter().any(|reserved| name.eq_ignore_ascii_case(reserved)) {
        return Err(CliError::Config(format!("peer node name `{name}` is reserved for the mesh's own files")));
    }
    Ok(name)
}

fn write_safe_file(path: &Path, bytes: &[u8], mode: u32, force: bool) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Config(format!("refusing to write through symlink `{}`", path.display())));
        }
        if !force {
            return Err(CliError::Config(format!("`{}` already exists (pass --force to overwrite)", path.display())));
        }
        fs::remove_file(path).map_err(|err| CliError::io(path, err))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(path).map_err(|err| CliError::io(path, err))?;
    file.write_all(bytes).map_err(|err| CliError::io(path, err))?;
    file.sync_all().map_err(|err| CliError::io(path, err))?;
    Ok(())
}
